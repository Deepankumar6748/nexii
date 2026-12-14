use anyhow::Result;
use core_types::{DeviceRole, NexiiConfig};
use llm::OllamaClient;
use nexii_brain::{
    BrainContext, create_sealed_backup, new_system_clock, restore_sealed_backup, start_brain_server,
};
use std::io::BufRead;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    let start_pair_role = if args.iter().any(|a| a == "--pair-mobile") {
        Some(DeviceRole::Mobile)
    } else if args.iter().any(|a| a == "--pair") {
        Some(DeviceRole::Desktop)
    } else {
        None
    };

    let cfg = NexiiConfig::load_or_default_state()?;
    if args.get(1).map(String::as_str) == Some("backup") {
        let paths = cfg.brain_paths();
        let store = memory_store::MemoryStore::open(&paths.db_path)?;
        let out = create_sealed_backup(&store, &paths.backups_dir, chrono::Utc::now())?;
        println!("Created and verified sealed backup: {}", out.display());
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("restore") {
        let backup_file = args.get(2).ok_or_else(|| {
            anyhow::anyhow!("usage: nexii-brain restore <path-to-backup.sqlite3.dpapi>")
        })?;
        let paths = cfg.brain_paths();
        let restored = restore_sealed_backup(std::path::Path::new(backup_file), &paths.db_path)?;
        restored.integrity_check()?;
        println!(
            "Restored and verified DB + audit hash chain at {}",
            paths.db_path.display()
        );
        return Ok(());
    }

    let ctx = BrainContext::build(cfg.clone(), None, new_system_clock())?;

    // Startup self-check: Ollama compatibility probe
    let ollama = OllamaClient::new(cfg.ollama.clone())?;
    let compat = ollama.probe_compatibility().await;
    info!(
        reachable = compat.reachable,
        primary_model_present = compat.primary_model_present,
        models = ?compat.available_models,
        "startup Ollama compatibility check"
    );

    let mut server = start_brain_server(ctx.clone()).await?;
    println!("==============================================");
    println!("Nexii Brain v2 listening on wss://{}", server.local_addr);
    println!("Pinned Cert SHA-256: {}", server.cert_sha256);
    println!("State dir: {}", cfg.general.state_dir.display());
    println!(
        "Type 'pair' (desktop) or 'pair mobile' to open a 60s pairing window, or 'quit' to exit."
    );
    println!("==============================================");

    if let Some(role) = start_pair_role {
        let (code, exp) = ctx.pairing.open_window_for(role);
        println!(
            ">>> PAIRING CODE (valid until {}): {code} <<<",
            exp.format("%H:%M:%S UTC")
        );
    }

    let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<Option<String>>();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        for res in stdin.lock().lines() {
            match res {
                Ok(l) => {
                    if line_tx.send(Some(l)).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = line_tx.send(None);
    });

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("Shutting down nexii-brain...");
                break;
            }
            line = line_rx.recv() => {
                match line {
                    Some(Some(cmd)) => {
                        match cmd.trim() {
                            "pair" | "pair desktop" => {
                                let (code, exp) = ctx.pairing.open_window_for(DeviceRole::Desktop);
                                println!(">>> DESKTOP PAIRING CODE (valid until {}): {code} <<<", exp.format("%H:%M:%S UTC"));
                            }
                            "pair mobile" => {
                                let (code, exp) = ctx.pairing.open_window_for(DeviceRole::Mobile);
                                println!(">>> MOBILE PAIRING CODE (valid until {}): {code} <<<", exp.format("%H:%M:%S UTC"));
                            }
                            "health" => {
                                let snap = ctx.snapshot();
                                println!("Ollama online: {} | Active tasks: {} | Pending reminders: {}", snap.ollama_online, snap.tasks.len(), snap.reminders.len());
                            }
                            "quit" | "exit" => break,
                            "" => {}
                            other => println!("Unknown server command '{other}'. Use: pair [mobile] | health | quit"),
                        }
                    }
                    Some(None) | None => {
                        // Non-interactive background mode (no stdin)
                        tokio::signal::ctrl_c().await?;
                        break;
                    }
                }
            }
        }
    }

    server.cancel.cancel();
    while server.tasks.join_next().await.is_some() {}
    Ok(())
}
