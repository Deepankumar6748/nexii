use anyhow::Result;
use core_types::NexiiConfig;
use nexii_desk::web_ui::{DeskUiState, start_local_web_ui};
use nexii_desk::wol::send_wol_packet;
use nexii_desk::{
    DeskEvent, connect_authenticated, due_lease_reminders, format_approval_card, load_credentials,
    load_verified_lease, make_ui_approval, pair_with_brain, spawn_session_loop,
};
use protocol::WireKind;
use std::collections::HashSet;
use std::io::{BufRead, Write};
use std::sync::{Arc, Mutex};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .init();

    let cfg = NexiiConfig::load_or_default_state()?;
    let paths = cfg.desk_paths();
    let args: Vec<String> = std::env::args().collect();

    if args.get(1).map(String::as_str) == Some("wake") {
        let mac = args.get(2).ok_or_else(|| {
            anyhow::anyhow!("usage: nexii-desk wake <AA:BB:CC:DD:EE:FF> [broadcast:9]")
        })?;
        let target = args
            .get(3)
            .map(String::as_str)
            .unwrap_or("255.255.255.255:9");
        send_wol_packet(mac, target)?;
        println!("Sent Wake-on-LAN magic packet to {mac} via {target}.");
        return Ok(());
    }

    if args.get(1).map(String::as_str) == Some("pair") {
        let mut url = cfg.client.brain_ws_url.clone();
        let mut code = String::new();
        let mut name = "laptop".to_string();
        let mut i = 2;
        while i < args.len() {
            match args[i].as_str() {
                "--url" if i + 1 < args.len() => {
                    url = args[i + 1].clone();
                    i += 2;
                }
                "--code" if i + 1 < args.len() => {
                    code = args[i + 1].clone();
                    i += 2;
                }
                "--name" if i + 1 < args.len() => {
                    name = args[i + 1].clone();
                    i += 2;
                }
                _ => i += 1,
            }
        }
        if code.len() != 6 {
            anyhow::bail!(
                "usage: nexii-desk pair --url wss://... --code <6-digit> [--name laptop]"
            );
        }
        let creds = pair_with_brain(&url, &code, &name, &paths).await?;
        println!(
            "Paired '{}' (device_id={})! Pinned brain cert: {}",
            creds.device_name, creds.device_id, creds.brain_cert_sha256
        );
        return Ok(());
    }

    let url = args
        .iter()
        .position(|a| a == "--url")
        .and_then(|idx| args.get(idx + 1))
        .cloned()
        .unwrap_or(cfg.client.brain_ws_url.clone());

    let creds = load_credentials(&paths)?.ok_or_else(|| {
        anyhow::anyhow!(
            "No paired device credentials at {}. Run `nexii-desk pair --url {url} --code <6-digit>` first.",
            paths.device_creds_path.display()
        )
    })?;

    let ui_state = Arc::new(Mutex::new(DeskUiState {
        online: false,
        ..Default::default()
    }));
    let (web_tx, mut web_rx) = tokio::sync::mpsc::channel::<(Option<String>, WireKind)>(64);
    let web_addr = start_local_web_ui(cfg.client.local_ui_bind.clone(), ui_state.clone(), web_tx)
        .await
        .ok();

    if let Some(addr) = web_addr {
        println!("Local Web Console: http://{addr}");
    }
    println!(
        "Commands: type any message, or '/think <msg>', 'approve <id> [confirm]', 'deny <id>', 'cancel', 'quit'."
    );

    // Dedicated OS thread for stdin so Windows console ReadFile is never cancelled by tokio::select!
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

    let mut last_turn_id: Option<String> = None;
    let mut reconnect_attempt: u32 = 0;
    let mut should_exit = false;
    let mut stdin_active = true;
    let mut offline_fired_ids: HashSet<String> = HashSet::new();

    while !should_exit {
        let conn_res = tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                should_exit = true;
                None
            }
            res = connect_authenticated(&url, &creds) => Some(res),
            line = line_rx.recv(), if stdin_active => {
                match line {
                    Some(Some(raw)) if matches!(raw.trim(), "quit" | "exit") => {
                        should_exit = true;
                    }
                    Some(None) | None => {
                        stdin_active = false;
                    }
                    Some(Some(_)) => {
                        println!("[OFFLINE] Still connecting to nexii-brain...");
                        print!("nexii> ");
                        let _ = std::io::stdout().flush();
                    }
                }
                None
            }
            msg = web_rx.recv() => {
                if msg.is_some() {
                    let mut g = ui_state.lock().expect("ui mutex");
                    g.streaming_turn_id = None;
                    g.streaming_buf.clear();
                    g.push_alert("OFFLINE", "Brain offline; waiting to reconnect.".into());
                }
                None
            }
        };

        let Some(res) = conn_res else {
            if should_exit {
                break;
            }
            continue;
        };

        let (ws, ready) = match res {
            Ok(pair) => {
                reconnect_attempt = 0;
                pair
            }
            Err(e) => {
                let delay = reconnect_delay(reconnect_attempt);
                reconnect_attempt = reconnect_attempt.saturating_add(1);
                {
                    let mut g = ui_state.lock().expect("ui mutex");
                    g.online = false;
                    g.push_alert(
                        "OFFLINE",
                        format!("Connect failed ({e}); retrying in {}s.", delay.as_secs()),
                    );
                }
                println!(
                    "\n[OFFLINE] Could not reach nexii-brain ({e}). Retrying in {:.1}s...",
                    delay.as_secs_f32()
                );
                let sleep = tokio::time::sleep(delay);
                tokio::pin!(sleep);
                let mut lease_tick = tokio::time::interval(std::time::Duration::from_secs(1));
                loop {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {
                            should_exit = true;
                            break;
                        }
                        _ = &mut sleep => break,
                        _ = lease_tick.tick() => {
                            let now = chrono::Utc::now();
                            if let Ok(Some(lease)) = load_verified_lease(&paths, &creds.device_key_hex, now) {
                                for rem in due_lease_reminders(&lease, now, &mut offline_fired_ids) {
                                    println!("\n[OFFLINE LEASE REMINDER] {}", rem.message);
                                    ui_state.lock().expect("ui mutex").push_alert("REMINDER (LEASE)", rem.message);
                                }
                            }
                        }
                        line = line_rx.recv(), if stdin_active => {
                            match line {
                                Some(Some(raw)) if matches!(raw.trim(), "quit" | "exit") => {
                                    should_exit = true;
                                    break;
                                }
                                Some(None) | None => {
                                    stdin_active = false;
                                }
                                Some(Some(_)) => {}
                            }
                        }
                        msg = web_rx.recv() => {
                            if msg.is_some() {
                                let mut g = ui_state.lock().expect("ui mutex");
                                g.streaming_turn_id = None;
                                g.streaming_buf.clear();
                            }
                        }
                    }
                }
                continue;
            }
        };

        if let WireKind::AuthReady {
            server_version,
            brain_model,
            ..
        } = ready
        {
            println!("\nConnected to {server_version} (model: {brain_model}) via pinned TLS 1.3.");
        }

        let mut handle = spawn_session_loop(
            ws,
            paths.clone(),
            cfg.client.heartbeat_interval_secs,
            cfg.client.offline_timeout_secs,
        );
        {
            let mut g = ui_state.lock().expect("ui mutex");
            g.online = true;
            g.prune_expired_approvals(chrono::Utc::now());
        }
        print!("\nnexii> ");
        let _ = std::io::stdout().flush();

        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    should_exit = true;
                    break;
                }
                ev = handle.rx.recv() => {
                    match ev {
                        Some(DeskEvent::Server { turn_id, kind }) => match kind {
                            WireKind::StateUpdate { snapshot } => {
                                ui_state.lock().expect("ui mutex").snapshot = Some(snapshot);
                            }
                            WireKind::Transcript { text } => {
                                println!("\n[VOICE] {text}");
                                print!("nexii> ");
                                let _ = std::io::stdout().flush();
                                let mut g = ui_state.lock().expect("ui mutex");
                                g.push_chat("user", text, turn_id);
                            }
                            WireKind::TtsChunk {
                                turn_id: t_id,
                                seq_chunk: _,
                                sample_rate,
                                pcm16_b64,
                                is_final,
                            } => {
                                let mut g = ui_state.lock().expect("ui mutex");
                                if g.tts_queue.len() >= 128 {
                                    g.tts_queue.pop_front();
                                }
                                g.tts_queue.push_back(nexii_desk::web_ui::TtsChunkView {
                                    turn_id: t_id,
                                    sample_rate,
                                    pcm16_b64,
                                    is_final,
                                });
                            }
                            WireKind::TtsStop { turn_id: t_id } => {
                                let mut g = ui_state.lock().expect("ui mutex");
                                g.tts_queue.retain(|c| c.turn_id != t_id);
                                g.stopped_tts_turns.push(t_id);
                            }
                            WireKind::TurnMetrics {
                                stt_ms,
                                router_ms,
                                tts_ms,
                                total_ms,
                                used_tier1,
                                ..
                            } => {
                                let tier = if used_tier1 { "Tier-1" } else { "Tier-2" };
                                let mut parts = vec![format!("{tier} {router_ms}ms")];
                                if let Some(s) = stt_ms {
                                    parts.push(format!("STT {s}ms"));
                                }
                                if let Some(t) = tts_ms {
                                    parts.push(format!("TTS {t}ms"));
                                }
                                let summary = format!("{} (total {total_ms}ms)", parts.join(" · "));
                                ui_state.lock().expect("ui mutex").last_latency = Some(summary);
                            }
                            WireKind::AssistantDelta { delta, is_final } => {
                                {
                                    let mut g = ui_state.lock().expect("ui mutex");
                                    let matches_stream = match (&g.streaming_turn_id, &turn_id) {
                                        (Some(cur), Some(inc)) => cur == inc,
                                        (None, _) => true,
                                        (Some(_), None) => false,
                                    };
                                    if matches_stream {
                                        g.streaming_buf.push_str(&delta);
                                        if is_final {
                                            let full = std::mem::take(&mut g.streaming_buf);
                                            let tid = g.streaming_turn_id.take();
                                            if !full.is_empty() {
                                                g.push_chat("assistant", full, tid);
                                            }
                                        }
                                    } else if is_final && !delta.is_empty() {
                                        g.push_chat("assistant", delta.clone(), turn_id);
                                    }
                                }
                                print!("{delta}");
                                if is_final {
                                    println!();
                                    print!("nexii> ");
                                }
                                let _ = std::io::stdout().flush();
                            }
                            WireKind::ApprovalRequested { card } => {
                                println!("\n{}", format_approval_card(&card));
                                print!("nexii> ");
                                let _ = std::io::stdout().flush();
                                let mut g = ui_state.lock().expect("ui mutex");
                                g.push_alert("APPROVAL", card.rust_rendered_summary.clone());
                                g.pending_approvals.push(card);
                            }
                            WireKind::ReminderFired { reminder } => {
                                println!("\n[REMINDER DUE] {}", reminder.message);
                                print!("nexii> ");
                                let _ = std::io::stdout().flush();
                                ui_state.lock().expect("ui mutex").push_alert("REMINDER", reminder.message);
                            }
                            WireKind::FocusCheckIn { message, .. } => {
                                println!("\n[FOCUS CHECK-IN] {message}");
                                print!("nexii> ");
                                let _ = std::io::stdout().flush();
                                ui_state.lock().expect("ui mutex").push_alert("FOCUS", message);
                            }
                            WireKind::Error { code, message } => {
                                println!("\n[ERROR {code}] {message}");
                                print!("nexii> ");
                                let _ = std::io::stdout().flush();
                                ui_state.lock().expect("ui mutex").push_alert(&code, message);
                            }
                            _ => {}
                        }
                        Some(DeskEvent::BrainOffline) | None => {
                            {
                                let mut g = ui_state.lock().expect("ui mutex");
                                g.online = false;
                                g.streaming_turn_id = None;
                                g.streaming_buf.clear();
                                g.push_alert("OFFLINE", "Lost connection to nexii-brain; reconnecting...".into());
                            }
                            println!("\n[OFFLINE] Lost connection to nexii-brain. Reconnecting automatically...");
                            break;
                        }
                        Some(DeskEvent::Connected(_)) => {
                            ui_state.lock().expect("ui mutex").online = true;
                        }
                    }
                }
                msg = web_rx.recv() => {
                    match msg {
                        Some((tid, kind)) => {
                            if matches!(kind, WireKind::TextCommand { .. }) {
                                last_turn_id = tid.clone();
                            }
                            if handle.tx.send((tid, kind)).await.is_err() {
                                let mut g = ui_state.lock().expect("ui mutex");
                                g.online = false;
                                g.streaming_turn_id = None;
                                g.streaming_buf.clear();
                                g.push_alert("OFFLINE", "Brain offline; reconnecting...".into());
                                break;
                            }
                        }
                        None => {
                            should_exit = true;
                            break;
                        }
                    }
                }
                line = line_rx.recv(), if stdin_active => {
                    match line {
                        Some(Some(raw)) => {
                            let cmd = raw.trim();
                            if cmd.is_empty() {
                                print!("nexii> ");
                                let _ = std::io::stdout().flush();
                                continue;
                            }
                            if cmd == "quit" || cmd == "exit" {
                                should_exit = true;
                                break;
                            }
                            if cmd == "cancel" {
                                if let Some(tid) = last_turn_id.take() {
                                    let _ = handle.tx.send((Some(tid.clone()), WireKind::Cancel { turn_id: tid })).await;
                                }
                            } else if let Some(rest) = cmd.strip_prefix("approve ") {
                                let mut parts = rest.split_whitespace();
                                if let Some(req_id) = parts.next() {
                                    let confirm = parts.next().map(String::from);
                                    ui_state.lock().expect("ui mutex").pending_approvals.retain(|c| c.request_id != req_id);
                                    let res = make_ui_approval(req_id, true, confirm);
                                    let _ = handle.tx.send((None, WireKind::ApprovalDecision { result: res })).await;
                                }
                            } else if let Some(req_id) = cmd.strip_prefix("deny ") {
                                let rid = req_id.trim();
                                ui_state.lock().expect("ui mutex").pending_approvals.retain(|c| c.request_id != rid);
                                let res = make_ui_approval(rid, false, None);
                                let _ = handle.tx.send((None, WireKind::ApprovalDecision { result: res })).await;
                            } else {
                                let (deep_think, text) = if let Some(t) = cmd.strip_prefix("/think ") {
                                    (true, t.trim().to_string())
                                } else {
                                    (false, cmd.to_string())
                                };
                                let tid = uuid::Uuid::new_v4().to_string();
                                last_turn_id = Some(tid.clone());
                                {
                                    let mut g = ui_state.lock().expect("ui mutex");
                                    g.push_chat("user", text.clone(), Some(tid.clone()));
                                    g.streaming_turn_id = Some(tid.clone());
                                    g.streaming_buf.clear();
                                }
                                if handle.tx.send((Some(tid), WireKind::TextCommand { text, deep_think })).await.is_err() {
                                    ui_state.lock().expect("ui mutex").online = false;
                                    break;
                                }
                            }
                        }
                        Some(None) | None => {
                            // Stdin closed (e.g. non-interactive launcher): keep Web UI & reconnect loop alive until Ctrl+C
                            stdin_active = false;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn reconnect_delay(attempt: u32) -> std::time::Duration {
    let base_ms: u64 = 1_000u64.saturating_mul(1u64 << attempt.min(5)).min(30_000);
    let jitter_thousandths = (uuid::Uuid::new_v4().as_bytes()[0] as u64) * 300 / 255;
    let total_ms = (base_ms + base_ms * jitter_thousandths / 1_000).min(30_000);
    std::time::Duration::from_millis(total_ms)
}
