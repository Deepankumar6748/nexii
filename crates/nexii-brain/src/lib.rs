use anyhow::{Context, Result};
use async_trait::async_trait;
use core_types::{
    ApprovalCard, ApprovalChannel, ApprovalResult, ChatMessage, Clock, DeskSnapshot, DeviceRole,
    LlmProvider, NexiiConfig, RiskLevel, SystemClock, WorkState,
};
use futures_util::{SinkExt, StreamExt};
use llm::OllamaClient;
use memory_store::MemoryStore;
use policy::{PathSandbox, PolicyEngine, dpapi_protect, dpapi_unprotect};
use protocol::{
    BrainTlsIdentity, PairingManager, SeqTracker, WireEnvelope, WireKind, load_or_create_brain_tls,
    random_nonce_hex, server_tls_config, verify_hmac_hex,
};
use router::{AgentRouter, HistoryMutation, RouterEvent, ToolRegistry};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use voice::{LocalSttEngine, LocalTtsEngine, SttEngine, TtsEngine, strip_wake_phrase};
use work_engine::{GitObserver, WorkEvent, WorkScheduler, build_signed_lease};

pub struct BrainContext {
    pub cfg: NexiiConfig,
    pub store: MemoryStore,
    pub policy: Arc<PolicyEngine>,
    pub router: Arc<AgentRouter>,
    pub scheduler: Arc<WorkScheduler>,
    pub stt: Arc<dyn SttEngine>,
    pub tts: Arc<dyn TtsEngine>,
    pub pairing: Arc<PairingManager>,
    pub tls_identity: BrainTlsIdentity,
    pub clock: Arc<dyn Clock>,
    pub approval_waiters: Arc<Mutex<HashMap<String, (RiskLevel, oneshot::Sender<ApprovalResult>)>>>,
    pub broadcast_tx: broadcast::Sender<WireKind>,
    pub ollama_online: Arc<AtomicBool>,
    pub lease_version: AtomicU64,
    pub failed_auth_window: Mutex<HashMap<String, VecDeque<std::time::Instant>>>,
}

struct WsApprovalChannel {
    waiters: Arc<Mutex<HashMap<String, (RiskLevel, oneshot::Sender<ApprovalResult>)>>>,
    broadcast_tx: broadcast::Sender<WireKind>,
    timeout_secs: u64,
}

#[async_trait]
impl ApprovalChannel for WsApprovalChannel {
    async fn request(&self, card: ApprovalCard) -> ApprovalResult {
        let req_id = card.request_id.clone();
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.waiters.lock().expect("waiters mutex");
            guard.insert(req_id.clone(), (card.risk, tx));
        }
        let _ = self.broadcast_tx.send(WireKind::ApprovalRequested { card });

        match tokio::time::timeout(std::time::Duration::from_secs(self.timeout_secs), rx).await {
            Ok(Ok(res)) => res,
            _ => {
                let mut guard = self.waiters.lock().expect("waiters mutex");
                guard.remove(&req_id);
                ApprovalResult {
                    request_id: req_id,
                    approved: false,
                    channel: "timeout".into(),
                    typed_confirmation: None,
                }
            }
        }
    }
}

impl BrainContext {
    pub fn build(
        cfg: NexiiConfig,
        llm_override: Option<Arc<dyn LlmProvider>>,
        clock: Arc<dyn Clock>,
    ) -> Result<Arc<Self>> {
        Self::build_with_voice(cfg, llm_override, None, None, clock)
    }

    pub fn build_with_voice(
        cfg: NexiiConfig,
        llm_override: Option<Arc<dyn LlmProvider>>,
        stt_override: Option<Arc<dyn SttEngine>>,
        tts_override: Option<Arc<dyn TtsEngine>>,
        clock: Arc<dyn Clock>,
    ) -> Result<Arc<Self>> {
        let paths = cfg.brain_paths();
        paths.ensure_dirs()?;

        let store = MemoryStore::open(&paths.db_path)?;
        store.integrity_check()?;

        let sandbox = PathSandbox::new(&cfg.sandbox.github_root, &paths.workdir, &paths.root)?;
        let policy = Arc::new(PolicyEngine::new(
            sandbox.clone(),
            cfg.sandbox.approval_timeout_secs,
        ));

        let tls_identity = load_or_create_brain_tls(
            &paths.secrets_dir,
            &[],
            |raw| dpapi_protect(raw, Some(b"nexii-brain-tls")),
            |sealed| dpapi_unprotect(sealed, Some(b"nexii-brain-tls")),
        )?;

        let approval_waiters = Arc::new(Mutex::new(HashMap::new()));
        let (broadcast_tx, _) = broadcast::channel(128);

        let llm: Arc<dyn LlmProvider> = match llm_override {
            Some(l) => l,
            None => Arc::new(OllamaClient::new(cfg.ollama.clone())?),
        };
        let tools = Arc::new(ToolRegistry::new(
            store.clone(),
            sandbox,
            clock.clone(),
            cfg.work.timezone.clone(),
        ));
        let approval_channel: Arc<dyn ApprovalChannel> = Arc::new(WsApprovalChannel {
            waiters: approval_waiters.clone(),
            broadcast_tx: broadcast_tx.clone(),
            timeout_secs: cfg.sandbox.approval_timeout_secs,
        });
        let router = Arc::new(AgentRouter {
            policy: policy.clone(),
            tools,
            llm,
            approval_channel,
            max_iterations: cfg.ollama.max_tool_iterations,
            tool_timeout_secs: cfg.ollama.tool_timeout_secs,
            turn_deadline_secs: cfg.ollama.turn_deadline_secs,
        });
        let scheduler = Arc::new(WorkScheduler::new(store.clone(), clock.clone()));
        let stt: Arc<dyn SttEngine> =
            stt_override.unwrap_or_else(|| Arc::new(LocalSttEngine::new(paths.models_dir.clone())));
        let tts: Arc<dyn TtsEngine> =
            tts_override.unwrap_or_else(|| Arc::new(LocalTtsEngine::new(paths.models_dir.clone())));

        Ok(Arc::new(Self {
            cfg,
            store,
            policy,
            router,
            scheduler,
            stt,
            tts,
            pairing: Arc::new(PairingManager::default()),
            tls_identity,
            clock,
            approval_waiters,
            broadcast_tx,
            ollama_online: Arc::new(AtomicBool::new(false)),
            lease_version: AtomicU64::new(1),
            failed_auth_window: Mutex::new(HashMap::new()),
        }))
    }

    pub fn snapshot(&self) -> DeskSnapshot {
        let active_focus = self.store.active_focus().ok().flatten();
        let work_state = if active_focus.is_some() {
            WorkState::FocusSprint
        } else {
            WorkState::Idle
        };
        DeskSnapshot {
            work_state,
            active_focus,
            tasks: self.store.list_active_tasks(25).unwrap_or_default(),
            reminders: self.store.list_pending_reminders(25).unwrap_or_default(),
            projects: self.store.list_project_snapshots().unwrap_or_default(),
            pending_approvals: Vec::new(),
            brain_model: self.cfg.ollama.primary_model.clone(),
            ollama_online: self.ollama_online.load(Ordering::Relaxed),
            server_time: self.clock.now(),
        }
    }

    fn check_rate_limit(&self, peer_ip: &str) -> bool {
        let mut guard = self.failed_auth_window.lock().expect("rate limit mutex");
        let now = std::time::Instant::now();
        let q = guard.entry(peer_ip.to_string()).or_default();
        while q
            .front()
            .is_some_and(|t| now.duration_since(*t) > std::time::Duration::from_secs(60))
        {
            q.pop_front();
        }
        q.len() < self.cfg.server.max_failed_handshakes_per_min as usize
    }

    fn record_failed_auth(&self, peer_ip: &str) {
        let mut guard = self.failed_auth_window.lock().expect("rate limit mutex");
        guard
            .entry(peer_ip.to_string())
            .or_default()
            .push_back(std::time::Instant::now());
    }
}

pub struct RunningServer {
    pub local_addr: SocketAddr,
    pub cert_sha256: String,
    pub cancel: CancellationToken,
    pub tasks: JoinSet<()>,
}

pub async fn start_brain_server(ctx: Arc<BrainContext>) -> Result<RunningServer> {
    let tls_cfg = server_tls_config(&ctx.tls_identity)?;
    let acceptor = TlsAcceptor::from(tls_cfg);
    let listener = TcpListener::bind(&ctx.cfg.server.bind_addr)
        .await
        .with_context(|| format!("binding brain server to {}", ctx.cfg.server.bind_addr))?;
    let local_addr = listener.local_addr()?;
    let cert_sha256 = ctx.tls_identity.cert_sha256.clone();

    let cancel = CancellationToken::new();
    let mut tasks = JoinSet::new();

    // 1. Supervised WorkScheduler actor
    {
        let sched = ctx.scheduler.clone();
        let bcast = ctx.broadcast_tx.clone();
        let ctx_c = ctx.clone();
        let c = cancel.clone();
        tasks.spawn(async move {
            let (ev_tx, mut ev_rx) = mpsc::channel::<WorkEvent>(32);
            let sched_cancel = c.clone();
            let sched_task = tokio::spawn(async move {
                if let Err(e) = sched.run(ev_tx, sched_cancel).await {
                    error!("scheduler exited with error: {e}");
                }
            });

            loop {
                tokio::select! {
                    _ = c.cancelled() => break,
                    ev = ev_rx.recv() => {
                        match ev {
                            Some(WorkEvent::ReminderDue(rem)) => {
                                let _ = bcast.send(WireKind::ReminderFired { reminder: rem });
                                let _ = bcast.send(WireKind::StateUpdate { snapshot: ctx_c.snapshot() });
                            }
                            Some(WorkEvent::OverdueCoalesced(rems)) => {
                                let msg = format!(
                                    "You had {} overdue reminder(s) while offline: {}",
                                    rems.len(),
                                    rems.iter().map(|r| r.message.as_str()).collect::<Vec<_>>().join("; ")
                                );
                                let _ = bcast.send(WireKind::AssistantDelta { delta: msg, is_final: true });
                            }
                            Some(WorkEvent::FocusCheckIn(session)) => {
                                let msg = format!(
                                    "Focus sprint '{}' finished. Mark it done or extend by 15 minutes?",
                                    session.label
                                );
                                let _ = bcast.send(WireKind::FocusCheckIn { session, message: msg });
                                let _ = bcast.send(WireKind::StateUpdate { snapshot: ctx_c.snapshot() });
                            }
                            None => break,
                        }
                    }
                }
            }
            let _ = sched_task.await;
        });
    }

    // 2. Supervised Ollama health watchdog
    {
        let ctx_c = ctx.clone();
        let c = cancel.clone();
        tasks.spawn(async move {
            let client = OllamaClient::new(ctx_c.cfg.ollama.clone());
            if let Ok(cli) = client {
                loop {
                    let rep = cli.probe_compatibility().await;
                    ctx_c.ollama_online.store(rep.reachable, Ordering::Relaxed);
                    tokio::select! {
                        _ = c.cancelled() => break,
                        _ = tokio::time::sleep(std::time::Duration::from_secs(15)) => {}
                    }
                }
            }
        });
    }

    // 3. Supervised GitObserver & Memory Promoter
    {
        let ctx_c = ctx.clone();
        let c = cancel.clone();
        tasks.spawn(async move {
            let observer = GitObserver::new(
                ctx_c.cfg.sandbox.github_root.clone(),
                ctx_c.cfg.work.watched_repos.clone(),
                ctx_c.store.clone(),
                ctx_c.clock.clone(),
            );
            loop {
                match observer.scan_once().await {
                    Ok(snaps) => {
                        for snap in &snaps {
                            let aliases = vec![
                                snap.name.to_ascii_lowercase(),
                                snap.name.replace(['-', '_'], " "),
                            ];
                            let _ = ctx_c.store.upsert_entity(&snap.name, "project", &aliases);
                        }
                        if !snaps.is_empty() {
                            let _ = ctx_c.broadcast_tx.send(WireKind::StateUpdate {
                                snapshot: ctx_c.snapshot(),
                            });
                        }
                    }
                    Err(e) => warn!("git observer scan failed: {e}"),
                }
                let _ = ctx_c.store.promote_staged_facts(2, 0.90);
                tokio::select! {
                    _ = c.cancelled() => break,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                }
            }
        });
    }

    // 4. Supervised Sealed Backup Actor (VACUUM INTO + DPAPI, retains latest 5)
    {
        let ctx_c = ctx.clone();
        let c = cancel.clone();
        tasks.spawn(async move {
            let backups_dir = ctx_c.cfg.brain_paths().backups_dir;
            loop {
                let store = ctx_c.store.clone();
                let dir = backups_dir.clone();
                let now = ctx_c.clock.now();
                let res =
                    tokio::task::spawn_blocking(move || create_sealed_backup(&store, &dir, now))
                        .await;
                match res {
                    Ok(Ok(path)) => info!(backup = %path.display(), "verified sealed DB backup"),
                    Ok(Err(e)) => warn!("scheduled sealed backup failed: {e}"),
                    Err(e) => warn!("scheduled backup task panicked: {e}"),
                }
                tokio::select! {
                    _ = c.cancelled() => break,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(21_600)) => {}
                }
            }
        });
    }

    // 3. Supervised TLS WebSocket Accept Loop
    {
        let ctx_c = ctx.clone();
        let c = cancel.clone();
        tasks.spawn(async move {
            loop {
                tokio::select! {
                    _ = c.cancelled() => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((tcp, peer)) => {
                                let acc = acceptor.clone();
                                let ctx_conn = ctx_c.clone();
                                let conn_cancel = c.clone();
                                tokio::spawn(async move {
                                    if let Err(e) = handle_client_connection(tcp, peer, acc, ctx_conn, conn_cancel).await {
                                        warn!(peer = %peer, "connection closed: {e}");
                                    }
                                });
                            }
                            Err(e) => warn!("accept failed: {e}"),
                        }
                    }
                }
            }
        });
    }

    info!(addr = %local_addr, cert_sha256 = %cert_sha256, "nexii-brain listening");
    Ok(RunningServer {
        local_addr,
        cert_sha256,
        cancel,
        tasks,
    })
}

async fn handle_client_connection(
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    ctx: Arc<BrainContext>,
    server_cancel: CancellationToken,
) -> Result<()> {
    let peer_ip = peer.ip().to_string();
    if !ctx.check_rate_limit(&peer_ip) {
        return Err(anyhow::anyhow!("rate limit exceeded for {peer_ip}"));
    }

    let tls = acceptor.accept(tcp).await.context("TLS handshake")?;
    let ws = accept_async(tls).await.context("WebSocket handshake")?;
    let (mut ws_sink, mut ws_stream) = ws.split();

    let mut inbound_seq = SeqTracker::default();
    let mut outbound_seq = 1u64;
    let session_id = uuid::Uuid::new_v4().to_string();

    // First frame: PairHello OR AuthHello
    let first_raw = tokio::time::timeout(std::time::Duration::from_secs(10), ws_stream.next())
        .await
        .context("auth timeout")?
        .ok_or_else(|| anyhow::anyhow!("stream closed before auth"))??;

    let first_env: WireEnvelope = parse_ws_envelope(first_raw)?;
    first_env.validate_version()?;
    inbound_seq.check_and_advance(first_env.seq)?;

    let (device_key_hex, device_expires_at, device_role) = match first_env.body {
        WireKind::PairHello {
            device_name,
            client_nonce_hex,
        } => {
            if !ctx.pairing.is_open() {
                ctx.record_failed_auth(&peer_ip);
                let err_env = WireEnvelope::new(
                    &session_id,
                    outbound_seq,
                    None,
                    WireKind::Error {
                        code: "pairing_closed".into(),
                        message: "Pairing mode is not enabled on nexii-brain".into(),
                    },
                );
                let _ = ws_sink
                    .send(Message::Text(serde_json::to_string(&err_env)?.into()))
                    .await;
                return Err(anyhow::anyhow!("pairing rejected: window closed"));
            }

            let server_nonce_hex = random_nonce_hex();
            let challenge = WireEnvelope::new(
                &session_id,
                outbound_seq,
                None,
                WireKind::PairChallenge {
                    server_nonce_hex: server_nonce_hex.clone(),
                    brain_cert_sha256: ctx.tls_identity.cert_sha256.clone(),
                },
            );
            outbound_seq += 1;
            ws_sink
                .send(Message::Text(serde_json::to_string(&challenge)?.into()))
                .await?;

            let proof_msg =
                tokio::time::timeout(std::time::Duration::from_secs(30), ws_stream.next())
                    .await
                    .context("pairing proof timeout")?
                    .ok_or_else(|| anyhow::anyhow!("stream closed during pairing"))??;
            let proof_env = parse_ws_envelope(proof_msg)?;
            proof_env.validate_version()?;
            inbound_seq.check_and_advance(proof_env.seq)?;

            let WireKind::PairProof {
                device_name: p_name,
                client_nonce_hex: p_cn,
                server_nonce_hex: p_sn,
                proof_hex,
            } = proof_env.body
            else {
                return Err(anyhow::anyhow!("expected PairProof"));
            };
            if p_cn != client_nonce_hex || p_sn != server_nonce_hex {
                return Err(anyhow::anyhow!("pairing nonce mismatch"));
            }

            match ctx.pairing.verify_and_issue(
                if p_name.is_empty() {
                    &device_name
                } else {
                    &p_name
                },
                &p_cn,
                &p_sn,
                &ctx.tls_identity.cert_sha256,
                &proof_hex,
            ) {
                Ok(creds) => {
                    ctx.store.save_paired_device(
                        &creds.device_id,
                        &creds.device_name,
                        &creds.device_key_hex,
                        &creds.brain_cert_sha256,
                        creds.expires_at,
                        creds.role.as_str(),
                    )?;
                    let ok_env = WireEnvelope::new(
                        &session_id,
                        outbound_seq,
                        None,
                        WireKind::PairComplete {
                            device_id: creds.device_id,
                            device_key_hex: creds.device_key_hex,
                            brain_cert_sha256: creds.brain_cert_sha256,
                            expires_at: creds.expires_at,
                            role: creds.role,
                        },
                    );
                    ws_sink
                        .send(Message::Text(serde_json::to_string(&ok_env)?.into()))
                        .await?;
                    return Ok(());
                }
                Err(reason) => {
                    ctx.record_failed_auth(&peer_ip);
                    let err_env = WireEnvelope::new(
                        &session_id,
                        outbound_seq,
                        None,
                        WireKind::Error {
                            code: "pairing_failed".into(),
                            message: reason.clone(),
                        },
                    );
                    let _ = ws_sink
                        .send(Message::Text(serde_json::to_string(&err_env)?.into()))
                        .await;
                    return Err(anyhow::anyhow!("pairing failed: {reason}"));
                }
            }
        }
        WireKind::AuthHello {
            device_id,
            client_nonce_hex,
            auth_hmac_hex,
        } => {
            let Some((key_hex, expires_at, role_name)) = ctx.store.get_active_device(&device_id)?
            else {
                ctx.record_failed_auth(&peer_ip);
                let err_env = WireEnvelope::new(
                    &session_id,
                    outbound_seq,
                    None,
                    WireKind::Error {
                        code: "unauthorized".into(),
                        message: "Unknown or revoked device".into(),
                    },
                );
                let _ = ws_sink
                    .send(Message::Text(serde_json::to_string(&err_env)?.into()))
                    .await;
                return Err(anyhow::anyhow!("unauthorized device {device_id}"));
            };
            let msg = format!(
                "{device_id}|{client_nonce_hex}|{}",
                ctx.tls_identity.cert_sha256
            );
            if !verify_hmac_hex(&key_hex, &msg, &auth_hmac_hex) {
                ctx.record_failed_auth(&peer_ip);
                return Err(anyhow::anyhow!("HMAC verification failed for {device_id}"));
            }
            let Some(role) = DeviceRole::parse(&role_name) else {
                ctx.record_failed_auth(&peer_ip);
                return Err(anyhow::anyhow!("device has an invalid security role"));
            };
            (key_hex, expires_at, role)
        }
        _ => {
            ctx.record_failed_auth(&peer_ip);
            return Err(anyhow::anyhow!(
                "first message must be PairHello or AuthHello"
            ));
        }
    };

    // Send AuthReady + initial StateUpdate + initial signed LeaseSync
    let (out_tx, mut out_rx) = mpsc::channel::<(Option<String>, WireKind)>(128);
    let _ = out_tx
        .send((
            None,
            WireKind::AuthReady {
                server_version: format!("nexii-brain/{}", env!("CARGO_PKG_VERSION")),
                brain_model: ctx.cfg.ollama.primary_model.clone(),
                last_client_seq: inbound_seq.last_seq(),
            },
        ))
        .await;
    let _ = out_tx
        .send((
            None,
            WireKind::StateUpdate {
                snapshot: ctx.snapshot(),
            },
        ))
        .await;
    let ver = ctx.lease_version.fetch_add(1, Ordering::Relaxed);
    if let Ok(lease) = build_signed_lease(&ctx.store, ctx.clock.as_ref(), &device_key_hex, ver) {
        let _ = out_tx.send((None, WireKind::LeaseSync { lease })).await;
    }

    let mut bcast_rx = ctx.broadcast_tx.subscribe();
    let history: Arc<Mutex<Vec<ChatMessage>>> = Arc::new(Mutex::new(Vec::new()));
    let active_turns: Arc<Mutex<HashMap<String, CancellationToken>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut audio_buffers: HashMap<String, (u32, bool, Vec<i16>)> = HashMap::new();
    let remaining_secs = (device_expires_at - chrono::Utc::now())
        .num_seconds()
        .max(0) as u64;
    let device_expiry_deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(remaining_secs);

    loop {
        tokio::select! {
            _ = server_cancel.cancelled() => break,
            _ = tokio::time::sleep_until(device_expiry_deadline) => {
                info!(%peer_ip, "paired device session expired");
                let turns = active_turns
                    .lock()
                    .expect("turns mutex")
                    .values()
                    .cloned()
                    .collect::<Vec<_>>();
                for turn in turns {
                    turn.cancel();
                }
                break;
            }
            Some((turn_id, kind)) = out_rx.recv() => {
                let env = WireEnvelope::new(&session_id, outbound_seq, turn_id, kind);
                outbound_seq += 1;
                ws_sink.send(Message::Text(serde_json::to_string(&env)?.into())).await?;
            }
            bcast_res = bcast_rx.recv() => {
                match bcast_res {
                    Ok(bcast_kind) => {
                        let env = WireEnvelope::new(&session_id, outbound_seq, None, bcast_kind);
                        outbound_seq += 1;
                        ws_sink.send(Message::Text(serde_json::to_string(&env)?.into())).await?;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!(skipped, "broadcast channel lagged");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = ws_stream.next() => {
                let Some(msg_res) = incoming else { break };
                let msg = msg_res?;
                if msg.is_close() {
                    break;
                }
                if !msg.is_text() {
                    continue;
                }
                let env = match parse_ws_envelope(msg) {
                    Ok(e) => e,
                    Err(e) => {
                        let _ = out_tx.send((None, WireKind::Error { code: "bad_frame".into(), message: e.to_string() })).await;
                        continue;
                    }
                };
                if let Err(e) = env.validate_version() {
                    let _ = out_tx.send((None, WireKind::Error { code: "version_mismatch".into(), message: e.to_string() })).await;
                    break;
                }
                if let Err(e) = inbound_seq.check_and_advance(env.seq) {
                    let _ = out_tx.send((None, WireKind::Error { code: "replay_detected".into(), message: e.to_string() })).await;
                    continue;
                }

                match env.body {
                    WireKind::Ping => {
                        let _ = out_tx.send((None, WireKind::Pong)).await;
                    }
                    WireKind::RequestSnapshot => {
                        let _ = out_tx.send((None, WireKind::StateUpdate { snapshot: ctx.snapshot() })).await;
                        let v = ctx.lease_version.fetch_add(1, Ordering::Relaxed);
                        if let Ok(lease) = build_signed_lease(&ctx.store, ctx.clock.as_ref(), &device_key_hex, v) {
                            let _ = out_tx.send((None, WireKind::LeaseSync { lease })).await;
                        }
                    }
                    WireKind::AckReminder { reminder_id, snooze_mins } => {
                        if let Some(mins) = snooze_mins {
                            let _ = ctx.store.snooze_reminder(&reminder_id, mins, ctx.clock.now());
                        } else {
                            let _ = ctx.store.ack_reminder(&reminder_id);
                        }
                        ctx.scheduler.trigger_recompute();
                        let _ = out_tx.send((None, WireKind::StateUpdate { snapshot: ctx.snapshot() })).await;
                    }
                    WireKind::ApprovalDecision { result } => {
                        let blocked = {
                            let mut waiters = ctx.approval_waiters.lock().expect("waiters mutex");
                            let risk = waiters.get(&result.request_id).map(|(risk, _)| *risk);
                            if risk.is_some_and(|risk| {
                                result.approved && !mobile_can_approve(device_role, risk)
                            }) {
                                true
                            } else {
                                if let Some((_, tx)) = waiters.remove(&result.request_id) {
                                    let _ = tx.send(result);
                                }
                                false
                            }
                        };
                        if blocked {
                            let _ = out_tx.send((None, WireKind::Error {
                                code: "pc_confirmation_required".into(),
                                message: "Privileged and destructive approvals require the PC console".into(),
                            })).await;
                        }
                    }
                    WireKind::Cancel { turn_id } => {
                        let tok = active_turns.lock().expect("turns mutex").remove(&turn_id);
                        if let Some(t) = tok {
                            t.cancel();
                        }
                        let _ = out_tx.send((Some(turn_id.clone()), WireKind::TtsStop { turn_id: turn_id.clone() })).await;
                        let _ = out_tx.send((Some(turn_id.clone()), WireKind::CancelAck { turn_id })).await;
                    }
                    WireKind::AudioStart { turn_id, sample_rate, channels: _, ptt } => {
                        audio_buffers.insert(turn_id, (sample_rate.max(8_000), ptt, Vec::new()));
                    }
                    WireKind::AudioChunk { turn_id, seq_chunk: _, pcm16_b64 } => {
                        if let Some((_, _, buf)) = audio_buffers.get_mut(&turn_id) {
                            if let Ok(samples) = audio_io::b64_to_pcm16(&pcm16_b64) {
                                let remaining = 480_000usize.saturating_sub(buf.len());
                                buf.extend(samples.into_iter().take(remaining));
                            }
                        }
                    }
                    WireKind::AudioEnd { turn_id } => {
                        if let Some((sample_rate, ptt, pcm16)) = audio_buffers.remove(&turn_id) {
                            let turn_cancel = CancellationToken::new();
                            active_turns.lock().expect("turns mutex").insert(turn_id.clone(), turn_cancel.clone());
                            let ctx_v = ctx.clone();
                            let out_v = out_tx.clone();
                            let active_v = active_turns.clone();
                            let hist_v = history.clone();
                            let dev_v = device_key_hex.clone();

                            tokio::spawn(async move {
                                let peak = pcm16.iter().map(|s| s.saturating_abs()).max().unwrap_or(0);
                                if peak < 120 {
                                    active_v.lock().expect("turns mutex").remove(&turn_id);
                                    let _ = out_v.send((
                                        Some(turn_id),
                                        WireKind::AssistantDelta {
                                            delta: "Mic input was silent — check that your mic (e.g. WO Mic Device) is selected as the Windows Default Input device.".into(),
                                            is_final: true,
                                        },
                                    )).await;
                                    return;
                                }
                                let stt_t0 = std::time::Instant::now();
                                let transcript_res = ctx_v.stt.transcribe(&pcm16, sample_rate).await;
                                let stt_ms = stt_t0.elapsed().as_millis() as u64;
                                match transcript_res {
                                    Ok(raw) => {
                                        let trimmed = raw.trim().to_string();
                                        if trimmed.is_empty() {
                                            active_v.lock().expect("turns mutex").remove(&turn_id);
                                            let _ = out_v.send((Some(turn_id), WireKind::AssistantDelta { delta: "I didn't catch that.".into(), is_final: true })).await;
                                            return;
                                        }
                                        let user_text = if ptt {
                                            trimmed
                                        } else {
                                            let (woke, cmd) = strip_wake_phrase(&trimmed, &ctx_v.cfg.general.wake_phrase);
                                            if !woke || cmd.is_empty() {
                                                active_v.lock().expect("turns mutex").remove(&turn_id);
                                                return;
                                            }
                                            cmd
                                        };
                                        let _ = out_v.send((Some(turn_id.clone()), WireKind::Transcript { text: user_text.clone() })).await;
                                        execute_turn_and_stream(
                                            ctx_v,
                                            out_v,
                                            active_v,
                                            hist_v,
                                            dev_v,
                                            turn_id,
                                            "voice",
                                            user_text,
                                            false,
                                            true,
                                            Some(stt_ms),
                                            turn_cancel,
                                        )
                                        .await;
                                    }
                                    Err(e) => {
                                        active_v.lock().expect("turns mutex").remove(&turn_id);
                                        let _ = out_v.send((Some(turn_id), WireKind::Error { code: "stt_error".into(), message: e.to_string() })).await;
                                    }
                                }
                            });
                        }
                    }
                    WireKind::PlaybackAck { turn_id, played_ms, interrupted } => {
                        info!(%turn_id, played_ms, interrupted, "client playback reconciled");
                    }
                    WireKind::TextCommand { text, deep_think } => {
                        let turn_id = env.turn_id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
                        let turn_cancel = CancellationToken::new();
                        active_turns.lock().expect("turns mutex").insert(turn_id.clone(), turn_cancel.clone());

                        let ctx_turn = ctx.clone();
                        let out_turn = out_tx.clone();
                        let active_map = active_turns.clone();
                        let hist_arc = history.clone();
                        let dev_key = device_key_hex.clone();

                        tokio::spawn(async move {
                            execute_turn_and_stream(
                                ctx_turn,
                                out_turn,
                                active_map,
                                hist_arc,
                                dev_key,
                                turn_id,
                                "laptop_ui",
                                text,
                                deep_think,
                                false,
                                None,
                                turn_cancel,
                            )
                            .await;
                        });
                    }
                    other => {
                        let _ = out_tx.send((None, WireKind::Error {
                            code: "unsupported".into(),
                            message: format!("unexpected message '{}'", other.kind_name()),
                        })).await;
                    }
                }
            }
        }
    }

    Ok(())
}

fn parse_ws_envelope(msg: Message) -> Result<WireEnvelope> {
    match msg {
        Message::Text(txt) => Ok(serde_json::from_str(txt.as_str())?),
        _ => Err(anyhow::anyhow!("expected JSON text frame")),
    }
}

fn mobile_can_approve(role: DeviceRole, risk: RiskLevel) -> bool {
    role != DeviceRole::Mobile || risk == RiskLevel::StateMutating
}

#[cfg(test)]
mod device_scope_tests {
    use super::*;

    #[test]
    fn mobile_role_can_approve_only_state_mutations() {
        assert!(mobile_can_approve(
            DeviceRole::Mobile,
            RiskLevel::StateMutating
        ));
        assert!(!mobile_can_approve(
            DeviceRole::Mobile,
            RiskLevel::Privileged
        ));
        assert!(!mobile_can_approve(
            DeviceRole::Mobile,
            RiskLevel::Destructive
        ));
        assert!(mobile_can_approve(
            DeviceRole::Desktop,
            RiskLevel::Destructive
        ));
    }
}

pub fn new_system_clock() -> Arc<dyn Clock> {
    Arc::new(SystemClock)
}

/// Creates a `VACUUM INTO` snapshot, verifies SQLite integrity + audit hash chain,
/// seals it with Windows DPAPI, and retains the 5 most recent backups.
pub fn create_sealed_backup(
    store: &MemoryStore,
    backups_dir: &Path,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<PathBuf> {
    std::fs::create_dir_all(backups_dir)?;
    let stamp = now.format("%Y%m%d-%H%M%S");
    let raw_tmp = backups_dir.join(format!(".tmp-{stamp}-{}.sqlite3", uuid::Uuid::new_v4()));
    store.backup_vacuum_into(&raw_tmp)?;

    let verify_res = (|| -> Result<PathBuf> {
        let check = MemoryStore::open(&raw_tmp)?;
        check.integrity_check()?;
        if !check.verify_audit_chain()? {
            anyhow::bail!("audit hash chain failed verification on backup");
        }
        drop(check);
        let raw_bytes = std::fs::read(&raw_tmp)?;
        let sealed = dpapi_protect(&raw_bytes, Some(b"nexii-db-backup"))?;
        let final_path = backups_dir.join(format!("nexii-{stamp}.sqlite3.dpapi"));
        std::fs::write(&final_path, sealed)?;
        Ok(final_path)
    })();
    let _ = std::fs::remove_file(&raw_tmp);
    let final_path = verify_res?;

    // Prune older sealed backups beyond latest 5
    if let Ok(entries) = std::fs::read_dir(backups_dir) {
        let mut backups: Vec<(std::time::SystemTime, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("dpapi") {
                    let mt = e.metadata().ok()?.modified().ok()?;
                    Some((mt, p))
                } else {
                    None
                }
            })
            .collect();
        backups.sort_by(|a, b| b.0.cmp(&a.0));
        for (_, old) in backups.into_iter().skip(5) {
            let _ = std::fs::remove_file(old);
        }
    }

    Ok(final_path)
}

/// Unseals a DPAPI backup, verifies SQLite integrity + audit hash chain,
/// and restores it to `target_db_path`.
pub fn restore_sealed_backup(sealed_path: &Path, target_db_path: &Path) -> Result<MemoryStore> {
    let sealed = std::fs::read(sealed_path)
        .with_context(|| format!("reading sealed backup {}", sealed_path.display()))?;
    let raw_bytes = dpapi_unprotect(&sealed, Some(b"nexii-db-backup"))?;
    if let Some(parent) = target_db_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let staged = target_db_path.with_extension("restore.tmp");
    std::fs::write(&staged, &raw_bytes)?;

    let verify_res = (|| -> Result<()> {
        let check = MemoryStore::open(&staged)?;
        check.integrity_check()?;
        if !check.verify_audit_chain()? {
            anyhow::bail!("restored backup failed audit hash chain verification");
        }
        Ok(())
    })();
    if let Err(e) = verify_res {
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }

    // Remove stale WAL/SHM before atomic swap
    for suffix in ["sqlite3-wal", "sqlite3-shm"] {
        let _ = std::fs::remove_file(target_db_path.with_extension(suffix));
    }
    std::fs::rename(&staged, target_db_path)?;
    MemoryStore::open(target_db_path)
}

#[allow(clippy::too_many_arguments)]
async fn execute_turn_and_stream(
    ctx_turn: Arc<BrainContext>,
    out_turn: mpsc::Sender<(Option<String>, WireKind)>,
    active_map: Arc<Mutex<HashMap<String, CancellationToken>>>,
    hist_arc: Arc<Mutex<Vec<ChatMessage>>>,
    dev_key: String,
    tid: String,
    channel: &str,
    text: String,
    deep_think: bool,
    speak_tts: bool,
    stt_ms: Option<u64>,
    turn_cancel: CancellationToken,
) {
    let hist_snapshot = hist_arc.lock().expect("history mutex").clone();
    let (ev_tx, mut ev_rx) = mpsc::channel::<RouterEvent>(32);
    let out_stream = out_turn.clone();
    let tid_stream = tid.clone();
    let forward = tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                RouterEvent::Delta(d) => {
                    let _ = out_stream
                        .send((
                            Some(tid_stream.clone()),
                            WireKind::AssistantDelta {
                                delta: d,
                                is_final: false,
                            },
                        ))
                        .await;
                }
                RouterEvent::ToolExecuted { .. } => {}
                RouterEvent::Done(_) => {
                    let _ = out_stream
                        .send((
                            Some(tid_stream.clone()),
                            WireKind::AssistantDelta {
                                delta: String::new(),
                                is_final: true,
                            },
                        ))
                        .await;
                }
            }
        }
    });

    let router_t0 = std::time::Instant::now();
    let res = ctx_turn
        .router
        .handle_turn(
            &tid,
            channel,
            &text,
            deep_think,
            &hist_snapshot,
            turn_cancel.clone(),
            Some(ev_tx),
        )
        .await;
    let router_ms = router_t0.elapsed().as_millis() as u64;
    let _ = forward.await;

    match res {
        Ok(outcome) => {
            if !outcome.cancelled {
                let reply_text = outcome.reply.clone();
                {
                    let mut h = hist_arc.lock().expect("history mutex");
                    match outcome.history_mutation {
                        HistoryMutation::PopLastTurn => {
                            if matches!(h.last(), Some(m) if m.role == "assistant") {
                                h.pop();
                            }
                            if matches!(h.last(), Some(m) if m.role == "user") {
                                h.pop();
                            }
                        }
                        HistoryMutation::ClearAll => h.clear(),
                        HistoryMutation::None => {
                            h.push(ChatMessage {
                                role: "user".into(),
                                content: text,
                            });
                            h.push(ChatMessage {
                                role: "assistant".into(),
                                content: outcome.reply,
                            });
                            if h.len() > 16 {
                                let drain_n = h.len() - 16;
                                h.drain(..drain_n);
                            }
                        }
                    }
                }
                ctx_turn.scheduler.trigger_recompute();
                let _ = out_turn
                    .send((
                        None,
                        WireKind::StateUpdate {
                            snapshot: ctx_turn.snapshot(),
                        },
                    ))
                    .await;
                let v = ctx_turn.lease_version.fetch_add(1, Ordering::Relaxed);
                if let Ok(lease) =
                    build_signed_lease(&ctx_turn.store, ctx_turn.clock.as_ref(), &dev_key, v)
                {
                    let _ = out_turn.send((None, WireKind::LeaseSync { lease })).await;
                }

                let mut tts_ms: Option<u64> = None;
                if speak_tts && !reply_text.trim().is_empty() && !turn_cancel.is_cancelled() {
                    let tts_t0 = std::time::Instant::now();
                    let synth = ctx_turn.tts.synthesize(&reply_text).await;
                    tts_ms = Some(tts_t0.elapsed().as_millis() as u64);
                    match synth {
                        Ok((rate, pcm)) if !pcm.is_empty() => {
                            let chunks: Vec<&[i16]> = pcm.chunks(3200).collect();
                            let total = chunks.len();
                            for (idx, slice) in chunks.into_iter().enumerate() {
                                if turn_cancel.is_cancelled() {
                                    let _ = out_turn
                                        .send((
                                            Some(tid.clone()),
                                            WireKind::TtsStop {
                                                turn_id: tid.clone(),
                                            },
                                        ))
                                        .await;
                                    break;
                                }
                                let _ = out_turn
                                    .send((
                                        Some(tid.clone()),
                                        WireKind::TtsChunk {
                                            turn_id: tid.clone(),
                                            seq_chunk: idx as u32,
                                            sample_rate: rate,
                                            pcm16_b64: audio_io::pcm16_to_b64(slice),
                                            is_final: idx + 1 == total,
                                        },
                                    ))
                                    .await;
                            }
                        }
                        Ok(_) => {}
                        Err(e) => warn!("TTS synthesis failed: {e}"),
                    }
                }
                let total_ms = stt_ms.unwrap_or(0) + router_ms + tts_ms.unwrap_or(0);
                info!(
                    %tid,
                    stt_ms = ?stt_ms,
                    router_ms,
                    tts_ms = ?tts_ms,
                    total_ms,
                    used_tier1 = outcome.used_tier1,
                    "turn latency telemetry"
                );
                let _ = out_turn
                    .send((
                        Some(tid.clone()),
                        WireKind::TurnMetrics {
                            turn_id: tid.clone(),
                            stt_ms,
                            router_ms,
                            tts_ms,
                            total_ms,
                            used_tier1: outcome.used_tier1,
                        },
                    ))
                    .await;
            }
            active_map.lock().expect("turns mutex").remove(&tid);
        }
        Err(e) => {
            active_map.lock().expect("turns mutex").remove(&tid);
            let _ = out_turn
                .send((
                    Some(tid),
                    WireKind::Error {
                        code: "turn_error".into(),
                        message: e.to_string(),
                    },
                ))
                .await;
        }
    }
}
