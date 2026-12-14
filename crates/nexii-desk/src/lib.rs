pub mod web_ui;
pub mod wol;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use core_types::{ApprovalCard, ApprovalResult, DeskPaths, Reminder, ReminderLease};
use futures_util::{SinkExt, StreamExt};
use policy::{dpapi_protect, dpapi_unprotect};
use protocol::{
    DeviceCredentials, PROTO_VERSION, SeqTracker, WireEnvelope, WireKind,
    client_tls_config_for_pairing, client_tls_config_pinned, compute_hmac_hex,
    compute_pairing_proof, random_nonce_hex, verify_hmac_hex,
};
use rustls::pki_types::ServerName;
use std::collections::HashSet;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{WebSocketStream, client_async};

pub type TlsWsStream = WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

const DEVICE_CREDS_MAGIC: &str = "NEXII-DPAPI-V1:";
const DEVICE_CREDS_ENTROPY: &[u8] = b"nexii-desk-device-creds-v1";

pub fn load_credentials(paths: &DeskPaths) -> Result<Option<DeviceCredentials>> {
    if !paths.device_creds_path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read(&paths.device_creds_path)?;
    let (creds, was_legacy) = decode_device_credentials(&raw)?;
    #[cfg(windows)]
    if was_legacy {
        save_credentials(paths, &creds)
            .context("securing existing device credentials with DPAPI")?;
    }
    #[cfg(not(windows))]
    let _ = was_legacy;
    Ok(Some(creds))
}

pub fn save_credentials(paths: &DeskPaths, creds: &DeviceCredentials) -> Result<()> {
    paths.ensure_dirs()?;
    let raw = serde_json::to_vec_pretty(creds)?;
    let sealed = dpapi_protect(&raw, Some(DEVICE_CREDS_ENTROPY))?;
    let encoded = format!("{DEVICE_CREDS_MAGIC}{}", hex::encode(sealed));
    std::fs::write(&paths.device_creds_path, encoded)?;
    Ok(())
}

fn decode_device_credentials(raw: &[u8]) -> Result<(DeviceCredentials, bool)> {
    let Some(encoded) = raw.strip_prefix(DEVICE_CREDS_MAGIC.as_bytes()) else {
        return Ok((serde_json::from_slice(raw)?, true));
    };
    let sealed = hex::decode(encoded).context("invalid protected device credentials encoding")?;
    let plaintext = dpapi_unprotect(&sealed, Some(DEVICE_CREDS_ENTROPY))
        .context("could not decrypt desk device credentials for this Windows account")?;
    Ok((serde_json::from_slice(&plaintext)?, false))
}

pub fn save_lease(paths: &DeskPaths, lease: &ReminderLease) -> Result<()> {
    paths.ensure_dirs()?;
    let lease_path = paths.root.join("lease.json");
    std::fs::write(lease_path, serde_json::to_string_pretty(lease)?)?;
    Ok(())
}

/// Loads the offline `lease.json` replica, verifies its HMAC signature, and enforces `valid_until`.
pub fn load_verified_lease(
    paths: &DeskPaths,
    device_key_hex: &str,
    now: DateTime<Utc>,
) -> Result<Option<ReminderLease>> {
    let lease_path = paths.root.join("lease.json");
    if !lease_path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(&lease_path)?;
    let lease: ReminderLease = serde_json::from_str(&raw)?;
    let body = serde_json::to_string(&(
        &lease.version,
        &lease.issued_at,
        &lease.valid_until,
        &lease.reminders,
        &lease.active_focus,
    ))?;
    if !verify_hmac_hex(device_key_hex, &body, &lease.signature_hex) {
        return Ok(None);
    }
    if now > lease.valid_until {
        return Ok(None);
    }
    Ok(Some(lease))
}

/// Returns due reminders from a verified lease that have not yet been fired offline.
pub fn due_lease_reminders(
    lease: &ReminderLease,
    now: DateTime<Utc>,
    already_fired: &mut HashSet<String>,
) -> Vec<Reminder> {
    if now > lease.valid_until {
        return Vec::new();
    }
    lease
        .reminders
        .iter()
        .filter(|r| r.trigger_at <= now && already_fired.insert(r.id.clone()))
        .cloned()
        .collect()
}

#[cfg(test)]
mod device_credential_tests {
    use super::*;

    fn sample_creds() -> DeviceCredentials {
        DeviceCredentials {
            device_id: "device-1".into(),
            device_name: "desk".into(),
            device_key_hex: "a1".repeat(32),
            brain_cert_sha256: "b2".repeat(32),
            paired_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::days(90),
            role: core_types::DeviceRole::Desktop,
        }
    }

    #[test]
    fn protected_device_credentials_round_trip() {
        let creds = sample_creds();
        let plaintext = serde_json::to_vec(&creds).unwrap();
        let protected = dpapi_protect(&plaintext, Some(DEVICE_CREDS_ENTROPY)).unwrap();
        let encoded = format!("{DEVICE_CREDS_MAGIC}{}", hex::encode(protected));

        let (decoded, legacy) = decode_device_credentials(encoded.as_bytes()).unwrap();
        assert!(!legacy);
        assert_eq!(decoded.device_id, creds.device_id);
        assert_eq!(decoded.device_key_hex, creds.device_key_hex);
    }

    #[test]
    fn legacy_plaintext_device_credentials_remain_readable_for_migration() {
        let creds = sample_creds();
        let plaintext = serde_json::to_vec(&creds).unwrap();

        let (decoded, legacy) = decode_device_credentials(&plaintext).unwrap();
        assert!(legacy);
        assert_eq!(decoded.device_id, creds.device_id);
        assert_eq!(decoded.device_key_hex, creds.device_key_hex);
    }
}

fn parse_ws_host_port(ws_url: &str) -> Result<(String, u16)> {
    let rest = ws_url
        .strip_prefix("wss://")
        .ok_or_else(|| anyhow::anyhow!("only wss:// URLs are permitted (got {ws_url})"))?;
    let host_port = rest.split('/').next().unwrap_or(rest);
    if let Some((host, port_s)) = host_port.rsplit_once(':') {
        Ok((host.to_string(), port_s.parse()?))
    } else {
        Ok((host_port.to_string(), 11440))
    }
}

/// Pairs with `nexii-brain` using the 6-digit one-time code, verifies the proof,
/// pins the brain certificate SHA-256, and stores `DeviceCredentials` in `%LOCALAPPDATA%\nexii-desk`.
pub async fn pair_with_brain(
    ws_url: &str,
    code: &str,
    device_name: &str,
    paths: &DeskPaths,
) -> Result<DeviceCredentials> {
    let (host, port) = parse_ws_host_port(ws_url)?;
    let (tls_cfg, observed_pin) = client_tls_config_for_pairing()?;
    let connector = TlsConnector::from(tls_cfg);
    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .with_context(|| format!("connecting to {host}:{port}"))?;
    let server_name = ServerName::try_from(host.clone())
        .unwrap_or_else(|_| ServerName::try_from("localhost").unwrap());
    let tls_stream = connector.connect(server_name, tcp).await?;
    let cert_sha256 = observed_pin
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| anyhow::anyhow!("server did not present certificate"))?;

    let (mut ws, _) = client_async(ws_url, tls_stream).await?;
    let session = uuid::Uuid::new_v4().to_string();
    let client_nonce = random_nonce_hex();

    let hello = WireEnvelope::new(
        &session,
        1,
        None,
        WireKind::PairHello {
            device_name: device_name.to_string(),
            client_nonce_hex: client_nonce.clone(),
        },
    );
    ws.send(Message::Text(serde_json::to_string(&hello)?.into()))
        .await?;

    let ch_msg = ws
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("connection closed during pairing"))??;
    let ch_env: WireEnvelope = serde_json::from_str(ch_msg.to_text()?)?;
    ch_env.validate_version()?;

    let (server_nonce_hex, brain_fp) = match ch_env.body {
        WireKind::PairChallenge {
            server_nonce_hex,
            brain_cert_sha256,
        } => (server_nonce_hex, brain_cert_sha256),
        WireKind::Error { message, .. } => {
            return Err(anyhow::anyhow!("pairing rejected: {message}"));
        }
        _ => return Err(anyhow::anyhow!("unexpected pairing response")),
    };

    if brain_fp != cert_sha256 {
        return Err(anyhow::anyhow!("TLS cert pin mismatch during pairing"));
    }

    let proof_hex =
        compute_pairing_proof(code.trim(), &client_nonce, &server_nonce_hex, &cert_sha256);
    let proof_env = WireEnvelope::new(
        &session,
        2,
        None,
        WireKind::PairProof {
            device_name: device_name.to_string(),
            client_nonce_hex: client_nonce,
            server_nonce_hex,
            proof_hex,
        },
    );
    ws.send(Message::Text(serde_json::to_string(&proof_env)?.into()))
        .await?;

    let done_msg = ws
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("connection closed waiting for PairComplete"))??;
    let done_env: WireEnvelope = serde_json::from_str(done_msg.to_text()?)?;
    match done_env.body {
        WireKind::PairComplete {
            device_id,
            device_key_hex,
            brain_cert_sha256,
            expires_at,
            role,
        } => {
            let creds = DeviceCredentials {
                device_id,
                device_name: device_name.to_string(),
                device_key_hex,
                brain_cert_sha256,
                paired_at: chrono::Utc::now(),
                expires_at,
                role,
            };
            save_credentials(paths, &creds)?;
            Ok(creds)
        }
        WireKind::Error { message, .. } => Err(anyhow::anyhow!("pairing failed: {message}")),
        _ => Err(anyhow::anyhow!("unexpected message after PairProof")),
    }
}

/// Connects to `nexii-brain` using strict pinned TLS 1.3 and authenticates via device HMAC.
pub async fn connect_authenticated(
    ws_url: &str,
    creds: &DeviceCredentials,
) -> Result<(TlsWsStream, WireKind)> {
    let (host, port) = parse_ws_host_port(ws_url)?;
    let tls_cfg = client_tls_config_pinned(&creds.brain_cert_sha256)?;
    let connector = TlsConnector::from(tls_cfg);
    let tcp = TcpStream::connect((host.as_str(), port)).await?;
    let server_name = ServerName::try_from(host.clone())
        .unwrap_or_else(|_| ServerName::try_from("localhost").unwrap());
    let tls_stream = connector.connect(server_name, tcp).await?;
    let (mut ws, _) = client_async(ws_url, tls_stream).await?;

    let nonce = random_nonce_hex();
    let msg = format!("{}|{}|{}", creds.device_id, nonce, creds.brain_cert_sha256);
    let auth_hmac_hex = compute_hmac_hex(&creds.device_key_hex, &msg)?;
    let env = WireEnvelope::new(
        "auth",
        1,
        None,
        WireKind::AuthHello {
            device_id: creds.device_id.clone(),
            client_nonce_hex: nonce,
            auth_hmac_hex,
        },
    );
    ws.send(Message::Text(serde_json::to_string(&env)?.into()))
        .await?;

    let ready_raw = ws
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("closed before AuthReady"))??;
    let ready_env: WireEnvelope = serde_json::from_str(ready_raw.to_text()?)?;
    ready_env.validate_version()?;
    match &ready_env.body {
        WireKind::AuthReady { .. } => Ok((ws, ready_env.body)),
        WireKind::Error { message, .. } => Err(anyhow::anyhow!("auth failed: {message}")),
        _ => Err(anyhow::anyhow!(
            "expected AuthReady (proto v{PROTO_VERSION})"
        )),
    }
}

pub struct DeskSessionHandle {
    pub tx: mpsc::Sender<(Option<String>, WireKind)>,
    pub rx: mpsc::Receiver<DeskEvent>,
}

#[derive(Debug, Clone)]
pub enum DeskEvent {
    Connected(String),
    BrainOffline,
    Server {
        turn_id: Option<String>,
        kind: WireKind,
    },
}

pub fn spawn_session_loop(
    ws: TlsWsStream,
    paths: DeskPaths,
    heartbeat_secs: u64,
    offline_timeout_secs: u64,
) -> DeskSessionHandle {
    let (out_tx, mut out_rx) = mpsc::channel::<(Option<String>, WireKind)>(64);
    let (ev_tx, ev_rx) = mpsc::channel::<DeskEvent>(128);

    tokio::spawn(async move {
        let (mut ws_sink, mut ws_stream) = ws.split();
        let mut seq = 2u64;
        let mut inbound_seq = SeqTracker::default();
        let session = uuid::Uuid::new_v4().to_string();
        let mut hb = tokio::time::interval(std::time::Duration::from_secs(heartbeat_secs.max(1)));
        let mut last_pong = tokio::time::Instant::now();
        let _ = ev_tx
            .send(DeskEvent::Connected("authenticated".into()))
            .await;

        loop {
            tokio::select! {
                _ = hb.tick() => {
                    if last_pong.elapsed() > std::time::Duration::from_secs(offline_timeout_secs) {
                        let _ = ev_tx.send(DeskEvent::BrainOffline).await;
                        break;
                    }
                    let ping = WireEnvelope::new(&session, seq, None, WireKind::Ping);
                    seq += 1;
                    if let Ok(raw) = serde_json::to_string(&ping) {
                        if ws_sink.send(Message::Text(raw.into())).await.is_err() {
                            let _ = ev_tx.send(DeskEvent::BrainOffline).await;
                            break;
                        }
                    }
                }
                Some((turn_id, kind)) = out_rx.recv() => {
                    let env = WireEnvelope::new(&session, seq, turn_id, kind);
                    seq += 1;
                    if let Ok(raw) = serde_json::to_string(&env) {
                        if ws_sink.send(Message::Text(raw.into())).await.is_err() {
                            let _ = ev_tx.send(DeskEvent::BrainOffline).await;
                            break;
                        }
                    }
                }
                msg = ws_stream.next() => {
                    match msg {
                        Some(Ok(Message::Text(txt))) => {
                            last_pong = tokio::time::Instant::now();
                            if let Ok(env) = serde_json::from_str::<WireEnvelope>(txt.as_str()) {
                                if env.validate_version().is_ok() && inbound_seq.check_and_advance(env.seq).is_ok() {
                                    if let WireKind::LeaseSync { ref lease } = env.body {
                                        let _ = save_lease(&paths, lease);
                                    }
                                    if !matches!(env.body, WireKind::Pong) {
                                        let _ = ev_tx
                                            .send(DeskEvent::Server {
                                                turn_id: env.turn_id,
                                                kind: env.body,
                                            })
                                            .await;
                                    }
                                }
                            }
                        }
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                            let _ = ev_tx.send(DeskEvent::BrainOffline).await;
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    DeskSessionHandle {
        tx: out_tx,
        rx: ev_rx,
    }
}

pub fn format_approval_card(card: &ApprovalCard) -> String {
    let mut lines = vec![
        "================ APPROVAL REQUIRED ================".to_string(),
        format!("Request ID : {}", card.request_id),
        format!("Capability : {} ({:?})", card.capability, card.risk),
        format!("Action     : {}", card.rust_rendered_summary),
        format!("Target     : {}", card.target_display),
    ];
    if card.tainted {
        lines.push(format!("TAINTED    : {}", card.taint_sources.join(", ")));
    }
    if card.requires_typed_confirm {
        lines.push(format!(
            "Command    : approve {} confirm   |   deny {}",
            card.request_id, card.request_id
        ));
    } else {
        lines.push(format!(
            "Command    : approve {}   |   deny {}",
            card.request_id, card.request_id
        ));
    }
    lines.push("===================================================".to_string());
    lines.join("\n")
}

pub fn make_ui_approval(
    request_id: &str,
    approved: bool,
    typed_confirm: Option<String>,
) -> ApprovalResult {
    ApprovalResult {
        request_id: request_id.to_string(),
        approved,
        channel: "laptop_ui".into(),
        typed_confirmation: typed_confirm,
    }
}
