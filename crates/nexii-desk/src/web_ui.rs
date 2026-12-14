use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use core_types::{ApprovalCard, DeskSnapshot};
use protocol::WireKind;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

use crate::make_ui_approval;

#[derive(Debug, Clone, Serialize)]
pub struct ChatEntry {
    pub role: String,
    pub text: String,
    pub turn_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertEntry {
    pub kind: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TtsChunkView {
    pub turn_id: String,
    pub sample_rate: u32,
    pub pcm16_b64: String,
    pub is_final: bool,
}

#[derive(Default)]
pub struct DeskUiState {
    pub online: bool,
    pub snapshot: Option<DeskSnapshot>,
    pub pending_approvals: Vec<ApprovalCard>,
    pub chat: VecDeque<ChatEntry>,
    pub alerts: VecDeque<AlertEntry>,
    pub streaming_turn_id: Option<String>,
    pub streaming_buf: String,
    pub tts_queue: VecDeque<TtsChunkView>,
    pub stopped_tts_turns: Vec<String>,
    pub last_latency: Option<String>,
}

impl DeskUiState {
    pub fn push_chat(&mut self, role: &str, text: String, turn_id: Option<String>) {
        if self.chat.len() >= 60 {
            self.chat.pop_front();
        }
        self.chat.push_back(ChatEntry {
            role: role.to_string(),
            text,
            turn_id,
        });
    }

    pub fn push_alert(&mut self, kind: &str, message: String) {
        if self.alerts.len() >= 20 {
            self.alerts.pop_front();
        }
        self.alerts.push_back(AlertEntry {
            kind: kind.to_string(),
            message,
        });
    }

    pub fn prune_expired_approvals(&mut self, now: chrono::DateTime<chrono::Utc>) -> usize {
        let before = self.pending_approvals.len();
        self.pending_approvals.retain(|c| c.expires_at > now);
        before - self.pending_approvals.len()
    }
}

#[derive(Clone)]
pub struct WebAppState {
    pub ui: Arc<Mutex<DeskUiState>>,
    pub ws_tx: mpsc::Sender<(Option<String>, WireKind)>,
}

#[derive(Serialize)]
struct StateView {
    online: bool,
    snapshot: Option<DeskSnapshot>,
    pending_approvals: Vec<ApprovalCard>,
    chat: Vec<ChatEntry>,
    alerts: Vec<AlertEntry>,
    streaming_text: String,
    last_latency: Option<String>,
}

#[derive(Deserialize)]
struct SendReq {
    text: String,
    #[serde(default)]
    deep_think: bool,
}

#[derive(Deserialize)]
struct ApproveReq {
    request_id: String,
    approved: bool,
    typed_confirm: Option<String>,
}

#[derive(Deserialize)]
struct CancelReq {
    turn_id: Option<String>,
}

#[derive(Deserialize)]
struct VoicePcmReq {
    sample_rate: u32,
    pcm16_b64: String,
    #[serde(default = "default_true")]
    ptt: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct PlaybackAckReq {
    turn_id: String,
    played_ms: u64,
    interrupted: bool,
}

#[derive(Serialize)]
struct TtsPollResp {
    chunks: Vec<TtsChunkView>,
    stopped_turns: Vec<String>,
}

pub async fn start_local_web_ui(
    bind_addr: String,
    ui: Arc<Mutex<DeskUiState>>,
    ws_tx: mpsc::Sender<(Option<String>, WireKind)>,
) -> anyhow::Result<std::net::SocketAddr> {
    let requested_addr: std::net::SocketAddr = bind_addr
        .parse()
        .map_err(|err| anyhow::anyhow!("invalid local Web UI bind address '{bind_addr}': {err}"))?;
    anyhow::ensure!(
        requested_addr.ip().is_loopback(),
        "the unauthenticated Web UI must bind to a loopback address; expose it through a private authenticated proxy"
    );

    let app_state = WebAppState { ui, ws_tx };
    let app = Router::new()
        .route("/", get(index_html))
        .route("/manifest.webmanifest", get(manifest))
        .route("/service-worker.js", get(service_worker))
        .route("/icon.svg", get(app_icon))
        .route("/api/state", get(get_state))
        .route("/api/send", post(post_send))
        .route("/api/approve", post(post_approve))
        .route("/api/cancel", post(post_cancel))
        .route("/api/voice/pcm", post(post_voice_pcm))
        .route("/api/voice/tts", get(get_voice_tts))
        .route("/api/voice/ack", post(post_voice_ack))
        .with_state(app_state);

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(addr)
}

async fn index_html() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn manifest() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "name": "Nexii Assistant",
        "short_name": "Nexii",
        "description": "Phone interface for the Nexii PC assistant",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "orientation": "portrait",
        "background_color": "#0d1117",
        "theme_color": "#0d1117",
        "icons": [{ "src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any maskable" }]
    }))
}

async fn service_worker() -> Response {
    Response::builder()
        .header(CONTENT_TYPE, "application/javascript; charset=utf-8")
        .body(axum::body::Body::from(SERVICE_WORKER_JS))
        .expect("static service worker response")
}

async fn app_icon() -> Response {
    Response::builder()
        .header(CONTENT_TYPE, "image/svg+xml; charset=utf-8")
        .body(axum::body::Body::from(APP_ICON_SVG))
        .expect("static app icon response")
}

const APP_ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 192 192"><rect width="192" height="192" rx="42" fill="#0d1117"/><path d="M47 143V49h22l54 59V49h22v94h-21L69 82v61z" fill="#58a6ff"/><circle cx="148" cy="145" r="11" fill="#3fb950"/></svg>"##;

const SERVICE_WORKER_JS: &str = r#"const CACHE='nexii-shell-v1';
self.addEventListener('install',event=>event.waitUntil(caches.open(CACHE).then(cache=>cache.add('/')).then(()=>self.skipWaiting())));
self.addEventListener('activate',event=>event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(key=>key.startsWith('nexii-shell-')&&key!==CACHE).map(key=>caches.delete(key)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',event=>{const req=event.request;const url=new URL(req.url);if(req.method!=='GET'||url.origin!==self.location.origin||url.pathname.startsWith('/api/'))return;event.respondWith(fetch(req).then(response=>{if(req.mode==='navigate'||url.pathname==='/'){const copy=response.clone();caches.open(CACHE).then(cache=>cache.put('/',copy));}return response;}).catch(()=>caches.match('/').then(response=>response||Response.error())));});"#;

async fn get_state(State(st): State<WebAppState>) -> Json<StateView> {
    let mut guard = st.ui.lock().expect("ui state mutex");
    guard.prune_expired_approvals(chrono::Utc::now());
    Json(StateView {
        online: guard.online,
        snapshot: guard.snapshot.clone(),
        pending_approvals: guard.pending_approvals.clone(),
        chat: guard.chat.iter().cloned().collect(),
        alerts: guard.alerts.iter().cloned().collect(),
        streaming_text: guard.streaming_buf.clone(),
        last_latency: guard.last_latency.clone(),
    })
}

async fn post_send(
    State(st): State<WebAppState>,
    Json(req): Json<SendReq>,
) -> Json<serde_json::Value> {
    let raw_text = req.text.trim().to_string();
    if raw_text.is_empty() {
        return Json(serde_json::json!({ "ok": false }));
    }
    let (deep_think, text) = if let Some(rest) = raw_text.strip_prefix("/think ") {
        (true, rest.trim().to_string())
    } else {
        (req.deep_think, raw_text)
    };
    if text.is_empty() {
        return Json(serde_json::json!({ "ok": false }));
    }
    let tid = uuid::Uuid::new_v4().to_string();
    {
        let mut guard = st.ui.lock().expect("ui state mutex");
        if !guard.online {
            guard.push_alert("OFFLINE", "Brain offline; waiting to reconnect.".into());
            return Json(serde_json::json!({ "ok": false, "error": "offline" }));
        }
        guard.push_chat("user", text.clone(), Some(tid.clone()));
        guard.streaming_turn_id = Some(tid.clone());
        guard.streaming_buf.clear();
    }
    let ok = st
        .ws_tx
        .send((
            Some(tid.clone()),
            WireKind::TextCommand { text, deep_think },
        ))
        .await
        .is_ok();
    Json(serde_json::json!({ "ok": ok, "turn_id": tid }))
}

async fn post_approve(
    State(st): State<WebAppState>,
    Json(req): Json<ApproveReq>,
) -> impl IntoResponse {
    let validation = {
        let mut guard = st.ui.lock().expect("ui state mutex");
        guard.prune_expired_approvals(chrono::Utc::now());
        let Some(card) = guard
            .pending_approvals
            .iter()
            .find(|c| c.request_id == req.request_id)
        else {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "ok": false, "error": "approval expired or not found" })),
            )
                .into_response();
        };
        if req.approved && card.risk != core_types::RiskLevel::StateMutating {
            Err(())
        } else {
            // Consume under the same lock as validation so an approval cannot be replayed
            // by concurrent requests or after its expiry.
            guard
                .pending_approvals
                .retain(|c| c.request_id != req.request_id);
            Ok(())
        }
    };
    if validation.is_err() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "privileged and destructive approvals require the PC console" })),
        )
            .into_response();
    }
    let res = make_ui_approval(&req.request_id, req.approved, req.typed_confirm);
    let ok = st
        .ws_tx
        .send((None, WireKind::ApprovalDecision { result: res }))
        .await
        .is_ok();
    (StatusCode::OK, Json(serde_json::json!({ "ok": ok }))).into_response()
}

async fn post_cancel(
    State(st): State<WebAppState>,
    Json(req): Json<CancelReq>,
) -> Json<serde_json::Value> {
    let tid = req.turn_id.or_else(|| {
        st.ui
            .lock()
            .expect("ui state mutex")
            .streaming_turn_id
            .clone()
    });
    if let Some(id) = tid {
        let _ = st
            .ws_tx
            .send((Some(id.clone()), WireKind::Cancel { turn_id: id }))
            .await;
    }
    Json(serde_json::json!({ "ok": true }))
}

async fn post_voice_pcm(
    State(st): State<WebAppState>,
    Json(req): Json<VoicePcmReq>,
) -> Json<serde_json::Value> {
    {
        let mut guard = st.ui.lock().expect("ui state mutex");
        if !guard.online {
            guard.push_alert("OFFLINE", "Brain offline; waiting to reconnect.".into());
            return Json(serde_json::json!({ "ok": false, "error": "offline" }));
        }
    }
    let samples = match audio_io::b64_to_pcm16(&req.pcm16_b64) {
        Ok(s) if !s.is_empty() => s,
        _ => return Json(serde_json::json!({ "ok": false, "error": "empty audio" })),
    };
    let tid = uuid::Uuid::new_v4().to_string();
    {
        let mut guard = st.ui.lock().expect("ui state mutex");
        guard.streaming_turn_id = Some(tid.clone());
        guard.streaming_buf.clear();
    }
    let _ = st
        .ws_tx
        .send((
            Some(tid.clone()),
            WireKind::AudioStart {
                turn_id: tid.clone(),
                sample_rate: req.sample_rate.max(8_000),
                channels: 1,
                ptt: req.ptt,
            },
        ))
        .await;
    for (idx, chunk) in samples.chunks(3200).enumerate() {
        let _ = st
            .ws_tx
            .send((
                Some(tid.clone()),
                WireKind::AudioChunk {
                    turn_id: tid.clone(),
                    seq_chunk: idx as u32,
                    pcm16_b64: audio_io::pcm16_to_b64(chunk),
                },
            ))
            .await;
    }
    let ok = st
        .ws_tx
        .send((
            Some(tid.clone()),
            WireKind::AudioEnd {
                turn_id: tid.clone(),
            },
        ))
        .await
        .is_ok();
    Json(serde_json::json!({ "ok": ok, "turn_id": tid }))
}

async fn get_voice_tts(State(st): State<WebAppState>) -> Json<TtsPollResp> {
    let mut guard = st.ui.lock().expect("ui state mutex");
    let chunks = guard.tts_queue.drain(..).collect();
    let stopped_turns = std::mem::take(&mut guard.stopped_tts_turns);
    Json(TtsPollResp {
        chunks,
        stopped_turns,
    })
}

async fn post_voice_ack(
    State(st): State<WebAppState>,
    Json(req): Json<PlaybackAckReq>,
) -> Json<serde_json::Value> {
    let ok = st
        .ws_tx
        .send((
            Some(req.turn_id.clone()),
            WireKind::PlaybackAck {
                turn_id: req.turn_id,
                played_ms: req.played_ms,
                interrupted: req.interrupted,
            },
        ))
        .await
        .is_ok();
    Json(serde_json::json!({ "ok": ok }))
}

const DASHBOARD_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta name="theme-color" content="#0d1117" />
<link rel="manifest" href="/manifest.webmanifest" />
<link rel="icon" href="/icon.svg" type="image/svg+xml" />
<title>Nexii Desk Console</title>
<style>
  :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --fg:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --warn:#d29922; --danger:#f85149; --ok:#3fb950; }
  * { box-sizing:border-box; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }
  body { margin:0; background:var(--bg); color:var(--fg); display:grid; grid-template-columns:minmax(0,1fr) 340px; height:100vh; height:100dvh; overflow:hidden; }
  main { display:flex; flex-direction:column; border-right:1px solid var(--border); height:100vh; }
  header { padding:12px 18px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; background:var(--card); }
  .badge { font-size:12px; padding:3px 9px; border-radius:99px; background:#21262d; }
  .online { color:var(--ok); } .offline { color:var(--danger); }
  #chat { flex:1; overflow-y:auto; padding:16px; display:flex; flex-direction:column; gap:10px; }
  .msg { padding:10px 14px; border-radius:10px; max-width:82%; white-space:pre-wrap; line-height:1.45; }
  .msg.user { align-self:flex-end; background:#1f6feb; color:#fff; }
  .msg.assistant { align-self:flex-start; background:var(--card); border:1px solid var(--border); }
  form { display:flex; gap:8px; padding:12px 16px; border-top:1px solid var(--border); background:var(--card); }
  input[type=text] { flex:1; padding:10px 12px; border-radius:8px; border:1px solid var(--border); background:var(--bg); color:var(--fg); }
  button { padding:9px 14px; border-radius:8px; border:1px solid var(--border); background:#21262d; color:var(--fg); cursor:pointer; }
  button.primary { background:#238636; border-color:#2ea043; }
  button.danger { background:#da3633; border-color:#f85149; }
  aside { padding:14px; overflow-y:auto; display:flex; flex-direction:column; gap:14px; }
  .panel { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px; }
  .panel h3 { margin:0 0 8px 0; font-size:13px; text-transform:uppercase; color:var(--muted); letter-spacing:.05em; }
  .approval { border-color:var(--warn); }
  .item { font-size:13px; padding:5px 0; border-bottom:1px solid #21262d; }
  .item:last-child { border-bottom:none; }
  .status-row { display:flex; justify-content:space-between; gap:12px; padding:7px 0; border-bottom:1px solid #21262d; font-size:13px; }
  .status-row:last-child { border-bottom:none; }
  .status-value { text-align:right; overflow-wrap:anywhere; }
  @media (max-width:760px) {
    body { display:flex; flex-direction:column; }
    main { flex:0 0 68%; min-height:0; height:auto; border-right:0; border-bottom:1px solid var(--border); }
    header { min-height:54px; padding:10px 12px; }
    #chat { min-height:0; padding:12px; }
    .msg { max-width:94%; }
    form { flex-wrap:wrap; padding:8px; gap:6px; padding-bottom:max(8px, env(safe-area-inset-bottom)); }
    input[type=text] { flex:1 1 100%; min-width:0; min-height:42px; }
    form button { min-height:42px; flex:1; padding:8px; }
    form label { min-height:42px; padding:0 4px; }
    aside { flex:1 1 32%; min-height:0; display:grid; grid-auto-flow:column; grid-auto-columns:minmax(82vw,1fr); grid-template-rows:minmax(0,1fr); overflow-x:auto; overflow-y:hidden; padding:10px; gap:10px; scroll-snap-type:x mandatory; }
    aside > * { min-width:0; overflow-y:auto; scroll-snap-align:start; }
  }
  @media (max-width:380px) {
    #latency { display:none; }
    #pttBtn { flex-basis:100%; }
    form button { flex:1 1 28%; }
  }
</style>
</head>
<body>
<main>
  <header>
    <div><strong>Nexii Desk</strong> <span id="model" style="color:var(--muted);font-size:12px;"></span><span id="latency" style="color:var(--muted);font-size:11px;margin-left:8px;"></span></div>
    <div id="status" class="badge">Connecting...</div>
  </header>
  <div id="chat"></div>
  <div id="inlineApprovals" style="padding:0 16px;"></div>
  <form id="sendForm">
    <input id="promptInput" type="text" placeholder="Type command or message (e.g. 'add task Fix OCR', 'start 25 min focus')..." autocomplete="off" />
    <label style="display:flex;align-items:center;gap:4px;font-size:12px;color:var(--muted);"><input id="thinkBox" type="checkbox" /> Think</label>
    <button id="pttBtn" type="button" title="Hold to speak (PTT)">Hold to Talk</button>
    <button type="submit" class="primary">Send</button>
    <button type="button" onclick="cancelTurn()">Stop</button>
  </form>
</main>
<aside>
  <div id="approvalsBox"></div>
  <div class="panel"><h3>PC Status</h3><div id="pcStatusBox" aria-live="polite"><div class="item">Waiting for PC brain…</div></div></div>
  <div class="panel"><h3>Active Focus</h3><div id="focusBox" class="item">Idle</div></div>
  <div class="panel"><h3>Tasks</h3><div id="tasksBox"></div></div>
  <div class="panel"><h3>Projects</h3><div id="projectsBox"></div></div>
  <div class="panel"><h3>Reminders & Alerts</h3><div id="remBox"></div></div>
</aside>
<script>
const chatEl = document.getElementById('chat');
const inp = document.getElementById('promptInput');
const thinkBox = document.getElementById('thinkBox');
document.getElementById('sendForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const text = inp.value.trim();
  if (!text) return;
  inp.value = '';
  await fetch('/api/send', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({text, deep_think: thinkBox.checked}) });
  refresh();
});
async function cancelTurn() {
  stopTtsPlayback(true);
  await fetch('/api/cancel', { method:'POST', headers:{'Content-Type':'application/json'}, body:'{}' });
}

let audioCtx = null, nextPlayTime = 0, activeSources = [], activeTtsTurn = null, ttsStartedAt = 0;
function stopTtsPlayback(notifyAck) {
  for (const s of activeSources) { try { s.stop(); } catch {} }
  activeSources = [];
  nextPlayTime = 0;
  if (notifyAck && activeTtsTurn) {
    const played_ms = Math.max(0, Math.round(performance.now() - ttsStartedAt));
    fetch('/api/voice/ack', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({turn_id: activeTtsTurn, played_ms, interrupted: true}) });
  }
  activeTtsTurn = null;
}
function playPcm16B64(turnId, sampleRate, b64, isFinal) {
  const bin = atob(b64); const bytes = new Uint8Array(bin.length);
  for (let i=0;i<bin.length;i++) bytes[i] = bin.charCodeAt(i);
  const view = new Int16Array(bytes.buffer);
  if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
  if (audioCtx.state === 'suspended') audioCtx.resume();
  const buf = audioCtx.createBuffer(1, view.length, sampleRate);
  const ch = buf.getChannelData(0);
  for (let i=0;i<view.length;i++) ch[i] = view[i] / 32768.0;
  const src = audioCtx.createBufferSource(); src.buffer = buf; src.connect(audioCtx.destination);
  if (activeTtsTurn !== turnId) { activeTtsTurn = turnId; ttsStartedAt = performance.now(); }
  const startAt = Math.max(audioCtx.currentTime, nextPlayTime);
  src.start(startAt); nextPlayTime = startAt + buf.duration;
  activeSources.push(src);
  if (isFinal) {
    src.onended = () => {
      if (activeTtsTurn === turnId) {
        const played_ms = Math.max(0, Math.round(performance.now() - ttsStartedAt));
        fetch('/api/voice/ack', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({turn_id: turnId, played_ms, interrupted: false}) });
        activeTtsTurn = null;
      }
    };
  }
}
setInterval(async () => {
  try {
    const r = await fetch('/api/voice/tts'); const d = await r.json();
    if ((d.stopped_turns || []).length > 0) stopTtsPlayback(false);
    for (const c of (d.chunks || [])) playPcm16B64(c.turn_id, c.sample_rate, c.pcm16_b64, c.is_final);
  } catch {}
}, 250);

let recStream = null, recCtx = null, recProc = null, recChunks = [];
const pttBtn = document.getElementById('pttBtn');
async function startPtt() {
  stopTtsPlayback(true);
  try {
    recStream = await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true }
    });
    recCtx = new (window.AudioContext || window.webkitAudioContext)({ sampleRate: 16000 });
    const src = recCtx.createMediaStreamSource(recStream);
    recProc = recCtx.createScriptProcessor(4096, 1, 1);
    recChunks = [];
    recProc.onaudioprocess = (e) => {
      const f = e.inputBuffer.getChannelData(0);
      const pcm = new Int16Array(f.length);
      let peak = 0;
      for (let i=0;i<f.length;i++) {
        const a = Math.abs(f[i]); if (a > peak) peak = a;
        pcm[i] = Math.max(-32768, Math.min(32767, Math.round(f[i]*32767)));
      }
      recChunks.push(pcm);
      pttBtn.textContent = `Listening (${Math.min(100, Math.round(peak*100))}%)`;
    };
    src.connect(recProc); recProc.connect(recCtx.destination);
    pttBtn.textContent = 'Listening...'; pttBtn.className = 'danger';
  } catch (e) { pttBtn.textContent = 'Mic Denied'; }
}
async function stopPtt() {
  if (!recProc) return;
  const sr = recCtx ? recCtx.sampleRate : 16000;
  recProc.disconnect(); if (recStream) recStream.getTracks().forEach(t => t.stop());
  if (recCtx) recCtx.close();
  recProc = null; recStream = null; recCtx = null;
  pttBtn.textContent = 'Hold to Talk'; pttBtn.className = '';
  const total = recChunks.reduce((a, b) => a + b.length, 0);
  if (total === 0) return;
  const merged = new Int16Array(total); let off = 0;
  for (const c of recChunks) { merged.set(c, off); off += c.length; }
  const u8 = new Uint8Array(merged.buffer); let bin = '';
  for (let i=0;i<u8.length;i++) bin += String.fromCharCode(u8[i]);
  await fetch('/api/voice/pcm', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({sample_rate: sr, pcm16_b64: btoa(bin), ptt: true}) });
  refresh();
}
pttBtn.addEventListener('pointerdown', (e) => { e.preventDefault(); pttBtn.setPointerCapture(e.pointerId); startPtt(); });
pttBtn.addEventListener('pointerup', (e) => { e.preventDefault(); stopPtt(); });
pttBtn.addEventListener('pointercancel', stopPtt);
pttBtn.addEventListener('lostpointercapture', stopPtt);
async function decide(id, approved, needsConfirm) {
  let typed_confirm = null;
  if (approved && needsConfirm) { typed_confirm = prompt("Type 'confirm' to authorize destructive action:"); if (!typed_confirm) return; }
  await fetch('/api/approve', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({request_id:id, approved, typed_confirm}) });
  refresh();
}
function esc(s){ return String(s).replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c])); }
async function refresh() {
  try {
    const r = await fetch('/api/state'); const st = await r.json();
    const sEl = document.getElementById('status');
    sEl.textContent = st.online ? 'Pinned TLS Online' : 'Offline';
    sEl.className = 'badge ' + (st.online ? 'online' : 'offline');
    if (st.snapshot) {
      document.getElementById('model').textContent = '· ' + st.snapshot.brain_model + (st.snapshot.ollama_online ? '' : ' (Ollama offline)');
      document.getElementById('pcStatusBox').innerHTML = `<div class="status-row"><span>Brain link</span><strong class="status-value" style="color:var(--ok)">Connected</strong></div><div class="status-row"><span>AI runtime</span><strong class="status-value" style="color:${st.snapshot.ollama_online ? 'var(--ok)' : 'var(--danger)'}">${st.snapshot.ollama_online ? 'Ready' : 'Offline'}</strong></div><div class="status-row"><span>Model</span><strong class="status-value">${esc(st.snapshot.brain_model)}</strong></div><div class="status-row"><span>PC projects</span><strong class="status-value">${(st.snapshot.projects || []).length} watched</strong></div>`;
      const f = st.snapshot.active_focus;
      document.getElementById('focusBox').innerHTML = f ? `<strong>${esc(f.label)}</strong><br><span style="color:var(--muted)">Ends: ${new Date(f.planned_end_at).toLocaleTimeString()}</span>` : 'Idle';
      document.getElementById('tasksBox').innerHTML = (st.snapshot.tasks || []).map(t => `<div class="item">[P${t.priority}] ${esc(t.title)}</div>`).join('') || '<div class="item" style="color:var(--muted)">No active tasks</div>';
      document.getElementById('projectsBox').innerHTML = (st.snapshot.projects || []).map(p => `<div class="item"><strong>${esc(p.name)}</strong> <span style="color:var(--muted)">(${esc(p.branch)}, ${p.dirty_files} dirty)</span></div>`).join('') || '<div class="item" style="color:var(--muted)">Scanning...</div>';
      const rems = (st.snapshot.reminders || []).map(x => `<div class="item">${esc(x.message)} <span style="color:var(--muted)">(${new Date(x.trigger_at).toLocaleTimeString()})</span></div>`);
      const alts = (st.alerts || []).slice(-5).map(a => `<div class="item" style="color:var(--warn)">[${esc(a.kind)}] ${esc(a.message)}</div>`);
      document.getElementById('remBox').innerHTML = alts.concat(rems).join('') || '<div class="item" style="color:var(--muted)">None</div>';
    }
    if (st.last_latency) {
      document.getElementById('latency').textContent = '· ' + st.last_latency;
    }
    const approvalHtml = (st.pending_approvals || []).map(c => {
      const secs = Math.max(0, Math.ceil((new Date(c.expires_at).getTime() - Date.now()) / 1000));
      if (secs <= 0) return '';
      const taintTag = c.tainted ? ' <span style="color:var(--danger);font-size:11px;">[TAINTED]</span>' : '';
      const canApproveOnPhone = c.risk === 'state_mutating';
      const approveControl = canApproveOnPhone
        ? `<button type="button" class="primary" onclick="decide('${c.request_id}',true,false)">Approve</button>`
        : `<span style="color:var(--warn);font-size:12px;align-self:center">PC confirmation required</span>`;
      return `<div class="panel approval" style="margin-bottom:8px;"><h3>Approval Required (${secs}s)${taintTag}</h3><div class="item"><strong>${esc(c.capability)}</strong> · <span style="color:var(--warn)">${esc(c.risk)}</span><br>${esc(c.rust_rendered_summary)}<br><small style="color:var(--muted)">${esc(c.target_display)}</small></div>
      <div style="display:flex;gap:8px;margin-top:8px;">${approveControl}<button type="button" class="danger" onclick="decide('${c.request_id}',false,false)">Deny</button></div></div>`;
    }).join('');
    document.getElementById('approvalsBox').innerHTML = approvalHtml;
    document.getElementById('inlineApprovals').innerHTML = approvalHtml;
    let html = (st.chat || []).map(m => `<div class="msg ${m.role}">${esc(m.text)}</div>`).join('');
    if (st.streaming_text) html += `<div class="msg assistant">${esc(st.streaming_text)}</div>`;
    const atBottom = chatEl.scrollTop + chatEl.clientHeight >= chatEl.scrollHeight - 40;
    chatEl.innerHTML = html;
    if (atBottom) chatEl.scrollTop = chatEl.scrollHeight;
  } catch {}
}
if ('serviceWorker' in navigator && location.protocol === 'https:') {
  navigator.serviceWorker.register('/service-worker.js').catch(() => {});
}
setInterval(refresh, 400); refresh();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use core_types::RiskLevel;

    fn sample_card(id: &str, expires_at: chrono::DateTime<chrono::Utc>) -> ApprovalCard {
        let now = chrono::Utc::now();
        ApprovalCard {
            request_id: id.to_string(),
            turn_id: "turn-1".to_string(),
            capability: "fs.any".to_string(),
            risk: RiskLevel::Privileged,
            rust_rendered_summary: "Read hosts".to_string(),
            target_display: "C:\\Windows\\System32\\drivers\\etc\\hosts".to_string(),
            args_hash: "abc".to_string(),
            tainted: false,
            taint_sources: vec![],
            requires_typed_confirm: false,
            created_at: now - Duration::seconds(60),
            expires_at,
        }
    }

    #[tokio::test]
    async fn expired_approvals_are_pruned_by_get_state() {
        let now = chrono::Utc::now();
        let (tx, _rx) = mpsc::channel(4);
        let ui = Arc::new(Mutex::new(DeskUiState {
            online: true,
            pending_approvals: vec![
                sample_card("expired-1", now - Duration::seconds(5)),
                sample_card("active-1", now + Duration::seconds(45)),
            ],
            ..Default::default()
        }));
        let Json(state) = get_state(State(WebAppState {
            ui: ui.clone(),
            ws_tx: tx,
        }))
        .await;
        assert_eq!(state.pending_approvals.len(), 1);
        assert_eq!(state.pending_approvals[0].request_id, "active-1");
        assert_eq!(ui.lock().expect("ui").pending_approvals.len(), 1);
    }

    #[tokio::test]
    async fn phone_ui_cannot_approve_privileged_or_destructive_actions() {
        let now = chrono::Utc::now();
        let (tx, mut rx) = mpsc::channel(4);
        let mut destructive = sample_card("destructive", now + Duration::seconds(45));
        destructive.risk = RiskLevel::Destructive;
        let ui = Arc::new(Mutex::new(DeskUiState {
            pending_approvals: vec![
                sample_card("privileged", now + Duration::seconds(45)),
                destructive,
            ],
            ..Default::default()
        }));

        let st = WebAppState { ui, ws_tx: tx };
        for request_id in ["privileged", "destructive"] {
            let response = post_approve(
                State(st.clone()),
                Json(ApproveReq {
                    request_id: request_id.into(),
                    approved: true,
                    typed_confirm: Some("confirm".into()),
                }),
            )
            .await
            .into_response();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn approval_endpoint_rejects_expired_and_replayed_requests() {
        let now = chrono::Utc::now();
        let (tx, mut rx) = mpsc::channel(4);
        let mut state_mutating = sample_card("ordinary", now + Duration::seconds(45));
        state_mutating.risk = RiskLevel::StateMutating;
        let ui = Arc::new(Mutex::new(DeskUiState {
            pending_approvals: vec![
                sample_card("expired", now - Duration::seconds(1)),
                state_mutating,
            ],
            ..Default::default()
        }));
        let st = WebAppState { ui, ws_tx: tx };

        let expired = post_approve(
            State(st.clone()),
            Json(ApproveReq {
                request_id: "expired".into(),
                approved: true,
                typed_confirm: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(expired.status(), StatusCode::NOT_FOUND);

        let accepted = post_approve(
            State(st.clone()),
            Json(ApproveReq {
                request_id: "ordinary".into(),
                approved: true,
                typed_confirm: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(accepted.status(), StatusCode::OK);

        let replay = post_approve(
            State(st),
            Json(ApproveReq {
                request_id: "ordinary".into(),
                approved: true,
                typed_confirm: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(replay.status(), StatusCode::NOT_FOUND);
        let (_, message) = rx.try_recv().expect("one approval decision sent");
        assert!(matches!(message, WireKind::ApprovalDecision { .. }));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn web_ui_refuses_non_loopback_bind_addresses() {
        let (tx, _rx) = mpsc::channel(1);
        let err = start_local_web_ui(
            "0.0.0.0:0".into(),
            Arc::new(Mutex::new(DeskUiState::default())),
            tx,
        )
        .await
        .expect_err("unauthenticated UI must not bind on LAN interfaces");

        assert!(err.to_string().contains("must bind to a loopback address"));
    }
}
