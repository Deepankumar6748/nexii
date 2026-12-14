# Nexii v2 — Local Voice & Work Alignment Assistant (Rust)

**Headless PC Brain (`nexii-brain`) ↔ Lightweight Laptop Frontend (`nexii-desk`)**

- **State & Secrets Isolation:** All runtime DBs, TLS keys, DPAPI secrets, audit logs, and backups live in `%LOCALAPPDATA%\nexii` (never inside `Documents\GitHub`).
- **TOCTOU-Safe Capability Sandbox (`policy`):** Handle-verified path enforcement (`FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW`), hard secret deny-list, prompt-injection taint tracking, and hash-chained `audit_receipts`.
- **Authenticated Encrypted Link (`protocol`):** Pinned TLS 1.3 (`rustls`), one-time 6-digit pairing, and monotonic sequence replay protection.
- **Deterministic Core (`router` + `work-engine` + `memory-store`):** Tier-1 grammar engine, SQLite WAL outbox scheduler, Focus FSM, and Ollama `gemma4:e4b` with strict schema validation and context budget management.

## Phase 1 Quickstart (Text Vertical Slice)
1. Start the brain on your PC:
   `cargo run -p nexii-brain -- --pair`
   (Displays a 6-digit one-time pairing code valid for 60 seconds.)
2. Pair the desk client (local or from your Pentium laptop):
   `cargo run -p nexii-desk -- pair --url wss://127.0.0.1:11440/ws --code <6-digit-code>`
3. Launch interactive console:
   `cargo run -p nexii-desk`

## Phone + PC Setup (Android Companion)

The PC is the Nexii host: it runs the brain, Ollama, project scanning, memory database, and permissions. The Redmi is the dedicated interface for chat, touch, microphone, speaker output, approvals, and status. Wi-Fi does not combine the phone and PC RAM or storage; PC workloads use PC resources, while the phone runs the interface.

The desk console is an installable mobile web app. For secure HTTPS and microphone access, keep Nexii bound to `127.0.0.1` and expose the desk port only through Tailscale Serve. Do not bind the UI to `0.0.0.0` or expose it with Tailscale Funnel.

### First-time pairing and launch

1. Install Tailscale on the PC and Android phone. Sign both in to the same private tailnet and connect both devices to the personal mobile hotspot.
2. In a PowerShell window at this repo, start the brain and open its one-time pairing window:

   ```powershell
   cargo run -p nexii-brain -- --pair
   ```

3. In a second PowerShell window, replace `<code>` with the six-digit code shown by the brain. Then start the desk client:

   ```powershell
   cargo run -p nexii-desk -- pair --url wss://127.0.0.1:11440/ws --code <code> --name redmi
   cargo run -p nexii-desk
   ```

4. In another PowerShell window, publish the loopback-only desk UI to the private tailnet over HTTPS:

   ```powershell
   tailscale serve --bg 11441
   tailscale serve status
   ```

   If asked, enable HTTPS certificates for the tailnet. Open the resulting `https://…ts.net` address in Chrome on the Redmi. Allow microphone access, then use Chrome's menu to add Nexii to the home screen.

Keep the brain and desk processes running on the PC. Tailscale Serve runs in the background, but the Nexii processes currently need to be started manually after a PC restart. The PWA shell can load offline; assistant requests still require the PC and network connection.

### Current companion scope

The phone UI supports touch chat, press-to-talk, audio playback, approvals, task/project views, and brain/model availability. The PC status card does not yet report CPU, RAM, disk, temperature, or battery metrics. This browser app does not provide background wake-word listening or an Android foreground service; those require the native Android companion milestone. See [the phone–PC architecture and rollout](docs/mobile_pc_architecture.md).
