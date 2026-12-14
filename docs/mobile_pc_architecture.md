# Nexii Phone–PC Architecture

## Product split

```mermaid
flowchart LR
    M[Redmi Note 6 Pro\nAndroid companion\nchat · mic · speaker · approvals]
    N[Tailscale private network\nHTTPS to phone UI\nprivate device access]
    D[Nexii Desk on PC\nphone web app · session UI · audio bridge]
    B[Nexii Brain on PC\nrouter · policy · memory · scheduler]
    O[Ollama on PC\nlocal models]
    S[PC storage\nSQLite · audit · backups · projects]
    M <-->|HTTPS| N <-->|loopback proxy| D
    D <-->|pinned TLS 1.3| B
    B --> O
    B --> S
```

The phone owns user interaction and notification presentation. The PC owns inference, files, project access, durable memory, audit history, and scheduled work. The phone's RAM/storage are not pooled into the PC; they are used for the Android client, browser cache, and local interaction state.

## Connection and trust

- Nexii Brain remains on `127.0.0.1:11440`; Nexii Desk remains on `127.0.0.1:11441`.
- The desk client authenticates to the brain with the existing one-time pairing flow and pinned TLS certificate.
- Tailscale Serve terminates browser HTTPS and publishes port `11441` only to signed-in tailnet devices. The mobile UI has command, approval, and audio endpoints, so it must not be exposed on an unauthenticated LAN or with Funnel.
- Both devices may use the personal mobile hotspot for internet access. Tailscale provides the private device path; the phone and PC do not need to be directly reachable from the public internet.
- The phone browser uses HTTPS so its microphone API is available. The app makes no direct connection to Ollama, the brain database, or the PC filesystem.

## Current implementation

- Rust PC brain and desk executables exist.
- Desk web console includes touch-sized controls, a mobile layout, chat, press-to-talk capture, speech playback, approval controls, tasks, projects, and a PC/model status summary.
- The console now serves a web manifest, icon, and service worker for installation as a PWA. Its service worker caches only the app shell; API data and conversations are not put in the offline cache.
- The desk app still requires a manual foreground launch. The browser PWA does not run a continuous background connection or wake-word service when Android suspends it.
- The current PC status feed reports connection, model, Ollama availability, and watched project count; it does not report CPU/RAM/disk/thermal metrics.
- The local workspace did not have Android SDK/ADB/Gradle tooling configured when this document was written, so an Android APK cannot yet be built from this machine.

## Full-scale rollout

1. **Usable private companion:** Install Tailscale on both devices, pair desk to brain once, serve the loopback UI via HTTPS, install the PWA from Chrome, and verify text, touch approvals, microphone capture, and audio output.
2. **Persistent PC host:** Package brain and desk as Windows startup services with health checks, ordered startup, crash recovery, controlled shutdown, and log rotation. Keep the model runtime and database on the PC.
3. **Native Android client:** Build an Android app for stable foreground connection, Android notification actions, lock-screen controls, Bluetooth/headset routing, background audio, and optional wake-word operation. Retain the PWA as a fallback interface.
4. **PC telemetry:** Add a bounded, read-only status feed for CPU load, memory usage, available storage, model readiness, and host/network state. Display freshness and offline status on the phone.
5. **Acceptance on the target phone:** Verify the Redmi's installed Android version and browser, hotspot/Tailscale reconnect, screen lock/unlock, battery restrictions, microphone permission, audio interruption, and PC restart recovery. No model or privileged PC capability is moved to the phone.

## Setup limitations

The current PWA is the first usable interface, not the final always-on Android app. For the initial deployment, the brain and desk consoles must stay open on the PC. After the PC launcher/service and native app are implemented, the day-to-day flow can become: start PC → phone joins the private network → phone app reconnects automatically.

## Target phone security note

The target Redmi Note 6 Pro reports Android 9 with a `2020-11-05` security patch level. Xiaomi lists Redmi Note 6 Pro in its phone security-update end-of-life section. Until the phone is replaced or a maintained OS is independently verified and installed, treat it as a limited-trust companion: keep it on the private tailnet, avoid personal accounts and general browsing, and do not use it to approve privileged or destructive PC actions. The current console includes approval controls, so the PC deployment needs a way to disable or restrict those controls before this handset is used for privileged actions. Chat and non-sensitive status can be enabled first.
