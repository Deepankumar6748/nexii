# Nexii Mobile–PC Delivery Plan

## Goal

Make the Redmi Note 6 Pro the daily Nexii interface and the Windows PC the persistent assistant host. The Android device is the only mobile target. Keep the phone responsive and low-bloat; use its screen, microphone, speaker, notifications, and local storage for interaction and short offline queues. Run the large model, project/file work, durable memory, and audit history on the PC.

## Device constraint and trust model

Target handset: Redmi Note 6 Pro, Android 9, security patch `2020-11-05` (reported by owner). Plan for this exact device; do not require a second phone or a newer Android version. Its old patch level makes this a limited-trust endpoint even on a private network.

- Use the phone only for Nexii, with a strong screen lock, current available Chrome/Tailscale/app versions, and no personal accounts or general browsing where practical.
- Keep PC-side policy authoritative. Pairing a phone must never grant broad filesystem or process access by itself.
- The phone may send chat, voice, read status, and request ordinary low-risk actions. The desk API now permits phone-side approval only for `StateMutating` requests; `Privileged` and `Destructive` approvals are rejected by the Rust handler and directed to the PC console. Destructive, repo-write, shell/exec, credential, and secrets operations require a fresh explicit PC-side confirmation. Do not treat a button tap on this handset as sufficient high-risk authorization.
- No internet-facing ports. Reach the PC over a private Tailscale network or a tightly scoped hotspot LAN rule. Never use Tailscale Funnel.
- Revoke the phone's device credential from the PC if it is lost. Keep secrets, the model, project files, and the primary database on the PC.

## Target architecture

```mermaid
flowchart LR
    A[Android 9 app shell\nUI · permissions · notifications · audio] <-->|Rust mobile client\npair · pinned TLS · reconnect · queue| N[Private device link\nTailscale or scoped LAN]
    N <-->|authenticated WSS| H[Windows Nexii host\nRust brain · policy · memory · scheduler]
    H --> L[Ollama and local models]
    H --> P[PC files · project observer · SQLite · audit]
```

### Rust and Android boundary

- Keep `core-types`, `protocol`, and domain-independent parts of `policy` as shared Rust crates.
- Add a Rust mobile-client library for connection state, pairing proof, pinned TLS, wire framing, reconnection/backoff, request IDs, cancellation, bounded audio buffers, and an encrypted outbox. Expose a narrow API to Android through UniFFI or JNI after selecting a build path.
- Keep the Android shell small and native (Kotlin): Android permissions, foreground service notification, Activity lifecycle, microphone/speaker routing, audio focus, vibration, deep links, and Android notification actions. Kotlin should not contain assistant policy or model orchestration.
- Reuse the existing Rust brain, router, work engine, memory store, protocol, and audit chain on PC. Do not port the PC brain or local model to the phone.
- Retain the current mobile PWA as a browser fallback, not as the persistent background client.

## Delivery phases and acceptance gates

### Phase 0 — Secure PC baseline

1. Preserve the brain's current loopback default for local-only use.
2. Add an explicit remote mode that binds only to the PC's Tailscale address, with a firewall rule scoped to the private interface. Never bind all interfaces by default.
3. Extend pairing to issue a per-phone device ID, revocable key, expiry, and least-privilege scopes. Store PC secrets under the existing DPAPI-protected state directory.
4. Add a remote-control policy gate so phone-originated requests cannot self-approve high-risk capabilities.

**Gate:** the phone cannot connect before pairing; wrong/revoked keys fail; risky actions remain blocked until the PC-side confirmation path is used; public/LAN interfaces are not listening.

### Phase 1 — Rust mobile transport

1. Add `crates/mobile-client` using the existing wire protocol and pinned TLS model.
2. Implement a bounded reconnect loop, heartbeat, state resync after reconnect, duplicate request protection, explicit cancellation, and bounded audio queues.
3. Keep unsent text/task requests in an encrypted, size-limited outbox. Do not persist raw microphone recordings; discard audio after transmission or transcription.
4. Version the protocol and negotiate capabilities so the old Android client can fall back safely when PC software changes.

**Gate:** reconnect/resync works after Wi-Fi loss, PC sleep/restart, app process death, and duplicate delivery; audio memory use stays bounded; protocol version mismatch fails visibly and safely.

### Phase 2 — Android 9 companion

1. Create the native Kotlin app shell for Android 9/API 28, with a Rust transport library.
2. Main screen: large talk control, live transcript, assistant answer, cancel/stop, connection/PC status, pending approvals, and task/project summaries.
3. Use Android's foreground service only while the user explicitly starts an ongoing voice session. Show a persistent notification with stop controls. Default to push-to-talk; add wake-word mode only after battery, privacy, and false-wake measurements.
4. Use phone speakers/microphone and Bluetooth routing. Provide haptics and accessible large touch targets.
5. Add encrypted short-lived cache for recent state and request outbox. Provide a “clear local data” control. Never download the PC model or repository tree.

**Gate:** Android 9 permission flow works; screen lock/backgrounding does not silently lose a foreground voice session; user can stop capture from notification; no audio is retained after the configured short queue window.

### Phase 3 — PC companion telemetry and operations

1. Report read-only CPU load, used/available RAM, free storage for the Nexii data volume, Ollama/model readiness, brain/desk uptime, last sync, and network status.
2. Mark timestamps and stale values; the phone must distinguish “PC offline” from “PC online but model unavailable.”
3. Package PC startup, dependency ordering, crash recovery, graceful shutdown, structured rotating logs, and a backup/restore check.
4. Set model/context defaults based on measured PC RAM and GPU/CPU; avoid promising model speed before benchmarking the actual host.

**Gate:** status is accurate during model unload, disk pressure, network loss, PC restart, and Ollama failure; PC recovery does not corrupt the DB or audit chain.

### Phase 4 — Device hardening and daily-use pilot

1. Record exact MIUI build, region, Google Play system update, Chrome version, and available OS updates before installation.
2. Debloat in stages: normal Settings uninstall/disable first; ADB only for individually identified packages, with a recorded restore command and a backup. Do not use universal package-removal lists, root, or an unverified ROM as the baseline.
3. Keep calls, emergency, Settings, permission controller, system UI, Wi-Fi/Bluetooth, package installer, Play services, and update/security dependencies intact.
4. Test on the personal hotspot for reconnect, hotspot sleep, Android battery optimization, app update, lost phone revocation, and PC restart.

**Gate:** a week-long daily pilot has no lost user requests, audio leaks, unapproved risky actions, or recovery failures. Measure battery drain and latency before enabling background wake-word.

## Initial operating mode

Until the native app and remote policy gate are implemented, use the existing responsive PWA only for chat, push-to-talk, audio replies, and non-sensitive status over HTTPS within the private tailnet. Keep privileged approval actions unavailable on this handset. Do not expose the current unauthenticated desk API directly to the hotspot/LAN.

## Current project baseline

The current Rust workspace already has the PC brain, desk client, pinned TLS pairing between desk and brain, a browser UI, and a mobile layout/PWA shell. The local PWA shell is not the final Android client. The current phone interface has no per-phone authentication of its own, no Android foreground service, no bounded encrypted offline queue, no full PC hardware telemetry, and no Windows service installer. Those are explicit work items above.

The current development environment has Rust and Tailscale installed, but no Android SDK/ADB/Gradle configuration was found. Native Android packaging therefore needs Android build tooling before an APK can be produced or tested.

### Phase 0 implementation status (2026-12-14)

- The desk Web UI approval handler permits phone-side approval only for `StateMutating` cards. Privileged and destructive approvals remain for the PC console; expired and already-consumed cards are rejected server-side.
- The unauthenticated Web UI listener now refuses non-loopback bind addresses. Remote browser access must go through a private authenticated proxy such as Tailscale Serve; do not bind it directly to the hotspot/LAN.
- Focused desk tests cover privileged/destructive denial, expiry, replay, and non-loopback bind refusal.
- Desk-side paired credentials are now DPAPI-protected at rest on Windows. Existing plaintext `device.json` credentials remain readable and are migrated when loaded. Brain-side device keys in SQLite are still plaintext.
- Brain pairing credentials now expire after 90 days. Existing device rows receive a 90-day grace period from the schema migration; expired credentials cannot authenticate, and active sessions end at expiry with their active turns cancelled.
- The PC now chooses the pairing role (`pair` for desktop, `pair mobile` for a mobile credential). The brain persists it and refuses mobile approvals for privileged/destructive requests; mobile state-mutation approvals remain allowed. Existing devices migrate as desktop.
- Fine-grained device capability scopes beyond the approval restriction, and DPAPI protection for brain-side SQLite keys, remain open.
- Phase 0 is not complete. Remote Tailscale address binding and firewall automation also remain open if direct brain connectivity is needed; the current PWA path should continue through loopback plus Tailscale Serve.
