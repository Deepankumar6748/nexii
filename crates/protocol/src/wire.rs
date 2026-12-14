use chrono::{DateTime, Utc};
use core_types::{
    ApprovalCard, ApprovalResult, DeskSnapshot, DeviceRole, FocusSession, Reminder, ReminderLease,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const PROTO_VERSION: u16 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireEnvelope {
    pub v: u16,
    pub session: String,
    pub seq: u64,
    pub ts: DateTime<Utc>,
    pub kind: String,
    pub turn_id: Option<String>,
    pub body: WireKind,
}

impl WireEnvelope {
    pub fn new(
        session: impl Into<String>,
        seq: u64,
        turn_id: Option<String>,
        body: WireKind,
    ) -> Self {
        Self {
            v: PROTO_VERSION,
            session: session.into(),
            seq,
            ts: Utc::now(),
            kind: body.kind_name().to_string(),
            turn_id,
            body,
        }
    }

    pub fn validate_version(&self) -> Result<(), WireError> {
        if self.v != PROTO_VERSION {
            return Err(WireError::IncompatibleVersion {
                got: self.v,
                expected: PROTO_VERSION,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "msg_type", rename_all = "snake_case")]
pub enum WireKind {
    // Client -> Brain pairing & auth
    PairHello {
        device_name: String,
        client_nonce_hex: String,
    },
    PairProof {
        device_name: String,
        client_nonce_hex: String,
        server_nonce_hex: String,
        proof_hex: String,
    },
    AuthHello {
        device_id: String,
        client_nonce_hex: String,
        auth_hmac_hex: String,
    },
    // Brain -> Client pairing & auth
    PairChallenge {
        server_nonce_hex: String,
        brain_cert_sha256: String,
    },
    PairComplete {
        device_id: String,
        device_key_hex: String,
        brain_cert_sha256: String,
        #[serde(default = "legacy_device_expiry")]
        expires_at: DateTime<Utc>,
        #[serde(default)]
        role: DeviceRole,
    },
    AuthReady {
        server_version: String,
        brain_model: String,
        last_client_seq: u64,
    },

    // Client -> Brain commands & approvals
    TextCommand {
        text: String,
        deep_think: bool,
    },
    Cancel {
        turn_id: String,
    },
    ApprovalDecision {
        result: ApprovalResult,
    },
    RequestSnapshot,
    AckReminder {
        reminder_id: String,
        snooze_mins: Option<u32>,
    },

    // Client -> Brain voice streaming & playback reconciliation
    AudioStart {
        turn_id: String,
        sample_rate: u32,
        channels: u16,
        ptt: bool,
    },
    AudioChunk {
        turn_id: String,
        seq_chunk: u32,
        pcm16_b64: String,
    },
    AudioEnd {
        turn_id: String,
    },
    PlaybackAck {
        turn_id: String,
        played_ms: u64,
        interrupted: bool,
    },

    // Brain -> Client state & stream
    StateUpdate {
        snapshot: DeskSnapshot,
    },
    Transcript {
        text: String,
    },
    AssistantDelta {
        delta: String,
        is_final: bool,
    },
    TtsChunk {
        turn_id: String,
        seq_chunk: u32,
        sample_rate: u32,
        pcm16_b64: String,
        is_final: bool,
    },
    TtsStop {
        turn_id: String,
    },
    TurnMetrics {
        turn_id: String,
        stt_ms: Option<u64>,
        router_ms: u64,
        tts_ms: Option<u64>,
        total_ms: u64,
        used_tier1: bool,
    },
    CancelAck {
        turn_id: String,
    },
    ApprovalRequested {
        card: ApprovalCard,
    },
    ReminderFired {
        reminder: Reminder,
    },
    FocusCheckIn {
        session: FocusSession,
        message: String,
    },
    LeaseSync {
        lease: ReminderLease,
    },

    // Heartbeat & Errors
    Ping,
    Pong,
    Error {
        code: String,
        message: String,
    },
}

fn legacy_device_expiry() -> DateTime<Utc> {
    Utc::now() + chrono::Duration::days(90)
}

impl WireKind {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::PairHello { .. } => "pair_hello",
            Self::PairProof { .. } => "pair_proof",
            Self::AuthHello { .. } => "auth_hello",
            Self::PairChallenge { .. } => "pair_challenge",
            Self::PairComplete { .. } => "pair_complete",
            Self::AuthReady { .. } => "auth_ready",
            Self::TextCommand { .. } => "text_command",
            Self::Cancel { .. } => "cancel",
            Self::ApprovalDecision { .. } => "approval_decision",
            Self::RequestSnapshot => "request_snapshot",
            Self::AckReminder { .. } => "ack_reminder",
            Self::AudioStart { .. } => "audio_start",
            Self::AudioChunk { .. } => "audio_chunk",
            Self::AudioEnd { .. } => "audio_end",
            Self::PlaybackAck { .. } => "playback_ack",
            Self::StateUpdate { .. } => "state_update",
            Self::Transcript { .. } => "transcript",
            Self::AssistantDelta { .. } => "assistant_delta",
            Self::TtsChunk { .. } => "tts_chunk",
            Self::TtsStop { .. } => "tts_stop",
            Self::TurnMetrics { .. } => "turn_metrics",
            Self::CancelAck { .. } => "cancel_ack",
            Self::ApprovalRequested { .. } => "approval_requested",
            Self::ReminderFired { .. } => "reminder_fired",
            Self::FocusCheckIn { .. } => "focus_check_in",
            Self::LeaseSync { .. } => "lease_sync",
            Self::Ping => "ping",
            Self::Pong => "pong",
            Self::Error { .. } => "error",
        }
    }
}

#[derive(Debug, Error)]
pub enum WireError {
    #[error("incompatible protocol version {got} (expected {expected})")]
    IncompatibleVersion { got: u16, expected: u16 },
    #[error("replay or out-of-order seq {got} (last seen {last})")]
    ReplaySeq { got: u64, last: u64 },
}

/// Strictly monotonic sequence tracker preventing message replay per session.
#[derive(Debug, Default)]
pub struct SeqTracker {
    last_seq: u64,
}

impl SeqTracker {
    pub fn check_and_advance(&mut self, seq: u64) -> Result<(), WireError> {
        if seq <= self.last_seq {
            return Err(WireError::ReplaySeq {
                got: seq,
                last: self.last_seq,
            });
        }
        self.last_seq = seq;
        Ok(())
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_replay_and_bad_protocol_version() {
        let mut tracker = SeqTracker::default();
        assert!(tracker.check_and_advance(1).is_ok());
        assert!(tracker.check_and_advance(2).is_ok());
        assert!(matches!(
            tracker.check_and_advance(2),
            Err(WireError::ReplaySeq { got: 2, last: 2 })
        ));
        assert!(matches!(
            tracker.check_and_advance(1),
            Err(WireError::ReplaySeq { got: 1, last: 2 })
        ));

        let mut env = WireEnvelope::new("s1", 3, None, WireKind::Ping);
        assert!(env.validate_version().is_ok());
        env.v = 1;
        assert!(matches!(
            env.validate_version(),
            Err(WireError::IncompatibleVersion {
                got: 1,
                expected: 2
            })
        ));
    }
}
