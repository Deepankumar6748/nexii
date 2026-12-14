use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::sandbox::AccessOperation;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    ReadOnly,
    StateMutating,
    Privileged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Backlog,
    Today,
    InProgress,
    Blocked,
    Done,
    Cancelled,
}

impl TaskStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Backlog => "backlog",
            Self::Today => "today",
            Self::InProgress => "in_progress",
            Self::Blocked => "blocked",
            Self::Done => "done",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "backlog" => Self::Backlog,
            "today" => Self::Today,
            "in_progress" => Self::InProgress,
            "blocked" => Self::Blocked,
            "done" => Self::Done,
            "cancelled" => Self::Cancelled,
            _ => Self::Today,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    pub project: Option<String>,
    pub title: String,
    pub status: TaskStatus,
    pub priority: u8,
    pub due_at: Option<DateTime<Utc>>,
    pub estimated_mins: Option<u32>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReminderStatus {
    Pending,
    Fired,
    Snoozed,
    Acked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reminder {
    pub id: String,
    pub task_id: Option<String>,
    pub message: String,
    pub trigger_at: DateTime<Utc>,
    pub status: ReminderStatus,
    pub fired_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FocusSession {
    pub id: String,
    pub task_id: Option<String>,
    pub label: String,
    pub started_at: DateTime<Utc>,
    pub planned_end_at: DateTime<Utc>,
    pub actual_end_at: Option<DateTime<Utc>>,
    pub outcome: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkState {
    Idle,
    MorningAlign,
    FocusSprint,
    Break,
    EndOfDayReview,
    Dnd,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectSnapshot {
    pub name: String,
    pub path: String,
    pub branch: String,
    pub dirty_files: usize,
    pub recent_commits: Vec<String>,
    pub todo_count: usize,
    pub captured_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub request_id: String,
    pub operation: AccessOperation,
    pub target_path: String,
    pub reason: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl ApprovalRequest {
    pub fn new(
        operation: AccessOperation,
        target_path: String,
        reason: String,
        timeout_secs: u64,
    ) -> Self {
        let now = Utc::now();
        Self {
            request_id: Uuid::new_v4().to_string(),
            operation,
            target_path,
            reason,
            created_at: now,
            expires_at: now + chrono::Duration::seconds(timeout_secs as i64),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BiTemporalFact {
    pub id: String,
    pub subject: String,
    pub predicate: String,
    pub object: String,
    pub source_ref: Option<String>,
    pub valid_from: DateTime<Utc>,
    pub valid_to: Option<DateTime<Utc>>,
    pub recorded_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeskSnapshot {
    pub work_state: WorkState,
    pub active_focus: Option<FocusSession>,
    pub tasks: Vec<Task>,
    pub reminders: Vec<Reminder>,
    pub projects: Vec<ProjectSnapshot>,
    pub pending_approvals: Vec<ApprovalRequest>,
    pub brain_model: String,
}

/// Messages sent from `nexii-desk` (Laptop Frontend) to `nexii-brain` (PC Server).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    Hello {
        client_name: String,
    },
    VoiceUtterance {
        turn_id: String,
        sample_rate: u32,
        pcm_i16_b64: String,
    },
    TextCommand {
        turn_id: String,
        text: String,
        deep_think: bool,
    },
    BargeIn {
        turn_id: String,
        heard_chars: usize,
    },
    ApprovalDecision {
        request_id: String,
        approved: bool,
    },
    RequestSnapshot,
    AckReminder {
        reminder_id: String,
        snooze_mins: Option<u32>,
    },
    Ping,
}

/// Messages sent from `nexii-brain` (PC Server) to `nexii-desk` (Laptop Frontend).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    Ready {
        server_version: String,
        brain_model: String,
    },
    StateUpdate {
        snapshot: DeskSnapshot,
    },
    Transcript {
        turn_id: String,
        text: String,
    },
    AssistantTextDelta {
        turn_id: String,
        delta: String,
        is_final: bool,
    },
    TtsAudioChunk {
        turn_id: String,
        sample_rate: u32,
        pcm_i16_b64: String,
        is_final: bool,
    },
    ApprovalRequested {
        request: ApprovalRequest,
    },
    ReminderFired {
        reminder: Reminder,
    },
    FocusCheckIn {
        session: FocusSession,
        message: String,
    },
    Error {
        turn_id: Option<String>,
        message: String,
    },
    Pong,
}
