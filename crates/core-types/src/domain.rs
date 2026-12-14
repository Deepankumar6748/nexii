use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    ReadOnly,
    StateMutating,
    Privileged,
    Destructive,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRole {
    #[default]
    Desktop,
    Mobile,
}

impl DeviceRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Mobile => "mobile",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "desktop" => Some(Self::Desktop),
            "mobile" => Some(Self::Mobile),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cap", rename_all = "snake_case")]
pub enum Capability {
    FsReadGitHubRoot { path: PathBuf },
    FsWriteNexiiWorkdir { path: PathBuf },
    FsWriteRepo { path: PathBuf },
    FsAny { path: PathBuf, write: bool },
    Exec { argv: Vec<String> },
    GitRead { repo: String },
    Schedule,
    MemoryRead,
    MemoryWrite,
}

impl Capability {
    pub fn label(&self) -> &'static str {
        match self {
            Self::FsReadGitHubRoot { .. } => "fs.read.github_root",
            Self::FsWriteNexiiWorkdir { .. } => "fs.write.nexii_workdir",
            Self::FsWriteRepo { .. } => "fs.write.repo",
            Self::FsAny { .. } => "fs.any",
            Self::Exec { .. } => "exec",
            Self::GitRead { .. } => "git.read",
            Self::Schedule => "schedule",
            Self::MemoryRead => "memory.read",
            Self::MemoryWrite => "memory.write",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityRequest {
    pub capability: Capability,
    pub risk: RiskLevel,
    pub target_display: String,
    pub canonical_args_json: String,
    pub args_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnContext {
    pub turn_id: String,
    pub channel: String,
    pub tainted: bool,
    pub taint_sources: Vec<String>,
}

impl TurnContext {
    pub fn new(turn_id: impl Into<String>, channel: impl Into<String>) -> Self {
        Self {
            turn_id: turn_id.into(),
            channel: channel.into(),
            tainted: false,
            taint_sources: Vec::new(),
        }
    }

    pub fn mark_tainted(&mut self, source: impl Into<String>) {
        self.tainted = true;
        let src = source.into();
        if !self.taint_sources.contains(&src) {
            self.taint_sources.push(src);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    RequireApproval { card: ApprovalCard },
    Deny { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalCard {
    pub request_id: String,
    pub turn_id: String,
    pub capability: String,
    pub risk: RiskLevel,
    /// Rendered purely by Rust from validated structured arguments.
    pub rust_rendered_summary: String,
    pub target_display: String,
    pub args_hash: String,
    pub tainted: bool,
    pub taint_sources: Vec<String>,
    pub requires_typed_confirm: bool,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl ApprovalCard {
    pub fn new(
        turn: &TurnContext,
        req: &CapabilityRequest,
        rust_rendered_summary: String,
        timeout_secs: u64,
    ) -> Self {
        let now = Utc::now();
        Self {
            request_id: Uuid::new_v4().to_string(),
            turn_id: turn.turn_id.clone(),
            capability: req.capability.label().to_string(),
            risk: req.risk,
            rust_rendered_summary,
            target_display: req.target_display.clone(),
            args_hash: req.args_hash.clone(),
            tainted: turn.tainted,
            taint_sources: turn.taint_sources.clone(),
            requires_typed_confirm: req.risk == RiskLevel::Destructive,
            created_at: now,
            expires_at: now + chrono::Duration::seconds(timeout_secs as i64),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalResult {
    pub request_id: String,
    pub approved: bool,
    pub channel: String,
    pub typed_confirmation: Option<String>,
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
    Delivered,
    Snoozed,
    Acked,
    Coalesced,
}

impl ReminderStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::Snoozed => "snoozed",
            Self::Acked => "acked",
            Self::Coalesced => "coalesced",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "pending" => Self::Pending,
            "delivered" => Self::Delivered,
            "snoozed" => Self::Snoozed,
            "acked" => Self::Acked,
            "coalesced" => Self::Coalesced,
            _ => Self::Pending,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reminder {
    pub id: String,
    pub task_id: Option<String>,
    pub message: String,
    pub trigger_at: DateTime<Utc>,
    pub timezone: String,
    pub rrule: Option<String>,
    pub status: ReminderStatus,
    pub fired_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxEvent {
    pub id: String,
    pub kind: String,
    pub payload: String,
    pub due_at: DateTime<Utc>,
    pub status: ReminderStatus,
    pub idempotency_key: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReminderLease {
    pub version: u64,
    pub issued_at: DateTime<Utc>,
    pub valid_until: DateTime<Utc>,
    pub reminders: Vec<Reminder>,
    pub active_focus: Option<FocusSession>,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusOutcome {
    Running,
    Extended,
    Completed,
    Interrupted,
    Abandoned,
}

impl FocusOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Extended => "extended",
            Self::Completed => "completed",
            Self::Interrupted => "interrupted",
            Self::Abandoned => "abandoned",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "running" => Self::Running,
            "extended" => Self::Extended,
            "completed" => Self::Completed,
            "interrupted" => Self::Interrupted,
            "abandoned" => Self::Abandoned,
            _ => Self::Running,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FocusSession {
    pub id: String,
    pub task_id: Option<String>,
    pub label: String,
    pub started_at: DateTime<Utc>,
    pub planned_end_at: DateTime<Utc>,
    pub actual_end_at: Option<DateTime<Utc>>,
    pub outcome: FocusOutcome,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactOrigin {
    System,
    UserExplicit,
    LlmExtracted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BiTemporalFact {
    pub id: String,
    pub subject: String,
    pub predicate: String,
    pub object: String,
    pub origin: FactOrigin,
    pub confidence: f32,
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
    pub pending_approvals: Vec<ApprovalCard>,
    pub brain_model: String,
    pub ollama_online: bool,
    pub server_time: DateTime<Utc>,
}
