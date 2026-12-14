use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::fs::File;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::domain::{
    ApprovalCard, ApprovalResult, CapabilityRequest, PolicyDecision, RiskLevel, TurnContext,
};

/// Injectable clock for deterministic scheduler and DST tests.
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

pub trait PolicyGate: Send + Sync {
    fn decide(&self, req: &CapabilityRequest, ctx: &TurnContext) -> PolicyDecision;
}

#[async_trait]
pub trait ApprovalChannel: Send + Sync {
    async fn request(&self, card: ApprovalCard) -> ApprovalResult;
}

#[derive(Debug, Clone)]
pub struct EntityMatch {
    pub canonical_name: String,
    pub kind: String,
    pub confidence: f32,
}

pub trait EntityResolver: Send + Sync {
    fn resolve(&self, text: &str) -> Vec<EntityMatch>;
}

#[derive(Debug, Clone)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct PromptEnvelope {
    /// Immutable prefix kept identical across turns so Ollama reuses KV cache.
    pub system_prefix: String,
    /// Dynamic recalled memory, active focus state, tasks, and git snapshots.
    pub ephemeral_context: String,
    pub history: Vec<ChatMessage>,
    pub user_text: String,
    pub think: bool,
    pub model_override: Option<String>,
}

#[derive(Debug, Clone)]
pub enum LlmDelta {
    Thinking(String),
    Token(String),
    ToolCall { name: String, arguments: Value },
    Done,
}

#[derive(Debug, Clone)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub parameters_schema: Value,
}

#[async_trait]
pub trait LlmProvider: Send + Sync {
    async fn stream_with_tools(
        &self,
        prompt: &PromptEnvelope,
        tools: &[ToolSpec],
        cancel: CancellationToken,
    ) -> Result<mpsc::Receiver<LlmDelta>>;
}

/// Validated resource handle handed to tools so tools never open raw paths directly.
pub enum ValidatedHandle {
    ReadFile { file: File, display_path: String },
    WriteFile { file: File, display_path: String },
}

pub struct ToolContext {
    pub turn_id: String,
    pub idempotency_key: String,
    pub validated_handle: Option<ValidatedHandle>,
}

#[derive(Debug, Clone)]
pub struct ToolOutcome {
    pub ok: bool,
    pub summary: String,
    pub data: Value,
    pub tainted_by: Option<String>,
    pub undo_token: Option<String>,
}

#[async_trait]
pub trait AgentTool: Send + Sync {
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn risk_level(&self) -> RiskLevel;
    fn parameters_schema(&self) -> Value;
    fn taints_turn(&self) -> bool {
        false
    }
    async fn execute(&self, args: Value, ctx: ToolContext) -> Result<ToolOutcome>;
}
