use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_types::{
    ApprovalCard, ApprovalChannel, ApprovalResult, Clock, LlmDelta, LlmProvider, PromptEnvelope,
    ToolSpec,
};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub struct FakeClock {
    pub current: Mutex<DateTime<Utc>>,
}

impl FakeClock {
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            current: Mutex::new(now),
        }
    }
}

impl Clock for FakeClock {
    fn now(&self) -> DateTime<Utc> {
        *self.current.lock().unwrap()
    }
}

/// Scripted mock LLM returning predetermined delta sequences per call.
pub struct MockLlmProvider {
    pub responses: Mutex<VecDeque<Vec<LlmDelta>>>,
    pub captured_prompts: Mutex<Vec<PromptEnvelope>>,
}

impl MockLlmProvider {
    pub fn new(responses: Vec<Vec<LlmDelta>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            captured_prompts: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl LlmProvider for MockLlmProvider {
    async fn stream_with_tools(
        &self,
        prompt: &PromptEnvelope,
        _tools: &[ToolSpec],
        cancel: CancellationToken,
    ) -> Result<mpsc::Receiver<LlmDelta>> {
        self.captured_prompts.lock().unwrap().push(prompt.clone());
        let seq = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| vec![LlmDelta::Token("ok".into()), LlmDelta::Done]);
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            for item in seq {
                if cancel.is_cancelled() {
                    break;
                }
                let _ = tx.send(item).await;
            }
        });
        Ok(rx)
    }
}

pub struct ScriptedApprovalChannel {
    pub approve: bool,
    pub channel: String,
    pub seen_cards: Arc<Mutex<Vec<ApprovalCard>>>,
}

impl ScriptedApprovalChannel {
    pub fn deny_all() -> Self {
        Self {
            approve: false,
            channel: "laptop_ui".into(),
            seen_cards: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[async_trait]
impl ApprovalChannel for ScriptedApprovalChannel {
    async fn request(&self, card: ApprovalCard) -> ApprovalResult {
        let req_id = card.request_id.clone();
        self.seen_cards.lock().unwrap().push(card);
        ApprovalResult {
            request_id: req_id,
            approved: self.approve,
            channel: self.channel.clone(),
            typed_confirmation: None,
        }
    }
}
