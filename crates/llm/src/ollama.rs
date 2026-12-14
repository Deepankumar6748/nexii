use anyhow::{Context, Result};
use async_trait::async_trait;
use core_types::{LlmDelta, LlmProvider, OllamaConfig, PromptEnvelope, ToolSpec};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::budget::ContextBudgetManager;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OllamaCompatReport {
    pub reachable: bool,
    pub primary_model_present: bool,
    pub available_models: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Clone)]
pub struct OllamaClient {
    http: reqwest::Client,
    cfg: OllamaConfig,
    budget: ContextBudgetManager,
}

impl OllamaClient {
    pub fn new(cfg: OllamaConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .build()?;
        let budget = ContextBudgetManager::new(cfg.num_ctx as usize);
        Ok(Self { http, cfg, budget })
    }

    pub fn config(&self) -> &OllamaConfig {
        &self.cfg
    }

    pub async fn health_and_models(&self) -> Result<Vec<String>> {
        let url = format!("{}/api/tags", self.cfg.base_url.trim_end_matches('/'));
        let resp = self.http.get(&url).send().await?.error_for_status()?;
        let body: Value = resp.json().await?;
        let models = body
            .get("models")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| m.get("name").and_then(|n| n.as_str()).map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        Ok(models)
    }

    pub async fn probe_compatibility(&self) -> OllamaCompatReport {
        match self.health_and_models().await {
            Ok(models) => {
                let primary_present = models.iter().any(|m| m == &self.cfg.primary_model);
                let mut notes = vec![
                    "Use `tools` without simultaneous `format` (Ollama 0.40+ suppresses tool_calls when both are set).".to_string(),
                ];
                if !primary_present {
                    notes.push(format!(
                        "Primary model '{}' not found in /api/tags",
                        self.cfg.primary_model
                    ));
                }
                OllamaCompatReport {
                    reachable: true,
                    primary_model_present: primary_present,
                    available_models: models,
                    notes,
                }
            }
            Err(e) => OllamaCompatReport {
                reachable: false,
                primary_model_present: false,
                available_models: Vec::new(),
                notes: vec![format!("Ollama unreachable at {}: {e}", self.cfg.base_url)],
            },
        }
    }

    fn keep_alive_json(&self) -> Value {
        if let Ok(n) = self.cfg.keep_alive.trim().parse::<i64>() {
            json!(n)
        } else {
            json!(self.cfg.keep_alive)
        }
    }

    pub async fn embed(&self, text: &str) -> Result<Vec<f32>> {
        let url = format!("{}/api/embed", self.cfg.base_url.trim_end_matches('/'));
        let resp = self
            .http
            .post(&url)
            .json(&json!({
                "model": self.cfg.embed_model,
                "input": text,
            }))
            .send()
            .await?
            .error_for_status()?;
        let body: Value = resp.json().await?;
        let vec = body
            .get("embeddings")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|first| first.as_array())
            .map(|nums| {
                nums.iter()
                    .filter_map(|n| n.as_f64().map(|f| f as f32))
                    .collect()
            })
            .unwrap_or_default();
        Ok(vec)
    }
}

#[async_trait]
impl LlmProvider for OllamaClient {
    async fn stream_with_tools(
        &self,
        prompt: &PromptEnvelope,
        tools: &[ToolSpec],
        cancel: CancellationToken,
    ) -> Result<mpsc::Receiver<LlmDelta>> {
        let (prompt, _report) = self.budget.enforce(prompt.clone());

        let mut messages = Vec::with_capacity(prompt.history.len() + 3);
        messages.push(json!({
            "role": "system",
            "content": prompt.system_prefix,
        }));
        for msg in &prompt.history {
            messages.push(json!({
                "role": msg.role,
                "content": msg.content,
            }));
        }
        let user_content = if prompt.ephemeral_context.trim().is_empty() {
            prompt.user_text.clone()
        } else {
            format!(
                "[LIVE STATE & RECALLED CONTEXT]\n{}\n\n[USER REQUEST]\n{}",
                prompt.ephemeral_context, prompt.user_text
            )
        };
        messages.push(json!({
            "role": "user",
            "content": user_content,
        }));

        let model = prompt
            .model_override
            .clone()
            .unwrap_or_else(|| self.cfg.primary_model.clone());

        let mut payload = json!({
            "model": model,
            "stream": true,
            "think": prompt.think,
            "keep_alive": self.keep_alive_json(),
            "messages": messages,
            "options": {
                "num_ctx": self.cfg.num_ctx
            }
        });

        if !tools.is_empty() {
            let tool_defs: Vec<Value> = tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.parameters_schema,
                        }
                    })
                })
                .collect();
            payload["tools"] = Value::Array(tool_defs);
        }

        let url = format!("{}/api/chat", self.cfg.base_url.trim_end_matches('/'));
        let resp = self
            .http
            .post(&url)
            .json(&payload)
            .send()
            .await
            .context("sending request to Ollama /api/chat")?
            .error_for_status()
            .context("Ollama returned non-success status")?;

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut stream = resp.bytes_stream();
            let mut line_buf = Vec::<u8>::new();

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        debug!("Ollama stream cancelled via CancellationToken");
                        break;
                    }
                    next = stream.next() => {
                        match next {
                            Some(Ok(chunk)) => {
                                line_buf.extend_from_slice(&chunk);
                                while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                                    let line_bytes: Vec<u8> = line_buf.drain(..=pos).collect();
                                    let line_str = String::from_utf8_lossy(&line_bytes);
                                    let trimmed = line_str.trim();
                                    if trimmed.is_empty() {
                                        continue;
                                    }
                                    if let Err(e) = process_ndjson_line(trimmed, &tx).await {
                                        warn!("failed parsing Ollama chunk: {e}");
                                    }
                                }
                            }
                            Some(Err(e)) => {
                                warn!("Ollama stream error: {e}");
                                break;
                            }
                            None => {
                                if !line_buf.is_empty() {
                                    let trimmed = String::from_utf8_lossy(&line_buf).trim().to_string();
                                    if !trimmed.is_empty() {
                                        let _ = process_ndjson_line(&trimmed, &tx).await;
                                    }
                                }
                                let _ = tx.send(LlmDelta::Done).await;
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(rx)
    }
}

async fn process_ndjson_line(line: &str, tx: &mpsc::Sender<LlmDelta>) -> Result<()> {
    let val: Value = serde_json::from_str(line)?;
    if let Some(msg) = val.get("message") {
        if let Some(thinking) = msg.get("thinking").and_then(|v| v.as_str()) {
            if !thinking.is_empty() {
                let _ = tx.send(LlmDelta::Thinking(thinking.to_string())).await;
            }
        }
        if let Some(content) = msg.get("content").and_then(|v| v.as_str()) {
            if !content.is_empty() {
                let _ = tx.send(LlmDelta::Token(content.to_string())).await;
            }
        }
        if let Some(tool_calls) = msg.get("tool_calls").and_then(|v| v.as_array()) {
            for tc in tool_calls {
                if let Some(func) = tc.get("function") {
                    if let Some(name) = func.get("name").and_then(|v| v.as_str()) {
                        let arguments = func.get("arguments").cloned().unwrap_or_else(|| json!({}));
                        let _ = tx
                            .send(LlmDelta::ToolCall {
                                name: name.to_string(),
                                arguments,
                            })
                            .await;
                    }
                }
            }
        }
    }
    if val.get("done").and_then(|v| v.as_bool()) == Some(true) {
        let _ = tx.send(LlmDelta::Done).await;
    }
    Ok(())
}
