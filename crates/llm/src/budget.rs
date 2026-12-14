use core_types::{ChatMessage, PromptEnvelope};
use tracing::warn;

pub fn approx_tokens(text: &str) -> usize {
    // Conservative ~3.5 chars/token estimate for mixed prose/JSON/code.
    (text.len() + 3) / 3
}

#[derive(Debug, Clone)]
pub struct BudgetReport {
    pub total_tokens: usize,
    pub trimmed_history_msgs: usize,
    pub truncated_ephemeral: bool,
}

#[derive(Debug, Clone)]
pub struct ContextBudgetManager {
    pub num_ctx: usize,
    pub reply_reserve: usize,
    pub ephemeral_cap_tokens: usize,
}

impl ContextBudgetManager {
    pub fn new(num_ctx: usize) -> Self {
        Self {
            num_ctx,
            reply_reserve: 2048.min(num_ctx / 4),
            ephemeral_cap_tokens: 2500.min(num_ctx / 3),
        }
    }

    /// Ensures the envelope fits within `num_ctx - reply_reserve`.
    /// Never modifies `system_prefix` so Ollama KV prefix cache stays valid.
    pub fn enforce(&self, mut env: PromptEnvelope) -> (PromptEnvelope, BudgetReport) {
        let budget = self.num_ctx.saturating_sub(self.reply_reserve);
        let mut truncated_ephemeral = false;

        let eph_tokens = approx_tokens(&env.ephemeral_context);
        if eph_tokens > self.ephemeral_cap_tokens {
            let max_bytes = self.ephemeral_cap_tokens * 3;
            let mut cut = max_bytes.min(env.ephemeral_context.len());
            while !env.ephemeral_context.is_char_boundary(cut) && cut > 0 {
                cut -= 1;
            }
            env.ephemeral_context.truncate(cut);
            env.ephemeral_context.push_str("\n...[context trimmed]");
            truncated_ephemeral = true;
        }

        let fixed_tokens = approx_tokens(&env.system_prefix)
            + approx_tokens(&env.ephemeral_context)
            + approx_tokens(&env.user_text)
            + 128;

        let mut trimmed_history_msgs = 0usize;
        while fixed_tokens + history_tokens(&env.history) > budget && !env.history.is_empty() {
            env.history.remove(0);
            trimmed_history_msgs += 1;
        }

        let total_tokens = fixed_tokens + history_tokens(&env.history);
        if trimmed_history_msgs > 0 || truncated_ephemeral {
            warn!(
                total_tokens,
                trimmed_history_msgs,
                truncated_ephemeral,
                "context budget trimmed oldest history/ephemeral context (prefix preserved)"
            );
        }

        (
            env,
            BudgetReport {
                total_tokens,
                trimmed_history_msgs,
                truncated_ephemeral,
            },
        )
    }
}

fn history_tokens(history: &[ChatMessage]) -> usize {
    history
        .iter()
        .map(|m| approx_tokens(&m.content) + 8)
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_immutable_prefix_and_trims_oldest_history() {
        let mgr = ContextBudgetManager {
            num_ctx: 500,
            reply_reserve: 100,
            ephemeral_cap_tokens: 80,
        };
        let prefix = "IMMUTABLE_SYSTEM_PREFIX_DO_NOT_TOUCH".to_string();
        let env = PromptEnvelope {
            system_prefix: prefix.clone(),
            ephemeral_context: "short context".into(),
            history: (0..20)
                .map(|i| ChatMessage {
                    role: "user".into(),
                    content: format!("historical turn number {i} with extra padding text here"),
                })
                .collect(),
            user_text: "what is next?".into(),
            think: false,
            model_override: None,
        };
        let (out, report) = mgr.enforce(env);
        assert_eq!(out.system_prefix, prefix);
        assert!(report.trimmed_history_msgs > 0);
        assert!(report.total_tokens <= 400);
    }
}
