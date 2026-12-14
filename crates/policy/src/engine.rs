use chrono::Utc;
use core_types::{
    ApprovalCard, ApprovalResult, Capability, CapabilityRequest, PolicyDecision, PolicyGate,
    RiskLevel, TurnContext,
};
use std::collections::HashMap;
use std::sync::Mutex;

use crate::audit::sha256_hex;
use crate::deny::check_deny_list;
use crate::sandbox::PathSandbox;

#[derive(Debug, Clone)]
struct PendingRecord {
    card: ApprovalCard,
    consumed: bool,
}

#[derive(Debug, Default)]
pub struct ApprovalStore {
    pending: Mutex<HashMap<String, PendingRecord>>,
}

impl ApprovalStore {
    pub fn register(&self, card: ApprovalCard) {
        let mut guard = self.pending.lock().expect("approval store mutex");
        let now = Utc::now();
        guard.retain(|_, rec| !rec.consumed && rec.card.expires_at > now);
        guard.insert(
            card.request_id.clone(),
            PendingRecord {
                card,
                consumed: false,
            },
        );
    }

    pub fn verify_and_consume(
        &self,
        result: &ApprovalResult,
        expected_capability: &str,
        expected_args_hash: &str,
    ) -> Result<ApprovalCard, String> {
        if !result.approved {
            return Err("approval was denied".into());
        }
        if result.channel != "laptop_ui"
            && result.channel != "local_ui"
            && result.channel != "cli_ui"
        {
            return Err(format!(
                "channel '{}' is not allowed to grant privileged approvals",
                result.channel
            ));
        }

        let mut guard = self.pending.lock().expect("approval store mutex");
        let rec = guard
            .get_mut(&result.request_id)
            .ok_or_else(|| "unknown or expired approval request_id".to_string())?;

        if rec.consumed {
            return Err("approval token already consumed (replay blocked)".into());
        }
        if Utc::now() > rec.card.expires_at {
            return Err("approval request expired (60s window elapsed)".into());
        }
        if rec.card.capability != expected_capability || rec.card.args_hash != expected_args_hash {
            return Err("approval mismatch: capability or argument hash altered".into());
        }
        if rec.card.requires_typed_confirm {
            let confirmed = result
                .typed_confirmation
                .as_deref()
                .map(|s| s.trim().eq_ignore_ascii_case("confirm"))
                .unwrap_or(false);
            if !confirmed {
                return Err("destructive action requires typed confirmation ('confirm')".into());
            }
        }
        rec.consumed = true;
        Ok(rec.card.clone())
    }
}

pub struct PolicyEngine {
    pub sandbox: PathSandbox,
    pub approval_timeout_secs: u64,
    pub approvals: ApprovalStore,
}

impl PolicyEngine {
    pub fn new(sandbox: PathSandbox, approval_timeout_secs: u64) -> Self {
        Self {
            sandbox,
            approval_timeout_secs,
            approvals: ApprovalStore::default(),
        }
    }

    pub fn build_request(
        capability: Capability,
        risk: RiskLevel,
        target_display: String,
        canonical_args_json: String,
    ) -> CapabilityRequest {
        let args_hash = sha256_hex(canonical_args_json.as_bytes());
        CapabilityRequest {
            capability,
            risk,
            target_display,
            canonical_args_json,
            args_hash,
        }
    }

    fn render_rust_summary(req: &CapabilityRequest, ctx: &TurnContext) -> String {
        let taint_note = if ctx.tainted {
            format!(" [TAINTED by {}]", ctx.taint_sources.join(", "))
        } else {
            String::new()
        };
        match &req.capability {
            Capability::FsReadGitHubRoot { path } => {
                format!("Read file under GitHub: {}{}", path.display(), taint_note)
            }
            Capability::FsWriteNexiiWorkdir { path } => {
                format!(
                    "Write note in Nexii workdir: {}{}",
                    path.display(),
                    taint_note
                )
            }
            Capability::FsWriteRepo { path } => {
                format!(
                    "Modify file in GitHub repo: {}{}",
                    path.display(),
                    taint_note
                )
            }
            Capability::FsAny { path, write } => {
                let verb = if *write { "Write" } else { "Read" };
                format!(
                    "{verb} outside Documents\\GitHub: {}{}",
                    path.display(),
                    taint_note
                )
            }
            Capability::Exec { argv } => {
                format!("Execute command: `{}`{}", argv.join(" "), taint_note)
            }
            Capability::GitRead { repo } => format!("Inspect git status of {repo}"),
            Capability::Schedule => {
                format!(
                    "Update schedule/task/focus: {}{}",
                    req.target_display, taint_note
                )
            }
            Capability::MemoryRead => "Recall memory facts".to_string(),
            Capability::MemoryWrite => {
                format!("Store memory fact: {}{}", req.target_display, taint_note)
            }
        }
    }
}

impl PolicyGate for PolicyEngine {
    fn decide(&self, req: &CapabilityRequest, ctx: &TurnContext) -> PolicyDecision {
        // Hard deny-list check for all filesystem capabilities
        match &req.capability {
            Capability::FsReadGitHubRoot { path }
            | Capability::FsWriteNexiiWorkdir { path }
            | Capability::FsWriteRepo { path }
            | Capability::FsAny { path, .. } => {
                if let Some(reason) = check_deny_list(
                    path,
                    self.sandbox.brain_state_dir(),
                    Some(self.sandbox.workdir()),
                ) {
                    return PolicyDecision::Deny {
                        reason: format!("{} ({})", reason.message, reason.rule),
                    };
                }
            }
            _ => {}
        }

        // Privileged or Destructive always require UI click approval
        if matches!(req.risk, RiskLevel::Privileged | RiskLevel::Destructive)
            || matches!(
                req.capability,
                Capability::FsWriteRepo { .. } | Capability::FsAny { .. } | Capability::Exec { .. }
            )
        {
            let card = ApprovalCard::new(
                ctx,
                req,
                Self::render_rust_summary(req, ctx),
                self.approval_timeout_secs,
            );
            self.approvals.register(card.clone());
            return PolicyDecision::RequireApproval { card };
        }

        // Tainted turn escalates any StateMutating operation to UI approval
        if ctx.tainted && req.risk == RiskLevel::StateMutating {
            let card = ApprovalCard::new(
                ctx,
                req,
                Self::render_rust_summary(req, ctx),
                self.approval_timeout_secs,
            );
            self.approvals.register(card.clone());
            return PolicyDecision::RequireApproval { card };
        }

        PolicyDecision::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn taint_escalates_mutations_and_approvals_are_single_use() {
        let tmp = TempDir::new().unwrap();
        let gh = tmp.path().join("GitHub");
        let st = tmp.path().join("State");
        let wd = st.join("workdir");
        std::fs::create_dir_all(&gh).unwrap();

        let sb = PathSandbox::new(&gh, &wd, &st).unwrap();
        let engine = PolicyEngine::new(sb, 60);

        let clean_turn = TurnContext::new("turn-1", "desk_ui");
        let sched_req = PolicyEngine::build_request(
            Capability::Schedule,
            RiskLevel::StateMutating,
            "Add task: Fix OCR".into(),
            r#"{"title":"Fix OCR"}"#.into(),
        );
        assert!(matches!(
            engine.decide(&sched_req, &clean_turn),
            PolicyDecision::Allow
        ));

        // Tainted turn must escalate Schedule mutation to RequireApproval
        let mut tainted_turn = TurnContext::new("turn-2", "desk_ui");
        tainted_turn.mark_tainted("NexInvo/README.md");
        let card = match engine.decide(&sched_req, &tainted_turn) {
            PolicyDecision::RequireApproval { card } => card,
            other => panic!("expected RequireApproval, got {other:?}"),
        };
        assert!(card.tainted);

        // Voice channel cannot approve; UI channel can approve once
        let voice_res = ApprovalResult {
            request_id: card.request_id.clone(),
            approved: true,
            channel: "voice".into(),
            typed_confirmation: None,
        };
        assert!(
            engine
                .approvals
                .verify_and_consume(&voice_res, &card.capability, &card.args_hash)
                .is_err()
        );

        let ui_res = ApprovalResult {
            request_id: card.request_id.clone(),
            approved: true,
            channel: "laptop_ui".into(),
            typed_confirmation: None,
        };
        assert!(
            engine
                .approvals
                .verify_and_consume(&ui_res, &card.capability, &card.args_hash)
                .is_ok()
        );
        // Replay must fail
        assert!(
            engine
                .approvals
                .verify_and_consume(&ui_res, &card.capability, &card.args_hash)
                .is_err()
        );
    }
}
