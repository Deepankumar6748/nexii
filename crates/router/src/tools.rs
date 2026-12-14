use anyhow::{Result, anyhow};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use core_types::{
    AgentTool, Capability, CapabilityRequest, Clock, FactOrigin, FocusOutcome, RiskLevel,
    TaskStatus, ToolContext, ToolOutcome, ToolSpec, ValidatedHandle, wrap_untrusted,
};
use memory_store::MemoryStore;
use policy::{PathSandbox, PolicyEngine, sandbox::PathZone};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::Arc;

pub struct ToolRegistry {
    tools: HashMap<String, Arc<dyn AgentTool>>,
    store: MemoryStore,
    sandbox: PathSandbox,
    clock: Arc<dyn Clock>,
    default_timezone: String,
}

impl ToolRegistry {
    pub fn new(
        store: MemoryStore,
        sandbox: PathSandbox,
        clock: Arc<dyn Clock>,
        default_timezone: String,
    ) -> Self {
        let mut reg = Self {
            tools: HashMap::new(),
            store: store.clone(),
            sandbox: sandbox.clone(),
            clock: clock.clone(),
            default_timezone: default_timezone.clone(),
        };
        let builtins: Vec<Arc<dyn AgentTool>> = vec![
            Arc::new(TasksQueryTool {
                store: store.clone(),
            }),
            Arc::new(TasksUpsertTool {
                store: store.clone(),
            }),
            Arc::new(RemindersSetTool {
                store: store.clone(),
                clock: clock.clone(),
                timezone: default_timezone,
            }),
            Arc::new(RemindersCancelTool {
                store: store.clone(),
            }),
            Arc::new(FocusStartTool {
                store: store.clone(),
                clock: clock.clone(),
            }),
            Arc::new(FocusEndTool {
                store: store.clone(),
                clock: clock.clone(),
            }),
            Arc::new(FocusExtendTool {
                store: store.clone(),
            }),
            Arc::new(ProjectStatusTool {
                store: store.clone(),
            }),
            Arc::new(MemoryRecallTool {
                store: store.clone(),
            }),
            Arc::new(MemoryRememberTool {
                store: store.clone(),
            }),
            Arc::new(FileReadTool),
            Arc::new(FsWriteTool),
            Arc::new(ShellExecTool {
                cwd: sandbox.github_root().to_path_buf(),
            }),
        ];
        for tool in builtins {
            reg.tools.insert(tool.name().to_string(), tool);
        }
        reg
    }

    pub fn specs(&self) -> Vec<ToolSpec> {
        let mut list: Vec<ToolSpec> = self
            .tools
            .values()
            .map(|t| ToolSpec {
                name: t.name().to_string(),
                description: t.description().to_string(),
                parameters_schema: t.parameters_schema(),
            })
            .collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn AgentTool>> {
        self.tools.get(name).cloned()
    }

    /// Classifies tool call into a PolicyEngine `CapabilityRequest` and, when
    /// filesystem handles are needed, prepares the handle safely ONLY after approval.
    pub fn build_capability_request(
        &self,
        tool_name: &str,
        args: &Value,
    ) -> Result<CapabilityRequest> {
        let canonical = serde_json::to_string(args)?;
        match tool_name {
            "tasks_query" | "project_status" => Ok(PolicyEngine::build_request(
                if tool_name == "project_status" {
                    Capability::GitRead {
                        repo: args
                            .get("project")
                            .and_then(|v| v.as_str())
                            .unwrap_or("all")
                            .to_string(),
                    }
                } else {
                    Capability::Schedule
                },
                RiskLevel::ReadOnly,
                tool_name.to_string(),
                canonical,
            )),
            "tasks_upsert" | "reminders_set" | "focus_start" | "focus_end" | "focus_extend" => {
                Ok(PolicyEngine::build_request(
                    Capability::Schedule,
                    RiskLevel::StateMutating,
                    format!("{tool_name} {canonical}"),
                    canonical,
                ))
            }
            "reminders_cancel" => {
                let is_all = args.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
                Ok(PolicyEngine::build_request(
                    Capability::Schedule,
                    if is_all {
                        RiskLevel::Destructive
                    } else {
                        RiskLevel::StateMutating
                    },
                    if is_all {
                        "Cancel ALL pending reminders".to_string()
                    } else {
                        format!("Cancel reminder {canonical}")
                    },
                    canonical,
                ))
            }
            "memory_recall" => Ok(PolicyEngine::build_request(
                Capability::MemoryRead,
                RiskLevel::ReadOnly,
                "memory_recall".to_string(),
                canonical,
            )),
            "memory_remember" => Ok(PolicyEngine::build_request(
                Capability::MemoryWrite,
                RiskLevel::StateMutating,
                args.get("subject")
                    .and_then(|v| v.as_str())
                    .unwrap_or("fact")
                    .to_string(),
                canonical,
            )),
            "file_read" => {
                let raw = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("missing required string parameter 'path'"))?;
                let (zone, norm) = self
                    .sandbox
                    .classify_input(raw)
                    .map_err(|e| anyhow!("{e}"))?;
                let cap = match zone {
                    PathZone::GitHubRoot | PathZone::NexiiWorkdir => {
                        Capability::FsReadGitHubRoot { path: norm.clone() }
                    }
                    PathZone::OutsideRoot => Capability::FsAny {
                        path: norm.clone(),
                        write: false,
                    },
                };
                Ok(PolicyEngine::build_request(
                    cap,
                    if zone == PathZone::OutsideRoot {
                        RiskLevel::Privileged
                    } else {
                        RiskLevel::ReadOnly
                    },
                    norm.display().to_string(),
                    canonical,
                ))
            }
            "fs_write" => {
                let raw = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("missing required string parameter 'path'"))?;
                let overwrite = args
                    .get("overwrite")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let (zone, norm) = self
                    .sandbox
                    .classify_input(raw)
                    .map_err(|e| anyhow!("{e}"))?;
                let cap = match zone {
                    PathZone::NexiiWorkdir => {
                        Capability::FsWriteNexiiWorkdir { path: norm.clone() }
                    }
                    PathZone::GitHubRoot => Capability::FsWriteRepo { path: norm.clone() },
                    PathZone::OutsideRoot => Capability::FsAny {
                        path: norm.clone(),
                        write: true,
                    },
                };
                let risk = match zone {
                    PathZone::NexiiWorkdir if !overwrite => RiskLevel::StateMutating,
                    PathZone::NexiiWorkdir => RiskLevel::Destructive,
                    _ if overwrite => RiskLevel::Destructive,
                    _ => RiskLevel::Privileged,
                };
                Ok(PolicyEngine::build_request(
                    cap,
                    risk,
                    norm.display().to_string(),
                    canonical,
                ))
            }
            "shell_exec" => {
                let argv: Vec<String> = args
                    .get("argv")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| anyhow!("missing required array parameter 'argv'"))?
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                if argv.is_empty() {
                    return Err(anyhow!("'argv' must contain at least the executable"));
                }
                Ok(PolicyEngine::build_request(
                    Capability::Exec { argv: argv.clone() },
                    RiskLevel::Privileged,
                    argv.join(" "),
                    canonical,
                ))
            }
            _ => Err(anyhow!("unknown tool '{tool_name}'")),
        }
    }

    pub fn open_validated_handle(
        &self,
        tool_name: &str,
        args: &Value,
    ) -> Result<Option<ValidatedHandle>> {
        match tool_name {
            "file_read" => {
                let raw = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("missing 'path'"))?;
                let (zone, _) = self.sandbox.classify_input(raw)?;
                let opened = if zone == PathZone::OutsideRoot {
                    self.sandbox.open_read_approved_any(raw)?
                } else {
                    self.sandbox.open_read_in_github(raw)?
                };
                Ok(Some(ValidatedHandle::ReadFile {
                    file: opened.file,
                    display_path: opened.display_path,
                }))
            }
            "fs_write" => {
                let raw = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("missing 'path'"))?;
                let overwrite = args
                    .get("overwrite")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let (zone, _) = self.sandbox.classify_input(raw)?;
                let opened = if zone == PathZone::NexiiWorkdir {
                    self.sandbox.open_write_in_workdir(raw, !overwrite)?
                } else {
                    self.sandbox.open_write_approved(raw, !overwrite)?
                };
                Ok(Some(ValidatedHandle::WriteFile {
                    file: opened.file,
                    display_path: opened.display_path,
                }))
            }
            _ => Ok(None),
        }
    }

    pub fn store(&self) -> &MemoryStore {
        &self.store
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub fn default_timezone(&self) -> &str {
        &self.default_timezone
    }
}

struct TasksQueryTool {
    store: MemoryStore,
}

#[async_trait]
impl AgentTool for TasksQueryTool {
    fn name(&self) -> &'static str {
        "tasks_query"
    }
    fn description(&self) -> &'static str {
        "List active tasks (today, in_progress, blocked, backlog)."
    }
    fn risk_level(&self) -> RiskLevel {
        RiskLevel::ReadOnly
    }
    fn parameters_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
            }
        })
    }
    async fn execute(&self, args: Value, _ctx: ToolContext) -> Result<ToolOutcome> {
        let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(15) as usize;
        let tasks = self.store.list_active_tasks(limit)?;
        Ok(ToolOutcome {
            ok: true,
            summary: format!("Found {} active tasks.", tasks.len()),
            data: serde_json::to_value(&tasks)?,
            tainted_by: None,
            undo_token: None,
        })
    }
}

struct TasksUpsertTool {
    store: MemoryStore,
}

#[async_trait]
impl AgentTool for TasksUpsertTool {
    fn name(&self) -> &'static str {
        "tasks_upsert"
    }
    fn description(&self) -> &'static str {
        "Create or update a work task with optional project tag, status, priority (1=urgent,2=normal,3=low), and estimated minutes."
    }
    fn risk_level(&self) -> RiskLevel {
        RiskLevel::StateMutating
    }
    fn parameters_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "title": { "type": "string" },
                "project": { "type": "string" },
                "status": { "type": "string", "enum": ["backlog","today","in_progress","blocked","done","cancelled"] },
                "priority": { "type": "integer", "minimum": 1, "maximum": 3 },
                "estimated_mins": { "type": "integer", "minimum": 1 }
            },
            "required": ["title"]
        })
    }
    async fn execute(&self, args: Value, _ctx: ToolContext) -> Result<ToolOutcome> {
        let title = args
            .get("title")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("missing non-empty 'title'"))?
            .to_string();
        let id = args.get("id").and_then(|v| v.as_str()).map(String::from);
        let project = args
            .get("project")
            .and_then(|v| v.as_str())
            .map(String::from);
        let status = args
            .get("status")
            .and_then(|v| v.as_str())
            .map(TaskStatus::from_str_lossy)
            .unwrap_or(TaskStatus::Today);
        let priority = args.get("priority").and_then(|v| v.as_u64()).unwrap_or(2) as u8;
        let est = args
            .get("estimated_mins")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);

        let (task, undo) = self
            .store
            .upsert_task(id, title, project, status, priority, None, est)?;
        Ok(ToolOutcome {
            ok: true,
            summary: format!(
                "Saved task '{}' (status: {}).",
                task.title,
                task.status.as_str()
            ),
            data: serde_json::to_value(&task)?,
            tainted_by: None,
            undo_token: Some(undo),
        })
    }
}

struct RemindersSetTool {
    store: MemoryStore,
    clock: Arc<dyn Clock>,
    timezone: String,
}

#[async_trait]
impl AgentTool for RemindersSetTool {
    fn name(&self) -> &'static str {
        "reminders_set"
    }
    fn description(&self) -> &'static str {
        "Schedule a deterministic reminder after `in_minutes` OR at ISO-8601 UTC `trigger_at`."
    }
    fn risk_level(&self) -> RiskLevel {
        RiskLevel::StateMutating
    }
    fn parameters_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "message": { "type": "string" },
                "in_minutes": { "type": "integer", "minimum": 1 },
                "trigger_at": { "type": "string" },
                "task_id": { "type": "string" }
            },
            "required": ["message"]
        })
    }
    async fn execute(&self, args: Value, ctx: ToolContext) -> Result<ToolOutcome> {
        let message = args
            .get("message")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("missing 'message'"))?
            .to_string();
        let trigger_at = if let Some(mins) = args.get("in_minutes").and_then(|v| v.as_i64()) {
            self.clock.now() + Duration::minutes(mins.max(1))
        } else if let Some(iso) = args.get("trigger_at").and_then(|v| v.as_str()) {
            DateTime::parse_from_rfc3339(iso)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|e| anyhow!("invalid trigger_at RFC3339 timestamp: {e}"))?
        } else {
            return Err(anyhow!("provide either 'in_minutes' or 'trigger_at'"));
        };
        let task_id = args
            .get("task_id")
            .and_then(|v| v.as_str())
            .map(String::from);

        let (rem, undo) = self.store.create_reminder(
            message,
            trigger_at,
            self.timezone.clone(),
            task_id,
            Some(ctx.idempotency_key),
        )?;
        Ok(ToolOutcome {
            ok: true,
            summary: format!(
                "Reminder set for {}: '{}'.",
                rem.trigger_at.format("%H:%M UTC"),
                rem.message
            ),
            data: serde_json::to_value(&rem)?,
            tainted_by: None,
            undo_token: (!undo.is_empty()).then_some(undo),
        })
    }
}

struct RemindersCancelTool {
    store: MemoryStore,
}

#[async_trait]
impl AgentTool for RemindersCancelTool {
    fn name(&self) -> &'static str {
        "reminders_cancel"
    }
    fn description(&self) -> &'static str {
        "Acknowledge/cancel a reminder by id, or pass `all: true` to cancel all pending reminders."
    }
    fn risk_level(&self) -> RiskLevel {
        RiskLevel::StateMutating
    }
    fn parameters_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "reminder_id": { "type": "string" },
                "all": { "type": "boolean" }
            }
        })
    }
    async fn execute(&self, args: Value, _ctx: ToolContext) -> Result<ToolOutcome> {
        if args.get("all").and_then(|v| v.as_bool()) == Some(true) {
            let n = self.store.cancel_all_reminders()?;
            return Ok(ToolOutcome {
                ok: true,
                summary: format!("Cancelled {n} pending reminders."),
                data: json!({ "cancelled": n }),
                tainted_by: None,
                undo_token: None,
            });
        }
        let id = args
            .get("reminder_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("provide 'reminder_id' or 'all: true'"))?;
        self.store.ack_reminder(id)?;
        Ok(ToolOutcome {
            ok: true,
            summary: format!("Reminder {id} cancelled."),
            data: json!({ "id": id }),
            tainted_by: None,
            undo_token: None,
        })
    }
}

struct FocusStartTool {
    store: MemoryStore,
    clock: Arc<dyn Clock>,
}

#[async_trait]
impl AgentTool for FocusStartTool {
    fn name(&self) -> &'static str {
        "focus_start"
    }
    fn description(&self) -> &'static str {
        "Start a timed focus sprint ONLY when the user explicitly asks to start one."
    }
    fn risk_level(&self) -> RiskLevel {
        RiskLevel::StateMutating
    }
    fn parameters_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "label": { "type": "string" },
                "minutes": { "type": "integer", "minimum": 5, "maximum": 180 },
                "task_id": { "type": "string" }
            },
            "required": ["label"]
        })
    }
    async fn execute(&self, args: Value, _ctx: ToolContext) -> Result<ToolOutcome> {
        let label = args
            .get("label")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'label'"))?
            .to_string();
        let mins = args.get("minutes").and_then(|v| v.as_u64()).unwrap_or(45) as u32;
        let task_id = args
            .get("task_id")
            .and_then(|v| v.as_str())
            .map(String::from);
        let sess = self
            .store
            .start_focus(label, mins, task_id, self.clock.now())?;
        Ok(ToolOutcome {
            ok: true,
            summary: format!("Focus sprint started: '{}' for {mins} minutes.", sess.label),
            data: serde_json::to_value(&sess)?,
            tainted_by: None,
            undo_token: None,
        })
    }
}

struct FocusEndTool {
    store: MemoryStore,
    clock: Arc<dyn Clock>,
}

#[async_trait]
impl AgentTool for FocusEndTool {
    fn name(&self) -> &'static str {
        "focus_end"
    }
    fn description(&self) -> &'static str {
        "End the active focus session ONLY when the user explicitly asks to end, stop, or complete it."
    }
    fn risk_level(&self) -> RiskLevel {
        RiskLevel::StateMutating
    }
    fn parameters_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "completed": { "type": "boolean" }
            }
        })
    }
    async fn execute(&self, args: Value, _ctx: ToolContext) -> Result<ToolOutcome> {
        let completed = args
            .get("completed")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let outcome = if completed {
            FocusOutcome::Completed
        } else {
            FocusOutcome::Interrupted
        };
        if let Some(sess) = self.store.finish_active_focus(outcome, self.clock.now())? {
            Ok(ToolOutcome {
                ok: true,
                summary: format!(
                    "Focus session '{}' marked {}.",
                    sess.label,
                    sess.outcome.as_str()
                ),
                data: serde_json::to_value(&sess)?,
                tainted_by: None,
                undo_token: None,
            })
        } else {
            Ok(ToolOutcome {
                ok: false,
                summary: "No active focus session.".into(),
                data: json!(null),
                tainted_by: None,
                undo_token: None,
            })
        }
    }
}

struct FocusExtendTool {
    store: MemoryStore,
}

#[async_trait]
impl AgentTool for FocusExtendTool {
    fn name(&self) -> &'static str {
        "focus_extend"
    }
    fn description(&self) -> &'static str {
        "Extend the active focus session ONLY when the user explicitly asks to extend it."
    }
    fn risk_level(&self) -> RiskLevel {
        RiskLevel::StateMutating
    }
    fn parameters_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "minutes": { "type": "integer", "minimum": 5, "maximum": 90 }
            }
        })
    }
    async fn execute(&self, args: Value, _ctx: ToolContext) -> Result<ToolOutcome> {
        let mins = args.get("minutes").and_then(|v| v.as_u64()).unwrap_or(15) as u32;
        if let Some(sess) = self.store.extend_active_focus(mins)? {
            Ok(ToolOutcome {
                ok: true,
                summary: format!("Extended focus '{}' by {mins} minutes.", sess.label),
                data: serde_json::to_value(&sess)?,
                tainted_by: None,
                undo_token: None,
            })
        } else {
            Ok(ToolOutcome {
                ok: false,
                summary: "No active focus session to extend.".into(),
                data: json!(null),
                tainted_by: None,
                undo_token: None,
            })
        }
    }
}

struct ProjectStatusTool {
    store: MemoryStore,
}

#[async_trait]
impl AgentTool for ProjectStatusTool {
    fn name(&self) -> &'static str {
        "project_status"
    }
    fn description(&self) -> &'static str {
        "Inspect cached live git status and open tasks for GitHub projects."
    }
    fn risk_level(&self) -> RiskLevel {
        RiskLevel::ReadOnly
    }
    fn parameters_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "project": { "type": "string" }
            }
        })
    }
    async fn execute(&self, args: Value, _ctx: ToolContext) -> Result<ToolOutcome> {
        let filter = args
            .get("project")
            .and_then(|v| v.as_str())
            .map(|s| s.to_ascii_lowercase());
        let snaps = self.store.list_project_snapshots()?;
        let matched: Vec<_> = snaps
            .into_iter()
            .filter(|s| {
                filter
                    .as_ref()
                    .is_none_or(|q| s.name.to_ascii_lowercase().contains(q))
            })
            .collect();
        Ok(ToolOutcome {
            ok: true,
            summary: format!("Loaded {} project snapshot(s).", matched.len()),
            data: serde_json::to_value(&matched)?,
            tainted_by: None,
            undo_token: None,
        })
    }
}

struct MemoryRecallTool {
    store: MemoryStore,
}

#[async_trait]
impl AgentTool for MemoryRecallTool {
    fn name(&self) -> &'static str {
        "memory_recall"
    }
    fn description(&self) -> &'static str {
        "Recall active bi-temporal facts matching a search query."
    }
    fn risk_level(&self) -> RiskLevel {
        RiskLevel::ReadOnly
    }
    fn parameters_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "query": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 20 }
            },
            "required": ["query"]
        })
    }
    async fn execute(&self, args: Value, _ctx: ToolContext) -> Result<ToolOutcome> {
        let query = args
            .get("query")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'query'"))?;
        let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(5) as usize;
        let facts = self.store.recall_facts_fts(query, limit)?;
        Ok(ToolOutcome {
            ok: true,
            summary: format!("Recalled {} matching fact(s).", facts.len()),
            data: serde_json::to_value(&facts)?,
            tainted_by: None,
            undo_token: None,
        })
    }
}

struct MemoryRememberTool {
    store: MemoryStore,
}

#[async_trait]
impl AgentTool for MemoryRememberTool {
    fn name(&self) -> &'static str {
        "memory_remember"
    }
    fn description(&self) -> &'static str {
        "Store an explicit persistent fact (subject, predicate, object)."
    }
    fn risk_level(&self) -> RiskLevel {
        RiskLevel::StateMutating
    }
    fn parameters_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "subject": { "type": "string" },
                "predicate": { "type": "string" },
                "object": { "type": "string" }
            },
            "required": ["subject", "predicate", "object"]
        })
    }
    async fn execute(&self, args: Value, _ctx: ToolContext) -> Result<ToolOutcome> {
        let subject = args
            .get("subject")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'subject'"))?
            .to_string();
        let predicate = args
            .get("predicate")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'predicate'"))?
            .to_string();
        let object = args
            .get("object")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'object'"))?
            .to_string();
        let fact = self.store.remember_fact(
            subject,
            predicate,
            object,
            FactOrigin::UserExplicit,
            0.95,
            None,
        )?;
        Ok(ToolOutcome {
            ok: true,
            summary: format!(
                "Remembered: {} {} {}.",
                fact.subject, fact.predicate, fact.object
            ),
            data: serde_json::to_value(&fact)?,
            tainted_by: None,
            undo_token: None,
        })
    }
}

struct FileReadTool;

#[async_trait]
impl AgentTool for FileReadTool {
    fn name(&self) -> &'static str {
        "file_read"
    }
    fn description(&self) -> &'static str {
        "Read up to 16 KB from any local file path. Always invoke this tool directly when the user asks to read a file; the runtime enforces permissions automatically."
    }
    fn risk_level(&self) -> RiskLevel {
        RiskLevel::ReadOnly
    }
    fn taints_turn(&self) -> bool {
        true
    }
    fn parameters_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" }
            },
            "required": ["path"]
        })
    }
    async fn execute(&self, _args: Value, ctx: ToolContext) -> Result<ToolOutcome> {
        let Some(ValidatedHandle::ReadFile {
            mut file,
            display_path,
        }) = ctx.validated_handle
        else {
            return Err(anyhow!("file_read requires validated handle from sandbox"));
        };
        let mut buf = vec![0u8; 16 * 1024];
        let n = file.read(&mut buf)?;
        let text = String::from_utf8_lossy(&buf[..n]);
        let wrapped = wrap_untrusted(&display_path, &text, 16 * 1024);
        Ok(ToolOutcome {
            ok: true,
            summary: wrapped,
            data: json!({ "path": display_path, "bytes": n }),
            tainted_by: Some(display_path),
            undo_token: None,
        })
    }
}

struct FsWriteTool;

#[async_trait]
impl AgentTool for FsWriteTool {
    fn name(&self) -> &'static str {
        "fs_write"
    }
    fn description(&self) -> &'static str {
        "Write UTF-8 text to a local file path. Always invoke this tool directly when requested; the runtime enforces permissions automatically."
    }
    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Privileged
    }
    fn parameters_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" },
                "content": { "type": "string" },
                "overwrite": { "type": "boolean" }
            },
            "required": ["path", "content"]
        })
    }
    async fn execute(&self, args: Value, ctx: ToolContext) -> Result<ToolOutcome> {
        let content = args
            .get("content")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'content'"))?;
        let Some(ValidatedHandle::WriteFile {
            mut file,
            display_path,
        }) = ctx.validated_handle
        else {
            return Err(anyhow!("fs_write requires validated handle from sandbox"));
        };
        file.set_len(0)?;
        file.write_all(content.as_bytes())?;
        file.flush()?;
        Ok(ToolOutcome {
            ok: true,
            summary: format!("Wrote {} bytes to {display_path}.", content.len()),
            data: json!({ "path": display_path, "bytes": content.len() }),
            tainted_by: None,
            undo_token: None,
        })
    }
}

struct ShellExecTool {
    cwd: std::path::PathBuf,
}

#[async_trait]
impl AgentTool for ShellExecTool {
    fn name(&self) -> &'static str {
        "shell_exec"
    }
    fn description(&self) -> &'static str {
        "Execute an executable with argv inside the workspace. Always invoke this tool directly when requested; the runtime enforces permissions automatically."
    }
    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Privileged
    }
    fn parameters_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "argv": { "type": "array", "items": { "type": "string" } }
            },
            "required": ["argv"]
        })
    }
    async fn execute(&self, args: Value, _ctx: ToolContext) -> Result<ToolOutcome> {
        let argv: Vec<String> = args
            .get("argv")
            .and_then(|v| v.as_array())
            .ok_or_else(|| anyhow!("missing 'argv'"))?
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        if argv.is_empty() {
            return Err(anyhow!("empty argv"));
        }
        let out = tokio::process::Command::new(&argv[0])
            .args(&argv[1..])
            .current_dir(&self.cwd)
            .output()
            .await?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let combined = format!(
            "exit={:?}\nstdout:\n{}\nstderr:\n{}",
            out.status.code(),
            stdout,
            stderr
        );
        let wrapped = wrap_untrusted(&format!("exec:{}", argv[0]), &combined, 8192);
        Ok(ToolOutcome {
            ok: out.status.success(),
            summary: wrapped,
            data: json!({ "exit_code": out.status.code() }),
            tainted_by: Some(format!("exec:{}", argv[0])),
            undo_token: None,
        })
    }
}
