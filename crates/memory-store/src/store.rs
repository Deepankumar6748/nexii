use anyhow::{Context, Result};
use chrono::{DateTime, Duration, TimeZone, Utc};
use core_types::{
    BiTemporalFact, FactOrigin, FocusOutcome, FocusSession, OutboxEvent, ProjectSnapshot, Reminder,
    ReminderStatus, Task, TaskStatus,
};
use policy::{AuditRecordInput, compute_chain_hash, verify_chain};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

use crate::migrations::migrations;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityRecord {
    pub id: String,
    pub canonical_name: String,
    pub kind: String,
    pub aliases: Vec<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct MemoryStore {
    conn: Arc<Mutex<Connection>>,
}

impl MemoryStore {
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self> {
        if let Some(parent) = db_path.as_ref().parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut conn = Connection::open(db_path.as_ref())
            .with_context(|| format!("opening SQLite DB {}", db_path.as_ref().display()))?;
        Self::configure_and_migrate(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let mut conn = Connection::open_in_memory()?;
        Self::configure_and_migrate(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn configure_and_migrate(conn: &mut Connection) -> Result<()> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        migrations()
            .to_latest(conn)
            .context("applying SQLite migrations")?;
        Ok(())
    }

    pub fn integrity_check(&self) -> Result<()> {
        let guard = self.conn.lock().expect("db mutex");
        let res: String = guard.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if res != "ok" {
            return Err(anyhow::anyhow!("SQLite integrity check failed: {res}"));
        }
        Ok(())
    }

    /// Creates a consistent backup via SQLite `VACUUM INTO` (safe with WAL).
    pub fn backup_vacuum_into(&self, dest: impl AsRef<Path>) -> Result<()> {
        if let Some(p) = dest.as_ref().parent() {
            std::fs::create_dir_all(p)?;
        }
        if dest.as_ref().exists() {
            std::fs::remove_file(dest.as_ref())?;
        }
        let guard = self.conn.lock().expect("db mutex");
        let dest_str = dest.as_ref().to_string_lossy().replace('\'', "''");
        guard.execute(&format!("VACUUM INTO '{dest_str}'"), [])?;
        Ok(())
    }

    // --- Tasks ---

    pub fn upsert_task(
        &self,
        id: Option<String>,
        title: String,
        project: Option<String>,
        status: TaskStatus,
        priority: u8,
        due_at: Option<DateTime<Utc>>,
        estimated_mins: Option<u32>,
    ) -> Result<(Task, String)> {
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        let now = Utc::now();
        let now_ts = now.timestamp();
        let explicit_id = id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let task_id = match explicit_id {
            Some(eid) => eid,
            None => tx
                .query_row(
                    "SELECT id FROM tasks
                     WHERE LOWER(title) = LOWER(?1)
                       AND status IN ('today', 'in_progress', 'blocked', 'backlog')
                     ORDER BY updated_at DESC, rowid DESC LIMIT 1",
                    params![title.trim()],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
        };

        let prev: Option<Task> = tx
            .query_row(
                "SELECT id, project, title, status, priority, due_at, estimated_mins, created_at, updated_at FROM tasks WHERE id = ?1",
                params![task_id],
                row_to_task,
            )
            .optional()?;
        let prev_json = prev
            .as_ref()
            .map(|t| serde_json::to_string(t).unwrap_or_default());

        let created_at = prev.as_ref().map_or(now, |p| p.created_at);
        tx.execute(
            "INSERT INTO tasks (id, project, title, status, priority, due_at, estimated_mins, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
               project = excluded.project,
               title = excluded.title,
               status = excluded.status,
               priority = excluded.priority,
               due_at = excluded.due_at,
               estimated_mins = excluded.estimated_mins,
               updated_at = excluded.updated_at",
            params![
                task_id,
                project,
                title,
                status.as_str(),
                priority as i64,
                due_at.map(|d| d.timestamp()),
                estimated_mins.map(|m| m as i64),
                created_at.timestamp(),
                now_ts
            ],
        )?;

        let undo_token = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO undo_log (token, entity_table, entity_id, previous_json, created_at, expires_at)
             VALUES (?1, 'tasks', ?2, ?3, ?4, ?5)",
            params![
                undo_token,
                task_id,
                prev_json,
                now_ts,
                now_ts + 300
            ],
        )?;
        tx.commit()?;

        Ok((
            Task {
                id: task_id,
                project,
                title,
                status,
                priority,
                due_at,
                estimated_mins,
                created_at,
                updated_at: now,
            },
            undo_token,
        ))
    }

    pub fn list_active_tasks(&self, limit: usize) -> Result<Vec<Task>> {
        let guard = self.conn.lock().expect("db mutex");
        let mut stmt = guard.prepare(
            "SELECT id, project, title, status, priority, due_at, estimated_mins, created_at, updated_at
             FROM tasks
             WHERE status IN ('today', 'in_progress', 'blocked', 'backlog')
             ORDER BY priority ASC, updated_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], row_to_task)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    fn transition_active_task_by_query(
        &self,
        query: &str,
        target: TaskStatus,
    ) -> Result<Option<(Task, String)>> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let q = trimmed.to_ascii_lowercase();
        let tasks = self.list_active_tasks(50)?;
        let found = tasks
            .iter()
            .find(|t| t.title.eq_ignore_ascii_case(trimmed) || t.id == trimmed)
            .or_else(|| {
                tasks
                    .iter()
                    .find(|t| t.title.to_ascii_lowercase().contains(&q))
            })
            .cloned();
        if let Some(t) = found {
            let (updated, undo) = self.upsert_task(
                Some(t.id),
                t.title,
                t.project,
                target,
                t.priority,
                t.due_at,
                t.estimated_mins,
            )?;
            Ok(Some((updated, undo)))
        } else {
            Ok(None)
        }
    }

    pub fn mark_task_done_by_query(&self, query: &str) -> Result<Option<(Task, String)>> {
        self.transition_active_task_by_query(query, TaskStatus::Done)
    }

    pub fn cancel_task_by_query(&self, query: &str) -> Result<Option<(Task, String)>> {
        self.transition_active_task_by_query(query, TaskStatus::Cancelled)
    }

    pub fn apply_undo(&self, token: Option<&str>) -> Result<Option<String>> {
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        let now_ts = Utc::now().timestamp();

        let row: Option<(String, String, String, Option<String>)> = if let Some(tok) = token {
            tx.query_row(
                "SELECT token, entity_table, entity_id, previous_json FROM undo_log
                 WHERE token = ?1 AND used = 0 AND expires_at >= ?2",
                params![tok, now_ts],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
        } else {
            tx.query_row(
                "SELECT token, entity_table, entity_id, previous_json FROM undo_log
                 WHERE used = 0 AND expires_at >= ?1
                 ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![now_ts],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
        };

        let Some((tok, table, entity_id, prev_json)) = row else {
            return Ok(None);
        };

        let msg = match table.as_str() {
            "tasks" => {
                if let Some(prev_raw) = prev_json {
                    let prev: Task = serde_json::from_str(&prev_raw)?;
                    tx.execute(
                        "UPDATE tasks SET project = ?2, title = ?3, status = ?4, priority = ?5, due_at = ?6, estimated_mins = ?7, updated_at = ?8 WHERE id = ?1",
                        params![
                            prev.id,
                            prev.project,
                            prev.title,
                            prev.status.as_str(),
                            prev.priority as i64,
                            prev.due_at.map(|d| d.timestamp()),
                            prev.estimated_mins.map(|m| m as i64),
                            now_ts,
                        ],
                    )?;
                    format!("Restored task '{}'", prev.title)
                } else {
                    tx.execute("DELETE FROM tasks WHERE id = ?1", params![entity_id])?;
                    "Removed newly created task".to_string()
                }
            }
            "reminders" => {
                tx.execute(
                    "DELETE FROM outbox_events WHERE id = ?1",
                    params![entity_id],
                )?;
                tx.execute("DELETE FROM reminders WHERE id = ?1", params![entity_id])?;
                "Cancelled newly created reminder".to_string()
            }
            _ => return Ok(None),
        };

        tx.execute(
            "UPDATE undo_log SET used = 1 WHERE token = ?1",
            params![tok],
        )?;
        tx.commit()?;
        Ok(Some(msg))
    }

    // --- Reminders & Outbox (Atomic + Idempotent) ---

    pub fn create_reminder(
        &self,
        message: String,
        trigger_at: DateTime<Utc>,
        timezone: String,
        task_id: Option<String>,
        idempotency_key: Option<String>,
    ) -> Result<(Reminder, String)> {
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;

        if let Some(ref key) = idempotency_key {
            if let Some(existing) = tx
                .query_row(
                    "SELECT id, task_id, message, trigger_at, timezone, rrule, status, fired_at
                     FROM reminders WHERE idempotency_key = ?1",
                    params![key],
                    row_to_reminder,
                )
                .optional()?
            {
                return Ok((existing, String::new()));
            }
        }

        let now = Utc::now();
        let rem_id = Uuid::new_v4().to_string();
        let rem = Reminder {
            id: rem_id.clone(),
            task_id: task_id.clone(),
            message: message.clone(),
            trigger_at,
            timezone: timezone.clone(),
            rrule: None,
            status: ReminderStatus::Pending,
            fired_at: None,
        };

        tx.execute(
            "INSERT INTO reminders (id, task_id, message, trigger_at, timezone, rrule, status, fired_at, idempotency_key)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, 'pending', NULL, ?6)",
            params![
                rem.id,
                rem.task_id,
                rem.message,
                rem.trigger_at.timestamp(),
                rem.timezone,
                idempotency_key
            ],
        )?;

        let payload = serde_json::to_string(&rem)?;
        tx.execute(
            "INSERT INTO outbox_events (id, kind, payload, due_at, status, idempotency_key, created_at)
             VALUES (?1, 'reminder', ?2, ?3, 'pending', ?4, ?5)",
            params![
                rem.id,
                payload,
                rem.trigger_at.timestamp(),
                idempotency_key,
                now.timestamp()
            ],
        )?;

        let undo_token = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO undo_log (token, entity_table, entity_id, previous_json, created_at, expires_at)
             VALUES (?1, 'reminders', ?2, NULL, ?3, ?4)",
            params![undo_token, rem.id, now.timestamp(), now.timestamp() + 300],
        )?;
        tx.commit()?;
        Ok((rem, undo_token))
    }

    pub fn list_pending_reminders(&self, limit: usize) -> Result<Vec<Reminder>> {
        let guard = self.conn.lock().expect("db mutex");
        let mut stmt = guard.prepare(
            "SELECT id, task_id, message, trigger_at, timezone, rrule, status, fired_at
             FROM reminders
             WHERE status IN ('pending', 'snoozed')
             ORDER BY trigger_at ASC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], row_to_reminder)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn next_due_outbox_at(&self) -> Result<Option<DateTime<Utc>>> {
        let guard = self.conn.lock().expect("db mutex");
        let ts: Option<i64> = guard
            .query_row(
                "SELECT MIN(due_at) FROM outbox_events WHERE status IN ('pending', 'snoozed')",
                [],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        Ok(ts.and_then(|s| Utc.timestamp_opt(s, 0).single()))
    }

    pub fn fetch_due_outbox(&self, now: DateTime<Utc>) -> Result<Vec<OutboxEvent>> {
        let guard = self.conn.lock().expect("db mutex");
        let mut stmt = guard.prepare(
            "SELECT id, kind, payload, due_at, status, idempotency_key, created_at
             FROM outbox_events
             WHERE status IN ('pending', 'snoozed') AND due_at <= ?1
             ORDER BY due_at ASC",
        )?;
        let rows = stmt
            .query_map(params![now.timestamp()], |r| {
                let due_ts: i64 = r.get(3)?;
                let st_str: String = r.get(4)?;
                let cr_ts: i64 = r.get(6)?;
                Ok(OutboxEvent {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    payload: r.get(2)?,
                    due_at: Utc.timestamp_opt(due_ts, 0).single().unwrap_or(now),
                    status: ReminderStatus::from_str_lossy(&st_str),
                    idempotency_key: r.get(5)?,
                    created_at: Utc.timestamp_opt(cr_ts, 0).single().unwrap_or(now),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn mark_reminder_delivered(&self, id: &str, now: DateTime<Utc>) -> Result<()> {
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        tx.execute(
            "UPDATE outbox_events SET status = 'delivered' WHERE id = ?1",
            params![id],
        )?;
        tx.execute(
            "UPDATE reminders SET status = 'delivered', fired_at = ?2 WHERE id = ?1",
            params![id, now.timestamp()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn snooze_reminder(&self, id: &str, mins: u32, now: DateTime<Utc>) -> Result<()> {
        let new_due = (now + Duration::minutes(mins as i64)).timestamp();
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        tx.execute(
            "UPDATE outbox_events SET status = 'snoozed', due_at = ?2 WHERE id = ?1",
            params![id, new_due],
        )?;
        tx.execute(
            "UPDATE reminders SET status = 'snoozed', trigger_at = ?2 WHERE id = ?1",
            params![id, new_due],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn ack_reminder(&self, id: &str) -> Result<()> {
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        tx.execute(
            "UPDATE outbox_events SET status = 'acked' WHERE id = ?1",
            params![id],
        )?;
        tx.execute(
            "UPDATE reminders SET status = 'acked' WHERE id = ?1",
            params![id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn cancel_all_reminders(&self) -> Result<usize> {
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        let n = tx.execute(
            "UPDATE reminders SET status = 'acked' WHERE status IN ('pending', 'snoozed')",
            [],
        )?;
        tx.execute(
            "UPDATE outbox_events SET status = 'acked' WHERE status IN ('pending', 'snoozed')",
            [],
        )?;
        tx.commit()?;
        Ok(n)
    }

    /// Coalesces overdue reminders (due more than `grace_secs` ago) on startup/recovery.
    pub fn coalesce_overdue_reminders(
        &self,
        now: DateTime<Utc>,
        grace_secs: i64,
    ) -> Result<Vec<Reminder>> {
        let cutoff = now.timestamp() - grace_secs;
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        let overdue = {
            let mut stmt = tx.prepare(
                "SELECT id, task_id, message, trigger_at, timezone, rrule, status, fired_at
                 FROM reminders
                 WHERE status IN ('pending', 'snoozed') AND trigger_at < ?1
                 ORDER BY trigger_at ASC",
            )?;
            stmt.query_map(params![cutoff], row_to_reminder)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        for r in &overdue {
            tx.execute(
                "UPDATE reminders SET status = 'coalesced', fired_at = ?2 WHERE id = ?1",
                params![r.id, now.timestamp()],
            )?;
            tx.execute(
                "UPDATE outbox_events SET status = 'coalesced' WHERE id = ?1",
                params![r.id],
            )?;
        }
        tx.commit()?;
        Ok(overdue)
    }

    // --- Focus Sessions ---

    pub fn start_focus(
        &self,
        label: String,
        mins: u32,
        task_id: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<FocusSession> {
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        // Interrupt any previously running focus cleanly
        tx.execute(
            "UPDATE focus_sessions SET outcome = 'interrupted', actual_end_at = ?1 WHERE outcome IN ('running','extended')",
            params![now.timestamp()],
        )?;
        let session = FocusSession {
            id: Uuid::new_v4().to_string(),
            task_id,
            label,
            started_at: now,
            planned_end_at: now + Duration::minutes(mins as i64),
            actual_end_at: None,
            outcome: FocusOutcome::Running,
        };
        tx.execute(
            "INSERT INTO focus_sessions (id, task_id, label, started_at, planned_end_at, actual_end_at, outcome)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, 'running')",
            params![
                session.id,
                session.task_id,
                session.label,
                session.started_at.timestamp(),
                session.planned_end_at.timestamp(),
            ],
        )?;
        tx.commit()?;
        Ok(session)
    }

    pub fn active_focus(&self) -> Result<Option<FocusSession>> {
        let guard = self.conn.lock().expect("db mutex");
        let sess = guard
            .query_row(
                "SELECT id, task_id, label, started_at, planned_end_at, actual_end_at, outcome
                 FROM focus_sessions
                 WHERE outcome IN ('running', 'extended')
                 ORDER BY started_at DESC LIMIT 1",
                [],
                row_to_focus,
            )
            .optional()?;
        Ok(sess)
    }

    pub fn extend_active_focus(&self, extra_mins: u32) -> Result<Option<FocusSession>> {
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        let cur: Option<FocusSession> = tx
            .query_row(
                "SELECT id, task_id, label, started_at, planned_end_at, actual_end_at, outcome
                 FROM focus_sessions WHERE outcome IN ('running','extended') ORDER BY started_at DESC LIMIT 1",
                [],
                row_to_focus,
            )
            .optional()?;
        let Some(mut s) = cur else {
            return Ok(None);
        };
        s.planned_end_at += Duration::minutes(extra_mins as i64);
        s.outcome = FocusOutcome::Extended;
        tx.execute(
            "UPDATE focus_sessions SET planned_end_at = ?2, outcome = 'extended' WHERE id = ?1",
            params![s.id, s.planned_end_at.timestamp()],
        )?;
        tx.commit()?;
        Ok(Some(s))
    }

    pub fn finish_active_focus(
        &self,
        outcome: FocusOutcome,
        now: DateTime<Utc>,
    ) -> Result<Option<FocusSession>> {
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        let cur: Option<FocusSession> = tx
            .query_row(
                "SELECT id, task_id, label, started_at, planned_end_at, actual_end_at, outcome
                 FROM focus_sessions WHERE outcome IN ('running','extended') ORDER BY started_at DESC LIMIT 1",
                [],
                row_to_focus,
            )
            .optional()?;
        let Some(mut s) = cur else {
            return Ok(None);
        };
        s.actual_end_at = Some(now);
        s.outcome = outcome;
        tx.execute(
            "UPDATE focus_sessions SET outcome = ?2, actual_end_at = ?3 WHERE id = ?1",
            params![s.id, outcome.as_str(), now.timestamp()],
        )?;
        tx.commit()?;
        Ok(Some(s))
    }

    // --- Audit Hash Chain ---

    pub fn append_audit_receipt(&self, rec: &AuditRecordInput) -> Result<String> {
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        let prev_hash: String = tx
            .query_row(
                "SELECT hash FROM audit_receipts ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "GENESIS".to_string());
        let hash = compute_chain_hash(&prev_hash, rec);
        tx.execute(
            "INSERT INTO audit_receipts (ts, capability, args_hash, decision, channel, turn_id, tainted, prev_hash, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                rec.ts,
                rec.capability,
                rec.args_hash,
                rec.decision,
                rec.channel,
                rec.turn_id,
                i64::from(rec.tainted),
                prev_hash,
                hash
            ],
        )?;
        tx.commit()?;
        Ok(hash)
    }

    pub fn verify_audit_chain(&self) -> Result<bool> {
        let guard = self.conn.lock().expect("db mutex");
        let mut stmt = guard.prepare(
            "SELECT prev_hash, ts, capability, args_hash, decision, channel, turn_id, tainted, hash
             FROM audit_receipts ORDER BY id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let prev_hash: String = r.get(0)?;
                let input = AuditRecordInput {
                    ts: r.get(1)?,
                    capability: r.get(2)?,
                    args_hash: r.get(3)?,
                    decision: r.get(4)?,
                    channel: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                    turn_id: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                    tainted: r.get::<_, i64>(7)? != 0,
                };
                let hash: String = r.get(8)?;
                Ok((prev_hash, input, hash))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(verify_chain(&rows))
    }

    // --- Paired Devices ---

    pub fn save_paired_device(
        &self,
        device_id: &str,
        name: &str,
        device_key_hex: &str,
        cert_sha256: &str,
        expires_at: DateTime<Utc>,
        role: &str,
    ) -> Result<()> {
        let guard = self.conn.lock().expect("db mutex");
        guard.execute(
            "INSERT INTO devices (id, name, device_key_hex, cert_sha256, paired_at, revoked_at, expires_at, role)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7)",
            params![
                device_id,
                name,
                device_key_hex,
                cert_sha256,
                Utc::now().timestamp(),
                expires_at.timestamp(),
                role,
            ],
        )?;
        Ok(())
    }

    pub fn get_active_device(
        &self,
        device_id: &str,
    ) -> Result<Option<(String, DateTime<Utc>, String)>> {
        let guard = self.conn.lock().expect("db mutex");
        let row = guard
            .query_row(
                "SELECT device_key_hex, expires_at, role FROM devices
                 WHERE id = ?1 AND revoked_at IS NULL AND expires_at > ?2",
                params![device_id, Utc::now().timestamp()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(key, ts, role)| {
            Utc.timestamp_opt(ts, 0)
                .single()
                .map(|expires| (key, expires, role))
                .ok_or_else(|| anyhow::anyhow!("invalid device expiry timestamp"))
        })
        .transpose()
    }

    pub fn revoke_device(&self, device_id: &str) -> Result<bool> {
        let guard = self.conn.lock().expect("db mutex");
        let n = guard.execute(
            "UPDATE devices SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
            params![device_id, Utc::now().timestamp()],
        )?;
        Ok(n > 0)
    }

    // --- Bi-Temporal Memory, Fact Staging, Entity Resolver, Vector Recall & Privacy ---

    pub fn upsert_entity(
        &self,
        canonical_name: &str,
        kind: &str,
        aliases: &[String],
    ) -> Result<EntityRecord> {
        let canonical = canonical_name.trim().to_string();
        let mut dedup_aliases: Vec<String> = Vec::new();
        for a in aliases {
            let t = a.trim();
            if !t.is_empty()
                && !t.eq_ignore_ascii_case(&canonical)
                && !dedup_aliases.iter().any(|x| x.eq_ignore_ascii_case(t))
            {
                dedup_aliases.push(t.to_string());
            }
        }
        let now = Utc::now();
        let now_ts = now.timestamp();
        let id = Uuid::new_v4().to_string();
        let aliases_json = serde_json::to_string(&dedup_aliases)?;
        let guard = self.conn.lock().expect("db mutex");
        guard.execute(
            "INSERT INTO entities (id, canonical_name, kind, aliases_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(canonical_name) DO UPDATE SET
               kind = excluded.kind,
               aliases_json = excluded.aliases_json,
               updated_at = excluded.updated_at",
            params![id, canonical, kind.trim(), aliases_json, now_ts],
        )?;
        Ok(EntityRecord {
            id,
            canonical_name: canonical,
            kind: kind.trim().to_string(),
            aliases: dedup_aliases,
            updated_at: now,
        })
    }

    pub fn resolve_entity(&self, mention: &str) -> Result<Option<String>> {
        let guard = self.conn.lock().expect("db mutex");
        resolve_entity_conn(&guard, mention)
    }

    pub fn remember_fact(
        &self,
        subject: String,
        predicate: String,
        object: String,
        origin: FactOrigin,
        confidence: f32,
        source_ref: Option<String>,
    ) -> Result<BiTemporalFact> {
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        let now = Utc::now();
        let now_ts = now.timestamp();
        let subject =
            resolve_entity_conn(&tx, &subject)?.unwrap_or_else(|| subject.trim().to_string());

        // LLM-extracted facts go to staging first (dedup + increment seen_count) unless promoted
        if origin == FactOrigin::LlmExtracted {
            let existing: Option<String> = tx
                .query_row(
                    "SELECT id FROM fact_staging
                     WHERE LOWER(subject) = LOWER(?1) AND LOWER(predicate) = LOWER(?2) AND LOWER(object) = LOWER(?3)
                     LIMIT 1",
                    params![subject, predicate, object],
                    |r| r.get(0),
                )
                .optional()?;
            let st_id = if let Some(eid) = existing {
                tx.execute(
                    "UPDATE fact_staging
                     SET seen_count = seen_count + 1,
                         confidence = MAX(confidence, ?2),
                         source_ref = COALESCE(?3, source_ref),
                         updated_at = ?4
                     WHERE id = ?1",
                    params![eid, confidence, source_ref, now_ts],
                )?;
                eid
            } else {
                let new_id = Uuid::new_v4().to_string();
                tx.execute(
                    "INSERT INTO fact_staging (id, subject, predicate, object, confidence, source_ref, seen_count, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7)",
                    params![new_id, subject, predicate, object, confidence, source_ref, now_ts],
                )?;
                new_id
            };
            tx.commit()?;
            return Ok(BiTemporalFact {
                id: st_id,
                subject,
                predicate,
                object,
                origin,
                confidence,
                source_ref,
                valid_from: now,
                valid_to: None,
                recorded_at: now,
            });
        }

        let fact = insert_active_fact_tx(
            &tx, subject, predicate, object, origin, confidence, source_ref, now,
        )?;
        tx.commit()?;
        Ok(fact)
    }

    pub fn promote_staged_facts(
        &self,
        min_seen: i64,
        min_confidence: f32,
    ) -> Result<Vec<BiTemporalFact>> {
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        let now = Utc::now();
        let rows: Vec<(String, String, String, String, f32, Option<String>)> = {
            let mut stmt = tx.prepare(
                "SELECT id, subject, predicate, object, confidence, source_ref
                 FROM fact_staging
                 WHERE seen_count >= ?1 OR confidence >= ?2
                 ORDER BY updated_at ASC",
            )?;
            stmt.query_map(params![min_seen, min_confidence], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };

        let mut promoted = Vec::with_capacity(rows.len());
        for (st_id, subject, predicate, object, confidence, source_ref) in rows {
            let fact = insert_active_fact_tx(
                &tx,
                subject,
                predicate,
                object,
                FactOrigin::LlmExtracted,
                confidence,
                source_ref,
                now,
            )?;
            tx.execute("DELETE FROM fact_staging WHERE id = ?1", params![st_id])?;
            promoted.push(fact);
        }
        tx.commit()?;
        Ok(promoted)
    }

    pub fn store_fact_embedding(&self, fact_id: &str, model: &str, vec: &[f32]) -> Result<()> {
        if vec.is_empty() {
            return Ok(());
        }
        let guard = self.conn.lock().expect("db mutex");
        let vec_json = serde_json::to_string(vec)?;
        guard.execute(
            "INSERT INTO memory_vectors (fact_id, model, dim, vec_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(fact_id) DO UPDATE SET
               model = excluded.model,
               dim = excluded.dim,
               vec_json = excluded.vec_json,
               updated_at = excluded.updated_at",
            params![
                fact_id,
                model,
                vec.len() as i64,
                vec_json,
                Utc::now().timestamp()
            ],
        )?;
        Ok(())
    }

    pub fn recall_facts_hybrid(
        &self,
        query: &str,
        query_vec: Option<&[f32]>,
        limit: usize,
    ) -> Result<Vec<BiTemporalFact>> {
        let mut results = self.recall_facts_fts(query, limit)?;
        let Some(qvec) = query_vec else {
            return Ok(results);
        };
        if qvec.is_empty() || results.len() >= limit {
            return Ok(results);
        }

        let guard = self.conn.lock().expect("db mutex");
        let mut stmt = guard.prepare(
            "SELECT mf.id, mf.subject, mf.predicate, mf.object, mf.origin, mf.confidence, mf.source_ref, mf.valid_from, mf.valid_to, mf.recorded_at, mv.vec_json
             FROM memory_vectors mv
             JOIN memory_facts mf ON mf.id = mv.fact_id
             WHERE mf.valid_to IS NULL",
        )?;
        let mut scored: Vec<(f32, BiTemporalFact)> = stmt
            .query_map([], |r| {
                let fact = row_to_fact(r)?;
                let vec_raw: String = r.get(10)?;
                Ok((fact, vec_raw))
            })?
            .filter_map(|res| res.ok())
            .filter_map(|(fact, vec_raw)| {
                let vec: Vec<f32> = serde_json::from_str(&vec_raw).ok()?;
                let sim = cosine_similarity(qvec, &vec);
                (sim > 0.35).then_some((sim, fact))
            })
            .collect();
        scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));

        for (_, fact) in scored {
            if results.len() >= limit {
                break;
            }
            if !results.iter().any(|existing| existing.id == fact.id) {
                results.push(fact);
            }
        }
        Ok(results)
    }

    pub fn recall_facts_fts(&self, query: &str, limit: usize) -> Result<Vec<BiTemporalFact>> {
        let guard = self.conn.lock().expect("db mutex");
        let sanitized: String = query
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == ' ' {
                    c
                } else {
                    ' '
                }
            })
            .collect();
        let terms: Vec<String> = sanitized
            .split_whitespace()
            .take(6)
            .map(|t| format!("\"{t}\""))
            .collect();
        if terms.is_empty() {
            return Ok(Vec::new());
        }
        let fts_query = terms.join(" OR ");
        let mut stmt = guard.prepare(
            "SELECT mf.id, mf.subject, mf.predicate, mf.object, mf.origin, mf.confidence, mf.source_ref, mf.valid_from, mf.valid_to, mf.recorded_at
             FROM memory_fts
             JOIN memory_facts mf ON mf.id = memory_fts.fact_id
             WHERE memory_fts MATCH ?1 AND mf.valid_to IS NULL
             ORDER BY mf.confidence DESC, mf.recorded_at DESC
             LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![fts_query, limit as i64], row_to_fact)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn log_conversation_turn(
        &self,
        turn_id: &str,
        role: &str,
        content: &str,
        interrupted: bool,
    ) -> Result<()> {
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        let now_ts = Utc::now().timestamp();
        tx.execute(
            "INSERT INTO conversations (turn_id, role, content, interrupted, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![turn_id, role, content, i64::from(interrupted), now_ts],
        )?;
        tx.execute(
            "INSERT INTO conversations_fts (turn_id, content) VALUES (?1, ?2)",
            params![turn_id, content],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Real deletion (conversations + FTS rows) for privacy command "forget that" / "delete today's transcripts".
    pub fn delete_last_turn(&self) -> Result<usize> {
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        let last_turn: Option<String> = tx
            .query_row(
                "SELECT turn_id FROM conversations ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let Some(tid) = last_turn else {
            return Ok(0);
        };
        let n = tx.execute("DELETE FROM conversations WHERE turn_id = ?1", params![tid])?;
        tx.execute(
            "DELETE FROM conversations_fts WHERE turn_id = ?1",
            params![tid],
        )?;
        tx.commit()?;
        Ok(n)
    }

    pub fn delete_todays_transcripts(&self, now: DateTime<Utc>) -> Result<usize> {
        let start_of_day = now
            .date_naive()
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp();
        let mut guard = self.conn.lock().expect("db mutex");
        let tx = guard.transaction()?;
        let turn_ids: Vec<String> = {
            let mut stmt =
                tx.prepare("SELECT DISTINCT turn_id FROM conversations WHERE created_at >= ?1")?;
            stmt.query_map(params![start_of_day], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let n = tx.execute(
            "DELETE FROM conversations WHERE created_at >= ?1",
            params![start_of_day],
        )?;
        for tid in turn_ids {
            tx.execute(
                "DELETE FROM conversations_fts WHERE turn_id = ?1",
                params![tid],
            )?;
        }
        tx.commit()?;
        Ok(n)
    }

    pub fn upsert_project_snapshot(&self, snap: &ProjectSnapshot) -> Result<()> {
        let guard = self.conn.lock().expect("db mutex");
        let commits_json = serde_json::to_string(&snap.recent_commits)?;
        guard.execute(
            "INSERT INTO project_snapshots (name, path, branch, dirty_files, recent_commits_json, todo_count, captured_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(name) DO UPDATE SET
               path = excluded.path,
               branch = excluded.branch,
               dirty_files = excluded.dirty_files,
               recent_commits_json = excluded.recent_commits_json,
               todo_count = excluded.todo_count,
               captured_at = excluded.captured_at",
            params![
                snap.name,
                snap.path,
                snap.branch,
                snap.dirty_files as i64,
                commits_json,
                snap.todo_count as i64,
                snap.captured_at.timestamp()
            ],
        )?;
        Ok(())
    }

    pub fn list_project_snapshots(&self) -> Result<Vec<ProjectSnapshot>> {
        let guard = self.conn.lock().expect("db mutex");
        let mut stmt = guard.prepare(
            "SELECT name, path, branch, dirty_files, recent_commits_json, todo_count, captured_at
             FROM project_snapshots ORDER BY name ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let commits_raw: String = r.get(4)?;
                let recent_commits: Vec<String> =
                    serde_json::from_str(&commits_raw).unwrap_or_default();
                let ts: i64 = r.get(6)?;
                Ok(ProjectSnapshot {
                    name: r.get(0)?,
                    path: r.get(1)?,
                    branch: r.get(2)?,
                    dirty_files: r.get::<_, i64>(3)? as usize,
                    recent_commits,
                    todo_count: r.get::<_, i64>(5)? as usize,
                    captured_at: Utc.timestamp_opt(ts, 0).single().unwrap_or_else(Utc::now),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}

fn row_to_task(r: &rusqlite::Row<'_>) -> rusqlite::Result<Task> {
    let status_s: String = r.get(3)?;
    let pri: i64 = r.get(4)?;
    let due: Option<i64> = r.get(5)?;
    let est: Option<i64> = r.get(6)?;
    let cr: i64 = r.get(7)?;
    let up: i64 = r.get(8)?;
    Ok(Task {
        id: r.get(0)?,
        project: r.get(1)?,
        title: r.get(2)?,
        status: TaskStatus::from_str_lossy(&status_s),
        priority: pri.clamp(1, 3) as u8,
        due_at: due.and_then(|t| Utc.timestamp_opt(t, 0).single()),
        estimated_mins: est.map(|m| m.max(0) as u32),
        created_at: Utc.timestamp_opt(cr, 0).single().unwrap_or_else(Utc::now),
        updated_at: Utc.timestamp_opt(up, 0).single().unwrap_or_else(Utc::now),
    })
}

fn row_to_reminder(r: &rusqlite::Row<'_>) -> rusqlite::Result<Reminder> {
    let trig: i64 = r.get(3)?;
    let status_s: String = r.get(6)?;
    let fired: Option<i64> = r.get(7)?;
    Ok(Reminder {
        id: r.get(0)?,
        task_id: r.get(1)?,
        message: r.get(2)?,
        trigger_at: Utc.timestamp_opt(trig, 0).single().unwrap_or_else(Utc::now),
        timezone: r.get(4)?,
        rrule: r.get(5)?,
        status: ReminderStatus::from_str_lossy(&status_s),
        fired_at: fired.and_then(|t| Utc.timestamp_opt(t, 0).single()),
    })
}

fn row_to_focus(r: &rusqlite::Row<'_>) -> rusqlite::Result<FocusSession> {
    let st: i64 = r.get(3)?;
    let pe: i64 = r.get(4)?;
    let ae: Option<i64> = r.get(5)?;
    let oc: String = r.get(6)?;
    Ok(FocusSession {
        id: r.get(0)?,
        task_id: r.get(1)?,
        label: r.get(2)?,
        started_at: Utc.timestamp_opt(st, 0).single().unwrap_or_else(Utc::now),
        planned_end_at: Utc.timestamp_opt(pe, 0).single().unwrap_or_else(Utc::now),
        actual_end_at: ae.and_then(|t| Utc.timestamp_opt(t, 0).single()),
        outcome: FocusOutcome::from_str_lossy(&oc),
    })
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let (mut dot, mut na, mut nb) = (0.0f32, 0.0f32, 0.0f32);
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom == 0.0 { 0.0 } else { dot / denom }
}

fn resolve_entity_conn(conn: &Connection, mention: &str) -> Result<Option<String>> {
    let m = mention.trim();
    if m.is_empty() {
        return Ok(None);
    }
    let mut stmt = conn.prepare("SELECT canonical_name, aliases_json FROM entities")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let canonical: String = r.get(0)?;
        if canonical.eq_ignore_ascii_case(m) {
            return Ok(Some(canonical));
        }
        let aliases_raw: String = r.get(1)?;
        if let Ok(aliases) = serde_json::from_str::<Vec<String>>(&aliases_raw) {
            if aliases.iter().any(|a| a.eq_ignore_ascii_case(m)) {
                return Ok(Some(canonical));
            }
        }
    }
    Ok(None)
}

fn insert_active_fact_tx(
    tx: &rusqlite::Transaction<'_>,
    subject: String,
    predicate: String,
    object: String,
    origin: FactOrigin,
    confidence: f32,
    source_ref: Option<String>,
    now: DateTime<Utc>,
) -> Result<BiTemporalFact> {
    let now_ts = now.timestamp();
    tx.execute(
        "UPDATE memory_facts SET valid_to = ?3
         WHERE LOWER(subject) = LOWER(?1) AND LOWER(predicate) = LOWER(?2) AND valid_to IS NULL",
        params![subject, predicate, now_ts],
    )?;

    let id = Uuid::new_v4().to_string();
    let origin_str = match origin {
        FactOrigin::System => "system",
        FactOrigin::UserExplicit => "user_explicit",
        FactOrigin::LlmExtracted => "llm_extracted",
    };
    tx.execute(
        "INSERT INTO memory_facts (id, subject, predicate, object, origin, confidence, source_ref, valid_from, valid_to, recorded_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?8)",
        params![
            id,
            subject,
            predicate,
            object,
            origin_str,
            confidence,
            source_ref,
            now_ts
        ],
    )?;
    let fts_text = format!("{subject} {predicate} {object}");
    tx.execute(
        "INSERT INTO memory_fts (fact_id, content) VALUES (?1, ?2)",
        params![id, fts_text],
    )?;

    Ok(BiTemporalFact {
        id,
        subject,
        predicate,
        object,
        origin,
        confidence,
        source_ref,
        valid_from: now,
        valid_to: None,
        recorded_at: now,
    })
}

fn row_to_fact(r: &rusqlite::Row<'_>) -> rusqlite::Result<BiTemporalFact> {
    let origin_s: String = r.get(4)?;
    let origin = match origin_s.as_str() {
        "system" => FactOrigin::System,
        "user_explicit" => FactOrigin::UserExplicit,
        _ => FactOrigin::LlmExtracted,
    };
    let vf: i64 = r.get(7)?;
    let vt: Option<i64> = r.get(8)?;
    let rec: i64 = r.get(9)?;
    Ok(BiTemporalFact {
        id: r.get(0)?,
        subject: r.get(1)?,
        predicate: r.get(2)?,
        object: r.get(3)?,
        origin,
        confidence: r.get(5)?,
        source_ref: r.get(6)?,
        valid_from: Utc.timestamp_opt(vf, 0).single().unwrap_or_else(Utc::now),
        valid_to: vt.and_then(|t| Utc.timestamp_opt(t, 0).single()),
        recorded_at: Utc.timestamp_opt(rec, 0).single().unwrap_or_else(Utc::now),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn persistence_outbox_bitemporal_undo_and_audit_chain() {
        let tmp = TempDir::new().unwrap();
        let db_file = tmp.path().join("nexii.sqlite3");
        let store = MemoryStore::open(&db_file).unwrap();
        store.integrity_check().unwrap();

        // Task + undo
        let (_task, undo1) = store
            .upsert_task(
                None,
                "Test NexInvo OCR".into(),
                Some("NexInvo".into()),
                TaskStatus::Today,
                1,
                None,
                Some(30),
            )
            .unwrap();
        assert_eq!(store.list_active_tasks(10).unwrap().len(), 1);
        let msg = store.apply_undo(Some(&undo1)).unwrap().unwrap();
        assert!(msg.contains("Removed"));
        assert!(store.list_active_tasks(10).unwrap().is_empty());

        let (task2, _) = store
            .upsert_task(
                None,
                "Ship NexInvo build".into(),
                Some("NexInvo".into()),
                TaskStatus::Today,
                1,
                None,
                Some(30),
            )
            .unwrap();

        // Idempotent reminder + outbox across reopen
        let due = Utc::now() + Duration::minutes(5);
        let (r1, _) = store
            .create_reminder(
                "Check build".into(),
                due,
                "Asia/Kolkata".into(),
                Some(task2.id.clone()),
                Some("idem-1".into()),
            )
            .unwrap();
        let (r2, _) = store
            .create_reminder(
                "Check build".into(),
                due,
                "Asia/Kolkata".into(),
                None,
                Some("idem-1".into()),
            )
            .unwrap();
        assert_eq!(r1.id, r2.id);

        // Reopen simulates brain reboot
        drop(store);
        let reopened = MemoryStore::open(&db_file).unwrap();
        assert_eq!(reopened.list_pending_reminders(10).unwrap().len(), 1);

        // Bi-temporal fact invalidation
        reopened
            .remember_fact(
                "NexInvo".into(),
                "status".into(),
                "in_progress".into(),
                FactOrigin::System,
                1.0,
                None,
            )
            .unwrap();
        reopened
            .remember_fact(
                "NexInvo".into(),
                "status".into(),
                "ready".into(),
                FactOrigin::System,
                1.0,
                None,
            )
            .unwrap();
        let recalled = reopened.recall_facts_fts("NexInvo", 5).unwrap();
        assert_eq!(recalled.len(), 1);
        assert_eq!(recalled[0].object, "ready");

        // Audit chain
        reopened
            .append_audit_receipt(&AuditRecordInput {
                ts: 1,
                capability: "schedule".into(),
                args_hash: "h1".into(),
                decision: "allow".into(),
                channel: "desk".into(),
                turn_id: "t1".into(),
                tainted: false,
            })
            .unwrap();
        assert!(reopened.verify_audit_chain().unwrap());

        // Privacy delete
        reopened
            .log_conversation_turn("t1", "user", "secret phrase", false)
            .unwrap();
        assert_eq!(reopened.delete_last_turn().unwrap(), 1);

        // Backup via VACUUM INTO
        let backup_file = tmp.path().join("backup.sqlite3");
        reopened.backup_vacuum_into(&backup_file).unwrap();
        assert!(backup_file.exists());
    }

    #[test]
    fn upsert_without_id_updates_active_task_and_undo_is_lifo_within_same_second() {
        let tmp = TempDir::new().unwrap();
        let store = MemoryStore::open(tmp.path().join("nexii.sqlite3")).unwrap();

        let (t1, _) = store
            .upsert_task(
                None,
                "Temp Undo Test".into(),
                None,
                TaskStatus::Today,
                2,
                None,
                None,
            )
            .unwrap();
        let (t1_cancelled, _) = store
            .upsert_task(
                None,
                "Temp Undo Test".into(),
                None,
                TaskStatus::Cancelled,
                2,
                None,
                None,
            )
            .unwrap();
        assert_eq!(t1.id, t1_cancelled.id);
        assert_eq!(t1_cancelled.status, TaskStatus::Cancelled);

        // Two tasks created in same second must undo strictly in reverse insertion order
        let (first, _) = store
            .upsert_task(
                None,
                "First Task".into(),
                None,
                TaskStatus::Today,
                2,
                None,
                None,
            )
            .unwrap();
        let (second, _) = store
            .upsert_task(
                None,
                "Second Task".into(),
                None,
                TaskStatus::Today,
                2,
                None,
                None,
            )
            .unwrap();

        assert!(store.apply_undo(None).unwrap().is_some());
        let active_after_one: Vec<String> = store
            .list_active_tasks(10)
            .unwrap()
            .into_iter()
            .map(|t| t.id)
            .collect();
        assert!(!active_after_one.contains(&second.id));
        assert!(active_after_one.contains(&first.id));
    }

    #[test]
    fn entity_resolution_fact_staging_promotion_and_hybrid_recall() {
        let tmp = TempDir::new().unwrap();
        let store = MemoryStore::open(tmp.path().join("nexii.sqlite3")).unwrap();

        store
            .upsert_entity(
                "NexInvo-Cloud",
                "project",
                &["nexinvo cloud".into(), "cloud".into()],
            )
            .unwrap();
        assert_eq!(
            store.resolve_entity("cloud").unwrap().as_deref(),
            Some("NexInvo-Cloud")
        );

        // Staged LLM fact observed twice gets deduplicated & promoted
        store
            .remember_fact(
                "cloud".into(),
                "uses_db".into(),
                "PostgreSQL".into(),
                FactOrigin::LlmExtracted,
                0.70,
                None,
            )
            .unwrap();
        assert!(store.recall_facts_fts("PostgreSQL", 5).unwrap().is_empty());

        store
            .remember_fact(
                "NexInvo-Cloud".into(),
                "uses_db".into(),
                "PostgreSQL".into(),
                FactOrigin::LlmExtracted,
                0.75,
                None,
            )
            .unwrap();
        let promoted = store.promote_staged_facts(2, 0.90).unwrap();
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].subject, "NexInvo-Cloud");

        // Store embedding and verify semantic hybrid recall works even with unrelated text query
        store
            .store_fact_embedding(&promoted[0].id, "nomic-embed-text", &[1.0, 0.0, 0.0])
            .unwrap();
        let hybrid = store
            .recall_facts_hybrid("unrelated keywords", Some(&[0.95, 0.05, 0.0]), 5)
            .unwrap();
        assert_eq!(hybrid.len(), 1);
        assert_eq!(hybrid[0].object, "PostgreSQL");
    }

    #[test]
    fn paired_device_credentials_expire_and_revocation_is_enforced() {
        let store = MemoryStore::open_in_memory().unwrap();
        let now = Utc::now();
        store
            .save_paired_device(
                "active",
                "phone",
                "a1",
                "cert",
                now + Duration::minutes(2),
                "mobile",
            )
            .unwrap();
        store
            .save_paired_device(
                "expired",
                "old phone",
                "b2",
                "cert",
                now - Duration::seconds(2),
                "desktop",
            )
            .unwrap();

        let active = store.get_active_device("active").unwrap().unwrap();
        assert_eq!(active.0, "a1");
        assert_eq!(active.2, "mobile");
        assert!(store.get_active_device("expired").unwrap().is_none());
        assert!(store.revoke_device("active").unwrap());
        assert!(store.get_active_device("active").unwrap().is_none());
    }
}
