use anyhow::Result;
use chrono::{DateTime, Duration};
use core_types::{Clock, FocusOutcome, FocusSession, Reminder, ReminderLease};
use memory_store::MemoryStore;
use protocol::compute_hmac_hex;
use std::sync::Arc;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub enum WorkEvent {
    ReminderDue(Reminder),
    OverdueCoalesced(Vec<Reminder>),
    FocusCheckIn(FocusSession),
}

/// Next-due-timestamp-driven scheduler (no busy polling).
/// Recovers overdue items on startup and resumes active focus timers.
pub struct WorkScheduler {
    store: MemoryStore,
    clock: Arc<dyn Clock>,
    wake_notify: Arc<Notify>,
}

impl WorkScheduler {
    pub fn new(store: MemoryStore, clock: Arc<dyn Clock>) -> Self {
        Self {
            store,
            clock,
            wake_notify: Arc::new(Notify::new()),
        }
    }

    pub fn notify_handle(&self) -> Arc<Notify> {
        self.wake_notify.clone()
    }

    pub fn trigger_recompute(&self) {
        self.wake_notify.notify_one();
    }

    pub async fn run(&self, tx: mpsc::Sender<WorkEvent>, cancel: CancellationToken) -> Result<()> {
        // Startup crash recovery: coalesce overdue reminders older than 60s
        let now = self.clock.now();
        if let Ok(overdue) = self.store.coalesce_overdue_reminders(now, 60) {
            if !overdue.is_empty() {
                info!(
                    count = overdue.len(),
                    "coalesced overdue reminders on startup"
                );
                let _ = tx.send(WorkEvent::OverdueCoalesced(overdue)).await;
            }
        }

        loop {
            if cancel.is_cancelled() {
                break;
            }

            let now = self.clock.now();
            self.process_due(now, &tx).await;

            // Compute next wake deadline from outbox_events + active focus session
            let next_outbox = self.store.next_due_outbox_at().ok().flatten();
            let next_focus = self
                .store
                .active_focus()
                .ok()
                .flatten()
                .map(|f| f.planned_end_at);

            let next_wakeup: Option<DateTime<chrono::Utc>> = match (next_outbox, next_focus) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };

            let sleep_dur = match next_wakeup {
                Some(target) => {
                    let delta = target - self.clock.now();
                    if delta <= Duration::zero() {
                        std::time::Duration::from_millis(50)
                    } else {
                        delta
                            .to_std()
                            .unwrap_or_else(|_| std::time::Duration::from_secs(1))
                            .min(std::time::Duration::from_secs(300))
                    }
                }
                None => std::time::Duration::from_secs(300),
            };

            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = self.wake_notify.notified() => continue,
                _ = tokio::time::sleep(sleep_dur) => continue,
            }
        }
        Ok(())
    }

    pub async fn process_due(&self, now: DateTime<chrono::Utc>, tx: &mpsc::Sender<WorkEvent>) {
        match self.store.fetch_due_outbox(now) {
            Ok(events) => {
                for ev in events {
                    if let Ok(rem) = serde_json::from_str::<Reminder>(&ev.payload) {
                        if let Err(e) = self.store.mark_reminder_delivered(&ev.id, now) {
                            warn!("failed marking reminder delivered: {e}");
                        }
                        let _ = tx.send(WorkEvent::ReminderDue(rem)).await;
                    }
                }
            }
            Err(e) => warn!("outbox query failed: {e}"),
        }

        if let Ok(Some(focus)) = self.store.active_focus() {
            if now >= focus.planned_end_at {
                if let Ok(Some(done)) = self.store.finish_active_focus(FocusOutcome::Completed, now)
                {
                    let _ = tx.send(WorkEvent::FocusCheckIn(done)).await;
                }
            }
        }
    }
}

/// Builds a signed lease replica of upcoming reminders and active focus for `nexii-desk`.
pub fn build_signed_lease(
    store: &MemoryStore,
    clock: &dyn Clock,
    device_key_hex: &str,
    version: u64,
) -> Result<ReminderLease> {
    let now = clock.now();
    let valid_until = now + Duration::minutes(15);
    let reminders = store.list_pending_reminders(20)?;
    let active_focus = store.active_focus()?;
    let body = serde_json::to_string(&(&version, &now, &valid_until, &reminders, &active_focus))?;
    let signature_hex = compute_hmac_hex(device_key_hex, &body)?;
    Ok(ReminderLease {
        version,
        issued_at: now,
        valid_until,
        reminders,
        active_focus,
        signature_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct FakeClock(Mutex<DateTime<chrono::Utc>>);
    impl Clock for FakeClock {
        fn now(&self) -> DateTime<chrono::Utc> {
            *self.0.lock().unwrap()
        }
    }

    #[tokio::test]
    async fn fires_due_reminders_and_focus_without_polling() {
        let store = MemoryStore::open_in_memory().unwrap();
        let t0 = chrono::Utc::now();
        let clock = Arc::new(FakeClock(Mutex::new(t0)));

        let (rem, _) = store
            .create_reminder(
                "Stretch break".into(),
                t0 + Duration::seconds(30),
                "Asia/Kolkata".into(),
                None,
                None,
            )
            .unwrap();
        let _focus = store
            .start_focus("NexInvo API".into(), 1, None, t0)
            .unwrap();

        let sched = WorkScheduler::new(store.clone(), clock.clone());
        let (tx, mut rx) = mpsc::channel(8);

        // Before due time -> nothing fires
        sched.process_due(t0 + Duration::seconds(10), &tx).await;
        assert!(rx.try_recv().is_err());

        // Advance mock clock past reminder + focus -> both fire deterministically
        sched.process_due(t0 + Duration::seconds(90), &tx).await;
        let ev1 = rx.recv().await.unwrap();
        let ev2 = rx.recv().await.unwrap();
        assert!(matches!(ev1, WorkEvent::ReminderDue(r) if r.id == rem.id));
        assert!(matches!(ev2, WorkEvent::FocusCheckIn(f) if f.label == "NexInvo API"));
    }
}
