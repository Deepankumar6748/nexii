use rusqlite_migration::{M, Migrations};

pub fn migrations() -> Migrations<'static> {
    Migrations::new(vec![
        M::up(
            r#"
        CREATE TABLE IF NOT EXISTS tasks (
            id TEXT PRIMARY KEY,
            project TEXT,
            title TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('backlog','today','in_progress','blocked','done','cancelled')),
            priority INTEGER NOT NULL DEFAULT 2,
            due_at INTEGER,
            estimated_mins INTEGER,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS reminders (
            id TEXT PRIMARY KEY,
            task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
            message TEXT NOT NULL,
            trigger_at INTEGER NOT NULL,
            timezone TEXT NOT NULL DEFAULT 'Asia/Kolkata',
            rrule TEXT,
            status TEXT NOT NULL CHECK(status IN ('pending','delivered','snoozed','acked','coalesced')),
            fired_at INTEGER,
            idempotency_key TEXT UNIQUE
        );

        CREATE TABLE IF NOT EXISTS outbox_events (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            payload TEXT NOT NULL,
            due_at INTEGER NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('pending','delivered','snoozed','acked','coalesced')),
            idempotency_key TEXT UNIQUE,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_outbox_due ON outbox_events(status, due_at);

        CREATE TABLE IF NOT EXISTS focus_sessions (
            id TEXT PRIMARY KEY,
            task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
            label TEXT NOT NULL,
            started_at INTEGER NOT NULL,
            planned_end_at INTEGER NOT NULL,
            actual_end_at INTEGER,
            outcome TEXT NOT NULL CHECK(outcome IN ('running','extended','completed','interrupted','abandoned'))
        );

        CREATE TABLE IF NOT EXISTS memory_facts (
            id TEXT PRIMARY KEY,
            subject TEXT NOT NULL,
            predicate TEXT NOT NULL,
            object TEXT NOT NULL,
            origin TEXT NOT NULL CHECK(origin IN ('system','user_explicit','llm_extracted')),
            confidence REAL NOT NULL,
            source_ref TEXT,
            valid_from INTEGER NOT NULL,
            valid_to INTEGER,
            recorded_at INTEGER NOT NULL
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(
            fact_id UNINDEXED,
            content
        );

        CREATE TABLE IF NOT EXISTS fact_staging (
            id TEXT PRIMARY KEY,
            subject TEXT NOT NULL,
            predicate TEXT NOT NULL,
            object TEXT NOT NULL,
            confidence REAL NOT NULL,
            source_ref TEXT,
            seen_count INTEGER NOT NULL DEFAULT 1,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_receipts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            capability TEXT NOT NULL,
            args_hash TEXT NOT NULL,
            decision TEXT NOT NULL,
            channel TEXT,
            turn_id TEXT,
            tainted INTEGER NOT NULL,
            prev_hash TEXT NOT NULL,
            hash TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS devices (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            device_key_hex TEXT NOT NULL,
            cert_sha256 TEXT NOT NULL,
            paired_at INTEGER NOT NULL,
            revoked_at INTEGER
        );

        CREATE TABLE IF NOT EXISTS conversations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            turn_id TEXT NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            interrupted INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );
        CREATE VIRTUAL TABLE IF NOT EXISTS conversations_fts USING fts5(
            turn_id UNINDEXED,
            content
        );

        CREATE TABLE IF NOT EXISTS undo_log (
            token TEXT PRIMARY KEY,
            entity_table TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            previous_json TEXT,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            used INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS project_snapshots (
            name TEXT PRIMARY KEY,
            path TEXT NOT NULL,
            branch TEXT NOT NULL,
            dirty_files INTEGER NOT NULL,
            recent_commits_json TEXT NOT NULL,
            todo_count INTEGER NOT NULL,
            captured_at INTEGER NOT NULL
        );
        "#,
        ),
        M::up(
            r#"
        CREATE TABLE IF NOT EXISTS entities (
            id TEXT PRIMARY KEY,
            canonical_name TEXT NOT NULL UNIQUE,
            kind TEXT NOT NULL,
            aliases_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS memory_vectors (
            fact_id TEXT PRIMARY KEY REFERENCES memory_facts(id) ON DELETE CASCADE,
            model TEXT NOT NULL,
            dim INTEGER NOT NULL,
            vec_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );
        "#,
        ),
        M::up(
            r#"
        ALTER TABLE devices ADD COLUMN expires_at INTEGER;
        UPDATE devices
        SET expires_at = CAST(strftime('%s', 'now') AS INTEGER) + 7776000
        WHERE expires_at IS NULL;
        "#,
        ),
        M::up(
            r#"
        ALTER TABLE devices ADD COLUMN role TEXT NOT NULL DEFAULT 'desktop'
            CHECK(role IN ('desktop', 'mobile'));
        "#,
        ),
    ])
}
