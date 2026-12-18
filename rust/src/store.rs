//! Durable state: sessions, transcripts, tool receipts, the evidence ledger,
//! tasks, approvals, artifacts and the tamper-evident audit chain.
//!
//! SQLite is used in WAL mode with foreign keys enforced and a busy timeout, so
//! the CLI, the HTTP server and concurrent turns can share one file safely.
//! Writes are short and synchronous; the store deliberately keeps no async
//! surface so ordering guarantees come from SQLite transactions rather than
//! from task scheduling.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::audit::{
    AuditFields, AuditKey, ChainVerification, GENESIS_HASH, chain_hash, sha256_hex,
};
use crate::error::{HarnessError, Result};
use crate::model::{Message, Role, Usage, estimate_text_tokens};

/// Session lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Active,
    Completed,
    Failed,
    Cancelled,
    Archived,
}

impl SessionStatus {
    /// Stable identifier for storage and APIs.
    pub fn as_str(self) -> &'static str {
        match self {
            SessionStatus::Active => "active",
            SessionStatus::Completed => "completed",
            SessionStatus::Failed => "failed",
            SessionStatus::Cancelled => "cancelled",
            SessionStatus::Archived => "archived",
        }
    }

    /// Parse a session status from its stored identifier.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "active" => Ok(SessionStatus::Active),
            "completed" => Ok(SessionStatus::Completed),
            "failed" => Ok(SessionStatus::Failed),
            "cancelled" => Ok(SessionStatus::Cancelled),
            "archived" => Ok(SessionStatus::Archived),
            other => Err(HarnessError::store(
                "session status",
                format!("unknown status `{other}`"),
            )),
        }
    }
}

/// A stored session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub purpose: String,
    pub title: String,
    pub workspace: String,
    pub status: SessionStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub metadata: Value,
}

/// Session list projection with activity counts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    pub id: String,
    pub purpose: String,
    pub title: String,
    pub status: SessionStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub messages: i64,
    pub claims: i64,
    pub tool_calls: i64,
}

/// A message as stored, with the usage reported when it was produced.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMessage {
    pub seq: i64,
    pub message: Message,
    pub usage: Usage,
}

/// Receipt for one tool invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolInvocation {
    pub id: String,
    pub session_id: String,
    pub turn: i64,
    pub tool: String,
    pub capability: String,
    pub input: Value,
    pub output: String,
    pub is_error: bool,
    pub decision: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub duration_ms: i64,
}

/// Kind of claim recorded in the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimKind {
    Observation,
    Finding,
    Hypothesis,
    Decision,
    Lesson,
    Task,
}

impl ClaimKind {
    /// Stable identifier for storage and APIs.
    pub fn as_str(self) -> &'static str {
        match self {
            ClaimKind::Observation => "observation",
            ClaimKind::Finding => "finding",
            ClaimKind::Hypothesis => "hypothesis",
            ClaimKind::Decision => "decision",
            ClaimKind::Lesson => "lesson",
            ClaimKind::Task => "task",
        }
    }

    /// Parse a claim kind from its stored identifier.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "observation" => Ok(ClaimKind::Observation),
            "finding" => Ok(ClaimKind::Finding),
            "hypothesis" => Ok(ClaimKind::Hypothesis),
            "decision" => Ok(ClaimKind::Decision),
            "lesson" => Ok(ClaimKind::Lesson),
            "task" => Ok(ClaimKind::Task),
            other => Err(HarnessError::store(
                "claim kind",
                format!("unknown claim kind `{other}`"),
            )),
        }
    }
}

/// Lifecycle of a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimStatus {
    Open,
    Confirmed,
    Refuted,
    Withdrawn,
    Superseded,
}

impl ClaimStatus {
    /// Stable identifier for storage and APIs.
    pub fn as_str(self) -> &'static str {
        match self {
            ClaimStatus::Open => "open",
            ClaimStatus::Confirmed => "confirmed",
            ClaimStatus::Refuted => "refuted",
            ClaimStatus::Withdrawn => "withdrawn",
            ClaimStatus::Superseded => "superseded",
        }
    }

    /// Parse a claim status from its stored identifier.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "open" => Ok(ClaimStatus::Open),
            "confirmed" => Ok(ClaimStatus::Confirmed),
            "refuted" => Ok(ClaimStatus::Refuted),
            "withdrawn" => Ok(ClaimStatus::Withdrawn),
            "superseded" => Ok(ClaimStatus::Superseded),
            other => Err(HarnessError::store(
                "claim status",
                format!("unknown claim status `{other}`"),
            )),
        }
    }
}

/// A claim in the evidence ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claim {
    pub id: String,
    pub session_id: String,
    pub statement: String,
    pub kind: ClaimKind,
    pub confidence: f64,
    pub status: ClaimStatus,
    pub source: String,
    pub fingerprint: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Evidence attached to a claim.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub claim_id: String,
    pub session_id: String,
    pub kind: String,
    pub uri: String,
    pub sha256: String,
    pub note: String,
    pub content: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Task state in the session plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Pending,
    InProgress,
    Done,
    Blocked,
    Cancelled,
}

impl TaskStatus {
    /// Stable identifier for storage and APIs.
    pub fn as_str(self) -> &'static str {
        match self {
            TaskStatus::Pending => "pending",
            TaskStatus::InProgress => "in_progress",
            TaskStatus::Done => "done",
            TaskStatus::Blocked => "blocked",
            TaskStatus::Cancelled => "cancelled",
        }
    }

    /// Parse a task status from its stored identifier.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "pending" => Ok(TaskStatus::Pending),
            "in_progress" => Ok(TaskStatus::InProgress),
            "done" => Ok(TaskStatus::Done),
            "blocked" => Ok(TaskStatus::Blocked),
            "cancelled" => Ok(TaskStatus::Cancelled),
            other => Err(HarnessError::store(
                "task status",
                format!("unknown task status `{other}`"),
            )),
        }
    }
}

/// A plan item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskItem {
    pub id: String,
    pub session_id: String,
    pub seq: i64,
    pub title: String,
    pub status: TaskStatus,
    pub notes: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Approval lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

impl ApprovalStatus {
    /// Stable identifier for storage and APIs.
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovalStatus::Pending => "pending",
            ApprovalStatus::Approved => "approved",
            ApprovalStatus::Denied => "denied",
            ApprovalStatus::Expired => "expired",
        }
    }

    /// Parse a task status from its stored identifier.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "pending" => Ok(ApprovalStatus::Pending),
            "approved" => Ok(ApprovalStatus::Approved),
            "denied" => Ok(ApprovalStatus::Denied),
            "expired" => Ok(ApprovalStatus::Expired),
            other => Err(HarnessError::store(
                "approval status",
                format!("unknown approval status `{other}`"),
            )),
        }
    }
}

/// A stored approval request and its decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub id: String,
    pub session_id: String,
    pub tool: String,
    pub capability: String,
    pub resource: String,
    pub reason: String,
    pub status: ApprovalStatus,
    pub decided_reason: String,
    pub requested_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
}

/// A file or data artifact produced during a session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub id: String,
    pub session_id: String,
    pub name: String,
    pub path: String,
    pub sha256: String,
    pub bytes: i64,
    pub created_at: DateTime<Utc>,
}

/// One audit chain row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: i64,
    pub session_id: Option<String>,
    pub actor: String,
    pub action: String,
    pub capability: String,
    pub resource: String,
    pub decision: String,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
    pub created_at: DateTime<Utc>,
}

/// Aggregate usage for a session.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct SessionUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub messages: i64,
    pub tool_calls: i64,
    pub denials: i64,
}

const MIGRATIONS: &[(i64, &str, &str)] = &[
    (
        1,
        "core_sessions",
        r#"
        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY,
            purpose TEXT NOT NULL,
            title TEXT NOT NULL,
            workspace TEXT NOT NULL,
            status TEXT NOT NULL,
            metadata TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS messages (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            seq INTEGER NOT NULL,
            role TEXT NOT NULL,
            blocks TEXT NOT NULL,
            usage TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            UNIQUE (session_id, seq)
        );
        CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id, seq);
        CREATE TABLE IF NOT EXISTS tool_invocations (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            turn INTEGER NOT NULL DEFAULT 0,
            tool TEXT NOT NULL,
            capability TEXT NOT NULL,
            input TEXT NOT NULL,
            output TEXT NOT NULL,
            is_error INTEGER NOT NULL DEFAULT 0,
            decision TEXT NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL,
            duration_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_tool_invocations_session
            ON tool_invocations(session_id, started_at);
        "#,
    ),
    (
        2,
        "evidence_ledger",
        r#"
        CREATE TABLE IF NOT EXISTS claims (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            statement TEXT NOT NULL,
            kind TEXT NOT NULL,
            confidence REAL NOT NULL,
            status TEXT NOT NULL,
            source TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE (session_id, fingerprint)
        );
        CREATE INDEX IF NOT EXISTS idx_claims_session ON claims(session_id, status);
        CREATE INDEX IF NOT EXISTS idx_claims_kind ON claims(session_id, kind);
        CREATE TABLE IF NOT EXISTS evidence (
            id TEXT PRIMARY KEY,
            claim_id TEXT NOT NULL REFERENCES claims(id) ON DELETE CASCADE,
            session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            kind TEXT NOT NULL,
            uri TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            note TEXT NOT NULL,
            content TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_evidence_claim ON evidence(claim_id);
        CREATE TABLE IF NOT EXISTS tasks (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            seq INTEGER NOT NULL,
            title TEXT NOT NULL,
            status TEXT NOT NULL,
            notes TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE (session_id, seq)
        );
        CREATE INDEX IF NOT EXISTS idx_tasks_session ON tasks(session_id, seq);
        "#,
    ),
    (
        3,
        "governance",
        r#"
        CREATE TABLE IF NOT EXISTS approvals (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            tool TEXT NOT NULL,
            capability TEXT NOT NULL,
            resource TEXT NOT NULL,
            reason TEXT NOT NULL,
            status TEXT NOT NULL,
            decided_reason TEXT NOT NULL DEFAULT '',
            requested_at TEXT NOT NULL,
            decided_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_approvals_pending ON approvals(status, requested_at);
        CREATE TABLE IF NOT EXISTS artifacts (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            bytes INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_artifacts_session ON artifacts(session_id, created_at);
        CREATE TABLE IF NOT EXISTS audit_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            capability TEXT NOT NULL,
            resource TEXT NOT NULL,
            decision TEXT NOT NULL,
            detail TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events(session_id, seq);
        "#,
    ),
];

struct StoreInner {
    conn: Mutex<Connection>,
    path: PathBuf,
}

/// Handle to the durable store. Cheap to clone; all clones share one
/// connection guarded by a mutex, which keeps write ordering deterministic.
#[derive(Clone)]
pub struct Store {
    inner: Arc<StoreInner>,
}

impl Store {
    /// Open (and migrate) a store at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| HarnessError::io(format!("creating {}", parent.display()), err))?;
        }
        let conn = Connection::open(&path)
            .map_err(|err| HarnessError::store("open", format!("{}: {err}", path.display())))?;
        Self::configure(&conn)?;
        let store = Store {
            inner: Arc::new(StoreInner {
                conn: Mutex::new(conn),
                path,
            }),
        };
        store.migrate()?;
        Ok(store)
    }

    /// Open a transient in-memory store, used by tests and ephemeral runs.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|err| HarnessError::store("open-memory", err.to_string()))?;
        Self::configure(&conn)?;
        let store = Store {
            inner: Arc::new(StoreInner {
                conn: Mutex::new(conn),
                path: PathBuf::from(":memory:"),
            }),
        };
        store.migrate()?;
        Ok(store)
    }

    fn configure(conn: &Connection) -> Result<()> {
        conn.busy_timeout(Duration::from_secs(10))
            .map_err(|err| HarnessError::store("busy_timeout", err.to_string()))?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON; \
             PRAGMA journal_mode = WAL; \
             PRAGMA synchronous = NORMAL; \
             PRAGMA temp_store = MEMORY;",
        )
        .map_err(|err| HarnessError::store("pragmas", err.to_string()))?;
        Ok(())
    }

    /// Database file path, or `:memory:`.
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    fn with_conn<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        let mut guard = self.inner.conn.lock().map_err(|_| {
            HarnessError::store("lock", "store mutex was poisoned by a panicking writer")
        })?;
        f(&mut guard)
    }

    /// Apply pending migrations. Safe to call repeatedly.
    pub fn migrate(&self) -> Result<()> {
        let mut guard = self.inner.conn.lock().map_err(|_| {
            HarnessError::store("lock", "store mutex was poisoned by a panicking writer")
        })?;
        let conn = &mut *guard;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations ( \
                 version INTEGER PRIMARY KEY, \
                 name TEXT NOT NULL, \
                 applied_at TEXT NOT NULL \
             );",
        )
        .map_err(|err| HarnessError::store("schema_migrations", err.to_string()))?;
        for (version, name, sql) in MIGRATIONS {
            let applied: Option<i64> = conn
                .query_row(
                    "SELECT version FROM schema_migrations WHERE version = ?1",
                    params![version],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|err| HarnessError::store("migration lookup", err.to_string()))?;
            if applied.is_some() {
                continue;
            }
            let tx = conn
                .transaction()
                .map_err(|err| HarnessError::store("migration begin", err.to_string()))?;
            tx.execute_batch(sql).map_err(|err| {
                HarnessError::store(format!("migration {version} {name}"), err.to_string())
            })?;
            tx.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                params![version, name, now_iso()],
            )
            .map_err(|err| HarnessError::store("migration record", err.to_string()))?;
            tx.commit()
                .map_err(|err| HarnessError::store("migration commit", err.to_string()))?;
        }
        Ok(())
    }

    /// Highest applied migration version.
    pub fn schema_version(&self) -> Result<i64> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .map_err(|err| HarnessError::store("schema_version", err.to_string()))
        })
    }

    // ---------------------------------------------------------------- sessions

    /// Create a session and return it.
    pub fn create_session(
        &self,
        purpose: &str,
        title: &str,
        workspace: &str,
        metadata: Value,
    ) -> Result<Session> {
        let now = Utc::now();
        let session = Session {
            id: Uuid::now_v7().to_string(),
            purpose: purpose.to_string(),
            title: title.to_string(),
            workspace: workspace.to_string(),
            status: SessionStatus::Active,
            created_at: now,
            updated_at: now,
            metadata,
        };
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO sessions (id, purpose, title, workspace, status, metadata, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    session.id,
                    session.purpose,
                    session.title,
                    session.workspace,
                    session.status.as_str(),
                    serde_json::to_string(&session.metadata)
                        .map_err(|err| HarnessError::store("session metadata", err.to_string()))?,
                    iso(session.created_at),
                    iso(session.updated_at)
                ],
            )
            .map_err(|err| HarnessError::store("create_session", err.to_string()))?;
            Ok(())
        })?;
        Ok(session)
    }

    /// Fetch one session.
    pub fn get_session(&self, id: &str) -> Result<Session> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT id, purpose, title, workspace, status, metadata, created_at, updated_at \
                 FROM sessions WHERE id = ?1",
                params![id],
                row_to_session,
            )
            .optional()
            .map_err(|err| HarnessError::store("get_session", err.to_string()))?
            .ok_or_else(|| HarnessError::NotFound {
                entity: "session".to_string(),
                id: id.to_string(),
            })
        })
    }

    /// List sessions newest first.
    pub fn list_sessions(&self, limit: u32) -> Result<Vec<SessionSummary>> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT s.id, s.purpose, s.title, s.status, s.created_at, s.updated_at, \
                        (SELECT COUNT(*) FROM messages m WHERE m.session_id = s.id), \
                        (SELECT COUNT(*) FROM claims c WHERE c.session_id = s.id), \
                        (SELECT COUNT(*) FROM tool_invocations t WHERE t.session_id = s.id) \
                     FROM sessions s ORDER BY s.updated_at DESC LIMIT ?1",
                )
                .map_err(|err| HarnessError::store("list_sessions", err.to_string()))?;
            let rows = stmt
                .query_map(params![limit], |row| {
                    Ok(SessionSummary {
                        id: row.get(0)?,
                        purpose: row.get(1)?,
                        title: row.get(2)?,
                        status: SessionStatus::parse(&row.get::<_, String>(3)?).map_err(|err| {
                            rusqlite::Error::ToSqlConversionFailure(Box::new(err))
                        })?,
                        created_at: parse_iso(&row.get::<_, String>(4)?)?,
                        updated_at: parse_iso(&row.get::<_, String>(5)?)?,
                        messages: row.get(6)?,
                        claims: row.get(7)?,
                        tool_calls: row.get(8)?,
                    })
                })
                .map_err(|err| HarnessError::store("list_sessions", err.to_string()))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|err| HarnessError::store("list_sessions", err.to_string()))
        })
    }

    /// Change session status.
    pub fn set_session_status(&self, id: &str, status: SessionStatus) -> Result<()> {
        self.with_conn(|conn| {
            let changed = conn
                .execute(
                    "UPDATE sessions SET status = ?2, updated_at = ?3 WHERE id = ?1",
                    params![id, status.as_str(), now_iso()],
                )
                .map_err(|err| HarnessError::store("set_session_status", err.to_string()))?;
            if changed == 0 {
                return Err(HarnessError::NotFound {
                    entity: "session".to_string(),
                    id: id.to_string(),
                });
            }
            Ok(())
        })
    }

    /// Rename a session.
    pub fn set_session_title(&self, id: &str, title: &str) -> Result<()> {
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE sessions SET title = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, title, now_iso()],
            )
            .map_err(|err| HarnessError::store("set_session_title", err.to_string()))?;
            Ok(())
        })
    }

    // ---------------------------------------------------------------- messages

    /// Append a message and return its sequence number.
    pub fn append_message(&self, session_id: &str, message: &Message, usage: Usage) -> Result<i64> {
        self.with_conn(|conn| {
            let tx = conn
                .transaction()
                .map_err(|err| HarnessError::store("append_message begin", err.to_string()))?;
            let exists: bool = tx
                .query_row(
                    "SELECT 1 FROM sessions WHERE id = ?1",
                    params![session_id],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|err| HarnessError::store("append_message session", err.to_string()))?
                .unwrap_or(false);
            if !exists {
                return Err(HarnessError::NotFound {
                    entity: "session".to_string(),
                    id: session_id.to_string(),
                });
            }
            let seq: i64 = tx
                .query_row(
                    "SELECT COALESCE(MAX(seq), 0) + 1 FROM messages WHERE session_id = ?1",
                    params![session_id],
                    |row| row.get(0),
                )
                .map_err(|err| HarnessError::store("append_message seq", err.to_string()))?;
            let blocks = serde_json::to_string(&message.blocks)
                .map_err(|err| HarnessError::store("append_message blocks", err.to_string()))?;
            let usage_json = serde_json::to_string(&usage)
                .map_err(|err| HarnessError::store("append_message usage", err.to_string()))?;
            tx.execute(
                "INSERT INTO messages (id, session_id, seq, role, blocks, usage, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    message.id,
                    session_id,
                    seq,
                    message.role.as_str(),
                    blocks,
                    usage_json,
                    iso(message.created_at)
                ],
            )
            .map_err(|err| HarnessError::store("append_message insert", err.to_string()))?;
            tx.execute(
                "UPDATE sessions SET updated_at = ?2 WHERE id = ?1",
                params![session_id, now_iso()],
            )
            .map_err(|err| HarnessError::store("append_message touch", err.to_string()))?;
            tx.commit()
                .map_err(|err| HarnessError::store("append_message commit", err.to_string()))?;
            Ok(seq)
        })
    }

    /// Load a full transcript in order.
    pub fn messages(&self, session_id: &str) -> Result<Vec<StoredMessage>> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, id, role, blocks, usage, created_at FROM messages \
                     WHERE session_id = ?1 ORDER BY seq ASC",
                )
                .map_err(|err| HarnessError::store("messages", err.to_string()))?;
            let rows = stmt
                .query_map(params![session_id], |row| {
                    let seq: i64 = row.get(0)?;
                    let id: String = row.get(1)?;
                    let role_text: String = row.get(2)?;
                    let blocks_text: String = row.get(3)?;
                    let usage_text: String = row.get(4)?;
                    let created_at: String = row.get(5)?;
                    let role = match role_text.as_str() {
                        "system" => Role::System,
                        "user" => Role::User,
                        "assistant" => Role::Assistant,
                        "tool" => Role::Tool,
                        other => {
                            return Err(rusqlite::Error::FromSqlConversionFailure(
                                0,
                                rusqlite::types::Type::Text,
                                Box::new(HarnessError::store(
                                    "message role",
                                    format!("unknown role `{other}`"),
                                )),
                            ));
                        }
                    };
                    let blocks: Vec<crate::model::ContentBlock> =
                        serde_json::from_str(&blocks_text).map_err(|err| {
                            rusqlite::Error::FromSqlConversionFailure(
                                0,
                                rusqlite::types::Type::Text,
                                Box::new(err),
                            )
                        })?;
                    let usage: Usage = serde_json::from_str(&usage_text).map_err(|err| {
                        rusqlite::Error::FromSqlConversionFailure(
                            0,
                            rusqlite::types::Type::Text,
                            Box::new(err),
                        )
                    })?;
                    Ok(StoredMessage {
                        seq,
                        message: Message {
                            id,
                            role,
                            blocks,
                            created_at: parse_iso(&created_at)?,
                        },
                        usage,
                    })
                })
                .map_err(|err| HarnessError::store("messages", err.to_string()))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|err| HarnessError::store("messages", err.to_string()))
        })
    }

    /// Number of messages in a session.
    pub fn message_count(&self, session_id: &str) -> Result<i64> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM messages WHERE session_id = ?1",
                params![session_id],
                |row| row.get(0),
            )
            .map_err(|err| HarnessError::store("message_count", err.to_string()))
        })
    }

    // ---------------------------------------------------------------- receipts

    /// Record a tool receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn record_tool_invocation(
        &self,
        session_id: &str,
        turn: i64,
        tool: &str,
        capability: &str,
        input: &Value,
        output: &str,
        is_error: bool,
        decision: &str,
        started_at: DateTime<Utc>,
        finished_at: DateTime<Utc>,
    ) -> Result<String> {
        let id = Uuid::now_v7().to_string();
        let duration = (finished_at - started_at).num_milliseconds().max(0);
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO tool_invocations \
                 (id, session_id, turn, tool, capability, input, output, is_error, decision, started_at, finished_at, duration_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    id,
                    session_id,
                    turn,
                    tool,
                    capability,
                    input.to_string(),
                    output,
                    if is_error { 1 } else { 0 },
                    decision,
                    iso(started_at),
                    iso(finished_at),
                    duration
                ],
            )
            .map_err(|err| HarnessError::store("record_tool_invocation", err.to_string()))?;
            Ok(())
        })?;
        Ok(id)
    }

    /// Tool receipts for a session, oldest first.
    pub fn tool_invocations(&self, session_id: &str, limit: u32) -> Result<Vec<ToolInvocation>> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, session_id, turn, tool, capability, input, output, is_error, decision, \
                            started_at, finished_at, duration_ms \
                     FROM tool_invocations WHERE session_id = ?1 ORDER BY started_at ASC LIMIT ?2",
                )
                .map_err(|err| HarnessError::store("tool_invocations", err.to_string()))?;
            let rows = stmt
                .query_map(params![session_id, limit], |row| {
                    Ok(ToolInvocation {
                        id: row.get(0)?,
                        session_id: row.get(1)?,
                        turn: row.get(2)?,
                        tool: row.get(3)?,
                        capability: row.get(4)?,
                        input: serde_json::from_str(&row.get::<_, String>(5)?).map_err(|err| {
                            rusqlite::Error::FromSqlConversionFailure(
                                0,
                                rusqlite::types::Type::Text,
                                Box::new(err),
                            )
                        })?,
                        output: row.get(6)?,
                        is_error: row.get::<_, i64>(7)? != 0,
                        decision: row.get(8)?,
                        started_at: parse_iso(&row.get::<_, String>(9)?)?,
                        finished_at: parse_iso(&row.get::<_, String>(10)?)?,
                        duration_ms: row.get(11)?,
                    })
                })
                .map_err(|err| HarnessError::store("tool_invocations", err.to_string()))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|err| HarnessError::store("tool_invocations", err.to_string()))
        })
    }

    // ---------------------------------------------------------------- ledger

    /// Insert or merge a claim, returning the stored row.
    pub fn record_claim(
        &self,
        session_id: &str,
        statement: &str,
        kind: ClaimKind,
        confidence: f64,
        source: &str,
    ) -> Result<Claim> {
        let statement = statement.trim();
        if statement.is_empty() {
            return Err(HarnessError::invalid(
                "statement",
                "claim statement must not be empty",
            ));
        }
        let confidence = confidence.clamp(0.0, 1.0);
        let fingerprint = claim_fingerprint(kind, statement);
        let now = Utc::now();
        self.with_conn(|conn| {
            let existing: Option<Claim> = conn
                .query_row(
                    "SELECT id, session_id, statement, kind, confidence, status, source, fingerprint, created_at, updated_at \
                     FROM claims WHERE session_id = ?1 AND fingerprint = ?2",
                    params![session_id, fingerprint],
                    row_to_claim,
                )
                .optional()
                .map_err(|err| HarnessError::store("record_claim lookup", err.to_string()))?;
            if let Some(mut claim) = existing {
                let merged_confidence = claim.confidence.max(confidence);
                conn.execute(
                    "UPDATE claims SET confidence = ?2, updated_at = ?3 WHERE id = ?1",
                    params![claim.id, merged_confidence, iso(now)],
                )
                .map_err(|err| HarnessError::store("record_claim merge", err.to_string()))?;
                claim.confidence = merged_confidence;
                claim.updated_at = now;
                return Ok(claim);
            }
            let claim = Claim {
                id: Uuid::now_v7().to_string(),
                session_id: session_id.to_string(),
                statement: statement.to_string(),
                kind,
                confidence,
                status: ClaimStatus::Open,
                source: source.to_string(),
                fingerprint,
                created_at: now,
                updated_at: now,
            };
            conn.execute(
                "INSERT INTO claims (id, session_id, statement, kind, confidence, status, source, fingerprint, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    claim.id,
                    claim.session_id,
                    claim.statement,
                    claim.kind.as_str(),
                    claim.confidence,
                    claim.status.as_str(),
                    claim.source,
                    claim.fingerprint,
                    iso(claim.created_at),
                    iso(claim.updated_at)
                ],
            )
            .map_err(|err| HarnessError::store("record_claim insert", err.to_string()))?;
            Ok(claim)
        })
    }

    /// Query claims by free text, kind and status.
    pub fn query_claims(
        &self,
        session_id: &str,
        query: Option<&str>,
        kind: Option<ClaimKind>,
        status: Option<ClaimStatus>,
        limit: u32,
    ) -> Result<Vec<Claim>> {
        self.with_conn(|conn| {
            let mut sql = String::from(
                "SELECT id, session_id, statement, kind, confidence, status, source, fingerprint, created_at, updated_at \
                 FROM claims WHERE session_id = ?1",
            );
            let mut values: Vec<Box<dyn rusqlite::types::ToSql>> = vec![Box::new(session_id.to_string())];
            if let Some(query) = query
                && !query.trim().is_empty() {
                    sql.push_str(" AND (statement LIKE ? OR source LIKE ? OR kind LIKE ?)");
                    let pattern = format!("%{}%", query.trim());
                    values.push(Box::new(pattern.clone()));
                    values.push(Box::new(pattern.clone()));
                    values.push(Box::new(pattern));
                }
            if let Some(kind) = kind {
                sql.push_str(" AND kind = ?");
                values.push(Box::new(kind.as_str().to_string()));
            }
            if let Some(status) = status {
                sql.push_str(" AND status = ?");
                values.push(Box::new(status.as_str().to_string()));
            }
            sql.push_str(" ORDER BY updated_at DESC LIMIT ?");
            values.push(Box::new(limit as i64));
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|err| HarnessError::store("query_claims", err.to_string()))?;
            let param_refs: Vec<&dyn rusqlite::types::ToSql> =
                values.iter().map(|value| value.as_ref()).collect();
            let rows = stmt
                .query_map(param_refs.as_slice(), row_to_claim)
                .map_err(|err| HarnessError::store("query_claims", err.to_string()))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|err| HarnessError::store("query_claims", err.to_string()))
        })
    }

    /// Change a claim's status, recording why in the statement history? The
    /// reason is appended to the source field so the transition is auditable.
    pub fn set_claim_status(
        &self,
        claim_id: &str,
        session_id: &str,
        status: ClaimStatus,
        reason: &str,
    ) -> Result<Claim> {
        self.with_conn(|conn| {
            let mut claim: Claim = conn
                .query_row(
                    "SELECT id, session_id, statement, kind, confidence, status, source, fingerprint, created_at, updated_at \
                     FROM claims WHERE id = ?1 AND session_id = ?2",
                    params![claim_id, session_id],
                    row_to_claim,
                )
                .optional()
                .map_err(|err| HarnessError::store("set_claim_status", err.to_string()))?
                .ok_or_else(|| HarnessError::NotFound {
                    entity: "claim".to_string(),
                    id: claim_id.to_string(),
                })?;
            let source = if reason.trim().is_empty() {
                claim.source.clone()
            } else {
                format!("{} | status: {reason}", claim.source)
            };
            let now = Utc::now();
            conn.execute(
                "UPDATE claims SET status = ?3, source = ?4, updated_at = ?5 WHERE id = ?1 AND session_id = ?2",
                params![claim_id, session_id, status.as_str(), source, iso(now)],
            )
            .map_err(|err| HarnessError::store("set_claim_status update", err.to_string()))?;
            claim.status = status;
            claim.source = source;
            claim.updated_at = now;
            Ok(claim)
        })
    }

    /// Attach evidence to a claim, hashing the payload.
    pub fn attach_evidence(
        &self,
        claim_id: &str,
        session_id: &str,
        kind: &str,
        uri: &str,
        note: &str,
        content: Option<&str>,
    ) -> Result<Evidence> {
        let digest = sha256_hex(content.unwrap_or(uri).as_bytes());
        let evidence = Evidence {
            id: Uuid::now_v7().to_string(),
            claim_id: claim_id.to_string(),
            session_id: session_id.to_string(),
            kind: kind.to_string(),
            uri: uri.to_string(),
            sha256: digest,
            note: note.to_string(),
            content: content.map(|value| value.to_string()),
            created_at: Utc::now(),
        };
        self.with_conn(|conn| {
            let claim_exists: bool = conn
                .query_row(
                    "SELECT 1 FROM claims WHERE id = ?1 AND session_id = ?2",
                    params![claim_id, session_id],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|err| HarnessError::store("attach_evidence claim", err.to_string()))?
                .unwrap_or(false);
            if !claim_exists {
                return Err(HarnessError::NotFound {
                    entity: "claim".to_string(),
                    id: claim_id.to_string(),
                });
            }
            conn.execute(
                "INSERT INTO evidence (id, claim_id, session_id, kind, uri, sha256, note, content, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    evidence.id,
                    evidence.claim_id,
                    evidence.session_id,
                    evidence.kind,
                    evidence.uri,
                    evidence.sha256,
                    evidence.note,
                    evidence.content,
                    iso(evidence.created_at)
                ],
            )
            .map_err(|err| HarnessError::store("attach_evidence", err.to_string()))?;
            Ok(evidence)
        })
    }

    /// Evidence attached to a claim, oldest first.
    pub fn evidence_for_claim(&self, claim_id: &str) -> Result<Vec<Evidence>> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, claim_id, session_id, kind, uri, sha256, note, content, created_at \
                     FROM evidence WHERE claim_id = ?1 ORDER BY created_at ASC",
                )
                .map_err(|err| HarnessError::store("evidence_for_claim", err.to_string()))?;
            let rows = stmt
                .query_map(params![claim_id], |row| {
                    Ok(Evidence {
                        id: row.get(0)?,
                        claim_id: row.get(1)?,
                        session_id: row.get(2)?,
                        kind: row.get(3)?,
                        uri: row.get(4)?,
                        sha256: row.get(5)?,
                        note: row.get(6)?,
                        content: row.get(7)?,
                        created_at: parse_iso(&row.get::<_, String>(8)?)?,
                    })
                })
                .map_err(|err| HarnessError::store("evidence_for_claim", err.to_string()))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|err| HarnessError::store("evidence_for_claim", err.to_string()))
        })
    }

    // ---------------------------------------------------------------- tasks

    /// Add a plan item.
    pub fn add_task(&self, session_id: &str, title: &str, notes: &str) -> Result<TaskItem> {
        if title.trim().is_empty() {
            return Err(HarnessError::invalid(
                "title",
                "task title must not be empty",
            ));
        }
        let now = Utc::now();
        self.with_conn(|conn| {
            let tx = conn
                .transaction()
                .map_err(|err| HarnessError::store("add_task begin", err.to_string()))?;
            let seq: i64 = tx
                .query_row(
                    "SELECT COALESCE(MAX(seq), 0) + 1 FROM tasks WHERE session_id = ?1",
                    params![session_id],
                    |row| row.get(0),
                )
                .map_err(|err| HarnessError::store("add_task seq", err.to_string()))?;
            let task = TaskItem {
                id: Uuid::now_v7().to_string(),
                session_id: session_id.to_string(),
                seq,
                title: title.trim().to_string(),
                status: TaskStatus::Pending,
                notes: notes.to_string(),
                created_at: now,
                updated_at: now,
            };
            tx.execute(
                "INSERT INTO tasks (id, session_id, seq, title, status, notes, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    task.id,
                    task.session_id,
                    task.seq,
                    task.title,
                    task.status.as_str(),
                    task.notes,
                    iso(task.created_at),
                    iso(task.updated_at)
                ],
            )
            .map_err(|err| HarnessError::store("add_task insert", err.to_string()))?;
            tx.commit()
                .map_err(|err| HarnessError::store("add_task commit", err.to_string()))?;
            Ok(task)
        })
    }

    /// Update a plan item.
    pub fn update_task(
        &self,
        task_id: &str,
        session_id: &str,
        status: Option<TaskStatus>,
        notes: Option<&str>,
    ) -> Result<TaskItem> {
        self.with_conn(|conn| {
            let mut task: TaskItem = conn
                .query_row(
                    "SELECT id, session_id, seq, title, status, notes, created_at, updated_at FROM tasks WHERE id = ?1 AND session_id = ?2",
                    params![task_id, session_id],
                    row_to_task,
                )
                .optional()
                .map_err(|err| HarnessError::store("update_task", err.to_string()))?
                .ok_or_else(|| HarnessError::NotFound {
                    entity: "task".to_string(),
                    id: task_id.to_string(),
                })?;
            if let Some(status) = status {
                task.status = status;
            }
            if let Some(notes) = notes {
                task.notes = notes.to_string();
            }
            task.updated_at = Utc::now();
            conn.execute(
                "UPDATE tasks SET status = ?3, notes = ?4, updated_at = ?5 WHERE id = ?1 AND session_id = ?2",
                params![
                    task_id,
                    session_id,
                    task.status.as_str(),
                    task.notes,
                    iso(task.updated_at)
                ],
            )
            .map_err(|err| HarnessError::store("update_task update", err.to_string()))?;
            Ok(task)
        })
    }

    /// List a session's plan.
    pub fn list_tasks(&self, session_id: &str) -> Result<Vec<TaskItem>> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, session_id, seq, title, status, notes, created_at, updated_at \
                     FROM tasks WHERE session_id = ?1 ORDER BY seq ASC",
                )
                .map_err(|err| HarnessError::store("list_tasks", err.to_string()))?;
            let rows = stmt
                .query_map(params![session_id], row_to_task)
                .map_err(|err| HarnessError::store("list_tasks", err.to_string()))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|err| HarnessError::store("list_tasks", err.to_string()))
        })
    }

    // ---------------------------------------------------------------- approvals

    /// Persist a pending approval request.
    pub fn create_approval(
        &self,
        id: &str,
        session_id: &str,
        tool: &str,
        capability: &str,
        resource: &str,
        reason: &str,
    ) -> Result<ApprovalRecord> {
        let record = ApprovalRecord {
            id: id.to_string(),
            session_id: session_id.to_string(),
            tool: tool.to_string(),
            capability: capability.to_string(),
            resource: resource.to_string(),
            reason: reason.to_string(),
            status: ApprovalStatus::Pending,
            decided_reason: String::new(),
            requested_at: Utc::now(),
            decided_at: None,
        };
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO approvals (id, session_id, tool, capability, resource, reason, status, decided_reason, requested_at, decided_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, '', ?8, NULL)",
                params![
                    record.id,
                    record.session_id,
                    record.tool,
                    record.capability,
                    record.resource,
                    record.reason,
                    record.status.as_str(),
                    iso(record.requested_at)
                ],
            )
            .map_err(|err| HarnessError::store("create_approval", err.to_string()))?;
            Ok(record)
        })
    }

    /// Record an approval decision.
    pub fn decide_approval(
        &self,
        id: &str,
        status: ApprovalStatus,
        reason: &str,
    ) -> Result<ApprovalRecord> {
        if status == ApprovalStatus::Pending {
            return Err(HarnessError::invalid(
                "status",
                "a decision cannot set an approval back to pending",
            ));
        }
        self.with_conn(|conn| {
            let now = Utc::now();
            let changed = conn
                .execute(
                    "UPDATE approvals SET status = ?2, decided_reason = ?3, decided_at = ?4 \
                     WHERE id = ?1 AND status = 'pending'",
                    params![id, status.as_str(), reason, iso(now)],
                )
                .map_err(|err| HarnessError::store("decide_approval", err.to_string()))?;
            if changed == 0 {
                return Err(HarnessError::NotFound {
                    entity: "pending approval".to_string(),
                    id: id.to_string(),
                });
            }
            conn.query_row(
                "SELECT id, session_id, tool, capability, resource, reason, status, decided_reason, requested_at, decided_at \
                 FROM approvals WHERE id = ?1",
                params![id],
                row_to_approval,
            )
            .map_err(|err| HarnessError::store("decide_approval read", err.to_string()))
        })
    }

    /// List approvals by status.
    pub fn approvals(
        &self,
        status: Option<ApprovalStatus>,
        limit: u32,
    ) -> Result<Vec<ApprovalRecord>> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, session_id, tool, capability, resource, reason, status, decided_reason, requested_at, decided_at \
                     FROM approvals WHERE (?1 IS NULL OR status = ?1) ORDER BY requested_at DESC LIMIT ?2",
                )
                .map_err(|err| HarnessError::store("approvals", err.to_string()))?;
            let status_text = status.map(|s| s.as_str().to_string());
            let rows = stmt
                .query_map(params![status_text, limit], row_to_approval)
                .map_err(|err| HarnessError::store("approvals", err.to_string()))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|err| HarnessError::store("approvals", err.to_string()))
        })
    }

    /// Get one approval.
    pub fn get_approval(&self, id: &str) -> Result<ApprovalRecord> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT id, session_id, tool, capability, resource, reason, status, decided_reason, requested_at, decided_at \
                 FROM approvals WHERE id = ?1",
                params![id],
                row_to_approval,
            )
            .optional()
            .map_err(|err| HarnessError::store("get_approval", err.to_string()))?
            .ok_or_else(|| HarnessError::NotFound {
                entity: "approval".to_string(),
                id: id.to_string(),
            })
        })
    }

    // ---------------------------------------------------------------- artifacts

    /// Register an artifact produced by a tool.
    pub fn record_artifact(
        &self,
        session_id: &str,
        name: &str,
        path: &str,
        digest: &str,
        bytes: i64,
    ) -> Result<ArtifactRecord> {
        let record = ArtifactRecord {
            id: Uuid::now_v7().to_string(),
            session_id: session_id.to_string(),
            name: name.to_string(),
            path: path.to_string(),
            sha256: digest.to_string(),
            bytes,
            created_at: Utc::now(),
        };
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO artifacts (id, session_id, name, path, sha256, bytes, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    record.id,
                    record.session_id,
                    record.name,
                    record.path,
                    record.sha256,
                    record.bytes,
                    iso(record.created_at)
                ],
            )
            .map_err(|err| HarnessError::store("record_artifact", err.to_string()))?;
            Ok(record)
        })
    }

    /// Artifacts for a session.
    pub fn artifacts(&self, session_id: &str) -> Result<Vec<ArtifactRecord>> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, session_id, name, path, sha256, bytes, created_at FROM artifacts \
                     WHERE session_id = ?1 ORDER BY created_at DESC",
                )
                .map_err(|err| HarnessError::store("artifacts", err.to_string()))?;
            let rows = stmt
                .query_map(params![session_id], |row| {
                    Ok(ArtifactRecord {
                        id: row.get(0)?,
                        session_id: row.get(1)?,
                        name: row.get(2)?,
                        path: row.get(3)?,
                        sha256: row.get(4)?,
                        bytes: row.get(5)?,
                        created_at: parse_iso(&row.get::<_, String>(6)?)?,
                    })
                })
                .map_err(|err| HarnessError::store("artifacts", err.to_string()))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|err| HarnessError::store("artifacts", err.to_string()))
        })
    }

    // ---------------------------------------------------------------- audit

    /// Append one hash-chained audit record.
    #[allow(clippy::too_many_arguments)]
    pub fn append_audit(
        &self,
        key: &AuditKey,
        session_id: Option<&str>,
        actor: &str,
        action: &str,
        capability: &str,
        resource: &str,
        decision: &str,
        detail: &str,
    ) -> Result<AuditEntry> {
        let mut guard = self.inner.conn.lock().map_err(|_| {
            HarnessError::store("lock", "store mutex was poisoned by a panicking writer")
        })?;
        let conn = &mut *guard;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| HarnessError::store("audit begin", err.to_string()))?;
        let (prev_seq, prev_hash): (i64, String) = tx
            .query_row(
                "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| HarnessError::store("audit head", err.to_string()))?
            .unwrap_or((0, GENESIS_HASH.to_string()));
        let seq = prev_seq + 1;
        let created_at = Utc::now();
        let fields = AuditFields {
            seq,
            session_id: session_id.map(|s| s.to_string()),
            actor: actor.to_string(),
            action: action.to_string(),
            capability: capability.to_string(),
            resource: resource.to_string(),
            decision: decision.to_string(),
            detail: detail.to_string(),
            created_at,
        };
        let hash = chain_hash(key, &prev_hash, &fields);
        tx.execute(
            "INSERT INTO audit_events (seq, session_id, actor, action, capability, resource, decision, detail, prev_hash, hash, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                seq,
                fields.session_id,
                fields.actor,
                fields.action,
                fields.capability,
                fields.resource,
                fields.decision,
                fields.detail,
                prev_hash,
                hash,
                iso(created_at)
            ],
        )
        .map_err(|err| HarnessError::store("audit insert", err.to_string()))?;
        tx.commit()
            .map_err(|err| HarnessError::store("audit commit", err.to_string()))?;
        Ok(AuditEntry {
            seq,
            session_id: fields.session_id,
            actor: fields.actor,
            action: fields.action,
            capability: fields.capability,
            resource: fields.resource,
            decision: fields.decision,
            detail: fields.detail,
            prev_hash,
            hash,
            created_at,
        })
    }

    /// Read audit records, optionally scoped to a session.
    pub fn audit_entries(&self, session_id: Option<&str>, limit: u32) -> Result<Vec<AuditEntry>> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, session_id, actor, action, capability, resource, decision, detail, prev_hash, hash, created_at \
                     FROM audit_events WHERE (?1 IS NULL OR session_id = ?1) ORDER BY seq ASC LIMIT ?2",
                )
                .map_err(|err| HarnessError::store("audit_entries", err.to_string()))?;
            let rows = stmt
                .query_map(params![session_id, limit], |row| {
                    Ok(AuditEntry {
                        seq: row.get(0)?,
                        session_id: row.get(1)?,
                        actor: row.get(2)?,
                        action: row.get(3)?,
                        capability: row.get(4)?,
                        resource: row.get(5)?,
                        decision: row.get(6)?,
                        detail: row.get(7)?,
                        prev_hash: row.get(8)?,
                        hash: row.get(9)?,
                        created_at: parse_iso(&row.get::<_, String>(10)?)?,
                    })
                })
                .map_err(|err| HarnessError::store("audit_entries", err.to_string()))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|err| HarnessError::store("audit_entries", err.to_string()))
        })
    }

    /// Verify the whole audit chain against the HMAC key.
    pub fn verify_audit(&self, key: &AuditKey) -> Result<ChainVerification> {
        let entries = self.audit_entries(None, i64::MAX as u32)?;
        let mut prev = GENESIS_HASH.to_string();
        for (expected_seq, entry) in (1i64..).zip(entries.iter()) {
            if entry.seq != expected_seq {
                return Ok(ChainVerification {
                    entries: entries.len() as u64,
                    valid: false,
                    first_invalid_seq: Some(entry.seq),
                    detail: format!("sequence gap: expected {expected_seq}, found {}", entry.seq),
                });
            }
            if entry.prev_hash != prev {
                return Ok(ChainVerification {
                    entries: entries.len() as u64,
                    valid: false,
                    first_invalid_seq: Some(entry.seq),
                    detail: format!("previous hash mismatch at sequence {}", entry.seq),
                });
            }
            let fields = AuditFields {
                seq: entry.seq,
                session_id: entry.session_id.clone(),
                actor: entry.actor.clone(),
                action: entry.action.clone(),
                capability: entry.capability.clone(),
                resource: entry.resource.clone(),
                decision: entry.decision.clone(),
                detail: entry.detail.clone(),
                created_at: entry.created_at,
            };
            let recomputed = chain_hash(key, &prev, &fields);
            if recomputed != entry.hash {
                return Ok(ChainVerification {
                    entries: entries.len() as u64,
                    valid: false,
                    first_invalid_seq: Some(entry.seq),
                    detail: format!("record hash mismatch at sequence {}", entry.seq),
                });
            }
            prev = entry.hash.clone();
        }
        Ok(ChainVerification {
            entries: entries.len() as u64,
            valid: true,
            first_invalid_seq: None,
            detail: format!("{} records verified", entries.len()),
        })
    }

    /// Aggregate usage counters for a session.
    pub fn session_usage(&self, session_id: &str) -> Result<SessionUsage> {
        self.with_conn(|conn| {
            let mut usage = SessionUsage::default();
            let mut stmt = conn
                .prepare("SELECT usage FROM messages WHERE session_id = ?1")
                .map_err(|err| HarnessError::store("session_usage", err.to_string()))?;
            let rows = stmt
                .query_map(params![session_id], |row| row.get::<_, String>(0))
                .map_err(|err| HarnessError::store("session_usage", err.to_string()))?;
            for row in rows {
                let text =
                    row.map_err(|err| HarnessError::store("session_usage", err.to_string()))?;
                if let Ok(parsed) = serde_json::from_str::<Usage>(&text) {
                    usage.input_tokens = usage.input_tokens.saturating_add(parsed.input_tokens);
                    usage.output_tokens = usage.output_tokens.saturating_add(parsed.output_tokens);
                }
                usage.messages += 1;
            }
            usage.tool_calls = conn
                .query_row(
                    "SELECT COUNT(*) FROM tool_invocations WHERE session_id = ?1",
                    params![session_id],
                    |row| row.get(0),
                )
                .map_err(|err| HarnessError::store("session_usage tools", err.to_string()))?;
            usage.denials = conn
                .query_row(
                    "SELECT COUNT(*) FROM audit_events WHERE session_id = ?1 AND decision = 'deny'",
                    params![session_id],
                    |row| row.get(0),
                )
                .map_err(|err| HarnessError::store("session_usage denials", err.to_string()))?;
            Ok(usage)
        })
    }

    /// Estimated token count of a stored transcript, for compaction math.
    pub fn transcript_tokens(&self, session_id: &str) -> Result<u64> {
        Ok(self
            .messages(session_id)?
            .iter()
            .map(|stored| stored.message.estimate_tokens())
            .sum::<u64>()
            .max(estimate_text_tokens(session_id)))
    }
}

fn row_to_session(row: &Row<'_>) -> rusqlite::Result<Session> {
    let status_text: String = row.get(4)?;
    let metadata_text: String = row.get(5)?;
    Ok(Session {
        id: row.get(0)?,
        purpose: row.get(1)?,
        title: row.get(2)?,
        workspace: row.get(3)?,
        status: SessionStatus::parse(&status_text).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(err))
        })?,
        metadata: serde_json::from_str(&metadata_text).unwrap_or(Value::Null),
        created_at: parse_iso(&row.get::<_, String>(6)?)?,
        updated_at: parse_iso(&row.get::<_, String>(7)?)?,
    })
}

fn row_to_claim(row: &Row<'_>) -> rusqlite::Result<Claim> {
    let kind_text: String = row.get(3)?;
    let status_text: String = row.get(5)?;
    Ok(Claim {
        id: row.get(0)?,
        session_id: row.get(1)?,
        statement: row.get(2)?,
        kind: ClaimKind::parse(&kind_text).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(err))
        })?,
        confidence: row.get(4)?,
        status: ClaimStatus::parse(&status_text).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(err))
        })?,
        source: row.get(6)?,
        fingerprint: row.get(7)?,
        created_at: parse_iso(&row.get::<_, String>(8)?)?,
        updated_at: parse_iso(&row.get::<_, String>(9)?)?,
    })
}

fn row_to_task(row: &Row<'_>) -> rusqlite::Result<TaskItem> {
    let status_text: String = row.get(4)?;
    Ok(TaskItem {
        id: row.get(0)?,
        session_id: row.get(1)?,
        seq: row.get(2)?,
        title: row.get(3)?,
        status: TaskStatus::parse(&status_text).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(err))
        })?,
        notes: row.get(5)?,
        created_at: parse_iso(&row.get::<_, String>(6)?)?,
        updated_at: parse_iso(&row.get::<_, String>(7)?)?,
    })
}

fn row_to_approval(row: &Row<'_>) -> rusqlite::Result<ApprovalRecord> {
    let status_text: String = row.get(6)?;
    let decided_at: Option<String> = row.get(9)?;
    Ok(ApprovalRecord {
        id: row.get(0)?,
        session_id: row.get(1)?,
        tool: row.get(2)?,
        capability: row.get(3)?,
        resource: row.get(4)?,
        reason: row.get(5)?,
        status: ApprovalStatus::parse(&status_text).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, Box::new(err))
        })?,
        decided_reason: row.get(7)?,
        requested_at: parse_iso(&row.get::<_, String>(8)?)?,
        decided_at: match decided_at {
            Some(value) => Some(parse_iso(&value)?),
            None => None,
        },
    })
}

fn now_iso() -> String {
    iso(Utc::now())
}

fn iso(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

fn parse_iso(value: &str) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|parsed| parsed.with_timezone(&Utc))
        .map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(err))
        })
}

/// Stable fingerprint for deduplicating claims.
///
/// The statement is lowercased, whitespace-collapsed and digit-normalized so
/// "Found 3 exposed keys" and "found 7 exposed keys" collide while genuinely
/// different statements do not.
pub fn claim_fingerprint(kind: ClaimKind, statement: &str) -> String {
    let mut normalized = String::new();
    let mut last_space = true;
    for ch in statement.trim().to_lowercase().chars() {
        let ch = if ch.is_ascii_digit() { '#' } else { ch };
        if ch.is_whitespace() {
            if !last_space {
                normalized.push(' ');
            }
            last_space = true;
        } else {
            normalized.push(ch);
            last_space = false;
        }
    }
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest;
    hasher.update(kind.as_str().as_bytes());
    hasher.update(b"\x1f");
    hasher.update(normalized.as_bytes());
    crate::audit::hex_lower(&hasher.finalize())[..32].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ContentBlock;
    use serde_json::json;

    fn store() -> Store {
        Store::open_in_memory().expect("store")
    }

    #[test]
    fn migrations_are_idempotent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.db");
        let first = Store::open(&path).expect("open");
        let version = first.schema_version().expect("version");
        assert_eq!(version, 3);
        drop(first);
        let second = Store::open(&path).expect("reopen");
        assert_eq!(second.schema_version().expect("version"), version);
    }

    #[test]
    fn sessions_and_messages_round_trip_in_order() {
        let store = store();
        let session = store
            .create_session("general", "test", "/work", json!({"k": "v"}))
            .expect("session");
        let seq1 = store
            .append_message(&session.id, &Message::user("hello"), Usage::default())
            .expect("append");
        let seq2 = store
            .append_message(
                &session.id,
                &Message::assistant(vec![ContentBlock::text("hi")]),
                Usage {
                    input_tokens: 12,
                    output_tokens: 4,
                    ..Usage::default()
                },
            )
            .expect("append");
        assert_eq!((seq1, seq2), (1, 2));
        let messages = store.messages(&session.id).expect("messages");
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[1].message.role, Role::Assistant);
        assert_eq!(messages[1].usage.output_tokens, 4);

        let usage = store.session_usage(&session.id).expect("usage");
        assert_eq!(usage.messages, 2);
        assert_eq!(usage.input_tokens, 12);

        let listed = store.list_sessions(10).expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].messages, 2);

        store
            .set_session_status(&session.id, SessionStatus::Completed)
            .expect("status");
        assert_eq!(
            store.get_session(&session.id).expect("get").status,
            SessionStatus::Completed
        );
    }

    #[test]
    fn unknown_session_is_not_found() {
        let store = store();
        let err = store.get_session("missing").expect_err("missing");
        assert!(matches!(err, HarnessError::NotFound { .. }));
    }

    #[test]
    fn claims_deduplicate_by_normalized_fingerprint() {
        let store = store();
        let session = store
            .create_session("research", "claims", "/work", json!({}))
            .expect("session");
        let first = store
            .record_claim(
                &session.id,
                "Found 3 exposed keys",
                ClaimKind::Finding,
                0.6,
                "tool:http",
            )
            .expect("claim");
        let second = store
            .record_claim(
                &session.id,
                "found   7 exposed keys",
                ClaimKind::Finding,
                0.9,
                "tool:http",
            )
            .expect("claim");
        assert_eq!(first.id, second.id);
        assert!((second.confidence - 0.9).abs() < f64::EPSILON);

        let different = store
            .record_claim(
                &session.id,
                "found exposed keys in a different tenant",
                ClaimKind::Finding,
                0.5,
                "tool:http",
            )
            .expect("claim");
        assert_ne!(first.id, different.id);

        let hits = store
            .query_claims(&session.id, Some("exposed"), None, None, 10)
            .expect("query");
        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn claim_status_transitions_and_evidence_hashing() {
        let store = store();
        let session = store
            .create_session("general", "evidence", "/work", json!({}))
            .expect("session");
        let claim = store
            .record_claim(
                &session.id,
                "service is reachable",
                ClaimKind::Observation,
                0.4,
                "cli",
            )
            .expect("claim");
        let evidence = store
            .attach_evidence(
                &claim.id,
                &session.id,
                "http",
                "https://example.com/health",
                "200 OK",
                Some("{\"status\":\"ok\"}"),
            )
            .expect("evidence");
        assert_eq!(evidence.sha256.len(), 64);
        let loaded = store.evidence_for_claim(&claim.id).expect("evidence");
        assert_eq!(loaded.len(), 1);

        let updated = store
            .set_claim_status(
                &claim.id,
                &session.id,
                ClaimStatus::Confirmed,
                "verified twice",
            )
            .expect("status");
        assert_eq!(updated.status, ClaimStatus::Confirmed);
        assert!(updated.source.contains("verified twice"));

        let missing = store.attach_evidence("nope", &session.id, "http", "u", "n", None);
        assert!(matches!(missing, Err(HarnessError::NotFound { .. })));
    }

    #[test]
    fn tasks_are_ordered_and_updatable() {
        let store = store();
        let session = store
            .create_session("software_engineering", "plan", "/work", json!({}))
            .expect("session");
        let a = store.add_task(&session.id, "read code", "").expect("task");
        let b = store
            .add_task(&session.id, "write patch", "")
            .expect("task");
        assert_eq!((a.seq, b.seq), (1, 2));
        store
            .update_task(&a.id, &session.id, Some(TaskStatus::Done), Some("finished"))
            .expect("update");
        let tasks = store.list_tasks(&session.id).expect("tasks");
        assert_eq!(tasks[0].status, TaskStatus::Done);
        assert_eq!(tasks[0].notes, "finished");
    }

    #[test]
    fn approvals_require_pending_state() {
        let store = store();
        let session = store
            .create_session("operations", "approve", "/work", json!({}))
            .expect("session");
        store
            .create_approval(
                "ap-1",
                &session.id,
                "shell.exec",
                "process.exec",
                "terraform apply",
                "destructive",
            )
            .expect("approval");
        let pending = store
            .approvals(Some(ApprovalStatus::Pending), 10)
            .expect("list");
        assert_eq!(pending.len(), 1);
        let decided = store
            .decide_approval("ap-1", ApprovalStatus::Approved, "operator approved")
            .expect("decide");
        assert_eq!(decided.status, ApprovalStatus::Approved);
        assert!(decided.decided_at.is_some());
        assert!(
            store
                .decide_approval("ap-1", ApprovalStatus::Denied, "again")
                .is_err()
        );
    }

    #[test]
    fn audit_chain_detects_tampering() {
        let store = store();
        let key = AuditKey::from_bytes([9u8; 32]);
        let session = store
            .create_session("general", "audit", "/work", json!({}))
            .expect("session");
        for index in 0..5 {
            store
                .append_audit(
                    &key,
                    Some(&session.id),
                    "agent",
                    "tool.invoke",
                    "fs.read",
                    format!("file-{index}.txt").as_str(),
                    "allow",
                    "read",
                )
                .expect("audit");
        }
        let verified = store.verify_audit(&key).expect("verify");
        assert!(verified.valid);
        assert_eq!(verified.entries, 5);

        {
            let guard = store.inner.conn.lock().expect("lock");
            guard
                .execute(
                    "UPDATE audit_events SET resource = 'tampered' WHERE seq = 3",
                    [],
                )
                .expect("tamper");
        }
        let broken = store.verify_audit(&key).expect("verify");
        assert!(!broken.valid);
        assert_eq!(broken.first_invalid_seq, Some(3));

        let wrong_key = AuditKey::from_bytes([1u8; 32]);
        assert!(!store.verify_audit(&wrong_key).expect("verify").valid);
    }

    #[test]
    fn artifact_registration_round_trips() {
        let store = store();
        let session = store
            .create_session("data_analysis", "artifact", "/work", json!({}))
            .expect("session");
        store
            .record_artifact(&session.id, "chart.svg", "/work/chart.svg", "abc", 42)
            .expect("artifact");
        let artifacts = store.artifacts(&session.id).expect("list");
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].bytes, 42);
    }

    #[test]
    fn tool_receipts_capture_duration_and_errors() {
        let store = store();
        let session = store
            .create_session("general", "receipts", "/work", json!({}))
            .expect("session");
        let start = Utc::now();
        store
            .record_tool_invocation(
                &session.id,
                1,
                "fs.read",
                "fs.read",
                &json!({"path": "a.txt"}),
                "contents",
                false,
                "allow",
                start,
                start + chrono::Duration::milliseconds(15),
            )
            .expect("receipt");
        let receipts = store.tool_invocations(&session.id, 10).expect("list");
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].duration_ms, 15);
        assert!(!receipts[0].is_error);
        assert_eq!(
            store.session_usage(&session.id).expect("usage").tool_calls,
            1
        );
    }

    #[test]
    fn transcript_token_estimate_is_positive() {
        let store = store();
        let session = store
            .create_session("general", "tokens", "/work", json!({}))
            .expect("session");
        store
            .append_message(&session.id, &Message::user("hello world"), Usage::default())
            .expect("append");
        assert!(store.transcript_tokens(&session.id).expect("tokens") > 0);
    }
}
