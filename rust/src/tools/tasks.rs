//! Plan tools: the model-visible task list for a session turn.
//!
//! A plan is not decoration. It gives the model a durable place to record what
//! it intends to do and what remains, survives context compaction, and gives an
//! operator a precise view of progress through the API.

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::error::{HarnessError, Result};
use crate::store::TaskStatus;

use super::{Tool, ToolContext, ToolOutcome, ToolSpec};

const TASK_STATUSES: [&str; 5] = ["pending", "in_progress", "done", "blocked", "cancelled"];

fn task_add_spec() -> ToolSpec {
    ToolSpec {
        name: "task.add".to_string(),
        description: "Append one item to the session plan. Use it before starting multi-step work \
                      so progress is inspectable and survives context compaction. Keep items small \
                      and outcome-shaped (\"run the migration test\"), not activity-shaped (\"work on \
                      migration\")."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "title": {"type": "string", "minLength": 1, "maxLength": 500},
                "notes": {"type": "string", "maxLength": 4000}
            },
            "required": ["title"],
            "additionalProperties": false
        }),
        capabilities: vec![crate::policy::Capability::MemoryWrite],
        read_only: false,
    }
}

/// `task.add` implementation.
pub struct TaskAdd;

#[async_trait]
impl Tool for TaskAdd {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(task_add_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        let title = input
            .get("title")
            .and_then(Value::as_str)
            .ok_or_else(|| HarnessError::invalid("title", "`title` is required"))?;
        let notes = input.get("notes").and_then(Value::as_str).unwrap_or("");
        ctx.authorize_memory("task.add", title).await?;
        let task = ctx.store.add_task(&ctx.session_id, title, notes)?;
        Ok(ToolOutcome::ok_with(
            serde_json::to_string_pretty(&json!({
                "id": task.id,
                "seq": task.seq,
                "title": task.title,
                "status": task.status,
                "notes": task.notes,
            }))
            .unwrap_or_default(),
            json!({"task_id": task.id, "seq": task.seq}),
        ))
    }
}

fn task_update_spec() -> ToolSpec {
    ToolSpec {
        name: "task.update".to_string(),
        description: "Update a plan item's status and notes. Mark an item done only when its \
                      outcome is verified; mark it blocked with the blocker in notes when you \
                      cannot proceed."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "minLength": 1},
                "status": {"type": "string", "enum": TASK_STATUSES},
                "notes": {"type": "string", "maxLength": 4000}
            },
            "required": ["task_id"],
            "additionalProperties": false
        }),
        capabilities: vec![crate::policy::Capability::MemoryWrite],
        read_only: false,
    }
}

/// `task.update` implementation.
pub struct TaskUpdate;

#[async_trait]
impl Tool for TaskUpdate {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(task_update_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        let task_id = input
            .get("task_id")
            .and_then(Value::as_str)
            .ok_or_else(|| HarnessError::invalid("task_id", "`task_id` is required"))?;
        let status = match input.get("status").and_then(Value::as_str) {
            Some(text) => Some(
                TaskStatus::parse(&text.to_ascii_lowercase())
                    .map_err(|err| HarnessError::invalid("status", err.to_string()))?,
            ),
            None => None,
        };
        let notes = input.get("notes").and_then(Value::as_str);
        if status.is_none() && notes.is_none() {
            return Err(HarnessError::invalid(
                "status",
                "provide `status`, `notes` or both",
            ));
        }
        ctx.authorize_memory("task.update", task_id).await?;
        let task = ctx
            .store
            .update_task(task_id, &ctx.session_id, status, notes)?;
        Ok(ToolOutcome::ok_with(
            serde_json::to_string_pretty(&json!({
                "id": task.id,
                "seq": task.seq,
                "title": task.title,
                "status": task.status,
                "notes": task.notes,
                "updated_at": task.updated_at,
            }))
            .unwrap_or_default(),
            json!({"task_id": task.id, "status": task.status}),
        ))
    }
}

fn task_list_spec() -> ToolSpec {
    ToolSpec {
        name: "task.list".to_string(),
        description: "List the session plan in order with each item's status and notes. Call it \
                      after compaction or when resuming to re-establish what is done and what \
                      remains before starting new work."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        }),
        capabilities: vec![crate::policy::Capability::FsRead],
        read_only: true,
    }
}

/// `task.list` implementation.
pub struct TaskList;

#[async_trait]
impl Tool for TaskList {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(task_list_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, _input: Value) -> Result<ToolOutcome> {
        let tasks = ctx.store.list_tasks(&ctx.session_id)?;
        let open = tasks
            .iter()
            .filter(|task| {
                matches!(
                    task.status,
                    TaskStatus::Pending | TaskStatus::InProgress | TaskStatus::Blocked
                )
            })
            .count();
        let rendered: Vec<Value> = tasks
            .iter()
            .map(|task| {
                json!({
                    "id": task.id,
                    "seq": task.seq,
                    "title": task.title,
                    "status": task.status,
                    "notes": task.notes,
                })
            })
            .collect();
        Ok(ToolOutcome::ok_with(
            serde_json::to_string_pretty(&json!({
                "total": rendered.len(),
                "open": open,
                "tasks": rendered,
            }))
            .unwrap_or_default(),
            json!({"total": tasks.len(), "open": open}),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{AutoBroker, PolicyConfig, PolicyEngine};
    use crate::redact::Redactor;
    use crate::store::Store;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    async fn context(dir: &std::path::Path) -> ToolContext {
        let policy = Arc::new(
            PolicyEngine::new(
                PolicyConfig::default(),
                dir,
                crate::domain::Purpose::SoftwareEngineering,
                Arc::new(Redactor::new(&[]).expect("redactor")),
            )
            .expect("policy"),
        );
        let store = Store::open_in_memory().expect("store");
        let session = store
            .create_session(
                "software_engineering",
                "plan",
                &dir.to_string_lossy(),
                json!({}),
            )
            .expect("session");
        ToolContext {
            session_id: session.id,
            turn: 1,
            limits: super::super::ToolLimits::from_policy(&policy),
            policy,
            store,
            audit_key: Arc::new(crate::audit::AuditKey::from_bytes([9u8; 32])),
            broker: Arc::new(AutoBroker),
            http: reqwest::Client::new(),
            data_dir: dir.to_path_buf(),
            artifacts_dir: dir.join("artifacts"),
            redactor: Arc::new(Redactor::new(&[]).expect("redactor")),
            cancel: CancellationToken::new(),
            notifier: None,
        }
    }

    #[tokio::test]
    async fn plan_lifecycle() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path()).await;
        let added = TaskAdd
            .invoke(&ctx, json!({"title": "reproduce the failure"}))
            .await
            .expect("add");
        let task_id = added.metadata["task_id"].as_str().expect("id").to_string();
        TaskUpdate
            .invoke(
                &ctx,
                json!({"task_id": task_id, "status": "done", "notes": "confirmed on main"}),
            )
            .await
            .expect("update");
        let listed = TaskList.invoke(&ctx, json!({})).await.expect("list");
        assert!(listed.content.contains("reproduce the failure"));
        assert!(listed.content.contains("\"open\": 0"));
    }

    #[tokio::test]
    async fn update_requires_something_to_change() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path()).await;
        let added = TaskAdd
            .invoke(&ctx, json!({"title": "x"}))
            .await
            .expect("add");
        let task_id = added.metadata["task_id"].as_str().expect("id").to_string();
        let err = TaskUpdate
            .invoke(&ctx, json!({"task_id": task_id}))
            .await
            .expect_err("nothing to change");
        assert!(matches!(err, HarnessError::Invalid { .. }));
    }
}
