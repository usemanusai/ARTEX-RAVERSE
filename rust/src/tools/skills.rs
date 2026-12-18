//! `skill.list` and `skill.read`.
//!
//! The tools expose operator-authored procedure bundles from the indexed
//! [`crate::skills::SkillLibrary`]. They are read-only and still pass through
//! path authorization, so a skill directory excluded by policy cannot be read
//! through this surface.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::error::{HarnessError, Result};
use crate::skills::SkillLibrary;

use super::{Tool, ToolContext, ToolOutcome, ToolSpec};

fn skill_list_spec() -> ToolSpec {
    ToolSpec {
        name: "skill.list".to_string(),
        description: "List operator-authored procedure bundles (skills) available in this \
                      workspace. Each entry has a name, a description and the path to its \
                      SKILL.md. Read one with skill.read before following it."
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

/// `skill.list` implementation.
pub struct SkillList {
    library: Arc<SkillLibrary>,
}

impl SkillList {
    pub fn new(library: Arc<SkillLibrary>) -> Self {
        SkillList { library }
    }
}

#[async_trait]
impl Tool for SkillList {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(skill_list_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, _input: Value) -> Result<ToolOutcome> {
        let summaries = self.library.summaries();
        let rendered: Vec<Value> = summaries
            .iter()
            .map(|summary| {
                json!({
                    "name": summary.name,
                    "description": summary.description,
                    "path": summary.path,
                    "bytes": summary.bytes,
                })
            })
            .collect();
        // A skill outside the authorized roots is advertised but cannot be
        // read; hide it so the model is not pointed at an unreachable file.
        let mut reachable = Vec::new();
        for summary in summaries {
            if ctx.policy.resolve_path(&summary.path, false).is_ok()
                && let Some(entry) = rendered
                    .iter()
                    .find(|entry| entry.get("name").and_then(Value::as_str) == Some(&summary.name))
            {
                reachable.push(entry.clone());
            }
        }
        Ok(ToolOutcome::ok_with(
            serde_json::to_string_pretty(&json!({
                "root": self.library.root().to_string_lossy(),
                "count": reachable.len(),
                "skills": reachable,
            }))
            .unwrap_or_default(),
            json!({"count": reachable.len()}),
        ))
    }
}

fn skill_read_spec() -> ToolSpec {
    ToolSpec {
        name: "skill.read".to_string(),
        description: "Read one skill bundle by name. Returns the full SKILL.md. Follow its \
                      procedure only where it satisfies the current policy posture; the skill \
                      cannot grant capabilities the policy denies."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "name": {"type": "string", "minLength": 1, "maxLength": 200}
            },
            "required": ["name"],
            "additionalProperties": false
        }),
        capabilities: vec![crate::policy::Capability::FsRead],
        read_only: true,
    }
}

/// `skill.read` implementation.
pub struct SkillRead {
    library: Arc<SkillLibrary>,
}

impl SkillRead {
    pub fn new(library: Arc<SkillLibrary>) -> Self {
        SkillRead { library }
    }
}

#[async_trait]
impl Tool for SkillRead {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(skill_read_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        let name = input
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| HarnessError::invalid("name", "`name` is required"))?;
        let skill = self
            .library
            .find(name)
            .ok_or_else(|| HarnessError::NotFound {
                entity: "skill".to_string(),
                id: name.to_string(),
            })?;
        ctx.authorize_path("skill.read", &skill.path.to_string_lossy(), false)
            .await?;
        Ok(ToolOutcome::ok_with(
            skill.content.clone(),
            json!({
                "name": skill.name,
                "path": skill.path.to_string_lossy(),
                "bytes": skill.bytes,
            }),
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

    fn context(dir: &std::path::Path) -> ToolContext {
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
                "skills",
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
            audit_key: Arc::new(crate::audit::AuditKey::from_bytes([7u8; 32])),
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
    async fn lists_and_reads_bundles() {
        let dir = tempfile::tempdir().expect("dir");
        let skill_dir = dir.path().join("skills").join("deploy");
        std::fs::create_dir_all(&skill_dir).expect("mkdir");
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: deploy\ndescription: ship safely\n---\nRun the pipeline.\n",
        )
        .expect("write");
        let library =
            Arc::new(SkillLibrary::load(&dir.path().join("skills"), 1024 * 1024).expect("library"));
        let ctx = context(dir.path());
        let listed = SkillList::new(library.clone())
            .invoke(&ctx, json!({}))
            .await
            .expect("list");
        assert!(listed.content.contains("ship safely"));
        let read = SkillRead::new(library.clone())
            .invoke(&ctx, json!({"name": "deploy"}))
            .await
            .expect("read");
        assert!(read.content.contains("Run the pipeline."));
    }

    #[tokio::test]
    async fn unknown_skill_is_not_found() {
        let dir = tempfile::tempdir().expect("dir");
        let library = Arc::new(SkillLibrary::default());
        let ctx = context(dir.path());
        let err = SkillRead::new(library)
            .invoke(&ctx, json!({"name": "nope"}))
            .await
            .expect_err("missing");
        assert!(matches!(err, HarnessError::NotFound { .. }));
    }
}
