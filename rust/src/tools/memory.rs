//! Evidence ledger tools.
//!
//! The ledger is the harness's answer to "why do you believe that?" — every
//! claim carries a kind, a confidence, a source, a normalized fingerprint and
//! zero or more evidence records with content hashes. Claims occupy exactly one
//! session, so one engagement's conclusions cannot be read as another's.

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::error::{HarnessError, Result};
use crate::store::{ClaimKind, ClaimStatus, Evidence};

use super::{Tool, ToolContext, ToolOutcome, ToolSpec};

const CLAIM_KINDS: [&str; 6] = [
    "observation",
    "finding",
    "hypothesis",
    "decision",
    "lesson",
    "task",
];

const CLAIM_STATUSES: [&str; 5] = ["open", "confirmed", "refuted", "withdrawn", "superseded"];

fn claim_kind(input: &Value) -> Result<ClaimKind> {
    let text = input
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("observation");
    ClaimKind::parse(&text.to_ascii_lowercase())
        .map_err(|err| HarnessError::invalid("kind", err.to_string()))
}

fn claim_status(input: &Value) -> Result<ClaimStatus> {
    let text = input
        .get("status")
        .and_then(Value::as_str)
        .ok_or_else(|| HarnessError::invalid("status", "`status` is required"))?;
    ClaimStatus::parse(&text.to_ascii_lowercase())
        .map_err(|err| HarnessError::invalid("status", err.to_string()))
}

fn claim_record_spec() -> ToolSpec {
    ToolSpec {
        name: "claim.record".to_string(),
        description: "Record a claim in the session ledger: an observation, finding, hypothesis, \
                      decision, lesson or task. Statements are deduplicated by a normalized \
                      fingerprint, so re-recording the same claim raises its confidence instead of \
                      duplicating it. Attach evidence at the same time when you have it: a finding \
                      without evidence stays an unverified claim."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "statement": {"type": "string", "minLength": 3, "maxLength": 4000},
                "kind": {"type": "string", "enum": CLAIM_KINDS},
                "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                "source": {"type": "string", "maxLength": 500},
                "evidence": {
                    "type": "array",
                    "maxItems": 20,
                    "items": {
                        "type": "object",
                        "properties": {
                            "kind": {"type": "string", "minLength": 1, "maxLength": 50},
                            "uri": {"type": "string", "maxLength": 2000},
                            "content": {"type": "string"},
                            "note": {"type": "string", "maxLength": 2000}
                        },
                        "required": ["kind"],
                        "additionalProperties": false
                    }
                }
            },
            "required": ["statement"],
            "additionalProperties": false
        }),
        capabilities: vec![crate::policy::Capability::MemoryWrite],
        read_only: false,
    }
}

/// `claim.record` implementation.
pub struct ClaimRecord;

#[async_trait]
impl Tool for ClaimRecord {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(claim_record_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        let statement = input
            .get("statement")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HarnessError::invalid("statement", "`statement` is required"))?;
        let kind = claim_kind(&input)?;
        let confidence = input
            .get("confidence")
            .and_then(Value::as_f64)
            .unwrap_or(0.5)
            .clamp(0.0, 1.0);
        let source = input
            .get("source")
            .and_then(Value::as_str)
            .unwrap_or("agent")
            .to_string();
        ctx.authorize_memory("claim.record", &statement).await?;
        let claim =
            ctx.store
                .record_claim(&ctx.session_id, &statement, kind, confidence, &source)?;
        let mut evidence_records: Vec<Evidence> = Vec::new();
        if let Some(evidence) = input.get("evidence").and_then(Value::as_array) {
            for item in evidence {
                let evidence_kind = item.get("kind").and_then(Value::as_str).unwrap_or("note");
                let uri = item.get("uri").and_then(Value::as_str).unwrap_or("");
                let note = item.get("note").and_then(Value::as_str).unwrap_or("");
                let content = item.get("content").and_then(Value::as_str);
                if uri.is_empty() && content.is_none() && note.is_empty() {
                    continue;
                }
                let record = ctx.store.attach_evidence(
                    &claim.id,
                    &ctx.session_id,
                    evidence_kind,
                    uri,
                    note,
                    content,
                )?;
                evidence_records.push(record);
            }
        }
        let response = json!({
            "claim": {
                "id": claim.id,
                "statement": claim.statement,
                "kind": claim.kind,
                "confidence": claim.confidence,
                "status": claim.status,
                "fingerprint": claim.fingerprint,
                "updated_at": claim.updated_at,
            },
            "evidence_attached": evidence_records.len(),
        });
        Ok(ToolOutcome::ok_with(
            serde_json::to_string_pretty(&response).unwrap_or_default(),
            json!({"claim_id": claim.id, "evidence": evidence_records.len()}),
        ))
    }
}

fn claim_query_spec() -> ToolSpec {
    ToolSpec {
        name: "claim.query".to_string(),
        description: "Search the session ledger by text, kind and status. Returns each matching \
                      claim with its confidence, status, source, timestamps and attached evidence \
                      references so you can cite what you already established instead of \
                      rediscovering it."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "query": {"type": "string", "maxLength": 500},
                "kind": {"type": "string", "enum": CLAIM_KINDS},
                "status": {"type": "string", "enum": CLAIM_STATUSES},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200}
            },
            "additionalProperties": false
        }),
        capabilities: vec![crate::policy::Capability::FsRead],
        read_only: true,
    }
}

/// `claim.query` implementation.
pub struct ClaimQuery;

#[async_trait]
impl Tool for ClaimQuery {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(claim_query_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        let query = input.get("query").and_then(Value::as_str);
        let kind = input
            .get("kind")
            .and_then(Value::as_str)
            .map(|text| {
                ClaimKind::parse(&text.to_ascii_lowercase())
                    .map_err(|err| HarnessError::invalid("kind", err.to_string()))
            })
            .transpose()?;
        let status = input
            .get("status")
            .and_then(Value::as_str)
            .map(|text| {
                ClaimStatus::parse(&text.to_ascii_lowercase())
                    .map_err(|err| HarnessError::invalid("status", err.to_string()))
            })
            .transpose()?;
        let limit = input
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .clamp(1, 200) as u32;
        let claims = ctx
            .store
            .query_claims(&ctx.session_id, query, kind, status, limit)?;
        let mut rendered = Vec::with_capacity(claims.len());
        for claim in &claims {
            let evidence = ctx.store.evidence_for_claim(&claim.id)?;
            rendered.push(json!({
                "id": claim.id,
                "statement": claim.statement,
                "kind": claim.kind,
                "confidence": claim.confidence,
                "status": claim.status,
                "source": claim.source,
                "created_at": claim.created_at,
                "updated_at": claim.updated_at,
                "evidence": evidence.iter().map(|record| json!({
                    "id": record.id,
                    "kind": record.kind,
                    "uri": record.uri,
                    "sha256": record.sha256,
                    "note": record.note,
                    "has_content": record.content.is_some(),
                })).collect::<Vec<_>>(),
            }));
        }
        let response = json!({"count": rendered.len(), "claims": rendered});
        Ok(ToolOutcome::ok_with(
            serde_json::to_string_pretty(&response).unwrap_or_default(),
            json!({"count": claims.len()}),
        ))
    }
}

fn claim_update_spec() -> ToolSpec {
    ToolSpec {
        name: "claim.update".to_string(),
        description: "Change a claim's status after new evidence: confirm it, refute it, withdraw \
                      it or mark it superseded by a later claim. Always give a reason; the reason is \
                      appended to the claim's source so the transition is auditable later."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "claim_id": {"type": "string", "minLength": 1},
                "status": {"type": "string", "enum": CLAIM_STATUSES},
                "reason": {"type": "string", "maxLength": 2000}
            },
            "required": ["claim_id", "status"],
            "additionalProperties": false
        }),
        capabilities: vec![crate::policy::Capability::MemoryWrite],
        read_only: false,
    }
}

/// `claim.update` implementation.
pub struct ClaimUpdate;

#[async_trait]
impl Tool for ClaimUpdate {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(claim_update_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        let claim_id = input
            .get("claim_id")
            .and_then(Value::as_str)
            .ok_or_else(|| HarnessError::invalid("claim_id", "`claim_id` is required"))?;
        let status = claim_status(&input)?;
        let reason = input.get("reason").and_then(Value::as_str).unwrap_or("");
        ctx.authorize_memory("claim.update", claim_id).await?;
        let claim = ctx
            .store
            .set_claim_status(claim_id, &ctx.session_id, status, reason)?;
        Ok(ToolOutcome::ok_with(
            serde_json::to_string_pretty(&json!({
                "id": claim.id,
                "status": claim.status,
                "source": claim.source,
                "updated_at": claim.updated_at,
            }))
            .unwrap_or_default(),
            json!({"claim_id": claim.id, "status": claim.status}),
        ))
    }
}

fn evidence_attach_spec() -> ToolSpec {
    ToolSpec {
        name: "evidence.attach".to_string(),
        description: "Attach one evidence record to an existing claim. Evidence has a kind (http, \
                      file, command, log, screenshot, quote), a URI locating it, an optional note and \
                      optional inline content. The tool hashes the content or URI with SHA-256 and \
                      stores the digest, so a later reader can verify that the evidence was not \
                      altered."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "claim_id": {"type": "string", "minLength": 1},
                "kind": {"type": "string", "minLength": 1, "maxLength": 50},
                "uri": {"type": "string", "maxLength": 2000},
                "note": {"type": "string", "maxLength": 2000},
                "content": {"type": "string", "maxLength": 100000}
            },
            "required": ["claim_id", "kind"],
            "additionalProperties": false
        }),
        capabilities: vec![crate::policy::Capability::MemoryWrite],
        read_only: false,
    }
}

/// `evidence.attach` implementation.
pub struct EvidenceAttach;

#[async_trait]
impl Tool for EvidenceAttach {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(evidence_attach_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        let claim_id = input
            .get("claim_id")
            .and_then(Value::as_str)
            .ok_or_else(|| HarnessError::invalid("claim_id", "`claim_id` is required"))?;
        let kind = input.get("kind").and_then(Value::as_str).unwrap_or("note");
        let uri = input.get("uri").and_then(Value::as_str).unwrap_or("");
        let note = input.get("note").and_then(Value::as_str).unwrap_or("");
        let content = input.get("content").and_then(Value::as_str);
        if uri.is_empty() && content.is_none() && note.is_empty() {
            return Err(HarnessError::invalid(
                "uri",
                "provide at least one of `uri`, `content` or `note`",
            ));
        }
        ctx.authorize_memory("evidence.attach", claim_id).await?;
        let record =
            ctx.store
                .attach_evidence(claim_id, &ctx.session_id, kind, uri, note, content)?;
        Ok(ToolOutcome::ok_with(
            serde_json::to_string_pretty(&json!({
                "id": record.id,
                "claim_id": record.claim_id,
                "kind": record.kind,
                "uri": record.uri,
                "sha256": record.sha256,
                "created_at": record.created_at,
            }))
            .unwrap_or_default(),
            json!({"claim_id": record.claim_id, "sha256": record.sha256}),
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
                crate::domain::Purpose::SecurityAssessment,
                Arc::new(Redactor::new(&[]).expect("redactor")),
            )
            .expect("policy"),
        );
        let store = Store::open_in_memory().expect("store");
        let session = store
            .create_session(
                "security_assessment",
                "ledger",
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
            audit_key: Arc::new(crate::audit::AuditKey::from_bytes([8u8; 32])),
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
    async fn records_claims_with_evidence_and_queries_them() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path()).await;
        let outcome = ClaimRecord
            .invoke(
                &ctx,
                json!({
                    "statement": "The admin endpoint requires no authentication",
                    "kind": "finding",
                    "confidence": 0.8,
                    "source": "tool:http.request",
                    "evidence": [{
                        "kind": "http",
                        "uri": "https://example.test/admin",
                        "content": "HTTP/1.1 200 OK",
                        "note": "no auth challenge"
                    }]
                }),
            )
            .await
            .expect("record");
        assert!(outcome.content.contains("finding"));
        let claim_id = outcome.metadata["claim_id"]
            .as_str()
            .expect("id")
            .to_string();

        let queried = ClaimQuery
            .invoke(&ctx, json!({"query": "admin", "status": "open"}))
            .await
            .expect("query");
        assert!(queried.content.contains("admin endpoint"));
        assert!(queried.content.contains("has_content"));

        let updated = ClaimUpdate
            .invoke(
                &ctx,
                json!({"claim_id": claim_id, "status": "confirmed", "reason": "reproduced twice"}),
            )
            .await
            .expect("update");
        assert!(updated.content.contains("confirmed"));

        let attached = EvidenceAttach
            .invoke(
                &ctx,
                json!({"claim_id": claim_id, "kind": "quote", "note": "operator confirmed"}),
            )
            .await
            .expect("attach");
        assert!(attached.content.contains("sha256"));
    }

    #[tokio::test]
    async fn duplicate_statements_merge() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path()).await;
        let first = ClaimRecord
            .invoke(
                &ctx,
                json!({"statement": "3 hosts expose SSH", "confidence": 0.4}),
            )
            .await
            .expect("first");
        let second = ClaimRecord
            .invoke(
                &ctx,
                json!({"statement": "7 hosts expose SSH", "confidence": 0.7}),
            )
            .await
            .expect("second");
        assert_eq!(first.metadata["claim_id"], second.metadata["claim_id"]);
    }

    #[tokio::test]
    async fn unknown_status_is_rejected() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path()).await;
        let err = ClaimUpdate
            .invoke(&ctx, json!({"claim_id": "x", "status": "maybe"}))
            .await
            .expect_err("invalid");
        assert!(matches!(err, HarnessError::Invalid { .. }));
    }
}
