//! Session reports.
//!
//! A report is a read-only projection of the durable session state: the plan,
//! the claim ledger with evidence, tool receipts, artifacts, usage and the
//! audit chain. It is rendered as Markdown for humans and serialized as JSON
//! for downstream systems, so nothing here re-derives state the store already
//! owns.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::audit::AuditKey;
use crate::error::{HarnessError, Result};
use crate::store::{
    ArtifactRecord, AuditEntry, Claim, Evidence, Session, SessionUsage, Store, TaskItem,
    ToolInvocation,
};

/// One claim with the evidence attached to it.
#[derive(Debug, Clone, Serialize)]
pub struct ReportClaim {
    pub claim: Claim,
    pub evidence: Vec<Evidence>,
}

/// One rendered line of the transcript timeline.
#[derive(Debug, Clone, Serialize)]
pub struct TimelineItem {
    pub seq: i64,
    pub role: String,
    pub kind: String,
    pub text: String,
}

/// Everything a report exposes.
#[derive(Debug, Clone, Serialize)]
pub struct SessionReport {
    pub session: Session,
    pub usage: SessionUsage,
    pub tasks: Vec<TaskItem>,
    pub claims: Vec<ReportClaim>,
    pub artifacts: Vec<ArtifactRecord>,
    pub tool_calls: Vec<ToolInvocation>,
    pub audit: Vec<AuditEntry>,
    pub timeline: Vec<TimelineItem>,
    pub audit_valid: bool,
    pub counts: BTreeMap<String, i64>,
}

/// Build the report for one session from the store.
pub fn build(store: &Store, session_id: &str, audit_key: &AuditKey) -> Result<SessionReport> {
    let session = store.get_session(session_id)?;
    let usage = store.session_usage(session_id)?;
    let tasks = store.list_tasks(session_id)?;
    let claims = store.query_claims(session_id, None, None, None, 1000)?;
    let mut report_claims = Vec::new();
    for claim in claims {
        let evidence = store.evidence_for_claim(&claim.id)?;
        report_claims.push(ReportClaim { claim, evidence });
    }
    let artifacts = store.artifacts(session_id)?;
    let tool_calls = store.tool_invocations(session_id, 1000)?;
    let audit = store.audit_entries(Some(session_id), 5000)?;
    let audit_valid = store.verify_audit(audit_key)?.valid;
    let stored = store.messages(session_id)?;
    let mut timeline = Vec::new();
    for item in stored {
        let message = &item.message;
        for block in &message.blocks {
            let (kind, text) = match block {
                crate::model::ContentBlock::Text { text } => ("text", text.clone()),
                crate::model::ContentBlock::Thinking { text } => ("thinking", text.clone()),
                crate::model::ContentBlock::ToolUse { name, input, .. } => (
                    "tool_use",
                    format!("{} {}", name, truncate(&input.to_string(), 400)),
                ),
                crate::model::ContentBlock::ToolResult {
                    content, is_error, ..
                } => (
                    if *is_error {
                        "tool_error"
                    } else {
                        "tool_result"
                    },
                    truncate(content, 400),
                ),
            };
            timeline.push(TimelineItem {
                seq: item.seq,
                role: message.role.as_str().to_string(),
                kind: kind.to_string(),
                text,
            });
        }
    }
    let mut counts = BTreeMap::new();
    counts.insert("messages".to_string(), usage.messages);
    counts.insert("tool_calls".to_string(), usage.tool_calls);
    counts.insert("claims".to_string(), report_claims.len() as i64);
    counts.insert("tasks".to_string(), tasks.len() as i64);
    counts.insert("artifacts".to_string(), artifacts.len() as i64);
    counts.insert("audit_records".to_string(), audit.len() as i64);
    counts.insert(
        "open_tasks".to_string(),
        tasks
            .iter()
            .filter(|task| {
                matches!(
                    task.status,
                    crate::store::TaskStatus::Pending
                        | crate::store::TaskStatus::InProgress
                        | crate::store::TaskStatus::Blocked
                )
            })
            .count() as i64,
    );
    Ok(SessionReport {
        session,
        usage,
        tasks,
        claims: report_claims,
        artifacts,
        tool_calls,
        audit,
        timeline,
        audit_valid,
        counts,
    })
}

/// Render the report as Markdown.
pub fn markdown(report: &SessionReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("# {}\n\n", report.session.title));
    out.push_str(&format!(
        "- Session: `{}`\n- Purpose: `{}`\n- Status: `{}`\n- Workspace: `{}`\n- Created: {}\n\n",
        report.session.id,
        report.session.purpose,
        report.session.status.as_str(),
        report.session.workspace,
        report.session.created_at.to_rfc3339()
    ));
    out.push_str("## Usage\n\n");
    out.push_str(&format!(
        "| messages | tool calls | input tokens | output tokens | denials |\n|---:|---:|---:|---:|---:|\n| {} | {} | {} | {} | {} |\n\n",
        report.usage.messages,
        report.usage.tool_calls,
        report.usage.input_tokens,
        report.usage.output_tokens,
        report.usage.denials
    ));
    out.push_str("## Plan\n\n");
    if report.tasks.is_empty() {
        out.push_str("_No plan items._\n\n");
    } else {
        for task in &report.tasks {
            out.push_str(&format!(
                "- [{}] {} ({}){}\n",
                task.status.as_str(),
                task.title,
                task.seq,
                if task.notes.trim().is_empty() {
                    String::new()
                } else {
                    format!(" — {}", task.notes)
                }
            ));
        }
        out.push('\n');
    }
    out.push_str("## Claims and evidence\n\n");
    if report.claims.is_empty() {
        out.push_str("_No claims recorded._\n\n");
    } else {
        for entry in &report.claims {
            out.push_str(&format!(
                "### {} — {} ({:.2} confidence, {})\n\n",
                entry.claim.kind.as_str(),
                entry.claim.statement,
                entry.claim.confidence,
                entry.claim.status.as_str()
            ));
            if !entry.claim.source.trim().is_empty() {
                out.push_str(&format!("Source: {}\n\n", entry.claim.source));
            }
            if entry.evidence.is_empty() {
                out.push_str("_No evidence attached._\n\n");
            } else {
                for evidence in &entry.evidence {
                    out.push_str(&format!(
                        "- `{}` {} — sha256 `{}`{}\n",
                        evidence.kind,
                        if evidence.uri.is_empty() {
                            "(no uri)"
                        } else {
                            &evidence.uri
                        },
                        evidence.sha256,
                        if evidence.note.trim().is_empty() {
                            String::new()
                        } else {
                            format!(" — {}", evidence.note)
                        }
                    ));
                }
                out.push('\n');
            }
        }
    }
    out.push_str("## Artifacts\n\n");
    if report.artifacts.is_empty() {
        out.push_str("_No artifacts._\n\n");
    } else {
        for artifact in &report.artifacts {
            out.push_str(&format!(
                "- {} — {} bytes — `{}` — sha256 `{}`\n",
                artifact.name, artifact.bytes, artifact.path, artifact.sha256
            ));
        }
        out.push('\n');
    }
    out.push_str("## Tool activity\n\n");
    if report.tool_calls.is_empty() {
        out.push_str("_No tool calls._\n\n");
    } else {
        for call in &report.tool_calls {
            out.push_str(&format!(
                "- turn {} `{}` ({}) — {} ms — {}{}\n",
                call.turn,
                call.tool,
                call.capability,
                call.duration_ms,
                call.decision,
                if call.is_error { " — error" } else { "" }
            ));
        }
        out.push('\n');
    }
    out.push_str("## Transcript timeline\n\n");
    for item in report.timeline.iter().take(200) {
        out.push_str(&format!(
            "- `{}` {} {}: {}\n",
            item.seq,
            item.role,
            item.kind,
            truncate(&item.text.replace('\n', " "), 300)
        ));
    }
    out.push_str(&format!(
        "\n## Audit\n\n{} records, chain {}\n",
        report.audit.len(),
        if report.audit_valid {
            "valid"
        } else {
            "invalid"
        }
    ));
    out
}

fn truncate(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        text.to_string()
    } else {
        format!("{}…", text.chars().take(limit).collect::<String>())
    }
}

/// Validate a session id before building a report.
pub fn ensure_session(store: &Store, session_id: &str) -> Result<Session> {
    if session_id.trim().is_empty() {
        return Err(HarnessError::invalid("session", "session id is required"));
    }
    store.get_session(session_id)
}
