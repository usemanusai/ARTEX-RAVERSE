//! System prompt construction.
//!
//! The prompt is assembled from facts, not adjectives: the purpose charter, the
//! concrete policy posture, the tool inventory with required arguments, the
//! session's plan and the claim ledger's current state. Anything the model is
//! told about its environment comes from the same objects the runtime enforces,
//! so the prompt cannot drift from behavior.

use crate::domain::Purpose;
use crate::provider::ToolDefinition;
use crate::skills::SkillSummary;
use crate::store::{Claim, TaskItem};

/// Inputs to prompt construction.
pub struct PromptInputs<'a> {
    pub purpose: Purpose,
    pub workspace: &'a str,
    pub data_dir: &'a str,
    pub policy_summary: &'a str,
    pub tools: &'a [ToolDefinition],
    pub plan: &'a [TaskItem],
    pub claims: &'a [Claim],
    pub extra_instructions: &'a str,
    pub skills: &'a [SkillSummary],
    pub session_id: &'a str,
}

/// Build the system prompt for one turn.
pub fn build(inputs: &PromptInputs<'_>) -> String {
    let purpose = inputs.purpose;
    let mut out = String::with_capacity(4096);
    out.push_str("# Role\n\n");
    out.push_str(purpose.charter());
    out.push_str("\n\n");

    out.push_str("# Environment\n\n");
    out.push_str(&format!(
        "- Purpose profile: `{}` ({})\n",
        purpose.id(),
        purpose.label()
    ));
    out.push_str(&format!("- Session: `{}`\n", inputs.session_id));
    out.push_str(&format!("- Workspace root: `{}`\n", inputs.workspace));
    out.push_str(&format!(
        "- Harness data directory: `{}`\n",
        inputs.data_dir
    ));
    out.push_str(&format!(
        "- Current time (UTC): {}\n",
        chrono::Utc::now().to_rfc3339()
    ));
    out.push_str("- Relative paths resolve against the workspace root.\n\n");

    out.push_str("# Policy posture\n\n");
    out.push_str(inputs.policy_summary);
    out.push_str("\n\n");

    if !inputs.skills.is_empty() {
        out.push_str("# Skills\n\n");
        out.push_str(
            "Operator-authored procedures are available. Read one with `skill.read` before \
             following it; a skill describes intent, not extra permission.\n\n",
        );
        for skill in inputs.skills {
            out.push_str(&format!(
                "- `{}` — {}\n",
                skill.name,
                if skill.description.trim().is_empty() {
                    "no description"
                } else {
                    skill.description.as_str()
                }
            ));
        }
        out.push('\n');
    }

    out.push_str("# Tool protocol\n\n");
    out.push_str(
        "Tool calls are executed exactly as written and their results are real. Follow these rules:\n\n\
         1. Call only the tools listed below, with arguments that satisfy their schema. Unknown \
         arguments and wrong types are rejected before the tool runs.\n\
         2. Inspect before you change: read the file, list the directory, check the current state.\n\
         3. One tool call per fact you need; batch independent reads in the same turn.\n\
         4. A policy denial is an answer, not an obstacle. Do not retry the same action with cosmetic \
         changes. Record the limitation and choose an in-scope path, or ask the operator.\n\
         5. Never invent tool output. If a call failed, say what failed and what you learned.\n\
         6. Prefer the smallest action that produces evidence over the largest action that might.\n\n",
    );
    if inputs.tools.is_empty() {
        out.push_str(
            "No tools are available in this posture. Work from the conversation only.\n\n",
        );
    } else {
        out.push_str("Available tools (name — required arguments — purpose):\n");
        for tool in inputs.tools {
            let required: Vec<String> = tool
                .input_schema
                .get("required")
                .and_then(serde_json::Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(|s| s.to_string())
                        .collect()
                })
                .unwrap_or_default();
            out.push_str(&format!(
                "- `{}` — required: {} — {}\n",
                tool.name,
                if required.is_empty() {
                    "none".to_string()
                } else {
                    required.join(", ")
                },
                first_sentence(&tool.description)
            ));
        }
        out.push('\n');
    }

    out.push_str("# Evidence protocol\n\n");
    out.push_str(
        "The session ledger is how you keep conclusions stable across turns and compaction:\n\n\
         - Record an `observation` when you learn a fact from a tool result.\n\
         - Record a `finding` only when you can cite evidence proving it; attach that evidence in the \
         same call with `claim.record`.\n\
         - Record a `hypothesis` for something plausible but unproven, and a `decision` when you choose \
         a direction, including why.\n\
         - Record a `lesson` when a tool or approach failed in a way worth not repeating.\n\
         - Before re-investigating something, query the ledger. Before reporting a conclusion, confirm \
         the claim's status and evidence.\n\
         - A claim without evidence is unverified no matter how confident it feels.\n\n",
    );

    out.push_str("# Working plan\n\n");
    if inputs.plan.is_empty() {
        out.push_str(
            "No plan yet. For work that needs more than a couple of steps, add plan items with \
             `task.add` before starting, and keep their status current.\n\n",
        );
    } else {
        for task in inputs.plan {
            let status = task.status.as_str();
            let notes = if task.notes.trim().is_empty() {
                String::new()
            } else {
                format!(" — {}", truncate(&task.notes, 160))
            };
            out.push_str(&format!(
                "{}. [{}] {}{}\n",
                task.seq, status, task.title, notes
            ));
        }
        out.push('\n');
    }

    let confirmed: Vec<&Claim> = inputs
        .claims
        .iter()
        .filter(|claim| {
            matches!(
                claim.status,
                crate::store::ClaimStatus::Confirmed | crate::store::ClaimStatus::Open
            )
        })
        .take(12)
        .collect();
    out.push_str("# Current ledger\n\n");
    if confirmed.is_empty() {
        out.push_str("The ledger is empty for this session.\n\n");
    } else {
        for claim in confirmed {
            out.push_str(&format!(
                "- [{} {:?} {:.2}] {}\n",
                claim.kind.as_str(),
                claim.status,
                claim.confidence,
                truncate(&claim.statement, 240)
            ));
        }
        out.push('\n');
    }

    out.push_str("# Completion\n\n");
    out.push_str(
        "End the turn when the request is satisfied, definitively blocked, or waiting on an operator \
         decision. Your final message must state what you did, what you verified and what remains. Do \
         not claim verification you did not perform; if you could not run something, say so.\n",
    );

    if !inputs.extra_instructions.trim().is_empty() {
        out.push_str("\n# Operator instructions\n\n");
        out.push_str(inputs.extra_instructions.trim());
        out.push('\n');
    }

    out
}

fn first_sentence(text: &str) -> String {
    let trimmed = text.trim();
    match trimmed.find(". ") {
        Some(index) => format!("{}.", &trimmed[..index]),
        None => truncate(trimmed, 220),
    }
}

fn truncate(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        text.to_string()
    } else {
        format!("{}…", text.chars().take(limit).collect::<String>())
    }
}

/// Prompt used when compacting history with a model summary.
pub fn compaction_prompt() -> &'static str {
    "You are compacting an agent transcript. Preserve, in this order: the user's goal and \
     constraints, verified facts with their evidence references, decisions and their rationale, \
     failed approaches that must not be repeated, outstanding plan items, and exact identifiers \
     (paths, hostnames, commit hashes, error strings). Drop pleasantries, redundant tool output and \
     superseded hypotheses. Output plain notes under headings, at most 400 words. Do not invent \
     anything that is not in the transcript."
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{ClaimKind, ClaimStatus, TaskStatus};
    use chrono::Utc;
    use serde_json::json;

    fn tools() -> Vec<ToolDefinition> {
        vec![ToolDefinition {
            name: "fs.read".to_string(),
            description: "Read a text file from the workspace. Returns a header.".to_string(),
            input_schema: json!({"type": "object", "required": ["path"]}),
        }]
    }

    fn claim() -> Claim {
        Claim {
            id: "c1".to_string(),
            session_id: "s1".to_string(),
            statement: "the service listens on 8443".to_string(),
            kind: ClaimKind::Observation,
            confidence: 0.9,
            status: ClaimStatus::Confirmed,
            source: "tool:shell".to_string(),
            fingerprint: "f".to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn task() -> TaskItem {
        TaskItem {
            id: "t1".to_string(),
            session_id: "s1".to_string(),
            seq: 1,
            title: "verify the port".to_string(),
            status: TaskStatus::InProgress,
            notes: "started".to_string(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn prompt_contains_enforced_facts() {
        let prompt = build(&PromptInputs {
            purpose: Purpose::SecurityAssessment,
            workspace: "C:/work",
            data_dir: "C:/data",
            policy_summary: "Filesystem: read=true, write=true\nNetwork: open",
            tools: &tools(),
            plan: &[task()],
            claims: &[claim()],
            extra_instructions: "Stay inside the approved host list.",
            skills: &[],
            session_id: "session-1",
        });
        assert!(prompt.contains("authorized security assessor"));
        assert!(prompt.contains("C:/work"));
        assert!(prompt.contains("fs.read"));
        assert!(prompt.contains("required: path"));
        assert!(prompt.contains("verify the port"));
        assert!(prompt.contains("the service listens on 8443"));
        assert!(prompt.contains("Stay inside the approved host list."));
        assert!(prompt.contains("session-1"));
    }

    #[test]
    fn empty_plan_and_ledger_are_stated_explicitly() {
        let prompt = build(&PromptInputs {
            purpose: Purpose::General,
            workspace: ".",
            data_dir: ".",
            policy_summary: "policy",
            tools: &[],
            plan: &[],
            claims: &[],
            extra_instructions: "",
            skills: &[],
            session_id: "s",
        });
        assert!(prompt.contains("No plan yet"));
        assert!(prompt.contains("ledger is empty"));
        assert!(prompt.contains("No tools are available"));
    }

    #[test]
    fn installed_skills_are_advertised() {
        let prompt = build(&PromptInputs {
            purpose: Purpose::General,
            workspace: ".",
            data_dir: ".",
            policy_summary: "policy",
            tools: &[],
            plan: &[],
            claims: &[],
            extra_instructions: "",
            skills: &[crate::skills::SkillSummary {
                name: "deploy".to_string(),
                description: "ship safely".to_string(),
                path: "skills/deploy/SKILL.md".to_string(),
                bytes: 10,
            }],
            session_id: "s",
        });
        assert!(prompt.contains("# Skills"));
        assert!(prompt.contains("`deploy` — ship safely"));
    }

    #[test]
    fn descriptions_are_condensed_to_one_sentence() {
        assert_eq!(
            first_sentence("Read a file. Then do something else."),
            "Read a file."
        );
        assert_eq!(first_sentence("No period here"), "No period here");
    }
}
