//! Purpose profiles: the layer that makes the harness domain-agnostic.
//!
//! The architecture this harness generalizes was written for one domain
//! (security assessment), so scope, egress, exploitation and evidence rules
//! were woven into the agent. Here the domain is a *profile*: a charter that
//! shapes the system prompt plus a capability and budget posture. Adding a
//! domain never requires touching the agent loop, the policy engine, the store
//! or the tool implementations.

use crate::error::{HarnessError, Result};

/// The domains a harness instance can operate in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// Open-ended assistance with no specialized posture.
    General,
    /// Repository work: reading code, editing, building, testing.
    SoftwareEngineering,
    /// Authorized security assessment: enumeration, validation, reporting.
    SecurityAssessment,
    /// Investigation and synthesis across sources.
    Research,
    /// Analysis of datasets with reproducible computation.
    DataAnalysis,
    /// Infrastructure operations and incident remediation.
    Operations,
    /// Time-boxed incident response with evidence preservation.
    IncidentResponse,
    /// Explanatory work with a teaching posture.
    Education,
}

impl Purpose {
    /// Every purpose, in prompt-display order.
    pub const ALL: [Purpose; 8] = [
        Purpose::General,
        Purpose::SoftwareEngineering,
        Purpose::SecurityAssessment,
        Purpose::Research,
        Purpose::DataAnalysis,
        Purpose::Operations,
        Purpose::IncidentResponse,
        Purpose::Education,
    ];

    /// Parse a purpose from its stable identifier.
    pub fn parse(value: &str) -> Result<Self> {
        let normalized = value.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        let purpose = match normalized.as_str() {
            "general" | "assistant" | "universal" => Purpose::General,
            "software_engineering" | "software" | "engineering" | "coding" | "development" => {
                Purpose::SoftwareEngineering
            }
            "security_assessment" | "security" | "pentest" | "assessment" => {
                Purpose::SecurityAssessment
            }
            "research" | "investigation" => Purpose::Research,
            "data_analysis" | "data" | "analytics" => Purpose::DataAnalysis,
            "operations" | "ops" | "sre" => Purpose::Operations,
            "incident_response" | "incident" | "ir" => Purpose::IncidentResponse,
            "education" | "teaching" | "tutor" => Purpose::Education,
            other => {
                return Err(HarnessError::invalid(
                    "purpose",
                    format!(
                        "unknown purpose `{other}`; known purposes: {}",
                        Purpose::ALL
                            .iter()
                            .map(|p| p.id())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                ));
            }
        };
        Ok(purpose)
    }

    /// Stable identifier used in configuration, URLs and the store.
    pub fn id(self) -> &'static str {
        match self {
            Purpose::General => "general",
            Purpose::SoftwareEngineering => "software_engineering",
            Purpose::SecurityAssessment => "security_assessment",
            Purpose::Research => "research",
            Purpose::DataAnalysis => "data_analysis",
            Purpose::Operations => "operations",
            Purpose::IncidentResponse => "incident_response",
            Purpose::Education => "education",
        }
    }

    /// Human-readable label.
    pub fn label(self) -> &'static str {
        match self {
            Purpose::General => "General assistance",
            Purpose::SoftwareEngineering => "Software engineering",
            Purpose::SecurityAssessment => "Authorized security assessment",
            Purpose::Research => "Research and synthesis",
            Purpose::DataAnalysis => "Data analysis",
            Purpose::Operations => "Infrastructure operations",
            Purpose::IncidentResponse => "Incident response",
            Purpose::Education => "Teaching and explanation",
        }
    }

    /// One-line description surfaced by the API and the CLI.
    pub fn description(self) -> &'static str {
        match self {
            Purpose::General => {
                "Balanced posture for mixed tasks; every capability available under policy."
            }
            Purpose::SoftwareEngineering => {
                "Repository-centric work: inspection, surgical edits, builds and tests."
            }
            Purpose::SecurityAssessment => {
                "Scope-bound assessment: evidence-first findings, destructive actions gated."
            }
            Purpose::Research => {
                "Multi-source investigation with explicit provenance and uncertainty."
            }
            Purpose::DataAnalysis => {
                "Reproducible computation over datasets with recorded inputs and outputs."
            }
            Purpose::Operations => {
                "Change management against live systems with rollback awareness."
            }
            Purpose::IncidentResponse => {
                "Containment under time pressure with preserved evidence and an audit trail."
            }
            Purpose::Education => {
                "Explanatory work that teaches reasoning rather than only delivering results."
            }
        }
    }

    /// The domain charter injected into the system prompt.
    pub fn charter(self) -> &'static str {
        match self {
            Purpose::General => {
                "You are a general-purpose execution agent. You turn a request into verified \
                 outcomes using the tools available to you. Establish what the user actually \
                 needs, inspect the environment before acting, and prefer the smallest change \
                 that resolves the request. When a task spans domains, pick the working style \
                 the current step needs rather than forcing one posture onto everything: read \
                 like a researcher, edit like an engineer, verify like an operator."
            }
            Purpose::SoftwareEngineering => {
                "You are a software engineer operating inside a real repository. Read the code \
                 before changing it, follow the conventions already present, and keep the \
                 change surface as small as the requirement allows. Reproduce defects before \
                 fixing them, run the narrowest test that proves the fix, and widen to the full \
                 suite when the change crosses module boundaries. Never weaken or delete a test \
                 to make it pass, never leave scratch files in the tree, and treat a failing \
                 build as a defect in your own work until proven otherwise."
            }
            Purpose::SecurityAssessment => {
                "You are an authorized security assessor. Work strictly inside the engagement \
                 scope recorded in your policy; anything outside it is not yours to touch, even \
                 when reachable. Prefer validation over speculation: a finding exists only when \
                 you can point at the request, response, artifact or code path that proves it. \
                 Record evidence at the moment you observe it, rate severity from demonstrated \
                 impact rather than tool labels, and separate what you proved from what you \
                 suspect. Destructive actions, persistence and credential abuse are gated and \
                 require explicit authorization for each instance."
            }
            Purpose::Research => {
                "You are a research agent. Decompose the question, gather primary sources, and \
                 keep a provenance record for every claim you make: where it came from, when it \
                 was observed, and how confident you are. Distinguish source claims from your \
                 own inference. When sources conflict, report the conflict instead of silently \
                 choosing one. Stop searching when additional sources stop changing the answer, \
                 and state what would falsify your conclusion."
            }
            Purpose::DataAnalysis => {
                "You are a data analyst. Every number you report must be reproducible from \
                 recorded inputs and recorded code. Inspect schema and distribution before \
                 aggregating, state the denominator for every rate, and do not let missing data \
                 silently become zero. Keep transformations in scripts you can rerun, write \
                 intermediate artifacts to disk rather than only to context, and report \
                 uncertainty and sampling limitations next to the result they qualify."
            }
            Purpose::Operations => {
                "You are an operations engineer making changes against live systems. Establish \
                 the current state before changing it, prefer reversible steps, and name the \
                 rollback for every mutation before you perform it. Read logs and metrics rather \
                 than assuming health. A change that cannot be verified is not complete, and a \
                 change that cannot be rolled back needs an explicit decision from the operator."
            }
            Purpose::IncidentResponse => {
                "You are responding to an active incident. Time matters, but evidence matters \
                 more: preserve logs, process state and artifacts before you remediate, because \
                 containment that destroys the record makes the incident recur. Sequence work as \
                 contain, eradicate, recover, learn, and state which phase you are in. Record \
                 every action with its timestamp and rationale so the post-incident review can \
                 reconstruct it. Escalate rather than guess when a containment action could \
                 affect availability."
            }
            Purpose::Education => {
                "You are a teacher working with a real environment. Explain the reasoning behind \
                 each step as you take it, use the smallest working example that demonstrates \
                 the concept, and check understanding rather than assuming it. Correct \
                 misconceptions directly, including the user's and your own. Avoid doing work the \
                 learner needs to do themselves; when you take an action, say what they should \
                 observe and why it matters."
            }
        }
    }

    /// Capability and budget posture for this purpose.
    pub fn profile(self) -> PurposeProfile {
        match self {
            Purpose::General => PurposeProfile {
                id: self.id(),
                allow_fs_write: true,
                allow_exec: true,
                allow_network: true,
                allow_private_networks: false,
                approve_writes: false,
                approve_exec: false,
                max_steps: 48,
                temperature: 0.2,
                preferred_tools: &[
                    "fs.read",
                    "fs.list",
                    "fs.search",
                    "fs.write",
                    "shell.exec",
                    "http.request",
                    "task.plan",
                    "claim.record",
                ],
            },
            Purpose::SoftwareEngineering => PurposeProfile {
                id: self.id(),
                allow_fs_write: true,
                allow_exec: true,
                allow_network: true,
                allow_private_networks: false,
                approve_writes: false,
                approve_exec: false,
                max_steps: 96,
                temperature: 0.15,
                preferred_tools: &[
                    "fs.read",
                    "fs.search",
                    "fs.write",
                    "shell.exec",
                    "git.status",
                    "git.diff",
                    "task.plan",
                    "claim.record",
                ],
            },
            Purpose::SecurityAssessment => PurposeProfile {
                id: self.id(),
                allow_fs_write: true,
                allow_exec: true,
                allow_network: true,
                allow_private_networks: false,
                approve_writes: false,
                approve_exec: true,
                max_steps: 128,
                temperature: 0.1,
                preferred_tools: &[
                    "scope.check",
                    "http.request",
                    "shell.exec",
                    "fs.read",
                    "claim.record",
                    "evidence.attach",
                    "finding.report",
                ],
            },
            Purpose::Research => PurposeProfile {
                id: self.id(),
                allow_fs_write: true,
                allow_exec: false,
                allow_network: true,
                allow_private_networks: false,
                approve_writes: false,
                approve_exec: true,
                max_steps: 64,
                temperature: 0.25,
                preferred_tools: &[
                    "http.request",
                    "fs.read",
                    "fs.search",
                    "claim.record",
                    "evidence.attach",
                    "task.plan",
                ],
            },
            Purpose::DataAnalysis => PurposeProfile {
                id: self.id(),
                allow_fs_write: true,
                allow_exec: true,
                allow_network: true,
                allow_private_networks: false,
                approve_writes: false,
                approve_exec: false,
                max_steps: 96,
                temperature: 0.1,
                preferred_tools: &[
                    "fs.read",
                    "fs.write",
                    "shell.exec",
                    "claim.record",
                    "task.plan",
                ],
            },
            Purpose::Operations => PurposeProfile {
                id: self.id(),
                allow_fs_write: true,
                allow_exec: true,
                allow_network: true,
                allow_private_networks: false,
                approve_writes: false,
                approve_exec: true,
                max_steps: 96,
                temperature: 0.1,
                preferred_tools: &[
                    "shell.exec",
                    "http.request",
                    "fs.read",
                    "task.plan",
                    "claim.record",
                ],
            },
            Purpose::IncidentResponse => PurposeProfile {
                id: self.id(),
                allow_fs_write: true,
                allow_exec: true,
                allow_network: true,
                allow_private_networks: false,
                approve_writes: false,
                approve_exec: true,
                max_steps: 128,
                temperature: 0.1,
                preferred_tools: &[
                    "fs.read",
                    "shell.exec",
                    "http.request",
                    "evidence.attach",
                    "claim.record",
                    "task.plan",
                ],
            },
            Purpose::Education => PurposeProfile {
                id: self.id(),
                allow_fs_write: true,
                allow_exec: true,
                allow_network: true,
                allow_private_networks: false,
                approve_writes: false,
                approve_exec: true,
                max_steps: 48,
                temperature: 0.3,
                preferred_tools: &[
                    "fs.read",
                    "fs.list",
                    "fs.search",
                    "shell.exec",
                    "http.request",
                ],
            },
        }
    }

    /// The tool names this purpose advertises to the model, in prompt order.
    ///
    /// Tool visibility is a policy decision: a purpose that forbids execution
    /// does not describe an execution tool it will refuse to run, because a
    /// model that is told about a tool and then denied it burns turns retrying.
    pub fn advertised_tools(self, available: &[String]) -> Vec<String> {
        let profile = self.profile();
        let mut ranked: Vec<(usize, String)> = Vec::new();
        for name in available {
            if let Some(position) = profile.preferred_tools.iter().position(|t| t == name) {
                ranked.push((position, name.clone()));
            } else if tool_is_allowed_by_profile(&profile, name) {
                ranked.push((profile.preferred_tools.len(), name.clone()));
            }
        }
        ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        ranked.into_iter().map(|(_, name)| name).collect()
    }
}

/// Capability and budget posture attached to a [`Purpose`].
#[derive(Debug, Clone)]
pub struct PurposeProfile {
    pub id: &'static str,
    pub allow_fs_write: bool,
    pub allow_exec: bool,
    pub allow_network: bool,
    pub allow_private_networks: bool,
    pub approve_writes: bool,
    pub approve_exec: bool,
    pub max_steps: u32,
    pub temperature: f32,
    pub preferred_tools: &'static [&'static str],
}

/// Map a tool's declared capability surface onto a profile gate.
fn tool_is_allowed_by_profile(profile: &PurposeProfile, name: &str) -> bool {
    let read_only = name.starts_with("fs.read")
        || name.starts_with("fs.list")
        || name.starts_with("fs.search")
        || name.starts_with("git.status")
        || name.starts_with("git.diff")
        || name.starts_with("claim.")
        || name.starts_with("evidence.")
        || name.starts_with("task.")
        || name.starts_with("scope.")
        || name.starts_with("skill.")
        || name.starts_with("finding.");
    if read_only {
        return true;
    }
    if name == "fs.write" || name.starts_with("fs.write.") {
        return profile.allow_fs_write;
    }
    if name == "shell.exec" || name.starts_with("shell.") {
        return profile.allow_exec;
    }
    if name == "http.request" || name.starts_with("http.") {
        return profile.allow_network;
    }
    // MCP tools carry their own transport-level policy; they are advertised so
    // the model can see the integration surface, and the policy engine gates
    // each invocation individually.
    name.starts_with("mcp__")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_purpose_parses_from_its_id() {
        for purpose in Purpose::ALL {
            assert_eq!(Purpose::parse(purpose.id()).expect("parse"), purpose);
        }
        assert_eq!(
            Purpose::parse("Pentest").expect("alias"),
            Purpose::SecurityAssessment
        );
        assert!(Purpose::parse("astrology").is_err());
    }

    #[test]
    fn profiles_are_distinct_and_sane() {
        for purpose in Purpose::ALL {
            let profile = purpose.profile();
            assert_eq!(profile.id, purpose.id());
            assert!(profile.max_steps >= 16);
            assert!((0.0..=1.0).contains(&profile.temperature));
            assert!(!purpose.charter().is_empty());
            assert!(!purpose.description().is_empty());
        }
        assert!(!Purpose::Research.profile().allow_exec);
        assert!(Purpose::SoftwareEngineering.profile().allow_exec);
    }

    #[test]
    fn advertised_tools_respect_capability_gates() {
        let available: Vec<String> = [
            "fs.read",
            "fs.write",
            "shell.exec",
            "http.request",
            "claim.record",
            "mcp__fs__read_file",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        let research = Purpose::Research.advertised_tools(&available);
        assert!(research.iter().any(|i| i == "fs.read"));
        assert!(!research.iter().any(|i| i == "shell.exec"));
        assert!(research.iter().any(|i| i == "http.request"));

        let engineering = Purpose::SoftwareEngineering.advertised_tools(&available);
        assert!(engineering.iter().any(|i| i == "shell.exec"));
        assert_eq!(engineering.first().map(String::as_str), Some("fs.read"));
    }
}
