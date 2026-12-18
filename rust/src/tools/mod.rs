//! Tool framework: typed tools, capability-gated invocation, receipts and
//! output spilling.
//!
//! A tool declares a JSON schema, the capabilities it will use and whether it
//! is read-only. The registry is the only path from the model to a tool: it
//! validates input against the schema, runs the tool, enforces output limits,
//! writes a receipt to the store and records the action in the audit chain.
//! Tools themselves obtain permission from [`ToolContext`], never directly from
//! configuration, so no tool can skip policy by construction.

pub mod fs;
pub mod http_tool;
pub mod memory;
pub mod schema;
pub mod scope;
pub mod shell;
pub mod skills;
pub mod tasks;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use serde::Serialize;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::audit::AuditKey;
use crate::domain::Purpose;
use crate::error::{HarnessError, Result};
use crate::model::{Message, estimate_text_tokens};
use crate::policy::{
    ApprovalBroker, ApprovalOutcome, ApprovalRequest, Capability, Decision, PolicyEngine,
    ResolvedPath,
};
use crate::provider::ToolDefinition;
use crate::redact::Redactor;
use crate::store::Store;
use crate::telemetry;

/// Static description of a tool.
#[derive(Debug, Clone)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub capabilities: Vec<Capability>,
    pub read_only: bool,
}

impl ToolSpec {
    /// Convert to the provider-facing definition.
    pub fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: self.name.clone(),
            description: self.description.clone(),
            input_schema: self.input_schema.clone(),
        }
    }

    /// Stable description of the capability surface.
    pub fn capability_label(&self) -> String {
        if self.capabilities.is_empty() {
            "none".to_string()
        } else {
            self.capabilities
                .iter()
                .map(|capability| capability.as_str())
                .collect::<Vec<_>>()
                .join(",")
        }
    }
}

/// Result of one tool invocation, as the model sees it.
#[derive(Debug, Clone, Serialize)]
pub struct ToolOutcome {
    pub content: String,
    pub is_error: bool,
    pub metadata: Value,
}

impl ToolOutcome {
    /// Successful outcome with textual content.
    pub fn ok(content: impl Into<String>) -> Self {
        ToolOutcome {
            content: content.into(),
            is_error: false,
            metadata: Value::Null,
        }
    }

    /// Successful outcome carrying structured metadata.
    pub fn ok_with(content: impl Into<String>, metadata: Value) -> Self {
        ToolOutcome {
            content: content.into(),
            is_error: false,
            metadata,
        }
    }

    /// Failed outcome whose content explains the failure to the model.
    pub fn err(content: impl Into<String>) -> Self {
        ToolOutcome {
            content: content.into(),
            is_error: true,
            metadata: Value::Null,
        }
    }

    /// Approximate token size of the content.
    pub fn tokens(&self) -> u64 {
        estimate_text_tokens(&self.content)
    }
}

/// A tool the model can call.
#[async_trait]
pub trait Tool: Send + Sync {
    /// Static description.
    fn spec(&self) -> &ToolSpec;

    /// Execute the tool. Input has already been schema-validated.
    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome>;
}

/// Operator-facing limits copied from policy.
#[derive(Debug, Clone, Copy)]
pub struct ToolLimits {
    pub max_output_bytes: usize,
    pub spill_threshold_bytes: usize,
    pub command_timeout_secs: u64,
    pub max_read_bytes: u64,
    pub max_write_bytes: u64,
}

impl ToolLimits {
    /// Derive limits from a policy engine's configuration.
    pub fn from_policy(policy: &PolicyEngine) -> Self {
        let config = policy.config();
        ToolLimits {
            max_output_bytes: config.max_tool_output_bytes,
            spill_threshold_bytes: config.spill_threshold_bytes,
            command_timeout_secs: config.command_timeout_secs,
            max_read_bytes: config.max_read_bytes,
            max_write_bytes: config.max_write_bytes,
        }
    }
}

/// Everything a tool needs to act safely within one turn.
#[derive(Clone)]
pub struct ToolContext {
    pub session_id: String,
    pub turn: i64,
    pub policy: Arc<PolicyEngine>,
    pub store: Store,
    pub audit_key: Arc<AuditKey>,
    pub broker: Arc<dyn ApprovalBroker>,
    pub http: reqwest::Client,
    pub data_dir: PathBuf,
    pub artifacts_dir: PathBuf,
    pub redactor: Arc<Redactor>,
    pub cancel: CancellationToken,
    pub limits: ToolLimits,
    pub notifier: Option<Arc<crate::notify::Notifier>>,
}

/// A URL that passed egress policy, with every address that was checked.
#[derive(Debug, Clone)]
pub struct AuthorizedUrl {
    pub url: url::Url,
    pub addresses: Vec<std::net::IpAddr>,
}

impl ToolContext {
    /// Workspace root.
    pub fn workspace(&self) -> &std::path::Path {
        self.policy.workspace()
    }

    /// Append one audit record, redacting resource and detail.
    pub fn audit(
        &self,
        tool: &str,
        capability: Capability,
        resource: &str,
        decision: &str,
        detail: &str,
    ) -> Result<()> {
        let resource = self.redactor.redact(resource);
        let detail = self.redactor.redact(detail);
        self.store.append_audit(
            &self.audit_key,
            Some(&self.session_id),
            "agent",
            tool,
            capability.as_str(),
            &resource,
            decision,
            &detail,
        )?;
        Ok(())
    }

    /// Resolve a path and obtain permission to read or write it.
    pub async fn authorize_path(
        &self,
        tool: &str,
        requested: &str,
        write: bool,
    ) -> Result<ResolvedPath> {
        let capability = if write {
            Capability::FsWrite
        } else {
            Capability::FsRead
        };
        let resolved = match self.policy.resolve_path(requested, write) {
            Ok(resolved) => resolved,
            Err(err) => {
                if let HarnessError::PolicyDenied { reason, .. } = &err {
                    self.audit(tool, capability, requested, "deny", reason)?;
                    telemetry::record_denial();
                }
                return Err(err);
            }
        };
        let decision = self.policy.authorize_path(&resolved, write);
        self.gate(tool, capability, &resolved.relative, decision)
            .await?;
        Ok(resolved)
    }

    /// Obtain permission to execute a command.
    pub async fn authorize_command(
        &self,
        tool: &str,
        program: &str,
        args: &[String],
        through_shell: bool,
    ) -> Result<()> {
        let decision = self.policy.authorize_command(program, args, through_shell);
        let resource = if args.is_empty() {
            program.to_string()
        } else {
            format!("{program} {}", args.join(" "))
        };
        self.gate(tool, Capability::ProcessExec, &resource, decision)
            .await
    }

    /// Obtain permission to request a URL, including a resolved-address check.
    ///
    /// The addresses that were checked are returned so the caller can pin the
    /// connection to them; the policy decision must not be based on one DNS
    /// answer that a second lookup can contradict.
    pub async fn authorize_url(&self, tool: &str, raw: &str) -> Result<AuthorizedUrl> {
        let parsed = url::Url::parse(raw)
            .map_err(|err| HarnessError::invalid("url", format!("`{raw}` is not a URL: {err}")))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(HarnessError::PolicyDenied {
                capability: Capability::NetEgress.as_str().to_string(),
                resource: parsed.host_str().unwrap_or_default().to_string(),
                reason: "URLs must not embed credentials in the authority".to_string(),
            });
        }
        let decision = self.policy.authorize_url(&parsed);
        self.gate(tool, Capability::NetEgress, parsed.as_str(), decision)
            .await?;
        let mut checked: Vec<std::net::IpAddr> = Vec::new();
        if !self.policy.config().allow_private_networks
            && let Some(host) = parsed.host_str()
            && host.parse::<std::net::IpAddr>().is_err()
        {
            let port = parsed.port_or_known_default().unwrap_or(443);
            let lookup = tokio::net::lookup_host((host, port));
            let resolved = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    return Err(HarnessError::Cancelled { reason: "network check cancelled".to_string() });
                }
                result = tokio::time::timeout(std::time::Duration::from_secs(10), lookup) => result,
            };
            match resolved {
                Ok(Ok(addresses)) => {
                    let ips: Vec<std::net::IpAddr> = addresses.map(|addr| addr.ip()).collect();
                    let decision = self.policy.authorize_resolved(&parsed, &ips);
                    self.gate(tool, Capability::NetEgress, parsed.as_str(), decision)
                        .await?;
                    checked = ips;
                }
                Ok(Err(err)) => {
                    return Err(HarnessError::invalid(
                        "url",
                        format!("host `{host}` did not resolve: {err}"),
                    ));
                }
                Err(_) => {
                    return Err(HarnessError::Timeout {
                        context: format!("resolving {host}"),
                        seconds: 10,
                    });
                }
            }
        }
        Ok(AuthorizedUrl {
            url: parsed,
            addresses: checked,
        })
    }

    /// Obtain permission for an operation that can destroy remote state.
    ///
    /// A remote tool that declares destructive capability is not authorized by
    /// reaching its transport: the approval decision applies to the action.
    pub async fn authorize_destructive(&self, tool: &str, resource: &str) -> Result<()> {
        let decision = self.policy.authorize_destructive();
        self.gate(tool, Capability::Destructive, resource, decision)
            .await
    }

    /// Obtain permission to write to the session ledger.
    pub async fn authorize_memory(&self, tool: &str, resource: &str) -> Result<()> {
        let decision = self.policy.authorize_memory();
        self.gate(tool, Capability::MemoryWrite, resource, decision)
            .await
    }

    /// Record a spill artifact and return its absolute path.
    pub fn write_artifact(&self, session_id: &str, name: &str, content: &[u8]) -> Result<PathBuf> {
        let directory = self.artifacts_dir.join(sanitize_component(session_id));
        std::fs::create_dir_all(&directory)
            .map_err(|err| HarnessError::io(format!("creating {}", directory.display()), err))?;
        let file_name = format!("{}-{}.txt", sanitize_component(name), Uuid::new_v4());
        let path = directory.join(file_name);
        std::fs::write(&path, content)
            .map_err(|err| HarnessError::io(format!("writing {}", path.display()), err))?;
        let digest = crate::audit::sha256_hex(content);
        self.store.record_artifact(
            session_id,
            name,
            &path.to_string_lossy(),
            &digest,
            content.len() as i64,
        )?;
        Ok(path)
    }

    /// Apply the approval flow for one decision and audit the result.
    async fn gate(
        &self,
        tool: &str,
        capability: Capability,
        resource: &str,
        decision: Decision,
    ) -> Result<()> {
        match decision {
            Decision::Allow => {
                self.audit(tool, capability, resource, "allow", "")?;
                Ok(())
            }
            Decision::Deny(reason) => {
                self.audit(tool, capability, resource, "deny", &reason)?;
                telemetry::record_denial();
                Err(HarnessError::PolicyDenied {
                    capability: capability.as_str().to_string(),
                    resource: resource.to_string(),
                    reason,
                })
            }
            Decision::Ask(reason) => {
                let id = Uuid::now_v7().to_string();
                self.store.create_approval(
                    &id,
                    &self.session_id,
                    tool,
                    capability.as_str(),
                    resource,
                    &reason,
                )?;
                let request = ApprovalRequest {
                    id: id.clone(),
                    session_id: self.session_id.clone(),
                    tool: tool.to_string(),
                    capability: capability.as_str().to_string(),
                    resource: resource.to_string(),
                    reason: reason.clone(),
                    created_at: Utc::now(),
                };
                self.audit(tool, capability, resource, "ask", &reason)?;
                if let Some(notifier) = &self.notifier {
                    notifier
                        .send(
                            "approval.requested",
                            json!({
                                "id": id,
                                "session_id": self.session_id,
                                "tool": tool,
                                "capability": capability.as_str(),
                                "resource": self.redactor.redact(resource),
                                "reason": self.redactor.redact(&reason),
                            }),
                        )
                        .await;
                }
                let outcome = match self.broker.request(request).await {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        let _ = self.store.decide_approval(
                            &id,
                            crate::store::ApprovalStatus::Expired,
                            &format!("approval channel failed: {err}"),
                        );
                        return Err(err);
                    }
                };
                match outcome {
                    ApprovalOutcome::Approved => {
                        // An HTTP client may have recorded the decision already;
                        // that is not an error, the outcome is identical.
                        if let Err(err) = self.store.decide_approval(
                            &id,
                            crate::store::ApprovalStatus::Approved,
                            "approved",
                        ) {
                            tracing::debug!(error = %err, "approval already recorded");
                        }
                        telemetry::record_approval(true);
                        self.audit(tool, capability, resource, "allow", "operator approved")?;
                        if let Some(notifier) = &self.notifier {
                            notifier
                                .send(
                                    "approval.decided",
                                    json!({
                                        "id": id,
                                        "session_id": self.session_id,
                                        "tool": tool,
                                        "decision": "approved",
                                    }),
                                )
                                .await;
                        }
                        Ok(())
                    }
                    ApprovalOutcome::Denied { reason } => {
                        if let Err(err) = self.store.decide_approval(
                            &id,
                            crate::store::ApprovalStatus::Denied,
                            &reason,
                        ) {
                            tracing::debug!(error = %err, "approval already recorded");
                        }
                        telemetry::record_approval(false);
                        telemetry::record_denial();
                        self.audit(tool, capability, resource, "deny", &reason)?;
                        if let Some(notifier) = &self.notifier {
                            notifier
                                .send(
                                    "approval.decided",
                                    json!({
                                        "id": id,
                                        "session_id": self.session_id,
                                        "tool": tool,
                                        "decision": "denied",
                                        "reason": self.redactor.redact(&reason),
                                    }),
                                )
                                .await;
                        }
                        Err(HarnessError::PolicyDenied {
                            capability: capability.as_str().to_string(),
                            resource: resource.to_string(),
                            reason: format!("operator denied: {reason}"),
                        })
                    }
                }
            }
        }
    }
}

/// Convert arbitrary text into a safe path component.
pub fn sanitize_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "output".to_string()
    } else {
        out.chars().take(64).collect()
    }
}

/// Registry of available tools.
#[derive(Default)]
pub struct ToolRegistry {
    tools: BTreeMap<String, Arc<dyn Tool>>,
}

impl ToolRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        ToolRegistry::default()
    }

    /// Register a tool, rejecting duplicate names.
    pub fn register(&mut self, tool: Arc<dyn Tool>) -> Result<()> {
        let spec = tool.spec();
        spec.definition().validate()?;
        if self.tools.contains_key(&spec.name) {
            return Err(HarnessError::invalid(
                "tool",
                format!("tool `{}` is already registered", spec.name),
            ));
        }
        self.tools.insert(spec.name.clone(), tool);
        Ok(())
    }

    /// All registered names, sorted.
    pub fn names(&self) -> Vec<String> {
        self.tools.keys().cloned().collect()
    }

    /// Whether a name is registered.
    pub fn contains(&self, name: &str) -> bool {
        self.tools.contains_key(name)
    }

    /// Number of registered tools.
    pub fn len(&self) -> usize {
        self.tools.len()
    }

    /// Whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Look up a tool.
    pub fn get(&self, name: &str) -> Option<Arc<dyn Tool>> {
        self.tools.get(name).cloned()
    }

    /// Tool names advertised for a purpose, ranked by the purpose profile.
    pub fn advertised(&self, purpose: Purpose) -> Vec<String> {
        purpose.advertised_tools(&self.names())
    }

    /// Provider-facing definitions for a purpose.
    pub fn definitions(&self, purpose: Purpose) -> Vec<ToolDefinition> {
        self.advertised(purpose)
            .iter()
            .filter_map(|name| self.tools.get(name))
            .map(|tool| tool.spec().definition())
            .collect()
    }

    /// Serialized inventory for the API and CLI.
    pub fn inventory(&self, purpose: Purpose) -> Vec<Value> {
        self.advertised(purpose)
            .iter()
            .filter_map(|name| self.tools.get(name))
            .map(|tool| {
                let spec = tool.spec();
                json!({
                    "name": spec.name,
                    "description": spec.description,
                    "capabilities": spec.capabilities.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
                    "read_only": spec.read_only,
                    "input_schema": spec.input_schema,
                })
            })
            .collect()
    }

    /// Search tools by name or description substring.
    pub fn search(&self, query: &str) -> Vec<String> {
        let needle = query.to_ascii_lowercase();
        self.tools
            .values()
            .filter(|tool| {
                let spec = tool.spec();
                spec.name.to_ascii_lowercase().contains(&needle)
                    || spec.description.to_ascii_lowercase().contains(&needle)
            })
            .map(|tool| tool.spec().name.clone())
            .collect()
    }

    /// Invoke a tool with validation, receipts, output limits and audit.
    pub async fn invoke(&self, ctx: &ToolContext, name: &str, input: Value) -> Result<ToolOutcome> {
        let tool = self.get(name).ok_or_else(|| HarnessError::UnknownTool {
            tool: name.to_string(),
        })?;
        let spec = tool.spec().clone();
        schema::validate(&spec.input_schema, &input, name)?;

        let started_at = Utc::now();
        let started = std::time::Instant::now();
        let outcome = tool.invoke(ctx, input.clone()).await;
        let finished_at = Utc::now();

        let (mut result, receipt_decision) = match outcome {
            Ok(outcome) => (outcome, "allow"),
            Err(err) => {
                let decision = match &err {
                    HarnessError::PolicyDenied { .. } => "deny",
                    _ => "error",
                };
                (
                    ToolOutcome::err(format!("{}: {}", err.code(), err)),
                    decision,
                )
            }
        };

        if !result.is_error {
            match self.finalize_output(ctx, name, &result.content) {
                Ok(content) => result.content = content,
                Err(err) => {
                    result = ToolOutcome::err(format!(
                        "tool output could not be stored: {}: {err}",
                        err.code()
                    ));
                }
            }
        }

        telemetry::record_tool_call(name, !result.is_error);
        let recorded = ctx.store.record_tool_invocation(
            &ctx.session_id,
            ctx.turn,
            name,
            &spec.capability_label(),
            &input,
            &ctx.redactor.redact(&result.content),
            result.is_error,
            receipt_decision,
            started_at,
            finished_at,
        );
        if let Err(err) = recorded {
            tracing::warn!(
                tool = name,
                error = %err,
                "failed to persist tool receipt"
            );
        }
        tracing::debug!(
            tool = name,
            duration_ms = started.elapsed().as_millis() as u64,
            is_error = result.is_error,
            "tool invocation finished"
        );
        Ok(result)
    }

    /// Enforce output limits, spilling large output to an artifact.
    fn finalize_output(&self, ctx: &ToolContext, name: &str, content: &str) -> Result<String> {
        let mut text = if ctx.policy.config().redact_tool_output {
            ctx.redactor.redact(content)
        } else {
            content.to_string()
        };
        let bytes = text.len();
        if bytes <= ctx.limits.max_output_bytes {
            return Ok(text);
        }
        let artifact_note = if bytes
            >= ctx
                .limits
                .spill_threshold_bytes
                .max(ctx.limits.max_output_bytes)
        {
            match ctx.write_artifact(&ctx.session_id, name, text.as_bytes()) {
                Ok(path) => format!(
                    "\n[full output ({} bytes) stored at {}]",
                    bytes,
                    path.display()
                ),
                Err(err) => format!("\n[full output could not be stored: {err}]"),
            }
        } else {
            String::new()
        };
        let head_budget = ctx.limits.max_output_bytes.saturating_mul(2) / 3;
        let tail_budget = ctx.limits.max_output_bytes.saturating_sub(head_budget);
        let head: String = text.chars().take(head_budget).collect();
        let tail: String = text
            .chars()
            .rev()
            .take(tail_budget)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        text = format!(
            "{head}\n\n[... {} bytes elided ...]\n\n{tail}{artifact_note}",
            bytes.saturating_sub(head_budget + tail_budget)
        );
        Ok(text)
    }
}

/// Build the built-in registry for a policy engine.
pub fn builtin(http: reqwest::Client) -> Result<ToolRegistry> {
    builtin_with_skills(
        http,
        std::sync::Arc::new(crate::skills::SkillLibrary::default()),
    )
}

/// Built-in tools plus the indexed skill library.
pub fn builtin_with_skills(
    http: reqwest::Client,
    skills: std::sync::Arc<crate::skills::SkillLibrary>,
) -> Result<ToolRegistry> {
    let mut registry = ToolRegistry::new();
    registry.register(Arc::new(fs::FsRead))?;
    registry.register(Arc::new(fs::FsWrite))?;
    registry.register(Arc::new(fs::FsList))?;
    registry.register(Arc::new(fs::FsSearch))?;
    registry.register(Arc::new(shell::ShellExec))?;
    registry.register(Arc::new(http_tool::HttpRequest::new(http)))?;
    registry.register(Arc::new(memory::ClaimRecord))?;
    registry.register(Arc::new(memory::ClaimQuery))?;
    registry.register(Arc::new(memory::ClaimUpdate))?;
    registry.register(Arc::new(memory::EvidenceAttach))?;
    registry.register(Arc::new(tasks::TaskAdd))?;
    registry.register(Arc::new(tasks::TaskUpdate))?;
    registry.register(Arc::new(tasks::TaskList))?;
    registry.register(Arc::new(scope::ScopeCheck))?;
    registry.register(Arc::new(skills::SkillList::new(skills.clone())))?;
    registry.register(Arc::new(skills::SkillRead::new(skills.clone())))?;
    Ok(registry)
}

/// Convert a tool outcome into the tool-result message the model reads.
pub fn outcome_message(tool_use_id: &str, outcome: &ToolOutcome) -> Message {
    Message::tool_result(tool_use_id, outcome.content.clone(), outcome.is_error)
}

/// Describe the tool inventory for the system prompt.
pub fn describe_for_prompt(definitions: &[ToolDefinition]) -> String {
    if definitions.is_empty() {
        return "No tools are available for this purpose.".to_string();
    }
    let mut lines = Vec::new();
    for definition in definitions {
        let required: Vec<String> = definition
            .input_schema
            .get("required")
            .and_then(Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default();
        lines.push(format!(
            "- {} (required: {}): {}",
            definition.name,
            if required.is_empty() {
                "none".to_string()
            } else {
                required.join(", ")
            },
            definition.description
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{AutoBroker, PolicyConfig};
    use crate::redact::Redactor;
    use serde_json::json;

    struct EchoTool {
        spec: ToolSpec,
    }

    impl EchoTool {
        fn new() -> Self {
            EchoTool {
                spec: ToolSpec {
                    name: "test.echo".to_string(),
                    description: "echo input".to_string(),
                    input_schema: json!({
                        "type": "object",
                        "properties": {"text": {"type": "string"}},
                        "required": ["text"]
                    }),
                    capabilities: Vec::new(),
                    read_only: true,
                },
            }
        }
    }

    #[async_trait]
    impl Tool for EchoTool {
        fn spec(&self) -> &ToolSpec {
            &self.spec
        }

        async fn invoke(&self, _ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
            Ok(ToolOutcome::ok(input["text"].as_str().unwrap_or_default()))
        }
    }

    struct BigTool {
        spec: ToolSpec,
    }

    #[async_trait]
    impl Tool for BigTool {
        fn spec(&self) -> &ToolSpec {
            &self.spec
        }

        async fn invoke(&self, _ctx: &ToolContext, _input: Value) -> Result<ToolOutcome> {
            Ok(ToolOutcome::ok("x".repeat(4096)))
        }
    }

    fn context(dir: &std::path::Path) -> ToolContext {
        let policy = Arc::new(
            PolicyEngine::new(
                PolicyConfig::default(),
                dir,
                Purpose::General,
                Arc::new(Redactor::new(&[]).expect("redactor")),
            )
            .expect("policy"),
        );
        let store = Store::open_in_memory().expect("store");
        let session = store
            .create_session("general", "test", &dir.to_string_lossy(), json!({}))
            .expect("session");
        ToolContext {
            session_id: session.id,
            turn: 1,
            limits: ToolLimits::from_policy(&policy),
            policy,
            store,
            audit_key: Arc::new(AuditKey::from_bytes([4u8; 32])),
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
    async fn registry_validates_input_and_writes_receipts() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path());
        let mut registry = ToolRegistry::new();
        registry
            .register(Arc::new(EchoTool::new()))
            .expect("register");

        let outcome = registry
            .invoke(&ctx, "test.echo", json!({"text": "hello"}))
            .await
            .expect("invoke");
        assert_eq!(outcome.content, "hello");
        assert!(!outcome.is_error);

        let receipts = ctx
            .store
            .tool_invocations(&ctx.session_id, 10)
            .expect("receipts");
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].tool, "test.echo");

        let invalid = registry
            .invoke(&ctx, "test.echo", json!({"text": 5}))
            .await
            .expect_err("invalid input");
        assert!(matches!(invalid, HarnessError::ToolInput { .. }));

        let missing = registry
            .invoke(&ctx, "test.missing", json!({}))
            .await
            .expect_err("unknown");
        assert!(matches!(missing, HarnessError::UnknownTool { .. }));
    }

    #[tokio::test]
    async fn oversized_output_is_truncated_and_spilled() {
        let dir = tempfile::tempdir().expect("dir");
        let mut ctx = context(dir.path());
        ctx.limits = ToolLimits {
            max_output_bytes: 512,
            spill_threshold_bytes: 512,
            ..ctx.limits
        };
        let mut registry = ToolRegistry::new();
        registry
            .register(Arc::new(BigTool {
                spec: ToolSpec {
                    name: "test.big".to_string(),
                    description: "big".to_string(),
                    input_schema: json!({"type": "object"}),
                    capabilities: Vec::new(),
                    read_only: true,
                },
            }))
            .expect("register");
        let outcome = registry
            .invoke(&ctx, "test.big", json!({}))
            .await
            .expect("invoke");
        assert!(outcome.content.contains("bytes elided"));
        assert!(outcome.content.contains("stored at"));
        assert!(outcome.content.len() < 4096);
        let artifacts = ctx.store.artifacts(&ctx.session_id).expect("artifacts");
        assert_eq!(artifacts.len(), 1);
    }

    #[tokio::test]
    async fn duplicate_registration_is_rejected() {
        let mut registry = ToolRegistry::new();
        registry
            .register(Arc::new(EchoTool::new()))
            .expect("register");
        assert!(registry.register(Arc::new(EchoTool::new())).is_err());
    }

    #[test]
    fn advertised_tools_follow_purpose_profile() {
        let registry = builtin(reqwest::Client::new()).expect("registry");
        let research = registry.definitions(Purpose::Research);
        assert!(research.iter().all(|d| d.name != "shell.exec"));
        let engineering = registry.definitions(Purpose::SoftwareEngineering);
        assert!(engineering.iter().any(|d| d.name == "shell.exec"));
        assert!(describe_for_prompt(&engineering).contains("fs.read"));
    }

    #[test]
    fn artifact_component_sanitization_is_bounded() {
        assert_eq!(sanitize_component("fs/read:../x"), "fs_read_.._x");
        assert_eq!(sanitize_component(""), "output");
        assert!(sanitize_component(&"a".repeat(200)).len() <= 64);
    }
}
