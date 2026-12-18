//! Scope preflight tool.
//!
//! Before an agent spends a turn on a target it is useful to know whether the
//! target is in scope at all. `scope.check` answers with the policy decision for
//! a URL or path without performing any action, so the model can redirect
//! itself instead of collecting denials.

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::error::{HarnessError, Result};
use crate::policy::Decision;

use super::{Tool, ToolContext, ToolOutcome, ToolSpec};

fn scope_spec() -> ToolSpec {
    ToolSpec {
        name: "scope.check".to_string(),
        description: "Evaluate whether a target is in scope before acting on it. A URL is checked \
                      against egress policy (scheme, host, port, private-address rules); a path is \
                      checked against filesystem roots, denied globs and sensitive-file rules. \
                      Returns allowed=true/false, the capability that would be used and the reason. \
                      This performs no network request and no filesystem change."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "target": {"type": "string", "minLength": 1, "maxLength": 4000},
                "kind": {"type": "string", "enum": ["url", "path"]}
            },
            "required": ["target"],
            "additionalProperties": false
        }),
        capabilities: Vec::new(),
        read_only: true,
    }
}

/// `scope.check` implementation.
pub struct ScopeCheck;

#[async_trait]
impl Tool for ScopeCheck {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(scope_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        let target = input
            .get("target")
            .and_then(Value::as_str)
            .ok_or_else(|| HarnessError::invalid("target", "`target` is required"))?
            .trim()
            .to_string();
        if target.is_empty() {
            return Err(HarnessError::invalid(
                "target",
                "`target` must not be empty",
            ));
        }
        let explicit_kind = input.get("kind").and_then(Value::as_str);
        let looks_like_url = target.contains("://");
        let kind = match explicit_kind {
            Some("url") => "url",
            Some("path") => "path",
            Some(other) => {
                return Err(HarnessError::invalid(
                    "kind",
                    format!("unknown kind `{other}`; use `url` or `path`"),
                ));
            }
            None => {
                if looks_like_url {
                    "url"
                } else {
                    "path"
                }
            }
        };

        if kind == "url" {
            let url = url::Url::parse(&target).map_err(|err| {
                HarnessError::invalid("target", format!("`{target}` is not a valid URL: {err}"))
            })?;
            let decision = ctx.policy.authorize_url(&url);
            let capability = "net.egress";
            let (allowed, requires_approval, reason) = summarize(&decision);
            return Ok(ToolOutcome::ok_with(
                serde_json::to_string_pretty(&json!({
                    "target": target,
                    "kind": "url",
                    "capability": capability,
                    "allowed": allowed,
                    "requires_approval": requires_approval,
                    "reason": reason,
                    "network_mode": format!("{:?}", ctx.policy.config().network),
                    "private_network_allowed": ctx.policy.config().allow_private_networks,
                }))
                .unwrap_or_default(),
                json!({"allowed": allowed, "requires_approval": requires_approval}),
            ));
        }

        let policy = &ctx.policy;
        let capability = "fs.read";
        match policy.resolve_path(&target, false) {
            Ok(resolved) => {
                let decision = policy.authorize_path(&resolved, false);
                let (allowed, requires_approval, reason) = summarize(&decision);
                Ok(ToolOutcome::ok_with(
                    serde_json::to_string_pretty(&json!({
                        "target": target,
                        "kind": "path",
                        "resolved": resolved.relative,
                        "capability": capability,
                        "allowed": allowed,
                        "requires_approval": requires_approval,
                        "reason": reason,
                        "sensitive_pattern": resolved.sensitive,
                    }))
                    .unwrap_or_default(),
                    json!({"allowed": allowed, "requires_approval": requires_approval}),
                ))
            }
            Err(HarnessError::PolicyDenied { reason, .. }) => Ok(ToolOutcome::ok_with(
                serde_json::to_string_pretty(&json!({
                    "target": target,
                    "kind": "path",
                    "capability": capability,
                    "allowed": false,
                    "requires_approval": false,
                    "reason": reason,
                }))
                .unwrap_or_default(),
                json!({"allowed": false, "requires_approval": false}),
            )),
            Err(err) => Err(err),
        }
    }
}

fn summarize(decision: &Decision) -> (bool, bool, String) {
    match decision {
        Decision::Allow => (true, false, String::new()),
        Decision::Ask(reason) => (true, true, reason.clone()),
        Decision::Deny(reason) => (false, false, reason.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{AutoBroker, NetworkMode, PolicyConfig, PolicyEngine};
    use crate::redact::Redactor;
    use crate::store::Store;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    async fn context(dir: &std::path::Path, policy: PolicyConfig) -> ToolContext {
        let policy = Arc::new(
            PolicyEngine::new(
                policy,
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
                "scope",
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
            audit_key: Arc::new(crate::audit::AuditKey::from_bytes([10u8; 32])),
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
    async fn reports_url_scope() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(
            dir.path(),
            PolicyConfig {
                network: NetworkMode::Allowlist,
                allowed_hosts: vec!["*.example.test".to_string()],
                ..PolicyConfig::default()
            },
        )
        .await;
        let inside = ScopeCheck
            .invoke(&ctx, json!({"target": "https://api.example.test/v1"}))
            .await
            .expect("check");
        assert_eq!(inside.metadata["allowed"], true);
        let outside = ScopeCheck
            .invoke(&ctx, json!({"target": "https://other.test/"}))
            .await
            .expect("check");
        assert_eq!(outside.metadata["allowed"], false);
        assert!(outside.content.contains("not in the egress allowlist"));
    }

    #[tokio::test]
    async fn reports_path_scope_and_sensitivity() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join(".env"), "TOKEN=x").expect("seed");
        let ctx = context(dir.path(), PolicyConfig::default()).await;
        let ordinary = ScopeCheck
            .invoke(&ctx, json!({"target": "notes.txt"}))
            .await
            .expect("check");
        assert_eq!(ordinary.metadata["allowed"], true);

        let sensitive = ScopeCheck
            .invoke(&ctx, json!({"target": ".env"}))
            .await
            .expect("check");
        assert_eq!(sensitive.metadata["requires_approval"], true);

        let escaped = ScopeCheck
            .invoke(&ctx, json!({"target": "../../etc/passwd"}))
            .await
            .expect("check");
        assert_eq!(escaped.metadata["allowed"], false);
    }
}
