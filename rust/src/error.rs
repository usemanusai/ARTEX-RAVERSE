//! Error types shared by every harness subsystem.
//!
//! Every fallible boundary in the harness returns [`Result`]. Errors carry the
//! subsystem that produced them plus enough structured context for a caller to
//! decide between retrying, asking the operator, or aborting the turn.

use std::fmt;
use std::io;

/// Convenient alias used throughout the crate.
pub type Result<T> = std::result::Result<T, HarnessError>;

/// The complete error taxonomy for the harness.
///
/// Variants are intentionally explicit rather than boxed strings: policy
/// denials, budget exhaustion and cancellation must be distinguishable by the
/// agent loop so it can stop a turn without treating it as an infrastructure
/// failure, while provider transport problems must carry a retryability hint.
#[derive(Debug, thiserror::Error)]
pub enum HarnessError {
    /// Invalid or inconsistent configuration discovered at load or validation time.
    #[error("configuration error in `{field}`: {message}")]
    Config { field: String, message: String },

    /// Filesystem or process I/O failure.
    #[error("io error during {context}: {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },

    /// Persistent store failure (SQLite, migration, serialization of rows).
    #[error("store error during {context}: {message}")]
    Store { context: String, message: String },

    /// A capability policy denied the requested resource.
    #[error("policy denied {capability} on `{resource}`: {reason}")]
    PolicyDenied {
        capability: String,
        resource: String,
        reason: String,
    },

    /// A capability requires an operator decision and the approval path failed.
    #[error("approval required for {capability} on `{resource}`: {reason}")]
    ApprovalRequired {
        capability: String,
        resource: String,
        reason: String,
    },

    /// Upstream model provider failure.
    #[error("provider `{provider}` failed ({kind}): {message}")]
    Provider {
        provider: String,
        kind: ProviderErrorKind,
        message: String,
        retryable: bool,
        status: Option<u16>,
    },

    /// Model returned a response the harness cannot interpret.
    #[error("provider `{provider}` returned an invalid response: {message}")]
    ProviderProtocol { provider: String, message: String },

    /// A tool invocation failed in a way the tool chose to surface as an error.
    #[error("tool `{tool}` failed: {message}")]
    Tool { tool: String, message: String },

    /// Unknown tool name requested by the model.
    #[error("unknown tool `{tool}`")]
    UnknownTool { tool: String },

    /// Tool input did not satisfy the declared JSON schema.
    #[error("invalid input for tool `{tool}`: {message}")]
    ToolInput { tool: String, message: String },

    /// MCP transport or protocol failure.
    #[error("mcp error ({server}): {message}")]
    Mcp { server: String, message: String },

    /// A budget (steps, tokens, wall clock, tool calls) was exhausted.
    #[error("budget exhausted: {budget}")]
    Budget { budget: String },

    /// The turn was cancelled by an operator or a shutdown signal.
    #[error("operation cancelled: {reason}")]
    Cancelled { reason: String },

    /// Requested resource does not exist.
    #[error("{entity} `{id}` not found")]
    NotFound { entity: String, id: String },

    /// Authentication or authorization failure on the API surface.
    #[error("unauthorized: {message}")]
    Unauthorized { message: String },

    /// Caller supplied a value the harness rejects.
    #[error("invalid argument `{field}`: {message}")]
    Invalid { field: String, message: String },

    /// A deadline elapsed.
    #[error("timed out after {seconds}s during {context}")]
    Timeout { context: String, seconds: u64 },
}

/// Classification for provider failures, used for metrics and retry decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderErrorKind {
    /// DNS resolution, TCP connect or TLS handshake failure.
    Transport,
    /// Authentication or authorization rejected by the provider.
    Auth,
    /// Rate limit or quota exhaustion.
    RateLimit,
    /// Provider rejected the request payload (4xx other than auth/rate limit).
    Request,
    /// Provider-side failure (5xx) or malformed stream.
    Server,
    /// The response did not conform to the provider's protocol.
    Protocol,
    /// A configured timeout elapsed.
    Timeout,
    /// A local interruption such as cancellation.
    Interrupted,
}

impl fmt::Display for ProviderErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            ProviderErrorKind::Transport => "transport",
            ProviderErrorKind::Auth => "auth",
            ProviderErrorKind::RateLimit => "rate-limit",
            ProviderErrorKind::Request => "request",
            ProviderErrorKind::Server => "server",
            ProviderErrorKind::Protocol => "protocol",
            ProviderErrorKind::Timeout => "timeout",
            ProviderErrorKind::Interrupted => "interrupted",
        };
        f.write_str(label)
    }
}

impl HarnessError {
    /// Build an I/O error with a human-readable context string.
    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        HarnessError::Io {
            context: context.into(),
            source,
        }
    }

    /// Build a configuration error.
    pub fn config(field: impl Into<String>, message: impl Into<String>) -> Self {
        HarnessError::Config {
            field: field.into(),
            message: message.into(),
        }
    }

    /// Build an invalid-argument error.
    pub fn invalid(field: impl Into<String>, message: impl Into<String>) -> Self {
        HarnessError::Invalid {
            field: field.into(),
            message: message.into(),
        }
    }

    /// Build a store error.
    pub fn store(context: impl Into<String>, message: impl Into<String>) -> Self {
        HarnessError::Store {
            context: context.into(),
            message: message.into(),
        }
    }

    /// Whether retrying the identical operation could plausibly succeed.
    pub fn is_retryable(&self) -> bool {
        match self {
            HarnessError::Provider { retryable, .. } => *retryable,
            HarnessError::Timeout { .. } => true,
            _ => false,
        }
    }

    /// Whether this error terminates the turn rather than merely the tool call.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            HarnessError::Cancelled { .. }
                | HarnessError::Budget { .. }
                | HarnessError::Unauthorized { .. }
        )
    }

    /// Stable machine-readable code used by the HTTP API error envelope.
    pub fn code(&self) -> &'static str {
        match self {
            HarnessError::Config { .. } => "config_invalid",
            HarnessError::Io { .. } => "io_error",
            HarnessError::Store { .. } => "store_error",
            HarnessError::PolicyDenied { .. } => "policy_denied",
            HarnessError::ApprovalRequired { .. } => "approval_required",
            HarnessError::Provider { .. } => "provider_error",
            HarnessError::ProviderProtocol { .. } => "provider_protocol",
            HarnessError::Tool { .. } => "tool_error",
            HarnessError::UnknownTool { .. } => "unknown_tool",
            HarnessError::ToolInput { .. } => "tool_input_invalid",
            HarnessError::Mcp { .. } => "mcp_error",
            HarnessError::Budget { .. } => "budget_exhausted",
            HarnessError::Cancelled { .. } => "cancelled",
            HarnessError::NotFound { .. } => "not_found",
            HarnessError::Unauthorized { .. } => "unauthorized",
            HarnessError::Invalid { .. } => "invalid_argument",
            HarnessError::Timeout { .. } => "timeout",
        }
    }
}

impl From<rusqlite::Error> for HarnessError {
    fn from(value: rusqlite::Error) -> Self {
        HarnessError::Store {
            context: "sqlite".to_string(),
            message: value.to_string(),
        }
    }
}

impl From<serde_json::Error> for HarnessError {
    fn from(value: serde_json::Error) -> Self {
        HarnessError::Store {
            context: "json".to_string(),
            message: value.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retryability_is_limited_to_provider_and_timeout() {
        let provider = HarnessError::Provider {
            provider: "openai".into(),
            kind: ProviderErrorKind::Server,
            message: "502".into(),
            retryable: true,
            status: Some(502),
        };
        assert!(provider.is_retryable());
        assert!(!provider.is_terminal());

        let denial = HarnessError::PolicyDenied {
            capability: "fs.write".into(),
            resource: "C:/Windows".into(),
            reason: "outside workspace".into(),
        };
        assert!(!denial.is_retryable());
        assert_eq!(denial.code(), "policy_denied");
    }

    #[test]
    fn cancellation_is_terminal() {
        let cancelled = HarnessError::Cancelled {
            reason: "operator".into(),
        };
        assert!(cancelled.is_terminal());
        assert_eq!(cancelled.code(), "cancelled");
    }
}
