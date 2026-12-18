//! Provider abstraction: neutral request/response types, HTTP retry policy and
//! the registry that binds configured providers to concrete clients.
//!
//! Providers stream deltas into a [`StreamSink`] and return the assembled
//! response. This keeps cancellation, retry and accounting in one shape across
//! dialects instead of leaking streaming machinery into the agent loop.

pub mod anthropic;
pub mod openai;
pub mod sse;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

use crate::config::{Config, ProviderKind};
use crate::error::{HarnessError, ProviderErrorKind, Result};
use crate::model::{ContentBlock, FinishReason, Message, Usage};
use crate::redact::Redactor;
use crate::secret::Secret;

/// A tool definition as the model sees it.
#[derive(Debug, Clone)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

impl ToolDefinition {
    /// Validate the shape providers expect: an object schema with properties.
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(HarnessError::invalid("tool.name", "tool name is empty"));
        }
        if !self
            .name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
        {
            return Err(HarnessError::invalid(
                "tool.name",
                format!(
                    "tool name `{}` must use letters, digits, `_`, `-` or `.`",
                    self.name
                ),
            ));
        }
        if !self.input_schema.is_object() {
            return Err(HarnessError::invalid(
                "tool.input_schema",
                format!("schema for `{}` must be a JSON object", self.name),
            ));
        }
        Ok(())
    }
}

/// Reversible mapping between registry tool names and provider-safe wire names.
///
/// Hosted providers accept only letters, digits, `_` and `-` in function and
/// tool names, while this registry deliberately uses dotted names such as
/// `fs.read`. The map sanitizes each declared tool once per request and maps
/// the name a model returns back to its registry identity.
#[derive(Debug, Clone, Default)]
pub struct ToolNameMap {
    forward: std::collections::HashMap<String, String>,
    reverse: std::collections::HashMap<String, String>,
}

impl ToolNameMap {
    /// Build a collision-free mapping for the tools of one request.
    pub fn build(tools: &[ToolDefinition]) -> Self {
        let mut forward = std::collections::HashMap::new();
        let mut reverse = std::collections::HashMap::new();
        for tool in tools {
            let base = sanitize_tool_name(&tool.name);
            let mut candidate = base.clone();
            let mut suffix = 2usize;
            while reverse.contains_key(&candidate) && reverse[&candidate] != tool.name {
                candidate = format!("{}_{}", base, suffix);
                suffix += 1;
            }
            forward.insert(tool.name.clone(), candidate.clone());
            reverse.insert(candidate, tool.name.clone());
        }
        ToolNameMap { forward, reverse }
    }

    /// The name to send to the provider for a registry tool.
    pub fn wire(&self, name: &str) -> String {
        self.forward
            .get(name)
            .cloned()
            .unwrap_or_else(|| sanitize_tool_name(name))
    }

    /// The registry tool for a name the provider returned.
    pub fn original(&self, name: &str) -> String {
        self.reverse
            .get(name)
            .cloned()
            .unwrap_or_else(|| name.to_string())
    }
}

/// Reduce a tool name to the provider-safe character set and length.
fn sanitize_tool_name(name: &str) -> String {
    let mapped: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = mapped.trim_matches('_');
    let candidate = if trimmed.is_empty() { "tool" } else { trimmed };
    candidate.chars().take(64).collect()
}

/// Rewrite provider wire names in a parsed response back to registry names.
pub fn remap_tool_names(blocks: &mut [ContentBlock], names: &ToolNameMap) {
    for block in blocks {
        if let ContentBlock::ToolUse { name, .. } = block {
            *name = names.original(name);
        }
    }
}

/// How the model should use tools on this turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolChoice {
    /// Model decides.
    Auto,
    /// Model must call at least one tool.
    Required,
    /// Model must not call tools.
    None,
    /// Model must call this tool.
    Tool(String),
}

/// A provider-neutral completion request.
#[derive(Debug, Clone)]
pub struct CompletionRequest {
    pub model: String,
    pub system: String,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolDefinition>,
    pub max_output_tokens: u32,
    pub temperature: Option<f32>,
    pub stop: Vec<String>,
    pub tool_choice: ToolChoice,
    pub stream: bool,
}

/// Incremental output emitted while a completion is in flight.
#[derive(Debug, Clone, PartialEq)]
pub enum ProviderEvent {
    /// Visible text delta.
    Text(String),
    /// Reasoning delta (OpenAI-compatible `reasoning_content`, Anthropic thinking).
    Thinking(String),
    /// A tool call began; the full arguments follow as deltas.
    ToolCallStarted { id: String, name: String },
    /// Partial JSON arguments for an in-flight tool call.
    ToolCallDelta { id: String, delta: String },
    /// Cumulative or final usage.
    Usage(Usage),
}

/// Channel through which a provider publishes incremental output.
#[derive(Clone, Default)]
pub struct StreamSink {
    sender: Option<mpsc::UnboundedSender<ProviderEvent>>,
}

impl StreamSink {
    /// A sink that discards every event.
    pub fn none() -> Self {
        StreamSink { sender: None }
    }

    /// A sink forwarding to a channel.
    pub fn channel(sender: mpsc::UnboundedSender<ProviderEvent>) -> Self {
        StreamSink {
            sender: Some(sender),
        }
    }

    /// Publish one event, ignoring a closed receiver.
    pub fn emit(&self, event: ProviderEvent) {
        if let Some(sender) = &self.sender {
            let _ = sender.send(event);
        }
    }
}

/// Assembled completion.
#[derive(Debug, Clone)]
pub struct CompletionResponse {
    pub model: String,
    pub blocks: Vec<ContentBlock>,
    pub usage: Usage,
    pub finish_reason: FinishReason,
}

/// A configured model endpoint.
#[async_trait]
pub trait Provider: Send + Sync {
    /// Configuration name of this provider.
    fn name(&self) -> &str;
    /// Model identifier requested by default.
    fn model(&self) -> &str;
    /// Total context window in tokens.
    fn context_window(&self) -> u32;
    /// Maximum output tokens per reply.
    fn max_output_tokens(&self) -> u32;
    /// Whether this provider can stream.
    fn supports_streaming(&self) -> bool;
    /// Dialect name for diagnostics.
    fn kind(&self) -> &'static str;

    /// Produce one completion, emitting deltas into `sink`.
    async fn complete(
        &self,
        request: CompletionRequest,
        cancel: CancellationToken,
        sink: StreamSink,
    ) -> Result<CompletionResponse>;
}

/// Metadata exposed by the API and CLI.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ProviderInfo {
    pub name: String,
    pub kind: String,
    pub model: String,
    pub context_window: u32,
    pub max_output_tokens: u32,
    pub streaming: bool,
    pub default: bool,
}

/// All configured providers plus the default selection.
#[derive(Clone)]
pub struct ProviderRegistry {
    providers: BTreeMap<String, Arc<dyn Provider>>,
    default_name: Option<String>,
}

impl ProviderRegistry {
    /// Build every provider declared in configuration.
    pub fn from_config(
        config: &Config,
        http: reqwest::Client,
        redactor: Arc<Redactor>,
    ) -> Result<Self> {
        let mut providers: BTreeMap<String, Arc<dyn Provider>> = BTreeMap::new();
        for (name, provider_config) in &config.providers {
            let api_key = provider_config.resolve_api_key()?;
            let headers = provider_config.resolved_headers()?;
            let provider: Arc<dyn Provider> = match provider_config.kind {
                ProviderKind::OpenAi => Arc::new(openai::OpenAiProvider::new(
                    name.clone(),
                    provider_config.clone(),
                    api_key,
                    headers,
                    http.clone(),
                    redactor.clone(),
                )),
                ProviderKind::Anthropic => Arc::new(anthropic::AnthropicProvider::new(
                    name.clone(),
                    provider_config.clone(),
                    api_key,
                    headers,
                    http.clone(),
                    redactor.clone(),
                )),
            };
            providers.insert(name.clone(), provider);
        }
        Ok(ProviderRegistry {
            default_name: config.default_provider_name(),
            providers,
        })
    }

    /// An empty registry, used by tooling commands that do not need a model.
    pub fn empty() -> Self {
        ProviderRegistry {
            providers: BTreeMap::new(),
            default_name: None,
        }
    }

    /// Resolve a provider by name, falling back to the configured default.
    pub fn resolve(&self, name: Option<&str>) -> Result<Arc<dyn Provider>> {
        let selected = match name {
            Some(name) => name.to_string(),
            None => self.default_name.clone().ok_or_else(|| {
                HarnessError::config(
                    "providers",
                    "no model provider is configured; add a `[providers.<name>]` table",
                )
            })?,
        };
        self.providers.get(&selected).cloned().ok_or_else(|| {
            HarnessError::config(
                "default_provider",
                format!(
                    "provider `{selected}` is not configured (known: {})",
                    self.providers
                        .keys()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
        })
    }

    /// Description of every provider.
    pub fn describe(&self) -> Vec<ProviderInfo> {
        self.providers
            .iter()
            .map(|(name, provider)| ProviderInfo {
                name: name.clone(),
                kind: provider.kind().to_string(),
                model: provider.model().to_string(),
                context_window: provider.context_window(),
                max_output_tokens: provider.max_output_tokens(),
                streaming: provider.supports_streaming(),
                default: Some(name) == self.default_name.as_ref(),
            })
            .collect()
    }

    /// Whether any provider exists.
    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }
}

/// Build the shared HTTP client used for provider traffic.
///
/// Redirects are disabled: an endpoint that redirects would let policy-approved
/// egress land somewhere the egress policy never evaluated.
pub fn build_http_client(timeout: Duration) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(20))
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(8)
        .tcp_keepalive(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(format!("artex-universal/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|err| HarnessError::config("http client", err.to_string()))
}

/// Classification of an HTTP status for retry purposes.
pub fn classify_status(status: u16) -> (ProviderErrorKind, bool) {
    match status {
        401 | 403 => (ProviderErrorKind::Auth, false),
        408 | 425 | 429 => (ProviderErrorKind::RateLimit, true),
        400 | 404 | 405 | 409 | 413 | 415 | 422 => (ProviderErrorKind::Request, false),
        500..=599 => (ProviderErrorKind::Server, true),
        _ => (ProviderErrorKind::Request, false),
    }
}

/// Extract a redaction-ready message from an error value.
pub fn extract_error_value(value: &Value) -> String {
    if let Some(text) = value.as_str() {
        return text.to_string();
    }
    for pointer in ["/message", "/error/message", "/detail", "/error"] {
        if let Some(text) = value.pointer(pointer).and_then(Value::as_str)
            && !text.trim().is_empty()
        {
            return text.to_string();
        }
    }
    value.to_string().chars().take(600).collect()
}

/// Extract a provider error message from a JSON or plain-text body.
pub fn extract_error_message(body: &str, redactor: &Redactor) -> String {
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        let candidates = [
            value.pointer("/error/message"),
            value.pointer("/error"),
            value.pointer("/message"),
            value.pointer("/detail"),
        ];
        for candidate in candidates.into_iter().flatten() {
            if let Some(text) = candidate.as_str()
                && !text.trim().is_empty()
            {
                return redactor.redact(text);
            }
        }
    }
    let trimmed = body.trim();
    let snippet: String = trimmed.chars().take(600).collect();
    redactor.redact(&snippet)
}

/// Read at most `limit` bytes from a response body, for error reporting.
pub async fn read_error_body(response: reqwest::Response, limit: usize) -> String {
    let mut collected = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(_) => break,
        };
        let remaining = limit.saturating_sub(collected.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        collected.extend_from_slice(&chunk[..take]);
        if collected.len() >= limit {
            break;
        }
    }
    String::from_utf8_lossy(&collected).to_string()
}

/// Turn a non-success response into a structured error.
pub async fn status_error(
    provider: &str,
    status: reqwest::StatusCode,
    response: reqwest::Response,
    redactor: &Redactor,
) -> HarnessError {
    let body = read_error_body(response, 8192).await;
    let message = extract_error_message(&body, redactor);
    let (kind, retryable) = classify_status(status.as_u16());
    HarnessError::Provider {
        provider: provider.to_string(),
        kind,
        message: format!("HTTP {}: {message}", status.as_u16()),
        retryable,
        status: Some(status.as_u16()),
    }
}

/// Retry delay for an attempt, honoring `Retry-After` when present.
pub fn retry_delay(attempt: u32, retry_after: Option<Duration>) -> Duration {
    if let Some(hint) = retry_after {
        return hint.min(Duration::from_secs(60));
    }
    let base = 400u64;
    let exponential = base.saturating_mul(1u64 << attempt.min(5));
    let capped = exponential.min(10_000);
    let jitter = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_millis() as u64 % 250)
        .unwrap_or(0);
    Duration::from_millis(capped + jitter)
}

fn parse_retry_after(response: &reqwest::Response) -> Option<Duration> {
    response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
}

/// Whether a transport error is worth another attempt.
pub fn transport_retryable(err: &reqwest::Error) -> bool {
    err.is_timeout() || err.is_connect() || err.is_request()
}

/// Send a request with bounded retries and cancellation.
///
/// The closure rebuilds the request for each attempt because some body types
/// are consumed on send. Streaming callers only use this for the connection
/// phase: once bytes arrive, retrying would duplicate output.
pub async fn send_with_retry<F>(
    provider: &str,
    max_retries: u32,
    cancel: &CancellationToken,
    redactor: &Redactor,
    mut build: F,
) -> Result<reqwest::Response>
where
    F: FnMut() -> reqwest::RequestBuilder,
{
    let attempts = max_retries.saturating_add(1);
    let mut last_error: Option<HarnessError> = None;
    for attempt in 0..attempts {
        if cancel.is_cancelled() {
            return Err(HarnessError::Cancelled {
                reason: "provider call cancelled".to_string(),
            });
        }
        let request = build();
        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err(HarnessError::Cancelled { reason: "provider call cancelled".to_string() });
            }
            result = request.send() => result,
        };
        match outcome {
            Ok(response) => {
                if response.status().is_success() {
                    return Ok(response);
                }
                let status = response.status();
                let (kind, retryable) = classify_status(status.as_u16());
                if retryable && attempt + 1 < attempts {
                    let delay = retry_delay(attempt, parse_retry_after(&response));
                    crate::telemetry::record_retry(provider, status.as_u16());
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            return Err(HarnessError::Cancelled { reason: "provider call cancelled".to_string() });
                        }
                        _ = sleep(delay) => {}
                    }
                    last_error = Some(HarnessError::Provider {
                        provider: provider.to_string(),
                        kind,
                        message: format!(
                            "HTTP {} (retry {}/{})",
                            status.as_u16(),
                            attempt + 1,
                            max_retries
                        ),
                        retryable,
                        status: Some(status.as_u16()),
                    });
                    continue;
                }
                return Err(status_error(provider, status, response, redactor).await);
            }
            Err(err) => {
                let retryable = transport_retryable(&err);
                let kind = if err.is_timeout() {
                    ProviderErrorKind::Timeout
                } else {
                    ProviderErrorKind::Transport
                };
                let message = redactor.redact(&format!("{err}"));
                if retryable && attempt + 1 < attempts {
                    let delay = retry_delay(attempt, None);
                    crate::telemetry::record_retry(provider, 0);
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            return Err(HarnessError::Cancelled { reason: "provider call cancelled".to_string() });
                        }
                        _ = sleep(delay) => {}
                    }
                    last_error = Some(HarnessError::Provider {
                        provider: provider.to_string(),
                        kind,
                        message,
                        retryable,
                        status: None,
                    });
                    continue;
                }
                return Err(HarnessError::Provider {
                    provider: provider.to_string(),
                    kind,
                    message,
                    retryable,
                    status: None,
                });
            }
        }
    }
    Err(last_error.unwrap_or_else(|| HarnessError::Provider {
        provider: provider.to_string(),
        kind: ProviderErrorKind::Transport,
        message: "retries exhausted".to_string(),
        retryable: true,
        status: None,
    }))
}

/// Join a base URL and a path without duplicating separators.
pub fn join_url(base: &str, path: &str) -> String {
    let base = base.trim_end_matches('/');
    let path = path.trim_start_matches('/');
    format!("{base}/{path}")
}

/// Whether an API key must be attached as `Authorization: Bearer`.
pub fn bearer_value(key: &Secret) -> Option<String> {
    if key.is_empty() {
        None
    } else {
        Some(format!("Bearer {}", key.expose()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_joining_is_stable() {
        assert_eq!(
            join_url("https://api.example.com/v1/", "/chat/completions"),
            "https://api.example.com/v1/chat/completions"
        );
        assert_eq!(
            join_url("http://localhost:11434/v1", "chat/completions"),
            "http://localhost:11434/v1/chat/completions"
        );
    }

    #[test]
    fn status_classification_matches_retry_semantics() {
        assert_eq!(classify_status(429), (ProviderErrorKind::RateLimit, true));
        assert_eq!(classify_status(500), (ProviderErrorKind::Server, true));
        assert_eq!(classify_status(503), (ProviderErrorKind::Server, true));
        assert_eq!(classify_status(401), (ProviderErrorKind::Auth, false));
        assert_eq!(classify_status(422), (ProviderErrorKind::Request, false));
        assert_eq!(classify_status(408), (ProviderErrorKind::RateLimit, true));
    }

    #[test]
    fn retry_delay_grows_and_is_capped() {
        let first = retry_delay(0, None);
        let later = retry_delay(4, None);
        assert!(later >= first);
        assert!(later <= Duration::from_secs(11));
        assert_eq!(
            retry_delay(3, Some(Duration::from_secs(2))),
            Duration::from_secs(2)
        );
    }

    #[test]
    fn error_messages_are_extracted_and_redacted() {
        let redactor = Redactor::new(&[]).expect("redactor");
        let body =
            r#"{"error":{"message":"invalid key sk-proj-abcdefghijklmnopqrstuvwxyz012345"}}"#;
        let message = extract_error_message(body, &redactor);
        assert!(message.contains("invalid key"));
        assert!(!message.contains("sk-proj"));
    }

    #[test]
    fn plain_text_error_bodies_are_truncated() {
        let redactor = Redactor::new(&[]).expect("redactor");
        let body = "x".repeat(5000);
        let message = extract_error_message(&body, &redactor);
        assert_eq!(message.chars().count(), 600);
    }

    #[test]
    fn tool_definitions_are_validated() {
        let good = ToolDefinition {
            name: "fs.read".to_string(),
            description: "read".to_string(),
            input_schema: serde_json::json!({"type": "object", "properties": {}}),
        };
        assert!(good.validate().is_ok());

        let bad = ToolDefinition {
            name: "fs read?".to_string(),
            description: String::new(),
            input_schema: serde_json::json!({"type": "object"}),
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn wire_names_are_provider_safe_and_reversible() {
        let tools = vec![
            ToolDefinition {
                name: "fs.read".to_string(),
                description: "read".to_string(),
                input_schema: serde_json::json!({"type": "object"}),
            },
            ToolDefinition {
                name: "shell.exec".to_string(),
                description: "exec".to_string(),
                input_schema: serde_json::json!({"type": "object"}),
            },
            ToolDefinition {
                name: "mcp:server/tool name".to_string(),
                description: "remote".to_string(),
                input_schema: serde_json::json!({"type": "object"}),
            },
        ];
        let names = ToolNameMap::build(&tools);
        assert_eq!(names.wire("fs.read"), "fs_read");
        assert_eq!(names.wire("shell.exec"), "shell_exec");
        let remote = names.wire("mcp:server/tool name");
        assert!(
            remote
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
        );
        assert!(remote.chars().count() <= 64);
        assert_eq!(names.original("fs_read"), "fs.read");
        assert_eq!(names.original("shell_exec"), "shell.exec");
        assert_eq!(names.original(&remote), "mcp:server/tool name");

        let mut blocks = vec![crate::model::ContentBlock::ToolUse {
            id: "call_1".to_string(),
            name: "fs_read".to_string(),
            input: serde_json::json!({"path": "a"}),
        }];
        remap_tool_names(&mut blocks, &names);
        assert!(matches!(
            &blocks[0],
            crate::model::ContentBlock::ToolUse { name, .. } if name == "fs.read"
        ));
    }

    #[test]
    fn bearer_values_skip_empty_keys() {
        assert_eq!(
            bearer_value(&Secret::new("abc")),
            Some("Bearer abc".to_string())
        );
        assert_eq!(bearer_value(&Secret::default()), None);
    }
}
