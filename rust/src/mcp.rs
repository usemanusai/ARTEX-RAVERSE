//! Model Context Protocol client: stdio and streamable HTTP transports.
//!
//! The client speaks JSON-RPC 2.0, performs the initialize handshake, paginates
//! `tools/list`, and adapts every remote tool into the harness tool registry as
//! `mcp__<server>__<tool>`. Remote tools inherit capability gating: a stdio
//! server is a process (guarded before spawn), an HTTP server is egress (guarded
//! on every request), and each call is audited and receipted like a local tool.
//!
//! Framing notes: stdio uses newline-delimited JSON, as the protocol specifies;
//! HTTP uses one JSON body per request and accepts either `application/json` or
//! an SSE stream carrying the response event.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex, RwLock, oneshot};

use crate::config::McpServerConfig;
use crate::error::{HarnessError, Result};
use crate::policy::{Decision, PolicyEngine};
use crate::provider::sse::SseDecoder;
use crate::redact::Redactor;
use crate::tools::shell::sanitized_environment;
use crate::tools::{Tool, ToolContext, ToolOutcome, ToolSpec};

const PROTOCOL_VERSION: &str = "2025-06-18";
const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

/// Transport abstraction so stdio and HTTP behave identically to the client.
#[async_trait]
trait McpTransport: Send + Sync {
    /// Send one request and await its response.
    async fn roundtrip(&self, message: Value, timeout: Duration) -> Result<Value>;
    /// Send a notification (no response expected).
    async fn notify(&self, message: Value) -> Result<()>;
    /// Release transport resources.
    async fn close(&self);
}

/// Response payload delivered to a waiting JSON-RPC request.
type McpResponse = std::result::Result<Value, String>;

/// In-flight JSON-RPC requests keyed by id.
type PendingMap = Arc<Mutex<HashMap<u64, oneshot::Sender<McpResponse>>>>;

/// Stdio transport: child process with newline-delimited JSON.
struct StdioTransport {
    stdin: Mutex<ChildStdin>,
    pending: PendingMap,
    child: Mutex<Child>,
    closed: Arc<AtomicBool>,
    server: String,
}

impl StdioTransport {
    fn spawn(config: &McpServerConfig) -> Result<Self> {
        let program = config.command.clone().ok_or_else(|| HarnessError::Mcp {
            server: config.name.clone(),
            message: "stdio transport requires a command".to_string(),
        })?;
        let mut command = Command::new(&program);
        command
            .args(&config.args)
            .env_clear()
            .envs(sanitized_environment())
            .envs(&config.env)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = command.spawn().map_err(|err| HarnessError::Mcp {
            server: config.name.clone(),
            message: format!("failed to start `{program}`: {err}"),
        })?;
        let stdin = child.stdin.take().ok_or_else(|| HarnessError::Mcp {
            server: config.name.clone(),
            message: "child process has no stdin".to_string(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| HarnessError::Mcp {
            server: config.name.clone(),
            message: "child process has no stdout".to_string(),
        })?;
        let stderr = child.stderr.take();
        if let Some(stderr) = stderr {
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    tracing::debug!(target: "mcp", "{line}");
                }
            });
        }

        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let server = config.name.clone();

        {
            let pending = pending.clone();
            let closed = closed.clone();
            let server = server.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stdout);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line).await {
                        Ok(0) => break,
                        Ok(read) if read > MAX_MESSAGE_BYTES => {
                            tracing::warn!(
                                server = server,
                                "MCP message exceeded the size limit; closing"
                            );
                            break;
                        }
                        Ok(_) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            let value: Value = match serde_json::from_str(trimmed) {
                                Ok(value) => value,
                                Err(err) => {
                                    tracing::warn!(
                                        server = server,
                                        error = %err,
                                        "MCP server emitted invalid JSON"
                                    );
                                    continue;
                                }
                            };
                            if let Some(id) = value.get("id").and_then(Value::as_u64) {
                                let sender = pending.lock().await.remove(&id);
                                if let Some(sender) = sender {
                                    let _ = sender.send(Ok(value));
                                } else {
                                    tracing::debug!(
                                        server = server,
                                        id = id,
                                        "MCP response with no pending request"
                                    );
                                }
                            } else {
                                tracing::debug!(
                                    server = server,
                                    notification = value
                                        .get("method")
                                        .and_then(|value| value.as_str())
                                        .unwrap_or(""),
                                    "MCP notification"
                                );
                            }
                        }
                        Err(err) => {
                            tracing::warn!(server = server, error = %err, "MCP read failed");
                            break;
                        }
                    }
                }
                closed.store(true, Ordering::SeqCst);
                let mut pending = pending.lock().await;
                for (_, sender) in pending.drain() {
                    let _ = sender.send(Err("MCP server closed the connection".to_string()));
                }
            });
        }

        Ok(StdioTransport {
            stdin: Mutex::new(stdin),
            pending,
            child: Mutex::new(child),
            closed,
            server,
        })
    }
}

#[async_trait]
impl McpTransport for StdioTransport {
    async fn roundtrip(&self, message: Value, timeout: Duration) -> Result<Value> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(HarnessError::Mcp {
                server: self.server.clone(),
                message: "transport is closed".to_string(),
            });
        }
        let id = message
            .get("id")
            .and_then(Value::as_u64)
            .ok_or_else(|| HarnessError::Mcp {
                server: self.server.clone(),
                message: "request has no numeric id".to_string(),
            })?;
        let (sender, receiver) = oneshot::channel();
        self.pending.lock().await.insert(id, sender);
        let mut encoded = serde_json::to_vec(&message).map_err(|err| HarnessError::Mcp {
            server: self.server.clone(),
            message: format!("encoding request: {err}"),
        })?;
        encoded.push(b'\n');
        {
            let mut stdin = self.stdin.lock().await;
            if let Err(err) = stdin.write_all(&encoded).await {
                self.pending.lock().await.remove(&id);
                return Err(HarnessError::Mcp {
                    server: self.server.clone(),
                    message: format!("writing request: {err}"),
                });
            }
            if let Err(err) = stdin.flush().await {
                self.pending.lock().await.remove(&id);
                return Err(HarnessError::Mcp {
                    server: self.server.clone(),
                    message: format!("flushing request: {err}"),
                });
            }
        }
        match tokio::time::timeout(timeout, receiver).await {
            Ok(Ok(Ok(value))) => Ok(value),
            Ok(Ok(Err(message))) => Err(HarnessError::Mcp {
                server: self.server.clone(),
                message,
            }),
            Ok(Err(_)) => Err(HarnessError::Mcp {
                server: self.server.clone(),
                message: "response channel dropped".to_string(),
            }),
            Err(_) => {
                self.pending.lock().await.remove(&id);
                Err(HarnessError::Mcp {
                    server: self.server.clone(),
                    message: format!("request timed out after {}s", timeout.as_secs()),
                })
            }
        }
    }

    async fn notify(&self, message: Value) -> Result<()> {
        let mut encoded = serde_json::to_vec(&message).map_err(|err| HarnessError::Mcp {
            server: self.server.clone(),
            message: format!("encoding notification: {err}"),
        })?;
        encoded.push(b'\n');
        let mut stdin = self.stdin.lock().await;
        stdin
            .write_all(&encoded)
            .await
            .map_err(|err| HarnessError::Mcp {
                server: self.server.clone(),
                message: format!("writing notification: {err}"),
            })?;
        stdin.flush().await.map_err(|err| HarnessError::Mcp {
            server: self.server.clone(),
            message: format!("flushing notification: {err}"),
        })
    }

    async fn close(&self) {
        let mut child = self.child.lock().await;
        let _ = child.kill().await;
    }
}

/// Streamable HTTP transport.
struct HttpTransport {
    url: String,
    headers: BTreeMap<String, String>,
    client: reqwest::Client,
    session_id: RwLock<Option<String>>,
    server: String,
}

impl HttpTransport {
    fn new(config: &McpServerConfig, client: reqwest::Client, redactor: &Redactor) -> Result<Self> {
        let url = config.url.clone().ok_or_else(|| HarnessError::Mcp {
            server: config.name.clone(),
            message: "HTTP transport requires a url".to_string(),
        })?;
        let mut headers = BTreeMap::new();
        for (name, value) in &config.headers {
            headers.insert(name.clone(), expand_placeholders(value, redactor)?);
        }
        Ok(HttpTransport {
            url,
            headers,
            client,
            session_id: RwLock::new(None),
            server: config.name.clone(),
        })
    }

    fn build(&self, message: &Value) -> reqwest::RequestBuilder {
        let mut builder = self
            .client
            .post(&self.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            )
            .json(message);
        for (name, value) in &self.headers {
            builder = builder.header(name, value);
        }
        if let Some(session) = self.session_id.try_read().ok().and_then(|s| s.clone()) {
            builder = builder.header("mcp-session-id", session);
        }
        builder
    }

    async fn capture_session(&self, response: &reqwest::Response) -> Result<()> {
        if let Some(session) = response.headers().get("mcp-session-id")
            && let Ok(text) = session.to_str()
        {
            *self.session_id.write().await = Some(text.to_string());
        }
        Ok(())
    }
}

fn expand_placeholders(value: &str, redactor: &Redactor) -> Result<String> {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find('}').ok_or_else(|| HarnessError::Mcp {
            server: "headers".to_string(),
            message: format!("unterminated placeholder in `{value}`"),
        })?;
        let name = &after[..end];
        let resolved = std::env::var(name).map_err(|_| HarnessError::Mcp {
            server: "headers".to_string(),
            message: format!("environment variable `{name}` is not set"),
        })?;
        if redactor.contains_secret(&resolved) {
            tracing::debug!("header placeholder `{name}` carried a credential");
        }
        out.push_str(&resolved);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[async_trait]
impl McpTransport for HttpTransport {
    async fn roundtrip(&self, message: Value, timeout: Duration) -> Result<Value> {
        let id = message
            .get("id")
            .and_then(Value::as_u64)
            .ok_or_else(|| HarnessError::Mcp {
                server: self.server.clone(),
                message: "request has no numeric id".to_string(),
            })?;
        let response = self
            .build(&message)
            .timeout(timeout)
            .send()
            .await
            .map_err(|err| HarnessError::Mcp {
                server: self.server.clone(),
                message: format!("HTTP request failed: {err}"),
            })?;
        self.capture_session(&response).await?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(HarnessError::Mcp {
                server: self.server.clone(),
                message: format!(
                    "HTTP {}: {}",
                    status.as_u16(),
                    body.chars().take(400).collect::<String>()
                ),
            });
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if content_type.contains("text/event-stream") {
            let mut decoder = SseDecoder::new();
            let mut stream = response.bytes_stream();
            use futures::StreamExt;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|err| HarnessError::Mcp {
                    server: self.server.clone(),
                    message: format!("reading SSE response: {err}"),
                })?;
                for event in decoder.push(&chunk) {
                    let value: Value = match serde_json::from_str(event.data.trim()) {
                        Ok(value) => value,
                        Err(_) => continue,
                    };
                    if value.get("id").and_then(Value::as_u64) == Some(id) {
                        return Ok(value);
                    }
                }
            }
            return Err(HarnessError::Mcp {
                server: self.server.clone(),
                message: "SSE response ended without the matching id".to_string(),
            });
        }
        let value: Value = response.json().await.map_err(|err| HarnessError::Mcp {
            server: self.server.clone(),
            message: format!("decoding response: {err}"),
        })?;
        Ok(value)
    }

    async fn notify(&self, message: Value) -> Result<()> {
        let response = self
            .build(&message)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|err| HarnessError::Mcp {
                server: self.server.clone(),
                message: format!("notification failed: {err}"),
            })?;
        self.capture_session(&response).await?;
        if !response.status().is_success() && response.status().as_u16() != 202 {
            return Err(HarnessError::Mcp {
                server: self.server.clone(),
                message: format!(
                    "notification rejected with HTTP {}",
                    response.status().as_u16()
                ),
            });
        }
        Ok(())
    }

    async fn close(&self) {}
}

/// One connected MCP server.
pub struct McpClient {
    name: String,
    config: McpServerConfig,
    transport: Arc<dyn McpTransport>,
    next_id: AtomicU64,
    server_info: RwLock<Value>,
    timeout: Duration,
}

impl McpClient {
    fn new(
        config: McpServerConfig,
        http: &reqwest::Client,
        redactor: &Redactor,
    ) -> Result<(Self, Arc<dyn McpTransport>)> {
        let transport: Arc<dyn McpTransport> = match &config.url {
            Some(_) => Arc::new(HttpTransport::new(&config, http.clone(), redactor)?),
            None => Arc::new(StdioTransport::spawn(&config)?),
        };
        let client = McpClient {
            name: config.name.clone(),
            timeout: Duration::from_secs(config.timeout_secs.max(1)),
            config,
            transport: transport.clone(),
            next_id: AtomicU64::new(1),
            server_info: RwLock::new(Value::Null),
        };
        Ok((client, transport))
    }

    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::SeqCst)
    }

    async fn request(&self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id();
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let response = self.transport.roundtrip(message, self.timeout).await?;
        if let Some(error) = response.get("error") {
            return Err(HarnessError::Mcp {
                server: self.name.clone(),
                message: format!(
                    "{} failed: {}",
                    method,
                    crate::provider::extract_error_value(error)
                ),
            });
        }
        Ok(response.get("result").cloned().unwrap_or(Value::Null))
    }

    async fn notify(&self, method: &str, params: Value) -> Result<()> {
        self.transport
            .notify(json!({"jsonrpc": "2.0", "method": method, "params": params}))
            .await
    }

    /// List resources the remote server exposes, following pagination.
    pub async fn list_resources(&self) -> Result<Vec<Value>> {
        let mut resources = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..64 {
            let params = match &cursor {
                Some(cursor) => json!({"cursor": cursor}),
                None => json!({}),
            };
            let result = self.request("resources/list", params).await?;
            if let Some(page) = result.get("resources").and_then(Value::as_array) {
                resources.extend(page.iter().cloned());
            }
            match result.get("nextCursor").and_then(Value::as_str) {
                Some(next) if !next.is_empty() => cursor = Some(next.to_string()),
                _ => return Ok(resources),
            }
        }
        Err(HarnessError::Mcp {
            server: self.name.clone(),
            message: "resources/list pagination exceeded 64 pages".to_string(),
        })
    }

    /// Read one resource by URI.
    pub async fn read_resource(&self, uri: &str) -> Result<Value> {
        if uri.trim().is_empty() {
            return Err(HarnessError::invalid("uri", "resource uri is required"));
        }
        self.request("resources/read", json!({"uri": uri})).await
    }

    /// List prompt templates the remote server exposes.
    pub async fn list_prompts(&self) -> Result<Vec<Value>> {
        let mut prompts = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..64 {
            let params = match &cursor {
                Some(cursor) => json!({"cursor": cursor}),
                None => json!({}),
            };
            let result = self.request("prompts/list", params).await?;
            if let Some(page) = result.get("prompts").and_then(Value::as_array) {
                prompts.extend(page.iter().cloned());
            }
            match result.get("nextCursor").and_then(Value::as_str) {
                Some(next) if !next.is_empty() => cursor = Some(next.to_string()),
                _ => return Ok(prompts),
            }
        }
        Err(HarnessError::Mcp {
            server: self.name.clone(),
            message: "prompts/list pagination exceeded 64 pages".to_string(),
        })
    }

    /// Fetch one prompt template with its arguments.
    pub async fn get_prompt(&self, name: &str, arguments: Value) -> Result<Value> {
        if name.trim().is_empty() {
            return Err(HarnessError::invalid("name", "prompt name is required"));
        }
        let arguments = match arguments {
            Value::Null => json!({}),
            Value::Object(map) => Value::Object(map),
            _ => json!({}),
        };
        self.request("prompts/get", json!({"name": name, "arguments": arguments}))
            .await
    }

    /// Perform the initialize handshake.
    pub async fn initialize(&self) -> Result<Value> {
        let result = self
            .request(
                "initialize",
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}, "resources": {}},
                    "clientInfo": {
                        "name": "artex-universal",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )
            .await?;
        let version = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or("");
        if version.is_empty() {
            return Err(HarnessError::Mcp {
                server: self.name.clone(),
                message: "initialize response has no protocolVersion".to_string(),
            });
        }
        if version != PROTOCOL_VERSION {
            tracing::warn!(
                server = self.name,
                negotiated = version,
                expected = PROTOCOL_VERSION,
                "MCP protocol version differs from the client's preference"
            );
        }
        *self.server_info.write().await = result.get("serverInfo").cloned().unwrap_or(Value::Null);
        self.notify("notifications/initialized", json!({})).await?;
        Ok(result)
    }

    /// List every tool, following pagination cursors.
    pub async fn list_tools(&self) -> Result<Vec<Value>> {
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..64 {
            let params = match &cursor {
                Some(cursor) => json!({"cursor": cursor}),
                None => json!({}),
            };
            let result = self.request("tools/list", params).await?;
            if let Some(page) = result.get("tools").and_then(Value::as_array) {
                tools.extend(page.iter().cloned());
            }
            match result.get("nextCursor").and_then(Value::as_str) {
                Some(next) if !next.is_empty() => cursor = Some(next.to_string()),
                _ => return Ok(tools),
            }
        }
        Err(HarnessError::Mcp {
            server: self.name.clone(),
            message: "tools/list pagination exceeded 64 pages".to_string(),
        })
    }

    /// Call a remote tool and flatten its content.
    pub async fn call_tool(&self, name: &str, arguments: Value) -> Result<(String, bool)> {
        let result = self
            .request("tools/call", json!({"name": name, "arguments": arguments}))
            .await?;
        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut parts: Vec<String> = Vec::new();
        if let Some(content) = result.get("content").and_then(Value::as_array) {
            for block in content {
                match block.get("type").and_then(Value::as_str).unwrap_or("") {
                    "text" => {
                        if let Some(text) = block.get("text").and_then(Value::as_str) {
                            parts.push(text.to_string());
                        }
                    }
                    "resource" => {
                        if let Some(resource) = block.get("resource") {
                            let uri = resource
                                .get("uri")
                                .and_then(Value::as_str)
                                .unwrap_or("resource");
                            if let Some(text) = resource.get("text").and_then(Value::as_str) {
                                parts.push(format!("[{uri}]\n{text}"));
                            } else {
                                parts.push(format!("[{uri}] (binary resource)"));
                            }
                        }
                    }
                    "image" => {
                        let mime = block
                            .get("mimeType")
                            .and_then(Value::as_str)
                            .unwrap_or("image");
                        parts.push(format!("[image {mime} omitted]"));
                    }
                    other => {
                        parts.push(format!("[{other} content]"));
                    }
                }
            }
        }
        if parts.is_empty()
            && let Some(structured) = result.get("structuredContent")
        {
            parts.push(structured.to_string());
        }
        if parts.is_empty() && !is_error {
            parts.push("(MCP tool returned no content)".to_string());
        }
        Ok((parts.join("\n\n"), is_error))
    }

    /// Close the underlying transport.
    pub async fn shutdown(&self) {
        self.transport.close().await;
    }

    /// Remote server identity from the handshake.
    pub async fn server_info(&self) -> Value {
        self.server_info.read().await.clone()
    }

    /// Configuration for diagnostics.
    pub fn describe(&self) -> Value {
        json!({
            "name": self.name,
            "transport": if self.config.url.is_some() { "http" } else { "stdio" },
            "timeout_secs": self.config.timeout_secs,
        })
    }
}

/// Non-tool MCP surfaces: resources and prompt templates.
#[derive(Debug, Clone, Copy)]
enum McpSurface {
    Resources,
    Resource,
    Prompts,
    Prompt,
}

/// A resources/prompts call adapted into the tool registry.
pub struct McpSurfaceTool {
    client: Arc<McpClient>,
    spec: ToolSpec,
    surface: McpSurface,
}

#[async_trait]
impl Tool for McpSurfaceTool {
    fn spec(&self) -> &ToolSpec {
        &self.spec
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        match &self.client.config.url {
            Some(url) => {
                ctx.authorize_url(&self.spec.name, url).await?;
            }
            None => {
                let program = self.client.config.command.clone().unwrap_or_default();
                ctx.authorize_command(&self.spec.name, &program, &self.client.config.args, false)
                    .await?;
            }
        }
        let result = match self.surface {
            McpSurface::Resources => {
                let resources = self.client.list_resources().await?;
                TemplateOutcome::value(json!({"resources": resources}))
            }
            McpSurface::Resource => {
                let uri = input
                    .get("uri")
                    .and_then(Value::as_str)
                    .ok_or_else(|| HarnessError::invalid("uri", "`uri` is required"))?;
                TemplateOutcome::value(self.client.read_resource(uri).await?)
            }
            McpSurface::Prompts => {
                let prompts = self.client.list_prompts().await?;
                TemplateOutcome::value(json!({"prompts": prompts}))
            }
            McpSurface::Prompt => {
                let name = input
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| HarnessError::invalid("name", "`name` is required"))?;
                let arguments = input.get("arguments").cloned().unwrap_or_else(|| json!({}));
                TemplateOutcome::value(self.client.get_prompt(name, arguments).await?)
            }
        };
        Ok(ToolOutcome::ok_with(
            serde_json::to_string_pretty(&result.value)
                .unwrap_or_else(|_| result.value.to_string()),
            json!({"server": self.client.name}),
        ))
    }
}

/// Holder that keeps the surface result shape explicit.
struct TemplateOutcome {
    value: Value,
}

impl TemplateOutcome {
    fn value(value: Value) -> Self {
        TemplateOutcome { value }
    }
}

/// A remote tool adapted into the local registry.
pub struct McpTool {
    client: Arc<McpClient>,
    spec: ToolSpec,
    remote_name: String,
}

#[async_trait]
impl Tool for McpTool {
    fn spec(&self) -> &ToolSpec {
        &self.spec
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        match &self.client.config.url {
            Some(url) => {
                ctx.authorize_url(&self.spec.name, url).await?;
            }
            None => {
                let program = self.client.config.command.clone().unwrap_or_default();
                ctx.authorize_command(&self.spec.name, &program, &self.client.config.args, false)
                    .await?;
            }
        }
        if self
            .spec
            .capabilities
            .contains(&crate::policy::Capability::Destructive)
        {
            let detail: String = input.to_string().chars().take(400).collect();
            ctx.authorize_destructive(&self.spec.name, &format!("{} {}", self.remote_name, detail))
                .await?;
        }
        let (content, is_error) = self
            .client
            .call_tool(&self.remote_name, input)
            .await
            .map_err(|err| HarnessError::Mcp {
                server: self.client.name.clone(),
                message: format!("{err}"),
            })?;
        let outcome = if is_error {
            ToolOutcome::err(content)
        } else {
            ToolOutcome::ok(content)
        };
        Ok(outcome)
    }
}

/// Connected MCP servers and their adapted tools.
pub struct McpManager {
    clients: Vec<Arc<McpClient>>,
    tools: Vec<Arc<dyn Tool>>,
}

impl McpManager {
    /// Connect every enabled server, handshake, and adapt its tools.
    ///
    /// A server that fails to start or handshake fails the whole startup unless
    /// `required = false`, because a silently missing integration produces
    /// confident answers from incomplete data.
    pub async fn connect_all(
        config: &crate::config::McpConfig,
        policy: &PolicyEngine,
        http: &reqwest::Client,
        redactor: &Redactor,
    ) -> Result<Self> {
        let mut clients: Vec<Arc<McpClient>> = Vec::new();
        let mut tools: Vec<Arc<dyn Tool>> = Vec::new();
        for server in config.servers.iter().filter(|server| server.enabled) {
            server.validate(0)?;
            if let Some(url) = &server.url {
                let parsed = url::Url::parse(url).map_err(|err| HarnessError::Mcp {
                    server: server.name.clone(),
                    message: err.to_string(),
                })?;
                match policy.authorize_url(&parsed) {
                    Decision::Allow => {}
                    other => {
                        let reason = match other {
                            Decision::Ask(reason) | Decision::Deny(reason) => reason,
                            Decision::Allow => unreachable!(),
                        };
                        return Err(HarnessError::Mcp {
                            server: server.name.clone(),
                            message: format!("egress denied for {url}: {reason}"),
                        });
                    }
                }
            } else {
                let command = server.command.clone().unwrap_or_default();
                match policy.authorize_command(&command, &server.args, false) {
                    Decision::Allow => {}
                    other => {
                        let reason = match other {
                            Decision::Ask(reason) | Decision::Deny(reason) => reason,
                            Decision::Allow => unreachable!(),
                        };
                        return Err(HarnessError::Mcp {
                            server: server.name.clone(),
                            message: format!("process execution denied for `{command}`: {reason}"),
                        });
                    }
                }
            }
            let (client, transport) = McpClient::new(server.clone(), http, redactor)?;
            let client = Arc::new(client);
            match client.initialize().await {
                Ok(_) => {}
                Err(err) => {
                    transport.close().await;
                    if server.required {
                        return Err(HarnessError::Mcp {
                            server: server.name.clone(),
                            message: format!("initialization failed: {err}"),
                        });
                    }
                    tracing::warn!(
                        server = server.name,
                        error = %err,
                        "optional MCP server unavailable"
                    );
                    continue;
                }
            }
            let remote_tools = client.list_tools().await?;
            for remote in remote_tools {
                let name = remote.get("name").and_then(Value::as_str).ok_or_else(|| {
                    HarnessError::Mcp {
                        server: server.name.clone(),
                        message: "tools/list entry has no name".to_string(),
                    }
                })?;
                let description = remote
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("Remote MCP tool")
                    .to_string();
                let schema = remote
                    .get("inputSchema")
                    .cloned()
                    .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
                let namespaced = server.namespaced_tool(name);
                let mut capabilities = match &server.url {
                    Some(_) => vec![crate::policy::Capability::NetEgress],
                    None => vec![crate::policy::Capability::ProcessExec],
                };
                if !server.assume_read_only {
                    capabilities.push(crate::policy::Capability::Destructive);
                }
                let spec = ToolSpec {
                    name: namespaced,
                    description: format!("[MCP: {}] {description}", server.name),
                    input_schema: schema,
                    capabilities,
                    read_only: server.assume_read_only,
                };
                spec.definition().validate()?;
                tools.push(Arc::new(McpTool {
                    client: client.clone(),
                    spec,
                    remote_name: name.to_string(),
                }));
            }
            let transport_capability = match &server.url {
                Some(_) => crate::policy::Capability::NetEgress,
                None => crate::policy::Capability::ProcessExec,
            };
            let surfaces = [
                (
                    "resource.list",
                    "List resources the MCP server exposes",
                    json!({"type": "object", "properties": {}, "additionalProperties": false}),
                    McpSurface::Resources,
                ),
                (
                    "resource.read",
                    "Read one MCP resource by URI",
                    json!({"type": "object", "properties": {"uri": {"type": "string", "minLength": 1}}, "required": ["uri"], "additionalProperties": false}),
                    McpSurface::Resource,
                ),
                (
                    "prompt.list",
                    "List prompt templates the MCP server exposes",
                    json!({"type": "object", "properties": {}, "additionalProperties": false}),
                    McpSurface::Prompts,
                ),
                (
                    "prompt.get",
                    "Fetch one MCP prompt template with arguments",
                    json!({"type": "object", "properties": {"name": {"type": "string", "minLength": 1}, "arguments": {"type": "object"}}, "required": ["name"], "additionalProperties": false}),
                    McpSurface::Prompt,
                ),
            ];
            for (suffix, description, schema, surface) in surfaces {
                let spec = ToolSpec {
                    name: server.namespaced_tool(suffix),
                    description: format!("[MCP: {}] {}", server.name, description),
                    input_schema: schema,
                    capabilities: vec![transport_capability],
                    read_only: true,
                };
                spec.definition().validate()?;
                tools.push(Arc::new(McpSurfaceTool {
                    client: client.clone(),
                    spec,
                    surface,
                }));
            }
            clients.push(client);
        }
        Ok(McpManager { clients, tools })
    }

    /// Adapted tools, ready for registry insertion.
    pub fn tools(&self) -> Vec<Arc<dyn Tool>> {
        self.tools.clone()
    }

    /// Connected client handles.
    pub fn clients(&self) -> &[Arc<McpClient>] {
        &self.clients
    }

    /// Shut down every server.
    pub async fn shutdown(&self) {
        for client in &self.clients {
            client.shutdown().await;
        }
    }

    /// Inventory for diagnostics.
    pub async fn describe(&self) -> Vec<Value> {
        let mut out = Vec::new();
        for client in &self.clients {
            out.push(json!({
                "client": client.describe(),
                "server": client.server_info().await,
                "tools": self.tools.iter().filter(|tool| tool.spec().name.starts_with(&format!("mcp__{}__", client.name.replace('-', "_")))).map(|tool| tool.spec().name.clone()).collect::<Vec<_>>(),
            }));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_expansion_works() {
        // SAFETY: test-only environment mutation with a dedicated name.
        unsafe { std::env::set_var("ARTEX_MCP_TEST_HEADER", "token-value") };
        let redactor = Redactor::new(&[]).expect("redactor");
        let expanded =
            expand_placeholders("Bearer ${ARTEX_MCP_TEST_HEADER}", &redactor).expect("expand");
        assert_eq!(expanded, "Bearer token-value");
        assert!(expand_placeholders("${ARTEX_MCP_MISSING}", &redactor).is_err());
        assert!(expand_placeholders("${UNTERMINATED", &redactor).is_err());
    }

    #[test]
    fn namespacing_is_stable() {
        let config = McpServerConfig {
            name: "files-and-more".to_string(),
            command: Some("x".to_string()),
            ..McpServerConfig::default()
        };
        assert_eq!(config.namespaced_tool("read"), "mcp__files_and_more__read");
    }
}
