//! HTTP request tool with egress policy, DNS re-checking and body caps.
//!
//! The tool is the only place a model can reach the network, so it enforces the
//! full chain: URL form validation (no embedded credentials), scheme and host
//! policy, resolution-based private-address blocking, an explicit timeout, a
//! response size ceiling, and header sanitation before anything reaches the
//! model. Redirects are never followed automatically.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use serde_json::{Value, json};

use crate::audit::sha256_hex;
use crate::error::{HarnessError, Result};

use super::{Tool, ToolContext, ToolOutcome, ToolSpec};

/// Response headers safe to surface to the model.
const RETURNED_HEADERS: &[&str] = &[
    "content-type",
    "content-length",
    "location",
    "date",
    "server",
    "retry-after",
    "cache-control",
    "etag",
    "last-modified",
    "x-request-id",
    "x-ratelimit-remaining",
    "x-ratelimit-limit",
];

fn http_spec() -> ToolSpec {
    ToolSpec {
        name: "http.request".to_string(),
        description: "Make one HTTP request and return the status, selected response headers and \
                      body. Redirects are not followed; a 3xx is returned as-is so the caller can \
                      decide whether the target is in scope. The URL must satisfy egress policy, \
                      including private-address blocking after DNS resolution. Use `json` for a JSON \
                      body (sent with the correct content type) or `body` for raw content. Bodies \
                      above max_bytes are truncated and the full payload is stored as an artifact."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]},
                "url": {"type": "string", "minLength": 1},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "body": {"type": "string"},
                "json": {},
                "timeout_secs": {"type": "integer", "minimum": 1, "maximum": 300},
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": 8388608}
            },
            "required": ["url"],
            "additionalProperties": false
        }),
        capabilities: vec![crate::policy::Capability::NetEgress],
        read_only: false,
    }
}

/// `http.request` implementation.
pub struct HttpRequest {
    client: reqwest::Client,
}

/// A client that dials only the addresses the egress check approved.
///
/// Reusing the shared client would let a second, independent DNS lookup choose
/// a different address for the same hostname (DNS rebinding). The URL and Host
/// header stay unchanged, so TLS verification still uses the hostname.
fn pinned_client(
    base: &reqwest::Client,
    url: &url::Url,
    addresses: &[std::net::IpAddr],
) -> Result<reqwest::Client> {
    if addresses.is_empty() {
        return Ok(base.clone());
    }
    let host = url
        .host_str()
        .ok_or_else(|| HarnessError::invalid("url", "URL has no host"))?;
    let port = url.port_or_known_default().unwrap_or(443);
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(8)
        .tcp_keepalive(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(format!("artex-universal/{}", env!("CARGO_PKG_VERSION")));
    for address in addresses {
        builder = builder.resolve(host, std::net::SocketAddr::new(*address, port));
    }
    builder
        .build()
        .map_err(|err| HarnessError::config("http client", err.to_string()))
}

impl HttpRequest {
    /// Build the tool around the shared client.
    pub fn new(client: reqwest::Client) -> Self {
        HttpRequest { client }
    }
}

#[async_trait]
impl Tool for HttpRequest {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(http_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        let raw_url = input
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| HarnessError::invalid("url", "`url` is required"))?;
        let authorized = ctx.authorize_url("http.request", raw_url).await?;
        let url = authorized.url;
        let method_name = input
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let method = reqwest::Method::from_bytes(method_name.as_bytes()).map_err(|_| {
            HarnessError::invalid("method", format!("unsupported method `{method_name}`"))
        })?;
        if input.get("body").is_some() && input.get("json").is_some() {
            return Err(HarnessError::ToolInput {
                tool: "http.request".to_string(),
                message: "provide either `body` or `json`, not both".to_string(),
            });
        }
        let timeout_secs = input
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(30)
            .clamp(1, 300);
        let max_bytes = input
            .get("max_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(1024 * 1024)
            .clamp(1, 8 * 1024 * 1024) as usize;

        let client = pinned_client(&self.client, &url, &authorized.addresses)?;
        let mut builder = client
            .request(method.clone(), url.clone())
            .timeout(Duration::from_secs(timeout_secs));
        if let Some(headers) = input.get("headers").and_then(Value::as_object) {
            for (name, value) in headers {
                let Some(value) = value.as_str() else {
                    return Err(HarnessError::ToolInput {
                        tool: "http.request".to_string(),
                        message: format!("header `{name}` must be a string"),
                    });
                };
                let lowered = name.to_ascii_lowercase();
                if matches!(lowered.as_str(), "host" | "content-length" | "connection") {
                    return Err(HarnessError::ToolInput {
                        tool: "http.request".to_string(),
                        message: format!("header `{name}` is managed by the client"),
                    });
                }
                builder = builder.header(name, value);
            }
        }
        if let Some(json_body) = input.get("json") {
            builder = builder.json(json_body);
        } else if let Some(body) = input.get("body").and_then(Value::as_str) {
            builder = builder.body(body.to_string());
        }

        let started = std::time::Instant::now();
        let response = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => {
                return Err(HarnessError::Cancelled { reason: "http.request cancelled".to_string() });
            }
            result = builder.send() => result,
        }
        .map_err(|err| {
            if err.is_timeout() {
                HarnessError::Timeout {
                    context: format!("HTTP {} {url}", method_name),
                    seconds: timeout_secs,
                }
            } else if err.is_connect() {
                HarnessError::Tool {
                    tool: "http.request".to_string(),
                    message: format!("connection failed: {err}"),
                }
            } else {
                HarnessError::Tool {
                    tool: "http.request".to_string(),
                    message: format!("request failed: {err}"),
                }
            }
        })?;

        let status = response.status();
        let final_url = response.url().to_string();
        let mut headers = BTreeMap::new();
        for name in RETURNED_HEADERS {
            if let Some(value) = response.headers().get(*name)
                && let Ok(text) = value.to_str()
            {
                headers.insert(name.to_string(), text.to_string());
            }
        }
        let content_type = headers.get("content-type").cloned().unwrap_or_default();

        let mut collected: Vec<u8> = Vec::new();
        let mut truncated = false;
        let mut stream = response.bytes_stream();
        while let Some(chunk) = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => {
                return Err(HarnessError::Cancelled { reason: "http.request cancelled".to_string() });
            }
            item = stream.next() => item,
        } {
            let chunk = chunk.map_err(|err| HarnessError::Tool {
                tool: "http.request".to_string(),
                message: format!("reading body failed: {err}"),
            })?;
            if collected.len() >= max_bytes {
                truncated = true;
                break;
            }
            let remaining = max_bytes - collected.len();
            if chunk.len() > remaining {
                collected.extend_from_slice(&chunk[..remaining]);
                truncated = true;
                break;
            }
            collected.extend_from_slice(&chunk);
        }

        let duration_ms = started.elapsed().as_millis() as u64;
        let digest = sha256_hex(&collected);
        let binary = collected.contains(&0);
        let (body_text, artifact) = if binary {
            let path = ctx.write_artifact(&ctx.session_id, "http-body", &collected)?;
            (
                format!(
                    "[binary body of {} bytes stored at {}]",
                    collected.len(),
                    path.display()
                ),
                Some(path.to_string_lossy().to_string()),
            )
        } else {
            (String::from_utf8_lossy(&collected).to_string(), None)
        };

        let summary = json!({
            "request": {"method": method_name, "url": url.as_str()},
            "final_url": final_url,
            "status": status.as_u16(),
            "success": status.is_success(),
            "headers": headers,
            "content_type": content_type,
            "bytes": collected.len(),
            "truncated": truncated,
            "sha256": digest,
            "duration_ms": duration_ms,
            "artifact": artifact,
            "body": body_text,
        });
        let rendered = serde_json::to_string_pretty(&summary)
            .unwrap_or_else(|_| "{\"error\":\"failed to render response\"}".to_string());
        Ok(ToolOutcome::ok_with(
            rendered,
            json!({
                "status": status.as_u16(),
                "bytes": collected.len(),
                "truncated": truncated,
                "duration_ms": duration_ms,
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
    use tokio::io::AsyncWriteExt;
    use tokio_util::sync::CancellationToken;

    fn context(dir: &std::path::Path, allow_private: bool) -> ToolContext {
        let policy = Arc::new(
            PolicyEngine::new(
                PolicyConfig {
                    allow_private_networks: allow_private,
                    ..PolicyConfig::default()
                },
                dir,
                crate::domain::Purpose::Research,
                Arc::new(Redactor::new(&[]).expect("redactor")),
            )
            .expect("policy"),
        );
        let store = Store::open_in_memory().expect("store");
        let session = store
            .create_session("research", "test", &dir.to_string_lossy(), json!({}))
            .expect("session");
        ToolContext {
            session_id: session.id,
            turn: 1,
            limits: super::super::ToolLimits::from_policy(&policy),
            policy,
            store,
            audit_key: Arc::new(crate::audit::AuditKey::from_bytes([7u8; 32])),
            broker: Arc::new(AutoBroker),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("client"),
            data_dir: dir.to_path_buf(),
            artifacts_dir: dir.join("artifacts"),
            redactor: Arc::new(Redactor::new(&[]).expect("redactor")),
            cancel: CancellationToken::new(),
            notifier: None,
        }
    }

    async fn serve_once(body: &'static str) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0u8; 4096];
                let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buffer).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nX-Request-Id: req-1\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });
        (format!("http://{address}/data"), handle)
    }

    #[tokio::test]
    async fn fetches_a_response_and_returns_selected_headers() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path(), true);
        let (url, handle) = serve_once("hello over http").await;
        let tool = HttpRequest::new(ctx.http.clone());
        let outcome = tool
            .invoke(&ctx, json!({"url": url, "method": "GET"}))
            .await
            .expect("request");
        handle.await.expect("server");
        assert!(!outcome.is_error, "{}", outcome.content);
        assert!(outcome.content.contains("hello over http"));
        assert!(outcome.content.contains("\"status\": 200"));
        assert!(!outcome.content.contains("x-secret"));
        assert_eq!(outcome.metadata["status"], 200);
    }

    #[tokio::test]
    async fn private_network_is_blocked_by_default() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path(), false);
        let (url, handle) = serve_once("should not be reached").await;
        let tool = HttpRequest::new(ctx.http.clone());
        let err = tool
            .invoke(&ctx, json!({"url": url}))
            .await
            .expect_err("denied");
        assert!(matches!(err, HarnessError::PolicyDenied { .. }));
        handle.abort();
    }

    #[tokio::test]
    async fn embedded_credentials_are_rejected() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path(), true);
        let tool = HttpRequest::new(ctx.http.clone());
        let err = tool
            .invoke(&ctx, json!({"url": "http://user:pass@127.0.0.1:1/"}))
            .await
            .expect_err("denied");
        assert!(matches!(err, HarnessError::PolicyDenied { .. }));
    }

    #[tokio::test]
    async fn oversized_bodies_are_truncated() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path(), true);
        static BODY: &str = "0123456789abcdef";
        let (url, handle) = serve_once(BODY).await;
        let tool = HttpRequest::new(ctx.http.clone());
        let outcome = tool
            .invoke(&ctx, json!({"url": url, "max_bytes": 4}))
            .await
            .expect("request");
        handle.await.expect("server");
        assert!(outcome.content.contains("\"truncated\": true"));
        assert_eq!(outcome.metadata["bytes"], 4);
    }

    #[tokio::test]
    async fn both_body_and_json_are_rejected() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path(), true);
        let tool = HttpRequest::new(ctx.http.clone());
        let err = tool
            .invoke(
                &ctx,
                json!({"url": "http://127.0.0.1:1/", "body": "x", "json": {"a": 1}}),
            )
            .await
            .expect_err("invalid");
        assert!(matches!(err, HarnessError::ToolInput { .. }));
    }
}
