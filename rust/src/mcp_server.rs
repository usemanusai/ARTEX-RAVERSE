//! MCP server mode.
//!
//! The harness can present its own tools, sessions and purpose profiles as an
//! MCP server. One JSON-RPC request is handled at a time and answered with one
//! response; the stdio loop and the HTTP endpoint share this handler, so both
//! surfaces enforce the same tool registry and policy. Approval prompts cannot
//! be shown in a non-interactive transport, so an `ask` decision is denied
//! rather than silently approved.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::agent::Harness;
use crate::domain::Purpose;
use crate::error::{HarnessError, Result};

/// MCP protocol version this server speaks.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// Handle one JSON-RPC message and produce the response envelope.
pub async fn handle(harness: &Arc<Harness>, session_id: &str, message: &Value) -> Value {
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    let method = message
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
    match method {
        "initialize" => success(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {"listChanged": false},
                    "resources": {"subscribe": false, "listChanged": false},
                    "prompts": {"listChanged": false}
                },
                "serverInfo": {
                    "name": "artex-universal",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "notifications/initialized" | "ping" => {
            if method == "ping" {
                success(id, json!({}))
            } else {
                // Notifications carry no id and expect no response.
                Value::Null
            }
        }
        "tools/list" => match harness.config().purpose() {
            Ok(purpose) => {
                let tools: Vec<Value> = harness
                    .tool_definitions(purpose)
                    .iter()
                    .map(|definition| {
                        json!({
                            "name": definition.name,
                            "description": definition.description,
                            "inputSchema": definition.input_schema,
                            "annotations": {"readOnlyHint": false}
                        })
                    })
                    .collect();
                success(id, json!({"tools": tools}))
            }
            Err(err) => error(id, -32603, err.to_string()),
        },
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match harness.invoke_tool(session_id, name, arguments).await {
                Ok(outcome) => success(
                    id,
                    json!({
                        "content": [{"type": "text", "text": outcome.content}],
                        "isError": outcome.is_error
                    }),
                ),
                Err(err) => success(
                    id,
                    json!({
                        "content": [{"type": "text", "text": err.to_string()}],
                        "isError": true
                    }),
                ),
            }
        }
        "resources/list" => match harness.store().list_sessions(100) {
            Ok(sessions) => {
                let resources: Vec<Value> = sessions
                    .iter()
                    .map(|session| {
                        json!({
                            "uri": format!("artex://session/{}", session.id),
                            "name": session.title,
                            "description": format!(
                                "{} session with {} messages",
                                session.purpose,
                                session.messages
                            ),
                            "mimeType": "text/markdown"
                        })
                    })
                    .collect();
                success(id, json!({"resources": resources}))
            }
            Err(err) => error(id, -32603, err.to_string()),
        },
        "resources/read" => {
            let uri = params
                .get("uri")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let session_id = match uri
                .strip_prefix("artex://session/")
                .filter(|rest| !rest.trim().is_empty())
            {
                Some(session_id) => session_id,
                None => {
                    return error(
                        id,
                        -32602,
                        "resource uri must look like artex://session/<id>".to_string(),
                    );
                }
            };
            match crate::report::build(harness.store(), session_id, harness.audit_key().as_ref()) {
                Ok(report) => success(
                    id,
                    json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": "text/markdown",
                            "text": crate::report::markdown(&report)
                        }]
                    }),
                ),
                Err(err) => error(id, -32602, err.to_string()),
            }
        }
        "prompts/list" => {
            let prompts: Vec<Value> = Purpose::ALL
                .iter()
                .map(|purpose| {
                    json!({
                        "name": purpose.id(),
                        "description": purpose.label(),
                        "arguments": []
                    })
                })
                .collect();
            success(id, json!({"prompts": prompts}))
        }
        "prompts/get" => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            match Purpose::parse(name) {
                Ok(purpose) => success(
                    id,
                    json!({
                        "description": purpose.label(),
                        "messages": [{
                            "role": "user",
                            "content": {"type": "text", "text": purpose.charter()}
                        }]
                    }),
                ),
                Err(err) => error(id, -32602, err.to_string()),
            }
        }
        _ => error(id, -32601, format!("method `{method}` is not implemented")),
    }
}

fn success(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error(id: Value, code: i64, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message}
    })
}

/// Create the session that backs one MCP server process.
pub fn bootstrap_session(harness: &Arc<Harness>) -> Result<String> {
    let session = harness.create_session(None, "mcp server")?;
    Ok(session.id)
}

/// Serve JSON-RPC over standard input/output until stdin closes.
pub async fn serve_stdio(harness: Arc<Harness>) -> Result<()> {
    let session_id = bootstrap_session(&harness)?;
    let stdin = tokio::io::stdin();
    let mut reader = tokio::io::BufReader::new(stdin);
    let mut stdout = tokio::io::stdout();
    let mut line = String::new();
    loop {
        line.clear();
        let read = tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line)
            .await
            .map_err(|err| HarnessError::io("reading MCP request", err))?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let message: Value = match serde_json::from_str(trimmed) {
            Ok(value) => value,
            Err(err) => {
                let response = error(Value::Null, -32700, format!("invalid JSON: {err}"));
                write_line(&mut stdout, &response).await?;
                continue;
            }
        };
        let response = handle(&harness, &session_id, &message).await;
        if response.is_null() {
            continue;
        }
        write_line(&mut stdout, &response).await?;
    }
    Ok(())
}

async fn write_line(stdout: &mut tokio::io::Stdout, value: &Value) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let text = serde_json::to_string(value)
        .map_err(|err| HarnessError::invalid("mcp", err.to_string()))?;
    stdout
        .write_all(text.as_bytes())
        .await
        .map_err(|err| HarnessError::io("writing MCP response", err))?;
    stdout
        .write_all(b"\n")
        .await
        .map_err(|err| HarnessError::io("writing MCP response", err))?;
    stdout
        .flush()
        .await
        .map_err(|err| HarnessError::io("flushing MCP response", err))?;
    Ok(())
}
