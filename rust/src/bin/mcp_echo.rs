//! Minimal but complete MCP server used by integration tests.
//!
//! It speaks the same JSON-RPC 2.0 protocol the client implements: initialize,
//! notifications/initialized, tools/list and tools/call. Keeping it in-tree
//! means the stdio transport is exercised against a real child process rather
//! than an in-memory stub.

use std::io::{BufRead, Write};

use serde_json::{Value, json};

fn main() {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let message: Value = match serde_json::from_str(trimmed) {
            Ok(message) => message,
            Err(err) => {
                eprintln!("invalid request: {err}");
                continue;
            }
        };
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let response = match method {
            "initialize" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "artex-mcp-test", "version": "1.0.0"}
                }
            })),
            "notifications/initialized" => None,
            "ping" => Some(json!({"jsonrpc": "2.0", "id": id, "result": {}})),
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [{
                        "name": "echo",
                        "description": "Echo the provided text",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "text": {"type": "string"}
                            },
                            "required": ["text"],
                            "additionalProperties": false
                        }
                    }]
                }
            })),
            "tools/call" => {
                let text = message
                    .pointer("/params/arguments/text")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{"type": "text", "text": format!("echo: {text}")}],
                        "isError": false
                    }
                }))
            }
            other => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32601, "message": format!("method `{other}` is not supported")}
            })),
        };
        if let Some(response) = response {
            let encoded = serde_json::to_string(&response).expect("serialize response");
            if writeln!(stdout, "{encoded}").is_err() {
                break;
            }
            if stdout.flush().is_err() {
                break;
            }
        }
    }
}
