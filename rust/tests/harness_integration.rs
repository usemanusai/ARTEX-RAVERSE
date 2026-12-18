//! End-to-end tests: a real harness, a real HTTP provider endpoint, a real
//! SQLite store, the real router and a real stdio MCP child process.
//!
//! The provider endpoints in this file are protocol servers, not stubs of the
//! harness: they speak the same wire format a hosted API does, and the harness
//! is exercised through its public API exactly as a deployment would use it.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use artex_universal::agent::{EventSink, Harness, HarnessEvent, TurnRequest};
use artex_universal::config::{Config, ProviderKind};
use artex_universal::domain::Purpose;
use artex_universal::model::{ContentBlock, Message};
use artex_universal::policy::{AutoBroker, PolicyConfig, PolicyEngine};
use artex_universal::provider::{CompletionRequest, StreamSink, ToolChoice};
use artex_universal::redact::Redactor;
use artex_universal::server;
use artex_universal::store::Store;
use artex_universal::tools::{ToolContext, ToolLimits};
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::routing::post;
use axum::{Json, Router};
use futures::StreamExt;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

struct ProviderStub {
    calls: AtomicUsize,
}

fn sse_frames(frames: Vec<Value>) -> AxumResponse {
    let events: Vec<Result<axum::response::sse::Event, std::convert::Infallible>> = frames
        .into_iter()
        .map(|frame| Ok(axum::response::sse::Event::default().data(frame.to_string())))
        .collect();
    axum::response::sse::Sse::new(futures::stream::iter(events)).into_response()
}

async fn openai_handler(
    axum::extract::State(stub): axum::extract::State<Arc<ProviderStub>>,
    Json(body): Json<Value>,
) -> AxumResponse {
    let call = stub.calls.fetch_add(1, Ordering::SeqCst);
    let stream = body.get("stream").and_then(Value::as_bool).unwrap_or(false);
    if !stream {
        return Json(json!({
            "model": "stub-model",
            "choices": [{
                "message": {"role": "assistant", "content": "non-streaming reply"},
                "finish_reason": "stop"
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 3}
        }))
        .into_response();
    }
    if call == 0 {
        sse_frames(vec![
            json!({"model": "stub-model", "choices": [{"delta": {"role": "assistant", "content": "Let me read that file."}}]}),
            json!({"model": "stub-model", "choices": [{"delta": {"tool_calls": [{
                "index": 0,
                "id": "call_1",
                "type": "function",
                "function": {"name": "fs.read", "arguments": "{\"path\":\"note.txt\"}"}
            }]}}]}),
            json!({"model": "stub-model", "choices": [{"finish_reason": "tool_calls"}], "usage": {"prompt_tokens": 120, "completion_tokens": 24}}),
            json!("[DONE]"),
        ])
    } else {
        sse_frames(vec![
            json!({"model": "stub-model", "choices": [{"delta": {"content": "The file says hello."}}]}),
            json!({"model": "stub-model", "choices": [{"finish_reason": "stop"}], "usage": {"prompt_tokens": 200, "completion_tokens": 12}}),
            json!("[DONE]"),
        ])
    }
}

async fn anthropic_handler(Json(_body): Json<Value>) -> AxumResponse {
    Json(json!({
        "model": "stub-claude",
        "content": [
            {"type": "text", "text": "anthropic reply"},
            {"type": "tool_use", "id": "toolu_1", "name": "fs.read", "input": {"path": "note.txt"}}
        ],
        "stop_reason": "tool_use",
        "usage": {"input_tokens": 50, "output_tokens": 9, "cache_read_input_tokens": 5}
    }))
    .into_response()
}

async fn start_provider_stub() -> (String, Arc<ProviderStub>) {
    let stub = Arc::new(ProviderStub {
        calls: AtomicUsize::new(0),
    });
    let app = Router::new()
        .route("/v1/chat/completions", post(openai_handler))
        .route("/v1/messages", post(anthropic_handler))
        .with_state(stub.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}/v1"), stub)
}

fn harness_config(
    base_url: &str,
    workspace: &std::path::Path,
    data_dir: &std::path::Path,
) -> Config {
    let toml = format!(
        r#"
        default_provider = "stub"

        [harness]
        purpose = "software_engineering"
        workspace = {workspace:?}
        data_dir = {data_dir:?}
        max_steps = 8
        tool_concurrency = 2
        stream = true

        [providers.stub]
        kind = "openai"
        model = "stub-model"
        base_url = {base_url:?}
        require_api_key = false
        context_window = 32768
        max_output_tokens = 2048

        [policy]
        approval = "auto"
        allow_write = true
        allow_exec = true
        allow_network = true
        allow_private_networks = true
        allow_shell = true
        "#,
        workspace = workspace.to_string_lossy(),
        data_dir = data_dir.to_string_lossy(),
        base_url = base_url
    );
    Config::from_toml(&toml).expect("config")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn turn_executes_a_tool_and_persists_a_verifiable_trail() {
    let (base_url, _stub) = start_provider_stub().await;
    let workspace = tempfile::tempdir().expect("workspace");
    let data = tempfile::tempdir().expect("data");
    std::fs::write(workspace.path().join("note.txt"), "hello").expect("seed");

    let config = harness_config(&base_url, workspace.path(), data.path());
    let harness = Harness::build(config).await.expect("harness");
    let session = harness
        .create_session(None, "integration")
        .expect("session");
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let report = harness
        .clone()
        .run_turn(TurnRequest {
            session_id: session.id.clone(),
            input: "Read note.txt and tell me what it says.".to_string(),
            cancel: CancellationToken::new(),
            broker: Arc::new(AutoBroker),
            events: EventSink::channel(tx),
        })
        .await
        .expect("turn");

    assert_eq!(report.tool_calls, 1, "{report:?}");
    assert!(report.text.contains("The file says hello."));
    assert!(report.usage.input_tokens >= 320);
    assert!(report.usage.output_tokens >= 36);

    let messages = harness.store().messages(&session.id).expect("messages");
    assert!(messages.len() >= 3);
    assert!(
        messages
            .iter()
            .any(|stored| stored.message.role == artex_universal::model::Role::Tool)
    );

    let receipts = harness
        .store()
        .tool_invocations(&session.id, 10)
        .expect("receipts");
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].tool, "fs.read");
    assert!(!receipts[0].is_error);
    assert!(receipts[0].output.contains("hello"));

    let verification = harness
        .store()
        .verify_audit(harness.audit_key())
        .expect("verify");
    assert!(verification.valid, "{verification:?}");
    assert!(verification.entries >= 3);

    let mut saw_tool_started = false;
    let mut saw_completed = false;
    while let Ok(event) = rx.try_recv() {
        match event {
            HarnessEvent::ToolStarted { tool, .. } if tool == "fs.read" => saw_tool_started = true,
            HarnessEvent::TurnCompleted { .. } => saw_completed = true,
            _ => {}
        }
    }
    assert!(saw_tool_started && saw_completed);

    let usage = harness.store().session_usage(&session.id).expect("usage");
    assert_eq!(usage.tool_calls, 1);
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anthropic_provider_transport_parses_a_real_response() {
    let (base_url, _stub) = start_provider_stub().await;
    let toml = format!(
        r#"
        default_provider = "claude"

        [providers.claude]
        kind = "anthropic"
        model = "stub-claude"
        base_url = {base_url:?}
        require_api_key = false
        context_window = 200000
        max_output_tokens = 4096
        stream = false
        "#,
        base_url = base_url
    );
    let config = Config::from_toml(&toml).expect("config");
    assert_eq!(config.providers["claude"].kind, ProviderKind::Anthropic);
    let http = reqwest::Client::new();
    let redactor = Arc::new(Redactor::new(&[]).expect("redactor"));
    let registry =
        artex_universal::provider::ProviderRegistry::from_config(&config, http, redactor)
            .expect("registry");
    let provider = registry.resolve(None).expect("provider");
    let response = provider
        .complete(
            CompletionRequest {
                model: "stub-claude".to_string(),
                system: "system".to_string(),
                messages: vec![Message::user("hi")],
                tools: Vec::new(),
                max_output_tokens: 256,
                temperature: Some(0.0),
                stop: Vec::new(),
                tool_choice: ToolChoice::None,
                stream: false,
            },
            CancellationToken::new(),
            StreamSink::none(),
        )
        .await
        .expect("completion");
    assert_eq!(response.usage.input_tokens, 50);
    assert_eq!(response.usage.cache_read_tokens, 5);
    assert_eq!(
        response.finish_reason,
        artex_universal::model::FinishReason::ToolUse
    );
    assert!(
        response
            .blocks
            .iter()
            .any(|block| matches!(block, ContentBlock::ToolUse { name, .. } if name == "fs.read"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_requires_auth_and_streams_a_turn() {
    let (base_url, _stub) = start_provider_stub().await;
    let workspace = tempfile::tempdir().expect("workspace");
    let data = tempfile::tempdir().expect("data");
    std::fs::write(workspace.path().join("note.txt"), "hello").expect("seed");
    let config = harness_config(&base_url, workspace.path(), data.path());
    let harness = Harness::build(config).await.expect("harness");
    let app = server::router(
        harness.clone(),
        artex_universal::secret::Secret::new("token-123"),
    );

    let unauthorized = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/v1/tools")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(unauthorized.status(), axum::http::StatusCode::UNAUTHORIZED);

    let authorized = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/v1/tools")
                .header("authorization", "Bearer token-123")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(authorized.status(), axum::http::StatusCode::OK);
    let body = authorized
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let tools: Value = serde_json::from_slice(&body).expect("json");
    assert!(
        tools["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .any(|tool| tool["name"] == "fs.read")
    );

    let created = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("authorization", "Bearer token-123")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({"title": "api session", "purpose": "research"}).to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(created.status(), axum::http::StatusCode::CREATED);
    let body = created
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let created: Value = serde_json::from_slice(&body).expect("json");
    let session_id = created["session"]["id"].as_str().expect("id").to_string();
    assert_eq!(created["session"]["purpose"], "research");

    let turn = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{session_id}/messages"))
                .header("authorization", "Bearer token-123")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({"input": "Read note.txt and tell me what it says."}).to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(turn.status(), axum::http::StatusCode::OK);
    let stream = turn.into_body().into_data_stream();
    let mut collected = Vec::new();
    let mut stream = stream;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.expect("chunk");
        collected.extend_from_slice(&chunk);
        if collected.len() > 256 * 1024 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&collected);
    assert!(text.contains("tool_started"), "{text}");
    assert!(text.contains("turn_completed"), "{text}");
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_stdio_server_is_registered_and_callable() {
    let workspace = tempfile::tempdir().expect("workspace");
    let data = tempfile::tempdir().expect("data");
    let binary = env!("CARGO_BIN_EXE_mcp_echo");
    let toml = format!(
        r#"
        default_provider = "local"

        [harness]
        purpose = "general"
        workspace = {workspace:?}
        data_dir = {data_dir:?}
        max_steps = 4

        [providers.local]
        kind = "openai"
        model = "local-model"
        base_url = "http://127.0.0.1:9/v1"
        require_api_key = false
        context_window = 8192
        max_output_tokens = 1024

        [policy]
        approval = "auto"
        allow_private_networks = true
        allow_shell = false

        [[mcp.servers]]
        name = "echo"
        command = {binary:?}
        timeout_secs = 20
        "#,
        workspace = workspace.path().to_string_lossy(),
        data_dir = data.path().to_string_lossy(),
        binary = binary
    );
    let config = Config::from_toml(&toml).expect("config");
    let harness = Harness::build(config).await.expect("harness");
    let names = harness.tools().names();
    assert!(
        names.iter().any(|name| name == "mcp__echo__echo"),
        "registered tools: {names:?}"
    );

    let session = harness
        .create_session(Some("general"), "mcp")
        .expect("session");
    let policy = harness.policy().clone();
    let context = ToolContext {
        session_id: session.id.clone(),
        turn: 1,
        limits: ToolLimits::from_policy(&policy),
        policy,
        store: harness.store().clone(),
        audit_key: harness.audit_key().clone(),
        broker: Arc::new(AutoBroker),
        http: harness.http_client().clone(),
        data_dir: harness.paths().data_dir.clone(),
        artifacts_dir: harness.paths().artifacts.clone(),
        redactor: harness.redactor().clone(),
        cancel: CancellationToken::new(),
    };
    let outcome = harness
        .tools()
        .invoke(&context, "mcp__echo__echo", json!({"text": "hi"}))
        .await
        .expect("invoke");
    assert!(!outcome.is_error, "{}", outcome.content);
    assert_eq!(outcome.content, "echo: hi");
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_denials_are_audited_even_when_a_tool_fails() {
    let workspace = tempfile::tempdir().expect("workspace");
    let data = tempfile::tempdir().expect("data");
    let policy = Arc::new(
        PolicyEngine::new(
            PolicyConfig::default(),
            workspace.path(),
            Purpose::General,
            Arc::new(Redactor::new(&[]).expect("redactor")),
        )
        .expect("policy"),
    );
    let store = Store::open(data.path().join("state.db")).expect("store");
    let session = store
        .create_session(
            "general",
            "denial",
            &workspace.path().to_string_lossy(),
            json!({}),
        )
        .expect("session");
    let context = ToolContext {
        session_id: session.id.clone(),
        turn: 1,
        limits: ToolLimits::from_policy(&policy),
        policy,
        store: store.clone(),
        audit_key: Arc::new(artex_universal::audit::AuditKey::from_bytes([1u8; 32])),
        broker: Arc::new(AutoBroker),
        http: reqwest::Client::new(),
        data_dir: data.path().to_path_buf(),
        artifacts_dir: data.path().join("artifacts"),
        redactor: Arc::new(Redactor::new(&[]).expect("redactor")),
        cancel: CancellationToken::new(),
    };
    let registry = artex_universal::tools::builtin(reqwest::Client::new()).expect("registry");
    let tool = registry
        .search("fs.write")
        .into_iter()
        .next()
        .expect("fs.write registered");
    let outcome = registry
        .invoke(
            &context,
            &tool,
            json!({"path": "../../escape.txt", "content": "x"}),
        )
        .await
        .expect("invoke returns a model-visible error");
    assert!(outcome.is_error);
    assert!(outcome.content.contains("policy_denied"));

    let audit = store.audit_entries(Some(&session.id), 10).expect("audit");
    assert!(audit.iter().any(|entry| entry.decision == "deny"));
    let receipts = store.tool_invocations(&session.id, 10).expect("receipts");
    assert_eq!(receipts.len(), 1);
    assert!(receipts[0].is_error);
    let verification = store
        .verify_audit(&artex_universal::audit::AuditKey::from_bytes([1u8; 32]))
        .expect("verify");
    assert!(verification.valid);
    let _ = tokio::time::timeout(Duration::from_millis(10), async {}).await;
}
