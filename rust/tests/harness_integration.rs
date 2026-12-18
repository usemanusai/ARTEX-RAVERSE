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
        notifier: None,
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
        notifier: None,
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

#[derive(Clone)]
struct Capture {
    bodies: Arc<tokio::sync::Mutex<Vec<Value>>>,
}

async fn capture_handler(
    axum::extract::State(capture): axum::extract::State<Capture>,
    Json(body): Json<Value>,
) -> axum::http::StatusCode {
    capture.bodies.lock().await.push(body);
    axum::http::StatusCode::OK
}

async fn start_capture(path: &str) -> (String, Capture, Router) {
    let capture = Capture {
        bodies: Arc::new(tokio::sync::Mutex::new(Vec::new())),
    };
    let app = Router::new()
        .route(path, post(capture_handler))
        .with_state(capture.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind capture");
    let address = listener.local_addr().expect("address");
    let served = app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, served).await;
    });
    (format!("http://{address}"), capture, app)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn webhook_notifications_deliver_a_real_envelope() {
    let (base, capture, _app) = start_capture("/hook").await;
    let config = artex_universal::config::NotifyConfig {
        webhook_url: Some(artex_universal::secret::Secret::new(format!("{base}/hook"))),
        headers: std::collections::BTreeMap::new(),
        events: vec!["turn.completed".to_string()],
        timeout_secs: 5,
    };
    let notifier = artex_universal::notify::Notifier::from_config(
        &config,
        reqwest::Client::new(),
        Arc::new(Redactor::new(&[]).expect("redactor")),
    )
    .expect("notifier")
    .expect("notifier configured");
    assert!(notifier.subscribed("turn.completed"));
    assert!(!notifier.subscribed("turn.failed"));
    assert!(
        notifier
            .send("turn.completed", json!({"session_id": "s1", "steps": 2}))
            .await
    );
    let bodies = capture.bodies.lock().await.clone();
    assert_eq!(bodies.len(), 1);
    assert_eq!(bodies[0]["event"], "turn.completed");
    assert_eq!(bodies[0]["payload"]["session_id"], "s1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn otlp_exporter_posts_a_trace_envelope() {
    let (base, capture, _app) = start_capture("/v1/traces").await;
    let exporter = artex_universal::otlp::start(
        Some(base),
        "artex-integration".to_string(),
        5,
        reqwest::Client::new(),
    )
    .expect("exporter");
    exporter.record(artex_universal::otlp::SpanRecord {
        trace_id: artex_universal::otlp::hex_id(16),
        span_id: artex_universal::otlp::hex_id(8),
        parent_span_id: None,
        name: "harness.turn".to_string(),
        started_ns: 1,
        ended_ns: 2,
        attributes: vec![("session_id".to_string(), "s1".to_string())],
        error: false,
    });
    let mut bodies = Vec::new();
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        bodies = capture.bodies.lock().await.clone();
        if !bodies.is_empty() {
            break;
        }
    }
    assert_eq!(bodies.len(), 1);
    let span = &bodies[0]["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(span["name"], "harness.turn");
    assert_eq!(span["attributes"][0]["key"], "session_id");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ui_and_report_routes_serve_real_content() {
    let (base_url, _stub) = start_provider_stub().await;
    let workspace = tempfile::tempdir().expect("workspace");
    let data = tempfile::tempdir().expect("data");
    let config = harness_config(&base_url, workspace.path(), data.path());
    let harness = Harness::build(config).await.expect("harness");
    let session = harness.create_session(None, "report me").expect("session");
    let app = server::router(
        harness.clone(),
        artex_universal::secret::Secret::new("token-123"),
    );

    let ui = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/ui")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(ui.status(), axum::http::StatusCode::OK);
    let html = ui.into_body().collect().await.expect("body").to_bytes();
    assert!(String::from_utf8_lossy(&html).contains("Artex Universal"));

    let report = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(format!("/v1/sessions/{}/report?format=json", session.id))
                .header("authorization", "Bearer token-123")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(report.status(), axum::http::StatusCode::OK);
    let body = report.into_body().collect().await.expect("body").to_bytes();
    let value: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(value["session"]["id"], session.id);
    assert_eq!(value["counts"]["messages"], 0);
    assert_eq!(value["audit_valid"], true);

    let mcp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer token-123")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
                        .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(mcp.status(), axum::http::StatusCode::OK);
    let body = mcp.into_body().collect().await.expect("body").to_bytes();
    let response: Value = serde_json::from_slice(&body).expect("json");
    assert!(
        response["result"]["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .any(|tool| tool["name"] == "fs.read")
    );

    let initialize = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer token-123")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                        .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    let session_header = initialize
        .headers()
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok())
        .expect("MCP session header")
        .to_string();
    assert!(
        !initialize
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .is_empty()
    );

    let notified = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer token-123")
                .header("content-type", "application/json")
                .header("mcp-session-id", &session_header)
                .body(axum::body::Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized",
                        "params": {}
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(notified.status(), axum::http::StatusCode::ACCEPTED);

    let added = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer token-123")
                .header("content-type", "application/json")
                .header("mcp-session-id", &session_header)
                .body(axum::body::Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "task.add", "arguments": {"title": "from mcp"}}
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    let added: Value =
        serde_json::from_slice(&added.into_body().collect().await.expect("body").to_bytes())
            .expect("json");
    assert_eq!(added["result"]["isError"], false);

    let listed = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", "Bearer token-123")
                .header("content-type", "application/json")
                .header("mcp-session-id", &session_header)
                .body(axum::body::Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "task.list", "arguments": {}}
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    let listed: Value =
        serde_json::from_slice(&listed.into_body().collect().await.expect("body").to_bytes())
            .expect("json");
    assert!(
        listed["result"]["content"][0]["text"]
            .as_str()
            .expect("text")
            .contains("from mcp")
    );
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_server_mode_answers_over_stdio() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::process::{ChildStdout, Command};

    let workspace = tempfile::tempdir().expect("workspace");
    let data = tempfile::tempdir().expect("data");
    let config_path = workspace.path().join("artex.toml");
    let toml = format!(
        r#"
        default_provider = "local"

        [harness]
        purpose = "general"
        workspace = {workspace:?}
        data_dir = {data_dir:?}

        [providers.local]
        kind = "openai"
        model = "local"
        base_url = "http://127.0.0.1:9/v1"
        require_api_key = false

        [policy]
        approval = "auto"
        allow_write = true
        allow_exec = true
        allow_network = true
        "#,
        workspace = workspace.path().to_string_lossy(),
        data_dir = data.path().to_string_lossy()
    );
    std::fs::write(&config_path, toml).expect("config");
    let mut child = Command::new(env!("CARGO_BIN_EXE_artex"))
        .arg("--config")
        .arg(&config_path)
        .arg("mcp-serve")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn");
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout: ChildStdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();

    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
        .await
        .expect("write");
    stdin.flush().await.expect("flush");
    reader.read_line(&mut line).await.expect("read");
    let response: Value = serde_json::from_str(line.trim()).expect("json");
    assert_eq!(response["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(response["result"]["serverInfo"]["name"], "artex-universal");

    line.clear();
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n")
        .await
        .expect("write");
    stdin.flush().await.expect("flush");
    reader.read_line(&mut line).await.expect("read");
    let response: Value = serde_json::from_str(line.trim()).expect("json");
    assert!(
        response["result"]["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .any(|tool| tool["name"] == "fs.read")
    );

    line.clear();
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"prompts/list\",\"params\":{}}\n")
        .await
        .expect("write");
    stdin.flush().await.expect("flush");
    reader.read_line(&mut line).await.expect("read");
    let response: Value = serde_json::from_str(line.trim()).expect("json");
    assert!(
        response["result"]["prompts"]
            .as_array()
            .expect("prompts")
            .iter()
            .any(|prompt| prompt["name"] == "research")
    );
    child.kill().await.expect("kill");
}
