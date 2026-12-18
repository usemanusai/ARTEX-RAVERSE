//! HTTP API.
//!
//! The API exposes sessions, turns (as server-sent events), the tool inventory,
//! the ledger, tasks, artifacts, approvals and the audit chain. Authentication is
//! a bearer token compared in constant time; request bodies are bounded; every
//! error uses one envelope with a stable code. Turns stream their progress so a
//! client sees tool activity and approval prompts while the work happens, not
//! after it.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::agent::{EventSink, Harness, HarnessEvent, TurnRequest};
use crate::domain::Purpose;
use crate::error::HarnessError;
use crate::policy::{ApprovalBroker, ApprovalMode, ApprovalOutcome, ApprovalRequest};
use crate::secret::Secret;
use crate::store::{ApprovalStatus, ClaimStatus};
use crate::telemetry;

/// Shared server state.
#[derive(Clone)]
pub struct AppState {
    harness: Arc<Harness>,
    token: Arc<Secret>,
    approvals: Arc<Mutex<HashMap<String, oneshot::Sender<ApprovalOutcome>>>>,
    cancellations: Arc<Mutex<HashMap<String, CancellationToken>>>,
    approval_timeout: Duration,
    cors_origins: Arc<Vec<String>>,
}

/// API error response.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: String,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        ApiError {
            status,
            code: code.into(),
            message: message.into(),
        }
    }

    fn internal(err: HarnessError) -> Self {
        let status = match &err {
            HarnessError::NotFound { .. } => StatusCode::NOT_FOUND,
            HarnessError::Unauthorized { .. } => StatusCode::UNAUTHORIZED,
            HarnessError::Invalid { .. } | HarnessError::ToolInput { .. } => {
                StatusCode::BAD_REQUEST
            }
            HarnessError::PolicyDenied { .. } => StatusCode::FORBIDDEN,
            HarnessError::Budget { .. } => StatusCode::TOO_MANY_REQUESTS,
            HarnessError::Cancelled { .. } => StatusCode::CONFLICT,
            HarnessError::Config { .. } => StatusCode::BAD_REQUEST,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError::new(status, err.code(), err.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({
                "error": {
                    "code": self.code,
                    "message": self.message,
                }
            })),
        )
            .into_response()
    }
}

impl From<HarnessError> for ApiError {
    fn from(err: HarnessError) -> Self {
        ApiError::internal(err)
    }
}

/// Resolve the API token from configuration, the environment, or a freshly
/// generated value.
///
/// A generated token is returned to the caller so the operator can be told how
/// to authenticate; configured tokens are never printed.
pub fn resolve_token(harness: &Harness) -> crate::error::Result<(Secret, bool)> {
    let config = harness.config();
    if let Some(token) = &config.server.api_token
        && !token.is_empty()
    {
        return Ok((token.clone(), false));
    }
    if let Some(variable) = &config.server.api_token_env
        && let Ok(value) = std::env::var(variable)
        && !value.trim().is_empty()
    {
        return Ok((Secret::new(value), false));
    }
    let generated = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    Ok((Secret::new(generated), true))
}

/// Build the router.
pub fn router(harness: Arc<Harness>, token: Secret) -> Router {
    let approval_timeout =
        Duration::from_secs(harness.config().server.approval_timeout_secs.max(1));
    let cors_origins = harness.config().server.cors_origins.clone();
    let request_limit = harness.config().server.request_limit_bytes;
    let state = AppState {
        harness,
        token: Arc::new(token),
        approvals: Arc::new(Mutex::new(HashMap::new())),
        cancellations: Arc::new(Mutex::new(HashMap::new())),
        approval_timeout,
        cors_origins: Arc::new(cors_origins),
    };
    let protected = Router::new()
        .route("/v1/meta", get(meta))
        .route("/v1/purposes", get(purposes))
        .route("/v1/tools", get(tools))
        .route("/v1/providers", get(providers))
        .route("/v1/metrics", get(metrics))
        .route("/v1/sessions", get(list_sessions).post(create_session))
        .route("/v1/sessions/{id}", get(get_session).patch(update_session))
        .route(
            "/v1/sessions/{id}/messages",
            get(list_messages).post(post_message),
        )
        .route("/v1/sessions/{id}/tasks", get(list_tasks))
        .route("/v1/sessions/{id}/claims", get(list_claims))
        .route("/v1/sessions/{id}/artifacts", get(list_artifacts))
        .route("/v1/sessions/{id}/receipts", get(list_receipts))
        .route("/v1/sessions/{id}/report", get(session_report))
        .route("/v1/sessions/{id}/cancel", post(cancel_turn))
        .route("/v1/approvals", get(list_approvals))
        .route("/v1/approvals/{id}", post(decide_approval))
        .route("/v1/audit", get(list_audit))
        .route("/mcp", post(mcp_rpc))
        .layer(middleware::from_fn_with_state(state.clone(), require_auth));

    Router::new()
        .route("/healthz", get(health))
        .route("/ui", get(ui_page))
        .route("/readyz", get(ready))
        .merge(protected)
        .layer(DefaultBodyLimit::max(request_limit.max(1024)))
        .layer(middleware::from_fn_with_state(state.clone(), cors))
        .with_state(state)
}

/// The embedded operator console.
async fn ui_page() -> Html<&'static str> {
    telemetry::record_server_request();
    Html(crate::ui::INDEX_HTML)
}

#[derive(Debug, Deserialize)]
struct ReportQuery {
    format: Option<String>,
}

/// Render one session as Markdown (default) or JSON.
async fn session_report(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<ReportQuery>,
) -> std::result::Result<Response, ApiError> {
    telemetry::record_server_request();
    let report = crate::report::build(
        state.harness.store(),
        &id,
        state.harness.audit_key().as_ref(),
    )?;
    let format = query.format.unwrap_or_else(|| "markdown".to_string());
    if format.eq_ignore_ascii_case("json") {
        return Ok(Json(report).into_response());
    }
    if !(format.eq_ignore_ascii_case("markdown") || format == "md") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_format",
            "format must be markdown or json",
        ));
    }
    Ok((
        [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
        crate::report::markdown(&report),
    )
        .into_response())
}

/// One JSON-RPC request against the MCP server surface.
async fn mcp_rpc(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(message): Json<Value>,
) -> std::result::Result<Response, ApiError> {
    telemetry::record_server_request();
    let supplied = headers
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let session_id = match supplied {
        Some(id) => {
            state.harness.store().get_session(&id)?;
            id
        }
        None => crate::mcp_server::bootstrap_session(&state.harness)?,
    };
    let response = crate::mcp_server::handle(&state.harness, &session_id, &message).await;
    let mut response = if response.is_null() {
        // `notifications/initialized` is accepted but expects no body.
        StatusCode::ACCEPTED.into_response()
    } else {
        Json(response).into_response()
    };
    if let Ok(value) = HeaderValue::from_str(&session_id) {
        response.headers_mut().insert("mcp-session-id", value);
    }
    Ok(response)
}

async fn health() -> Json<Value> {
    telemetry::record_server_request();
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "time": chrono::Utc::now(),
    }))
}

async fn ready(State(state): State<AppState>) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    let schema = state.harness.store().schema_version()?;
    let providers = state.harness.providers().describe();
    let ready = !providers.is_empty() && schema > 0;
    Ok(Json(json!({
        "ready": ready,
        "schema_version": schema,
        "providers": providers.len(),
        "tools": state.harness.tools().len(),
        "mcp_servers": state.harness.mcp().map(|m| m.clients().len()).unwrap_or(0),
    })))
}

async fn meta(State(state): State<AppState>) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    let config = state.harness.config();
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "purpose": config.purpose()?.id(),
        "workspace": state.harness.paths().workspace,
        "data_dir": state.harness.paths().data_dir,
        "policy": {
            "approval": config.policy.approval,
            "network": config.policy.network,
            "allow_write": config.policy.allow_write,
            "allow_exec": config.policy.allow_exec,
            "allow_private_networks": config.policy.allow_private_networks,
            "allowed_hosts": config.policy.allowed_hosts,
        },
        "providers": state.harness.providers().describe(),
        "mcp": match state.harness.mcp() {
            Some(mcp) => mcp.describe().await,
            None => Vec::new(),
        },
    })))
}

async fn purposes() -> Json<Value> {
    telemetry::record_server_request();
    let purposes: Vec<Value> = Purpose::ALL
        .iter()
        .map(|purpose| {
            let profile = purpose.profile();
            json!({
                "id": purpose.id(),
                "label": purpose.label(),
                "description": purpose.description(),
                "allow_fs_write": profile.allow_fs_write,
                "allow_exec": profile.allow_exec,
                "allow_network": profile.allow_network,
                "max_steps": profile.max_steps,
            })
        })
        .collect();
    Json(json!({"purposes": purposes}))
}

#[derive(Debug, Deserialize)]
struct ToolsQuery {
    purpose: Option<String>,
}

async fn tools(
    State(state): State<AppState>,
    Query(query): Query<ToolsQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    let purpose = match query.purpose {
        Some(value) => Purpose::parse(&value)?,
        None => state.harness.config().purpose()?,
    };
    Ok(Json(json!({
        "purpose": purpose.id(),
        "tools": state.harness.tools().inventory(purpose),
    })))
}

async fn providers(State(state): State<AppState>) -> Json<Value> {
    telemetry::record_server_request();
    Json(json!({"providers": state.harness.providers().describe()}))
}

async fn metrics() -> Json<Value> {
    telemetry::record_server_request();
    Json(json!({"metrics": telemetry::snapshot()}))
}

#[derive(Debug, Deserialize)]
struct CreateSessionBody {
    purpose: Option<String>,
    title: Option<String>,
}

async fn create_session(
    State(state): State<AppState>,
    Json(body): Json<CreateSessionBody>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    telemetry::record_server_request();
    let session = state.harness.create_session(
        body.purpose.as_deref(),
        body.title.as_deref().unwrap_or("session"),
    )?;
    Ok((StatusCode::CREATED, Json(json!({"session": session}))))
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    limit: Option<u32>,
}

async fn list_sessions(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    let sessions = state
        .harness
        .store()
        .list_sessions(query.limit.unwrap_or(50).clamp(1, 500))?;
    Ok(Json(json!({"sessions": sessions})))
}

async fn get_session(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    let session = state.harness.store().get_session(&id)?;
    let usage = state.harness.store().session_usage(&id)?;
    let tasks = state.harness.store().list_tasks(&id)?;
    Ok(Json(json!({
        "session": session,
        "usage": usage,
        "open_tasks": crate::agent::open_tasks(&tasks),
    })))
}

#[derive(Debug, Deserialize)]
struct UpdateSessionBody {
    title: Option<String>,
    status: Option<String>,
}

async fn update_session(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<UpdateSessionBody>,
) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    state.harness.store().get_session(&id)?;
    if let Some(title) = &body.title {
        let title = title.trim();
        if title.is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_argument",
                "`title` must not be empty",
            ));
        }
        state.harness.store().set_session_title(&id, title)?;
    }
    if let Some(status) = &body.status {
        let status = crate::store::SessionStatus::parse(&status.to_ascii_lowercase())
            .map_err(ApiError::internal)?;
        state.harness.store().set_session_status(&id, status)?;
    }
    state.harness.store().append_audit(
        state.harness.audit_key(),
        Some(&id),
        "operator",
        "session.update",
        "harness",
        &id,
        "allow",
        "session metadata changed through the API",
    )?;
    let session = state.harness.store().get_session(&id)?;
    Ok(Json(json!({"session": session})))
}

async fn list_messages(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    state.harness.store().get_session(&id)?;
    let messages = state.harness.store().messages(&id)?;
    Ok(Json(json!({"messages": messages})))
}

#[derive(Debug, Deserialize)]
struct PostMessageBody {
    input: String,
}

async fn post_message(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<PostMessageBody>,
) -> std::result::Result<
    Sse<impl futures::Stream<Item = std::result::Result<Event, std::convert::Infallible>>>,
    ApiError,
> {
    telemetry::record_server_request();
    if body.input.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            "`input` must not be empty",
        ));
    }
    let session = state.harness.store().get_session(&id)?;
    if session.status != crate::store::SessionStatus::Active {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "session_not_active",
            format!("session `{id}` is {:?}", session.status),
        ));
    }
    let cancel = CancellationToken::new();
    {
        let mut cancellations = state.cancellations.lock().await;
        if cancellations.contains_key(&id) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "turn_in_progress",
                format!("session `{id}` already has a running turn"),
            ));
        }
        cancellations.insert(id.clone(), cancel.clone());
    }

    let (event_tx, event_rx) = mpsc::unbounded_channel::<HarnessEvent>();
    let (approval_tx, approval_rx) = mpsc::unbounded_channel::<HarnessEvent>();
    let sink = EventSink::channel(event_tx.clone());
    let approval_sink = EventSink::channel(approval_tx);
    let broker: Arc<dyn ApprovalBroker> = Arc::new(ServerBroker {
        approvals: state.approvals.clone(),
        events: approval_sink,
        timeout: state.approval_timeout,
        store: state.harness.store().clone(),
    });
    let harness = state.harness.clone();
    let cancellations = state.cancellations.clone();
    let approvals = state.approvals.clone();
    let input = body.input;
    let turn_request = TurnRequest {
        session_id: id.clone(),
        input,
        cancel,
        broker,
        events: sink,
    };
    tokio::spawn(Box::pin(async move {
        drive_turn(harness, turn_request, cancellations, approvals).await;
    }));

    // Merge approval prompts into the same event stream.
    let stream = async_stream_merge(event_rx, approval_rx);
    let keepalive = KeepAlive::new()
        .interval(Duration::from_secs(
            state.harness.config().server.sse_keepalive_secs.max(1),
        ))
        .text("keepalive");
    Ok(Sse::new(stream).keep_alive(keepalive))
}

async fn drive_turn(
    harness: Arc<Harness>,
    request: TurnRequest,
    cancellations: Arc<Mutex<HashMap<String, CancellationToken>>>,
    approvals: Arc<Mutex<HashMap<String, oneshot::Sender<ApprovalOutcome>>>>,
) {
    let session_id = request.session_id.clone();
    let cancel = request.cancel.clone();
    let limit = Duration::from_secs(
        harness
            .config()
            .harness
            .max_wall_seconds
            .min(harness.config().server.turn_timeout_secs)
            .max(1),
    );
    let mut turn = tokio::spawn(harness.clone().run_turn(request));
    let notification = match tokio::time::timeout(limit, &mut turn).await {
        Ok(Ok(Ok(_))) => ("turn.completed", json!({"session_id": session_id})),
        Ok(Ok(Err(err))) => {
            tracing::warn!(session = session_id, error = %err, "turn failed");
            (
                "turn.failed",
                json!({"session_id": session_id, "error": err.to_string()}),
            )
        }
        Ok(Err(err)) => {
            tracing::warn!(session = session_id, error = %err, "turn task failed");
            (
                "turn.failed",
                json!({"session_id": session_id, "error": err.to_string()}),
            )
        }
        Err(_) => {
            tracing::warn!(
                session = session_id,
                "turn exceeded the server timeout of {}s; cancelling",
                limit.as_secs()
            );
            cancel.cancel();
            if tokio::time::timeout(Duration::from_secs(30), &mut turn)
                .await
                .is_err()
            {
                turn.abort();
            }
            (
                "turn.failed",
                json!({
                    "session_id": session_id,
                    "error": format!("turn exceeded {}s", limit.as_secs()),
                }),
            )
        }
    };
    // Release the active-turn slot before best-effort delivery: a slow hook
    // must not make a finished session answer `turn_in_progress`.
    cancellations.lock().await.remove(&session_id);
    approvals
        .lock()
        .await
        .retain(|_, sender| !sender.is_closed());
    harness.notify(notification.0, notification.1).await;
}

/// Merge the turn event stream with approval prompts.
fn async_stream_merge(
    turn: mpsc::UnboundedReceiver<HarnessEvent>,
    approvals: mpsc::UnboundedReceiver<HarnessEvent>,
) -> impl futures::Stream<Item = std::result::Result<Event, std::convert::Infallible>> {
    let turn_stream = futures::stream::unfold(turn, |mut receiver| async move {
        receiver.recv().await.map(|event| (Ok(event), receiver))
    });
    let approval_stream = futures::stream::unfold(approvals, |mut receiver| async move {
        receiver.recv().await.map(|event| (Ok(event), receiver))
    });
    futures::stream::select_all([turn_stream.boxed(), approval_stream.boxed()]).map(
        |result: std::result::Result<HarnessEvent, std::convert::Infallible>| {
            let event = match result {
                Ok(event) => event,
                Err(_) => unreachable!("infallible stream"),
            };
            let (name, payload) = event_parts(&event);
            Ok(Event::default().event(name).data(payload))
        },
    )
}

fn event_parts(event: &HarnessEvent) -> (&'static str, String) {
    let name = match event {
        HarnessEvent::TurnStarted { .. } => "turn_started",
        HarnessEvent::TextDelta { .. } => "text_delta",
        HarnessEvent::ThinkingDelta { .. } => "thinking_delta",
        HarnessEvent::ToolStarted { .. } => "tool_started",
        HarnessEvent::ToolFinished { .. } => "tool_finished",
        HarnessEvent::ApprovalRequested { .. } => "approval_requested",
        HarnessEvent::Usage { .. } => "usage",
        HarnessEvent::Compaction { .. } => "compaction",
        HarnessEvent::TurnCompleted { .. } => "turn_completed",
        HarnessEvent::Error { .. } => "error",
    };
    (
        name,
        serde_json::to_string(event).unwrap_or_else(|_| "{}".to_string()),
    )
}

async fn list_tasks(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    Ok(Json(
        json!({"tasks": state.harness.store().list_tasks(&id)?}),
    ))
}

#[derive(Debug, Deserialize)]
struct ClaimsQuery {
    query: Option<String>,
    kind: Option<String>,
    status: Option<String>,
    limit: Option<u32>,
}

async fn list_claims(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<ClaimsQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    let kind = query
        .kind
        .as_deref()
        .map(|value| crate::store::ClaimKind::parse(&value.to_ascii_lowercase()))
        .transpose()?;
    let status = query
        .status
        .as_deref()
        .map(|value| ClaimStatus::parse(&value.to_ascii_lowercase()))
        .transpose()?;
    let claims = state.harness.store().query_claims(
        &id,
        query.query.as_deref(),
        kind,
        status,
        query.limit.unwrap_or(100).clamp(1, 500),
    )?;
    let mut rendered = Vec::with_capacity(claims.len());
    for claim in claims {
        let evidence = state.harness.store().evidence_for_claim(&claim.id)?;
        rendered.push(json!({"claim": claim, "evidence": evidence}));
    }
    Ok(Json(json!({"claims": rendered})))
}

async fn list_artifacts(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    Ok(Json(
        json!({"artifacts": state.harness.store().artifacts(&id)?}),
    ))
}

async fn list_receipts(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    Ok(Json(
        json!({"receipts": state.harness.store().tool_invocations(&id, 1000)?}),
    ))
}

async fn cancel_turn(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    let cancellations = state.cancellations.lock().await;
    match cancellations.get(&id) {
        Some(token) => {
            token.cancel();
            Ok(Json(json!({"cancelled": true, "session": id})))
        }
        None => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no_active_turn",
            format!("session `{id}` has no running turn"),
        )),
    }
}

#[derive(Debug, Deserialize)]
struct ApprovalQuery {
    status: Option<String>,
    limit: Option<u32>,
}

async fn list_approvals(
    State(state): State<AppState>,
    Query(query): Query<ApprovalQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    let status = query
        .status
        .as_deref()
        .map(|value| ApprovalStatus::parse(&value.to_ascii_lowercase()))
        .transpose()?;
    let approvals = state
        .harness
        .store()
        .approvals(status, query.limit.unwrap_or(50).clamp(1, 200))?;
    Ok(Json(json!({"approvals": approvals})))
}

#[derive(Debug, Deserialize)]
struct DecideBody {
    decision: String,
    reason: Option<String>,
}

async fn decide_approval(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<DecideBody>,
) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    let decision = body.decision.to_ascii_lowercase();
    let (status, outcome) = match decision.as_str() {
        "approved" | "approve" | "allow" => (ApprovalStatus::Approved, ApprovalOutcome::Approved),
        "denied" | "deny" | "reject" => (
            ApprovalStatus::Denied,
            ApprovalOutcome::Denied {
                reason: body
                    .reason
                    .clone()
                    .unwrap_or_else(|| "operator denied".to_string()),
            },
        ),
        other => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_argument",
                format!("`decision` must be approved or denied, got `{other}`"),
            ));
        }
    };
    let reason = body.reason.unwrap_or_default();
    let record = state
        .harness
        .store()
        .decide_approval(&id, status, &reason)?;
    {
        let mut approvals = state.approvals.lock().await;
        if let Some(sender) = approvals.remove(&id) {
            let _ = sender.send(outcome);
        }
    }
    state
        .harness
        .store()
        .append_audit(
            state.harness.audit_key(),
            Some(&record.session_id),
            "operator",
            "approval.decide",
            "approval",
            &id,
            if status == ApprovalStatus::Approved {
                "allow"
            } else {
                "deny"
            },
            &reason,
        )
        .ok();
    Ok(Json(json!({"approval": record})))
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    session_id: Option<String>,
    limit: Option<u32>,
    verify: Option<bool>,
}

async fn list_audit(
    State(state): State<AppState>,
    Query(query): Query<AuditQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    telemetry::record_server_request();
    let entries = state.harness.store().audit_entries(
        query.session_id.as_deref(),
        query.limit.unwrap_or(500).clamp(1, 5000),
    )?;
    let verification = if query.verify.unwrap_or(false) {
        let key_path = &state.harness.paths().audit_key;
        let key = crate::audit::AuditKey::load_or_create(key_path)?;
        Some(state.harness.store().verify_audit(&key)?)
    } else {
        None
    };
    Ok(Json(
        json!({"entries": entries, "verification": verification}),
    ))
}

/// Approval broker that surfaces prompts over the turn's event stream and waits
/// for the operator through `POST /v1/approvals/{id}`.
struct ServerBroker {
    approvals: Arc<Mutex<HashMap<String, oneshot::Sender<ApprovalOutcome>>>>,
    events: EventSink,
    timeout: Duration,
    store: crate::store::Store,
}

#[async_trait]
impl ApprovalBroker for ServerBroker {
    async fn request(&self, request: ApprovalRequest) -> crate::error::Result<ApprovalOutcome> {
        let (sender, receiver) = oneshot::channel();
        self.approvals
            .lock()
            .await
            .insert(request.id.clone(), sender);
        self.events.emit(HarnessEvent::ApprovalRequested {
            id: request.id.clone(),
            tool: request.tool.clone(),
            capability: request.capability.clone(),
            resource: request.resource.clone(),
            reason: request.reason.clone(),
        });
        // A decision may arrive through the HTTP endpoint (oneshot) or be
        // recorded by another process such as `artex approvals decide` (SQLite).
        // Waiting only on the channel would leave the tool blocked although the
        // durable approval already says approved.
        let id = request.id.clone();
        let store = self.store.clone();
        let durable = async move {
            loop {
                if let Ok(record) = store.get_approval(&id) {
                    match record.status {
                        crate::store::ApprovalStatus::Approved => {
                            return ApprovalOutcome::Approved;
                        }
                        crate::store::ApprovalStatus::Denied
                        | crate::store::ApprovalStatus::Expired => {
                            return ApprovalOutcome::Denied {
                                reason: if record.decided_reason.is_empty() {
                                    format!("approval {}", record.status.as_str())
                                } else {
                                    record.decided_reason
                                },
                            };
                        }
                        crate::store::ApprovalStatus::Pending => {}
                    }
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        };
        let outcome = tokio::time::timeout(self.timeout, async {
            tokio::select! {
                result = receiver => match result {
                    Ok(outcome) => outcome,
                    Err(_) => ApprovalOutcome::Denied {
                        reason: "approval channel closed before a decision".to_string(),
                    },
                },
                outcome = durable => outcome,
            }
        })
        .await;
        self.approvals.lock().await.remove(&request.id);
        Ok(match outcome {
            Ok(outcome) => outcome,
            Err(_) => ApprovalOutcome::Denied {
                reason: format!("no decision within {} seconds", self.timeout.as_secs()),
            },
        })
    }
}

async fn require_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let supplied = extract_token(&headers);
    match supplied {
        Some(token) if constant_time_eq(token.as_bytes(), state.token.expose().as_bytes()) => {
            next.run(request).await
        }
        Some(_) => ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "the bearer token is not valid",
        )
        .into_response(),
        None => ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "send `Authorization: Bearer <token>`",
        )
        .into_response(),
    }
}

fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(value) = headers.get(header::AUTHORIZATION)
        && let Ok(text) = value.to_str()
    {
        if let Some(rest) = text.strip_prefix("Bearer ") {
            return Some(rest.trim().to_string());
        }
        if let Some(rest) = text.strip_prefix("bearer ") {
            return Some(rest.trim().to_string());
        }
    }
    headers
        .get("x-api-token")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_string())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

async fn cors(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_string());
    let allowed = origin
        .as_ref()
        .map(|origin| {
            state
                .cors_origins
                .iter()
                .any(|allowed| allowed == "*" || allowed == origin)
        })
        .unwrap_or(false);
    if request.method() == axum::http::Method::OPTIONS && allowed {
        let mut response = StatusCode::NO_CONTENT.into_response();
        apply_cors(&mut response, origin.as_deref());
        return response;
    }
    let mut response = next.run(request).await;
    if allowed {
        apply_cors(&mut response, origin.as_deref());
    }
    response
}

fn apply_cors(response: &mut Response, origin: Option<&str>) {
    let headers = response.headers_mut();
    if let Some(origin) = origin
        && let Ok(value) = HeaderValue::from_str(origin)
    {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PATCH, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("authorization, content-type, x-api-token"),
    );
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("600"),
    );
}

/// Serve the API until the process receives Ctrl+C.
pub async fn serve(
    config: crate::config::Config,
    bind_override: Option<String>,
) -> crate::error::Result<()> {
    let harness = Harness::build(config).await?;
    let (token, generated) = resolve_token(&harness)?;
    let bind = bind_override.unwrap_or_else(|| harness.config().server.bind.clone());
    if harness.config().policy.approval == ApprovalMode::Auto {
        tracing::warn!(
            "approval mode is `auto`: gated actions will run without an operator decision"
        );
    }
    let app = router(harness.clone(), token.clone());
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|err| HarnessError::io(format!("binding {bind}"), err))?;
    let address = listener
        .local_addr()
        .map_err(|err| HarnessError::io("reading bound address", err))?;
    println!("artex-universal listening on http://{address}");
    println!("  workspace: {}", harness.paths().workspace.display());
    println!("  data dir:  {}", harness.paths().data_dir.display());
    println!("  tools:     {}", harness.tools().len());
    if generated {
        println!("  api token: {}", token.expose());
        println!(
            "  (generated for this run; set server.api_token_env or ARTEX_API_TOKEN to pin it)"
        );
    }
    let shutdown = {
        let harness = harness.clone();
        async move {
            let _ = tokio::signal::ctrl_c().await;
            println!("\nshutting down");
            harness.shutdown().await;
        }
    };
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|err| HarnessError::io("server loop", err))?;
    Ok(())
}

/// Serialize an API value for CLI output.
pub fn render(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string())
}

/// Task status names used by clients.
pub fn task_status_names() -> Vec<&'static str> {
    vec!["pending", "in_progress", "done", "blocked", "cancelled"]
}

/// Ensure a serialized body does not exceed a configured limit.
pub fn body_within_limit(value: &Value, limit: usize) -> bool {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len() <= limit)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TaskStatus;

    #[test]
    fn token_extraction_supports_both_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer abc123"),
        );
        assert_eq!(extract_token(&headers).as_deref(), Some("abc123"));

        let mut headers = HeaderMap::new();
        headers.insert("x-api-token", HeaderValue::from_static("xyz"));
        assert_eq!(extract_token(&headers).as_deref(), Some("xyz"));
    }

    #[test]
    fn constant_time_comparison_matches_semantics() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn error_status_mapping_is_specific() {
        let not_found = ApiError::internal(HarnessError::NotFound {
            entity: "session".to_string(),
            id: "x".to_string(),
        });
        assert_eq!(not_found.status, StatusCode::NOT_FOUND);
        let denied = ApiError::internal(HarnessError::PolicyDenied {
            capability: "fs.write".to_string(),
            resource: "x".to_string(),
            reason: "outside".to_string(),
        });
        assert_eq!(denied.status, StatusCode::FORBIDDEN);
        let invalid = ApiError::internal(HarnessError::invalid("x", "bad"));
        assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn event_names_are_stable() {
        let event = HarnessEvent::TextDelta {
            text: "hi".to_string(),
        };
        let (name, payload) = event_parts(&event);
        assert_eq!(name, "text_delta");
        assert!(payload.contains("\"text\":\"hi\""));
    }

    #[test]
    fn body_limits_are_enforced() {
        let value = json!({"a": "x".repeat(100)});
        assert!(body_within_limit(&value, 200));
        assert!(!body_within_limit(&value, 10));
    }

    #[test]
    fn task_status_names_are_complete() {
        assert_eq!(task_status_names().len(), 5);
        assert!(TaskStatus::parse("in_progress").is_ok());
    }
}
