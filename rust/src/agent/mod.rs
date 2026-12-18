//! The harness: session lifecycle, the agent loop, streaming, tool execution,
//! compaction and accounting.
//!
//! One turn is: persist the user request, then repeatedly ask the model for a
//! completion, execute every tool call it requests, persist the results, and
//! continue until the model stops calling tools or a budget is exhausted. All
//! state that matters — messages, receipts, claims, approvals, artifacts, audit
//! records — is durable before the next provider request is made, so a crash
//! resumes from a consistent transcript rather than a half-written turn.

pub mod compaction;
pub mod prompt;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

use crate::audit::AuditKey;
use crate::config::{Config, ResolvedPaths};
use crate::domain::Purpose;
use crate::error::{HarnessError, Result};
use crate::mcp::McpManager;
use crate::model::{ContentBlock, FinishReason, Message, Usage, estimate_text_tokens};
use crate::policy::{ApprovalBroker, ApprovalMode, AutoBroker, DenyBroker, PolicyEngine};
use crate::provider::{
    CompletionRequest, Provider, ProviderEvent, ProviderRegistry, StreamSink, ToolChoice,
};
use crate::redact::Redactor;
use crate::store::{Session, Store, TaskStatus};
use crate::telemetry;
use crate::tools::{ToolContext, ToolLimits, ToolOutcome, ToolRegistry};

/// Event streamed to a CLI or an HTTP client while a turn runs.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HarnessEvent {
    /// A turn started.
    TurnStarted {
        session_id: String,
        purpose: String,
        turn: String,
    },
    /// Visible assistant text.
    TextDelta { text: String },
    /// Assistant reasoning text.
    ThinkingDelta { text: String },
    /// A tool call started.
    ToolStarted {
        call_id: String,
        tool: String,
        input: Value,
    },
    /// A tool call finished.
    ToolFinished {
        call_id: String,
        tool: String,
        is_error: bool,
        duration_ms: u64,
        summary: String,
    },
    /// An operator decision is needed.
    ApprovalRequested {
        id: String,
        tool: String,
        capability: String,
        resource: String,
        reason: String,
    },
    /// Provider usage for the current step.
    Usage { usage: Usage },
    /// History was compacted.
    Compaction {
        before_tokens: u64,
        after_tokens: u64,
        summarized_messages: usize,
    },
    /// The turn completed successfully.
    TurnCompleted {
        text: String,
        steps: u32,
        tool_calls: u64,
        usage: Usage,
    },
    /// The turn failed.
    Error { code: String, message: String },
}

/// Fan-out point for turn events. A sink without a receiver is valid and
/// discards events, which is what non-interactive runs use.
#[derive(Clone, Default)]
pub struct EventSink {
    sender: Option<mpsc::UnboundedSender<HarnessEvent>>,
}

impl EventSink {
    /// A sink that drops every event.
    pub fn none() -> Self {
        EventSink { sender: None }
    }

    /// A sink forwarding to a channel.
    pub fn channel(sender: mpsc::UnboundedSender<HarnessEvent>) -> Self {
        EventSink {
            sender: Some(sender),
        }
    }

    /// Publish one event.
    pub fn emit(&self, event: HarnessEvent) {
        if let Some(sender) = &self.sender {
            let _ = sender.send(event);
        }
    }
}

/// Inputs for one turn.
pub struct TurnRequest {
    pub session_id: String,
    pub input: String,
    pub cancel: CancellationToken,
    pub broker: Arc<dyn ApprovalBroker>,
    pub events: EventSink,
}

/// Outcome of one completed turn.
#[derive(Debug, Clone, Serialize)]
pub struct TurnReport {
    pub session_id: String,
    pub text: String,
    pub steps: u32,
    pub tool_calls: u64,
    pub usage: Usage,
    pub finish_reason: FinishReason,
    pub compactions: usize,
}

/// The assembled harness.
pub struct Harness {
    config: Arc<Config>,
    paths: ResolvedPaths,
    providers: ProviderRegistry,
    tools: ToolRegistry,
    store: Store,
    policy: Arc<PolicyEngine>,
    audit_key: Arc<AuditKey>,
    http: reqwest::Client,
    redactor: Arc<Redactor>,
    mcp: Option<Arc<McpManager>>,
    skills: Arc<crate::skills::SkillLibrary>,
    notifier: Option<Arc<crate::notify::Notifier>>,
    otlp: Option<Arc<crate::otlp::OtlpExporter>>,
    session_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

/// Whether a harness build must have working model providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderMode {
    /// Fail the build when a provider is missing or its key cannot be resolved.
    Required,
    /// Skip unusable providers; the harness can still serve tools, sessions and
    /// diagnostics.
    BestEffort,
}

impl Harness {
    /// Build every subsystem from validated configuration.
    pub async fn build(config: Config) -> Result<Arc<Self>> {
        Self::build_with(config, ProviderMode::Required).await
    }

    /// Build with explicit provider requirements.
    pub async fn build_with(config: Config, mode: ProviderMode) -> Result<Arc<Self>> {
        telemetry::init(&config)?;
        let paths = config.resolve_paths()?;
        let purpose = config.purpose()?;
        let redactor = Arc::new(Redactor::new(&config.policy.redact_patterns)?);
        let policy = Arc::new(PolicyEngine::new(
            config.policy.clone(),
            paths.workspace.clone(),
            purpose,
            redactor.clone(),
        )?);
        let store = Store::open(&paths.database)?;
        let audit_key = Arc::new(AuditKey::load_or_create(&paths.audit_key)?);
        let http = crate::provider::build_http_client(Duration::from_secs(300))?;
        let providers = match ProviderRegistry::from_config(&config, http.clone(), redactor.clone())
        {
            Ok(providers) => providers,
            Err(err) if mode == ProviderMode::BestEffort => {
                tracing::warn!(error = %err, "provider configuration is unusable");
                ProviderRegistry::empty()
            }
            Err(err) => return Err(err),
        };
        let skills = Arc::new(crate::skills::SkillLibrary::load(
            &config.skills_dir(&paths),
            config.skills.max_bundle_bytes,
        )?);
        let notifier =
            crate::notify::Notifier::from_config(&config.notify, http.clone(), redactor.clone())?
                .map(Arc::new);
        let otlp = crate::otlp::start(
            config.telemetry.otlp_endpoint.clone(),
            config.telemetry.otlp_service_name.clone(),
            config.telemetry.otlp_timeout_secs,
            http.clone(),
        );
        let mut tools = crate::tools::builtin_with_skills(http.clone(), skills.clone())?;
        let mcp = if config.mcp.servers.is_empty() {
            None
        } else {
            let manager = McpManager::connect_all(&config.mcp, &policy, &http, &redactor).await?;
            for tool in manager.tools() {
                tools.register(tool)?;
            }
            Some(Arc::new(manager))
        };
        Ok(Arc::new(Harness {
            config: Arc::new(config),
            paths,
            providers,
            tools,
            store,
            policy,
            audit_key,
            http,
            redactor,
            mcp,
            skills,
            notifier,
            otlp,
            session_locks: Mutex::new(HashMap::new()),
        }))
    }

    /// Effective configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Resolved filesystem layout.
    pub fn paths(&self) -> &ResolvedPaths {
        &self.paths
    }

    /// Durable store handle.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Policy engine.
    pub fn policy(&self) -> &Arc<PolicyEngine> {
        &self.policy
    }

    /// Registered tools.
    pub fn tools(&self) -> &ToolRegistry {
        &self.tools
    }

    /// Configured providers.
    pub fn providers(&self) -> &ProviderRegistry {
        &self.providers
    }

    /// Shared redactor.
    pub fn redactor(&self) -> &Arc<Redactor> {
        &self.redactor
    }

    /// Key protecting the audit chain.
    pub fn audit_key(&self) -> &Arc<AuditKey> {
        &self.audit_key
    }

    /// Shared HTTP client (no redirects, bounded pool).
    pub fn http_client(&self) -> &reqwest::Client {
        &self.http
    }

    /// Configured OTLP exporter.
    pub fn otlp(&self) -> Option<&Arc<crate::otlp::OtlpExporter>> {
        self.otlp.as_ref()
    }

    /// Configured webhook notifier.
    pub fn notifier(&self) -> Option<&Arc<crate::notify::Notifier>> {
        self.notifier.as_ref()
    }

    /// Deliver one notification event if a webhook is configured.
    pub async fn notify(&self, event: &str, payload: Value) {
        if let Some(notifier) = &self.notifier {
            notifier.send(event, payload).await;
        }
    }

    /// Indexed skill bundles.
    pub fn skills(&self) -> &Arc<crate::skills::SkillLibrary> {
        &self.skills
    }

    /// Connected MCP servers, when configured.
    pub fn mcp(&self) -> Option<&Arc<McpManager>> {
        self.mcp.as_ref()
    }

    /// Tool inventory for the configured purpose.
    pub fn tool_inventory(&self) -> Result<Vec<Value>> {
        Ok(self.tools.inventory(self.config.purpose()?))
    }

    /// Provider-facing tool definitions for one purpose.
    pub fn tool_definitions(&self, purpose: Purpose) -> Vec<crate::provider::ToolDefinition> {
        self.tools.definitions(purpose)
    }

    /// Invoke one tool outside a turn, with the same policy and receipts.
    ///
    /// This is the path an MCP server mode uses: the session supplies the
    /// purpose, and approvals cannot prompt in a non-interactive transport, so
    /// `ask` resolves to denial rather than silently running the action.
    pub async fn invoke_tool(
        &self,
        session_id: &str,
        name: &str,
        input: Value,
    ) -> Result<ToolOutcome> {
        let session = self.store.get_session(session_id)?;
        let purpose = Purpose::parse(&session.purpose)?;
        let policy = if purpose == self.policy.purpose() {
            self.policy.clone()
        } else {
            Arc::new(PolicyEngine::new(
                self.config.policy.clone(),
                self.paths.workspace.clone(),
                purpose,
                self.redactor.clone(),
            )?)
        };
        let broker: Arc<dyn ApprovalBroker> = match policy.config().approval {
            ApprovalMode::Auto => Arc::new(AutoBroker),
            _ => Arc::new(DenyBroker),
        };
        let context = ToolContext {
            session_id: session_id.to_string(),
            turn: 0,
            policy: policy.clone(),
            store: self.store.clone(),
            audit_key: self.audit_key.clone(),
            broker,
            http: self.http.clone(),
            data_dir: self.paths.data_dir.clone(),
            artifacts_dir: self.paths.artifacts.clone(),
            redactor: self.redactor.clone(),
            cancel: CancellationToken::new(),
            limits: ToolLimits::from_policy(&policy),
            notifier: self.notifier.clone(),
        };
        self.tools.invoke(&context, name, input).await
    }

    /// Create a session with the configured purpose unless overridden.
    pub fn create_session(&self, purpose: Option<&str>, title: &str) -> Result<Session> {
        let purpose = match purpose {
            Some(value) => Purpose::parse(value)?,
            None => self.config.purpose()?,
        };
        let model = self.config.effective_model().unwrap_or_default();
        let provider = self.config.default_provider_name().unwrap_or_default();
        let metadata = json!({
            "model": model,
            "provider": provider,
            "host": hostname(),
        });
        self.store.create_session(
            purpose.id(),
            if title.trim().is_empty() {
                "session"
            } else {
                title.trim()
            },
            &self.paths.workspace.to_string_lossy(),
            metadata,
        )
    }

    /// Resolve a session's purpose and provider.
    fn session_context(&self, session: &Session) -> Result<(Purpose, Arc<dyn Provider>)> {
        let purpose = Purpose::parse(&session.purpose)?;
        let provider_name = session
            .metadata
            .get("provider")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty());
        let provider = self.providers.resolve(provider_name)?;
        Ok((purpose, provider))
    }

    /// Run one turn to completion.
    ///
    /// Takes `Arc<Self>` by value so the turn future owns the harness and can be
    /// moved onto a runtime task without borrowing the caller's handle.
    pub async fn run_turn(self: Arc<Self>, request: TurnRequest) -> Result<TurnReport> {
        let TurnRequest {
            session_id,
            input,
            cancel,
            broker,
            events,
        } = request;
        if input.trim().is_empty() {
            return Err(HarnessError::invalid(
                "input",
                "turn input must not be empty",
            ));
        }
        let session = self.store.get_session(&session_id)?;
        let (purpose, provider) = self.session_context(&session)?;
        let mut span_guard = TurnSpanGuard::new(
            self.otlp.clone(),
            purpose.id().to_string(),
            session_id.clone(),
        );
        // The policy engine carries the purpose because purpose profiles gate
        // capabilities. A session may select a purpose other than the process
        // default, so the engine is rebuilt for that purpose rather than
        // silently applying the wrong posture.
        let policy = if purpose == self.policy.purpose() {
            self.policy.clone()
        } else {
            Arc::new(PolicyEngine::new(
                self.config.policy.clone(),
                self.paths.workspace.clone(),
                purpose,
                self.redactor.clone(),
            )?)
        };
        let lock = {
            let mut locks = self.session_locks.lock().await;
            locks
                .entry(session_id.clone())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _guard = lock.lock().await;

        telemetry::record_turn_started();
        events.emit(HarnessEvent::TurnStarted {
            session_id: session_id.clone(),
            purpose: purpose.id().to_string(),
            turn: uuid::Uuid::now_v7().to_string(),
        });
        self.store.append_audit(
            &self.audit_key,
            Some(&session_id),
            "operator",
            "turn.start",
            "harness",
            purpose.id(),
            "allow",
            &format!("{} characters of input", input.chars().count()),
        )?;
        if session.title == "session" {
            let title: String = input.trim().chars().take(80).collect();
            let _ = self.store.set_session_title(&session_id, &title);
        }

        let user_message = Message::user(input.clone());
        let mut history: Vec<Message> = self
            .store
            .messages(&session_id)?
            .into_iter()
            .map(|stored| stored.message)
            .collect();
        for (call_id, tool_name) in pending_tool_calls(&history) {
            let message = Message::tool_result(
                call_id.clone(),
                format!(
                    "interrupted: the `{}` call started but no result was recorded, so its effect is unknown. Do not assume it succeeded; verify the target before relying on it.",
                    tool_name
                ),
                true,
            );
            self.store
                .append_message(&session_id, &message, Usage::default())?;
            history.push(message);
            self.store.append_audit(
                &self.audit_key,
                Some(&session_id),
                "harness",
                "turn.reconcile",
                "harness",
                &call_id,
                "allow",
                "reconciled a tool call left without a result",
            )?;
        }
        self.store
            .append_message(&session_id, &user_message, Usage::default())?;
        history.push(user_message);

        let max_steps = self
            .config
            .harness
            .max_steps
            .unwrap_or_else(|| purpose.profile().max_steps);
        let deadline = Instant::now() + Duration::from_secs(self.config.harness.max_wall_seconds);
        let mut total_usage = Usage::default();
        let mut tool_calls: u64 = 0;
        let mut compactions = 0usize;
        let mut final_text = String::new();
        #[allow(unused_assignments)]
        let mut finish_reason: Option<FinishReason> = None;
        let mut force_compaction = false;
        let mut steps: u32 = 0;

        loop {
            if cancel.is_cancelled() {
                let message = "turn cancelled".to_string();
                events.emit(HarnessEvent::Error {
                    code: "cancelled".to_string(),
                    message: message.clone(),
                });
                telemetry::record_turn_failed();
                return Err(HarnessError::Cancelled { reason: message });
            }
            if steps >= max_steps {
                let message = format!("step budget of {max_steps} exhausted");
                self.turn_failed(&session_id, &events, "budget_exhausted", &message)?;
                return Err(HarnessError::Budget { budget: message });
            }
            if Instant::now() >= deadline {
                let message = format!(
                    "wall-clock budget of {}s exhausted",
                    self.config.harness.max_wall_seconds
                );
                self.turn_failed(&session_id, &events, "budget_exhausted", &message)?;
                return Err(HarnessError::Budget { budget: message });
            }
            if total_usage.total() > self.config.harness.max_tokens_per_turn {
                let message = format!(
                    "token budget exhausted: {} of {} tokens used",
                    total_usage.total(),
                    self.config.harness.max_tokens_per_turn
                );
                self.turn_failed(&session_id, &events, "budget_exhausted", &message)?;
                return Err(HarnessError::Budget { budget: message });
            }
            if tool_calls >= self.config.harness.max_tool_calls as u64 {
                let message = format!(
                    "tool-call budget of {} exhausted",
                    self.config.harness.max_tool_calls
                );
                self.turn_failed(&session_id, &events, "budget_exhausted", &message)?;
                return Err(HarnessError::Budget { budget: message });
            }

            let definitions = self.tools.definitions(purpose);
            let plan = self.store.list_tasks(&session_id)?;
            let claims = self.store.query_claims(&session_id, None, None, None, 50)?;
            let system = prompt::build(&prompt::PromptInputs {
                purpose,
                workspace: &self.paths.workspace.to_string_lossy(),
                data_dir: &self.paths.data_dir.to_string_lossy(),
                policy_summary: &policy.summary(),
                tools: &definitions,
                plan: &plan,
                claims: &claims,
                extra_instructions: &self.config.harness.system_prompt_extra,
                skills: &self.skills.summaries(),
                session_id: &session_id,
            });

            let tokens = compaction::estimate_tokens(&system, &history);
            if force_compaction
                || compaction::should_compact(
                    &self.config.compaction,
                    tokens,
                    provider.context_window(),
                    provider.max_output_tokens(),
                )
            {
                let previous = history.clone();
                let outcome = await_with_deadline(
                    compaction::compact(
                        &self.config.compaction,
                        Some(provider.clone()),
                        &history,
                        provider.context_window(),
                        provider.max_output_tokens(),
                        cancel.clone(),
                    ),
                    deadline,
                    &cancel,
                    "compacting the transcript",
                )
                .await??;
                if outcome.digest.is_some() {
                    history = outcome.messages.clone();
                    compactions += 1;
                    telemetry::record_compaction();
                    events.emit(HarnessEvent::Compaction {
                        before_tokens: outcome.tokens_before,
                        after_tokens: outcome.tokens_after,
                        summarized_messages: outcome.summarized_messages,
                    });
                    self.store.append_audit(
                        &self.audit_key,
                        Some(&session_id),
                        "harness",
                        "context.compact",
                        "harness",
                        "transcript",
                        "allow",
                        &format!(
                            "{} messages folded; {} -> {} estimated tokens",
                            outcome.summarized_messages,
                            outcome.tokens_before,
                            outcome.tokens_after
                        ),
                    )?;
                    force_compaction = false;
                } else {
                    history = previous;
                    if force_compaction {
                        let message = "context window exceeded and history could not be compacted"
                            .to_string();
                        self.turn_failed(&session_id, &events, "context_overflow", &message)?;
                        return Err(HarnessError::Budget { budget: message });
                    }
                }
            }

            let available = provider
                .context_window()
                .saturating_sub(compaction::estimate_tokens(&system, &history) as u32);
            let max_output = provider
                .max_output_tokens()
                .min(available.saturating_sub(256))
                .max(256);
            let temperature = self
                .config
                .harness
                .temperature
                .or_else(|| {
                    self.config
                        .providers
                        .get(provider.name())
                        .and_then(|config| config.temperature)
                })
                .unwrap_or_else(|| purpose.profile().temperature);
            let completion_request = CompletionRequest {
                model: self
                    .config
                    .harness
                    .model
                    .clone()
                    .filter(|model| !model.trim().is_empty())
                    .unwrap_or_else(|| provider.model().to_string()),
                system: system.clone(),
                messages: history.clone(),
                tools: definitions.clone(),
                max_output_tokens: max_output,
                temperature: Some(temperature),
                stop: Vec::new(),
                tool_choice: ToolChoice::Auto,
                stream: provider.supports_streaming() && self.config.harness.stream,
            };

            let (provider_tx, mut provider_rx) = mpsc::unbounded_channel::<ProviderEvent>();
            let forward_events = events.clone();
            let forward = tokio::spawn(async move {
                while let Some(event) = provider_rx.recv().await {
                    match event {
                        ProviderEvent::Text(text) => {
                            forward_events.emit(HarnessEvent::TextDelta { text });
                        }
                        ProviderEvent::Thinking(text) => {
                            forward_events.emit(HarnessEvent::ThinkingDelta { text });
                        }
                        ProviderEvent::Usage(usage) => {
                            forward_events.emit(HarnessEvent::Usage { usage });
                        }
                        ProviderEvent::ToolCallStarted { .. }
                        | ProviderEvent::ToolCallDelta { .. } => {}
                    }
                }
            });
            let response = await_with_deadline(
                provider.complete(
                    completion_request,
                    cancel.clone(),
                    StreamSink::channel(provider_tx),
                ),
                deadline,
                &cancel,
                "waiting for a provider completion",
            )
            .await?;
            let _ = forward.await;

            let response = match response {
                Ok(response) => response,
                Err(err) => {
                    if is_context_overflow(&err) && !force_compaction {
                        tracing::warn!("provider reported context overflow; forcing compaction");
                        force_compaction = true;
                        steps += 1;
                        continue;
                    }
                    self.turn_failed(&session_id, &events, err.code(), &err.to_string())?;
                    return Err(err);
                }
            };

            total_usage.merge(response.usage);
            telemetry::record_tokens(response.usage);
            finish_reason = Some(response.finish_reason.clone());
            let assistant = Message::assistant(response.blocks.clone());
            self.store
                .append_message(&session_id, &assistant, response.usage)?;
            history.push(assistant.clone());
            if !assistant.visible_text().is_empty() {
                final_text = assistant.visible_text();
            }
            steps += 1;

            let calls: Vec<(String, String, Value)> = assistant
                .tool_uses()
                .map(|(id, name, input)| (id.to_string(), name.to_string(), input.clone()))
                .collect();
            if calls.is_empty() {
                break;
            }

            let context = ToolContext {
                session_id: session_id.clone(),
                turn: steps as i64,
                policy: policy.clone(),
                store: self.store.clone(),
                audit_key: self.audit_key.clone(),
                broker: broker.clone(),
                http: self.http.clone(),
                data_dir: self.paths.data_dir.clone(),
                artifacts_dir: self.paths.artifacts.clone(),
                redactor: self.redactor.clone(),
                cancel: cancel.clone(),
                limits: ToolLimits::from_policy(&policy),
                notifier: self.notifier.clone(),
            };
            let remaining = (self.config.harness.max_tool_calls as u64).saturating_sub(tool_calls);
            let results = await_with_deadline(
                self.execute_calls(
                    &context,
                    &calls,
                    &events,
                    &cancel,
                    remaining,
                    &span_guard.trace_id,
                    &span_guard.span_id,
                ),
                deadline,
                &cancel,
                "executing tool calls",
            )
            .await??;
            let executed = calls.len().min(remaining as usize);
            tool_calls += executed as u64;
            for (index, (call_id, tool_name, _)) in calls.iter().enumerate() {
                let outcome = &results[index];
                let message = Message::tool_result(
                    call_id.clone(),
                    outcome.content.clone(),
                    outcome.is_error,
                );
                self.store
                    .append_message(&session_id, &message, Usage::default())?;
                history.push(message);
                let duration_ms = outcome
                    .metadata
                    .get("duration_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                events.emit(HarnessEvent::ToolFinished {
                    call_id: call_id.clone(),
                    tool: tool_name.clone(),
                    is_error: outcome.is_error,
                    duration_ms,
                    summary: summarize(&outcome.content, 200),
                });
            }
        }

        span_guard.success(steps, tool_calls, &total_usage);
        events.emit(HarnessEvent::TurnCompleted {
            text: final_text.clone(),
            steps,
            tool_calls,
            usage: total_usage,
        });
        telemetry::record_turn_completed();
        self.store.append_audit(
            &self.audit_key,
            Some(&session_id),
            "harness",
            "turn.complete",
            "harness",
            purpose.id(),
            "allow",
            &format!(
                "{} steps, {} tool calls, {} input and {} output tokens",
                steps, tool_calls, total_usage.input_tokens, total_usage.output_tokens
            ),
        )?;
        Ok(TurnReport {
            session_id,
            text: final_text,
            steps,
            tool_calls,
            usage: total_usage,
            finish_reason: finish_reason.unwrap_or(FinishReason::Stop),
            compactions,
        })
    }

    /// Execute tool calls concurrently, preserving result order.
    #[allow(clippy::too_many_arguments)]
    async fn execute_calls(
        &self,
        context: &ToolContext,
        calls: &[(String, String, Value)],
        events: &EventSink,
        cancel: &CancellationToken,
        budget: u64,
        trace_id: &str,
        parent_span_id: &str,
    ) -> Result<Vec<ToolOutcome>> {
        let concurrency = self.config.harness.tool_concurrency.max(1);
        let semaphore = Arc::new(Semaphore::new(concurrency));
        let mut futures: Vec<futures::future::BoxFuture<'_, (usize, ToolOutcome, u64)>> =
            Vec::with_capacity(calls.len());
        for (index, (call_id, name, input)) in calls.iter().enumerate() {
            if index as u64 >= budget {
                let name = name.clone();
                futures.push(Box::pin(async move {
                    (
                        index,
                        ToolOutcome::err(format!(
                            "budget_exhausted: only {} tool calls remained in the turn budget, so `{}` did not run",
                            budget,
                            name
                        )),
                        0,
                    )
                }));
                continue;
            }
            let context = context.clone();
            let cancel = cancel.clone();
            let events = events.clone();
            let call_id = call_id.clone();
            let name = name.clone();
            let input = input.clone();
            let semaphore = semaphore.clone();
            futures.push(Box::pin(async move {
                events.emit(HarnessEvent::ToolStarted {
                    call_id,
                    tool: name.clone(),
                    input: input.clone(),
                });
                let permit = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        return (
                            index,
                            ToolOutcome::err("cancelled: turn cancelled before this tool ran"),
                            0,
                        );
                    }
                    permit = semaphore.acquire_owned() => permit,
                };
                if permit.is_err() {
                    return (
                        index,
                        ToolOutcome::err("internal: concurrency gate closed"),
                        0,
                    );
                }
                let started = Instant::now();
                let started_ns = crate::otlp::epoch_ns();
                let outcome = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => ToolOutcome::err(
                        "cancelled: turn cancelled while this tool was running",
                    ),
                    result = self.tools.invoke(&context, &name, input) => match result {
                        Ok(outcome) => outcome,
                        Err(err) => ToolOutcome::err(format!("{}: {}", err.code(), err)),
                    },
                };
                if let Some(exporter) = &self.otlp {
                    exporter.record(crate::otlp::SpanRecord {
                        trace_id: trace_id.to_string(),
                        span_id: crate::otlp::hex_id(8),
                        parent_span_id: Some(parent_span_id.to_string()),
                        name: format!("tool.{}", name),
                        started_ns,
                        ended_ns: crate::otlp::epoch_ns(),
                        attributes: vec![
                            ("session_id".to_string(), context.session_id.clone()),
                            ("tool".to_string(), name.clone()),
                            ("is_error".to_string(), outcome.is_error.to_string()),
                        ],
                        error: outcome.is_error,
                    });
                }
                (index, outcome, started.elapsed().as_millis() as u64)
            }));
        }
        let mut results = futures::future::join_all(futures).await;
        results.sort_by_key(|(index, _, _)| *index);
        Ok(results
            .into_iter()
            .map(|(_, outcome, duration)| {
                let mut outcome = outcome;
                if let Some(object) = outcome.metadata.as_object_mut() {
                    object.insert("duration_ms".to_string(), json!(duration));
                }
                outcome
            })
            .collect())
    }

    fn turn_failed(
        &self,
        session_id: &str,
        events: &EventSink,
        code: &str,
        message: &str,
    ) -> Result<()> {
        events.emit(HarnessEvent::Error {
            code: code.to_string(),
            message: message.to_string(),
        });
        telemetry::record_turn_failed();
        self.store.append_audit(
            &self.audit_key,
            Some(session_id),
            "harness",
            "turn.error",
            "harness",
            code,
            "deny",
            &self.redactor.redact(message),
        )?;
        Ok(())
    }

    /// Start a session and run one turn against it.
    pub async fn run_once(
        self: Arc<Self>,
        purpose: Option<&str>,
        input: &str,
        broker: Arc<dyn ApprovalBroker>,
        events: EventSink,
        cancel: CancellationToken,
    ) -> Result<(Session, TurnReport)> {
        let session = self.create_session(purpose, &input.chars().take(60).collect::<String>())?;
        let session_id = session.id.clone();
        let report = self
            .run_turn(TurnRequest {
                session_id,
                input: input.to_string(),
                cancel,
                broker,
                events,
            })
            .await?;
        Ok((session, report))
    }

    /// Stop MCP servers and flush the store.
    pub async fn shutdown(&self) {
        if let Some(mcp) = &self.mcp {
            mcp.shutdown().await;
        }
        if let Some(otlp) = &self.otlp {
            otlp.shutdown().await;
        }
    }

    /// Data directory containing artifacts and the audit key.
    pub fn data_dir(&self) -> &PathBuf {
        &self.paths.data_dir
    }
}

fn is_context_overflow(err: &HarnessError) -> bool {
    let message = match err {
        HarnessError::Provider { message, .. } => message.to_ascii_lowercase(),
        HarnessError::ProviderProtocol { message, .. } => message.to_ascii_lowercase(),
        _ => return false,
    };
    message.contains("context length")
        || message.contains("context_length")
        || message.contains("maximum context")
        || message.contains("too many tokens")
        || message.contains("prompt is too long")
        || message.contains("context window")
}

/// Exports the turn's root span on success, or a failed root on early return.
///
/// Error paths return from many places in the loop; a guard guarantees the
/// trace records the failure instead of leaving child spans without a parent.
struct TurnSpanGuard {
    exporter: Option<Arc<crate::otlp::OtlpExporter>>,
    trace_id: String,
    span_id: String,
    started_ns: u128,
    purpose: String,
    session_id: String,
    completed: bool,
}

impl TurnSpanGuard {
    fn new(
        exporter: Option<Arc<crate::otlp::OtlpExporter>>,
        purpose: String,
        session_id: String,
    ) -> Self {
        let (trace_id, span_id) = crate::otlp::OtlpExporter::new_ids();
        TurnSpanGuard {
            exporter,
            trace_id,
            span_id,
            started_ns: crate::otlp::epoch_ns(),
            purpose,
            session_id,
            completed: false,
        }
    }

    fn success(&mut self, steps: u32, tool_calls: u64, usage: &Usage) {
        self.record(false, steps, tool_calls, usage);
        self.completed = true;
    }

    fn record(&self, error: bool, steps: u32, tool_calls: u64, usage: &Usage) {
        if let Some(exporter) = &self.exporter {
            exporter.record(crate::otlp::SpanRecord {
                trace_id: self.trace_id.clone(),
                span_id: self.span_id.clone(),
                parent_span_id: None,
                name: "harness.turn".to_string(),
                started_ns: self.started_ns,
                ended_ns: crate::otlp::epoch_ns(),
                attributes: vec![
                    ("session_id".to_string(), self.session_id.clone()),
                    ("purpose".to_string(), self.purpose.clone()),
                    ("steps".to_string(), steps.to_string()),
                    ("tool_calls".to_string(), tool_calls.to_string()),
                    ("input_tokens".to_string(), usage.input_tokens.to_string()),
                    ("output_tokens".to_string(), usage.output_tokens.to_string()),
                ],
                error,
            });
        }
    }
}

impl Drop for TurnSpanGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.record(true, 0, 0, &Usage::default());
        }
    }
}

/// Tool calls in a stored transcript that never received a result message.
///
/// A batch commits its assistant message before execution and its results
/// afterwards; a process stop in between leaves calls that hosted providers
/// reject on the next turn. They are answered with an explicit interrupted
/// result rather than silently retried.
fn pending_tool_calls(history: &[Message]) -> Vec<(String, String)> {
    let mut answered: std::collections::HashSet<String> = std::collections::HashSet::new();
    for message in history {
        for block in &message.blocks {
            if let ContentBlock::ToolResult { tool_use_id, .. } = block {
                answered.insert(tool_use_id.clone());
            }
        }
    }
    let mut pending = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for message in history {
        for (id, name, _) in message.tool_uses() {
            if !answered.contains(id) && seen.insert(id.to_string()) {
                pending.push((id.to_string(), name.to_string()));
            }
        }
    }
    pending
}

/// Await one step of the turn under both cancellation and the wall deadline.
async fn await_with_deadline<F, T>(
    future: F,
    deadline: Instant,
    cancel: &CancellationToken,
    what: &str,
) -> Result<T>
where
    F: std::future::Future<Output = T>,
{
    let until = tokio::time::Instant::from_std(deadline);
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(HarnessError::Cancelled {
            reason: "turn cancelled".to_string(),
        }),
        _ = tokio::time::sleep_until(until) => Err(HarnessError::Budget {
            budget: format!("wall-clock budget exhausted while {what}"),
        }),
        value = future => Ok(value),
    }
}

fn summarize(text: &str, limit: usize) -> String {
    let flattened: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flattened.chars().count() <= limit {
        flattened
    } else {
        format!("{}…", flattened.chars().take(limit).collect::<String>())
    }
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

/// Count non-empty plan items still open, for CLI status lines.
pub fn open_tasks(tasks: &[crate::store::TaskItem]) -> usize {
    tasks
        .iter()
        .filter(|task| {
            matches!(
                task.status,
                TaskStatus::Pending | TaskStatus::InProgress | TaskStatus::Blocked
            )
        })
        .count()
}

/// Estimated tokens of a message list, exposed for the CLI.
pub fn transcript_tokens(messages: &[Message]) -> u64 {
    messages.iter().map(Message::estimate_tokens).sum()
}

/// Estimate tokens for arbitrary text, exposed for the CLI.
pub fn text_tokens(text: &str) -> u64 {
    estimate_text_tokens(text)
}

/// Message construction helper used by the server for user turns.
pub fn user_message(text: &str) -> Message {
    Message::new(crate::model::Role::User, vec![ContentBlock::text(text)])
}
