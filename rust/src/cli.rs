//! Command-line interface.
//!
//! Every subcommand is a thin shell over the same harness objects: `run` and
//! `chat` drive turns, `serve` exposes the API, `tools`, `providers`, `audit`,
//! `mcp` and `sessions` inspect live state, and `doctor` verifies that the
//! deployment can actually work. Nothing here reimplements behavior.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use async_trait::async_trait;
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::agent::{EventSink, Harness, HarnessEvent, ProviderMode, TurnRequest};
use crate::config::Config;
use crate::error::{HarnessError, Result};
use crate::policy::{ApprovalBroker, ApprovalOutcome, ApprovalRequest, AutoBroker, DenyBroker};
use crate::provider::{CompletionRequest, StreamSink, ToolChoice};
use crate::store::ApprovalStatus;
use crate::telemetry;

/// Command-line entry point.
#[derive(Debug, Parser)]
#[command(
    name = "artex",
    version,
    about = "Domain-agnostic AI harness: typed tools, capability policy, evidence ledger",
    long_about = None
)]
pub struct Cli {
    /// Configuration file to load instead of discovering one.
    #[arg(long, global = true, env = "ARTEX_CONFIG")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

/// Available subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Serve JSON-RPC over standard input/output as an MCP server.
    McpServe,
    /// Serve the HTTP API.
    Serve {
        /// Override the configured bind address.
        #[arg(long)]
        bind: Option<String>,
    },
    /// Run one turn and print the result.
    Run {
        /// Purpose profile for this run.
        #[arg(long)]
        purpose: Option<String>,
        /// Prompt to run; reads standard input when omitted.
        #[arg(long, short)]
        prompt: Option<String>,
        /// Model identifier override.
        #[arg(long)]
        model: Option<String>,
        /// Emit newline-delimited JSON events instead of rendered text.
        #[arg(long)]
        json: bool,
        /// Approve gated actions without prompting. Only use in a sandbox.
        #[arg(long)]
        auto_approve: bool,
        /// Disable streaming and request complete responses.
        #[arg(long)]
        no_stream: bool,
    },
    /// Interactive chat with a session.
    Chat {
        /// Purpose profile for a new session.
        #[arg(long)]
        purpose: Option<String>,
        /// Resume an existing session by id.
        #[arg(long)]
        session: Option<String>,
        /// Approve gated actions without prompting.
        #[arg(long)]
        auto_approve: bool,
    },
    /// List or inspect sessions.
    Sessions {
        #[command(subcommand)]
        action: SessionsAction,
    },
    /// List the tool inventory.
    Tools {
        /// Purpose profile whose tool filter to apply.
        #[arg(long)]
        purpose: Option<String>,
        /// Emit JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Inspect or probe model providers.
    Providers {
        #[command(subcommand)]
        action: ProvidersAction,
    },
    /// Verify configuration, storage, policy and keys.
    Doctor {
        /// Emit JSON instead of a checklist.
        #[arg(long)]
        json: bool,
    },
    /// Inspect the audit chain.
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Show or initialize configuration.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Inspect connected MCP servers.
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },
    /// Inspect or resolve approval requests.
    Approvals {
        #[command(subcommand)]
        action: ApprovalsAction,
    },
    /// List indexed skill bundles.
    Skills {
        /// Emit JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Render a session report.
    Report {
        /// Session id to report on.
        #[arg(long)]
        session: String,
        /// markdown (default) or json.
        #[arg(long, default_value = "markdown")]
        format: String,
    },
}

/// Session subcommands.
#[derive(Debug, Subcommand)]
pub enum SessionsAction {
    /// List recent sessions.
    List {
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// Show one session with its transcript and ledger.
    Show {
        #[arg(long)]
        id: String,
        /// Include every message instead of the last 20.
        #[arg(long)]
        full: bool,
    },
}

/// Provider subcommands.
#[derive(Debug, Subcommand)]
pub enum ProvidersAction {
    /// List configured providers.
    List,
    /// Send a real probe completion to one provider.
    Test {
        /// Provider name from configuration.
        #[arg(long)]
        name: Option<String>,
    },
}

/// Audit subcommands.
#[derive(Debug, Subcommand)]
pub enum AuditAction {
    /// Verify the hash chain.
    Verify,
    /// Print recent audit records.
    List {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: u32,
    },
}

/// Configuration subcommands.
#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Print the effective configuration with secrets removed.
    Show,
    /// Create a configuration file.
    Init {
        /// Destination path.
        #[arg(long, default_value = "artex.toml")]
        path: PathBuf,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Print the configuration file that would be loaded.
    Path,
}

/// MCP subcommands.
#[derive(Debug, Subcommand)]
pub enum McpAction {
    /// Connect configured servers and list their tools.
    List,
}

/// Approval subcommands.
#[derive(Debug, Subcommand)]
pub enum ApprovalsAction {
    /// List approval requests.
    List {
        /// Filter by status: pending, approved, denied, expired.
        #[arg(long)]
        status: Option<String>,
    },
    /// Resolve a pending request.
    Decide {
        #[arg(long)]
        id: String,
        /// Approve the request; omit to deny it.
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value = "")]
        reason: String,
    },
}

impl Cli {
    /// Execute the selected command.
    pub async fn run(self) -> anyhow::Result<()> {
        let config_path = self.config.clone();
        match self.command {
            Command::Config { action } => match action {
                ConfigAction::Init { path, force } => init_config(&path, force),
                ConfigAction::Path => {
                    match Config::discover().context("discovering configuration")? {
                        Some(path) => {
                            println!("{}", path.display());
                            Ok(())
                        }
                        None => {
                            println!("no configuration file found");
                            Ok(())
                        }
                    }
                }
                ConfigAction::Show => {
                    let config = load_config(config_path)?;
                    println!("{}", config.to_redacted_toml()?);
                    Ok(())
                }
            },
            Command::Doctor { json: as_json } => {
                let config = load_config(config_path.clone())?;
                doctor(config, as_json, config_path).await
            }
            Command::McpServe => {
                let config = load_config(config_path)?;
                crate::telemetry::init_stderr(&config)?;
                let harness = Harness::build_with(config, ProviderMode::BestEffort).await?;
                crate::mcp_server::serve_stdio(harness.clone()).await?;
                harness.shutdown().await;
                Ok(())
            }
            Command::Serve { bind } => {
                let config = load_config(config_path)?;
                crate::server::serve(config, bind).await?;
                Ok(())
            }
            Command::Run {
                purpose,
                prompt,
                model,
                json: as_json,
                auto_approve,
                no_stream,
            } => {
                let mut config = load_config(config_path)?;
                apply_overrides(&mut config, purpose, model, no_stream, None);
                let prompt = match prompt {
                    Some(prompt) => prompt,
                    None => read_stdin().await?,
                };
                if prompt.trim().is_empty() {
                    bail!("a prompt is required (pass --prompt or pipe input on stdin)");
                }
                let harness = Harness::build(config).await?;
                run_once(harness.clone(), &prompt, as_json, auto_approve).await?;
                harness.shutdown().await;
                Ok(())
            }
            Command::Chat {
                purpose,
                session,
                auto_approve,
            } => {
                let mut config = load_config(config_path)?;
                apply_overrides(&mut config, purpose, None, false, None);
                let harness = Harness::build(config).await?;
                let result = chat(harness.clone(), session, auto_approve).await;
                harness.shutdown().await;
                result
            }
            Command::Sessions { action } => {
                let config = load_config(config_path)?;
                let harness = Harness::build_with(config, ProviderMode::BestEffort).await?;
                match action {
                    SessionsAction::List { limit } => {
                        let sessions = harness.store().list_sessions(limit)?;
                        println!(
                            "{:<40} {:<22} {:<10} {:>8} {:>8}",
                            "id", "purpose", "status", "msgs", "claims"
                        );
                        for session in sessions {
                            println!(
                                "{:<40} {:<22} {:<10} {:>8} {:>8}",
                                session.id,
                                session.purpose,
                                format!("{:?}", session.status).to_ascii_lowercase(),
                                session.messages,
                                session.claims
                            );
                        }
                    }
                    SessionsAction::Show { id, full } => {
                        let session = harness.store().get_session(&id)?;
                        println!("session {}", session.id);
                        println!("  purpose:  {}", session.purpose);
                        println!("  status:   {:?}", session.status);
                        println!("  title:    {}", session.title);
                        println!("  created:  {}", session.created_at);
                        let messages = harness.store().messages(&id)?;
                        let skip = if full {
                            0
                        } else {
                            messages.len().saturating_sub(20)
                        };
                        for stored in &messages[skip..] {
                            println!("\n[{}] {}", stored.seq, stored.message.role.as_str());
                            let text = stored.message.visible_text();
                            if !text.is_empty() {
                                println!("{text}");
                            }
                            for (_, name, input) in stored.message.tool_uses() {
                                println!("→ {name} {}", input);
                            }
                        }
                        let claims = harness.store().query_claims(&id, None, None, None, 100)?;
                        if !claims.is_empty() {
                            println!("\nledger ({} claims)", claims.len());
                            for claim in claims {
                                println!(
                                    "- [{} {:?} {:.2}] {}",
                                    claim.kind.as_str(),
                                    claim.status,
                                    claim.confidence,
                                    claim.statement
                                );
                            }
                        }
                        let tasks = harness.store().list_tasks(&id)?;
                        if !tasks.is_empty() {
                            println!("\nplan");
                            for task in tasks {
                                println!("  {}. [{:?}] {}", task.seq, task.status, task.title);
                            }
                        }
                    }
                }
                harness.shutdown().await;
                Ok(())
            }
            Command::Tools { purpose, json } => {
                let mut config = load_config(config_path)?;
                if let Some(purpose) = purpose {
                    config.harness.purpose = purpose;
                }
                let harness = Harness::build_with(config, ProviderMode::BestEffort).await?;
                let inventory = harness.tool_inventory()?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&inventory)
                            .unwrap_or_else(|_| "[]".to_string())
                    );
                } else {
                    for tool in &inventory {
                        let name = tool["name"].as_str().unwrap_or("");
                        let capabilities = tool["capabilities"]
                            .as_array()
                            .map(|values| {
                                values
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            })
                            .unwrap_or_default();
                        let description = tool["description"].as_str().unwrap_or("");
                        println!(
                            "{name}\n  capabilities: {}\n  {}\n",
                            if capabilities.is_empty() {
                                "none"
                            } else {
                                &capabilities
                            },
                            first_line(description)
                        );
                    }
                }
                harness.shutdown().await;
                Ok(())
            }
            Command::Providers { action } => {
                let config = load_config(config_path)?;
                match action {
                    ProvidersAction::List => {
                        let descriptions = config.describe_providers();
                        if descriptions.is_empty() {
                            println!("no providers configured");
                        } else {
                            for line in descriptions {
                                println!("{line}");
                            }
                        }
                        Ok(())
                    }
                    ProvidersAction::Test { name } => {
                        let harness = Harness::build_with(config, ProviderMode::Required).await?;
                        let provider = harness.providers().resolve(name.as_deref())?;
                        let started = Instant::now();
                        let request = CompletionRequest {
                            model: provider.model().to_string(),
                            system: "You are a connectivity probe for an AI harness.".to_string(),
                            messages: vec![crate::model::Message::user("Reply with exactly: ok")],
                            tools: Vec::new(),
                            max_output_tokens: 32,
                            temperature: Some(0.0),
                            stop: Vec::new(),
                            tool_choice: ToolChoice::None,
                            stream: false,
                        };
                        let response = provider
                            .complete(request, CancellationToken::new(), StreamSink::none())
                            .await?;
                        let elapsed = started.elapsed();
                        println!(
                            "provider: {} ({})\nmodel: {}\nlatency: {} ms\nusage: {} input / {} output\nreply: {}",
                            provider.name(),
                            provider.kind(),
                            response.model,
                            elapsed.as_millis(),
                            response.usage.input_tokens,
                            response.usage.output_tokens,
                            response
                                .blocks
                                .iter()
                                .filter_map(|block| match block {
                                    crate::model::ContentBlock::Text { text } =>
                                        Some(text.as_str()),
                                    _ => None,
                                })
                                .collect::<Vec<_>>()
                                .join(" ")
                        );
                        harness.shutdown().await;
                        Ok(())
                    }
                }
            }
            Command::Audit { action } => {
                let config = load_config(config_path)?;
                let paths = config.resolve_paths()?;
                let store = crate::store::Store::open(&paths.database)?;
                let key = crate::audit::AuditKey::load_or_create(&paths.audit_key)?;
                match action {
                    AuditAction::Verify => {
                        let verification = store.verify_audit(&key)?;
                        println!(
                            "{}: {} records, {}",
                            if verification.valid {
                                "VALID"
                            } else {
                                "INVALID"
                            },
                            verification.entries,
                            verification.detail
                        );
                        if !verification.valid {
                            bail!(
                                "audit chain verification failed at sequence {:?}",
                                verification.first_invalid_seq
                            );
                        }
                        Ok(())
                    }
                    AuditAction::List { session, limit } => {
                        let entries = store.audit_entries(session.as_deref(), limit)?;
                        for entry in entries {
                            println!(
                                "{:>6} {} {:<16} {:<14} {:<10} {}",
                                entry.seq,
                                entry
                                    .created_at
                                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                                entry.action,
                                entry.capability,
                                entry.decision,
                                entry.resource
                            );
                        }
                        Ok(())
                    }
                }
            }
            Command::Skills { json: as_json } => {
                let config = load_config(config_path)?;
                let harness = Harness::build_with(config, ProviderMode::BestEffort).await?;
                let summaries = harness.skills().summaries();
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "root": harness.skills().root().to_string_lossy(),
                            "skills": summaries,
                        }))
                        .unwrap_or_else(|_| "{}".to_string())
                    );
                } else if summaries.is_empty() {
                    println!("no skills under {}", harness.skills().root().display());
                } else {
                    for skill in &summaries {
                        println!(
                            "{:<24} {:>7} bytes  {}",
                            skill.name, skill.bytes, skill.description
                        );
                    }
                }
                harness.shutdown().await;
                Ok(())
            }
            Command::Report { session, format } => {
                let config = load_config(config_path)?;
                let harness = Harness::build_with(config, ProviderMode::BestEffort).await?;
                let report =
                    crate::report::build(harness.store(), &session, harness.audit_key().as_ref())?;
                if format.eq_ignore_ascii_case("json") {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                    );
                } else if format.eq_ignore_ascii_case("markdown") || format == "md" {
                    println!("{}", crate::report::markdown(&report));
                } else {
                    bail!(
                        "unsupported report format `{}`; use markdown or json",
                        format
                    );
                }
                harness.shutdown().await;
                Ok(())
            }
            Command::Mcp { action } => match action {
                McpAction::List => {
                    let config = load_config(config_path)?;
                    if config.mcp.servers.is_empty() {
                        println!("no MCP servers configured");
                        return Ok(());
                    }
                    let harness = Harness::build_with(config, ProviderMode::BestEffort).await?;
                    match harness.mcp() {
                        Some(mcp) => {
                            for description in mcp.describe().await {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&description)
                                        .unwrap_or_else(|_| "{}".to_string())
                                );
                            }
                        }
                        None => println!("no MCP servers connected"),
                    }
                    harness.shutdown().await;
                    Ok(())
                }
            },
            Command::Approvals { action } => {
                let config = load_config(config_path)?;
                let harness = Harness::build_with(config, ProviderMode::BestEffort).await?;
                match action {
                    ApprovalsAction::List { status } => {
                        let status = match status {
                            Some(value) => {
                                Some(ApprovalStatus::parse(&value.to_ascii_lowercase())?)
                            }
                            None => Some(ApprovalStatus::Pending),
                        };
                        for approval in harness.store().approvals(status, 100)? {
                            println!(
                                "{}  {:<14} {:<22} {}  ({})",
                                approval.id,
                                approval.tool,
                                approval.capability,
                                approval.resource,
                                approval.reason
                            );
                        }
                    }
                    ApprovalsAction::Decide {
                        id,
                        approve,
                        reason,
                    } => {
                        let status = if approve {
                            ApprovalStatus::Approved
                        } else {
                            ApprovalStatus::Denied
                        };
                        let record = harness.store().decide_approval(&id, status, &reason)?;
                        harness.store().append_audit(
                            harness.audit_key(),
                            Some(&record.session_id),
                            "operator",
                            "approval.decide",
                            "approval",
                            &record.id,
                            if approve { "allow" } else { "deny" },
                            &reason,
                        )?;
                        println!("{}: {:?}", record.id, record.status);
                    }
                }
                harness.shutdown().await;
                Ok(())
            }
        }
    }
}

fn load_config(path: Option<PathBuf>) -> Result<Config> {
    Config::load(path.as_deref())
}

fn apply_overrides(
    config: &mut Config,
    purpose: Option<String>,
    model: Option<String>,
    no_stream: bool,
    system_extra: Option<String>,
) {
    if let Some(purpose) = purpose {
        config.harness.purpose = purpose;
    }
    if let Some(model) = model {
        config.harness.model = Some(model);
    }
    if no_stream {
        config.harness.stream = false;
        for provider in config.providers.values_mut() {
            provider.stream = false;
        }
    }
    if let Some(extra) = system_extra {
        if config.harness.system_prompt_extra.trim().is_empty() {
            config.harness.system_prompt_extra = extra;
        } else {
            config.harness.system_prompt_extra.push_str("\n\n");
            config.harness.system_prompt_extra.push_str(&extra);
        }
    }
}

fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or("").to_string()
}

async fn read_stdin() -> anyhow::Result<String> {
    use tokio::io::AsyncReadExt;
    let mut buffer = String::new();
    tokio::io::stdin()
        .read_to_string(&mut buffer)
        .await
        .context("reading standard input")?;
    Ok(buffer)
}

async fn run_once(
    harness: Arc<Harness>,
    prompt: &str,
    as_json: bool,
    auto_approve: bool,
) -> Result<()> {
    let broker: Arc<dyn ApprovalBroker> = if auto_approve {
        Arc::new(AutoBroker)
    } else {
        Arc::new(DenyBroker)
    };
    let cancel = CancellationToken::new();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let printer = tokio::spawn(print_events(rx, as_json));
    let session = harness.create_session(None, &prompt.chars().take(60).collect::<String>())?;
    let report = harness
        .clone()
        .run_turn(TurnRequest {
            session_id: session.id.clone(),
            input: prompt.to_string(),
            cancel,
            broker,
            events: EventSink::channel(tx),
        })
        .await;
    let _ = printer.await;
    let report = match report {
        Ok(report) => report,
        Err(err) => {
            harness
                .notify(
                    "turn.failed",
                    json!({"session_id": session.id, "error": err.to_string()}),
                )
                .await;
            return Err(err);
        }
    };
    harness
        .notify(
            "turn.completed",
            json!({
                "session_id": session.id,
                "steps": report.steps,
                "tool_calls": report.tool_calls,
                "usage": report.usage,
            }),
        )
        .await;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        eprintln!(
            "\n— {} steps, {} tool calls, {} input / {} output tokens, session {}",
            report.steps,
            report.tool_calls,
            report.usage.input_tokens,
            report.usage.output_tokens,
            session.id
        );
    }
    Ok(())
}

async fn print_events(
    mut receiver: tokio::sync::mpsc::UnboundedReceiver<HarnessEvent>,
    as_json: bool,
) {
    let mut at_line_start = true;
    let mut printed_text = false;
    if as_json {
        while let Some(event) = receiver.recv().await {
            match serde_json::to_string(&event) {
                Ok(line) => println!("{line}"),
                Err(err) => eprintln!("failed to serialize event: {err}"),
            }
        }
        return;
    }
    while let Some(event) = receiver.recv().await {
        match event {
            HarnessEvent::TextDelta { text } => {
                print!("{text}");
                printed_text = true;
                at_line_start = text.ends_with('\n');
                let _ = tokio::io::stdout().flush().await;
            }
            HarnessEvent::ThinkingDelta { .. } => {}
            HarnessEvent::ToolStarted { tool, input, .. } => {
                if !at_line_start {
                    println!();
                    at_line_start = true;
                }
                eprintln!("→ {tool} {}", truncate(&input.to_string(), 160));
            }
            HarnessEvent::ToolFinished {
                tool,
                is_error,
                duration_ms,
                summary,
                ..
            } => {
                eprintln!(
                    "  {} {tool} ({duration_ms} ms): {}",
                    if is_error { "✗" } else { "✓" },
                    truncate(&summary.replace('\n', " "), 160)
                );
            }
            HarnessEvent::ApprovalRequested {
                id,
                tool,
                capability,
                resource,
                reason,
            } => {
                eprintln!("approval {id}: {tool} needs {capability} on `{resource}` ({reason})");
            }
            HarnessEvent::Compaction {
                before_tokens,
                after_tokens,
                summarized_messages,
            } => {
                eprintln!(
                    "compacted {summarized_messages} messages ({before_tokens} → {after_tokens} estimated tokens)"
                );
            }
            HarnessEvent::Error { code, message } => {
                if !at_line_start {
                    println!();
                }
                eprintln!("error ({code}): {message}");
                at_line_start = true;
            }
            HarnessEvent::TurnCompleted { text, .. } => {
                if !as_json && !printed_text && !text.is_empty() {
                    if !at_line_start {
                        println!();
                    }
                    print!("{text}");
                    if !text.ends_with('\n') {
                        println!();
                    }
                    at_line_start = true;
                }
            }
            HarnessEvent::Usage { .. } | HarnessEvent::TurnStarted { .. } => {}
        }
    }
    if !at_line_start {
        println!();
    }
}

fn truncate(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        text.to_string()
    } else {
        format!("{}…", text.chars().take(limit).collect::<String>())
    }
}

/// Shared standard-input reader for chat and approval prompts.
#[derive(Clone)]
struct StdinGate {
    reader: Arc<Mutex<BufReader<tokio::io::Stdin>>>,
}

impl StdinGate {
    fn new() -> Self {
        StdinGate {
            reader: Arc::new(Mutex::new(BufReader::new(tokio::io::stdin()))),
        }
    }

    async fn prompt(&self, label: &str) -> Option<String> {
        print!("{label}");
        let _ = tokio::io::stdout().flush().await;
        let mut reader = self.reader.lock().await;
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) => None,
            Ok(_) => Some(line.trim_end().to_string()),
            Err(err) => {
                eprintln!("read failed: {err}");
                None
            }
        }
    }
}

struct PromptBroker {
    gate: StdinGate,
    timeout: Duration,
}

#[async_trait]
impl ApprovalBroker for PromptBroker {
    async fn request(&self, request: ApprovalRequest) -> Result<ApprovalOutcome> {
        eprintln!(
            "\napproval required: {} needs {} on `{}`\n  reason: {}",
            request.tool, request.capability, request.resource, request.reason
        );
        let prompt = self.gate.prompt("allow once? [y/N] ");
        let answer = match tokio::time::timeout(self.timeout, prompt).await {
            Ok(Some(answer)) => answer,
            Ok(None) | Err(_) => {
                return Ok(ApprovalOutcome::Denied {
                    reason: "no answer from operator".to_string(),
                });
            }
        };
        if answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes") {
            Ok(ApprovalOutcome::Approved)
        } else {
            Ok(ApprovalOutcome::Denied {
                reason: if answer.is_empty() {
                    "operator pressed enter".to_string()
                } else {
                    format!("operator answered `{answer}`")
                },
            })
        }
    }
}

async fn chat(
    harness: Arc<Harness>,
    resume: Option<String>,
    auto_approve: bool,
) -> anyhow::Result<()> {
    let gate = StdinGate::new();
    let session = match resume {
        Some(id) => harness.store().get_session(&id)?,
        None => harness.create_session(None, "chat")?,
    };
    println!("artex chat — session {} ({})", session.id, session.purpose);
    println!("commands: /help /plan /claims /tools /session /exit");
    let broker: Arc<dyn ApprovalBroker> = if auto_approve {
        Arc::new(crate::policy::AutoBroker)
    } else {
        Arc::new(PromptBroker {
            gate: gate.clone(),
            timeout: Duration::from_secs(900),
        })
    };
    loop {
        let line = match gate.prompt("\nyou> ").await {
            Some(line) => line,
            None => break,
        };
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('/') {
            match line.as_str() {
                "/exit" | "/quit" => break,
                "/help" => {
                    println!(
                        "/plan — show the plan\n/claims — show the ledger\n/tools — list tools\n/session — session details\n/exit — leave"
                    );
                }
                "/plan" => {
                    for task in harness.store().list_tasks(&session.id)? {
                        println!("{}. [{:?}] {}", task.seq, task.status, task.title);
                    }
                }
                "/claims" => {
                    for claim in harness
                        .store()
                        .query_claims(&session.id, None, None, None, 100)?
                    {
                        println!(
                            "- [{} {:?} {:.2}] {}",
                            claim.kind.as_str(),
                            claim.status,
                            claim.confidence,
                            claim.statement
                        );
                    }
                }
                "/tools" => {
                    for tool in harness.tool_inventory()? {
                        println!("- {}", tool["name"].as_str().unwrap_or(""));
                    }
                }
                "/skills" => {
                    for skill in harness.skills().summaries() {
                        println!("- {}: {}", skill.name, skill.description);
                    }
                }
                "/report" => {
                    let report = crate::report::build(
                        harness.store(),
                        &session.id,
                        harness.audit_key().as_ref(),
                    )?;
                    println!("{}", crate::report::markdown(&report));
                }
                "/session" => {
                    println!(
                        "{} ({}) created {}",
                        session.id, session.purpose, session.created_at
                    );
                }
                other => println!("unknown command `{other}`; try /help"),
            }
            continue;
        }
        let cancel = CancellationToken::new();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let printer = tokio::spawn(print_events(rx, false));
        let result = harness
            .clone()
            .run_turn(TurnRequest {
                session_id: session.id.clone(),
                input: line,
                cancel,
                broker: broker.clone(),
                events: EventSink::channel(tx),
            })
            .await;
        let _ = printer.await;
        match result {
            Ok(report) => {
                harness
                    .notify(
                        "turn.completed",
                        json!({
                            "session_id": session.id,
                            "steps": report.steps,
                            "tool_calls": report.tool_calls,
                        }),
                    )
                    .await;
                if !report.text.is_empty() {
                    println!("{}", report.text);
                }
            }
            Err(err) => {
                harness
                    .notify(
                        "turn.failed",
                        json!({"session_id": session.id, "error": err.to_string()}),
                    )
                    .await;
                eprintln!("turn failed: {err}");
            }
        }
    }
    println!("\nbye");
    Ok(())
}

fn init_config(path: &std::path::Path, force: bool) -> anyhow::Result<()> {
    if path.exists() && !force {
        bail!(
            "{} already exists; pass --force to overwrite",
            path.display()
        );
    }
    let template = CONFIG_TEMPLATE;
    std::fs::write(path, template).with_context(|| format!("writing {}", path.display()))?;
    println!("wrote {}", path.display());
    println!("set OPENAI_API_KEY (or the provider's api_key_env) before running");
    Ok(())
}

const CONFIG_TEMPLATE: &str = r#"# artex-universal configuration.
# Secrets are read from the environment; never put keys in this file.

default_provider = "openai"

[harness]
purpose = "general"          # general | software_engineering | security_assessment |
                             # research | data_analysis | operations | incident_response | education
workspace = "."              # default root for relative paths
# data_dir = "./.artex"      # defaults to the platform data directory
max_steps = 48
max_wall_seconds = 1800
max_tokens_per_turn = 500000
max_tool_calls = 200
tool_concurrency = 4
stream = true
system_prompt_extra = ""

[providers.openai]
kind = "openai"
model = "gpt-4.1"
base_url = "https://api.openai.com/v1"
api_key_env = "OPENAI_API_KEY"
context_window = 128000
max_output_tokens = 8192
stream = true
timeout_secs = 180
max_retries = 3
temperature = 0.2

# [providers.local]
# kind = "openai"            # any OpenAI-compatible endpoint, including Ollama at /v1
# model = "qwen3-coder"
# base_url = "http://localhost:11434/v1"
# require_api_key = false

# [providers.anthropic]
# kind = "anthropic"
# model = "claude-sonnet-4-5"
# base_url = "https://api.anthropic.com/v1"
# api_key_env = "ANTHROPIC_API_KEY"
# api_version = "2023-06-01"

[policy]
approval = "ask"             # ask | auto | deny
allow_read = true
allow_write = true
allow_exec = true
allow_network = true
network = "open"             # open | allowlist | deny
allow_private_networks = false
allow_shell = false
allowed_roots = []
allowed_hosts = []           # used when network = "allowlist"; supports *.example.com
denied_hosts = []
max_read_bytes = 8388608
max_write_bytes = 8388608
max_tool_output_bytes = 262144
spill_threshold_bytes = 32768
command_timeout_secs = 300

[compaction]
enabled = true
mode = "extractive"          # extractive | llm
trigger_ratio = 0.82
target_ratio = 0.55
keep_recent_messages = 8
min_messages = 12
summary_max_tokens = 1500

[server]
bind = "127.0.0.1:8787"
api_token_env = "ARTEX_API_TOKEN"
request_limit_bytes = 2097152
sse_keepalive_secs = 15
turn_timeout_secs = 1800
approval_timeout_secs = 900
cors_origins = []

[skills]
# dir = "./skills"            # defaults to <workspace>/skills
max_bundle_bytes = 2097152

[notify]
# webhook_url = "https://example.invalid/hook"
# events = ["turn.completed", "turn.failed"]
timeout_secs = 10

[telemetry]
log_level = "info"
log_format = "pretty"        # pretty | json
# log_filter = "artex_universal=debug,warn"
# otlp_endpoint = "http://127.0.0.1:4318"
otlp_service_name = "artex-universal"
otlp_timeout_secs = 10

[storage]
# database = "./.artex/artex.db"

# [[mcp.servers]]
# name = "files"
# command = "mcp-files"
# args = ["--root", "."]
# required = true
# timeout_secs = 120
"#;

async fn doctor(
    config: Config,
    as_json: bool,
    explicit_path: Option<PathBuf>,
) -> anyhow::Result<()> {
    telemetry::init(&config)?;
    let mut checks: Vec<(String, bool, String)> = Vec::new();

    let file = match explicit_path {
        Some(path) => Some(path),
        None => Config::discover().ok().flatten(),
    };
    checks.push((
        "configuration".to_string(),
        true,
        match &file {
            Some(path) => format!("loaded {}", path.display()),
            None => "using built-in defaults".to_string(),
        },
    ));

    match config.validate() {
        Ok(()) => checks.push((
            "validation".to_string(),
            true,
            "configuration is internally consistent".to_string(),
        )),
        Err(err) => checks.push(("validation".to_string(), false, format!("{err}"))),
    }

    let paths = match config.resolve_paths() {
        Ok(paths) => {
            checks.push((
                "paths".to_string(),
                true,
                format!(
                    "workspace {} | data {}",
                    paths.workspace.display(),
                    paths.data_dir.display()
                ),
            ));
            Some(paths)
        }
        Err(err) => {
            checks.push(("paths".to_string(), false, format!("{err}")));
            None
        }
    };

    if let Some(paths) = &paths {
        let probe = paths.data_dir.join(".doctor-probe");
        let writable =
            std::fs::write(&probe, b"probe").is_ok() && std::fs::remove_file(&probe).is_ok();
        checks.push((
            "data dir writable".to_string(),
            writable,
            paths.data_dir.display().to_string(),
        ));

        match crate::store::Store::open(&paths.database) {
            Ok(store) => {
                let version = store.schema_version().unwrap_or(0);
                checks.push((
                    "store".to_string(),
                    version > 0,
                    format!("{} (schema {version})", paths.database.display()),
                ));
                match crate::audit::AuditKey::load_or_create(&paths.audit_key) {
                    Ok(key) => match store.verify_audit(&key) {
                        Ok(verification) => checks.push((
                            "audit chain".to_string(),
                            verification.valid,
                            verification.detail,
                        )),
                        Err(err) => {
                            checks.push(("audit chain".to_string(), false, format!("{err}")))
                        }
                    },
                    Err(err) => checks.push(("audit key".to_string(), false, format!("{err}"))),
                }
            }
            Err(err) => checks.push(("store".to_string(), false, format!("{err}"))),
        }
    }

    if config.providers.is_empty() {
        checks.push((
            "providers".to_string(),
            false,
            "no provider configured; `artex run` and `serve` turns will fail".to_string(),
        ));
    } else {
        for (name, provider) in &config.providers {
            match provider.resolve_api_key() {
                Ok(key) => checks.push((
                    format!("provider {name}"),
                    true,
                    format!(
                        "{} model={} key={}",
                        provider.kind.as_str(),
                        provider.model,
                        if key.is_empty() {
                            "not required"
                        } else {
                            "present"
                        }
                    ),
                )),
                Err(err) => checks.push((format!("provider {name}"), false, format!("{err}"))),
            }
        }
    }

    let purpose = config.purpose()?;
    checks.push((
        "policy".to_string(),
        true,
        format!(
            "purpose={} approval={:?} network={:?} write={} exec={} shell={}",
            purpose.id(),
            config.policy.approval,
            config.policy.network,
            config.policy.allow_write,
            config.policy.allow_exec,
            config.policy.allow_shell
        ),
    ));

    for server in &config.mcp.servers {
        match server.validate(0) {
            Ok(()) => checks.push((
                format!("mcp {}", server.name),
                true,
                if server.url.is_some() {
                    "http transport".to_string()
                } else {
                    format!("stdio {}", server.command.clone().unwrap_or_default())
                },
            )),
            Err(err) => checks.push((format!("mcp {}", server.name), false, format!("{err}"))),
        }
    }

    let failures = checks.iter().filter(|(_, ok, _)| !ok).count();
    if as_json {
        let rendered: Vec<Value> = checks
            .iter()
            .map(|(name, ok, detail)| json!({"check": name, "ok": ok, "detail": detail}))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": failures == 0,
                "failures": failures,
                "checks": rendered,
            }))
            .unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        for (name, ok, detail) in &checks {
            println!(
                "{} {:<22} {}",
                if *ok { "OK  " } else { "FAIL" },
                name,
                detail
            );
        }
        println!("\n{} checks, {} failures", checks.len(), failures);
    }
    if failures > 0 {
        bail!("{failures} checks failed");
    }
    Ok(())
}

/// Convenience for embedders and tests: run a prompt with automatic approval.
pub async fn run_headless(
    config: Config,
    prompt: &str,
    as_json: bool,
) -> anyhow::Result<HarnessEventSummary> {
    let harness = Harness::build(config).await?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let session = harness.create_session(None, &prompt.chars().take(60).collect::<String>())?;
    let report = harness
        .clone()
        .run_turn(TurnRequest {
            session_id: session.id.clone(),
            input: prompt.to_string(),
            cancel: CancellationToken::new(),
            broker: Arc::new(crate::policy::AutoBroker),
            events: EventSink::channel(tx),
        })
        .await?;
    let mut errors = Vec::new();
    while let Ok(event) = rx.try_recv() {
        if let HarnessEvent::Error { code, message } = event {
            errors.push(format!("{code}: {message}"));
        }
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        );
    }
    harness.shutdown().await;
    Ok(HarnessEventSummary {
        session_id: session.id,
        text: report.text,
        steps: report.steps,
        tool_calls: report.tool_calls,
        errors,
    })
}

/// Condensed outcome of a headless run.
#[derive(Debug, Clone)]
pub struct HarnessEventSummary {
    pub session_id: String,
    pub text: String,
    pub steps: u32,
    pub tool_calls: u64,
    pub errors: Vec<String>,
}

/// Map a harness error into an anyhow error with the same message.
pub fn to_anyhow(err: HarnessError) -> anyhow::Error {
    anyhow::anyhow!("{err}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Purpose;

    #[test]
    fn configuration_template_parses_and_validates() {
        let config = Config::from_toml(CONFIG_TEMPLATE).expect("template must be valid");
        assert_eq!(config.harness.purpose, "general");
        assert_eq!(config.default_provider.as_deref(), Some("openai"));
        assert_eq!(
            config.compaction.mode,
            crate::config::CompactionMode::Extractive
        );
        assert!(config.policy.allow_read);
    }

    #[test]
    fn overrides_apply_purpose_model_and_stream() {
        let mut config = Config::from_toml(CONFIG_TEMPLATE).expect("template");
        apply_overrides(
            &mut config,
            Some("research".to_string()),
            Some("custom-model".to_string()),
            true,
            Some("be terse".to_string()),
        );
        assert_eq!(config.purpose().expect("purpose"), Purpose::Research);
        assert_eq!(config.harness.model.as_deref(), Some("custom-model"));
        assert!(!config.harness.stream);
        assert_eq!(config.providers["openai"].model, "gpt-4.1");
        assert_eq!(config.harness.system_prompt_extra, "be terse");
    }

    #[test]
    fn init_refuses_to_overwrite_without_force() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("artex.toml");
        init_config(&path, false).expect("write");
        assert!(init_config(&path, false).is_err());
        init_config(&path, true).expect("overwrite");
        let parsed = Config::from_file(&path).expect("parse written config");
        assert_eq!(parsed.harness.tool_concurrency, 4);
    }

    #[test]
    fn truncation_is_char_safe() {
        assert_eq!(truncate("abcdef", 3), "abc…");
        assert_eq!(truncate("héllo", 5), "héllo");
    }
}
