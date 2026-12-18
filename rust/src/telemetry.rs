//! Process-wide observability: tracing initialization and in-memory metrics.
//!
//! Metrics are deliberately dependency-free counters published as JSON from the
//! HTTP API. They answer the operational questions an operator actually asks of
//! a harness instance: how many turns ran, how many tool calls failed, how many
//! policy denials fired, how often providers retried, and how many tokens were
//! spent. The audit ledger remains the source of truth for individual actions.

use std::io::IsTerminal;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::Serialize;
use tracing_subscriber::EnvFilter;

use crate::config::{Config, LogFormat};
use crate::error::{HarnessError, Result};
use crate::model::Usage;

/// Counters collected for the lifetime of the process.
#[derive(Default)]
struct Metrics {
    turns_started: AtomicU64,
    turns_completed: AtomicU64,
    turns_failed: AtomicU64,
    provider_calls: AtomicU64,
    provider_failures: AtomicU64,
    provider_retries: AtomicU64,
    provider_latency_ms: AtomicU64,
    tool_calls: AtomicU64,
    tool_failures: AtomicU64,
    policy_denials: AtomicU64,
    approvals_requested: AtomicU64,
    approvals_granted: AtomicU64,
    approvals_denied: AtomicU64,
    tokens_input: AtomicU64,
    tokens_output: AtomicU64,
    tokens_cached: AtomicU64,
    compactions: AtomicU64,
    server_requests: AtomicU64,
}

static METRICS: OnceLock<Metrics> = OnceLock::new();

fn metrics() -> &'static Metrics {
    METRICS.get_or_init(Metrics::default)
}

/// Initialize tracing once for the process.
pub fn init(config: &Config) -> Result<()> {
    let level = config.telemetry.log_level.to_ascii_lowercase();
    let filter = config
        .telemetry
        .log_filter
        .clone()
        .unwrap_or_else(|| format!("artex_universal={level},artex={level},warn"));
    let env_filter = EnvFilter::try_new(&filter)
        .map_err(|err| HarnessError::config("telemetry.log_filter", format!("{filter}: {err}")))?;
    let builder = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(true)
        .with_level(true)
        .with_ansi(std::io::stdout().is_terminal());
    let initialized = match config.telemetry.log_format {
        LogFormat::Json => builder
            .json()
            .with_current_span(true)
            .with_span_list(false)
            .try_init(),
        LogFormat::Pretty => builder.try_init(),
    };
    match initialized {
        Ok(()) => Ok(()),
        // A test harness or embedder may have installed a subscriber already.
        Err(_) => Ok(()),
    }
}

/// Initialize tracing once for the process, on standard error.
///
/// Protocol servers own standard output (MCP JSON-RPC), so their logs must not
/// share it.
pub fn init_stderr(config: &Config) -> Result<()> {
    let level = config.telemetry.log_level.to_ascii_lowercase();
    let filter = config
        .telemetry
        .log_filter
        .clone()
        .unwrap_or_else(|| format!("artex_universal={level},artex={level},warn"));
    let env_filter = EnvFilter::try_new(&filter)
        .map_err(|err| HarnessError::config("telemetry.log_filter", format!("{filter}: {err}")))?;
    let builder = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(true)
        .with_level(true)
        .with_writer(std::io::stderr)
        .with_ansi(false);
    let initialized = match config.telemetry.log_format {
        LogFormat::Json => builder
            .json()
            .with_current_span(true)
            .with_span_list(false)
            .try_init(),
        LogFormat::Pretty => builder.try_init(),
    };
    match initialized {
        Ok(()) => Ok(()),
        // A test harness or embedder may have installed a subscriber already.
        Err(_) => Ok(()),
    }
}

/// Record one provider call.
pub fn record_provider_call(_provider: &str, _model: &str, elapsed: Duration, ok: bool) {
    let metrics = metrics();
    metrics.provider_calls.fetch_add(1, Ordering::Relaxed);
    metrics
        .provider_latency_ms
        .fetch_add(elapsed.as_millis() as u64, Ordering::Relaxed);
    if !ok {
        metrics.provider_failures.fetch_add(1, Ordering::Relaxed);
    }
}

/// Record one retry attempt.
pub fn record_retry(_provider: &str, _status: u16) {
    metrics().provider_retries.fetch_add(1, Ordering::Relaxed);
}

/// Record one tool invocation and its outcome.
pub fn record_tool_call(_tool: &str, ok: bool) {
    let metrics = metrics();
    metrics.tool_calls.fetch_add(1, Ordering::Relaxed);
    if !ok {
        metrics.tool_failures.fetch_add(1, Ordering::Relaxed);
    }
}

/// Record a policy denial.
pub fn record_denial() {
    metrics().policy_denials.fetch_add(1, Ordering::Relaxed);
}

/// Record an approval request and its outcome.
pub fn record_approval(granted: bool) {
    let metrics = metrics();
    metrics.approvals_requested.fetch_add(1, Ordering::Relaxed);
    if granted {
        metrics.approvals_granted.fetch_add(1, Ordering::Relaxed);
    } else {
        metrics.approvals_denied.fetch_add(1, Ordering::Relaxed);
    }
}

/// Record token usage.
pub fn record_tokens(usage: Usage) {
    let metrics = metrics();
    metrics
        .tokens_input
        .fetch_add(usage.input_tokens, Ordering::Relaxed);
    metrics
        .tokens_output
        .fetch_add(usage.output_tokens, Ordering::Relaxed);
    metrics
        .tokens_cached
        .fetch_add(usage.cache_read_tokens, Ordering::Relaxed);
}

/// Record a compaction pass.
pub fn record_compaction() {
    metrics().compactions.fetch_add(1, Ordering::Relaxed);
}

/// Record a turn lifecycle event.
pub fn record_turn_started() {
    metrics().turns_started.fetch_add(1, Ordering::Relaxed);
}

/// Record a successful turn.
pub fn record_turn_completed() {
    metrics().turns_completed.fetch_add(1, Ordering::Relaxed);
}

/// Record a failed turn.
pub fn record_turn_failed() {
    metrics().turns_failed.fetch_add(1, Ordering::Relaxed);
}

/// Record an HTTP request.
pub fn record_server_request() {
    metrics().server_requests.fetch_add(1, Ordering::Relaxed);
}

/// Snapshot of every counter, safe to serialize.
#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    pub turns_started: u64,
    pub turns_completed: u64,
    pub turns_failed: u64,
    pub provider_calls: u64,
    pub provider_failures: u64,
    pub provider_retries: u64,
    pub provider_latency_ms: u64,
    pub tool_calls: u64,
    pub tool_failures: u64,
    pub policy_denials: u64,
    pub approvals_requested: u64,
    pub approvals_granted: u64,
    pub approvals_denied: u64,
    pub tokens_input: u64,
    pub tokens_output: u64,
    pub tokens_cached: u64,
    pub compactions: u64,
    pub server_requests: u64,
    pub uptime_seconds: u64,
}

static STARTED_AT: OnceLock<std::time::Instant> = OnceLock::new();

/// Read all counters.
pub fn snapshot() -> MetricsSnapshot {
    let metrics = metrics();
    let started = STARTED_AT.get_or_init(std::time::Instant::now);
    MetricsSnapshot {
        turns_started: metrics.turns_started.load(Ordering::Relaxed),
        turns_completed: metrics.turns_completed.load(Ordering::Relaxed),
        turns_failed: metrics.turns_failed.load(Ordering::Relaxed),
        provider_calls: metrics.provider_calls.load(Ordering::Relaxed),
        provider_failures: metrics.provider_failures.load(Ordering::Relaxed),
        provider_retries: metrics.provider_retries.load(Ordering::Relaxed),
        provider_latency_ms: metrics.provider_latency_ms.load(Ordering::Relaxed),
        tool_calls: metrics.tool_calls.load(Ordering::Relaxed),
        tool_failures: metrics.tool_failures.load(Ordering::Relaxed),
        policy_denials: metrics.policy_denials.load(Ordering::Relaxed),
        approvals_requested: metrics.approvals_requested.load(Ordering::Relaxed),
        approvals_granted: metrics.approvals_granted.load(Ordering::Relaxed),
        approvals_denied: metrics.approvals_denied.load(Ordering::Relaxed),
        tokens_input: metrics.tokens_input.load(Ordering::Relaxed),
        tokens_output: metrics.tokens_output.load(Ordering::Relaxed),
        tokens_cached: metrics.tokens_cached.load(Ordering::Relaxed),
        compactions: metrics.compactions.load(Ordering::Relaxed),
        server_requests: metrics.server_requests.load(Ordering::Relaxed),
        uptime_seconds: started.elapsed().as_secs(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate() {
        let before = snapshot();
        record_tool_call("fs.read", true);
        record_tool_call("fs.read", false);
        record_denial();
        record_tokens(Usage {
            input_tokens: 10,
            output_tokens: 5,
            cache_read_tokens: 2,
            ..Usage::default()
        });
        record_provider_call("local", "m", Duration::from_millis(12), false);
        record_retry("local", 429);
        let after = snapshot();
        assert!(after.tool_calls >= before.tool_calls + 2);
        assert!(after.tool_failures > before.tool_failures);
        assert!(after.policy_denials > before.policy_denials);
        assert!(after.tokens_input >= before.tokens_input + 10);
        assert!(after.provider_calls > before.provider_calls);
        assert!(after.provider_retries > before.provider_retries);
        assert!(after.uptime_seconds <= 60 * 60);
    }

    #[test]
    fn snapshot_serializes() {
        let json = serde_json::to_string(&snapshot()).expect("serialize");
        assert!(json.contains("turns_started"));
        assert!(json.contains("tokens_input"));
    }
}
