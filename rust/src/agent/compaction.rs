//! Context compaction.
//!
//! A long turn eventually exceeds the model's context window. Compaction keeps
//! the conversation usable by replacing older turns with a digest that preserves
//! goals, verified facts, decisions, failed approaches and outstanding work,
//! while keeping the most recent turns verbatim. Tool-call/tool-result pairs are
//! never split across the boundary: a transcript that begins with a tool result
//! whose call was dropped is rejected by both major providers.
//!
//! The extractive mode is deterministic and always available. The LLM mode asks
//! the active provider for a summary and falls back to extractive output if that
//! call fails, so compaction can never make a session unusable.

use std::sync::Arc;

use crate::config::{CompactionConfig, CompactionMode};
use crate::error::{HarnessError, Result};
use crate::model::{ContentBlock, Message, Role, estimate_text_tokens};
use crate::provider::{CompletionRequest, Provider, StreamSink, ToolChoice};
use crate::store::Claim;
use tokio_util::sync::CancellationToken;

/// Result of one compaction pass.
#[derive(Debug, Clone)]
pub struct CompactionOutcome {
    /// Messages to send to the provider on the next request.
    pub messages: Vec<Message>,
    /// Digest inserted at the head, when compaction occurred.
    pub digest: Option<String>,
    /// Estimated tokens before compaction.
    pub tokens_before: u64,
    /// Estimated tokens after compaction.
    pub tokens_after: u64,
    /// Number of original messages folded into the digest.
    pub summarized_messages: usize,
}

/// Estimated tokens for a system prompt plus a message list.
pub fn estimate_tokens(system: &str, messages: &[Message]) -> u64 {
    estimate_text_tokens(system)
        .saturating_add(messages.iter().map(Message::estimate_tokens).sum::<u64>())
}

/// Whether a transcript should be compacted before the next request.
pub fn should_compact(
    config: &CompactionConfig,
    tokens: u64,
    context_window: u32,
    max_output_tokens: u32,
) -> bool {
    if !config.enabled {
        return false;
    }
    let usable = (context_window as u64).saturating_sub(max_output_tokens as u64);
    if usable == 0 {
        return true;
    }
    tokens as f64 >= usable as f64 * config.trigger_ratio
}

/// Token budget compaction aims for.
pub fn target_tokens(
    config: &CompactionConfig,
    context_window: u32,
    max_output_tokens: u32,
) -> u64 {
    let usable = (context_window as u64).saturating_sub(max_output_tokens as u64);
    ((usable as f64) * config.target_ratio).max(1024.0) as u64
}

/// Perform extractive compaction.
///
/// Messages are dropped from the front until the transcript fits the target,
/// respecting tool-pair boundaries, and everything dropped is folded into one
/// digest message.
pub fn extractive(
    messages: &[Message],
    config: &CompactionConfig,
    target: u64,
) -> CompactionOutcome {
    let tokens_before: u64 = messages.iter().map(Message::estimate_tokens).sum();
    let mut dropped_count = messages
        .len()
        .saturating_sub(config.keep_recent_messages.max(1));
    // Never start the kept region with a tool result: walk back to the
    // assistant turn that issued the call.
    while dropped_count > 0 && messages[dropped_count].role == Role::Tool {
        dropped_count -= 1;
    }

    loop {
        let kept_tokens: u64 = messages[dropped_count..]
            .iter()
            .map(Message::estimate_tokens)
            .sum();
        if kept_tokens <= target || messages.len().saturating_sub(dropped_count) <= 2 {
            break;
        }
        let mut next = dropped_count + 1;
        while next < messages.len() && messages[next].role == Role::Tool {
            next += 1;
        }
        if next >= messages.len().saturating_sub(1) {
            break;
        }
        dropped_count = next;
    }

    if dropped_count == 0 {
        return CompactionOutcome {
            messages: messages.to_vec(),
            digest: None,
            tokens_before,
            tokens_after: tokens_before,
            summarized_messages: 0,
        };
    }

    let digest_text = build_digest(&messages[..dropped_count]);
    let digest = Message::new(Role::User, vec![ContentBlock::text(digest_text.clone())]);
    let mut result = Vec::with_capacity(messages.len() - dropped_count + 1);
    result.push(digest);
    result.extend_from_slice(&messages[dropped_count..]);
    let tokens_after: u64 = result.iter().map(Message::estimate_tokens).sum();
    CompactionOutcome {
        messages: result,
        digest: Some(digest_text),
        tokens_before,
        tokens_after,
        summarized_messages: dropped_count,
    }
}

/// Render dropped messages into a compact, factual digest.
pub fn build_digest(dropped: &[Message]) -> String {
    let mut tool_calls = 0usize;
    let mut tool_errors = 0usize;
    let mut user_messages: Vec<String> = Vec::new();
    let mut assistant_notes: Vec<String> = Vec::new();
    let mut tool_notes: Vec<String> = Vec::new();

    for message in dropped {
        for block in &message.blocks {
            match block {
                ContentBlock::Text { text } => {
                    let condensed = condense(text, 220);
                    if condensed.is_empty() {
                        continue;
                    }
                    match message.role {
                        Role::User => user_messages.push(condensed),
                        Role::Assistant => assistant_notes.push(condensed),
                        _ => {}
                    }
                }
                ContentBlock::ToolUse { name, input, .. } => {
                    tool_calls += 1;
                    tool_notes.push(format!(
                        "called `{name}` with {}",
                        condense(&input.to_string(), 120)
                    ));
                }
                ContentBlock::ToolResult {
                    content, is_error, ..
                } => {
                    if *is_error {
                        tool_errors += 1;
                        tool_notes.push(format!("error: {}", condense(content, 160)));
                    } else {
                        tool_notes.push(format!("result: {}", condense(content, 120)));
                    }
                }
                ContentBlock::Thinking { .. } => {}
            }
        }
    }

    let mut out = String::new();
    out.push_str(&format!(
        "[Compacted transcript digest: {} earlier messages, {} tool calls ({} errors). \
         Verbatim originals remain in the session store.]\n",
        dropped.len(),
        tool_calls,
        tool_errors
    ));
    if !user_messages.is_empty() {
        out.push_str("\nRequests and constraints:\n");
        for note in user_messages.iter().take(12) {
            out.push_str(&format!("- {note}\n"));
        }
    }
    if !assistant_notes.is_empty() {
        out.push_str("\nWork performed:\n");
        for note in assistant_notes.iter().take(16) {
            out.push_str(&format!("- {note}\n"));
        }
    }
    if !tool_notes.is_empty() {
        out.push_str("\nTool activity (most recent last):\n");
        let start = tool_notes.len().saturating_sub(20);
        for note in &tool_notes[start..] {
            out.push_str(&format!("- {note}\n"));
        }
    }
    if out.len() > 12_000 {
        // Truncate at a verified UTF-8 boundary: a fixed byte index can fall
        // inside a multibyte character and panic while rendering a digest.
        let cut = out
            .as_bytes()
            .iter()
            .take(12_000)
            .rposition(|byte| byte & 0b1100_0000 != 0b1000_0000)
            .map(|index| {
                let lead = out.as_bytes()[index];
                let width = if lead & 0b1111_1000 == 0b1111_0000 {
                    4
                } else if lead & 0b1110_0000 == 0b1100_0000 {
                    3
                } else if lead & 0b1100_0000 == 0b1000_0000 {
                    2
                } else {
                    1
                };
                (index + width).min(out.len())
            })
            .unwrap_or(0);
        out.truncate(cut);
        out.push_str("\n[digest truncated]\n");
    }
    out
}

fn condense(text: &str, limit: usize) -> String {
    let flattened: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flattened.chars().count() <= limit {
        flattened
    } else {
        format!("{}…", flattened.chars().take(limit).collect::<String>())
    }
}

/// Render a transcript for an LLM summarization request.
pub fn render_transcript(messages: &[Message], char_limit: usize) -> String {
    let mut out = String::new();
    for message in messages {
        let role = message.role.as_str().to_ascii_uppercase();
        let mut line = format!("[{role}] ");
        let mut first = true;
        for block in &message.blocks {
            match block {
                ContentBlock::Text { text } => {
                    if !first {
                        line.push('\n');
                    }
                    line.push_str(text);
                    first = false;
                }
                ContentBlock::ToolUse { name, input, .. } => {
                    if !first {
                        line.push('\n');
                    }
                    line.push_str(&format!("(tool call {name} {input})"));
                    first = false;
                }
                ContentBlock::ToolResult {
                    content, is_error, ..
                } => {
                    if !first {
                        line.push('\n');
                    }
                    line.push_str(&format!(
                        "(tool result{}) {content}",
                        if *is_error { " error" } else { "" }
                    ));
                    first = false;
                }
                ContentBlock::Thinking { .. } => {}
            }
        }
        line.push('\n');
        if out.len() + line.len() > char_limit {
            out.push_str("[transcript truncated]\n");
            break;
        }
        out.push_str(&line);
    }
    out
}

/// Ask the active provider for a summary of dropped messages.
pub async fn summarize_with_provider(
    provider: Arc<dyn Provider>,
    dropped: &[Message],
    max_tokens: u32,
    cancel: CancellationToken,
) -> Result<String> {
    if dropped.is_empty() {
        return Ok(String::new());
    }
    let transcript = render_transcript(dropped, 60_000);
    let request = CompletionRequest {
        model: provider.model().to_string(),
        system: super::prompt::compaction_prompt().to_string(),
        messages: vec![Message::user(format!(
            "Transcript to compact:\n\n{transcript}"
        ))],
        tools: Vec::new(),
        max_output_tokens: max_tokens.min(provider.max_output_tokens()).max(256),
        temperature: Some(0.1),
        stop: Vec::new(),
        tool_choice: ToolChoice::None,
        stream: false,
    };
    let response = provider
        .complete(request, cancel, StreamSink::none())
        .await?;
    let text = ContentBlock::join_text(&response.blocks);
    if text.trim().is_empty() {
        return Err(HarnessError::ProviderProtocol {
            provider: provider.name().to_string(),
            message: "summarizer returned no text".to_string(),
        });
    }
    Ok(format!(
        "[Compacted transcript summary of {} earlier messages. Verbatim originals remain in the \
         session store.]\n{}",
        dropped.len(),
        text.trim()
    ))
}

/// Combine provider summary and extractive digest into the final message list.
pub fn apply_summary(messages: &[Message], keep_from: usize, summary: String) -> CompactionOutcome {
    let tokens_before: u64 = messages.iter().map(Message::estimate_tokens).sum();
    let digest = Message::new(Role::User, vec![ContentBlock::text(summary.clone())]);
    let mut result = Vec::with_capacity(messages.len() - keep_from + 1);
    result.push(digest);
    result.extend_from_slice(&messages[keep_from..]);
    let tokens_after: u64 = result.iter().map(Message::estimate_tokens).sum();
    CompactionOutcome {
        messages: result,
        digest: Some(summary),
        tokens_before,
        tokens_after,
        summarized_messages: keep_from,
    }
}

/// Run compaction for a transcript according to configuration.
pub async fn compact(
    config: &CompactionConfig,
    provider: Option<Arc<dyn Provider>>,
    messages: &[Message],
    context_window: u32,
    max_output_tokens: u32,
    cancel: CancellationToken,
) -> Result<CompactionOutcome> {
    let target = target_tokens(config, context_window, max_output_tokens);
    let baseline = extractive(messages, config, target);
    if baseline.digest.is_none() {
        return Ok(baseline);
    }
    if config.mode != CompactionMode::Llm {
        return Ok(baseline);
    }
    let Some(provider) = provider else {
        return Ok(baseline);
    };
    let dropped_count = baseline.summarized_messages;
    if dropped_count == 0 {
        return Ok(baseline);
    }
    match summarize_with_provider(
        provider,
        &messages[..dropped_count],
        config.summary_max_tokens,
        cancel,
    )
    .await
    {
        Ok(summary) => Ok(apply_summary(messages, dropped_count, summary)),
        Err(err) => {
            tracing::warn!(error = %err, "LLM compaction failed; using extractive digest");
            Ok(baseline)
        }
    }
}

/// Claims relevant enough to keep in the system prompt.
pub fn relevant_claims(claims: &[Claim], limit: usize) -> Vec<Claim> {
    claims.iter().take(limit).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CompactionConfig;

    fn user(text: impl Into<String>) -> Message {
        Message::user(text)
    }

    fn config() -> CompactionConfig {
        CompactionConfig {
            keep_recent_messages: 4,
            ..CompactionConfig::default()
        }
    }

    #[test]
    fn small_transcripts_are_untouched() {
        let messages = vec![
            user("hello"),
            Message::assistant(vec![ContentBlock::text("hi")]),
        ];
        let outcome = extractive(&messages, &config(), 10_000);
        assert!(outcome.digest.is_none());
        assert_eq!(outcome.messages.len(), 2);
    }

    #[test]
    fn compaction_preserves_tool_pairing() {
        let mut messages = Vec::new();
        for index in 0..6 {
            messages.push(user(format!("request {index}")));
            messages.push(Message::assistant(vec![ContentBlock::ToolUse {
                id: format!("call_{index}"),
                name: "fs.read".to_string(),
                input: serde_json::json!({"path": "x"}),
            }]));
            messages.push(Message::tool_result(
                format!("call_{index}"),
                "x".repeat(2000),
                false,
            ));
        }
        let outcome = extractive(&messages, &config(), 500);
        assert!(outcome.digest.is_some());
        assert!(outcome.messages.len() < messages.len());
        assert_eq!(outcome.messages[0].role, Role::User);
        assert!(
            outcome.messages[0]
                .visible_text()
                .contains("Compacted transcript")
        );
        for (index, message) in outcome.messages.iter().enumerate().skip(1) {
            if message.role == Role::Tool {
                let previous = &outcome.messages[index - 1];
                assert!(
                    previous.has_tool_use() || previous.role == Role::Tool,
                    "tool result at {index} has no preceding call"
                );
            }
        }
    }

    #[test]
    fn digest_mentions_errors_and_calls() {
        let dropped = vec![
            user("please deploy"),
            Message::assistant(vec![ContentBlock::ToolUse {
                id: "c1".into(),
                name: "shell.exec".into(),
                input: serde_json::json!({"command": "make deploy"}),
            }]),
            Message::tool_result("c1", "permission denied", true),
        ];
        let digest = build_digest(&dropped);
        assert!(digest.contains("please deploy"));
        assert!(digest.contains("shell.exec"));
        assert!(digest.contains("1 errors"));
        assert!(digest.contains("permission denied"));
    }

    #[test]
    fn trigger_threshold_accounts_for_output_reserve() {
        let config = CompactionConfig::default();
        assert!(!should_compact(&config, 1000, 128_000, 8192));
        assert!(should_compact(&config, 110_000, 128_000, 8192));
        let disabled = CompactionConfig {
            enabled: false,
            ..CompactionConfig::default()
        };
        assert!(!should_compact(&disabled, 500_000, 128_000, 8192));
    }

    #[test]
    fn target_budget_is_below_trigger() {
        let config = CompactionConfig::default();
        let target = target_tokens(&config, 128_000, 8192);
        let usable = 128_000f64 - 8192f64;
        assert!((target as f64) < usable * config.trigger_ratio);
        assert!(target >= 1024);
    }

    #[test]
    fn transcript_rendering_is_bounded() {
        let messages: Vec<Message> = (0..100)
            .map(|index| user(format!("message {index} {}", "x".repeat(500))))
            .collect();
        let render = render_transcript(&messages, 5000);
        assert!(render.len() <= 5100);
        assert!(render.contains("transcript truncated"));
    }

    #[test]
    fn usage_estimates_are_monotonic() {
        let small = vec![user("short")];
        let large = vec![user("long ".repeat(1000))];
        assert!(estimate_tokens("system", &large) > estimate_tokens("system", &small));
    }
}
