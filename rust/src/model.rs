//! Conversation model shared by providers, the agent loop and the store.
//!
//! The model is provider-neutral: OpenAI tool calls, Anthropic tool_use blocks
//! and MCP content all normalize into [`ContentBlock`], and each provider
//! adapter re-serializes from here. Persisted transcripts use the same JSON
//! representation as the API, so a stored session can be replayed exactly.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// Author of a message in a conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

impl Role {
    /// Wire string used by both OpenAI and Anthropic APIs.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::System => "system",
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::Tool => "tool",
        }
    }
}

/// One unit of content inside a message.
///
/// Tool results are attached to a `Tool` role message; assistant turns may mix
/// text, reasoning and tool calls, which is how both major providers model a
/// model turn that both explains and acts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlock {
    /// Visible assistant or user text.
    Text { text: String },
    /// Provider reasoning / thinking output that is preserved but not re-sent
    /// as visible content on later turns.
    Thinking { text: String },
    /// A request from the model to invoke a tool.
    ToolUse {
        id: String,
        name: String,
        input: Value,
    },
    /// The outcome of a tool invocation, addressed back to a `ToolUse` id.
    ToolResult {
        tool_use_id: String,
        content: String,
        is_error: bool,
    },
}

impl ContentBlock {
    /// Build a text block.
    pub fn text(text: impl Into<String>) -> Self {
        ContentBlock::Text { text: text.into() }
    }

    /// Concatenate all visible text in a block list.
    pub fn join_text(blocks: &[ContentBlock]) -> String {
        let mut out = String::new();
        for block in blocks {
            if let ContentBlock::Text { text } = block {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(text);
            }
        }
        out
    }

    /// Whether the block is visible text (as opposed to reasoning or tool traffic).
    pub fn is_visible_text(&self) -> bool {
        matches!(self, ContentBlock::Text { .. })
    }
}

/// A single persisted message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub id: String,
    pub role: Role,
    pub blocks: Vec<ContentBlock>,
    pub created_at: DateTime<Utc>,
}

impl Message {
    /// Construct a message with a fresh UUIDv7 identifier (time ordered).
    pub fn new(role: Role, blocks: Vec<ContentBlock>) -> Self {
        Message {
            id: Uuid::now_v7().to_string(),
            role,
            blocks,
            created_at: Utc::now(),
        }
    }

    /// A user message containing one text block.
    pub fn user(text: impl Into<String>) -> Self {
        Message::new(Role::User, vec![ContentBlock::text(text)])
    }

    /// An assistant message built from provider output.
    pub fn assistant(blocks: Vec<ContentBlock>) -> Self {
        Message::new(Role::Assistant, blocks)
    }

    /// A tool message carrying one result.
    pub fn tool_result(
        tool_use_id: impl Into<String>,
        content: impl Into<String>,
        is_error: bool,
    ) -> Self {
        Message::new(
            Role::Tool,
            vec![ContentBlock::ToolResult {
                tool_use_id: tool_use_id.into(),
                content: content.into(),
                is_error,
            }],
        )
    }

    /// A system message.
    pub fn system(text: impl Into<String>) -> Self {
        Message::new(Role::System, vec![ContentBlock::text(text)])
    }

    /// All tool calls contained in this message.
    pub fn tool_uses(&self) -> impl Iterator<Item = (&str, &str, &Value)> {
        self.blocks.iter().filter_map(|block| match block {
            ContentBlock::ToolUse { id, name, input } => Some((id.as_str(), name.as_str(), input)),
            _ => None,
        })
    }

    /// Visible text concatenation for display and receipts.
    pub fn visible_text(&self) -> String {
        ContentBlock::join_text(&self.blocks)
    }

    /// Whether the message carries any tool call.
    pub fn has_tool_use(&self) -> bool {
        self.blocks
            .iter()
            .any(|b| matches!(b, ContentBlock::ToolUse { .. }))
    }

    /// Heuristic token estimate used for compaction and budget accounting.
    ///
    /// The estimator deliberately over-counts slightly: four characters per
    /// token for ASCII, one token per two characters for dense non-ASCII text,
    /// four tokens of per-message framing and one per block. Over-counting
    /// keeps compaction conservative, which is the safe direction.
    pub fn estimate_tokens(&self) -> u64 {
        let mut total: u64 = 4;
        for block in &self.blocks {
            total += 1;
            match block {
                ContentBlock::Text { text } | ContentBlock::Thinking { text } => {
                    total += estimate_text_tokens(text);
                }
                ContentBlock::ToolUse { name, input, .. } => {
                    total += estimate_text_tokens(name);
                    total += estimate_text_tokens(&input.to_string());
                }
                ContentBlock::ToolResult { content, .. } => {
                    total += estimate_text_tokens(content);
                }
            }
        }
        total
    }
}

/// Estimate tokens for a bare string with the same heuristic as messages.
pub fn estimate_text_tokens(text: &str) -> u64 {
    let mut ascii: u64 = 0;
    let mut wide: u64 = 0;
    for ch in text.chars() {
        if ch.is_ascii() {
            ascii += 1;
        } else {
            wide += 1;
        }
    }
    let ascii_tokens = ascii.div_ceil(4);
    let wide_tokens = wide.div_ceil(2);
    (ascii_tokens + wide_tokens).max(1)
}

/// Token accounting reported by a provider for one completion.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub cache_write_tokens: u64,
    #[serde(default)]
    pub reasoning_tokens: u64,
}

impl Usage {
    /// Accumulate another usage record into this one.
    pub fn merge(&mut self, other: Usage) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(other.cache_read_tokens);
        self.cache_write_tokens = self
            .cache_write_tokens
            .saturating_add(other.cache_write_tokens);
        self.reasoning_tokens = self.reasoning_tokens.saturating_add(other.reasoning_tokens);
    }

    /// Total billable tokens across the prompt and the completion.
    pub fn total(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_write_tokens)
    }
}

/// Why a model turn ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    /// Natural stop.
    Stop,
    /// The model is waiting on tool results.
    ToolUse,
    /// Output token cap reached.
    Length,
    /// Provider content filter stopped generation.
    ContentFilter,
    /// Provider reported an error mid-stream.
    Error,
    /// Anything provider specific, preserved verbatim for diagnostics.
    Other(String),
}

impl FinishReason {
    /// Normalize the OpenAI `finish_reason` vocabulary.
    pub fn from_openai(value: &str) -> Self {
        match value {
            "stop" => FinishReason::Stop,
            "tool_calls" | "function_call" => FinishReason::ToolUse,
            "length" => FinishReason::Length,
            "content_filter" => FinishReason::ContentFilter,
            "error" => FinishReason::Error,
            other => FinishReason::Other(other.to_string()),
        }
    }

    /// Normalize the Anthropic `stop_reason` vocabulary.
    pub fn from_anthropic(value: &str) -> Self {
        match value {
            "end_turn" | "stop_sequence" => FinishReason::Stop,
            "tool_use" => FinishReason::ToolUse,
            "max_tokens" => FinishReason::Length,
            "refusal" => FinishReason::ContentFilter,
            other => FinishReason::Other(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn content_blocks_round_trip_through_json() {
        let blocks = vec![
            ContentBlock::text("analysing"),
            ContentBlock::Thinking {
                text: "internal".into(),
            },
            ContentBlock::ToolUse {
                id: "call_1".into(),
                name: "fs.read".into(),
                input: json!({"path": "README.md"}),
            },
            ContentBlock::ToolResult {
                tool_use_id: "call_1".into(),
                content: "done".into(),
                is_error: false,
            },
        ];
        let message = Message::assistant(blocks.clone());
        let encoded = serde_json::to_string(&message).expect("serialize");
        let decoded: Message = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded.blocks, blocks);
        assert_eq!(decoded.role, Role::Assistant);
    }

    #[test]
    fn token_estimate_scales_with_content() {
        let short = Message::user("hello");
        let long = Message::user("hello ".repeat(400));
        assert!(long.estimate_tokens() > short.estimate_tokens() * 50);
        assert!(short.estimate_tokens() >= 5);
    }

    #[test]
    fn finish_reasons_normalize() {
        assert_eq!(
            FinishReason::from_openai("tool_calls"),
            FinishReason::ToolUse
        );
        assert_eq!(FinishReason::from_openai("length"), FinishReason::Length);
        assert_eq!(FinishReason::from_anthropic("end_turn"), FinishReason::Stop);
        assert_eq!(
            FinishReason::from_anthropic("tool_use"),
            FinishReason::ToolUse
        );
        assert_eq!(
            FinishReason::from_anthropic("something_new"),
            FinishReason::Other("something_new".into())
        );
    }

    #[test]
    fn usage_merges_saturating() {
        let mut a = Usage {
            input_tokens: 10,
            output_tokens: 5,
            ..Usage::default()
        };
        a.merge(Usage {
            input_tokens: 1,
            output_tokens: 2,
            cache_read_tokens: 3,
            ..Usage::default()
        });
        assert_eq!(a.input_tokens, 11);
        assert_eq!(a.output_tokens, 7);
        assert_eq!(a.cache_read_tokens, 3);
        assert_eq!(a.total(), 18);
    }
}
