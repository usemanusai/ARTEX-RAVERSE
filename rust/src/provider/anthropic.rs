//! Anthropic messages API: streaming and non-streaming.
//!
//! Anthropic differs from the OpenAI dialect in three ways the adapter has to
//! get right: the system prompt is a top-level field, tool results travel as
//! `user` content blocks addressed by `tool_use_id`, and tool arguments arrive
//! as `input_json_delta` fragments that are only valid once concatenated.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use futures::StreamExt;
use serde_json::{Map, Value, json};
use tokio_util::sync::CancellationToken;

use crate::config::ProviderConfig;
use crate::error::{HarnessError, ProviderErrorKind, Result};
use crate::model::{ContentBlock, FinishReason, Message, Role, Usage};
use crate::redact::Redactor;
use crate::secret::Secret;
use crate::telemetry;

use super::openai::parse_arguments;
use super::sse::SseDecoder;
use super::{
    CompletionRequest, CompletionResponse, Provider, ProviderEvent, StreamSink, ToolChoice,
    join_url, send_with_retry,
};

const MAX_STREAM_CHARS: usize = 16 * 1024 * 1024;

/// Anthropic-dialect provider.
pub struct AnthropicProvider {
    name: String,
    config: ProviderConfig,
    api_key: Secret,
    headers: BTreeMap<String, String>,
    http: reqwest::Client,
    redactor: Arc<Redactor>,
}

impl AnthropicProvider {
    /// Construct a provider from validated configuration.
    pub fn new(
        name: String,
        config: ProviderConfig,
        api_key: Secret,
        headers: BTreeMap<String, String>,
        http: reqwest::Client,
        redactor: Arc<Redactor>,
    ) -> Self {
        AnthropicProvider {
            name,
            config,
            api_key,
            headers,
            http,
            redactor,
        }
    }

    fn endpoint(&self) -> String {
        if self.config.base_url.ends_with("/messages") {
            self.config.base_url.clone()
        } else {
            join_url(&self.config.base_url, "messages")
        }
    }

    fn request_builder(&self, body: &Value) -> reqwest::RequestBuilder {
        let mut builder = self
            .http
            .post(self.endpoint())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(
                "anthropic-version",
                self.config
                    .api_version
                    .clone()
                    .unwrap_or_else(|| "2023-06-01".to_string()),
            )
            .timeout(std::time::Duration::from_secs(
                self.config.timeout_secs.max(1),
            ));
        if !self.api_key.is_empty() {
            builder = builder.header("x-api-key", self.api_key.expose().to_string());
        }
        for (name, value) in &self.headers {
            builder = builder.header(name, value);
        }
        builder.json(body)
    }

    fn build_body(&self, request: &CompletionRequest) -> Value {
        let names = super::ToolNameMap::build(&request.tools);
        let mut body = Map::new();
        body.insert("model".to_string(), json!(request.model));
        body.insert("max_tokens".to_string(), json!(request.max_output_tokens));
        body.insert("stream".to_string(), json!(request.stream));
        if !request.system.trim().is_empty() {
            body.insert(
                "system".to_string(),
                json!([{"type": "text", "text": request.system}]),
            );
        }
        body.insert(
            "messages".to_string(),
            json!(build_messages(&request.messages, &names)),
        );
        if !request.tools.is_empty() && request.tool_choice != ToolChoice::None {
            let tools: Vec<Value> = request
                .tools
                .iter()
                .map(|tool| {
                    json!({
                        "name": names.wire(&tool.name),
                        "description": tool.description,
                        "input_schema": tool.input_schema,
                    })
                })
                .collect();
            body.insert("tools".to_string(), json!(tools));
            let choice = match &request.tool_choice {
                ToolChoice::Auto => json!({"type": "auto"}),
                ToolChoice::Required => json!({"type": "any"}),
                ToolChoice::Tool(name) => json!({"type": "tool", "name": names.wire(name)}),
                ToolChoice::None => json!({"type": "auto"}),
            };
            body.insert("tool_choice".to_string(), choice);
        }
        if let Some(temperature) = request.temperature {
            body.insert("temperature".to_string(), json!(temperature));
        }
        if !request.stop.is_empty() {
            body.insert("stop_sequences".to_string(), json!(request.stop));
        }
        Value::Object(body)
    }

    async fn consume_json(&self, response: reqwest::Response) -> Result<CompletionResponse> {
        let body = response
            .text()
            .await
            .map_err(|err| HarnessError::Provider {
                provider: self.name.clone(),
                kind: ProviderErrorKind::Transport,
                message: self.redactor.redact(&format!("reading response: {err}")),
                retryable: false,
                status: None,
            })?;
        let value: Value =
            serde_json::from_str(&body).map_err(|err| HarnessError::ProviderProtocol {
                provider: self.name.clone(),
                message: format!(
                    "response is not JSON: {err}; body: {}",
                    self.redactor
                        .redact(&body.chars().take(400).collect::<String>())
                ),
            })?;
        if value.get("type").and_then(Value::as_str) == Some("error") {
            return Err(HarnessError::Provider {
                provider: self.name.clone(),
                kind: ProviderErrorKind::Request,
                message: self.redactor.redact(&super::extract_error_value(&value)),
                retryable: false,
                status: None,
            });
        }
        parse_message(&value, &self.name)
    }

    async fn consume_stream(
        &self,
        response: reqwest::Response,
        cancel: &CancellationToken,
        sink: &StreamSink,
    ) -> Result<CompletionResponse> {
        let mut decoder = SseDecoder::new();
        let mut stream = response.bytes_stream();
        let mut text = String::new();
        let mut thinking = String::new();
        let mut tools: BTreeMap<usize, ToolAccumulator> = BTreeMap::new();
        let mut tool_order: Vec<usize> = Vec::new();
        let mut usage = Usage::default();
        let mut finish: Option<FinishReason> = None;
        let mut model = self.config.model.clone();

        while let Some(next) = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err(HarnessError::Cancelled { reason: "completion stream cancelled".to_string() });
            }
            item = stream.next() => item,
        } {
            let chunk = next.map_err(|err| HarnessError::Provider {
                provider: self.name.clone(),
                kind: if err.is_timeout() {
                    ProviderErrorKind::Timeout
                } else {
                    ProviderErrorKind::Transport
                },
                message: self.redactor.redact(&format!("stream error: {err}")),
                retryable: false,
                status: None,
            })?;
            for event in decoder.push(&chunk) {
                if decoder.overflowed() {
                    return Err(HarnessError::ProviderProtocol {
                        provider: self.name.clone(),
                        message: "stream event exceeded the size limit".to_string(),
                    });
                }
                let data = event.data.trim();
                if data.is_empty() {
                    continue;
                }
                let value: Value = match serde_json::from_str(data) {
                    Ok(value) => value,
                    Err(_) => continue,
                };
                let event_type = value
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or(event.event.as_str());
                match event_type {
                    "error" => {
                        return Err(HarnessError::Provider {
                            provider: self.name.clone(),
                            kind: ProviderErrorKind::Server,
                            message: self.redactor.redact(&super::extract_error_value(&value)),
                            retryable: false,
                            status: None,
                        });
                    }
                    "message_start" => {
                        if let Some(message) = value.get("message") {
                            if let Some(chunk_model) = message.get("model").and_then(Value::as_str)
                                && !chunk_model.is_empty()
                            {
                                model = chunk_model.to_string();
                            }
                            if let Some(chunk_usage) = message.get("usage") {
                                usage = merge_usage(usage, chunk_usage);
                                sink.emit(ProviderEvent::Usage(usage));
                            }
                        }
                    }
                    "content_block_start" => {
                        let index =
                            value.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                        let block = value.get("content_block").cloned().unwrap_or(Value::Null);
                        let block_type = block.get("type").and_then(Value::as_str).unwrap_or("");
                        match block_type {
                            "tool_use" => {
                                let id = block
                                    .get("id")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_string();
                                let name = block
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_string();
                                let mut accumulator = ToolAccumulator::new(index);
                                accumulator.id = id.clone();
                                accumulator.name = name.clone();
                                if let Some(input) = block.get("input")
                                    && let Some(object) = input.as_object()
                                    && !object.is_empty()
                                {
                                    accumulator.arguments =
                                        serde_json::to_string(input).unwrap_or_default();
                                }
                                tools.insert(index, accumulator);
                                if !tool_order.contains(&index) {
                                    tool_order.push(index);
                                }
                                sink.emit(ProviderEvent::ToolCallStarted { id, name });
                            }
                            "text" => {
                                if let Some(initial) = block.get("text").and_then(Value::as_str)
                                    && !initial.is_empty()
                                {
                                    text.push_str(initial);
                                    sink.emit(ProviderEvent::Text(initial.to_string()));
                                }
                            }
                            "thinking" => {
                                if let Some(initial) = block.get("thinking").and_then(Value::as_str)
                                    && !initial.is_empty()
                                {
                                    thinking.push_str(initial);
                                    sink.emit(ProviderEvent::Thinking(initial.to_string()));
                                }
                            }
                            _ => {}
                        }
                    }
                    "content_block_delta" => {
                        let index =
                            value.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                        let delta = value.get("delta").cloned().unwrap_or(Value::Null);
                        match delta.get("type").and_then(Value::as_str).unwrap_or("") {
                            "text_delta" => {
                                if let Some(piece) = delta.get("text").and_then(Value::as_str)
                                    && !piece.is_empty()
                                {
                                    text.push_str(piece);
                                    sink.emit(ProviderEvent::Text(piece.to_string()));
                                }
                            }
                            "thinking_delta" => {
                                if let Some(piece) = delta.get("thinking").and_then(Value::as_str)
                                    && !piece.is_empty()
                                {
                                    thinking.push_str(piece);
                                    sink.emit(ProviderEvent::Thinking(piece.to_string()));
                                }
                            }
                            "input_json_delta" => {
                                if let Some(piece) =
                                    delta.get("partial_json").and_then(Value::as_str)
                                {
                                    let entry = tools
                                        .entry(index)
                                        .or_insert_with(|| ToolAccumulator::new(index));
                                    if !tool_order.contains(&index) {
                                        tool_order.push(index);
                                    }
                                    entry.arguments.push_str(piece);
                                    sink.emit(ProviderEvent::ToolCallDelta {
                                        id: entry.id.clone(),
                                        delta: piece.to_string(),
                                    });
                                }
                            }
                            "signature_delta" => {
                                // Thinking signatures are provider bookkeeping and
                                // are not resent by this harness.
                            }
                            _ => {}
                        }
                    }
                    "content_block_stop" => {}
                    "message_delta" => {
                        if let Some(delta) = value.get("delta")
                            && let Some(reason) = delta.get("stop_reason").and_then(Value::as_str)
                        {
                            finish = Some(FinishReason::from_anthropic(reason));
                        }
                        if let Some(chunk_usage) = value.get("usage") {
                            usage = merge_usage(usage, chunk_usage);
                            sink.emit(ProviderEvent::Usage(usage));
                        }
                    }
                    "message_stop" => {
                        break;
                    }
                    "ping" => {}
                    _ => {}
                }
                if text.len() > MAX_STREAM_CHARS || thinking.len() > MAX_STREAM_CHARS {
                    return Err(HarnessError::ProviderProtocol {
                        provider: self.name.clone(),
                        message: "streamed output exceeded the safety limit".to_string(),
                    });
                }
            }
        }

        let mut blocks = Vec::new();
        if !thinking.is_empty() {
            blocks.push(ContentBlock::Thinking { text: thinking });
        }
        if !text.is_empty() {
            blocks.push(ContentBlock::Text { text });
        }
        for index in tool_order {
            if let Some(accumulator) = tools.remove(&index) {
                blocks.push(accumulator.into_block());
            }
        }
        if blocks.is_empty() {
            return Err(HarnessError::ProviderProtocol {
                provider: self.name.clone(),
                message: "stream produced no content, text or tool calls".to_string(),
            });
        }
        let finish_reason = finish.unwrap_or_else(|| {
            if blocks
                .iter()
                .any(|block| matches!(block, ContentBlock::ToolUse { .. }))
            {
                FinishReason::ToolUse
            } else {
                FinishReason::Stop
            }
        });
        sink.emit(ProviderEvent::Usage(usage));
        Ok(CompletionResponse {
            model,
            blocks,
            usage,
            finish_reason,
        })
    }
}

#[async_trait]
impl Provider for AnthropicProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn model(&self) -> &str {
        &self.config.model
    }

    fn context_window(&self) -> u32 {
        self.config.context_window
    }

    fn max_output_tokens(&self) -> u32 {
        self.config.max_output_tokens
    }

    fn supports_streaming(&self) -> bool {
        self.config.stream
    }

    fn kind(&self) -> &'static str {
        "anthropic"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        cancel: CancellationToken,
        sink: StreamSink,
    ) -> Result<CompletionResponse> {
        let started = std::time::Instant::now();
        let names = super::ToolNameMap::build(&request.tools);
        let body = self.build_body(&request);
        let provider = self.name.clone();
        let response = send_with_retry(
            &provider,
            self.config.max_retries,
            &cancel,
            &self.redactor,
            || self.request_builder(&body),
        )
        .await?;
        let result = if request.stream {
            self.consume_stream(response, &cancel, &sink).await
        } else {
            self.consume_json(response).await
        }
        .map(|mut completion| {
            super::remap_tool_names(&mut completion.blocks, &names);
            completion
        });
        telemetry::record_provider_call(
            &self.name,
            request.model.as_str(),
            started.elapsed(),
            result.is_ok(),
        );
        result
    }
}

/// Convert neutral messages into Anthropic's alternating content arrays.
fn build_messages(messages: &[Message], names: &super::ToolNameMap) -> Vec<Value> {
    let mut out: Vec<(String, Vec<Value>)> = Vec::new();
    for message in messages {
        match message.role {
            Role::System => {
                let text = message.visible_text();
                if !text.trim().is_empty() {
                    push_content(&mut out, "user", json!({"type": "text", "text": text}));
                }
            }
            Role::User => {
                let mut blocks = Vec::new();
                for block in &message.blocks {
                    if let ContentBlock::Text { text } = block
                        && !text.is_empty()
                    {
                        blocks.push(json!({"type": "text", "text": text}));
                    }
                }
                if !blocks.is_empty() {
                    push_blocks(&mut out, "user", blocks);
                }
            }
            Role::Assistant => {
                let mut blocks = Vec::new();
                for block in &message.blocks {
                    match block {
                        ContentBlock::Text { text } if !text.is_empty() => {
                            blocks.push(json!({"type": "text", "text": text}));
                        }
                        ContentBlock::ToolUse { id, name, input } => {
                            blocks.push(json!({
                                "type": "tool_use",
                                "id": id,
                                "name": names.wire(name),
                                "input": input,
                            }));
                        }
                        // Thinking blocks require a provider signature that the
                        // harness does not persist, so they are not replayed.
                        _ => {}
                    }
                }
                if blocks.is_empty() {
                    // Anthropic rejects empty assistant content; skip such turns.
                    continue;
                }
                push_blocks(&mut out, "assistant", blocks);
            }
            Role::Tool => {
                let mut blocks = Vec::new();
                for block in &message.blocks {
                    if let ContentBlock::ToolResult {
                        tool_use_id,
                        content,
                        is_error,
                    } = block
                    {
                        blocks.push(json!({
                            "type": "tool_result",
                            "tool_use_id": tool_use_id,
                            "content": content,
                            "is_error": is_error,
                        }));
                    }
                }
                if !blocks.is_empty() {
                    push_blocks(&mut out, "user", blocks);
                }
            }
        }
    }
    out.into_iter()
        .map(|(role, blocks)| json!({"role": role, "content": blocks}))
        .collect()
}

fn push_content(out: &mut Vec<(String, Vec<Value>)>, role: &str, block: Value) {
    push_blocks(out, role, vec![block]);
}

fn push_blocks(out: &mut Vec<(String, Vec<Value>)>, role: &str, blocks: Vec<Value>) {
    if let Some((last_role, last_blocks)) = out.last_mut()
        && last_role == role
    {
        last_blocks.extend(blocks);
        return;
    }
    out.push((role.to_string(), blocks));
}

struct ToolAccumulator {
    index: usize,
    id: String,
    name: String,
    arguments: String,
}

impl ToolAccumulator {
    fn new(index: usize) -> Self {
        ToolAccumulator {
            index,
            id: String::new(),
            name: String::new(),
            arguments: String::new(),
        }
    }

    fn into_block(self) -> ContentBlock {
        let id = if self.id.is_empty() {
            format!("toolu_{}", self.index)
        } else {
            self.id
        };
        let input = if self.arguments.trim().is_empty() {
            json!({})
        } else {
            parse_arguments(&self.arguments)
        };
        ContentBlock::ToolUse {
            id,
            name: self.name,
            input,
        }
    }
}

fn merge_usage(current: Usage, value: &Value) -> Usage {
    let input = value
        .get("input_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output = value
        .get("output_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cache_read = value
        .get("cache_read_input_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cache_write = value
        .get("cache_creation_input_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Usage {
        input_tokens: if input > 0 {
            input
        } else {
            current.input_tokens
        },
        output_tokens: if output > 0 {
            output
        } else {
            current.output_tokens
        },
        cache_read_tokens: cache_read.max(current.cache_read_tokens),
        cache_write_tokens: cache_write.max(current.cache_write_tokens),
        reasoning_tokens: current.reasoning_tokens,
    }
}

/// Parse a non-streaming messages response.
pub fn parse_message(value: &Value, provider: &str) -> Result<CompletionResponse> {
    let content = value
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| HarnessError::ProviderProtocol {
            provider: provider.to_string(),
            message: format!(
                "response has no content array: {}",
                value.to_string().chars().take(300).collect::<String>()
            ),
        })?;
    let mut blocks = Vec::new();
    for block in content {
        match block.get("type").and_then(Value::as_str).unwrap_or("") {
            "text" => {
                if let Some(text) = block.get("text").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    blocks.push(ContentBlock::Text {
                        text: text.to_string(),
                    });
                }
            }
            "thinking" => {
                if let Some(text) = block.get("thinking").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    blocks.push(ContentBlock::Thinking {
                        text: text.to_string(),
                    });
                }
            }
            "tool_use" => {
                let id = block
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let name = block
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let input = block.get("input").cloned().unwrap_or_else(|| json!({}));
                blocks.push(ContentBlock::ToolUse { id, name, input });
            }
            _ => {}
        }
    }
    if blocks.is_empty() {
        return Err(HarnessError::ProviderProtocol {
            provider: provider.to_string(),
            message: "response contained no usable content blocks".to_string(),
        });
    }
    let usage = value
        .get("usage")
        .map(|usage| merge_usage(Usage::default(), usage))
        .unwrap_or_default();
    let finish_reason = value
        .get("stop_reason")
        .and_then(Value::as_str)
        .map(FinishReason::from_anthropic)
        .unwrap_or_else(|| {
            if blocks
                .iter()
                .any(|block| matches!(block, ContentBlock::ToolUse { .. }))
            {
                FinishReason::ToolUse
            } else {
                FinishReason::Stop
            }
        });
    let model = value
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Ok(CompletionResponse {
        model,
        blocks,
        usage,
        finish_reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::ToolDefinition;

    fn provider() -> AnthropicProvider {
        AnthropicProvider::new(
            "claude".to_string(),
            ProviderConfig {
                model: "claude-test".to_string(),
                base_url: "http://localhost:9999/v1".to_string(),
                api_version: Some("2023-06-01".to_string()),
                ..ProviderConfig::default()
            },
            Secret::new("key"),
            BTreeMap::new(),
            reqwest::Client::new(),
            Arc::new(Redactor::new(&[]).expect("redactor")),
        )
    }

    fn request() -> CompletionRequest {
        CompletionRequest {
            model: "claude-test".to_string(),
            system: "be careful".to_string(),
            messages: vec![
                Message::user("inspect"),
                Message::assistant(vec![
                    ContentBlock::text("checking"),
                    ContentBlock::ToolUse {
                        id: "toolu_1".to_string(),
                        name: "fs.read".to_string(),
                        input: json!({"path": "a.txt"}),
                    },
                ]),
                Message::tool_result("toolu_1", "data", false),
            ],
            tools: vec![ToolDefinition {
                name: "fs.read".to_string(),
                description: "read".to_string(),
                input_schema: json!({"type": "object", "properties": {"path": {"type": "string"}}}),
            }],
            max_output_tokens: 1024,
            temperature: Some(0.2),
            stop: vec!["END".to_string()],
            tool_choice: ToolChoice::Auto,
            stream: true,
        }
    }

    #[test]
    fn request_body_shape_matches_messages_api() {
        let body = provider().build_body(&request());
        assert_eq!(body["model"], "claude-test");
        assert_eq!(body["max_tokens"], 1024);
        assert_eq!(body["stream"], true);
        assert_eq!(body["system"][0]["text"], "be careful");
        assert_eq!(body["tools"][0]["name"], "fs_read");
        assert_eq!(body["tool_choice"]["type"], "auto");
        let messages = body["messages"].as_array().expect("messages");
        assert_eq!(messages[0]["role"], "user");
        assert_eq!(messages[1]["role"], "assistant");
        assert_eq!(messages[1]["content"][1]["type"], "tool_use");
        assert_eq!(messages[2]["role"], "user");
        assert_eq!(messages[2]["content"][0]["type"], "tool_result");
        assert_eq!(messages[2]["content"][0]["tool_use_id"], "toolu_1");
    }

    #[test]
    fn tool_choice_none_omits_tools() {
        let mut request = request();
        request.tool_choice = ToolChoice::None;
        let body = provider().build_body(&request);
        assert!(body.get("tools").is_none());
    }

    #[test]
    fn consecutive_same_role_messages_merge() {
        let messages = vec![Message::user("one"), Message::user("two")];
        let converted = build_messages(&messages, &crate::provider::ToolNameMap::default());
        assert_eq!(converted.len(), 1);
        assert_eq!(converted[0]["content"].as_array().expect("array").len(), 2);
    }

    #[test]
    fn parses_tool_use_and_usage() {
        let value = json!({
            "model": "claude-test",
            "content": [
                {"type": "text", "text": "reading"},
                {"type": "tool_use", "id": "toolu_2", "name": "fs.read", "input": {"path": "b.txt"}}
            ],
            "stop_reason": "tool_use",
            "usage": {
                "input_tokens": 90,
                "output_tokens": 20,
                "cache_read_input_tokens": 30,
                "cache_creation_input_tokens": 10
            }
        });
        let response = parse_message(&value, "claude").expect("parse");
        assert_eq!(response.finish_reason, FinishReason::ToolUse);
        assert_eq!(response.usage.input_tokens, 90);
        assert_eq!(response.usage.output_tokens, 20);
        assert_eq!(response.usage.cache_read_tokens, 30);
        assert_eq!(response.usage.cache_write_tokens, 10);
        assert_eq!(response.blocks.len(), 2);
    }

    #[test]
    fn empty_content_is_protocol_error() {
        let value = json!({"content": [], "stop_reason": "end_turn"});
        assert!(matches!(
            parse_message(&value, "claude"),
            Err(HarnessError::ProviderProtocol { .. })
        ));
    }

    #[test]
    fn accumulator_handles_missing_id_and_arguments() {
        let accumulator = ToolAccumulator::new(3);
        match accumulator.into_block() {
            ContentBlock::ToolUse { id, input, .. } => {
                assert_eq!(id, "toolu_3");
                assert_eq!(input, json!({}));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }
}
