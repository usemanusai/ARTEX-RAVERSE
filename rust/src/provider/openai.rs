//! OpenAI-compatible chat completions: streaming and non-streaming.
//!
//! "OpenAI-compatible" covers OpenAI itself, Azure-style gateways, vLLM, LM
//! Studio, OpenRouter and Ollama's `/v1` surface. The adapter therefore treats
//! every optional field defensively: content may arrive as a string or as an
//! array of parts, reasoning may be `reasoning_content` or `reasoning`, tool
//! arguments may be delivered in fragments, and usage may be absent until the
//! final chunk.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use futures::StreamExt;
use serde_json::{Map, Value, json};
use tokio_util::sync::CancellationToken;

use crate::config::ProviderConfig;
use crate::error::{HarnessError, ProviderErrorKind, Result};
use crate::model::{ContentBlock, FinishReason, Role, Usage};
use crate::redact::Redactor;
use crate::secret::Secret;
use crate::telemetry;

use super::sse::SseDecoder;
use super::{
    CompletionRequest, CompletionResponse, Provider, ProviderEvent, StreamSink, ToolChoice,
    bearer_value, join_url, send_with_retry,
};

/// Maximum characters of streamed text accepted for one reply. This is a
/// safety valve against a runaway endpoint, not a normal limit.
const MAX_STREAM_CHARS: usize = 16 * 1024 * 1024;

/// OpenAI-dialect provider.
pub struct OpenAiProvider {
    name: String,
    config: ProviderConfig,
    api_key: Secret,
    headers: BTreeMap<String, String>,
    http: reqwest::Client,
    redactor: Arc<Redactor>,
}

impl OpenAiProvider {
    /// Construct a provider from validated configuration.
    pub fn new(
        name: String,
        config: ProviderConfig,
        api_key: Secret,
        headers: BTreeMap<String, String>,
        http: reqwest::Client,
        redactor: Arc<Redactor>,
    ) -> Self {
        OpenAiProvider {
            name,
            config,
            api_key,
            headers,
            http,
            redactor,
        }
    }

    fn endpoint(&self) -> String {
        if self.config.base_url.ends_with("/chat/completions") {
            self.config.base_url.clone()
        } else {
            join_url(&self.config.base_url, "chat/completions")
        }
    }

    fn request_builder(&self, body: &Value) -> reqwest::RequestBuilder {
        let mut builder = self
            .http
            .post(self.endpoint())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .timeout(std::time::Duration::from_secs(
                self.config.timeout_secs.max(1),
            ));
        if let Some(value) = bearer_value(&self.api_key) {
            builder = builder.header(reqwest::header::AUTHORIZATION, value);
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
        body.insert(
            "messages".to_string(),
            json!(self.build_messages(request, &names)),
        );
        body.insert("max_tokens".to_string(), json!(request.max_output_tokens));
        body.insert("stream".to_string(), json!(request.stream));
        if request.stream {
            body.insert("stream_options".to_string(), json!({"include_usage": true}));
        }
        if let Some(temperature) = request.temperature {
            body.insert("temperature".to_string(), json!(temperature));
        }
        if !request.stop.is_empty() {
            body.insert("stop".to_string(), json!(request.stop));
        }
        if !request.tools.is_empty() {
            let tools: Vec<Value> = request
                .tools
                .iter()
                .map(|tool| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": names.wire(&tool.name),
                            "description": tool.description,
                            "parameters": tool.input_schema,
                        }
                    })
                })
                .collect();
            body.insert("tools".to_string(), json!(tools));
            body.insert(
                "tool_choice".to_string(),
                match &request.tool_choice {
                    ToolChoice::Auto => json!("auto"),
                    ToolChoice::Required => json!("required"),
                    ToolChoice::None => json!("none"),
                    ToolChoice::Tool(name) => json!({
                        "type": "function",
                        "function": {"name": names.wire(name)}
                    }),
                },
            );
        } else {
            body.insert("tool_choice".to_string(), json!("none"));
        }
        Value::Object(body)
    }

    fn build_messages(
        &self,
        request: &CompletionRequest,
        names: &super::ToolNameMap,
    ) -> Vec<Value> {
        let mut out = Vec::new();
        if !request.system.trim().is_empty() {
            out.push(json!({"role": "system", "content": request.system}));
        }
        for message in &request.messages {
            match message.role {
                Role::System => {
                    let text = message.visible_text();
                    if !text.trim().is_empty() {
                        out.push(json!({"role": "system", "content": text}));
                    }
                }
                Role::User => out.push(json!({
                    "role": "user",
                    "content": content_to_openai(&message.blocks),
                })),
                Role::Assistant => {
                    let mut entry = Map::new();
                    entry.insert("role".to_string(), json!("assistant"));
                    let text = message.visible_text();
                    entry.insert(
                        "content".to_string(),
                        if text.is_empty() {
                            Value::Null
                        } else {
                            json!(text)
                        },
                    );
                    let calls: Vec<Value> = message
                        .tool_uses()
                        .map(|(id, name, input)| {
                            json!({
                                "id": id,
                                "type": "function",
                                "function": {
                                    "name": names.wire(name),
                                    "arguments": serde_json::to_string(input)
                                        .unwrap_or_else(|_| "{}".to_string()),
                                }
                            })
                        })
                        .collect();
                    if !calls.is_empty() {
                        entry.insert("tool_calls".to_string(), json!(calls));
                    }
                    if entry.get("content").and_then(Value::as_str).is_none()
                        && entry.get("tool_calls").is_none()
                    {
                        continue;
                    }
                    out.push(Value::Object(entry));
                }
                Role::Tool => {
                    for block in &message.blocks {
                        if let ContentBlock::ToolResult {
                            tool_use_id,
                            content,
                            ..
                        } = block
                        {
                            out.push(json!({
                                "role": "tool",
                                "tool_call_id": tool_use_id,
                                "content": content,
                            }));
                        }
                    }
                }
            }
        }
        out
    }
}

fn content_to_openai(blocks: &[ContentBlock]) -> Value {
    let texts: Vec<&str> = blocks
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    if texts.len() == 1 {
        return json!(texts[0]);
    }
    let parts: Vec<Value> = texts
        .into_iter()
        .map(|text| json!({"type": "text", "text": text}))
        .collect();
    json!(parts)
}

#[async_trait]
impl Provider for OpenAiProvider {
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
        "openai"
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

impl OpenAiProvider {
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
        if let Some(error) = value.get("error") {
            return Err(HarnessError::Provider {
                provider: self.name.clone(),
                kind: ProviderErrorKind::Request,
                message: self.redactor.redact(&super::extract_error_value(error)),
                retryable: false,
                status: None,
            });
        }
        parse_completion(&value, &self.name)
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
        let mut done = false;

        while !done {
            let next = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    return Err(HarnessError::Cancelled { reason: "completion stream cancelled".to_string() });
                }
                item = stream.next() => item,
            };
            let chunk = match next {
                Some(Ok(chunk)) => chunk,
                Some(Err(err)) => {
                    return Err(HarnessError::Provider {
                        provider: self.name.clone(),
                        kind: if err.is_timeout() {
                            ProviderErrorKind::Timeout
                        } else {
                            ProviderErrorKind::Transport
                        },
                        message: self.redactor.redact(&format!("stream error: {err}")),
                        retryable: false,
                        status: None,
                    });
                }
                None => break,
            };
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
                if data == "[DONE]" {
                    done = true;
                    break;
                }
                if event.event == "error" {
                    return Err(HarnessError::Provider {
                        provider: self.name.clone(),
                        kind: ProviderErrorKind::Server,
                        message: self.redactor.redact(&extract_stream_error(data)),
                        retryable: false,
                        status: None,
                    });
                }
                let value: Value = match serde_json::from_str(data) {
                    Ok(value) => value,
                    Err(_) => continue,
                };
                if let Some(error) = value.get("error") {
                    return Err(HarnessError::Provider {
                        provider: self.name.clone(),
                        kind: ProviderErrorKind::Server,
                        message: self.redactor.redact(&super::extract_error_value(error)),
                        retryable: false,
                        status: None,
                    });
                }
                if let Some(chunk_model) = value.get("model").and_then(Value::as_str)
                    && !chunk_model.is_empty()
                {
                    model = chunk_model.to_string();
                }
                if let Some(chunk_usage) = value.get("usage").filter(|u| !u.is_null()) {
                    usage = merge_usage(usage, chunk_usage);
                    sink.emit(ProviderEvent::Usage(usage));
                }
                let choice = match value.get("choices").and_then(|c| c.get(0)) {
                    Some(choice) => choice,
                    None => continue,
                };
                if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
                    finish = Some(FinishReason::from_openai(reason));
                }
                let delta = match choice.get("delta") {
                    Some(delta) => delta,
                    None => match choice.get("message") {
                        Some(message) => message,
                        None => continue,
                    },
                };
                if let Some(reasoning) = delta
                    .get("reasoning_content")
                    .or_else(|| delta.get("reasoning"))
                    .and_then(Value::as_str)
                    && !reasoning.is_empty()
                {
                    thinking.push_str(reasoning);
                    sink.emit(ProviderEvent::Thinking(reasoning.to_string()));
                }
                if let Some(content) = delta.get("content")
                    && let Some(text_delta) = content_text(content)
                    && !text_delta.is_empty()
                {
                    text.push_str(&text_delta);
                    sink.emit(ProviderEvent::Text(text_delta));
                }
                if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
                    for call in calls {
                        let index = call.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                        let entry = tools
                            .entry(index)
                            .or_insert_with(|| ToolAccumulator::new(index));
                        if !tool_order.contains(&index) {
                            tool_order.push(index);
                        }
                        if let Some(id) = call.get("id").and_then(Value::as_str)
                            && !id.is_empty()
                        {
                            entry.id = id.to_string();
                        }
                        if let Some(function) = call.get("function") {
                            if let Some(name) = function.get("name").and_then(Value::as_str)
                                && !name.is_empty()
                                && entry.name.is_empty()
                            {
                                entry.name = name.to_string();
                                sink.emit(ProviderEvent::ToolCallStarted {
                                    id: entry.id.clone(),
                                    name: entry.name.clone(),
                                });
                            }
                            if let Some(arguments) =
                                function.get("arguments").and_then(Value::as_str)
                                && !arguments.is_empty()
                            {
                                entry.arguments.push_str(arguments);
                                sink.emit(ProviderEvent::ToolCallDelta {
                                    id: entry.id.clone(),
                                    delta: arguments.to_string(),
                                });
                            }
                        }
                        if let Some(function) = call.get("function_call") {
                            if let Some(name) = function.get("name").and_then(Value::as_str) {
                                entry.name = name.to_string();
                            }
                            if let Some(arguments) =
                                function.get("arguments").and_then(Value::as_str)
                            {
                                entry.arguments.push_str(arguments);
                            }
                        }
                    }
                }
                if text.len() > MAX_STREAM_CHARS || thinking.len() > MAX_STREAM_CHARS {
                    return Err(HarnessError::ProviderProtocol {
                        provider: self.name.clone(),
                        message: "streamed output exceeded the safety limit".to_string(),
                    });
                }
            }
        }

        // A final event may lack the terminating blank line.
        if let Some(last) = decoder.finish()
            && let Ok(value) = serde_json::from_str::<Value>(last.data.trim())
            && let Some(chunk_usage) = value.get("usage").filter(|u| !u.is_null())
        {
            usage = merge_usage(usage, chunk_usage);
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

/// Accumulates a streamed tool call.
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
            format!("call_{}", self.index)
        } else {
            self.id
        };
        let input = parse_arguments(&self.arguments);
        ContentBlock::ToolUse {
            id,
            name: self.name,
            input,
        }
    }
}

/// Parse streamed tool arguments. Invalid JSON is preserved verbatim so the
/// harness can report a precise tool-input error instead of inventing input.
pub fn parse_arguments(raw: &str) -> Value {
    if raw.trim().is_empty() {
        return json!({});
    }
    match serde_json::from_str::<Value>(raw) {
        Ok(value) => value,
        Err(_) => Value::String(raw.to_string()),
    }
}

fn content_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Array(parts) => {
            let mut out = String::new();
            for part in parts {
                match part {
                    Value::String(text) => out.push_str(text),
                    Value::Object(object) => {
                        if let Some(text) = object.get("text").and_then(Value::as_str) {
                            out.push_str(text);
                        }
                    }
                    _ => {}
                }
            }
            Some(out)
        }
        _ => None,
    }
}

fn merge_usage(current: Usage, value: &Value) -> Usage {
    let input = value
        .get("prompt_tokens")
        .or_else(|| value.get("input_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output = value
        .get("completion_tokens")
        .or_else(|| value.get("output_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cached = value
        .pointer("/prompt_tokens_details/cached_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let reasoning = value
        .pointer("/completion_tokens_details/reasoning_tokens")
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
        cache_read_tokens: cached.max(current.cache_read_tokens),
        cache_write_tokens: current.cache_write_tokens,
        reasoning_tokens: reasoning.max(current.reasoning_tokens),
    }
}

fn extract_stream_error(data: &str) -> String {
    match serde_json::from_str::<Value>(data) {
        Ok(value) => super::extract_error_value(value.get("error").unwrap_or(&value)),
        Err(_) => data.chars().take(400).collect(),
    }
}

/// Parse a non-streaming chat completion response.
pub fn parse_completion(value: &Value, provider: &str) -> Result<CompletionResponse> {
    let choice = value
        .get("choices")
        .and_then(|choices| choices.get(0))
        .ok_or_else(|| HarnessError::ProviderProtocol {
            provider: provider.to_string(),
            message: format!(
                "response has no choices: {}",
                value.to_string().chars().take(300).collect::<String>()
            ),
        })?;
    let message = choice.get("message").cloned().unwrap_or(Value::Null);
    let mut blocks = Vec::new();
    if let Some(reasoning) = message
        .get("reasoning_content")
        .or_else(|| message.get("reasoning"))
        .and_then(Value::as_str)
        && !reasoning.is_empty()
    {
        blocks.push(ContentBlock::Thinking {
            text: reasoning.to_string(),
        });
    }
    if let Some(content) = message.get("content")
        && let Some(text) = content_text(content)
        && !text.is_empty()
    {
        blocks.push(ContentBlock::Text { text });
    }
    if let Some(calls) = message.get("tool_calls").and_then(Value::as_array) {
        for (index, call) in calls.iter().enumerate() {
            let id = call
                .get("id")
                .and_then(Value::as_str)
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("call_{index}"));
            let function = call.get("function").cloned().unwrap_or(Value::Null);
            let name = function
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let arguments = function
                .get("arguments")
                .and_then(Value::as_str)
                .unwrap_or("{}");
            blocks.push(ContentBlock::ToolUse {
                id,
                name,
                input: parse_arguments(arguments),
            });
        }
    }
    if let Some(call) = message.get("function_call") {
        let name = call
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let arguments = call
            .get("arguments")
            .and_then(Value::as_str)
            .unwrap_or("{}");
        blocks.push(ContentBlock::ToolUse {
            id: "call_legacy_0".to_string(),
            name,
            input: parse_arguments(arguments),
        });
    }
    if blocks.is_empty() {
        // A refusal is a valid terminal response.
        if let Some(refusal) = message.get("refusal").and_then(Value::as_str) {
            blocks.push(ContentBlock::Text {
                text: refusal.to_string(),
            });
        } else {
            return Err(HarnessError::ProviderProtocol {
                provider: provider.to_string(),
                message: "response contained no text or tool calls".to_string(),
            });
        }
    }
    let usage = value
        .get("usage")
        .map(|usage| merge_usage(Usage::default(), usage))
        .unwrap_or_default();
    let finish_reason = choice
        .get("finish_reason")
        .and_then(Value::as_str)
        .map(FinishReason::from_openai)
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
    use crate::model::Message;
    use crate::provider::ToolDefinition;

    fn provider() -> OpenAiProvider {
        OpenAiProvider::new(
            "local".to_string(),
            ProviderConfig {
                model: "test-model".to_string(),
                base_url: "http://localhost:9999/v1".to_string(),
                context_window: 8192,
                max_output_tokens: 1024,
                ..ProviderConfig::default()
            },
            Secret::new("test-key"),
            BTreeMap::new(),
            reqwest::Client::new(),
            Arc::new(Redactor::new(&[]).expect("redactor")),
        )
    }

    fn request() -> CompletionRequest {
        CompletionRequest {
            model: "test-model".to_string(),
            system: "be precise".to_string(),
            messages: vec![
                Message::user("hello"),
                Message::assistant(vec![ContentBlock::ToolUse {
                    id: "call_1".to_string(),
                    name: "fs.read".to_string(),
                    input: json!({"path": "a.txt"}),
                }]),
                Message::tool_result("call_1", "contents", false),
            ],
            tools: vec![ToolDefinition {
                name: "fs.read".to_string(),
                description: "read a file".to_string(),
                input_schema: json!({"type": "object", "properties": {"path": {"type": "string"}}}),
            }],
            max_output_tokens: 512,
            temperature: Some(0.1),
            stop: vec!["STOP".to_string()],
            tool_choice: ToolChoice::Auto,
            stream: true,
        }
    }

    #[test]
    fn request_body_has_expected_shape() {
        let provider = provider();
        let body = provider.build_body(&request());
        assert_eq!(body["model"], "test-model");
        assert_eq!(body["stream"], true);
        assert_eq!(body["max_tokens"], 512);
        let temperature = body["temperature"].as_f64().expect("temperature");
        assert!((temperature - 0.1).abs() < 1e-6);
        assert_eq!(body["tool_choice"], "auto");
        assert_eq!(body["tools"][0]["function"]["name"], "fs_read");
        assert_eq!(body["stream_options"]["include_usage"], true);
        let messages = body["messages"].as_array().expect("messages");
        assert_eq!(messages[0]["role"], "system");
        assert_eq!(messages[1]["role"], "user");
        assert_eq!(messages[2]["role"], "assistant");
        assert_eq!(messages[2]["tool_calls"][0]["id"], "call_1");
        assert_eq!(messages[3]["role"], "tool");
        assert_eq!(messages[3]["tool_call_id"], "call_1");
    }

    #[test]
    fn tool_choice_none_applies_without_tools() {
        let provider = provider();
        let mut request = request();
        request.tools.clear();
        request.tool_choice = ToolChoice::Required;
        let body = provider.build_body(&request);
        assert_eq!(body["tool_choice"], "none");
        assert!(body.get("tools").is_none());
    }

    #[test]
    fn parses_non_streaming_completion_with_tool_call() {
        let value = json!({
            "model": "test-model",
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "reading",
                    "tool_calls": [{
                        "id": "call_9",
                        "type": "function",
                        "function": {"name": "fs.read", "arguments": "{\"path\":\"a.txt\"}"}
                    }]
                },
                "finish_reason": "tool_calls"
            }],
            "usage": {"prompt_tokens": 120, "completion_tokens": 30, "prompt_tokens_details": {"cached_tokens": 40}}
        });
        let response = parse_completion(&value, "local").expect("parse");
        assert_eq!(response.finish_reason, FinishReason::ToolUse);
        assert_eq!(response.usage.input_tokens, 120);
        assert_eq!(response.usage.output_tokens, 30);
        assert_eq!(response.usage.cache_read_tokens, 40);
        assert_eq!(response.blocks.len(), 2);
        match &response.blocks[1] {
            ContentBlock::ToolUse { id, name, input } => {
                assert_eq!(id, "call_9");
                assert_eq!(name, "fs.read");
                assert_eq!(input["path"], "a.txt");
            }
            other => panic!("unexpected block: {other:?}"),
        }
    }

    #[test]
    fn parses_array_content_and_reasoning() {
        let value = json!({
            "choices": [{
                "message": {
                    "content": [{"type": "text", "text": "part one "}, {"type": "text", "text": "part two"}],
                    "reasoning_content": "thinking hard"
                },
                "finish_reason": "stop"
            }]
        });
        let response = parse_completion(&value, "local").expect("parse");
        assert_eq!(response.blocks.len(), 2);
        match &response.blocks[0] {
            ContentBlock::Thinking { text } => assert_eq!(text, "thinking hard"),
            other => panic!("unexpected: {other:?}"),
        }
        match &response.blocks[1] {
            ContentBlock::Text { text } => assert_eq!(text, "part one part two"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn refusal_is_a_valid_terminal_response() {
        let value = json!({
            "choices": [{"message": {"refusal": "I cannot help with that"}, "finish_reason": "stop"}]
        });
        let response = parse_completion(&value, "local").expect("parse");
        assert_eq!(response.blocks.len(), 1);
    }

    #[test]
    fn empty_response_is_a_protocol_error() {
        let value = json!({"choices": [{"message": {"content": ""}, "finish_reason": "stop"}]});
        assert!(matches!(
            parse_completion(&value, "local"),
            Err(HarnessError::ProviderProtocol { .. })
        ));
        let value = json!({"choices": []});
        assert!(matches!(
            parse_completion(&value, "local"),
            Err(HarnessError::ProviderProtocol { .. })
        ));
    }

    #[test]
    fn invalid_tool_arguments_are_preserved() {
        assert_eq!(
            parse_arguments("not json"),
            Value::String("not json".to_string())
        );
        assert_eq!(parse_arguments(""), json!({}));
        assert_eq!(parse_arguments("{\"a\":1}"), json!({"a": 1}));
    }

    #[test]
    fn usage_merging_keeps_previous_values_when_absent() {
        let current = Usage {
            input_tokens: 10,
            output_tokens: 5,
            ..Usage::default()
        };
        let merged = merge_usage(current, &json!({"completion_tokens": 9}));
        assert_eq!(merged.input_tokens, 10);
        assert_eq!(merged.output_tokens, 9);
    }

    #[test]
    fn tool_accumulator_builds_block() {
        let mut accumulator = ToolAccumulator::new(2);
        accumulator.name = "fs.write".to_string();
        accumulator.arguments = "{\"path\":\"b.txt\",\"content\":\"x\"}".to_string();
        match accumulator.into_block() {
            ContentBlock::ToolUse { id, name, input } => {
                assert_eq!(id, "call_2");
                assert_eq!(name, "fs.write");
                assert_eq!(input["content"], "x");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }
}
