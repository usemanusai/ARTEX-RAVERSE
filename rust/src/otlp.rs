//! OpenTelemetry (OTLP) trace export over HTTP/JSON.
//!
//! The exporter sends one `resourceSpans` envelope per finished span to
//! `${endpoint}/v1/traces`, using the OTLP/HTTP JSON encoding. It is optional:
//! without an endpoint the harness keeps its in-memory metrics only, and a
//! failed export is logged once rather than retried in the turn path.

use std::time::Duration;

use chrono::Utc;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

/// One finished span.
pub struct SpanRecord {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub name: String,
    pub started_ns: u128,
    pub ended_ns: u128,
    pub attributes: Vec<(String, String)>,
    pub error: bool,
}

/// Optional exporter bound to one OTLP/HTTP endpoint.
pub struct OtlpExporter {
    endpoint: String,
    service_name: String,
    timeout: Duration,
    client: reqwest::Client,
    queue: mpsc::UnboundedSender<SpanRecord>,
}

/// Start the exporter and its background sender when configured.
pub fn start(
    endpoint: Option<String>,
    service_name: String,
    timeout_secs: u64,
    client: reqwest::Client,
) -> Option<std::sync::Arc<OtlpExporter>> {
    let endpoint = endpoint
        .map(|value| value.trim().trim_end_matches('/').to_string())
        .filter(|value| !value.is_empty());
    let endpoint = endpoint?;
    let (queue, mut receiver) = mpsc::unbounded_channel::<SpanRecord>();
    let exporter = OtlpExporter {
        endpoint: endpoint.clone(),
        service_name,
        timeout: Duration::from_secs(timeout_secs.max(1)),
        client,
        queue,
    };
    let client = exporter.client.clone();
    let service = exporter.service_name.clone();
    let timeout = exporter.timeout;
    tokio::spawn(async move {
        while let Some(span) = receiver.recv().await {
            let body = envelope(&service, &span);
            let url = format!("{}/v1/traces", endpoint);
            match client
                .post(&url)
                .timeout(timeout)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .json(&body)
                .send()
                .await
            {
                Ok(response) if !response.status().is_success() => {
                    tracing::warn!(
                        status = response.status().as_u16(),
                        "OTLP endpoint rejected a span"
                    );
                }
                Err(err) => {
                    tracing::warn!(error = %err, "OTLP span export failed");
                }
                _ => {}
            }
        }
    });
    Some(std::sync::Arc::new(exporter))
}

impl OtlpExporter {
    /// Queue one finished span for export.
    pub fn record(&self, span: SpanRecord) {
        let _ = self.queue.send(span);
    }

    /// Build IDs for a new trace and root span.
    pub fn new_ids() -> (String, String) {
        (hex_id(16), hex_id(8))
    }

    /// Endpoint the exporter posts to.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

/// Encode one span as an OTLP/HTTP JSON envelope.
fn envelope(service_name: &str, span: &SpanRecord) -> Value {
    let attributes: Vec<Value> = span
        .attributes
        .iter()
        .map(|(key, value)| {
            json!({
                "key": key,
                "value": {"stringValue": value},
            })
        })
        .collect();
    let mut fields = json!({
        "traceId": span.trace_id,
        "spanId": span.span_id,
        "name": span.name,
        "kind": 1,
        "startTimeUnixNano": span.started_ns.to_string(),
        "endTimeUnixNano": span.ended_ns.to_string(),
        "attributes": attributes,
        "status": {"code": if span.error { 2 } else { 1 }},
    });
    if let Some(parent) = &span.parent_span_id {
        fields
            .as_object_mut()
            .expect("span object")
            .insert("parentSpanId".to_string(), json!(parent));
    }
    json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    {"key": "service.name", "value": {"stringValue": service_name}},
                    {"key": "telemetry.sdk.name", "value": {"stringValue": "artex-universal"}},
                ]
            },
            "scopeSpans": [{
                "scope": {"name": "artex-universal"},
                "spans": [fields]
            }]
        }]
    })
}

/// A trace id or span id as lowercase hex.
pub fn hex_id(bytes: usize) -> String {
    let uuid = Uuid::now_v7();
    let raw = uuid.as_bytes();
    let mut out = String::new();
    for byte in raw.iter().take(bytes) {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

/// Epoch nanoseconds for span timestamps.
pub fn epoch_ns() -> u128 {
    Utc::now().timestamp_nanos_opt().unwrap_or_default().max(0) as u128
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_has_otlp_shape() {
        let span = SpanRecord {
            trace_id: hex_id(16),
            span_id: hex_id(8),
            parent_span_id: None,
            name: "turn".to_string(),
            started_ns: 1,
            ended_ns: 2,
            attributes: vec![("session_id".to_string(), "s1".to_string())],
            error: false,
        };
        let body = envelope("artex", &span);
        let spans = &body["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(spans["name"], "turn");
        assert_eq!(spans["startTimeUnixNano"], "1");
        assert_eq!(spans["attributes"][0]["key"], "session_id");
        assert_eq!(
            body["resourceSpans"][0]["resource"]["attributes"][0]["key"],
            "service.name"
        );
    }
}
