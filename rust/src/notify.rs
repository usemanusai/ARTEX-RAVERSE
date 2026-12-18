//! Webhook notifications.
//!
//! A deployment can point the harness at one HTTP endpoint and receive a JSON
//! envelope for terminal events. Delivery is best-effort and never changes the
//! turn outcome: a failed webhook is logged, not retried forever, because the
//! durable transcript and audit chain are the source of truth.

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::Utc;
use serde_json::{Value, json};

use crate::config::NotifyConfig;
use crate::redact::Redactor;
use crate::secret::Secret;

/// Event names a deployment can subscribe to.
pub const SUPPORTED_EVENTS: &[&str] = &[
    "turn.completed",
    "turn.failed",
    "approval.requested",
    "approval.decided",
];

/// One configured webhook destination.
pub struct Notifier {
    url: Secret,
    headers: BTreeMap<String, String>,
    events: Vec<String>,
    timeout: Duration,
    client: reqwest::Client,
    redactor: std::sync::Arc<Redactor>,
}

impl Notifier {
    /// Build a notifier when a webhook URL is configured.
    pub fn from_config(
        config: &NotifyConfig,
        client: reqwest::Client,
        redactor: std::sync::Arc<Redactor>,
    ) -> crate::error::Result<Option<Self>> {
        let Some(url) = config.webhook_url.clone() else {
            return Ok(None);
        };
        let headers = config.resolved_headers()?;
        let events: Vec<String> = if config.events.is_empty() {
            SUPPORTED_EVENTS
                .iter()
                .map(|event| (*event).to_string())
                .collect()
        } else {
            config
                .events
                .iter()
                .filter(|event| SUPPORTED_EVENTS.contains(&event.as_str()))
                .cloned()
                .collect()
        };
        if events.is_empty() {
            return Ok(None);
        }
        Ok(Some(Notifier {
            url,
            headers,
            events,
            timeout: Duration::from_secs(config.timeout_secs.max(1)),
            client,
            redactor,
        }))
    }

    /// Whether this destination subscribed to an event.
    pub fn subscribed(&self, event: &str) -> bool {
        self.events.iter().any(|candidate| candidate == event)
    }

    /// Deliver one envelope. Returns whether the endpoint accepted it.
    pub async fn send(&self, event: &str, payload: Value) -> bool {
        if !self.subscribed(event) {
            return false;
        }
        let body = json!({
            "event": event,
            "service": "artex-universal",
            "timestamp": Utc::now().to_rfc3339(),
            "payload": payload,
        });
        let mut builder = self
            .client
            .post(self.url.expose().to_string())
            .timeout(self.timeout)
            .json(&body);
        for (name, value) in &self.headers {
            builder = builder.header(name, value);
        }
        match builder.send().await {
            Ok(response) if response.status().is_success() => true,
            Ok(response) => {
                tracing::warn!(
                    event,
                    status = response.status().as_u16(),
                    "notification endpoint rejected the event"
                );
                false
            }
            Err(err) => {
                tracing::warn!(
                    event,
                    error = %self.redactor.redact(&err.to_string()),
                    "notification delivery failed"
                );
                false
            }
        }
    }
}
