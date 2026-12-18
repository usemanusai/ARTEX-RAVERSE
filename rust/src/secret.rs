//! Secret wrapper that cannot leak through formatting, serialization or logs.

use serde::{Deserialize, Serialize, Serializer};
use std::fmt;

/// A string that is secret by construction.
///
/// `Debug` and `Display` print a redaction marker, `Serialize` writes an empty
/// string, and the raw value is only reachable through [`Secret::expose`] at
/// call sites that immediately hand it to an HTTP client. Deserialization is
/// supported so configuration files can hold an empty placeholder, but secrets
/// are expected to arrive from the environment.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
#[derive(Default)]
pub struct Secret(String);

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str("")
    }
}

impl Secret {
    /// Wrap a raw secret value.
    pub fn new(value: impl Into<String>) -> Self {
        Secret(value.into())
    }

    /// Read the raw value. Call sites must not log or persist the result.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether the secret has no content.
    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }

    /// Number of bytes held, for diagnostics that must not reveal content.
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            f.write_str("Secret(<unset>)")
        } else {
            write!(f, "Secret(<redacted {} bytes>)", self.0.len())
        }
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Secret::new(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_and_display_do_not_reveal_content() {
        let secret = Secret::new("sk-live-super-secret-value");
        let debug = format!("{secret:?}");
        let display = format!("{secret}");
        assert!(!debug.contains("super-secret"));
        assert!(!display.contains("super-secret"));
        assert!(debug.contains("redacted"));
        assert_eq!(display, "[redacted]");
        assert_eq!(secret.expose(), "sk-live-super-secret-value");
    }

    #[test]
    fn serialization_never_writes_the_value() {
        let secret = Secret::new("hunter2");
        let json = serde_json::to_string(&secret).expect("serialize");
        assert_eq!(json, "\"\"");
    }
}
