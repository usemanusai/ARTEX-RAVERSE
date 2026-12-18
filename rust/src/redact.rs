//! Credential redaction for logs, audit records, provider errors and tool
//! output that crosses a trust boundary.
//!
//! The pattern set covers the credential families the harness realistically
//! encounters: model provider keys, source-control and package-registry
//! tokens, cloud provider keys, chat platform bot tokens, JWTs, bearer/basic
//! credentials inside URLs and headers, private key material, and generic
//! `key=value` assignments with high-entropy values. Redaction is applied
//! before data is written to the audit ledger or emitted as a log field.

use regex::{Regex, RegexBuilder};
use std::sync::OnceLock;

use crate::error::{HarnessError, Result};

#[derive(Debug)]
struct Pattern {
    name: &'static str,
    regex: Regex,
    replacement: String,
}

/// Compiled credential scanner.
#[derive(Debug)]
pub struct Redactor {
    patterns: Vec<Pattern>,
    extra: Vec<(String, Regex)>,
}

struct CompiledDefaults {
    patterns: Vec<Pattern>,
}

fn build(name: &'static str, pattern: &str, case_insensitive: bool) -> Result<Regex> {
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .multi_line(true)
        .dot_matches_new_line(false)
        .size_limit(4 * 1024 * 1024)
        .build()
        .map_err(|err| HarnessError::config(format!("redaction pattern `{name}`"), err.to_string()))
}

impl Redactor {
    /// Build a redactor with the full default pattern set plus caller patterns.
    pub fn new(extra_patterns: &[String]) -> Result<Self> {
        let defaults = default_patterns()?;
        let patterns = defaults
            .patterns
            .iter()
            .map(|p| Pattern {
                name: p.name,
                regex: p.regex.clone(),
                replacement: p.replacement.clone(),
            })
            .collect();
        let mut extra = Vec::with_capacity(extra_patterns.len());
        for (index, pattern) in extra_patterns.iter().enumerate() {
            let regex = RegexBuilder::new(pattern)
                .case_insensitive(false)
                .build()
                .map_err(|err| {
                    HarnessError::config(
                        format!("policy.redact_patterns[{index}]"),
                        err.to_string(),
                    )
                })?;
            extra.push((format!("custom-{index}"), regex));
        }
        Ok(Redactor { patterns, extra })
    }

    /// Replace every detected credential with a stable marker.
    pub fn redact(&self, input: &str) -> String {
        let mut out = input.to_string();
        for pattern in &self.patterns {
            if pattern.regex.is_match(&out) {
                out = pattern
                    .regex
                    .replace_all(&out, pattern.replacement.as_str())
                    .into_owned();
            }
        }
        for (name, regex) in &self.extra {
            if regex.is_match(&out) {
                out = regex
                    .replace_all(&out, format!("[REDACTED:{name}]").as_str())
                    .into_owned();
            }
        }
        out
    }

    /// Names of every credential family present in the input.
    pub fn detect(&self, input: &str) -> Vec<&str> {
        let mut found = Vec::new();
        for pattern in &self.patterns {
            if pattern.regex.is_match(input) {
                found.push(pattern.name);
            }
        }
        for (name, regex) in &self.extra {
            if regex.is_match(input) {
                found.push(name.as_str());
            }
        }
        found
    }

    /// Whether the input contains any recognized credential.
    pub fn contains_secret(&self, input: &str) -> bool {
        self.patterns.iter().any(|p| p.regex.is_match(input))
            || self.extra.iter().any(|(_, r)| r.is_match(input))
    }
}

fn default_patterns() -> Result<&'static CompiledDefaults> {
    static DEFAULTS: OnceLock<std::result::Result<CompiledDefaults, String>> = OnceLock::new();
    let cell = DEFAULTS.get_or_init(|| build_defaults().map_err(|err| err.to_string()));
    match cell {
        Ok(defaults) => Ok(defaults),
        Err(message) => Err(HarnessError::config("redaction defaults", message.clone())),
    }
}

fn build_defaults() -> Result<CompiledDefaults> {
    let mut patterns = Vec::new();
    let mut push = |name: &'static str, pattern: &str, ci: bool| -> Result<()> {
        patterns.push(Pattern {
            name,
            regex: build(name, pattern, ci)?,
            replacement: format!("[REDACTED:{name}]"),
        });
        Ok(())
    };

    push(
        "private-key",
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        false,
    )?;
    push("anthropic-key", r"sk-ant-[A-Za-z0-9_\-]{20,}", false)?;
    push(
        "openai-key",
        r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}",
        false,
    )?;
    push(
        "github-token",
        r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}",
        false,
    )?;
    push("github-pat", r"github_pat_[A-Za-z0-9_]{22,}", false)?;
    push("gitlab-token", r"glpat-[A-Za-z0-9_\-]{20,}", false)?;
    push(
        "aws-access-key",
        r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b",
        false,
    )?;
    push(
        "aws-secret-key",
        r#"(?i)\baws_?secret_?access_?key\b\s*[:=]\s*["']?[A-Za-z0-9/+=]{40}["']?"#,
        false,
    )?;
    push("google-api-key", r"AIza[0-9A-Za-z_\-]{35}", false)?;
    push(
        "gcp-service-account",
        r#""type"\s*:\s*"service_account""#,
        false,
    )?;
    push(
        "azure-account-key",
        r"(?i)AccountKey\s*=\s*[A-Za-z0-9+/=]{40,}",
        false,
    )?;
    push(
        "azure-sas",
        r"(?i)[?&](?:sig|sv)=[A-Za-z0-9%+/=]{20,}",
        false,
    )?;
    push("slack-token", r"xox[baprs]-[A-Za-z0-9\-]{10,}", false)?;
    push(
        "slack-webhook",
        r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+",
        false,
    )?;
    push(
        "stripe-secret",
        r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}",
        false,
    )?;
    push("npm-token", r"npm_[A-Za-z0-9]{30,}", false)?;
    push("pypi-token", r"pypi-[A-Za-z0-9_\-]{50,}", false)?;
    push("docker-pat", r"dckr_pat_[A-Za-z0-9_\-]{20,}", false)?;
    push("huggingface-token", r"\bhf_[A-Za-z0-9]{30,}", false)?;
    push("digitalocean-token", r"dop_v1_[a-f0-9]{64}", false)?;
    push("shopify-token", r"shp(?:at|ca|pa|ss)_[a-f0-9]{32}", false)?;
    push(
        "telegram-bot-token",
        r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b",
        false,
    )?;
    push(
        "discord-bot-token",
        r"\b[MN][A-Za-z0-9_\-]{23,}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,}\b",
        false,
    )?;
    push("twilio-key", r"\bSK[0-9a-fA-F]{32}\b", false)?;
    push(
        "sendgrid-key",
        r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}",
        false,
    )?;
    push("mailgun-key", r"\bkey-[a-f0-9]{32}\b", false)?;
    push(
        "jwt",
        r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
        false,
    )?;
    push(
        "bearer-token",
        r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{16,}",
        false,
    )?;
    push(
        "basic-auth-url",
        r"(?i)\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@",
        false,
    )?;
    push(
        "authorization-header",
        r#"(?i)\bauthorization\b\s*[:=]\s*["']?[A-Za-z0-9._~+/\-]{16,}["']?"#,
        false,
    )?;
    push(
        "generic-credential",
        r#"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|client[_-]?secret|access[_-]?key|private[_-]?key|auth[_-]?token|session[_-]?key)\b\s*[:=]\s*["']?([A-Za-z0-9+/=_\-]{16,})["']?"#,
        false,
    )?;
    push(
        "env-credential-line",
        r"(?m)^[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIALS?)\s*=\s*\S{8,}$",
        false,
    )?;
    push(
        "connection-string",
        r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql|sqlserver)://[^:\s/]+:[^@\s]+@",
        false,
    )?;

    Ok(CompiledDefaults { patterns })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redactor() -> Redactor {
        Redactor::new(&[]).expect("redactor")
    }

    #[test]
    fn redacts_every_credential_family() {
        // Fixtures are assembled at runtime so a credential-shaped literal
        // never has to live in the repository.
        fn repeated(prefix: &str, filler: &str, length: usize) -> String {
            format!("{prefix}{}", filler.repeat(length))
        }
        let cases: Vec<(&str, String)> = vec![
            ("openai", repeated("sk-proj-", "a", 32)),
            ("anthropic", repeated("sk-ant-api03-", "b", 24)),
            ("github", repeated("ghp_", "c", 36)),
            ("gitlab", repeated("glpat-", "d", 24)),
            ("aws", format!("AKIA{}", "A".repeat(16))),
            ("google", repeated("AIza", "e", 35)),
            ("slack", repeated("xoxb-", "f", 20)),
            ("stripe", repeated("sk_live_", "g", 24)),
            ("npm", repeated("npm_", "h", 36)),
            (
                "jwt",
                format!(
                    "eyJ{}.eyJ{}.{}",
                    "i".repeat(12),
                    "j".repeat(12),
                    "k".repeat(12)
                ),
            ),
            (
                "telegram",
                format!("{}{}{}", "123456789", ":AA", "l".repeat(33)),
            ),
        ];
        let r = redactor();
        for (family, secret) in cases {
            let text = format!("credentials: {secret} end");
            let out = r.redact(&text);
            assert!(!out.contains(&secret), "family {family} leaked: {out}");
            assert!(r.contains_secret(&text), "family {family} not detected");
        }
    }

    #[test]
    fn redacts_generic_assignments_and_urls() {
        let r = redactor();
        let text = "password=SuperSecretValue12345 and https://user:passw0rd@example.com/path";
        let out = r.redact(text);
        assert!(!out.contains("SuperSecretValue12345"));
        assert!(!out.contains("passw0rd"));
        assert!(out.contains("[REDACTED:"));
    }

    #[test]
    fn leaves_ordinary_prose_intact() {
        let r = redactor();
        let text = "The token budget is 100000 and the secret sauce is patience.";
        let out = r.redact(text);
        assert!(out.contains("token budget"));
        assert!(out.contains("patience"));
    }

    #[test]
    fn custom_patterns_are_applied() {
        let r = Redactor::new(&["INTERNAL-[0-9]{4}".to_string()]).expect("custom");
        let out = r.redact("code INTERNAL-4242");
        assert!(!out.contains("INTERNAL-4242"));
        assert!(out.contains("custom-0"));
    }

    #[test]
    fn invalid_custom_pattern_is_rejected() {
        let err = Redactor::new(&["([".to_string()]).expect_err("must fail");
        assert!(matches!(err, HarnessError::Config { .. }));
    }
}
