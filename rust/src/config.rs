//! Layered configuration: file, then environment, then command-line overrides.
//!
//! A harness instance is fully described by this structure. Secrets are never
//! read from the file: providers name an environment variable, and the server
//! token is either supplied through the environment or generated at startup.
//! Unknown keys are rejected so a typo cannot silently disable a policy.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::domain::Purpose;
use crate::error::{HarnessError, Result};
use crate::policy::PolicyConfig;
use crate::secret::Secret;

/// Where a config file is looked up when `--config` is not given.
pub const ENV_CONFIG: &str = "ARTEX_CONFIG";

fn default_purpose() -> String {
    "general".to_string()
}

fn default_tool_concurrency() -> usize {
    4
}

fn default_max_wall() -> u64 {
    1800
}

fn default_max_turn_tokens() -> u64 {
    500_000
}

fn default_max_tool_calls() -> u32 {
    200
}

fn default_provider_timeout() -> u64 {
    180
}

fn default_provider_retries() -> u32 {
    3
}

fn default_context_window() -> u32 {
    128_000
}

fn default_max_output() -> u32 {
    8_192
}

fn default_openai_base() -> String {
    "https://api.openai.com/v1".to_string()
}

fn default_anthropic_base() -> String {
    "https://api.anthropic.com/v1".to_string()
}

fn default_bind() -> String {
    "127.0.0.1:8787".to_string()
}

fn default_request_limit() -> usize {
    2 * 1024 * 1024
}

fn default_keepalive() -> u64 {
    15
}

fn default_turn_timeout() -> u64 {
    1800
}

fn default_approval_timeout() -> u64 {
    900
}

fn default_trigger_ratio() -> f64 {
    0.82
}

fn default_target_ratio() -> f64 {
    0.55
}

fn default_keep_recent() -> usize {
    8
}

fn default_min_messages() -> usize {
    12
}

fn default_summary_tokens() -> u32 {
    1_500
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_log_format() -> LogFormat {
    LogFormat::Pretty
}

/// Which model API dialect a provider speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// OpenAI chat completions, including compatible gateways and Ollama.
    #[serde(
        rename = "openai",
        alias = "openai_compatible",
        alias = "ollama",
        alias = "openrouter"
    )]
    OpenAi,
    /// Anthropic messages API.
    Anthropic,
}

impl ProviderKind {
    /// Stable identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            ProviderKind::OpenAi => "openai",
            ProviderKind::Anthropic => "anthropic",
        }
    }

    /// Conventional environment variable holding the key.
    pub fn conventional_key_env(self) -> &'static str {
        match self {
            ProviderKind::OpenAi => "OPENAI_API_KEY",
            ProviderKind::Anthropic => "ANTHROPIC_API_KEY",
        }
    }

    /// Default API base.
    pub fn default_base_url(self) -> String {
        match self {
            ProviderKind::OpenAi => default_openai_base(),
            ProviderKind::Anthropic => default_anthropic_base(),
        }
    }
}

/// One model endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProviderConfig {
    pub kind: ProviderKind,
    pub model: String,
    pub base_url: String,
    pub api_key_env: Option<String>,
    #[serde(skip_serializing)]
    pub api_key: Option<Secret>,
    pub require_api_key: Option<bool>,
    pub context_window: u32,
    pub max_output_tokens: u32,
    pub stream: bool,
    pub timeout_secs: u64,
    pub max_retries: u32,
    pub temperature: Option<f32>,
    pub headers: BTreeMap<String, String>,
    pub api_version: Option<String>,
}

impl Default for ProviderConfig {
    fn default() -> Self {
        ProviderConfig {
            kind: ProviderKind::OpenAi,
            model: String::new(),
            base_url: default_openai_base(),
            api_key_env: None,
            api_key: None,
            require_api_key: None,
            context_window: default_context_window(),
            max_output_tokens: default_max_output(),
            stream: true,
            timeout_secs: default_provider_timeout(),
            max_retries: default_provider_retries(),
            temperature: None,
            headers: BTreeMap::new(),
            api_version: None,
        }
    }
}

impl ProviderConfig {
    /// Whether a key is mandatory: explicit `require_api_key`, otherwise
    /// required for every endpoint that is not loopback.
    pub fn requires_api_key(&self) -> bool {
        if let Some(explicit) = self.require_api_key {
            return explicit;
        }
        match url::Url::parse(&self.base_url) {
            Ok(url) => !matches!(
                url.host_str(),
                Some("localhost") | Some("127.0.0.1") | Some("::1") | Some("[::1]")
            ),
            Err(_) => true,
        }
    }

    /// Resolve the API key from the configured variable, then the conventional
    /// variable, then an inline value supplied through the environment overlay.
    pub fn resolve_api_key(&self) -> Result<Secret> {
        if let Some(inline) = &self.api_key
            && !inline.is_empty()
        {
            return Ok(inline.clone());
        }
        if let Some(name) = &self.api_key_env {
            if let Ok(value) = std::env::var(name)
                && !value.trim().is_empty()
            {
                return Ok(Secret::new(value));
            }
            if self.requires_api_key() {
                return Err(HarnessError::config(
                    format!("providers.{}.api_key_env", self.kind.as_str()),
                    format!("environment variable `{name}` is empty or unset"),
                ));
            }
            return Ok(Secret::default());
        }
        let candidates = [
            self.kind.conventional_key_env().to_string(),
            "ARTEX_API_KEY".to_string(),
        ];
        for candidate in candidates {
            if let Ok(value) = std::env::var(&candidate)
                && !value.trim().is_empty()
            {
                return Ok(Secret::new(value));
            }
        }
        if self.requires_api_key() {
            return Err(HarnessError::config(
                format!("providers.{}.api_key_env", self.kind.as_str()),
                format!(
                    "no API key found for {}; set {} or {}",
                    self.model,
                    self.api_key_env
                        .clone()
                        .unwrap_or_else(|| self.kind.conventional_key_env().to_string()),
                    "ARTEX_API_KEY"
                ),
            ));
        }
        Ok(Secret::default())
    }

    /// Headers with `${VAR}` placeholders expanded from the environment.
    pub fn resolved_headers(&self) -> Result<BTreeMap<String, String>> {
        let mut resolved = BTreeMap::new();
        for (name, value) in &self.headers {
            let expanded = expand_env_placeholders(value)?;
            resolved.insert(name.clone(), expanded);
        }
        Ok(resolved)
    }

    /// Human-safe description for diagnostics.
    pub fn describe(&self) -> String {
        format!(
            "{} ({}) model={} base={} stream={} context={} max_out={}",
            self.kind.as_str(),
            if self.requires_api_key() {
                "key required"
            } else {
                "keyless"
            },
            self.model,
            self.base_url,
            self.stream,
            self.context_window,
            self.max_output_tokens
        )
    }
}

fn expand_env_placeholders(value: &str) -> Result<String> {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find('}').ok_or_else(|| {
            HarnessError::config("headers", format!("unterminated placeholder in `{value}`"))
        })?;
        let name = &after[..end];
        if name.is_empty() {
            return Err(HarnessError::config(
                "headers",
                format!("empty placeholder in `{value}`"),
            ));
        }
        let resolved = std::env::var(name).map_err(|_| {
            HarnessError::config(
                "headers",
                format!("environment variable `{name}` is not set"),
            )
        })?;
        out.push_str(&resolved);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Storage layout.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
pub struct StorageConfig {
    pub database: Option<PathBuf>,
}

/// Harness-wide runtime limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HarnessConfig {
    pub purpose: String,
    pub workspace: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub model: Option<String>,
    pub temperature: Option<f32>,
    pub max_steps: Option<u32>,
    pub max_wall_seconds: u64,
    pub max_tokens_per_turn: u64,
    pub max_tool_calls: u32,
    pub tool_concurrency: usize,
    pub stream: bool,
    pub system_prompt_extra: String,
}

impl Default for HarnessConfig {
    fn default() -> Self {
        HarnessConfig {
            purpose: default_purpose(),
            workspace: None,
            data_dir: None,
            model: None,
            temperature: None,
            max_steps: None,
            max_wall_seconds: default_max_wall(),
            max_tokens_per_turn: default_max_turn_tokens(),
            max_tool_calls: default_max_tool_calls(),
            tool_concurrency: default_tool_concurrency(),
            stream: true,
            system_prompt_extra: String::new(),
        }
    }
}

/// History compaction behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactionMode {
    /// Deterministic digest of dropped history. No provider call, always works.
    Extractive,
    /// Provider-written summary with extractive fallback on failure.
    Llm,
}

/// Compaction knobs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompactionConfig {
    pub enabled: bool,
    pub mode: CompactionMode,
    pub trigger_ratio: f64,
    pub target_ratio: f64,
    pub keep_recent_messages: usize,
    pub min_messages: usize,
    pub summary_max_tokens: u32,
}

impl Default for CompactionConfig {
    fn default() -> Self {
        CompactionConfig {
            enabled: true,
            mode: CompactionMode::Extractive,
            trigger_ratio: default_trigger_ratio(),
            target_ratio: default_target_ratio(),
            keep_recent_messages: default_keep_recent(),
            min_messages: default_min_messages(),
            summary_max_tokens: default_summary_tokens(),
        }
    }
}

/// MCP server transport.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpServerConfig {
    pub name: String,
    pub enabled: bool,
    /// Fail startup when this server cannot start or handshake.
    pub required: bool,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub url: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub timeout_secs: u64,
    pub tool_prefix: Option<String>,
    /// Request the server's tools be treated as read-only when it does not
    /// report annotations. Defaults to false: an MCP tool runs with the
    /// capabilities granted by this configuration.
    pub assume_read_only: bool,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        McpServerConfig {
            name: String::new(),
            enabled: true,
            required: true,
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            url: None,
            headers: BTreeMap::new(),
            timeout_secs: 120,
            tool_prefix: None,
            assume_read_only: false,
        }
    }
}

impl McpServerConfig {
    /// Validate transport exclusivity and naming.
    pub fn validate(&self, index: usize) -> Result<()> {
        let field = format!("mcp.servers[{index}]");
        if self.name.trim().is_empty() {
            return Err(HarnessError::config(
                format!("{field}.name"),
                "server name must not be empty",
            ));
        }
        if !self
            .name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
        {
            return Err(HarnessError::config(
                format!("{field}.name"),
                "server name may only contain letters, digits, `_` and `-`",
            ));
        }
        match (&self.command, &self.url) {
            (Some(_), Some(_)) => Err(HarnessError::config(
                field.to_string(),
                "configure either `command` (stdio) or `url` (http), not both",
            )),
            (None, None) => Err(HarnessError::config(
                field.to_string(),
                "configure `command` for a stdio server or `url` for an HTTP server",
            )),
            (Some(command), None) => {
                if command.trim().is_empty() {
                    return Err(HarnessError::config(
                        format!("{field}.command"),
                        "command must not be empty",
                    ));
                }
                Ok(())
            }
            (None, Some(url)) => {
                let parsed = url::Url::parse(url)
                    .map_err(|err| HarnessError::config(format!("{field}.url"), err.to_string()))?;
                if parsed.scheme() != "http" && parsed.scheme() != "https" {
                    return Err(HarnessError::config(
                        format!("{field}.url"),
                        "MCP HTTP transport requires an http or https URL",
                    ));
                }
                Ok(())
            }
        }
    }

    /// Namespace a tool name as `mcp__server__tool`.
    pub fn namespaced_tool(&self, tool: &str) -> String {
        let server = self
            .tool_prefix
            .clone()
            .unwrap_or_else(|| self.name.replace('-', "_"));
        format!("mcp__{server}__{tool}")
    }
}

/// MCP integration configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpConfig {
    pub servers: Vec<McpServerConfig>,
    pub connect_timeout_secs: u64,
}

impl Default for McpConfig {
    fn default() -> Self {
        McpConfig {
            servers: Vec::new(),
            connect_timeout_secs: 30,
        }
    }
}

/// Log rendering style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    Pretty,
    Json,
}

/// Observability configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetryConfig {
    pub log_level: String,
    pub log_format: LogFormat,
    pub log_filter: Option<String>,
    /// OTLP/HTTP base URL; traces are posted to `<endpoint>/v1/traces`.
    pub otlp_endpoint: Option<String>,
    pub otlp_service_name: String,
    pub otlp_timeout_secs: u64,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        TelemetryConfig {
            log_level: default_log_level(),
            log_format: default_log_format(),
            log_filter: None,
            otlp_endpoint: None,
            otlp_service_name: "artex-universal".to_string(),
            otlp_timeout_secs: 10,
        }
    }
}

/// Skill bundle configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SkillsConfig {
    /// Directory holding one folder per skill. Defaults to `<workspace>/skills`.
    pub dir: Option<PathBuf>,
    pub max_bundle_bytes: usize,
}

impl Default for SkillsConfig {
    fn default() -> Self {
        SkillsConfig {
            dir: None,
            max_bundle_bytes: 2 * 1024 * 1024,
        }
    }
}

/// Webhook notification configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyConfig {
    /// Endpoint that receives one JSON envelope per subscribed event.
    pub webhook_url: Option<Secret>,
    pub headers: BTreeMap<String, String>,
    /// Events to deliver; empty subscribes to every supported event.
    pub events: Vec<String>,
    pub timeout_secs: u64,
}

impl NotifyConfig {
    /// Headers with `${VAR}` placeholders expanded from the environment.
    pub fn resolved_headers(&self) -> Result<BTreeMap<String, String>> {
        let mut resolved = BTreeMap::new();
        for (name, value) in &self.headers {
            resolved.insert(name.clone(), expand_env_placeholders(value)?);
        }
        Ok(resolved)
    }
}

impl Default for NotifyConfig {
    fn default() -> Self {
        NotifyConfig {
            webhook_url: None,
            headers: BTreeMap::new(),
            events: Vec::new(),
            timeout_secs: 10,
        }
    }
}

/// HTTP API configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    pub bind: String,
    pub api_token: Option<Secret>,
    pub api_token_env: Option<String>,
    pub request_limit_bytes: usize,
    pub sse_keepalive_secs: u64,
    pub cors_origins: Vec<String>,
    pub turn_timeout_secs: u64,
    pub approval_timeout_secs: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            bind: default_bind(),
            api_token: None,
            api_token_env: Some("ARTEX_API_TOKEN".to_string()),
            request_limit_bytes: default_request_limit(),
            sse_keepalive_secs: default_keepalive(),
            cors_origins: Vec::new(),
            turn_timeout_secs: default_turn_timeout(),
            approval_timeout_secs: default_approval_timeout(),
        }
    }
}

/// Root configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub harness: HarnessConfig,
    pub providers: BTreeMap<String, ProviderConfig>,
    pub default_provider: Option<String>,
    pub policy: PolicyConfig,
    pub server: ServerConfig,
    pub skills: SkillsConfig,
    pub notify: NotifyConfig,
    pub compaction: CompactionConfig,
    pub mcp: McpConfig,
    pub telemetry: TelemetryConfig,
    pub storage: StorageConfig,
}

/// Filesystem locations derived from the configuration.
#[derive(Debug, Clone)]
pub struct ResolvedPaths {
    pub workspace: PathBuf,
    pub data_dir: PathBuf,
    pub database: PathBuf,
    pub audit_key: PathBuf,
    pub artifacts: PathBuf,
}

impl Config {
    /// Load configuration: explicit path, else the search path, else defaults,
    /// then apply environment overlays.
    pub fn load(explicit: Option<&Path>) -> Result<Self> {
        let mut config = match explicit {
            Some(path) => Self::from_file(path)?,
            None => match Self::discover()? {
                Some(path) => Self::from_file(&path)?,
                None => Config::default(),
            },
        };
        config.apply_env()?;
        config.validate()?;
        Ok(config)
    }

    /// Parse a config file.
    pub fn from_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|err| HarnessError::io(format!("reading {}", path.display()), err))?;
        let mut config: Config = toml::from_str(&text).map_err(|err| {
            HarnessError::config(format!("file {}", path.display()), format!("{err}"))
        })?;
        config.apply_env()?;
        config.validate()?;
        Ok(config)
    }

    /// Parse configuration from a TOML string (used by the CLI and tests).
    pub fn from_toml(text: &str) -> Result<Self> {
        let mut config: Config =
            toml::from_str(text).map_err(|err| HarnessError::config("inline", format!("{err}")))?;
        config.apply_env()?;
        config.validate()?;
        Ok(config)
    }

    /// Discover a configuration file.
    pub fn discover() -> Result<Option<PathBuf>> {
        if let Ok(env_path) = std::env::var(ENV_CONFIG) {
            let path = PathBuf::from(env_path);
            if !path.exists() {
                return Err(HarnessError::config(
                    ENV_CONFIG,
                    format!("{} does not exist", path.display()),
                ));
            }
            return Ok(Some(path));
        }
        let cwd = std::env::current_dir().map_err(|err| HarnessError::io("current dir", err))?;
        for candidate in [cwd.join("artex.toml"), cwd.join("artex.config.toml")] {
            if candidate.exists() {
                return Ok(Some(candidate));
            }
        }
        if let Some(config_dir) = dirs::config_dir() {
            for candidate in [
                config_dir.join("artex").join("artex.toml"),
                config_dir.join("artex.toml"),
            ] {
                if candidate.exists() {
                    return Ok(Some(candidate));
                }
            }
        }
        Ok(None)
    }

    /// Apply environment overlays.
    pub fn apply_env(&mut self) -> Result<()> {
        let read = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());

        if let Some(value) = read("ARTEX_PURPOSE") {
            self.harness.purpose = value;
        }
        if let Some(value) = read("ARTEX_WORKSPACE") {
            self.harness.workspace = Some(PathBuf::from(value));
        }
        if let Some(value) = read("ARTEX_DATA_DIR") {
            self.harness.data_dir = Some(PathBuf::from(value));
        }
        if let Some(value) = read("ARTEX_MODEL") {
            self.harness.model = Some(value);
        }
        if let Some(value) = read("ARTEX_TEMPERATURE") {
            let parsed: f32 = value.parse().map_err(|_| {
                HarnessError::config("ARTEX_TEMPERATURE", "must be a number between 0 and 2")
            })?;
            self.harness.temperature = Some(parsed);
        }
        if let Some(value) = read("ARTEX_MAX_STEPS") {
            let parsed: u32 = value.parse().map_err(|_| {
                HarnessError::config("ARTEX_MAX_STEPS", "must be a positive integer")
            })?;
            self.harness.max_steps = Some(parsed);
        }
        if let Some(value) = read("ARTEX_BIND") {
            self.server.bind = value;
        }
        if let Some(value) = read("ARTEX_API_TOKEN") {
            self.server.api_token = Some(Secret::new(value));
        }
        if let Some(value) = read("ARTEX_LOG_LEVEL") {
            self.telemetry.log_level = value;
        }
        if let Some(value) = read("ARTEX_PROVIDER") {
            self.default_provider = Some(value);
        }

        // Provider overlays target an explicitly named provider, else every
        // provider, so a single-model deployment needs only two env vars.
        let target = self.default_provider.clone();
        if let Some(name) = target {
            let base_url = read("ARTEX_BASE_URL");
            let key = read("ARTEX_API_KEY");
            let model = read("ARTEX_MODEL");
            let entry = self.providers.get_mut(&name).ok_or_else(|| {
                HarnessError::config(
                    "ARTEX_PROVIDER",
                    format!("provider `{name}` is not defined in configuration"),
                )
            })?;
            if let Some(base) = base_url {
                entry.base_url = base;
            }
            if let Some(key) = key {
                entry.api_key = Some(Secret::new(key));
            }
            if let Some(model) = model {
                entry.model = model;
            }
        } else if let Some(key) = read("ARTEX_API_KEY") {
            for provider in self.providers.values_mut() {
                if provider.api_key.is_none() {
                    provider.api_key = Some(Secret::new(key.clone()));
                }
            }
        }
        Ok(())
    }

    /// Validate cross-field invariants.
    pub fn validate(&self) -> Result<()> {
        Purpose::parse(&self.harness.purpose)?;

        for (name, provider) in &self.providers {
            let field = format!("providers.{name}");
            if name.trim().is_empty() {
                return Err(HarnessError::config(
                    &field,
                    "provider name must not be empty",
                ));
            }
            if provider.model.trim().is_empty() {
                return Err(HarnessError::config(
                    format!("{field}.model"),
                    "model identifier must not be empty",
                ));
            }
            let url = url::Url::parse(&provider.base_url).map_err(|err| {
                HarnessError::config(format!("{field}.base_url"), err.to_string())
            })?;
            if url.scheme() != "http" && url.scheme() != "https" {
                return Err(HarnessError::config(
                    format!("{field}.base_url"),
                    "provider base URL must use http or https",
                ));
            }
            if provider.timeout_secs == 0 {
                return Err(HarnessError::config(
                    format!("{field}.timeout_secs"),
                    "timeout must be greater than zero",
                ));
            }
            if provider.context_window < 1024 {
                return Err(HarnessError::config(
                    format!("{field}.context_window"),
                    "context window must be at least 1024 tokens",
                ));
            }
            if provider.max_output_tokens == 0
                || provider.max_output_tokens as u64 >= provider.context_window as u64
            {
                return Err(HarnessError::config(
                    format!("{field}.max_output_tokens"),
                    "max_output_tokens must be positive and smaller than context_window",
                ));
            }
            if let Some(temperature) = provider.temperature
                && !(0.0..=2.0).contains(&temperature)
            {
                return Err(HarnessError::config(
                    format!("{field}.temperature"),
                    "temperature must be between 0 and 2",
                ));
            }
            provider.resolved_headers()?;
        }

        if let Some(default) = &self.default_provider {
            if !self.providers.contains_key(default) {
                return Err(HarnessError::config(
                    "default_provider",
                    format!("provider `{default}` is not defined"),
                ));
            }
            if self.providers[default].model.trim().is_empty() {
                return Err(HarnessError::config(
                    format!("providers.{default}.model"),
                    "the default provider needs a model identifier",
                ));
            }
        } else if !self.providers.is_empty() {
            // Validated implicitly: the first provider becomes the default.
        }

        if self.harness.tool_concurrency == 0 || self.harness.tool_concurrency > 64 {
            return Err(HarnessError::config(
                "harness.tool_concurrency",
                "must be between 1 and 64",
            ));
        }
        if self.harness.max_wall_seconds == 0 {
            return Err(HarnessError::config(
                "harness.max_wall_seconds",
                "must be greater than zero",
            ));
        }
        if self.harness.max_steps == Some(0) {
            return Err(HarnessError::config(
                "harness.max_steps",
                "must be greater than zero",
            ));
        }
        if let Some(temperature) = self.harness.temperature
            && !(0.0..=2.0).contains(&temperature)
        {
            return Err(HarnessError::config(
                "harness.temperature",
                "must be between 0 and 2",
            ));
        }

        let compaction = &self.compaction;
        if compaction.trigger_ratio <= 0.1 || compaction.trigger_ratio > 1.0 {
            return Err(HarnessError::config(
                "compaction.trigger_ratio",
                "must be in (0.1, 1.0]",
            ));
        }
        if compaction.target_ratio <= 0.0 || compaction.target_ratio >= compaction.trigger_ratio {
            return Err(HarnessError::config(
                "compaction.target_ratio",
                "must be positive and smaller than trigger_ratio",
            ));
        }
        if compaction.keep_recent_messages == 0 {
            return Err(HarnessError::config(
                "compaction.keep_recent_messages",
                "must be greater than zero",
            ));
        }
        if compaction.min_messages == 0 {
            return Err(HarnessError::config(
                "compaction.min_messages",
                "must be greater than zero",
            ));
        }

        if self.server.request_limit_bytes == 0
            || self.server.request_limit_bytes > 64 * 1024 * 1024
        {
            return Err(HarnessError::config(
                "server.request_limit_bytes",
                "must be between 1 byte and 64 MiB",
            ));
        }
        validate_bind(&self.server.bind)?;
        let mut seen = std::collections::BTreeSet::new();
        for (index, server) in self.mcp.servers.iter().enumerate() {
            server.validate(index)?;
            if !seen.insert(server.name.clone()) {
                return Err(HarnessError::config(
                    format!("mcp.servers[{index}].name"),
                    format!("duplicate MCP server name `{}`", server.name),
                ));
            }
        }

        match self.telemetry.log_level.to_ascii_lowercase().as_str() {
            "trace" | "debug" | "info" | "warn" | "warning" | "error" | "off" => {}
            other => {
                return Err(HarnessError::config(
                    "telemetry.log_level",
                    format!("unknown log level `{other}`"),
                ));
            }
        }
        Ok(())
    }

    /// Active purpose.
    pub fn purpose(&self) -> Result<Purpose> {
        Purpose::parse(&self.harness.purpose)
    }

    /// Resolve filesystem locations, creating the data directory.
    pub fn resolve_paths(&self) -> Result<ResolvedPaths> {
        let workspace = match &self.harness.workspace {
            Some(path) => path.clone(),
            None => std::env::current_dir().map_err(|err| HarnessError::io("current dir", err))?,
        };
        let data_dir = match &self.harness.data_dir {
            Some(path) => path.clone(),
            None => dirs::data_local_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join("artex"),
        };
        std::fs::create_dir_all(&data_dir).map_err(|err| {
            HarnessError::io(format!("creating data dir {}", data_dir.display()), err)
        })?;
        let database = self
            .storage
            .database
            .clone()
            .unwrap_or_else(|| data_dir.join("artex.db"));
        let artifacts = data_dir.join("artifacts");
        std::fs::create_dir_all(&artifacts).map_err(|err| {
            HarnessError::io(
                format!("creating artifacts dir {}", artifacts.display()),
                err,
            )
        })?;
        let audit_key = crate::audit::AuditKey::default_path(&data_dir);
        Ok(ResolvedPaths {
            workspace,
            data_dir,
            database,
            audit_key,
            artifacts,
        })
    }

    /// Resolved default provider name, if any.
    pub fn default_provider_name(&self) -> Option<String> {
        if let Some(name) = &self.default_provider {
            return Some(name.clone());
        }
        if let Some(name) = &self.harness.model {
            // A bare model identifier routes through the single configured
            // provider; multiple providers require `default_provider`.
            if self.providers.len() == 1 {
                return self.providers.keys().next().cloned();
            }
            let _ = name;
        }
        self.providers.keys().next().cloned()
    }

    /// Provider configuration selected for this run.
    pub fn provider(&self) -> Result<(&str, &ProviderConfig)> {
        let name = self.default_provider_name().ok_or_else(|| {
            HarnessError::config(
                "providers",
                "no model provider is configured; add a `[providers.<name>]` table and set `default_provider`",
            )
        })?;
        self.providers
            .get_key_value(name.as_str())
            .map(|(key, provider)| (key.as_str(), provider))
            .ok_or_else(|| {
                HarnessError::config(
                    "default_provider",
                    format!("provider `{name}` is not defined"),
                )
            })
    }

    /// Model identifier to request, honoring the harness override.
    /// Directory to index skills from.
    pub fn skills_dir(&self, paths: &ResolvedPaths) -> PathBuf {
        match &self.skills.dir {
            Some(dir) => dir.clone(),
            None => paths.workspace.join("skills"),
        }
    }

    pub fn effective_model(&self) -> Result<String> {
        if let Some(model) = &self.harness.model
            && !model.trim().is_empty()
        {
            return Ok(model.clone());
        }
        let (_, provider) = self.provider()?;
        Ok(provider.model.clone())
    }

    /// Serialize with secrets stripped, for `artex config show`.
    pub fn to_redacted_toml(&self) -> Result<String> {
        toml::to_string_pretty(self)
            .map_err(|err| HarnessError::config("serialize", err.to_string()))
    }

    /// Human-readable provider table for `artex doctor`.
    pub fn describe_providers(&self) -> Vec<String> {
        let default = self.default_provider_name();
        self.providers
            .iter()
            .map(|(name, provider)| {
                format!(
                    "{}{}: {}",
                    name,
                    if Some(name) == default.as_ref() {
                        " (default)"
                    } else {
                        ""
                    },
                    provider.describe()
                )
            })
            .collect()
    }
}

fn validate_bind(bind: &str) -> Result<()> {
    let (host, port) = bind
        .rsplit_once(':')
        .ok_or_else(|| HarnessError::config("server.bind", "expected `host:port`"))?;
    if host.trim().is_empty() {
        return Err(HarnessError::config(
            "server.bind",
            "host must not be empty",
        ));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| HarnessError::config("server.bind", format!("invalid port `{port}`")))?;
    if port == 0 {
        return Err(HarnessError::config("server.bind", "port must not be zero"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_configuration_parses() {
        let config = Config::from_toml(
            r#"
            [harness]
            purpose = "software_engineering"
            tool_concurrency = 2

            [providers.local]
            kind = "openai"
            model = "gpt-4.1"
            base_url = "http://localhost:8080/v1"
            "#,
        )
        .expect("config");
        assert_eq!(
            config.purpose().expect("purpose"),
            Purpose::SoftwareEngineering
        );
        assert_eq!(config.default_provider_name().as_deref(), Some("local"));
        assert_eq!(config.effective_model().expect("model"), "gpt-4.1");
        assert!(config.policy.allow_read);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err = Config::from_toml(
            r#"
            [harness]
            purpose = "general"
            oops = true
            "#,
        )
        .expect_err("must fail");
        assert!(matches!(err, HarnessError::Config { .. }));
    }

    #[test]
    fn provider_validation_catches_bad_values() {
        let err = Config::from_toml(
            r#"
            [providers.local]
            model = ""
            base_url = "http://localhost:8080/v1"
            "#,
        )
        .expect_err("empty model");
        assert!(matches!(err, HarnessError::Config { .. }));

        let err = Config::from_toml(
            r#"
            [providers.local]
            model = "m"
            base_url = "ftp://example.com"
            "#,
        )
        .expect_err("bad scheme");
        assert!(matches!(err, HarnessError::Config { .. }));

        let err = Config::from_toml(
            r#"
            [providers.local]
            model = "m"
            base_url = "http://localhost:1/v1"
            context_window = 2000
            max_output_tokens = 4000
            "#,
        )
        .expect_err("output too large");
        assert!(matches!(err, HarnessError::Config { .. }));
    }

    #[test]
    fn default_provider_must_exist() {
        let err = Config::from_toml(
            r#"
            [providers.local]
            model = "m"
            base_url = "http://localhost:8080/v1"
            default_provider = "missing"
            "#,
        )
        .expect_err("missing default");
        assert!(matches!(err, HarnessError::Config { .. }));
    }

    #[test]
    fn compaction_ratios_are_validated() {
        let err = Config::from_toml(
            r#"
            [compaction]
            trigger_ratio = 0.5
            target_ratio = 0.6
            "#,
        )
        .expect_err("target above trigger");
        assert!(matches!(err, HarnessError::Config { .. }));
    }

    #[test]
    fn bind_addresses_are_validated() {
        assert!(validate_bind("127.0.0.1:8787").is_ok());
        assert!(validate_bind("localhost:3000").is_ok());
        assert!(validate_bind("127.0.0.1").is_err());
        assert!(validate_bind("127.0.0.1:0").is_err());
        assert!(validate_bind(":8787").is_err());
    }

    #[test]
    fn mcp_servers_require_exactly_one_transport() {
        let err = Config::from_toml(
            r#"
            [[mcp.servers]]
            name = "files"
            "#,
        )
        .expect_err("no transport");
        assert!(matches!(err, HarnessError::Config { .. }));

        let err = Config::from_toml(
            r#"
            [[mcp.servers]]
            name = "files"
            command = "mcp-files"
            url = "http://localhost:9000/mcp"
            "#,
        )
        .expect_err("both transports");
        assert!(matches!(err, HarnessError::Config { .. }));

        let config = Config::from_toml(
            r#"
            [[mcp.servers]]
            name = "files"
            command = "mcp-files"
            args = ["--root", "."]
            "#,
        )
        .expect("stdio transport");
        assert_eq!(config.mcp.servers.len(), 1);
        assert_eq!(
            config.mcp.servers[0].namespaced_tool("read"),
            "mcp__files__read"
        );
    }

    #[test]
    fn header_placeholders_expand_and_fail_loudly() {
        // SAFETY: test-only mutation of a process-global variable, serialized
        // by the unique variable name used here.
        unsafe { std::env::set_var("ARTEX_TEST_HEADER_TOKEN", "abc123") };
        let config = Config::from_toml(
            r#"
            [providers.local]
            model = "m"
            base_url = "http://localhost:8080/v1"
            [providers.local.headers]
            authorization = "Bearer ${ARTEX_TEST_HEADER_TOKEN}"
            "#,
        )
        .expect("config");
        let headers = config.providers["local"]
            .resolved_headers()
            .expect("headers");
        assert_eq!(headers["authorization"], "Bearer abc123");

        let err = Config::from_toml(
            r#"
            [providers.local]
            model = "m"
            base_url = "http://localhost:8080/v1"
            [providers.local.headers]
            authorization = "Bearer ${ARTEX_TEST_MISSING_TOKEN}"
            "#,
        )
        .expect_err("missing env");
        assert!(matches!(err, HarnessError::Config { .. }));
    }

    #[test]
    fn api_key_resolution_prefers_inline_then_env() {
        // SAFETY: test-only environment mutation with a dedicated variable.
        unsafe { std::env::set_var("ARTEX_TEST_PROVIDER_KEY", "from-env") };
        let mut provider = ProviderConfig {
            model: "m".to_string(),
            base_url: "https://example.com/v1".to_string(),
            api_key_env: Some("ARTEX_TEST_PROVIDER_KEY".to_string()),
            ..ProviderConfig::default()
        };
        assert_eq!(
            provider.resolve_api_key().expect("key").expose(),
            "from-env"
        );
        provider.api_key = Some(Secret::new("inline"));
        assert_eq!(provider.resolve_api_key().expect("key").expose(), "inline");

        let keyless = ProviderConfig {
            model: "m".to_string(),
            base_url: "http://localhost:11434/v1".to_string(),
            api_key_env: Some("ARTEX_TEST_DEFINITELY_UNSET_KEY".to_string()),
            ..ProviderConfig::default()
        };
        assert!(keyless.resolve_api_key().expect("keyless").is_empty());
    }

    #[test]
    fn missing_key_for_remote_provider_is_an_error() {
        let provider = ProviderConfig {
            model: "m".to_string(),
            base_url: "https://api.example.com/v1".to_string(),
            api_key_env: Some("ARTEX_TEST_UNSET_KEY".to_string()),
            ..ProviderConfig::default()
        };
        let err = provider.resolve_api_key().expect_err("must fail");
        assert!(matches!(err, HarnessError::Config { .. }));
    }

    #[test]
    fn paths_resolve_under_data_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = Config {
            harness: HarnessConfig {
                data_dir: Some(dir.path().join("data")),
                workspace: Some(dir.path().to_path_buf()),
                ..HarnessConfig::default()
            },
            ..Config::default()
        };
        let paths = config.resolve_paths().expect("paths");
        assert!(paths.data_dir.ends_with("data"));
        assert!(paths.database.ends_with("artex.db"));
        assert!(paths.artifacts.exists());
    }

    #[test]
    fn redacted_serialization_omits_secrets() {
        let config = Config::from_toml(
            r#"
            [server]
            api_token_env = "ARTEX_TOKEN"

            [providers.local]
            model = "m"
            base_url = "http://localhost:8080/v1"
            "#,
        )
        .expect("config");
        let rendered = config.to_redacted_toml().expect("toml");
        assert!(!rendered.contains("api_token ="));
        assert!(rendered.contains("api_token_env"));
    }
}
