//! Capability policy: the single place that decides whether an action may run.
//!
//! Every tool declares the capabilities it needs. The engine resolves the
//! concrete resource (a path, a URL, a command line) against configuration and
//! the active purpose profile, and answers with [`Decision::Allow`],
//! [`Decision::Ask`] or [`Decision::Deny`]. Tools never inspect policy
//! configuration themselves, and the agent loop never bypasses the engine.

pub mod command;
pub mod net;
pub mod paths;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::domain::Purpose;
use crate::error::{HarnessError, Result};
use crate::redact::Redactor;

use self::command::{CommandGuard, CommandVerdict};
use self::net::{EgressVerdict, HostMatch, evaluate_url, is_local_hostname, is_private_ip};
use self::paths::GlobMatcher;

/// Capabilities a tool can request. These are deliberately few and orthogonal:
/// a domain adds tools, not capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Read files and directory metadata inside allowed roots.
    FsRead,
    /// Create, modify or delete files inside allowed roots.
    FsWrite,
    /// Spawn a local process.
    ProcessExec,
    /// Make outbound network requests.
    NetEgress,
    /// Write to the session's evidence ledger.
    MemoryWrite,
    /// Act on a live system in a way that changes its state.
    Destructive,
}

impl Capability {
    /// Stable identifier used in configuration, audit records and errors.
    pub fn as_str(self) -> &'static str {
        match self {
            Capability::FsRead => "fs.read",
            Capability::FsWrite => "fs.write",
            Capability::ProcessExec => "process.exec",
            Capability::NetEgress => "net.egress",
            Capability::MemoryWrite => "memory.write",
            Capability::Destructive => "system.destructive",
        }
    }

    /// Parse a capability from configuration.
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().replace('_', ".").as_str() {
            "fs.read" | "fsread" => Ok(Capability::FsRead),
            "fs.write" | "fswrite" => Ok(Capability::FsWrite),
            "process.exec" | "process" | "exec" => Ok(Capability::ProcessExec),
            "net.egress" | "net" | "network" => Ok(Capability::NetEgress),
            "memory.write" | "memory" => Ok(Capability::MemoryWrite),
            "system.destructive" | "destructive" => Ok(Capability::Destructive),
            other => Err(HarnessError::invalid(
                "capability",
                format!("unknown capability `{other}`"),
            )),
        }
    }
}

/// Policy answer for one resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Proceed.
    Allow,
    /// Proceed only after an operator approves this specific action.
    Ask(String),
    /// Refuse.
    Deny(String),
}

impl Decision {
    /// Whether the action may proceed without an approval prompt.
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allow)
    }

    /// Whether the action is refused outright.
    pub fn is_denied(&self) -> bool {
        matches!(self, Decision::Deny(_))
    }

    /// Human-readable reason, empty for `Allow`.
    pub fn reason(&self) -> &str {
        match self {
            Decision::Allow => "",
            Decision::Ask(reason) | Decision::Deny(reason) => reason,
        }
    }
}

/// Upfront treatment of actions that require approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ApprovalMode {
    /// Ask the operator for every gated action.
    #[default]
    Ask,
    /// Treat gated actions as allowed. Only appropriate for unattended runs
    /// inside a disposable sandbox.
    Auto,
    /// Refuse every gated action without prompting.
    Deny,
}

/// Egress posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum NetworkMode {
    /// Any host except denied hosts and (by default) private address space.
    #[default]
    Open,
    /// Only hosts matching the allowlist.
    Allowlist,
    /// No outbound requests at all.
    Deny,
}

fn default_max_read() -> u64 {
    8 * 1024 * 1024
}

fn default_max_write() -> u64 {
    8 * 1024 * 1024
}

fn default_max_output() -> usize {
    256 * 1024
}

fn default_spill() -> usize {
    32 * 1024
}

fn default_command_timeout() -> u64 {
    300
}

fn default_schemes() -> Vec<String> {
    vec!["http".to_string(), "https".to_string()]
}

/// Default credential-bearing paths that require approval even inside the
/// workspace. These are read-gated rather than denied so an operator can
/// authorize a legitimate assessment.
fn default_sensitive_patterns() -> Vec<String> {
    [
        "**/.env",
        "**/.env.*",
        "**/*.pem",
        "**/*.key",
        "**/*.p12",
        "**/*.pfx",
        "**/*.jks",
        "**/id_rsa",
        "**/id_ed25519",
        "**/id_ecdsa",
        "**/id_dsa",
        "**/.ssh/**",
        "**/.aws/**",
        "**/.azure/**",
        "**/.config/gcloud/**",
        "**/.kube/config",
        "**/.docker/config.json",
        "**/.netrc",
        "**/.npmrc",
        "**/.pypirc",
        "**/.git-credentials",
        "**/credentials.json",
        "**/secrets/**",
        "**/secrets.*",
        "**/wallet.dat",
        "**/master.key",
        "**/*.kdbx",
        "**/etc/shadow",
        "**/etc/gshadow",
        "**/NTDS.dit",
        "**/SAM",
        "**/SYSTEM",
        "**/.history",
        "**/id_rsa.pub",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Filesystem, network, process and approval configuration for the engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    pub approval: ApprovalMode,
    pub allow_read: bool,
    pub allow_write: bool,
    pub allow_exec: bool,
    pub allow_network: bool,
    pub allow_memory_write: bool,
    pub allowed_roots: Vec<PathBuf>,
    pub denied_paths: Vec<String>,
    pub sensitive_paths: Vec<String>,
    pub deny_sensitive_reads: bool,
    pub allow_hidden_files: bool,
    pub max_read_bytes: u64,
    pub max_write_bytes: u64,
    pub network: NetworkMode,
    pub allowed_hosts: Vec<String>,
    pub denied_hosts: Vec<String>,
    pub allow_private_networks: bool,
    pub allowed_schemes: Vec<String>,
    pub allowed_ports: Vec<u16>,
    pub allow_shell: bool,
    pub allowed_commands: Vec<String>,
    pub denied_command_patterns: Vec<String>,
    pub approval_command_patterns: Vec<String>,
    pub command_timeout_secs: u64,
    pub max_tool_output_bytes: usize,
    pub spill_threshold_bytes: usize,
    pub redact_tool_output: bool,
    pub redact_patterns: Vec<String>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        PolicyConfig {
            approval: ApprovalMode::Ask,
            allow_read: true,
            allow_write: true,
            allow_exec: true,
            allow_network: true,
            allow_memory_write: true,
            allowed_roots: Vec::new(),
            denied_paths: Vec::new(),
            sensitive_paths: default_sensitive_patterns(),
            deny_sensitive_reads: false,
            allow_hidden_files: true,
            max_read_bytes: default_max_read(),
            max_write_bytes: default_max_write(),
            network: NetworkMode::Open,
            allowed_hosts: Vec::new(),
            denied_hosts: Vec::new(),
            allow_private_networks: false,
            allowed_schemes: default_schemes(),
            allowed_ports: Vec::new(),
            allow_shell: false,
            allowed_commands: Vec::new(),
            denied_command_patterns: Vec::new(),
            approval_command_patterns: Vec::new(),
            command_timeout_secs: default_command_timeout(),
            max_tool_output_bytes: default_max_output(),
            spill_threshold_bytes: default_spill(),
            redact_tool_output: false,
            redact_patterns: Vec::new(),
        }
    }
}

/// A path resolved against policy roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPath {
    /// Absolute, lexically normalized path with symlinked ancestors resolved.
    pub absolute: PathBuf,
    /// Path relative to the workspace root, using forward slashes.
    pub relative: String,
    /// Whether the path matched a sensitive pattern.
    pub sensitive: Option<String>,
}

/// Compiled policy engine.
pub struct PolicyEngine {
    config: PolicyConfig,
    workspace: PathBuf,
    roots: Vec<PathBuf>,
    denied: GlobMatcher,
    sensitive: GlobMatcher,
    commands: CommandGuard,
    purpose: Purpose,
    redactor: Arc<Redactor>,
}

impl std::fmt::Debug for PolicyEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyEngine")
            .field("workspace", &self.workspace)
            .field("roots", &self.roots)
            .field("purpose", &self.purpose.id())
            .field("approval", &self.config.approval)
            .field("network", &self.config.network)
            .finish_non_exhaustive()
    }
}

impl PolicyEngine {
    /// Build an engine for a workspace and purpose.
    pub fn new(
        config: PolicyConfig,
        workspace: impl Into<PathBuf>,
        purpose: Purpose,
        redactor: Arc<Redactor>,
    ) -> Result<Self> {
        let workspace = workspace.into();
        std::fs::create_dir_all(&workspace).map_err(|err| {
            HarnessError::io(format!("creating workspace {}", workspace.display()), err)
        })?;
        let workspace = canonicalize_lenient(&workspace);
        let mut roots = vec![workspace.clone()];
        for root in &config.allowed_roots {
            let expanded = expand_home(root);
            if !expanded.exists() {
                return Err(HarnessError::config(
                    "policy.allowed_roots",
                    format!("root `{}` does not exist", expanded.display()),
                ));
            }
            let canonical = canonicalize_lenient(&expanded);
            if !roots
                .iter()
                .any(|existing| paths_equal(existing, &canonical))
            {
                roots.push(canonical);
            }
        }
        let denied = GlobMatcher::new(&config.denied_paths)?;
        let sensitive = GlobMatcher::new(&config.sensitive_paths)?;
        let commands = CommandGuard::new(
            &config.denied_command_patterns,
            &config.approval_command_patterns,
            &config.allowed_commands,
            config.allow_shell,
        )?;
        Ok(PolicyEngine {
            config,
            workspace,
            roots,
            denied,
            sensitive,
            commands,
            purpose,
            redactor,
        })
    }

    /// Active policy configuration.
    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    /// Workspace root every relative path resolves against.
    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// All roots a path may live under.
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Purpose this engine was built for.
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    /// Redactor shared with the audit ledger and logger.
    pub fn redactor(&self) -> &Arc<Redactor> {
        &self.redactor
    }

    /// Resolve a caller-supplied path and classify it.
    pub fn resolve_path(&self, requested: &str, for_write: bool) -> Result<ResolvedPath> {
        if requested.trim().is_empty() {
            return Err(HarnessError::invalid("path", "path must not be empty"));
        }
        let expanded = expand_home(Path::new(requested));
        let candidate = if expanded.is_absolute() {
            expanded
        } else {
            self.workspace.join(expanded)
        };
        let normalized = normalize_lexical(&candidate);
        let resolved = canonicalize_with_tail(&normalized);

        let inside = self.roots.iter().any(|root| is_within(root, &resolved));
        if !inside {
            return Err(HarnessError::PolicyDenied {
                capability: if for_write { "fs.write" } else { "fs.read" }.to_string(),
                resource: resolved.display().to_string(),
                reason: format!(
                    "path is outside the allowed roots ({})",
                    self.roots
                        .iter()
                        .map(|r| r.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            });
        }

        let display = match_ready_path(&resolved);
        if let Some(pattern) = self.denied.matching(&display) {
            return Err(HarnessError::PolicyDenied {
                capability: if for_write { "fs.write" } else { "fs.read" }.to_string(),
                resource: display.clone(),
                reason: format!("path matches denied pattern `{pattern}`"),
            });
        }
        let relative = relative_to(&resolved, &self.workspace);
        let sensitive = self
            .sensitive
            .matching(&display)
            .map(|s| s.to_string())
            .or_else(|| self.sensitive.matching(&relative).map(|s| s.to_string()));

        if let Some(name) = resolved.file_name().and_then(|f| f.to_str())
            && !self.config.allow_hidden_files
            && name.starts_with('.')
            && name != ".env"
        {
            return Err(HarnessError::PolicyDenied {
                capability: "fs.read".to_string(),
                resource: display,
                reason: "hidden files are disabled by policy".to_string(),
            });
        }

        Ok(ResolvedPath {
            absolute: resolved,
            relative,
            sensitive,
        })
    }

    /// Decide whether a resolved path may be read or written.
    pub fn authorize_path(&self, resolved: &ResolvedPath, for_write: bool) -> Decision {
        let capability = if for_write {
            Capability::FsWrite
        } else {
            Capability::FsRead
        };
        if for_write && !self.config.allow_write {
            return Decision::Deny("filesystem writes are disabled by policy".to_string());
        }
        if !for_write && !self.config.allow_read {
            return Decision::Deny("filesystem reads are disabled by policy".to_string());
        }
        if for_write && !self.purpose.profile().allow_fs_write {
            return Decision::Deny(format!(
                "purpose `{}` does not permit filesystem writes",
                self.purpose.id()
            ));
        }
        if let Some(pattern) = resolved.sensitive.as_deref() {
            let reason =
                format!("path matches sensitive pattern `{pattern}` and requires approval");
            if self.config.deny_sensitive_reads && !for_write {
                return Decision::Deny(reason);
            }
            return self.gate(reason, capability);
        }
        Decision::Allow
    }

    /// Decide whether a command may run.
    pub fn authorize_command(
        &self,
        program: &str,
        args: &[String],
        through_shell: bool,
    ) -> Decision {
        if !self.config.allow_exec {
            return Decision::Deny("process execution is disabled by policy".to_string());
        }
        if !self.purpose.profile().allow_exec {
            return Decision::Deny(format!(
                "purpose `{}` does not permit process execution",
                self.purpose.id()
            ));
        }
        match self.commands.evaluate(program, args, through_shell) {
            CommandVerdict::Denied(reason) => Decision::Deny(reason),
            CommandVerdict::RequiresApproval(reason) => self.gate(reason, Capability::ProcessExec),
            CommandVerdict::Allowed => {
                if self.purpose.profile().approve_exec {
                    self.gate(
                        "the active purpose requires approval for process execution".to_string(),
                        Capability::ProcessExec,
                    )
                } else {
                    Decision::Allow
                }
            }
        }
    }

    /// Decide whether a URL may be requested.
    pub fn authorize_url(&self, url: &Url) -> Decision {
        match self.config.network {
            NetworkMode::Deny => {
                return Decision::Deny("outbound network access is disabled by policy".to_string());
            }
            NetworkMode::Allowlist | NetworkMode::Open => {}
        }
        if !self.config.allow_network || !self.purpose.profile().allow_network {
            return Decision::Deny(format!(
                "purpose `{}` does not permit network access",
                self.purpose.id()
            ));
        }
        let verdict = evaluate_url(
            url,
            &self.config.allowed_schemes,
            &self.config.allowed_ports,
            self.config.allow_private_networks,
            &self.config.allowed_hosts,
            &self.config.denied_hosts,
            self.config.network == NetworkMode::Allowlist,
            &[],
        );
        match verdict {
            EgressVerdict::Allowed => Decision::Allow,
            EgressVerdict::RequiresApproval(reason) => self.gate(reason, Capability::NetEgress),
            EgressVerdict::Denied(reason) => Decision::Deny(reason),
        }
    }

    /// Re-check a URL after DNS resolution, so a public name cannot resolve to
    /// a private address and bypass the literal-address rule.
    pub fn authorize_resolved(&self, url: &Url, ips: &[std::net::IpAddr]) -> Decision {
        let base = self.authorize_url(url);
        if !base.is_allowed() {
            return base;
        }
        if self.config.allow_private_networks {
            return Decision::Allow;
        }
        let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
        let allowlisted = self
            .config
            .allowed_hosts
            .iter()
            .any(|pattern| net::host_matches_pattern(pattern, &host));
        if allowlisted {
            return Decision::Allow;
        }
        if let Some(private) = ips.iter().find(|ip| is_private_ip(**ip))
            && (is_local_hostname(&host) || self.config.network == NetworkMode::Open)
        {
            return Decision::Deny(format!(
                "host `{host}` resolved to private address {private}"
            ));
        }
        Decision::Allow
    }

    /// Decide whether the ledger may be written.
    pub fn authorize_memory(&self) -> Decision {
        if self.config.allow_memory_write {
            Decision::Allow
        } else {
            Decision::Deny("memory writes are disabled by policy".to_string())
        }
    }

    /// Decide whether an operation that can destroy state may proceed.
    pub fn authorize_destructive(&self) -> Decision {
        self.gate(
            "the operation can destroy remote state and requires approval".to_string(),
            Capability::Destructive,
        )
    }

    /// Apply the configured approval mode to a gated action.
    fn gate(&self, reason: String, _capability: Capability) -> Decision {
        match self.config.approval {
            ApprovalMode::Auto => Decision::Allow,
            ApprovalMode::Deny => Decision::Deny(reason),
            ApprovalMode::Ask => Decision::Ask(reason),
        }
    }

    /// Describe the policy posture for the system prompt.
    pub fn summary(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "Workspace root: {}\nAllowed roots: {}",
            self.workspace.display(),
            self.roots
                .iter()
                .map(|r| r.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        lines.push(format!(
            "Filesystem: read={}, write={}\nProcess execution: {}\nNetwork: {} (private networks: {})",
            self.config.allow_read,
            self.config.allow_write,
            self.config.allow_exec,
            match self.config.network {
                NetworkMode::Open => "open",
                NetworkMode::Allowlist => "allowlist",
                NetworkMode::Deny => "denied",
            },
            if self.config.allow_private_networks {
                "allowed"
            } else {
                "blocked"
            }
        ));
        if !self.config.allowed_hosts.is_empty() {
            lines.push(format!(
                "Egress allowlist: {}",
                self.config.allowed_hosts.join(", ")
            ));
        }
        lines.push(format!(
            "Approval mode for gated actions: {}",
            match self.config.approval {
                ApprovalMode::Ask => "ask the operator",
                ApprovalMode::Auto => "automatic",
                ApprovalMode::Deny => "deny",
            }
        ));
        lines.join("\n")
    }

    /// Whether a host matches the configured allowlist.
    pub fn host_is_allowlisted(&self, host: &str) -> bool {
        self.config
            .allowed_hosts
            .iter()
            .any(|pattern| net::host_matches_pattern(pattern, host))
    }

    /// Expose the host matcher for diagnostics.
    pub fn host_match_class(pattern: &str) -> HostMatch {
        net::classify_pattern(pattern).0
    }
}

/// A request for an operator decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: String,
    pub session_id: String,
    pub tool: String,
    pub capability: String,
    pub resource: String,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

/// Operator answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    /// The action may run once.
    Approved,
    /// The action must not run.
    Denied { reason: String },
}

/// Channel used by the harness to obtain approval decisions.
#[async_trait]
pub trait ApprovalBroker: Send + Sync {
    /// Ask for an approval decision.
    async fn request(&self, request: ApprovalRequest) -> Result<ApprovalOutcome>;
}

/// Always denies.
pub struct DenyBroker;

#[async_trait]
impl ApprovalBroker for DenyBroker {
    async fn request(&self, request: ApprovalRequest) -> Result<ApprovalOutcome> {
        Ok(ApprovalOutcome::Denied {
            reason: format!(
                "no approval channel is available for {} on `{}`",
                request.capability, request.resource
            ),
        })
    }
}

/// Approves every request. Only for disposable sandboxes, and only constructed
/// when the configuration explicitly selects automatic approval.
pub struct AutoBroker;

#[async_trait]
impl ApprovalBroker for AutoBroker {
    async fn request(&self, _request: ApprovalRequest) -> Result<ApprovalOutcome> {
        Ok(ApprovalOutcome::Approved)
    }
}

/// Expand a leading `~` to the current user's home directory.
pub fn expand_home(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if text == "~" {
        return dirs::home_dir().unwrap_or_else(|| path.to_path_buf());
    }
    if let Some(rest) = text.strip_prefix("~/").or_else(|| text.strip_prefix("~\\"))
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    path.to_path_buf()
}

/// Resolve `.` and `..` without touching the filesystem.
pub fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Strip the Windows verbatim prefix rustc adds to canonical paths.
pub fn strip_verbatim(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        PathBuf::from(rest.to_string())
    } else {
        path.to_path_buf()
    }
}

/// Canonicalize when possible, otherwise normalize lexically.
pub fn canonicalize_lenient(path: &Path) -> PathBuf {
    match path.canonicalize() {
        Ok(canonical) => strip_verbatim(&canonical),
        Err(_) => normalize_lexical(path),
    }
}

/// Canonicalize the deepest existing ancestor and re-append the missing tail.
///
/// This is what prevents a symlinked directory inside the workspace from
/// redirecting a write outside it: the existing part is resolved by the OS and
/// the containment check runs on the resolved path.
pub fn canonicalize_with_tail(path: &Path) -> PathBuf {
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path.to_path_buf();
    loop {
        if cursor.exists() {
            break;
        }
        match cursor.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                if !cursor.pop() {
                    break;
                }
            }
            None => break,
        }
    }
    let base = canonicalize_lenient(&cursor);
    let mut out = base;
    for name in tail.into_iter().rev() {
        out.push(name);
    }
    normalize_lexical(&out)
}

/// Path text normalized for glob matching.
fn match_ready_path(path: &Path) -> String {
    paths::normalize_for_match(&path.to_string_lossy())
}

/// Components of a path, normalized for case-insensitive comparison on Windows.
fn component_keys(path: &Path) -> Vec<String> {
    path.components()
        .map(|component| {
            let text = component.as_os_str().to_string_lossy();
            if cfg!(windows) {
                text.to_ascii_lowercase()
            } else {
                text.to_string()
            }
        })
        .collect()
}

/// Whether `path` is inside `root`, honoring platform case sensitivity.
pub fn is_within(root: &Path, path: &Path) -> bool {
    let root_parts = component_keys(root);
    let path_parts = component_keys(path);
    path_parts.len() >= root_parts.len() && path_parts[..root_parts.len()] == root_parts[..]
}

/// Whether two paths refer to the same location.
pub fn paths_equal(a: &Path, b: &Path) -> bool {
    component_keys(a) == component_keys(b)
}

/// Compute a workspace-relative display path using original casing.
pub fn relative_to(path: &Path, root: &Path) -> String {
    let root_parts = component_keys(root);
    let path_parts = component_keys(path);
    if path_parts.len() < root_parts.len() || path_parts[..root_parts.len()] != root_parts[..] {
        return path.to_string_lossy().replace(char::from(92), "/");
    }
    if path_parts.len() == root_parts.len() {
        return ".".to_string();
    }
    path.components()
        .skip(root_parts.len())
        .map(|component| component.as_os_str().to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn engine_with(config: PolicyConfig) -> (tempfile::TempDir, PolicyEngine) {
        let dir = tempfile::tempdir().expect("tempdir");
        let redactor = Arc::new(Redactor::new(&[]).expect("redactor"));
        let engine = PolicyEngine::new(
            config,
            dir.path().to_path_buf(),
            Purpose::SoftwareEngineering,
            redactor,
        )
        .expect("engine");
        (dir, engine)
    }

    #[test]
    fn research_profile_denies_execution_even_when_enabled() {
        let dir = tempfile::tempdir().expect("tempdir");
        let redactor = Arc::new(Redactor::new(&[]).expect("redactor"));
        let engine = PolicyEngine::new(
            PolicyConfig::default(),
            dir.path().to_path_buf(),
            Purpose::Research,
            redactor,
        )
        .expect("engine");
        assert!(
            engine
                .authorize_command("cargo", &["test".to_string()], false)
                .is_denied()
        );
    }

    #[test]
    fn relative_paths_resolve_inside_workspace() {
        let (dir, engine) = engine_with(PolicyConfig::default());
        let resolved = engine.resolve_path("src/main.rs", false).expect("resolve");
        assert!(is_within(
            &canonicalize_lenient(dir.path()),
            &resolved.absolute
        ));
        assert_eq!(resolved.relative, "src/main.rs");
    }

    #[test]
    fn traversal_outside_workspace_is_denied() {
        let (_dir, engine) = engine_with(PolicyConfig::default());
        let err = engine
            .resolve_path("../../outside.txt", false)
            .expect_err("denied");
        assert!(matches!(err, HarnessError::PolicyDenied { .. }));
        let err = engine
            .resolve_path("C:\\Windows\\System32\\drivers\\etc\\hosts", false)
            .expect_err("denied");
        assert!(matches!(err, HarnessError::PolicyDenied { .. }));
    }

    #[test]
    fn sensitive_paths_require_approval() {
        let (dir, engine) = engine_with(PolicyConfig::default());
        std::fs::create_dir_all(dir.path().join(".ssh")).expect("mkdir");
        std::fs::write(dir.path().join(".ssh/id_rsa"), "key").expect("write");
        let resolved = engine.resolve_path(".ssh/id_rsa", false).expect("resolve");
        assert!(resolved.sensitive.is_some());
        assert!(matches!(
            engine.authorize_path(&resolved, false),
            Decision::Ask(_)
        ));
    }

    #[test]
    fn denied_paths_and_write_gates_apply() {
        let config = PolicyConfig {
            denied_paths: vec!["**/secrets/**".to_string()],
            ..PolicyConfig::default()
        };
        let (dir, engine) = engine_with(config);
        std::fs::create_dir_all(dir.path().join("secrets")).expect("mkdir");
        let err = engine
            .resolve_path("secrets/prod.txt", false)
            .expect_err("denied");
        assert!(matches!(err, HarnessError::PolicyDenied { .. }));

        let config = PolicyConfig {
            allow_write: false,
            ..PolicyConfig::default()
        };
        let (_dir, engine) = engine_with(config);
        let resolved = engine.resolve_path("notes.txt", true).expect("resolve");
        assert!(matches!(
            engine.authorize_path(&resolved, true),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn command_and_network_gates_flow_through_engine() {
        let (_dir, engine) = engine_with(PolicyConfig::default());
        assert!(matches!(
            engine.authorize_command("rm", &["-rf".into(), "/".into()], false),
            Decision::Deny(_)
        ));
        assert!(matches!(
            engine.authorize_url(&Url::parse("http://127.0.0.1:8080/").expect("url")),
            Decision::Deny(_)
        ));
        assert!(
            engine
                .authorize_url(&Url::parse("https://example.com/").expect("url"))
                .is_allowed()
        );
    }

    #[test]
    fn approval_modes_change_the_decision() {
        let auto = PolicyConfig {
            approval: ApprovalMode::Auto,
            ..PolicyConfig::default()
        };
        let (_dir, engine) = engine_with(auto);
        let resolved = engine.resolve_path(".env", false).expect("resolve");
        assert!(engine.authorize_path(&resolved, false).is_allowed());

        let deny = PolicyConfig {
            approval: ApprovalMode::Deny,
            ..PolicyConfig::default()
        };
        let (_dir, engine) = engine_with(deny);
        let resolved = engine.resolve_path(".env", false).expect("resolve");
        assert!(engine.authorize_path(&resolved, false).is_denied());
    }

    #[test]
    fn private_network_mode_blocks_ip_literals_but_allows_allowlist() {
        let config = PolicyConfig {
            network: NetworkMode::Allowlist,
            allowed_hosts: vec!["*.internal.example".to_string(), "127.0.0.1".to_string()],
            allow_private_networks: true,
            ..PolicyConfig::default()
        };
        let (_dir, engine) = engine_with(config);
        assert!(
            engine
                .authorize_url(&Url::parse("http://127.0.0.1:8080/").expect("url"))
                .is_allowed()
        );
        assert!(
            engine
                .authorize_url(&Url::parse("https://api.internal.example/").expect("url"))
                .is_allowed()
        );
        assert!(
            engine
                .authorize_url(&Url::parse("https://example.com/").expect("url"))
                .is_denied()
        );
    }

    #[test]
    fn lexical_normalization_is_stable() {
        assert_eq!(
            normalize_lexical(Path::new("a/./b/../c/d")),
            PathBuf::from("a/c/d")
        );
        assert_eq!(normalize_lexical(Path::new("./")), PathBuf::from("."));
        assert_eq!(normalize_lexical(Path::new("../x")), PathBuf::from("../x"));
    }

    #[test]
    fn containment_respects_component_boundaries() {
        assert!(is_within(Path::new("/work"), Path::new("/work/a.txt")));
        assert!(!is_within(Path::new("/work"), Path::new("/workshop/a.txt")));
        assert!(is_within(Path::new("/work"), Path::new("/work")));
    }

    #[test]
    fn symlink_escape_is_detected() {
        let (dir, engine) = engine_with(PolicyConfig::default());
        let outside = tempfile::tempdir().expect("outside");
        let link = dir.path().join("escape");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.path(), &link).expect("symlink");
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_dir(outside.path(), &link).is_err() {
                return;
            }
        }
        let err = engine
            .resolve_path("escape/pwned.txt", true)
            .expect_err("must deny symlink escape");
        assert!(matches!(err, HarnessError::PolicyDenied { .. }));
    }
}
