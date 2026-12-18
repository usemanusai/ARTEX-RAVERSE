//! Filesystem tools: read, write, list, search.
//!
//! Every path goes through [`ToolContext::authorize_path`], which resolves
//! symlinks, enforces allowed roots and consults the policy engine. Writes are
//! atomic: content goes to a temporary file in the destination directory and is
//! renamed over the target, so a crash cannot leave a half-written file.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::sync::Mutex as AsyncMutex;
use walkdir::WalkDir;

use crate::audit::sha256_hex;
use crate::error::{HarnessError, Result};
use crate::policy::paths::GlobMatcher;

use super::{Tool, ToolContext, ToolOutcome, ToolSpec};

/// Directories never traversed by search or listing.
const SKIPPED_DIRECTORIES: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".next",
    ".nuxt",
    ".cache",
    "vendor",
];

const SEARCH_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const LIST_MAX_ENTRIES: usize = 20_000;

fn fs_read_spec() -> ToolSpec {
    ToolSpec {
        name: "fs.read".to_string(),
        description: "Read a text file from the workspace. Returns a header with byte size, total \
                      line count and the requested line range, followed by the file content. Use \
                      offset and limit for large files instead of reading them whole. Binary files \
                      and files above the configured read limit are refused; use shell.exec with a \
                      purpose-built tool for those."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "minLength": 1, "description": "Workspace-relative or absolute path inside an allowed root."},
                "offset": {"type": "integer", "minimum": 1, "description": "First line to return, 1-based."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20000, "description": "Maximum number of lines to return."}
            },
            "required": ["path"],
            "additionalProperties": false
        }),
        capabilities: vec![crate::policy::Capability::FsRead],
        read_only: true,
    }
}

/// `fs.read` implementation.
pub struct FsRead;

#[async_trait]
impl Tool for FsRead {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(fs_read_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        let requested = require_str(&input, "path")?;
        let offset = input
            .get("offset")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .max(1) as usize;
        let limit = input
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(2000)
            .clamp(1, 20_000) as usize;
        let resolved = ctx.authorize_path("fs.read", &requested, false).await?;
        let metadata = tokio::fs::metadata(&resolved.absolute)
            .await
            .map_err(|err| HarnessError::io(format!("stat {}", resolved.relative), err))?;
        if metadata.is_dir() {
            return Err(HarnessError::Tool {
                tool: "fs.read".to_string(),
                message: format!("`{}` is a directory; use fs.list", resolved.relative),
            });
        }
        if metadata.len() > ctx.limits.max_read_bytes {
            return Err(HarnessError::Tool {
                tool: "fs.read".to_string(),
                message: format!(
                    "file is {} bytes, above the {} byte read limit",
                    metadata.len(),
                    ctx.limits.max_read_bytes
                ),
            });
        }
        let bytes = tokio::fs::read(&resolved.absolute)
            .await
            .map_err(|err| HarnessError::io(format!("read {}", resolved.relative), err))?;
        if is_binary(&bytes) {
            return Ok(ToolOutcome::ok_with(
                format!(
                    "path: {}\nbytes: {}\nbinary: true\nsha256: {}\n---\nBinary content is not \
                     inlined. Use shell.exec with a hex or strings utility to inspect it.",
                    resolved.relative,
                    bytes.len(),
                    sha256_hex(&bytes)
                ),
                json!({"binary": true, "bytes": bytes.len(), "sha256": sha256_hex(&bytes)}),
            ));
        }
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        let total_lines = lines.len();
        let start = offset.min(total_lines.max(1));
        let end = (start.saturating_add(limit).saturating_sub(1)).min(total_lines);
        let body: String = if total_lines == 0 {
            String::new()
        } else {
            lines[start - 1..end].concat()
        };
        let digest = sha256_hex(&bytes);
        let header = format!(
            "path: {}\nbytes: {}\nlines: {}-{} of {}\nsha256: {}\n---\n",
            resolved.relative,
            bytes.len(),
            if total_lines == 0 { 0 } else { start },
            end,
            total_lines,
            digest
        );
        Ok(ToolOutcome::ok_with(
            format!("{header}{body}"),
            json!({
                "path": resolved.relative,
                "bytes": bytes.len(),
                "sha256": digest,
                "lines": {"start": start, "end": end, "total": total_lines},
            }),
        ))
    }
}

fn fs_write_spec() -> ToolSpec {
    ToolSpec {
        name: "fs.write".to_string(),
        description: "Create or modify a text file inside the workspace. Writes are atomic (temp \
                      file plus rename) and parent directories are created. mode=overwrite replaces \
                      the file, mode=append appends, mode=create_new refuses to touch an existing \
                      file. The byte count and sha256 of the result are returned."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "minLength": 1},
                "content": {"type": "string"},
                "mode": {"type": "string", "enum": ["overwrite", "append", "create_new"]},
                "create_dirs": {"type": "boolean"}
            },
            "required": ["path", "content"],
            "additionalProperties": false
        }),
        capabilities: vec![crate::policy::Capability::FsWrite],
        read_only: false,
    }
}

/// `fs.write` implementation.
pub struct FsWrite;

#[async_trait]
impl Tool for FsWrite {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(fs_write_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        let requested = require_str(&input, "path")?;
        let content = require_str(&input, "content")?;
        let mode = input
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("overwrite")
            .to_string();
        let create_dirs = input
            .get("create_dirs")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let bytes = content.as_bytes();
        if bytes.len() as u64 > ctx.limits.max_write_bytes {
            return Err(HarnessError::Tool {
                tool: "fs.write".to_string(),
                message: format!(
                    "content is {} bytes, above the {} byte write limit",
                    bytes.len(),
                    ctx.limits.max_write_bytes
                ),
            });
        }
        let resolved = ctx.authorize_path("fs.write", &requested, true).await?;
        let target = resolved.absolute.clone();
        let guard = path_lock(&target).lock_owned().await;
        let _guard = guard;
        if let Some(parent) = target.parent() {
            if create_dirs {
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(|err| HarnessError::io(format!("mkdir {}", parent.display()), err))?;
            } else if !parent.exists() {
                return Err(HarnessError::Tool {
                    tool: "fs.write".to_string(),
                    message: format!("parent directory `{}` does not exist", parent.display()),
                });
            }
        }
        let existed = target.exists();
        if mode == "create_new" && existed {
            return Err(HarnessError::Tool {
                tool: "fs.write".to_string(),
                message: format!(
                    "`{}` already exists and mode is create_new",
                    resolved.relative
                ),
            });
        }
        let final_bytes = if mode == "append" {
            let mut existing = match tokio::fs::read(&target).await {
                Ok(existing) => existing,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(err) => {
                    return Err(HarnessError::io(format!("read {}", resolved.relative), err));
                }
            };
            existing.extend_from_slice(bytes);
            if existing.len() as u64 > ctx.limits.max_write_bytes {
                return Err(HarnessError::Tool {
                    tool: "fs.write".to_string(),
                    message: format!(
                        "appended file would reach {} bytes, above the {} byte limit",
                        existing.len(),
                        ctx.limits.max_write_bytes
                    ),
                });
            }
            existing
        } else {
            bytes.to_vec()
        };
        atomic_write(&target, &final_bytes).await?;
        let digest = sha256_hex(&final_bytes);
        ctx.store.record_artifact(
            &ctx.session_id,
            "fs.write",
            &resolved.absolute.to_string_lossy(),
            &digest,
            final_bytes.len() as i64,
        )?;
        Ok(ToolOutcome::ok_with(
            format!(
                "wrote {} bytes to {} ({}, sha256 {})",
                final_bytes.len(),
                resolved.relative,
                if existed { "replaced" } else { "created" },
                digest
            ),
            json!({
                "path": resolved.relative,
                "bytes": final_bytes.len(),
                "sha256": digest,
                "created": !existed,
                "mode": mode,
            }),
        ))
    }
}

/// One mutex per canonical target path, so concurrent writes to the same file
/// cannot read the same original bytes and overwrite each other's update.
fn path_lock(path: &Path) -> Arc<AsyncMutex<()>> {
    static LOCKS: std::sync::OnceLock<Mutex<HashMap<PathBuf, Arc<AsyncMutex<()>>>>> =
        std::sync::OnceLock::new();
    let locks = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut locks = locks.lock().expect("path lock table poisoned");
    locks
        .entry(path.to_path_buf())
        .or_insert_with(|| Arc::new(AsyncMutex::new(())))
        .clone()
}

async fn atomic_write(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| HarnessError::invalid("path", "target has no parent directory"))?;
    let file_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| HarnessError::invalid("path", "target has no file name"))?;
    let temporary = parent.join(format!(".{}.{}.tmp", file_name, uuid::Uuid::new_v4()));
    {
        use tokio::io::AsyncWriteExt;
        let mut file = tokio::fs::File::create(&temporary)
            .await
            .map_err(|err| HarnessError::io(format!("create {}", temporary.display()), err))?;
        file.write_all(bytes)
            .await
            .map_err(|err| HarnessError::io(format!("write {}", temporary.display()), err))?;
        file.flush()
            .await
            .map_err(|err| HarnessError::io(format!("flush {}", temporary.display()), err))?;
        file.sync_all()
            .await
            .map_err(|err| HarnessError::io(format!("sync {}", temporary.display()), err))?;
    }
    // Replacement must not silently widen or narrow the mode of an existing
    // target: an executable script keeps its bits and a 0600 credential file
    // does not become 0644 under the default umask.
    if let Ok(metadata) = std::fs::metadata(target) {
        tokio::fs::set_permissions(&temporary, metadata.permissions())
            .await
            .map_err(|err| {
                HarnessError::io(format!("preserve permissions of {}", target.display()), err)
            })?;
    }
    if let Err(err) = tokio::fs::rename(&temporary, target).await {
        let _ = tokio::fs::remove_file(&temporary).await;
        return Err(HarnessError::io(
            format!("rename into {}", target.display()),
            err,
        ));
    }
    Ok(())
}

fn fs_list_spec() -> ToolSpec {
    ToolSpec {
        name: "fs.list".to_string(),
        description: "List a directory tree without reading file contents. Returns name, type, \
                      size and modification time for each entry, depth-first and sorted. Build, \
                      dependency and version-control directories are skipped. Use depth=1 for a \
                      quick orientation and depth up to 5 for a subtree."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "depth": {"type": "integer", "minimum": 1, "maximum": 5},
                "include_hidden": {"type": "boolean"}
            },
            "additionalProperties": false
        }),
        capabilities: vec![crate::policy::Capability::FsRead],
        read_only: true,
    }
}

/// `fs.list` implementation.
pub struct FsList;

#[async_trait]
impl Tool for FsList {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(fs_list_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        let requested = input
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or(".")
            .to_string();
        let depth = input
            .get("depth")
            .and_then(Value::as_u64)
            .unwrap_or(2)
            .clamp(1, 5) as usize;
        let include_hidden = input
            .get("include_hidden")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let resolved = ctx.authorize_path("fs.list", &requested, false).await?;
        let root = resolved.absolute.clone();
        if !root.is_dir() {
            return Err(HarnessError::Tool {
                tool: "fs.list".to_string(),
                message: format!("`{}` is not a directory", resolved.relative),
            });
        }
        let entries =
            tokio::task::spawn_blocking(move || collect_entries(&root, depth, include_hidden))
                .await
                .map_err(|err| HarnessError::Tool {
                    tool: "fs.list".to_string(),
                    message: format!("listing task failed: {err}"),
                })??;
        let truncated = entries.len() >= LIST_MAX_ENTRIES;
        Ok(ToolOutcome::ok_with(
            serde_json::to_string_pretty(&json!({
                "root": resolved.relative,
                "entries": entries,
                "truncated": truncated,
            }))
            .unwrap_or_else(|_| "{}".to_string()),
            json!({"entries": entries.len(), "truncated": truncated}),
        ))
    }
}

fn collect_entries(root: &Path, depth: usize, include_hidden: bool) -> Result<Vec<Value>> {
    let mut entries = Vec::new();
    for entry in WalkDir::new(root)
        .max_depth(depth)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            if entry.depth() > 0 && entry.file_type().is_dir() {
                if SKIPPED_DIRECTORIES.contains(&name.as_ref()) {
                    return false;
                }
                if !include_hidden && name.starts_with('.') {
                    return false;
                }
            }
            true
        })
    {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                entries.push(json!({"error": err.to_string()}));
                continue;
            }
        };
        if entry.depth() == 0 {
            continue;
        }
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(err) => {
                entries.push(json!({
                    "path": entry.path().to_string_lossy(),
                    "error": err.to_string()
                }));
                continue;
            }
        };
        let relative = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace(char::from(92), "/");
        let modified = metadata
            .modified()
            .ok()
            .map(|time| {
                chrono::DateTime::<chrono::Utc>::from(time)
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            })
            .unwrap_or_default();
        entries.push(json!({
            "path": relative,
            "type": if metadata.is_dir() { "dir" } else if metadata.file_type().is_symlink() { "symlink" } else { "file" },
            "size": metadata.len(),
            "modified": modified,
        }));
        if entries.len() >= LIST_MAX_ENTRIES {
            break;
        }
    }
    Ok(entries)
}

fn fs_search_spec() -> ToolSpec {
    ToolSpec {
        name: "fs.search".to_string(),
        description: "Search file contents with a regular expression. Returns up to max_results \
                      matches with workspace-relative path, 1-based line and column, the matching \
                      line, and optional surrounding context. Skips dependency, build and VCS \
                      directories and files larger than 4 MiB. Use include to restrict to a glob \
                      such as `**/*.rs`."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "minLength": 1},
                "path": {"type": "string"},
                "include": {"type": "string"},
                "case_insensitive": {"type": "boolean"},
                "context_lines": {"type": "integer", "minimum": 0, "maximum": 5},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 2000}
            },
            "required": ["pattern"],
            "additionalProperties": false
        }),
        capabilities: vec![crate::policy::Capability::FsRead],
        read_only: true,
    }
}

/// `fs.search` implementation.
pub struct FsSearch;

#[async_trait]
impl Tool for FsSearch {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(fs_search_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        let pattern = require_str(&input, "pattern")?;
        let requested = input
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or(".")
            .to_string();
        let include = input
            .get("include")
            .and_then(Value::as_str)
            .map(|s| s.to_string());
        let case_insensitive = input
            .get("case_insensitive")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let context_lines = input
            .get("context_lines")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .clamp(0, 5) as usize;
        let max_results = input
            .get("max_results")
            .and_then(Value::as_u64)
            .unwrap_or(200)
            .clamp(1, 2000) as usize;

        let regex = regex::RegexBuilder::new(&pattern)
            .case_insensitive(case_insensitive)
            .size_limit(4 * 1024 * 1024)
            .build()
            .map_err(|err| HarnessError::ToolInput {
                tool: "fs.search".to_string(),
                message: format!("invalid regular expression `{pattern}`: {err}"),
            })?;
        let include = match include {
            Some(pattern) => Some(GlobMatcher::new(&[pattern])?),
            None => None,
        };
        let resolved = ctx.authorize_path("fs.search", &requested, false).await?;
        let root = resolved.absolute.clone();
        if !root.exists() {
            return Err(HarnessError::Tool {
                tool: "fs.search".to_string(),
                message: format!("`{}` does not exist", resolved.relative),
            });
        }
        let root_for_task = root.clone();
        let policy = ctx.policy.clone();
        let search = tokio::task::spawn_blocking(move || {
            search_files(
                &root_for_task,
                &regex,
                include.as_ref(),
                context_lines,
                max_results,
                &policy,
            )
        })
        .await
        .map_err(|err| HarnessError::Tool {
            tool: "fs.search".to_string(),
            message: format!("search task failed: {err}"),
        })??;
        let (matches, truncated) = search;
        Ok(ToolOutcome::ok_with(
            serde_json::to_string_pretty(&json!({
                "root": resolved.relative,
                "match_count": matches.len(),
                "truncated": truncated,
                "matches": matches,
            }))
            .unwrap_or_else(|_| "{}".to_string()),
            json!({"match_count": matches.len(), "truncated": truncated}),
        ))
    }
}

fn search_files(
    root: &Path,
    regex: &regex::Regex,
    include: Option<&GlobMatcher>,
    context_lines: usize,
    max_results: usize,
    policy: &crate::policy::PolicyEngine,
) -> Result<(Vec<Value>, bool)> {
    let mut matches = Vec::new();
    let mut truncated = false;
    let mut files: Vec<PathBuf> = Vec::new();
    if root.is_file() {
        files.push(root.to_path_buf());
    } else {
        for entry in WalkDir::new(root)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|entry| {
                let name = entry.file_name().to_string_lossy();
                entry.depth() == 0
                    || !(entry.file_type().is_dir() && SKIPPED_DIRECTORIES.contains(&name.as_ref()))
            })
            .filter_map(|entry| entry.ok())
        {
            if entry.file_type().is_file() {
                files.push(entry.path().to_path_buf());
            }
        }
    }

    for path in files {
        if matches.len() >= max_results {
            truncated = true;
            break;
        }
        let allowed = policy
            .resolve_path(&path.to_string_lossy(), false)
            .map(|resolved| resolved.sensitive.is_none())
            .unwrap_or(false);
        if !allowed {
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace(char::from(92), "/");
        if let Some(matcher) = include
            && !matcher.is_match(&relative)
        {
            continue;
        }
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if metadata.len() > SEARCH_MAX_FILE_BYTES {
            continue;
        }
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        if is_binary(&bytes) {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = text.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if matches.len() >= max_results {
                truncated = true;
                break;
            }
            if let Some(found) = regex.find(line) {
                let context_start = index.saturating_sub(context_lines);
                let context_end = (index + context_lines + 1).min(lines.len());
                let context: Vec<Value> = (context_start..context_end)
                    .map(|line_index| {
                        json!({
                            "line": line_index + 1,
                            "text": lines[line_index],
                            "match": line_index == index,
                        })
                    })
                    .collect();
                matches.push(json!({
                    "path": relative,
                    "line": index + 1,
                    "column": line[..found.start()].chars().count() + 1,
                    "text": line,
                    "context": context,
                }));
            }
        }
    }
    Ok((matches, truncated))
}

/// Whether a byte slice looks like binary content.
fn is_binary(bytes: &[u8]) -> bool {
    let probe = &bytes[..bytes.len().min(8192)];
    probe.contains(&0)
}

fn require_str(input: &Value, field: &str) -> Result<String> {
    match input.get(field).and_then(Value::as_str) {
        Some(value) if !value.trim().is_empty() => Ok(value.to_string()),
        _ => Err(HarnessError::invalid(
            field,
            format!("`{field}` must be a non-empty string"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{AutoBroker, PolicyConfig, PolicyEngine};
    use crate::redact::Redactor;
    use crate::store::Store;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    fn context(dir: &Path) -> ToolContext {
        let policy = Arc::new(
            PolicyEngine::new(
                PolicyConfig::default(),
                dir,
                crate::domain::Purpose::SoftwareEngineering,
                Arc::new(Redactor::new(&[]).expect("redactor")),
            )
            .expect("policy"),
        );
        let store = Store::open_in_memory().expect("store");
        let session = store
            .create_session(
                "software_engineering",
                "test",
                &dir.to_string_lossy(),
                json!({}),
            )
            .expect("session");
        ToolContext {
            session_id: session.id,
            turn: 1,
            limits: super::super::ToolLimits::from_policy(&policy),
            policy,
            store,
            audit_key: Arc::new(crate::audit::AuditKey::from_bytes([5u8; 32])),
            broker: Arc::new(AutoBroker),
            http: reqwest::Client::new(),
            data_dir: dir.to_path_buf(),
            artifacts_dir: dir.join("artifacts"),
            redactor: Arc::new(Redactor::new(&[]).expect("redactor")),
            cancel: CancellationToken::new(),
            notifier: None,
        }
    }

    #[tokio::test]
    async fn search_never_reads_sensitive_files() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(
            dir.path().join(".env"),
            "TOKEN=needle
",
        )
        .expect("env");
        std::fs::write(
            dir.path().join("notes.txt"),
            "needle in notes
",
        )
        .expect("notes");
        let ctx = context(dir.path());
        let outcome = FsSearch
            .invoke(&ctx, json!({"pattern": "needle"}))
            .await
            .expect("search");
        assert!(!outcome.is_error);
        assert!(outcome.content.contains("notes.txt"));
        assert!(!outcome.content.contains(".env"));
        assert!(!outcome.content.contains("TOKEN="));
    }

    #[tokio::test]
    async fn write_then_read_round_trips() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path());
        let write = FsWrite
            .invoke(
                &ctx,
                json!({"path": "notes.txt", "content": "line one\nline two\n"}),
            )
            .await
            .expect("write");
        assert!(!write.is_error);
        let read = FsRead
            .invoke(&ctx, json!({"path": "notes.txt"}))
            .await
            .expect("read");
        assert!(read.content.contains("line one"));
        assert!(read.content.contains("lines: 1-2 of 2"));
    }

    #[tokio::test]
    async fn read_honors_offset_and_limit() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("f.txt"), "a\nb\nc\nd\n").expect("seed");
        let ctx = context(dir.path());
        let read = FsRead
            .invoke(&ctx, json!({"path": "f.txt", "offset": 2, "limit": 2}))
            .await
            .expect("read");
        assert!(read.content.contains("lines: 2-3 of 4"));
        assert!(read.content.ends_with("b\nc\n"));
    }

    #[tokio::test]
    async fn append_and_create_new_modes() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path());
        FsWrite
            .invoke(&ctx, json!({"path": "log.txt", "content": "a"}))
            .await
            .expect("write");
        FsWrite
            .invoke(
                &ctx,
                json!({"path": "log.txt", "content": "b", "mode": "append"}),
            )
            .await
            .expect("append");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("log.txt")).expect("read"),
            "ab"
        );
        let err = FsWrite
            .invoke(
                &ctx,
                json!({"path": "log.txt", "content": "c", "mode": "create_new"}),
            )
            .await
            .expect_err("must refuse");
        assert!(matches!(err, HarnessError::Tool { .. }));
    }

    #[tokio::test]
    async fn writes_outside_workspace_are_denied() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path());
        let err = FsWrite
            .invoke(&ctx, json!({"path": "../../escape.txt", "content": "x"}))
            .await
            .expect_err("denied");
        assert!(matches!(err, HarnessError::PolicyDenied { .. }));
    }

    #[tokio::test]
    async fn list_and_search_respect_skips_and_globs() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::create_dir_all(dir.path().join("src/nested")).expect("mkdir");
        std::fs::create_dir_all(dir.path().join("node_modules/pkg")).expect("mkdir");
        std::fs::write(
            dir.path().join("src/main.rs"),
            "fn main() { needs_attention(); }\n",
        )
        .expect("seed");
        std::fs::write(dir.path().join("src/nested/lib.rs"), "// needs_attention\n").expect("seed");
        std::fs::write(
            dir.path().join("node_modules/pkg/index.js"),
            "needs_attention()\n",
        )
        .expect("seed");
        std::fs::write(dir.path().join("binary.bin"), b"\x00needs_attention").expect("seed");
        let ctx = context(dir.path());

        let listed = FsList
            .invoke(&ctx, json!({"path": ".", "depth": 3}))
            .await
            .expect("list");
        assert!(listed.content.contains("src/main.rs"));
        assert!(!listed.content.contains("node_modules"));

        let found = FsSearch
            .invoke(
                &ctx,
                json!({"pattern": "needs_attention", "include": "**/*.rs", "context_lines": 1}),
            )
            .await
            .expect("search");
        assert!(found.content.contains("src/main.rs"));
        assert!(found.content.contains("src/nested/lib.rs"));
        assert!(!found.content.contains("node_modules"));
        assert!(!found.content.contains("binary.bin"));
        assert!(found.content.contains("\"line\": 1"));
    }

    #[tokio::test]
    async fn invalid_regex_is_reported_as_input_error() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path());
        let err = FsSearch
            .invoke(&ctx, json!({"pattern": "("}))
            .await
            .expect_err("invalid regex");
        assert!(matches!(err, HarnessError::ToolInput { .. }));
    }

    #[tokio::test]
    async fn binary_read_is_reported_without_inlining() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("blob.bin"), b"\x00\x01\x02").expect("seed");
        let ctx = context(dir.path());
        let read = FsRead
            .invoke(&ctx, json!({"path": "blob.bin"}))
            .await
            .expect("read");
        assert!(read.content.contains("binary: true"));
        assert_eq!(read.metadata["binary"], true);
    }
}
