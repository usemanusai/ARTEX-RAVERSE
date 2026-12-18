//! Process execution with policy gating, output caps and hard timeouts.
//!
//! Execution is the sharpest tool in the harness, so it is deliberately narrow:
//! either an explicit `program` plus arguments, or a single `command` string
//! that is handed to the platform shell. Both paths pass the command guard,
//! which refuses destructive programs and interpreters unless policy allows
//! them, and both run with a sanitized environment so model keys and tokens do
//! not leak into child processes.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::error::{HarnessError, Result};

use super::{Tool, ToolContext, ToolOutcome, ToolSpec};

const READ_CAP: usize = 2 * 1024 * 1024;

/// Environment variables that must never reach a child process.
fn looks_secret(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    const MARKERS: [&str; 8] = [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "AUTH",
        "SESSION",
    ];
    MARKERS.iter().any(|marker| upper.contains(marker)) && !upper.ends_with("_FILE")
}

/// Environment for a child process, with credential-bearing variables removed.
pub(crate) fn sanitized_environment() -> BTreeMap<String, String> {
    std::env::vars()
        .filter(|(name, _)| !looks_secret(name))
        .collect()
}

fn shell_program(command: &str) -> (String, Vec<String>) {
    if cfg!(windows) {
        (
            "cmd".to_string(),
            vec!["/C".to_string(), command.to_string()],
        )
    } else {
        (
            "sh".to_string(),
            vec!["-lc".to_string(), command.to_string()],
        )
    }
}

fn shell_spec() -> ToolSpec {
    ToolSpec {
        name: "shell.exec".to_string(),
        description: "Run a process inside the workspace. Provide either `program` with `args` \
                      (preferred: no shell parsing) or a single `command` string that runs through \
                      the platform shell. Output is captured with a size cap and the call is killed \
                      on timeout. Destructive commands need operator approval, and shell execution \
                      must be enabled by policy. Use this for builds, tests, version control and \
                      purpose-built CLIs; prefer fs.read/fs.write for file content."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "program": {"type": "string", "minLength": 1},
                "args": {"type": "array", "items": {"type": "string"}, "maxItems": 256},
                "command": {"type": "string", "minLength": 1},
                "cwd": {"type": "string"},
                "timeout_secs": {"type": "integer", "minimum": 1, "maximum": 3600},
                "shell": {"type": "boolean"},
                "stdin": {"type": "string"},
                "env": {"type": "object", "additionalProperties": {"type": "string"}}
            },
            "additionalProperties": false
        }),
        capabilities: vec![crate::policy::Capability::ProcessExec],
        read_only: false,
    }
}

/// `shell.exec` implementation.
pub struct ShellExec;

#[async_trait]
impl Tool for ShellExec {
    fn spec(&self) -> &ToolSpec {
        static SPEC: std::sync::OnceLock<ToolSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(shell_spec)
    }

    async fn invoke(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutcome> {
        let command = input
            .get("command")
            .and_then(Value::as_str)
            .map(|s| s.to_string());
        let program = input
            .get("program")
            .and_then(Value::as_str)
            .map(|s| s.to_string());
        if command.is_some() && program.is_some() {
            return Err(HarnessError::ToolInput {
                tool: "shell.exec".to_string(),
                message: "provide either `command` or `program`, not both".to_string(),
            });
        }

        let mut args: Vec<String> = input
            .get("args")
            .and_then(Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default();
        let (program, through_shell) = match (&command, &program) {
            (Some(command), None) => {
                let (shell, shell_args) = shell_program(command);
                args = shell_args;
                (shell, true)
            }
            (None, Some(program)) => {
                let through_shell = input.get("shell").and_then(Value::as_bool).unwrap_or(false);
                (program.clone(), through_shell)
            }
            (None, None) => {
                return Err(HarnessError::ToolInput {
                    tool: "shell.exec".to_string(),
                    message: "provide `program` with optional `args`, or `command`".to_string(),
                });
            }
            (Some(_), Some(_)) => unreachable!("checked above"),
        };

        ctx.authorize_command("shell.exec", &program, &args, through_shell)
            .await?;

        let cwd_path = match input.get("cwd").and_then(Value::as_str) {
            Some(cwd) => {
                let resolved = ctx.authorize_path("shell.exec", cwd, false).await?;
                if !resolved.absolute.is_dir() {
                    return Err(HarnessError::Tool {
                        tool: "shell.exec".to_string(),
                        message: format!("cwd `{}` is not a directory", resolved.relative),
                    });
                }
                Some(resolved.absolute)
            }
            None => None,
        };

        let timeout_secs = input
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(ctx.limits.command_timeout_secs)
            .clamp(1, 3600);

        let mut environment: BTreeMap<String, String> = sanitized_environment();
        environment.insert("ARTEX_SESSION_ID".to_string(), ctx.session_id.clone());
        environment.insert(
            "ARTEX_WORKSPACE".to_string(),
            ctx.workspace().to_string_lossy().to_string(),
        );
        environment.insert(
            "ARTEX_PURPOSE".to_string(),
            ctx.policy.purpose().id().to_string(),
        );
        environment.insert("CI".to_string(), "1".to_string());
        if let Some(extra) = input.get("env").and_then(Value::as_object) {
            for (name, value) in extra {
                if let Some(value) = value.as_str() {
                    environment.insert(name.clone(), value.to_string());
                }
            }
        }

        let mut command_builder = Command::new(&program);
        command_builder
            .args(&args)
            .env_clear()
            .envs(&environment)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .current_dir(cwd_path.unwrap_or_else(|| ctx.workspace().to_path_buf()));

        let started = std::time::Instant::now();
        let mut child = command_builder.spawn().map_err(|err| HarnessError::Tool {
            tool: "shell.exec".to_string(),
            message: format!("failed to start `{program}`: {err}"),
        })?;

        if let Some(stdin_text) = input.get("stdin").and_then(Value::as_str) {
            if let Some(mut stdin) = child.stdin.take() {
                let bytes = stdin_text.as_bytes().to_vec();
                let write = async move {
                    if let Err(err) = stdin.write_all(&bytes).await {
                        tracing::debug!(error = %err, "stdin write failed");
                    }
                    let _ = stdin.shutdown().await;
                };
                tokio::spawn(write);
            }
        } else {
            drop(child.stdin.take());
        }

        let stdout_handle = child
            .stdout
            .take()
            .map(|stdout| tokio::spawn(read_capped(stdout)));
        let stderr_handle = child
            .stderr
            .take()
            .map(|stderr| tokio::spawn(read_capped(stderr)));

        let wait = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait());
        let (status, timed_out, cancelled) = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => {
                let _ = child.kill().await;
                (None, false, true)
            }
            result = wait => match result {
                Ok(Ok(status)) => (Some(status), false, false),
                Ok(Err(err)) => {
                    let _ = child.kill().await;
                    return Err(HarnessError::Tool {
                        tool: "shell.exec".to_string(),
                        message: format!("waiting for `{program}` failed: {err}"),
                    });
                }
                Err(_) => {
                    let _ = child.kill().await;
                    (None, true, false)
                }
            }
        };

        let drain = Duration::from_secs(5);
        let stdout = match stdout_handle {
            Some(handle) => match tokio::time::timeout(drain, handle).await {
                Ok(Ok(bytes)) => bytes,
                _ => Vec::new(),
            },
            None => Vec::new(),
        };
        let stderr = match stderr_handle {
            Some(handle) => match tokio::time::timeout(drain, handle).await {
                Ok(Ok(bytes)) => bytes,
                _ => Vec::new(),
            },
            None => Vec::new(),
        };
        let duration_ms = started.elapsed().as_millis() as u64;

        if cancelled {
            return Err(HarnessError::Cancelled {
                reason: "shell.exec cancelled by operator".to_string(),
            });
        }

        let stdout_text = String::from_utf8_lossy(&stdout).to_string();
        let stderr_text = String::from_utf8_lossy(&stderr).to_string();
        let exit_code = status.as_ref().and_then(|status| status.code());
        let success = status.map(|status| status.success()).unwrap_or(false) && !timed_out;
        let summary = json!({
            "program": program,
            "args": args,
            "exit_code": exit_code,
            "success": success,
            "timed_out": timed_out,
            "timeout_secs": timeout_secs,
            "duration_ms": duration_ms,
            "stdout": stdout_text,
            "stderr": stderr_text,
        });
        let rendered = serde_json::to_string_pretty(&summary)
            .unwrap_or_else(|_| format!("exit_code: {exit_code:?}"));
        if timed_out {
            return Ok(ToolOutcome::err(format!(
                "command timed out after {timeout_secs}s\n{rendered}"
            )));
        }
        Ok(ToolOutcome::ok_with(
            rendered,
            json!({
                "exit_code": exit_code,
                "success": success,
                "duration_ms": duration_ms,
            }),
        ))
    }
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(mut reader: R) -> Vec<u8> {
    let mut collected = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) => break,
            Ok(read) => {
                if collected.len() < READ_CAP {
                    let remaining = READ_CAP - collected.len();
                    let take = read.min(remaining);
                    collected.extend_from_slice(&buffer[..take]);
                }
            }
            Err(_) => break,
        }
    }
    collected
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{AutoBroker, PolicyConfig, PolicyEngine};
    use crate::redact::Redactor;
    use crate::store::Store;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    fn context(dir: &std::path::Path, allow_shell: bool) -> ToolContext {
        let policy = Arc::new(
            PolicyEngine::new(
                PolicyConfig {
                    allow_shell,
                    ..PolicyConfig::default()
                },
                dir,
                crate::domain::Purpose::Operations,
                Arc::new(Redactor::new(&[]).expect("redactor")),
            )
            .expect("policy"),
        );
        let store = Store::open_in_memory().expect("store");
        let session = store
            .create_session("operations", "test", &dir.to_string_lossy(), json!({}))
            .expect("session");
        ToolContext {
            session_id: session.id,
            turn: 1,
            limits: super::super::ToolLimits::from_policy(&policy),
            policy,
            store,
            audit_key: Arc::new(crate::audit::AuditKey::from_bytes([6u8; 32])),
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
    async fn runs_a_program_and_captures_output() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path(), true);
        #[cfg(windows)]
        let input = json!({"program": "cmd", "args": ["/C", "echo hello"], "shell": true});
        #[cfg(not(windows))]
        let input = json!({"program": "echo", "args": ["hello"]});
        let outcome = ShellExec.invoke(&ctx, input).await.expect("run");
        assert!(!outcome.is_error, "{}", outcome.content);
        assert!(outcome.content.contains("hello"));
        assert_eq!(outcome.metadata["success"], true);
    }

    #[tokio::test]
    async fn shell_mode_requires_policy_permission() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path(), false);
        #[cfg(windows)]
        let input = json!({"command": "echo blocked"});
        #[cfg(not(windows))]
        let input = json!({"command": "echo blocked"});
        let err = ShellExec.invoke(&ctx, input).await.expect_err("denied");
        assert!(matches!(err, HarnessError::PolicyDenied { .. }));

        let permissive = context(dir.path(), true);
        let outcome = ShellExec
            .invoke(&permissive, json!({"command": "echo allowed"}))
            .await
            .expect("run");
        assert!(outcome.content.contains("allowed"));
    }

    #[tokio::test]
    async fn destructive_commands_are_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path(), true);
        let err = ShellExec
            .invoke(&ctx, json!({"command": "rm -rf /"}))
            .await
            .expect_err("denied");
        assert!(matches!(err, HarnessError::PolicyDenied { .. }));
        let audit = ctx
            .store
            .audit_entries(Some(&ctx.session_id), 10)
            .expect("audit");
        assert!(audit.iter().any(|entry| entry.decision == "deny"));
    }

    #[tokio::test]
    async fn secret_environment_is_not_inherited() {
        // SAFETY: test-scoped environment mutation with a unique variable name.
        unsafe { std::env::set_var("ARTEX_TEST_LEAKY_KEY", "should-not-leak") };
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path(), true);
        #[cfg(windows)]
        let input = json!({"command": "set ARTEX_TEST_LEAKY_KEY"});
        #[cfg(not(windows))]
        let input = json!({"command": "printenv ARTEX_TEST_LEAKY_KEY || true"});
        let outcome = ShellExec.invoke(&ctx, input).await.expect("run");
        assert!(!outcome.content.contains("should-not-leak"));
    }

    #[tokio::test]
    async fn timeout_kills_the_process() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path(), true);
        #[cfg(windows)]
        let input = json!({"command": "ping -n 6 127.0.0.1 > nul", "timeout_secs": 1});
        #[cfg(not(windows))]
        let input = json!({"command": "sleep 5", "timeout_secs": 1});
        let outcome = ShellExec.invoke(&ctx, input).await.expect("run");
        assert!(outcome.is_error);
        assert!(outcome.content.contains("timed out"));
    }

    #[tokio::test]
    async fn cwd_must_be_inside_workspace() {
        let dir = tempfile::tempdir().expect("dir");
        let ctx = context(dir.path(), true);
        #[cfg(windows)]
        let input = json!({"command": "dir", "cwd": ".."});
        #[cfg(not(windows))]
        let input = json!({"command": "ls", "cwd": ".."});
        let err = ShellExec.invoke(&ctx, input).await.expect_err("denied");
        assert!(matches!(err, HarnessError::PolicyDenied { .. }));
    }
}
