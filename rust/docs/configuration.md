# Configuration

Configuration is one TOML file. Secrets are never stored in it: a provider names
an environment variable, and `${VAR}` placeholders in provider, MCP and webhook
headers are expanded at load time.

## Loading

1. `--config <path>` or `ARTEX_CONFIG` selects a file explicitly.
2. Otherwise `artex.toml` or `artex.config.toml` in the current directory.
3. Otherwise `artex/artex.toml` or `artex.toml` under the platform config dir.
4. Otherwise built-in defaults are used.

After parsing, environment overlays apply: `ARTEX_PURPOSE`,
`ARTEX_WORKSPACE`, `ARTEX_DATA_DIR`, `ARTEX_MODEL`, `ARTEX_TEMPERATURE`,
`ARTEX_MAX_STEPS`, `ARTEX_PROVIDER`, `ARTEX_BASE_URL`, `ARTEX_API_KEY`,
`ARTEX_API_TOKEN`, `ARTEX_BIND`, `ARTEX_LOG_LEVEL`.

Unknown keys are rejected, so a typo cannot silently change posture. `artex
doctor` validates the effective configuration and every derived path.

## Paths

`harness.workspace` is the root for relative paths and the default tool working
directory. `harness.data_dir` defaults to the platform data directory and holds:

```
<data_dir>/artex.db          SQLite database (WAL)
<data_dir>/audit.key         HMAC key for the audit chain (0600)
<data_dir>/artifacts/...     spilled tool output and written files
```

`storage.database` overrides only the database path. The audit key stays beside
the resolved data directory; back it up with the database.

## Full example

```toml
default_provider = "openai"

[harness]
purpose = "general"           # general | software_engineering | security_assessment |
                              # research | data_analysis | operations | incident_response | education
workspace = "./work"
# data_dir = "./.artex"
# model = "gpt-4.1"           # optional override for every provider
max_steps = 48
max_wall_seconds = 1800
max_tokens_per_turn = 500000
max_tool_calls = 200
tool_concurrency = 4
stream = true
system_prompt_extra = ""

[providers.openai]
kind = "openai"               # openai | anthropic
model = "gpt-4.1"
base_url = "https://api.openai.com/v1"
api_key_env = "OPENAI_API_KEY"
require_api_key = true
context_window = 128000
max_output_tokens = 8192
stream = true
timeout_secs = 180
max_retries = 3
# temperature = 0.2
# headers = { "x-organization" = "team" }
# api_version = "2023-06-01"  # Anthropic only

[providers.claude]
kind = "anthropic"
model = "claude-sonnet-4-5"
base_url = "https://api.anthropic.com/v1"
api_key_env = "ANTHROPIC_API_KEY"
require_api_key = true
context_window = 200000
max_output_tokens = 8192
stream = true

[policy]
approval = "ask"              # auto | ask | deny
allow_read = true
allow_write = true
allow_exec = true
allow_network = true
allow_memory_write = true
allowed_roots = []            # defaults to the workspace
denied_paths = []
sensitive_paths = []          # defaults to credential patterns; see policy/mod.rs
deny_sensitive_reads = false
allow_hidden_files = true
max_read_bytes = 8388608
max_write_bytes = 8388608
network = "open"              # open | allowlist | deny
allowed_hosts = []
denied_hosts = []
allow_private_networks = false
allowed_schemes = ["http", "https"]
allowed_ports = []
allow_shell = false
allowed_commands = []
denied_command_patterns = []
approval_command_patterns = []
command_timeout_secs = 300
max_tool_output_bytes = 262144
spill_threshold_bytes = 32768
redact_tool_output = false
redact_patterns = []

[compaction]
enabled = true
mode = "extractive"           # extractive | llm
trigger_ratio = 0.82
target_ratio = 0.55
keep_recent_messages = 8
min_messages = 12
summary_max_tokens = 1500

[server]
bind = "127.0.0.1:8787"
# api_token = ""             # prefer api_token_env or ARTEX_API_TOKEN
api_token_env = "ARTEX_API_TOKEN"
request_limit_bytes = 2097152
sse_keepalive_secs = 15
turn_timeout_secs = 1800
approval_timeout_secs = 900
cors_origins = []

[skills]
# dir = "./skills"            # defaults to <workspace>/skills
max_bundle_bytes = 2097152

[notify]
# webhook_url = "https://example.invalid/hook"
# headers = { "authorization" = "Bearer ${HOOK_TOKEN}" }
events = []                    # empty = all supported events
timeout_secs = 10

[telemetry]
log_level = "info"             # error | warn | info | debug | trace
log_format = "pretty"          # pretty | json
# log_filter = "artex_universal=debug,warn"
# otlp_endpoint = "http://127.0.0.1:4318"
otlp_service_name = "artex-universal"
otlp_timeout_secs = 10

[storage]
# database = "./.artex/artex.db"

[[mcp.servers]]
name = "files"
command = "mcp-files"
args = ["--root", "."]
enabled = true
required = true
timeout_secs = 120
tool_prefix = "files"
assume_read_only = false

# A streamable-HTTP server instead of a stdio child:
# [[mcp.servers]]
# name = "docs"
# url = "https://mcp.example.com/mcp"
# headers = { "authorization" = "Bearer ${DOCS_TOKEN}" }
```

## Providers

The API key resolves in this order: inline `api_key` (usually only set through
an environment overlay), `api_key_env`, the conventional variable for the kind
(`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`), then `ARTEX_API_KEY`. A key is required
for non-loopback endpoints unless `require_api_key = false`.

`model` may be set per provider; `harness.model` overrides all providers and is
what `ProvidersAction::Test` and a session use unless a provider was selected.

## Policy notes

- `approval` applies to gated actions: `auto` allows, `ask` emits an approval
  request, `deny` refuses. Purpose profiles additionally deny capabilities they
  never grant (for example process execution in `research`).
- `allowed_roots` empty means the workspace. Denied paths are glob patterns.
- `allow_private_networks = false` blocks loopback, link-local and private
  addresses after DNS resolution; `allowed_hosts` patterns bypass that for
  explicitly trusted internal services.
- `allow_shell = false` blocks `sh -c`/`cmd /c` forms; `shell.exec` with an
  explicit program and args still needs `allow_exec`.
- `redact_tool_output = true` applies `redact_patterns` to tool output before
  the model sees it; audit and provider errors are always redacted.

## Skills

Each directory under `skills.dir` may contain `SKILL.md`:

```markdown
---
name: deploy
description: ship the service safely
---

# Deploy
Run the tests, then the pipeline.
```

Bundles above `max_bundle_bytes` reject the build. The prompt lists names and
descriptions; `skill.read` returns the body after path authorization.

## Notifications

`webhook_url` receives one JSON envelope:

```json
{
  "event": "turn.completed",
  "service": "artex-universal",
  "timestamp": "2026-12-18T12:00:00Z",
  "payload": {"session_id": "...", "steps": 2, "tool_calls": 0}
}
```

Supported events: `turn.completed`, `turn.failed`, `approval.requested`,
`approval.decided`. Delivery is best-effort with `timeout_secs`; it never
changes a turn outcome. Approval events are detached from the approval path so
a slow endpoint cannot delay an operator prompt.

## OTLP

With `otlp_endpoint`, finished turn and tool spans are posted to
`<endpoint>/v1/traces` using OTLP/HTTP JSON. `Harness::shutdown` drains the
queue with a bounded wait. A failed export is logged and dropped; it never
affects the turn.

## MCP

A stdio server needs `command` (literal executable) and optional `args`, `env`.
An HTTP server needs `url` and optional `headers`; `${VAR}` placeholders expand
from the environment. `required = false` turns a failed server into a warning
instead of a startup failure. `assume_read_only = true` drops the destructive
capability for servers that do not advertise annotations.

`artex mcp-serve` presents this harness as an MCP server over stdio; logs go to
stderr so stdout stays valid JSON-RPC. `POST /mcp` serves one JSON-RPC message
over the authenticated API and returns an `mcp-session-id` header that clients
should echo to keep one backing session.
