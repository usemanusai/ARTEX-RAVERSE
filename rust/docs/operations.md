# Operations

This is the runbook for a deployment of the Rust harness: install, verify,
serve, back up, diagnose and harden.

## Build

```bash
cd rust
cargo build --release
cargo test --all-targets
cargo clippy --all-targets
```

Requirements: Rust 1.90+ (2024 edition). SQLite is bundled through `rusqlite`;
no system SQLite or OpenSSL is needed. The release profile aborts on panic, so a
failure is a clean process exit rather than a half-state.

Binaries: `artex` (the harness) and `mcp_echo` (a protocol test server used by
integration tests).

## First run

```bash
cd rust
cargo run -- config init --path artex.toml
export OPENAI_API_KEY=...
cargo run -- doctor --json
cargo run -- run --prompt "Summarize this repository"
```

`doctor` checks configuration consistency, writable data directory, store schema,
provider keys, policy posture and the audit chain. It prints the explicit
`--config` path it loaded and exits non-zero when any check fails, which makes it
usable as a pre-start gate.

`artex serve` prints a generated bearer token once when none is configured.
Configure `ARTEX_API_TOKEN` (or `server.api_token_env`) in production.

## Serve

```bash
ARTEX_API_TOKEN=... ./artex --config /etc/artex/artex.toml serve
```

The process is one foreground binary. Put it under your supervisor of choice,
for example:

```ini
[Unit]
Description=Artex Universal harness
After=network-online.target

[Service]
User=artex
Environment=ARTEX_API_TOKEN=__set_in_a_secret_store__
ExecStart=/opt/artex/artex --config /etc/artex/artex.toml serve
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/artex

[Install]
WantedBy=multi-user.target
```

The harness is single-tenant: it authenticates one bearer token and has no user
database. Put it behind your own SSO/reverse proxy if several people need it,
and do not expose it to the public internet without that layer.

## Back up and restore

Stop the service or accept a WAL-consistent copy, then copy the whole data
directory:

```
<data_dir>/artex.db       SQLite (WAL/SHM files belong to it)
<data_dir>/audit.key      HMAC key for the audit chain
<data_dir>/artifacts/     spilled tool output and written files
```

The database alone is not a complete backup: without `audit.key` the audit chain
cannot be verified, and without `artifacts/` report links point at missing files.
Treat `audit.key` as a secret with the same care as provider keys. Restore by
placing the same layout and starting the binary; migrations run on open.

## Audit verification

```bash
artex audit verify
curl -s "http://127.0.0.1:8787/v1/audit?verify=true&limit=5000" \
  -H "authorization: Bearer $TOKEN"
```

Verification recomputes every record's HMAC from its fields and the previous
hash. A break identifies `first_invalid_seq`. Records are appended for turn
start/finish, tool decisions, approvals, ledger changes, session updates and
reportable failures; a missing record is as meaningful as an altered one.

## Reports

```bash
artex report --session <id> --format markdown
artex report --session <id> --format json | jq .counts
```

or `GET /v1/sessions/{id}/report`. A report is read-only and safe to archive.

## Skills

Create `<workspace>/skills/<name>/SKILL.md` with `name` and `description`
frontmatter. Restart the process (the library is indexed at build) and confirm:

```bash
artex skills --json
```

Skills never grant capabilities; they are procedure text. Keep them free of
secrets because they enter the model's context when read.

## Webhooks

Set `notify.webhook_url` and optionally `notify.events`. The receiver gets one
JSON envelope per event with `event`, `service`, `timestamp` and `payload`.
Delivery is best-effort: a non-2xx or timeout is logged and dropped. Approval
events are detached from the approval path, so a slow endpoint cannot delay the
operator prompt; it can, however, reorder `approval.requested` and
`approval.decided` if ordering matters to your receiver.

## OTLP

Set `telemetry.otlp_endpoint` to an OTLP/HTTP collector. Traces are posted to
`<endpoint>/v1/traces` as OTLP JSON with `service.name` and spans for turns and
tool calls. A failed export is logged. `Harness::shutdown` drains queued spans
with a bounded wait.

## MCP

As a client, configure stdio or HTTP servers under `[[mcp.servers]]`; inspect the
handshake with `artex mcp list`. As a server, run `artex mcp-serve` (stdio) or
call `POST /mcp` over the authenticated API. In server mode approvals cannot
prompt, so an `ask` decision resolves to denial rather than silently running the
action.

## Troubleshooting

| Symptom | Check |
|---|---|
| `doctor` fails on configuration | The printed config path, unknown keys, `default_provider` existence |
| `doctor` fails on provider key | `api_key_env`, conventional variable, `ARTEX_API_KEY`; loopback endpoints may set `require_api_key = false` |
| `provider_error` in a turn | The endpoint is reachable, `base_url` includes the API version prefix, the configured timeout/retries |
| `policy_denied` | The purpose profile, `allow_*`, `allowed_roots`, `denied_paths`, egress rules, command rules |
| Turn stays pending | The approval stream: decide through the API, `artex approvals decide`, or let `approval_timeout_secs` expire |
| `turn_in_progress` | One turn per session is enforced; cancel the running turn or wait |
| UI loads but calls fail | Paste the current bearer token; the shell is public, the API is not |
| `no modules available` on `/readyz` | Provider configuration is unusable; `doctor` names the field |
| MCP client cannot connect | HTTP servers must answer `initialize`, the notification, and echo `mcp-session-id`; stdio servers must keep stdout clean (logs go to stderr) |

## Hardening checklist

- Run as a dedicated user, with the workspace and data directory owned by it.
- Set `approval = "ask"` unless the harness runs in a disposable sandbox.
- Keep `allow_private_networks = false` unless the target set is internal.
- Keep `allow_shell = false`; use explicit programs and args.
- Review `sensitive_paths` and set `deny_sensitive_reads = true` when the model
  never needs credentials.
- Put the API behind TLS and, for multiple operators, an SSO proxy.
- Back up `audit.key` with the database and verify the chain after restore.
- Bound `max_wall_seconds`, `max_tokens_per_turn`, `max_tool_calls` and
  `server.request_limit_bytes` for the deployment's size.
- Treat report artifacts as sensitive: they can contain tool output.
