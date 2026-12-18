# Artex Universal (Rust)

A domain-agnostic AI harness written in Rust. It is the same architecture as
the Go `artex-raverse` harness — a model loop over a typed tool surface, a
capability policy, an evidence ledger and a tamper-evident audit chain — with
the security-assessment assumptions removed and replaced by selectable purpose
profiles.

The Go repository this workspace sits in remains the reference implementation of
that architecture. This crate is an independent implementation: it does not
compile or call Go code, and it does not attempt a line-for-line port. See
[PARITY.md](PARITY.md) for the subsystem-by-subsystem accounting.

## Documentation

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Runtime objects, one turn step by step, invariants, data model, extension points |
| [docs/api.md](docs/api.md) | Authentication, every endpoint, SSE event schema, approvals, reports, MCP over HTTP, UI |
| [docs/configuration.md](docs/configuration.md) | Every configuration key, defaults, a complete example, policy/provider/MCP notes |
| [docs/operations.md](docs/operations.md) | Build, first run, service unit, backup/restore, audit verification, troubleshooting, hardening |
| [docs/tools.md](docs/tools.md) | Tool catalog with arguments, capabilities and enforcement notes |

## Why "universal"

A harness becomes domain-specific when its scope model, egress rules, evidence
rules and prompt are wired into the agent. Here they are a *profile*:

| Purpose | Posture |
|---|---|
| `general` | every capability available under policy |
| `software_engineering` | repository reads/writes, builds, tests |
| `security_assessment` | scope-bound, evidence-first, exec gated per command |
| `research` | network-heavy, no process execution |
| `data_analysis` | reproducible computation, writes to disk |
| `operations` | live-system changes with rollback awareness |
| `incident_response` | evidence preservation before remediation |
| `education` | explanatory, smallest working example |

A profile changes the system prompt, the advertised tools and the approval
posture. It never changes the loop, the store, the policy engine or a tool
implementation — which is what makes the harness universal rather than one
harness per domain.

## Architecture

```mermaid
flowchart LR
  CLI[CLI] --> H[Harness loop]
  API[HTTP API] --> H
  UI[Operator UI /ui] --> API
  MCPC[MCP clients] --> MCPS[MCP server mode]
  H --> P[Provider registry]
  P --> O[OpenAI-compatible]
  P --> A[Anthropic]
  H --> T[Tool registry]
  T --> FS[fs.*]
  T --> SH[shell.exec]
  T --> HT[http.request]
  T --> MEM[claim.* / evidence.*]
  T --> PLAN[task.*]
  T --> MCP[MCP stdio / HTTP]
  T --> SK[skill.* bundles]
  T --> POL[Policy engine]
  POL --> AUD[(Audit chain)]
  H --> ST[(SQLite: sessions, messages, receipts, claims, approvals)]
  H --> CP[Compaction]
  CP --> P
  H --> REP[Report engine]
  H --> NT[Webhook notifier]
  H --> OTLP[OTLP exporter]
  REP --> API
  REP --> CLI
```

The loop: persist the request, request a completion, execute every tool call the
model asks for, persist results and receipts, compact when the context window
fills, repeat until the model stops calling tools or a budget is exhausted. Every
decision is written to the audit chain before the next model request.

## Build and test

```bash
cd rust
cargo build --release
cargo test --all-targets
```

Requirements: Rust 1.90+ (2024 edition). SQLite is vendored through
`rusqlite`'s bundled build; no system library is needed.

## Quickstart

```bash
cd rust
cargo run -- config init --path artex.toml
export OPENAI_API_KEY=...            # or the provider's api_key_env
cargo run -- doctor                  # verifies config, store, keys, audit chain
cargo run -- run --purpose software_engineering --prompt "Explain this repository's test layout"
cargo run -- chat                    # interactive session with approval prompts
cargo run -- serve                   # HTTP API + operator UI on 127.0.0.1:8787
cargo run -- report --session <id>   # Markdown (or --format json) session report
cargo run -- skills                  # indexed SKILL.md bundles
cargo run -- mcp-serve               # expose the harness as an MCP server over stdio
```

`artex serve` prints a generated bearer token when none is configured. Pin one
with `ARTEX_API_TOKEN` or `server.api_token_env`.

### CLI

| Command | Purpose |
|---|---|
| `serve [--bind]` | HTTP API, SSE turns, reports and `/ui` |
| `run --prompt` | one turn, rendered or `--json` newline events |
| `chat [--session]` | interactive turns with approval prompts and `/help` commands |
| `sessions` | `list` stored sessions or `show` one |
| `tools [--purpose]` | tool inventory |
| `providers` | `list` configuration or `test` a real probe |
| `doctor [--json]` | configuration, store, paths, keys and audit chain |
| `audit` | `verify` the chain or `list` records |
| `approvals` | `list` requests or `decide` one |
| `report --session` | Markdown or JSON report |
| `skills [--json]` | indexed `SKILL.md` bundles |
| `mcp list` | connect configured MCP servers and inspect tools |
| `mcp-serve` | expose this harness as an MCP server over stdio |
| `config` | `show`, `init` or `path` configuration |

### API

| Method | Path | Purpose |
|---|---|---|
| GET | `/healthz`, `/readyz` | liveness and readiness (unauthenticated) |
| GET | `/v1/meta` | purpose, workspace, policy posture, providers, MCP |
| GET | `/v1/tools?purpose=` | tool inventory with JSON schemas and capabilities |
| GET | `/v1/providers` | configured providers and defaults |
| GET | `/v1/metrics` | process counters |
| POST/GET | `/v1/sessions` | create/list sessions |
| GET/PATCH | `/v1/sessions/{id}` | session detail; rename or change status |
| GET/POST | `/v1/sessions/{id}/messages` | transcript; POST runs a turn as SSE |
| GET | `/v1/sessions/{id}/tasks` | plan |
| GET | `/v1/sessions/{id}/claims` | ledger with evidence |
| GET | `/v1/sessions/{id}/artifacts` | spilled outputs and written files |
| GET | `/v1/sessions/{id}/receipts` | tool invocations |
| POST | `/v1/sessions/{id}/cancel` | cancel the running turn |
| GET | `/v1/approvals` | approval requests by status |
| POST | `/v1/approvals/{id}` | approve or deny |
| GET | `/v1/audit?verify=true` | audit records and chain verification |
| GET | `/v1/sessions/{id}/report?format=` | Markdown or JSON session report |
| GET | `/ui` | embedded operator console (loads with a bearer token) |
| POST | `/mcp` | one JSON-RPC message to the MCP server surface |

A turn streams `turn_started`, `text_delta`, `thinking_delta`, `tool_started`,
`tool_finished`, `approval_requested`, `usage`, `compaction`, `turn_completed`
and `error` events.

```bash
TOKEN=...
curl -s http://127.0.0.1:8787/v1/sessions \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"purpose":"research","title":"question"}'

curl -N http://127.0.0.1:8787/v1/sessions/<id>/messages \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"input":"Summarize the open questions in docs/"}'
```

## Observability and automation

- **Reports.** `artex report` and `GET /v1/sessions/{id}/report` project the
  session's plan, claim ledger with evidence, tool receipts, artifacts, usage
  and audit state into Markdown or JSON.
- **Skills.** `<workspace>/skills/<name>/SKILL.md` bundles are indexed at build
  time, advertised in the prompt, listed by `skill.list` and read by
  `skill.read`. They grant nothing: every action inside still passes policy.
- **Notifications.** `[notify] webhook_url` delivers one JSON envelope per
  subscribed `turn.completed`, `turn.failed`, `approval.requested` or
  `approval.decided` event, with optional headers and timeout.
- **OTLP.** `[telemetry] otlp_endpoint` enables OTLP/HTTP JSON trace export for
  turns and tool calls to `<endpoint>/v1/traces`.
- **MCP server mode.** `artex mcp-serve` speaks JSON-RPC over stdio;
  `POST /mcp` answers one JSON-RPC message over the authenticated API. Tools,
  session reports as resources and purpose charters as prompts are exposed.
  Approvals cannot prompt in a non-interactive transport, so `ask` resolves to
  denial there rather than silently running.

## Security model

- **One authorization point.** Tools ask `ToolContext`, which asks the policy
  engine. A tool cannot execute without a decision, and every decision is
  audited.
- **Capabilities, not names.** `fs.read`, `fs.write`, `process.exec`,
  `net.egress`, `memory.write`, `system.destructive`. Purpose profiles gate the
  set; configuration gates each resource.
- **Path containment.** Paths are lexically normalized, symlinked ancestors are
  canonicalized, and the result must live under a configured root. Writes are
  atomic. Sensitive credential files require approval.
- **Egress control.** Scheme/host/port rules, deny lists, an allowlist mode, and
  a post-DNS check so a public name cannot resolve to loopback or link-local
  addresses (cloud metadata included unless explicitly allowed).
- **Command control.** Always-denied patterns (filesystem destruction, disk
  formatting, fork bombs, remote-code pipes, anti-forensic wipes), an approval
  tier for irreversible operations, an optional program allowlist, and shell
  interpreters gated behind an explicit policy flag.
- **Approval flow.** Gated actions persist an approval request, emit it on the
  turn stream, and wait for a decision with a timeout. Denials are audited.
  The operator UI authenticates with the same bearer token; the HTML shell is
  public, every data call is not. CLI decisions are observed durably as well as
  through the in-flight channel.
- **Secrets never reach the model.** Provider keys come from the environment,
  are wrapped in a type whose `Debug`/`Display`/`Serialize` redact them, and are
  stripped from child process environments. A credential pattern set redacts
  provider errors and audit records; inline tool output redaction is optional.
- **Tamper-evident audit.** Every record commits to its fields and the previous
  hash under HMAC-SHA256 with a key stored beside the database. `artex audit
  verify` and `GET /v1/audit?verify=true` recompute the whole chain.

## Durability and limits

SQLite runs in WAL mode with foreign keys and a busy timeout. Transcripts,
receipts, claims, evidence, approvals, artifacts and audit rows are committed
before the next provider request, so an interrupted turn resumes from a
consistent state. Each turn is serialized per session.

Budgets: `max_steps`, `max_wall_seconds`, `max_tokens_per_turn`,
`max_tool_calls`, plus per-provider timeouts and retries with `Retry-After`
support. Compaction runs in extractive mode by default (deterministic, no
provider call) or LLM-summary mode with automatic fallback.

## Configuration

`artex config init` writes a complete annotated file. Secrets are never stored in
it: providers name an environment variable, and `${VAR}` placeholders are
expanded in provider, MCP and webhook headers at load time. Every key, default and a
complete example are in [docs/configuration.md](docs/configuration.md).

## Non-goals

This crate does not ship a multi-tenant user database, a Ghidra internals port,
a JEPA world model or Android tooling. The operator UI is a single embedded
page, not a multi-user front end. Those remain separate subsystems; see
PARITY.md for what is and is not implemented here.
