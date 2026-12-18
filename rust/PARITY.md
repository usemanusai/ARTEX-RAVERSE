# Parity with `artex-raverse` (Go)

This document is the honest accounting of what this Rust crate implements
relative to the Go reference tree in the same repository. It exists because
"parity" is only meaningful when it is measured, and because a claim of a
line-for-line port would be false: the Go tree contains roughly 1,400 Go files
across ~40 subsystems, and this crate is a focused reimplementation of the parts
that make a harness universal.

Status legend:

- **Implemented** — working code, exercised by tests, production-shaped.
- **Partial** — a real implementation of the core idea with named gaps.
- **Not implemented** — no code in this crate.

## Core harness

| Subsystem (Go) | Rust | Status | Notes |
|---|---|---|---|
| `agent` model loop, tool calls, streaming | `agent/mod.rs`, `provider/*` | Implemented | Multi-step loop, parallel tool execution with a concurrency cap, per-session turn serialization, cancellation, budgets. |
| `agent/compaction*` | `agent/compaction.rs` | Implemented | Extractive digest always available; LLM summary mode with extractive fallback; tool-pair boundaries preserved. |
| `agent/budget`, `taskclock`, `cancelcause` | `agent/mod.rs`, `telemetry` | Implemented | Step, wall-clock, token and tool-call budgets; cancellation tokens end a turn cleanly. |
| `agent/provider*`, `agent/bedrock_gateway` | `provider/*` | Partial | OpenAI-compatible and Anthropic dialects with streaming, retries and usage accounting. No Bedrock SigV4 gateway or per-profile routing pools. |
| `agent/capability`, flow intents, planner | `domain`, `agent/prompt.rs` | Partial | Capability policy and purpose profiles are implemented; the graph-based planner, intent lineage, stagnation detection and dreamer are not. |
| `agent/tools*` catalog | `tools/*` | Partial | `fs.*`, `shell.exec`, `http.request`, `claim.*`, `evidence.*`, `task.*`, `scope.check`, MCP tools. Domain-specific scanners (nmap, bbot, Android) are not ported. |
| `config` | `config.rs` | Implemented | Layered file + environment configuration, strict validation, redacted serialization, env-placeholder expansion. |
| `db` (PostgreSQL graph) | `store.rs` (SQLite) | Partial | Sessions, transcripts, receipts, claims, evidence, tasks, approvals, artifacts and audit are implemented. The node/edge exploration graph and its migrations are not. |

## Policy and safety

| Subsystem (Go) | Rust | Status | Notes |
|---|---|---|---|
| `guard`, `llmpolicy` | `policy/*` | Implemented | Capability decisions, approval modes, command guard, path containment, egress rules, DNS re-check, sensitive paths. |
| `egress`, `egress-guard` (proxy) | `policy/net.rs` | Partial | Request-level egress enforcement is implemented; the transparent MITM/egress proxy and its rule files are not. |
| `sandbox`, `landlock`, `hardening` | — | Not implemented | No Landlock/seccomp/container jail. Process execution relies on policy, argument allow/deny patterns, a sanitized environment and hard timeouts. Treat the harness account as the security boundary. |
| `intercept`, `traffic` | — | Not implemented | No HTTP interception proxy, rewrite rules or captured traffic store. |
| `evidence` (chain, verify CLI) | `audit.rs`, `store.rs` | Partial | HMAC-SHA256 hash-chained audit with verification is implemented. Signed evidence bundles and external verification tooling are not. |
| `wordlists`, `skills` | — | Not implemented | No bundled wordlists or skill bundles. |

## Integrations and operations

| Subsystem (Go) | Rust | Status | Notes |
|---|---|---|---|
| `mcphttp`, `cmd/artex-mcp-*` | `mcp.rs`, `mcp_server.rs` | Implemented | MCP client over stdio and streamable HTTP with initialize, tools pagination/calls, resources and prompts, capability gating. Server mode over stdio and authenticated `/mcp`. No OAuth device flow. |
| `server` (HTTP API) | `server.rs` | Implemented | Sessions, turns as SSE, tools, providers, ledger, tasks, artifacts, receipts, approvals, audit, reports, metrics, bearer auth, CORS, body limits and an MCP JSON-RPC endpoint. No multi-user accounts, JWT sessions, websocket chat bridge, or scheduler. |
| `web` (UI) | `ui.rs` | Implemented | One embedded operator console at `/ui`: sessions, streaming chat, approvals, audit verification and reports. No build step or external assets. |
| `telemetry` | `telemetry.rs`, `otlp.rs` | Implemented | Structured logs, in-memory metrics and OTLP/HTTP JSON trace export for turns and tool calls. |
| `llmrec`, `llmpool`, `sidequestion` | — | Not implemented | No LLM call recording store, pooling, or side-question agents. |
| `notify` | `notify.rs` | Implemented | One configured webhook with per-event subscription, headers and timeout. |
| `report` | `report.rs` | Implemented | Markdown/JSON report over sessions, plan, claims, evidence, receipts, artifacts, usage and audit; CLI and API. |
| `skills` | `skills.rs`, `tools/skills.rs` | Implemented | `SKILL.md` bundles indexed, advertised in the prompt, listable and readable; policy still gates reads. |
| `enrich`, `archivestore` | — | Not implemented | No enrichment providers or archive storage. |
| `ghidra`, `jepa`, `jepa_service`, `android`, `chatbridge` | — | Not implemented | Vendor-specific reverse-engineering, world-model, Android and chat-bridge internals are absent; they require their own services, not harness code. |
| `deploy`, Dockerfiles, `install.sh` | — | Not implemented | The crate builds a single binary; deployment manifests are not ported. |

## What "universal" required here

Porting every Go subsystem would make the result a security product again. The
universal layer is the part that was previously implicit:

1. **Purpose profiles** replace hardcoded scope/egress/evidence assumptions with
   per-domain charters and capability postures.
2. **Capability policy** is expressed as six orthogonal capabilities rather than
   pentest-specific verbs, so a new domain adds tools, not enforcement code.
3. **The ledger** is a general claim/evidence model (`observation`, `finding`,
   `hypothesis`, `decision`, `lesson`, `task`) usable by research, operations and
   engineering, not only by findings.
4. **The tool surface** is described by JSON schemas and validated centrally, so
   purpose profiles can advertise or hide tools without touching the loop.

## Filling the remaining gaps

Each unimplemented subsystem is independent, which is why they are listed
separately instead of being stubbed:

- A sandbox requires a platform-specific jail (Landlock on Linux, AppContainer
  or job objects on Windows) plus a supervisor process; it should wrap
  `shell.exec` without changing the tool protocol.
- A transparent egress proxy requires a CONNECT handler and a CA lifecycle; the
  existing `PolicyEngine::authorize_url` is the decision function it should call.
- The interception proxy and traffic store are a pair; the traffic store is best
  modeled as new tables beside `tool_invocations`.
- MCP resources/prompts and OAuth are additive to `mcp.rs`; the transport trait
  already isolates framing.
- OpenTelemetry export is additive to `telemetry.rs`.

Nothing in this list is represented by placeholder code in the tree.
