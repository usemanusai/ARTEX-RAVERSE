# Architecture

This document describes how the Rust harness is put together: the runtime
objects, the path a turn takes, the invariants that make it safe, and where to
extend it.

## Runtime objects

| Object | Module | Responsibility |
|---|---|---|
| `Config` | `config.rs` | Layered TOML + environment configuration, validation, secret resolution, redacted serialization. |
| `Harness` | `agent/mod.rs` | Owns the store, policy, provider registry, tool registry, MCP manager, skill library, notifier and OTLP exporter. One turn runs on one `Harness`. |
| `PolicyEngine` | `policy/*` | The single authorization point: capabilities, path confinement, egress checks, command rules and approval mode. |
| `Store` | `store.rs` | SQLite: sessions, messages, tool receipts, claims, evidence, tasks, approvals, artifacts and the audit chain. |
| `ProviderRegistry` | `provider/*` | Configures OpenAI-compatible and Anthropic transports, resolution by name and retry policy. |
| `ToolRegistry` | `tools/*` | Typed tools with JSON schemas, central validation, receipts, output limits and audit. |
| `McpManager` | `mcp.rs` | Connects configured MCP servers and adapts their tools, resources and prompts. |
| `McpServer` | `mcp_server.rs` | Presents this harness as an MCP server over stdio or authenticated HTTP. |
| `SkillLibrary` | `skills.rs` | Indexes `SKILL.md` bundles for prompt advertisement and `skill.*` tools. |
| `Notifier` | `notify.rs` | Best-effort webhook delivery for terminal and approval events. |
| `OtlpExporter` | `otlp.rs` | OTLP/HTTP JSON trace export for turns and tool calls. |
| `AppState` / router | `server.rs` | Bearer-authenticated API, SSE turn stream, MCP endpoint and `/ui`. |
| `Cli` | `cli.rs` | Every command is a thin shell over the same `Harness` and `Store`. |

## One turn

1. **Resolve the session.** The store returns purpose, title and metadata. The
   purpose rebuilds the `PolicyEngine` when it differs from the process default;
   the provider named in session metadata (or the default) is resolved.
2. **Serialize the session.** A per-session lock ensures one turn at a time.
   A second request gets a conflict instead of interleaving transcripts.
3. **Reconcile interrupted work.** Tool calls that never received a result
   (process stopped mid-batch) are answered with explicit interrupted results
   so hosted providers accept the next request.
4. **Persist the input and build the prompt.** The system prompt is assembled
   from the purpose charter, the policy posture, the advertised tool schemas,
   the plan, the current claim ledger, skill summaries and session identity.
5. **Compact when needed.** Extractive digest by default, LLM summary by
   configuration, with automatic fallback and UTF-8-safe bounds.
6. **Complete.** The provider streams text, reasoning, tool calls and usage.
   Provider and request timeouts are bounded by the turn deadline.
7. **Authorize and execute tools.** Every tool asks `ToolContext`, which asks
   the policy engine. Approval prompts persist a record, emit an SSE event and
   wait for a durable or in-flight decision.
8. **Persist results and receipts.** The transcript, the typed tool receipt,
   the audit record and any artifact are committed before the next completion.
9. **Repeat or finish.** The loop stops when the model calls no tools or a
   budget is exhausted. The terminal event carries the assembled text, steps,
   tool calls and usage.

Failures are classified (`provider`, `policy`, `budget`, `cancelled`, `error`)
and recorded; the transcript never contains a tool call without a result.

## Request flow

```mermaid
flowchart LR
  B[Browser UI] --> API[HTTP API]
  C[CLI] --> H[Harness]
  API --> H
  H --> PROV[Provider registry]
  H --> TOOLS[Tool registry]
  TOOLS --> MCPS[Remote MCP servers]
  TOOLS --> POL[Policy engine]
  POL --> BRK[Approval broker]
  H --> DB[(SQLite)]
  H --> AUD[(HMAC audit chain)]
  H --> NT[Webhooks]
  H --> OTLP[OTLP exporter]
  DB --> REP[Reports]
  REP --> API
```

## Invariants

- **One authorization point.** No tool reaches a filesystem path, command,
  URL, ledger write or destructive remote call without `ToolContext`. Every
  decision is audited even when the tool later fails.
- **Durable before the next request.** Messages, receipts, approvals,
  artifacts and audit rows are committed before the next provider call. A crash
  resumes from a consistent transcript.
- **Purpose is a posture, not a fork.** Profiles change the prompt, advertised
  tools and approval posture. They never change the loop, store, policy engine
  or a tool implementation.
- **Secrets are typed.** Provider keys and webhook URLs are `Secret`; `Debug`,
  `Display` and `Serialize` redact them, and child processes get a sanitized
  environment.
- **Prompts are derived from facts.** The prompt tells the model the same
  workspace, roots, policy posture and tool schemas the runtime enforces.
- **Best-effort side channels never gate correctness.** Webhooks and OTLP
  export are off the critical path; the transcript, receipts and audit chain
  remain the source of truth.

## Data model

| Table | Contents |
|---|---|
| `sessions` | purpose, title, workspace, status, metadata, timestamps |
| `messages` | ordered transcript blocks with provider usage |
| `tool_invocations` | one typed receipt per call: input, output, decision, duration |
| `claims` | observation/finding/hypothesis/decision/lesson/task with confidence and status |
| `evidence` | claim-bound records with kind, URI, SHA-256 and optional content |
| `tasks` | ordered session plan with status and notes |
| `approvals` | durable approval lifecycle with decided reason and timestamps |
| `artifacts` | spilled tool outputs and written files with SHA-256 |
| `audit_events` | HMAC hash-chained decisions, `prev_hash` → `hash` |

Schema migrations are versioned and checked by `doctor` and `/readyz`.

## Extension points

- **A tool** implements `tools::Tool`, returns a `ToolSpec` with capabilities
  and a JSON schema, and calls `ToolContext` before acting. Register it in
  `tools::builtin_with_skills` or alongside MCP tools.
- **A provider** implements `provider::Provider`: build the wire body, send
  with retry, parse into neutral blocks, emit streaming deltas.
- **A purpose profile** is a `Purpose` variant with a charter and
  `PurposeProfile` posture in `domain.rs`; no runtime code branches on it.
- **A new side channel** follows `notify.rs` or `otlp.rs`: optional at build
  time, bounded timeout, failure logged, never affects the turn outcome.
- **A new front end** uses the router or the CLI; neither reimplements harness
  behavior.
