# Tool catalog

Every tool has a JSON schema validated centrally before invocation. A tool
declares capabilities (`fs.read`, `fs.write`, `process.exec`, `net.egress`,
`memory.write`, `system.destructive`) and whether it is read-only; a purpose
profile decides which are advertised, and `ToolContext` decides whether a
concrete action is allowed, asked or denied.

Names use dots in the registry. Providers receive them in a provider-safe form
(`fs.read` → `fs_read`) and responses are mapped back, so hosted APIs accept
every request.

## Filesystem — `fs.*`

| Tool | Arguments | Capability | Notes |
|---|---|---|---|
| `fs.read` | `path`, `offset`, `limit` | `fs.read` | Header with byte size and line count; binary and oversized files refused; sensitive paths gated. |
| `fs.write` | `path`, `content`, `mode` (`overwrite`/`append`/`create_new`), `create_dirs` | `fs.write` | Atomic temp+rename, existing permissions preserved, one mutex per path, SHA-256 receipt. |
| `fs.list` | `path`, `depth` (1–5), `include_hidden` | `fs.read` | Tree with type, size and mtime; build/dependency directories skipped. |
| `fs.search` | `pattern`, `path`, `include`, `case_insensitive`, `context_lines` (0–5), `max_results` | `fs.read` | Each candidate is resolved and authorized before reading; sensitive or denied paths are skipped. |

Paths are lexically normalized, symlinked ancestors are canonicalized, and the
result must live under an allowed root.

## Process — `shell.exec`

Arguments: `command` (through the platform shell) or `program` with `args`,
plus `cwd`, `env`, `timeout_secs`, `shell`.

- `allow_exec` and the purpose profile must both permit execution.
- Shell forms require `allow_shell = true`; `program`+`args` does not.
- Denied patterns (filesystem destruction, disk formatting, fork bombs,
  remote-code pipes, anti-forensic wipes) always refuse; approval patterns and
  an optional allowlist gate the rest.
- Child environment is sanitized; `ARTEX_SESSION_ID`, `ARTEX_WORKSPACE`,
  `ARTEX_PURPOSE` and `CI=1` are added.
- Default working directory is the workspace, not the process launch directory.
- Output is bounded and long output spills to an artifact.

## Network — `http.request`

Arguments: `method`, `url`, `headers`, `body` or `json`, `timeout_secs`
(1–300), `max_bytes` (≤8 MiB).

- URL must not embed credentials; scheme/host/port rules apply.
- DNS-resolved addresses are checked against private-range rules and the client
  is pinned to exactly those addresses, closing DNS rebinding.
- Redirects are not followed; a 3xx is returned so the caller decides.
- Only safe response headers are surfaced; the body is bounded and spilled.

## Ledger — `claim.*`, `evidence.attach`

| Tool | Arguments | Capability |
|---|---|---|
| `claim.record` | `statement`, `kind` (`observation`/`finding`/`hypothesis`/`decision`/`lesson`/`task`), `confidence`, `source` | `memory.write` |
| `claim.query` | `query`, `kind`, `status`, `limit` | `fs.read` |
| `claim.update` | `claim_id`, `status`, `reason` | `memory.write` |
| `evidence.attach` | `claim_id`, `kind`, `uri`, `note`, `content` | `memory.write` |

Claims and evidence are session-scoped: an id from another session cannot be
read or changed. Evidence hashes its URI or content with SHA-256.

## Plan — `task.*`

| Tool | Arguments | Capability |
|---|---|---|
| `task.add` | `title`, `notes` | `memory.write` |
| `task.update` | `task_id`, `status`, `notes` | `memory.write` |
| `task.list` | — | `fs.read` |

Tasks are ordered per session; updates are session-scoped.

## Scope — `scope.check`

Arguments: `target`, `kind` (`url`/`path`). Returns `allowed`, the capability
and the reason without performing a request or a change. Use it before an action
in a new area to avoid a denied first attempt.

## Skills — `skill.*`

| Tool | Arguments | Capability |
|---|---|---|
| `skill.list` | — | `fs.read` |
| `skill.read` | `name` | `fs.read` |

`skill.read` resolves and authorizes the current file, then reads it; cached
bytes are never trusted for authorization. A skill is procedure text, not a
capability grant.

## MCP tools

A configured server contributes:

- one tool per remote tool, named `mcp__<server>__<tool>`;
- `mcp__<server>__resource.list` / `resource.read` (URI);
- `mcp__<server>__prompt.list` / `prompt.get` (name, arguments).

Transport access is authorized first (network or process). A remote tool that
does not declare read-only also requires `system.destructive` approval per
action — reaching an endpoint is not authorization to destroy state. An `ask`
decision on a non-interactive transport (MCP server mode) denies rather than
silently approving.

## Reading the inventory

```bash
artex tools --json
artex tools --purpose research
curl -s "http://127.0.0.1:8787/v1/tools?purpose=research" \
  -H "authorization: Bearer $TOKEN"
```

The inventory is exactly what the model is told and what the registry will
accept; a tool hidden by a profile cannot be invoked by name.
