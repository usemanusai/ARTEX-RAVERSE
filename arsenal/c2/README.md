# ARTEX Arsenal Kit — C2 adapters

Authorized red-team engagements only. This directory provides a dependency-free adapter layer and MCP bridge for common C2 frameworks:

- **SliverC2** — `adapters/sliver.py` (drives `sliver-client` via resource scripts).
- **AdaptixC2** — `adapters/adaptix.py` (HTTP REST bridge or configurable CLI mode).
- **Cobalt Strike** — `adapters/cobaltstrike.py` (HTTP bridge to a teamserver/External C2/MCP bridge or configurable CLI mode).
- **Generic HTTP** — `adapters/generic_http.py` (Mythic, Havoc, Metasploit bridges or custom REST endpoints).

## Files

| File | Purpose |
| --- | --- |
| `c2_adapter.py` | CLI: `status`, `sessions`, `listeners`, `execute`, `upload`, `download`, `generate`, `kill` |
| `c2_mcp_server.py` | MCP stdio server exposing `c2_*` tools to ARTEX agents |
| `adapters/base.py` | Shared adapter base, HTTP/CLI helpers, audit logging, input validation |
| `adapters/sliver.py` | Sliver client resource-script adapter |
| `adapters/adaptix.py` | AdaptixC2 endpoint/CLI adapter |
| `adapters/cobaltstrike.py` | Cobalt Strike endpoint/CLI adapter |
| `adapters/generic_http.py` | Generic REST bridge adapter |
| `c2-config.example.json` | Multi-framework config with env-var placeholders |
| `configs/*.example.json` | Per-framework config examples |

## Quick start

```bash
cp c2/c2-config.example.json /workspace/c2-config.json
# edit base URLs / binaries; keep secrets in environment variables (e.g. ADAPTIX_API_TOKEN)
export ARTEX_C2_CONFIG=/workspace/c2-config.json
python3 c2/c2_adapter.py --c2 sliver status
python3 c2/c2_adapter.py --c2 sliver sessions
python3 c2/c2_adapter.py --c2 sliver execute --session <id> --command "whoami"
python3 c2/c2_adapter.py --c2 adaptix sessions
python3 c2/c2_adapter.py --c2 cobaltstrike sessions
```

Every action returns JSON and appends an entry to the `audit_log` path (default `/workspace/c2-audit.jsonl`) with timestamp, framework, action, arguments (sensitive keys masked) and result summary. Use that file as the C2 cleanup ledger.

## MCP server

`c2_mcp_server.py` speaks line-delimited JSON-RPC 2.0 (MCP stdio) and exposes:

`c2_status`, `c2_sessions`, `c2_listeners`, `c2_execute`, `c2_upload`, `c2_download`, `c2_generate`, `c2_kill`.

It reads `ARTEX_C2_CONFIG` (or argv[1]); each tool accepts an optional `c2` adapter name. In ARTEX, the `c2-adapters` MCP preset points to `/opt/artex-c2/c2_mcp_server.py`; copy this `c2/` directory into your MCP image (see `mcps/mcp-profiles.example.json`) and keep `c2-config.json` out of the image or mount it read-only with secrets supplied by environment.

## Configuration and secrets

- `${ENV_VAR}` placeholders are expanded at load time. Never store tokens in the config file.
- `timeout_seconds` bounds every adapter call.
- `mode: "http"` uses `base_url` + `endpoints`; `mode: "cli"` uses `cli_bin` + `command_map` templates (`{session}`, `{command}`, `{local}`, `{remote}`, `{protocol}`, `{host}`, `{port}`, `{os}`, `{arch}`, `{save}`).
- All inputs are validated for control characters/newlines; templates never use a shell.
- `verify_tls: false` is for labs only.

## Safety and OPSEC

- Confirm written authorization for every framework, listener, implant, target host and action.
- Never expose teamservers directly; use redirectors, TLS and access restrictions.
- Set sleep/jitter, kill dates and profiles consistent with the emulated threat.
- Prefer least-privilege tasking; destructive or persistent actions require explicit approval and cleanup ledger entries.
- Cleanup: kill sessions/beacons, remove listeners/implants/payloads, revoke tokens/certs, archive audit logs.

See `skills/c2-operations/` for the operational skill and per-framework references.
