# ARTEX Redirector (direct + reverse tunnel)

Authorized testing only. The redirector is an execution and traffic hop that sits in front of the target: ARTEX (panel/agent) talks to the redirector, the redirector executes commands/requests/tools locally, and the target sees the redirector's IP — like a C2 redirector, but for ARTEX tools.

## Why

- **Lower latency**: run recon/exploitation from a host near the target instead of from the ARTEX worker.
- **Origin separation**: target traffic and tool execution happen on the redirector; ARTEX stays on its own network.
- **Fewer tokens**: the redirector filters, trims, greps and truncates output server-side and returns compact JSON; only the useful result reaches the ARTEX LLM.
- **Reverse tunnel option**: if the redirector has no inbound port, it polls a relay (long-poll HTTP) next to ARTEX, C2-style, and executes jobs through the tunnel.
- **Real-time MCP**: the agent exposes a Streamable HTTP MCP endpoint (`/mcp`) and a stdio MCP bridge (`mcp_bridge.py`) so ARTEX agents call redirector tools directly.

## Architecture

### Direct mode (recommended when the redirector has a reachable address)

```
ARTEX worker/agent ──MCP/HTTP──▶ redirector agent (:8790) ──▶ target
                                   ├─ exec (subprocess)
                                   ├─ http (urllib)
                                   ├─ tcp (socket)
                                   └─ dns (dig/socket)
```

1. On the redirector VPS: copy `redirector/`, edit `config.example.json` (scope, allowed commands, token env), export `REDIRECTOR_TOKEN`, run `python3 agent.py --config redirector-config.json`.
2. In ARTEX, register the MCP server with transport `http`, URL `http://<redirector>:8790/mcp`, header `Authorization: Bearer <token>` (the kit preset `redirector` is a template; the token is stored encrypted/masked by ARTEX).
3. Agents call `redirector_exec`, `redirector_http`, `redirector_tcp`, `redirector_dns`, `redirector_status`.

### Reverse mode (C2-style long-poll tunnel)

```
ARTEX ──MCP/HTTP──▶ relay (:8791) ◀──long-poll── redirector agent ──▶ target
```

1. Run `relay.py` next to ARTEX (or anywhere both sides can reach) with `api_token_env`/`agent_token_env`.
2. On the redirector: set `mode: "reverse"`, `relay_url: "https://<relay>:8791"`, `agent_name`, export `REDIRECTOR_AGENT_TOKEN`, run `agent.py --config reverse-config.json`. It opens **no inbound port**; it polls `/agent/poll` and posts results to `/agent/result`.
3. In ARTEX, register MCP `http` URL `http://<relay>:8791/mcp` with headers `Authorization: Bearer <api-token>` and `X-Redirector-Target: <agent_name>` (kit preset `redirector-relay`).
4. Multiple agents can share a relay; select one with `X-Redirector-Target`.

### Proxy-only alternative

If you only want target traffic to exit through the redirector IP while commands stay in the ARTEX worker, run a proxy (e.g., SOCKS5/HTTP) on the redirector and configure ARTEX's proxy pool/global proxy. The redirector kit is stronger: it moves execution too and compresses output.

## MCP tools

| Tool | Description |
| --- | --- |
| `redirector_status` | Agent hostname/PID/scope/allowed commands |
| `redirector_exec` | Run `command` (shell) or `argv` list; supports `timeout_s`, `cwd`, `max_bytes`, `include_regex`, `exclude_regex`, `head_lines`, `tail_lines` |
| `redirector_http` | HTTP request from the redirector; supports method, headers, body, redirects, TLS verify, body filtering/truncation |
| `redirector_tcp` | TCP connect/banner/send to in-scope host:port |
| `redirector_dns` | A/AAAA/CNAME/MX/NS/TXT/SOA/SRV lookup from redirector |

Responses are compact JSON with `duration_ms`, `truncated` and exit/status fields. For long outputs, use `include_regex`/`head_lines`/`tail_lines` so the LLM only receives relevant lines.

## Token-saving guidance

- Prefer `redirector_http` for web recon/exploitation: return status + selected headers + regex-filtered body instead of full HTML.
- For scans use `include_regex`/`exclude_regex`/`head_lines` or `argv` with tool-native quiet/JSON output; avoid dumping full nmap/nuclei output into context.
- Return identifiers/evidence, then request specific slices only when needed.
- ARTEX's untrusted-output boundary and fact/finding workflow still apply; record compact evidence quotes and traffic facts.

## Scope and security

- The redirector enforces its own `scope_domains` / `scope_cidrs` (and `allow_private`) on `http`, `tcp`, `dns`, and URL/IP targets extracted from `exec`. Keep `allow_private=false` and list explicit in-scope domains/CIDRs.
- `allowed_commands` allowlist restricts `exec`; use `argv` instead of shell where possible; `allow_shell=false` disables shell commands.
- Auth is Bearer token, fail-closed (no token → agent/relay refuses to start). Use TLS (`tls_cert`/`tls_key`) or a reverse proxy/VPN/firewall; never expose unauthenticated.
- Secrets are passed via environment variables (`token_env` etc.), never committed.
- Every action is appended to `audit_log` JSONL (headers/tokens masked) for the cleanup ledger.
- HTTP redirects are checked hop-by-hop against scope; `use_env_proxy=false` by default to avoid unexpected proxy paths.
- This is an extension of ARTEX, not a replacement for its target gate/approval policy: keep ARTEX scope/constraints tight and authorize the redirector host and target ranges explicitly.

## Stdio MCP bridge (optional)

`mcp_bridge.py` speaks MCP stdio and forwards to a direct agent or relay (useful for MCP container profiles):

```bash
export REDIRECTOR_URL=http://127.0.0.1:8790
export REDIRECTOR_TOKEN=...          # or REDIRECTOR_AUTH_FILE=/path/to/token
export REDIRECTOR_TARGET=redirector-1  # required for relay with multiple agents
python3 mcp_bridge.py
```

In a runner MCP profile avoid credential-style env names: use `REDIRECTOR_AUTH_FILE` pointing to a file baked/mounted read-only, or use the HTTP MCP transport where ARTEX stores the Authorization header encrypted.

## Files

| File | Purpose |
| --- | --- |
| `core.py` | Scope checks, exec/http/tcp/dns handlers, filtering, audit |
| `agent.py` | Direct HTTP+MCP server (`/mcp`, `/v1/*`) and reverse long-poll mode |
| `relay.py` | Reverse tunnel relay (agent poll/result + same API/MCP for ARTEX) |
| `mcp_proto.py` | Shared MCP tool schemas and JSON-RPC handling |
| `mcp_bridge.py` | Stdio MCP bridge to agent/relay |
| `config.example.json` | Direct agent config |
| `reverse-config.example.json` | Reverse agent config |
| `relay-config.example.json` | Relay config |
