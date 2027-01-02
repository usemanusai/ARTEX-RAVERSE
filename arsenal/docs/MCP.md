# MCP presets and integrations

ARTEX supports MCP servers with `stdio`, `http` (Streamable HTTP) and `sse` transports. In `ARTEX_SANDBOX=required` mode, `stdio` MCPs do not run on the panel: they run in a task-scoped container configured by the runner administrator, while `http`/`sse` remain platform-owned remote transports.

## Bundled presets (`mcps/presets.json`)

Every preset in `mcps/presets.json`, generated from the file:

<!-- catalog:mcps-reference:start -->
| Preset | Transport | Command / URL | Enabled by default |
| :--- | :--- | :--- | :--- |
| `burp-mcp` | sse | `http://host.docker.internal:9876/sse` | no |
| `c2-adapters` | stdio | `python3 /opt/artex-c2/c2_mcp_server.py` | no |
| `frida-mcp` | stdio | `frida-mcp` | no |
| `ghidra-mcp` | stdio | `ghidra-mcp` | no |
| `hexstrike` | stdio | `python3 /opt/hexstrike-ai/hexstrike_mcp.py --server http://127.0.0.1:8888` | no |
| `metasploit-mcp` | stdio | `msf-mcp` | no |
| `neurosploit` | stdio | `neurosploit-mcp` | no |
| `radare2-mcp` | stdio | `r2mcp` | no |
| `rea` | stdio | `/usr/local/bin/rea-task mcp` | no |
| `redirector` | http | `http://host.docker.internal:8790/mcp` | no |
| `redirector-relay` | http | `http://host.docker.internal:8791/mcp` | no |
<!-- catalog:mcps-reference:end -->

Presets are created disabled so global discovery never fails before the binary or runner profile exists. After installing the server/container and enabling the preset in **System → MCP**, refresh tools; in sandbox mode stdio tool discovery happens on the first task run.

Sync presets:

```bash
export ARTEX_URL=http://127.0.0.1:8787
export ARTEX_TOKEN='<operator-jwt>'
python3 scripts/artex_kit.py sync-mcp
# update existing presets while preserving other stored env keys:
python3 scripts/artex_kit.py sync-mcp --force
```

## Task-scoped stdio MCP containers

For `ARTEX_SANDBOX=required`, configure the runner with an administrator-owned profile file:

```json
{
  "rea": {
    "image": "artex-mcp-rea:local",
    "command": "/usr/local/bin/rea-task",
    "args": ["mcp"],
    "env": {"REA_JADX_HEAP_MIB": "2048"},
    "memory_mib": 4096
  },
  "neurosploit": {
    "image": "artex-mcp-neurosploit:local",
    "command": "/usr/local/bin/neurosploit-mcp",
    "args": [],
    "memory_mib": 4096
  }
}
```

Mount it read-only into the runner and point `ARTEX_MCP_PROFILES_FILE` at it. Images must already exist on the runner's Docker engine and must follow ARTEX's MCP container contract (uid/gid 10001, read-only rootfs, `/usr/local/bin/artex-mcp-bridge` and `/usr/local/bin/artex-exec-wrap`, no additional `VOLUME`). See ARTEX `docs/MCP-CONTAINERS.md`.

The kit ships `mcps/mcp-profiles.example.json` as a starting point for `rea`, `neurosploit`, `ghidra-mcp`, `radare2-mcp`, `frida-mcp` and `c2-adapters`. Install the matching MCP server in the image and adjust the binary path; image names are examples. The paid-only IDA Pro and Binary Ninja presets were removed, so the example carries no profile for them; Ghidra MCP requires the Ghidra bridge server; Burp MCP uses the Burp extension SSE endpoint and may need `host.docker.internal` or an explicit bridge URL. `artex-mcp-neurosploit:local` is an example name: build your own image with the neurosploit binary and MCP wrapper installed, and never put panel secrets in the profile env (credential-style names are rejected).

## C2 MCP bridge

The `c2-adapters` preset runs `c2/c2_mcp_server.py` (from this kit) and exposes `c2_status`, `c2_sessions`, `c2_listeners`, `c2_execute`, `c2_upload`, `c2_download`, `c2_generate` and `c2_kill`. Copy `c2/` into your MCP image at `/opt/artex-c2` and mount/provide `c2-config.json` (see `c2/README.md`); secrets come from environment variables (`${ENV_VAR}` placeholders are expanded at load time). Keep the C2 config readable only by the operator/runner.

## Redirector MCP

The `redirector` preset is a Streamable HTTP MCP template for `redirector/agent.py` (direct mode); `redirector-relay` targets `redirector/relay.py` for C2-style reverse long-poll tunnels. Set the `Authorization` header token and, for the relay, `X-Redirector-Target`. Tools: `redirector_status`, `redirector_exec`, `redirector_http`, `redirector_tcp`, `redirector_dns`. See [REDIRECTOR.md](REDIRECTOR.md) and [../redirector/README.md](../redirector/README.md).

## HTTP / SSE MCP servers

Use `mcps/http-mcp.example.json` as a template:

```json
{
  "name": "internal-http-mcp",
  "transport": "http",
  "url": "https://mcp.internal.example/mcp",
  "env": {"Authorization": "Bearer REPLACE_ME"},
  "enabled": false,
  "insecure": false,
  "timeout_seconds": 120
}
```

Create it through the UI or `POST /api/mcp`. The `env` object doubles as HTTP headers (for example `Authorization`, `X-API-Key`). Stored values are encrypted at rest and masked by the API; changing the transport, command, args or URL requires re-entering the masked values, because stored secrets are not sent to a new destination. Prefer `https`; `insecure` disables TLS verification and should only be used in labs.

## Skill-gated MCPs

A skill can declare `mcps: <server-name>` in its frontmatter. Its MCP tools stay deferred and locked until the skill is invoked. The built-in `rea` skill declares `mcps: rea`; pair new MCP servers with a skill when the tools are only relevant to a specific workflow.

## Visibility

MCP tools are visible to an agent only when the server is enabled and directly visible to that agent (or skill-gated by a visible skill). Enable visibility in **System → Agents → Visibility** or via `/api/visibility/toggle`.

## Security notes

- Stdio MCP containers join only the task network, inherit its scoped egress proxy and have per-profile memory/CPU/PID limits.
- MCP tool output is untrusted data; ARTEX adds an untrusted-content note to descriptions and the untrusted-output boundary frames results.
- Do not store long-lived personal credentials in MCP env when a scoped token or broker can be used; rotate tokens regularly and keep the runner profile file readable only by the administrator.
