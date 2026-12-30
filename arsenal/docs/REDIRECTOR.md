# Redirector (ARTEX execution/tunnel hop)

See [../redirector/README.md](../redirector/README.md) for the full guide.

Quick summary:

- **Direct mode:** run `redirector/agent.py` on a host in front of the target; it exposes `/mcp` (Streamable HTTP MCP) and `/v1/*` JSON API with Bearer auth, scope enforcement (`scope_domains`/`scope_cidrs`), command allowlist and audit JSONL.
- **Reverse tunnel (C2-style):** run `redirector/relay.py` near ARTEX; run `redirector/agent.py` in reverse mode on the redirector (no inbound port, long-poll `/agent/poll` + `/agent/result`).
- **MCP tools:** `redirector_status`, `redirector_exec`, `redirector_http`, `redirector_tcp`, `redirector_dns`.
- **Token/latency savings:** execution happens near the target and the redirector filters/truncates output server-side (`include_regex`, `exclude_regex`, `head_lines`, `tail_lines`, `max_bytes`) before returning compact JSON to ARTEX/LLM.
- **ARTEX presets:** `redirector` (direct HTTP MCP) and `redirector-relay` (relay HTTP MCP with `X-Redirector-Target`).
- **Skill:** `redirector-operations`.

Example:

```bash
# redirector host
export REDIRECTOR_TOKEN="$(openssl rand -hex 32)"
python3 redirector/agent.py --config redirector/config.example.json

# ARTEX: register MCP http -> http://<redirector>:8790/mcp with Authorization: Bearer <token>
```
