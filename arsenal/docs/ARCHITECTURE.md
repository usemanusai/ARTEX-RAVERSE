# Architecture: how the kit hooks into ARTEX

The kit is intentionally non-invasive: it does not patch ARTEX source code. It uses documented extension points.

## Filesystem

- **Skills**: copied into `<artex>/skills/<name>/` and loaded by ARTEX's skill loader (`skills/*/SKILL.md`). `SKILL.md` instructions are injected when an agent invokes the `Skill` tool; `references/` files are read on demand by file tools. `${SKILL_DIR}` is substituted with the skill's absolute directory.
- **`.env`**: the installer writes a managed block between `# >>> artex-arsenal-kit >>>` and `# <<< artex-arsenal-kit <<<`. Existing active keys are preserved unless `--force-env`; backups are `.env.arsenal.bak-<timestamp>`.
- **State**: `<artex>/.artex-arsenal-kit.json` tracks installed skills, env profile, kit version and timestamps so uninstall removes only kit-owned items.

## ARTEX HTTP API

With `ARTEX_URL` + `ARTEX_TOKEN` (operator JWT, `Authorization: Bearer`):

| Operation | Endpoint |
| --- | --- |
| Create custom tool | `POST /api/tools/custom` (on 409: `PUT /api/tools/custom/{key}`) |
| List/create/update MCP | `GET /api/mcp`, `POST /api/mcp` (existing server updated by including `id`) |
| List/create/update intercept rules | `GET /api/intercept/rules`, `POST /api/intercept/rules`, `PUT /api/intercept/rules/{id}` |
| Agent visibility | `GET/PUT /api/agents/{key}/visibility` (`{"mcp":[ids],"skill":[names]}`) |
| Health / identity | `GET /api/health`, `GET /api/me` |

All requests use `urllib` with redirects disabled so a bearer token is never forwarded to another origin.

## Additional kit modules

- `c2/` — dependency-free C2 adapters (Sliver, Adaptix, Cobalt Strike, generic HTTP), CLI and MCP stdio server; every action is appended to an audit JSONL ledger.
- `presets/env/opsec.env` + `strip-fingerprints` — strict OPSEC env profile and removal of assessment-label fingerprints from `config.json` (with backups).
- `custom-tools/decoy_detect.json` + `decoy-honeypot-detection` skill — static inspection of URLs/workspace artifacts for ArtexPot-style decoys and honeypots; never executes artifacts.
- `redirector/` — direct/reverse execution hop with MCP/HTTP APIs, relay long-poll tunnel, scope enforcement, filtering and audit.
- `assets/artex-platform.png` — platform screenshot captured from `/opt/ARTEX/web` in mock mode with Playwright.

## Runtime behavior

- Custom tools are stored in ARTEX's `tools` table with `system=false`, `kind=script` and `exec.code` (Python). They run through the same sandboxed script executor as manually created tools and are subject to target gate, stateful guard and egress policy.
- MCP presets are stored in `mcp_servers` with `enabled=false`; enabling them and configuring runner profiles is an operator action.
- Intercept rules are stored in `intercept_rules` with `[arsenal] ` names and priorities 70-72, below built-in destructive denies.
- Skill visibility is stored in `agent_skill_visibility`; the kit appends its skills to existing visible lists.

## Why no source patches

Keeping the kit additive means upstream ARTEX updates do not conflict, rollback is a simple uninstall, and the installer works identically on Windows, macOS, Linux and Docker volume installs. Optional future enhancements (source-level patches) can be added under a separate `patches/` directory with explicit opt-in and verification.
