# ARTEX Arsenal Kit

**The complete upgrade kit for [ARTEX](https://github.com/BaaRai/ARTEX), bundled with the platform: 53 authorized-pentest skills, 33 custom recon/exploitation tools, MCP presets, C2 adapters, a redirector/tunnel, detection content (Sigma/Suricata/MISP/ATT&CK), hardening rules, stealth/fingerprint removal and a cross-platform installer for Windows, macOS and Linux.**

![ARTEX platform](assets/artex-platform.png)

> **Combined ARTEX-RAVERSE checkout.** The ARTEX platform lives at the repository root and this upgrade kit lives under [`arsenal/`](arsenal/). The installer auto-discovers the parent checkout (`..` from `arsenal/`), or pass `--artex-dir ..`. ARTEX is licensed **AGPL-3.0**; see [Licensing](#license) below.

> **Authorized security testing only.** Every skill, tool and rule in this kit is for authorized engagements, labs and bug bounty scopes. The kit does not grant authorization and does not bypass ARTEX scope, target-gate or approval controls. You are responsible for having written permission before testing any target.

---

## Why this kit

ARTEX is already a strong autonomous offensive-security platform, but a fresh checkout ships a small default skill set, no custom recon/exploitation tools, no MCP presets beyond the browser, and no stealth baseline. This kit upgrades an existing ARTEX installation without forking or patching the core:

- **53 skills** — the original pentest/AD/mobile/cloud/RE/exploit/C2/redirector set, plus authored coverage for wireless, IoT/firmware, OT/ICS, OSINT, social engineering, CI/CD & supply chain, smart contracts, DFIR, detection engineering, password/hash cracking, protocol fuzzing and threat modeling; advanced web attacks (HTTP request smuggling, cache poisoning, advanced SSRF, insecure deserialization, OAuth/OIDC/SAML, prototype pollution, advanced GraphQL, race conditions); CVE n-day exploitation and monitoring/triage; and the vendored `api-recon` and `playwright-cli` skills.
- **33 custom tools** — safe Python wrappers around bundled CLI tools plus pure-stdlib HTTP, TLS, JWT, GraphQL, CORS, CVE lookup, tech fingerprint, takeover/AXFR checks, SSTI/XSS/redirect probes, secret scan, S3 exposure check, payload encoding, hash identification and an ArtexPot-style decoy/honeypot detector — all with realistic browser User-Agents and conservative defaults.
- **11 MCP presets + examples** — neurosploit, rea, IDA Pro, Ghidra, radare2, Binary Ninja, Frida, Burp, Metasploit, C2 adapters, redirector/redirector-relay and HexStrike AI (150+ tool MCP; disabled by default, localhost-pinned), plus runner profile and HTTP MCP templates.
- **6 idempotent hardening rules** — approval/deny tripwires for third-party code, package installation, remote shell piping, ARTEX key/DSN access and ArtexPot-style decoy/honeypot artifact execution.
- **5 environment profiles** — `balanced`, `stealth`, `lab`, `opsec` and `autonomous` (live unattended end-to-end engagement, gates kept on), with a fingerprint audit and a `strip-fingerprints` setup command.
- **C2 adapters** — SliverC2, AdaptixC2, Cobalt Strike and generic HTTP bridges with CLI + MCP server, audit logging and cleanup ledger.
- **Decoy/honeypot detection** — ArtexPot indicators, generic honeypot/canary patterns, `decoy_detect` tool, skill and OPSEC profile.
- **Redirector / tunnel** — direct MCP+HTTP execution hop in front of the target or C2-style reverse long-poll tunnel via relay, with server-side output filtering to cut latency and tokens.
- **Cross-platform installer** — `install.sh` (macOS/Linux), `install.ps1` (Windows) and `scripts/artex_kit.py` (Python 3.9+, stdlib only).
- **Zero secrets, zero client data** — the validator scans for secret patterns and forbidden organization identifiers before release.

## What gets installed

| Component | Location in ARTEX | Installed by |
| --- | --- | --- |
| Skills | `<artex>/skills/<name>/SKILL.md` + `references/` | filesystem copy (`artex_kit.py install`) |
| Env profile | `<artex>/.env` managed block | idempotent patch with backup |
| Custom tools | ARTEX `tools` table via `POST /api/tools/custom` | API sync (requires operator JWT) |
| MCP presets | ARTEX `mcp_servers` table via `POST /api/mcp` | API sync (requires operator JWT) |
| Intercept rules | ARTEX `intercept_rules` table via `/api/intercept/rules` | API sync (requires operator JWT) |
| Skill visibility | `agent_skill_visibility` via `/api/agents/{key}/visibility` | API sync (requires operator JWT) |

Skills and `.env` work offline. Custom tools, MCP presets, rules and visibility are synced through the ARTEX HTTP API; without a token the installer still copies skills and patches `.env` and prints the exact command to finish later.

## Requirements

- ARTEX checkout (tested with upstream `v0.7.2` / commit `19b7b3d`), running locally or in Docker.
- Python 3.9+ on the machine running the installer (no third-party Python packages required).
- Optional: ARTEX operator JWT for API sync (`ARTEX_TOKEN`), e.g. from `/api/auth/login` or the browser session.
- Optional: Docker for the ARTEX stack itself; the kit does not require Docker to install skills/env.

## Quick start

### Combined ARTEX-RAVERSE checkout

From the repository root, the kit lives in `arsenal/` and the platform is the
current directory:

```bash
python3 arsenal/scripts/artex_kit.py doctor  --artex-dir .
python3 arsenal/scripts/artex_kit.py install --artex-dir . --profile balanced
```

### Standalone kit checkout (macOS / Linux)

```bash
git clone https://github.com/JoasASantos/artex-arsenal-kit.git
cd artex-arsenal-kit

# Skills + env only (offline):
./install.sh --artex-dir /opt/ARTEX

# Full install including custom tools, MCP presets, rules and visibility:
export ARTEX_URL=http://127.0.0.1:8787
export ARTEX_TOKEN='<operator-jwt>'
./install.sh --artex-dir /opt/ARTEX --profile stealth
```

### Standalone kit checkout (Windows PowerShell)

```powershell
git clone https://github.com/JoasASantos/artex-arsenal-kit.git
cd artex-arsenal-kit

# Skills + env only (offline):
.\install.ps1 --artex-dir C:\ARTEX

# Full install including API sync:
$env:ARTEX_URL = "http://127.0.0.1:8787"
$env:ARTEX_TOKEN = "<operator-jwt>"
.\install.ps1 --artex-dir C:\ARTEX --profile stealth
```

### Direct Python CLI (standalone checkout)

```bash
python3 scripts/artex_kit.py doctor   --artex-dir /opt/ARTEX
python3 scripts/artex_kit.py install  --artex-dir /opt/ARTEX --profile balanced
python3 scripts/artex_kit.py status   --artex-dir /opt/ARTEX
python3 scripts/artex_kit.py audit    --artex-dir /opt/ARTEX
python3 scripts/artex_kit.py validate
```

Restart ARTEX after installing skills or changing `.env` so the skill loader and configuration reload. Custom tools, MCP presets and intercept rules are applied through the API and take effect immediately; refresh the UI if it was open.

## Docker sandbox

The kit ships a self-contained Docker sandbox so you can validate, test and run
it in isolation from your host. The kit itself is pure Python 3.9+ stdlib, so
the `slim` image has no third-party dependencies.

Two image targets:

| Target | Contents | Use |
| --- | --- | --- |
| `slim` | kit + Python stdlib only | validate, run tests, develop (fast) |
| `full` | `slim` + free CLI tools: `nmap`, `sqlmap`, `whois`, `dig`, `nuclei`, `httpx`, `dnsx`, `subfinder`, `katana`, `ffuf`, `dalfox`, `nikto`, `whatweb`, `wafw00f`, `sslscan`, `sslyze`, `testssl.sh` | real scanning / UAT |

Commercial tooling referenced by some MCP presets (Burp Pro, Metasploit Pro) is
**not** installed; the paid-only IDA Pro and Binary Ninja presets were removed in
favour of the free Ghidra/radare2 presets.

```bash
# Dev / test (slim)
docker compose build kit
docker compose run --rm kit        # validate + run the full test suite
docker compose run --rm shell      # interactive shell

# Full toolbox
docker compose build kit-full
docker compose run --rm kit-full   # validate + confirm every CLI tool is present
docker compose run --rm shell-full # shell with all tools on PATH
```

A `Makefile` wraps the common flows: `make help`, `make sandbox`, `make tools`,
`make uat`, `make servers`.

### UAT attack simulation (pre-prod gate)

`scripts/uat_scan.sh` runs a realistic, mostly non-destructive attack simulation
against a host you are authorized to test, and writes a timestamped report under
`docker/reports/`. It chains recon (`nmap`, `whatweb`, `httpx`, `subfinder`), TLS
posture (`sslscan`, `sslyze`), HTTP hardening (the kit's `security_headers_audit`,
`cookie_audit`, `csp_audit`, `dmarc_spf_check`), WAF detection (`wafw00f`) and
known-vuln scanning (`nuclei`, `nikto`). Active injection/XSS probes (`sqlmap`,
`dalfox`) are opt-in.

```bash
# Authorized UAT host only. UAT_CONFIRM must equal the target hostname.
TARGET=https://uat.example.com UAT_CONFIRM=uat.example.com \
  docker compose --profile uat run --rm uat

# Enable active injection/XSS probes:
TARGET=https://uat.example.com UAT_CONFIRM=uat.example.com UAT_ACTIVE=1 \
  docker compose --profile uat run --rm uat

# Standalone OWASP ZAP baseline scan (official image):
TARGET=https://uat.example.com docker compose --profile uat run --rm zap \
  zap-baseline.py -t "$TARGET" -r zap-report.html
```

> **Authorized use only.** `uat_scan.sh` refuses to run unless `UAT_CONFIRM`
> matches the target host — an explicit acknowledgement that you are authorized
> to test it. Point it at your own UAT/staging, never at third-party systems.

### Redirector / relay servers

The redirector and relay run behind the `servers` compose profile, bound to
`127.0.0.1` only. Copy `docker/.env.example` to `docker/.env`, set the tokens,
set your authorized scope in `docker/redirector-config.json`, then:

```bash
docker compose --profile servers up relay redirector
```

## Integration with the ARTEX platform

The ARTEX platform lives at the repository root and this kit lives under
`arsenal/`. The installer auto-discovers the parent checkout (`..` from
`arsenal/`) — no `--artex-dir` needed — and `scripts/integrate.sh` (via
`make -C arsenal integrate`) wires the kit into it:

```bash
make -C arsenal kit-doctor     # validate the kit + auto-discovered platform
make -C arsenal integrate      # copy skills into ../skills and patch ../.env (offline)
```

Installed skills are **generated** into `../skills` from the kit's own
`arsenal/skills/` (the source of truth); they are not committed. ARTEX's compose
mounts `./skills`, so skill changes are picked up live without an image rebuild.

The custom tools, MCP presets, intercept rules and skill visibility are applied
through ARTEX's HTTP API, so the platform must be running and you need an
operator JWT:

```bash
make -C arsenal platform-build     # build the ARTEX images
make -C arsenal platform-up        # start it (needs ../.env w/ ARTEX_RUNNER_TOKEN)
ARTEX_TOKEN=<operator-jwt> make -C arsenal kit-sync
```

`make -C arsenal integrate` also performs the API sync in one step when
`ARTEX_TOKEN` is set in the environment. The API defaults to
`http://127.0.0.1:8787` (the platform's published port); override with
`ARTEX_URL`.

## CLI reference

| Command | Purpose |
| --- | --- |
| `install` | Copy skills, apply env profile, sync custom tools/MCP/rules/visibility when a token is available |
| `validate` | Validate all skills, tool JSON, scripts, MCP presets, rules, env profiles, secret patterns and forbidden terms |
| `doctor` | Validate the kit and check ARTEX checkout, API reachability, token and config audit |
| `status` | Show kit version, installed skills, env profile and state |
| `audit` | Audit `.env` and `config.json` for fingerprint and hardening gaps |
| `context-budget` | Report the kit's model-context footprint: always-on skill index vs ARTEX's cap, always-on/deferred tool weight, and the heaviest `SKILL.md` bodies |
| `apply-env --profile balanced\|stealth\|lab\|autonomous` | Patch only the `.env` managed block |
| `sync-tools` | Create/update the 33 custom tools via API |
| `sync-mcp [--force]` | Create/update MCP presets via API |
| `sync-rules` | Create/update `[arsenal]` intercept rules via API |
| `sync-visibility --agents worker,pentest,mainagent,retester` | Enable installed skills for selected agents (preserves existing visibility) |
| `strip-fingerprints` | Apply the `opsec` profile and remove `task_user_agents`/assessment labels from `config.json` (with backups) |
| `uninstall [--tools] [--rules]` | Remove installed skills and managed env block; optionally delete tools/rules via API |

Useful flags: `--artex-dir PATH`, `--api-url URL`, `--token JWT`, `--token-file FILE`, `--dry-run`, `--force` (overwrite conflicting skills), `--force-env` (overwrite existing env values), `--no-skills`, `--no-env`, `--no-tools`, `--no-mcp`, `--no-rules`, `--no-visibility`.

State is recorded in `<artex>/.artex-arsenal-kit.json`; `.env` backups are written next to `.env` as `.env.arsenal.bak-<timestamp>`; conflicting skills (with `--force`) are backed up under `<artex>/.arsenal-backups/`.

## Skills (53)

### Web, API and bug bounty

- `pentest-web-methodology` — 20-phase web checklist (OWASP WSTG v4.2, API Top 10 2023, Top 10 2021) with EN/PT full references.
- `api-recon` / `api-security` (built-in) pair with `web-payloads-advanced` — payload reference for SSTI, XSS/CSP/CORS, smuggling, cache poisoning, upload/LFI, SSRF/DNS rebinding, auth/session.
- `bugbounty-hunter` — scope discipline, high-impact triage, zero false positives, reproducible PoC and report quality.

### Network, Active Directory and infrastructure

- `pentest-internal-network` — PTES/OSSTMM/NIST phases for Windows, Linux, network devices, IoT, wireless, VPN, virtualization and OT/ICS (EN/PT references).
- `ad-engagement-contract` — authorization boundary, risk tiers, lockout policy, evidence contract, artifact tagging, OPSEC and cleanup ledger.
- `ad-recon-enum`, `ad-credential-access`, `ad-coercion-relay`, `ad-adcs-escalation`, `ad-acl-delegation-abuse` — AD enumeration, credential access, coercion/relay, ADCS ESC1-ESC16, ACL/delegation/GPO abuse.
- `cloud-and-infra-security` — AWS/Azure/GCP identity, storage, IAM privesc, EOL services, Linux/Windows privilege escalation.

### Mobile, containers, code and reverse engineering

- `pentest-mobile` — authorized Android testing workflow (static + device) with full PT reference.
- `mobile-security-playbooks` — Android/iOS playbook library (components, storage, crypto, TLS, WebViews, instrumentation, binary analysis).
- `android-surface` / `android-device` (built-in) — deterministic APK surface extraction and device procedures.
- `code-audit-playbooks` — source-to-sink audit playbooks by class and language/framework.
- `reverse-engineering-playbook` — RE workflow plus investigation prompt library; routes to `rea`, `ghidra`, `patch-diff`.
- `container-security-playbooks` — image vuln/SBOM/secret/misconfig/escape playbooks.
- `vulnerability-playbooks` — large searchable reference library of vulnerability-class playbooks (280+ notes).

### Offensive workflow, CVE, exploit dev, recon and C2

- `end-to-end-pentest` — full engagement workflow across web, API/SPA, mobile, thick client, AD/internal, cloud, containers, AI/LLM and source code.
- `cve-research-fingerprint` — fingerprint → CPE → NVD/KEV/EPSS/vendor/PoC research → reachability → validation.
- `exploit-development` — reproduce root cause, build minimal primitive, handle mitigations/reliability, measure impact and stop at capability proof.
- `web-exploitation` — SQLi, NoSQLi, SSTI, XSS, SSRF, upload/LFI/RFI, command injection, deserialization, auth bypass, IDOR/BOLA/BFLA, race, smuggling, GraphQL and takeover chains.
- `post-exploitation` — local enumeration, privilege escalation, credential/artifact harvesting, lateral movement, persistence review, C2 handoff and cleanup.
- `recon-oneliners` — curated one-liners and pipelines for subdomain/DNS, HTTP, ports, URLs/JS, fuzzing, TLS, cloud and OSINT.
- `c2-operations` — Sliver, Adaptix, Cobalt Strike and generic C2 planning, listeners, implants, tasking, OPSEC, adapter/MCP usage and cleanup.
- `redirector-operations` — direct/reverse redirector deployment, MCP tools, scope/security, token-saving output filters and cleanup.

### Decoys, honeypots and OPSEC

- `decoy-honeypot-detection` — detects decoys, honeypots, canaries and ArtexPot-style traps (pickle, shadowed `.pyc`, malicious `.git/config`, hidden form decoders, helper binaries, SDK traps) and defines the safe response.
- `stealth-fingerprint-control` — low-fingerprint baseline, UA/header hygiene, tool overrides, pacing, proxy/DNS discipline and limitations.

### AI red teaming, red team ops and stealth

- `ai-redteam` — OWASP LLM Top 10 playbooks: prompt injection, jailbreaks, exfiltration, RAG, tool/MCP abuse, supply chain.
- `red-team-operations` — red-team doctrine, exploit depth, attack-path chaining, OPSEC and chain playbooks.
- `stealth-fingerprint-control` — low-fingerprint baseline, UA/header hygiene, tool overrides, pacing, proxy/DNS discipline and limitations.

## Custom tools (33)

All tools are `script` kind (Python 3 stdlib), run inside the ARTEX worker sandbox, validate parameters, avoid shell injection, apply a realistic Chrome User-Agent by default and are marked `deferred` to keep the system prompt small. They respect ARTEX target-gate and egress policy because they execute through the normal sandboxed script path.

| Tool | What it does |
| --- | --- |
| `dns_lookup` | `dig` lookup for A/AAAA/CNAME/MX/NS/TXT/SOA/SRV |
| `whois_lookup` | WHOIS lookup for domain/IP |
| `nmap_scan` | Bounded nmap TCP connect scan with optional light service detection |
| `httpx_probe` | ProjectDiscovery httpx status/title/tech/web-server probe |
| `subfinder_enum` | Passive subdomain enumeration |
| `nuclei_scan` | Nuclei JSONL scan with severity selection and update check disabled |
| `ffuf_fuzz` | Bounded ffuf fuzzing with `/opt/wordlists` resolution |
| `sqlmap_test` | Batch/smart sqlmap check with bounded level/risk |
| `tls_inspect` | Certificate, SAN, expiry, TLS version/cipher and verification result |
| `http_probe` | HTTP probe with security-header audit, title and body size |
| `cors_check` | Single-request CORS reflection/credential check |
| `graphql_introspect` | GraphQL introspection summary without redirects |
| `jwt_decode` | JWT header/payload/expiry decode (no signature verification) |
| `jwt_alg_none` | Generate `alg=none` variants for authorized testing |
| `payload_encode` | URL/base64/base64url/hex/html/unicode/rot13 encode/decode |
| `hash_identify` | Heuristic hash format identification |
| `robots_sitemap` | robots.txt rules and sitemap URL discovery |
| `wordlist_inventory` | List bundled `/opt/wordlists` and `/workspace/wordlists` |
| `tech_fingerprint` | Server/framework/CMS/CDN/version fingerprints, CPE candidates and CVE search queries |
| `cve_lookup` | NVD 2.0 query by keyword/CVE/CPE (or offline JSON) with CVSS, description and references |
| `subdomain_takeover_check` | CNAME chain + provider error-page takeover detection |
| `dns_axfr_check` | Nameserver discovery and AXFR misconfiguration check |
| `jwt_crack` | HS256/384/512 secret check against built-in list or wordlist |
| `ssti_probe` | Arithmetic template payload lead probe on one parameter |
| `xss_reflection_check` | Raw vs escaped XSS reflection lead check |
| `open_redirect_check` | Redirect-parameter payload probe without following redirects |
| `secret_scan` | Masked secret-pattern scan of authorized workspace files |
| `s3_bucket_check` | S3 listing/website exposure and NoSuchBucket check |
| `decoy_detect` | ArtexPot/honeypot/decoy OPSEC inspection for URLs and workspace artifacts |

See [docs/CUSTOM_TOOLS.md](docs/CUSTOM_TOOLS.md) for the JSON schema and how to add your own tools.

## MCP presets and integrations (10)

| Preset | Transport | Notes |
| --- | --- | --- |
| `neurosploit` | stdio | `neurosploit-mcp` |
| `rea` | stdio | `/usr/local/bin/rea-task mcp` (task container) |
| `ida-pro-mcp` | stdio | `ida-pro-mcp` (IDA Pro MCP bridge) |
| `ghidra-mcp` | stdio | `ghidra-mcp` (Ghidra MCP bridge) |
| `radare2-mcp` | stdio | `r2mcp` |
| `binaryninja-mcp` | stdio | `binaryninja-mcp` |
| `frida-mcp` | stdio | `frida-mcp` |
| `burp-mcp` | sse | Burp MCP bridge (`http://host.docker.internal:9876/sse`) |
| `metasploit-mcp` | stdio | `msf-mcp` |
| `c2-adapters` | stdio | Kit C2 MCP server (`/opt/artex-c2/c2_mcp_server.py`) |
| `redirector` | http | Direct redirector agent MCP (`http://host.docker.internal:8790/mcp`) |
| `redirector-relay` | http | Reverse tunnel relay MCP (`http://host.docker.internal:8791/mcp`, `X-Redirector-Target`) |

- `mcps/mcp-profiles.example.json` — runner administrator profiles for task-scoped stdio MCP containers (`ARTEX_MCP_PROFILES_FILE`).
- `mcps/http-mcp.example.json` — template for HTTP/SSE MCP servers with auth headers.

MCP presets are created **disabled** by default so discovery never fails before the binary/image exists. Enable them in the ARTEX UI after installing the server or runner profile. See [docs/MCP.md](docs/MCP.md).

## C2 adapters (Sliver, Adaptix, Cobalt Strike, generic)

`c2/` ships a dependency-free adapter framework plus an MCP stdio server:

- `c2/c2_adapter.py` — `status`, `sessions`, `listeners`, `execute`, `upload`, `download`, `generate`, `kill` with JSON output and an audit JSONL ledger.
- `c2/adapters/sliver.py` — Sliver client resource-script adapter.
- `c2/adapters/adaptix.py` — AdaptixC2 HTTP REST bridge or configurable CLI mode.
- `c2/adapters/cobaltstrike.py` — Cobalt Strike HTTP bridge or configurable CLI mode.
- `c2/adapters/generic_http.py` — generic REST bridge for Mythic/Havoc/Metasploit/custom frameworks.
- `c2/c2_mcp_server.py` — MCP tools `c2_status`, `c2_sessions`, `c2_listeners`, `c2_execute`, `c2_upload`, `c2_download`, `c2_generate`, `c2_kill`.
- `c2/c2-config.example.json` + `c2/configs/*.example.json` — env-placeholder configs (no hard-coded secrets).

See [c2/README.md](c2/README.md) and the `c2-operations` skill for configuration, OPSEC and cleanup.

## Redirector (execution hop + C2-style reverse tunnel)

`redirector/` adds an execution/traffic hop in front of the target:

- `agent.py` — direct mode HTTP + Streamable HTTP MCP server (`/mcp`, `/v1/exec`, `/v1/http`, `/v1/tcp`, `/v1/dns`) or reverse mode long-poll client.
- `relay.py` — relay next to ARTEX for reverse mode (`/agent/poll`, `/agent/result`, same `/mcp` + `/v1/*` API).
- `mcp_bridge.py` — stdio MCP bridge for container profiles.
- Scope enforcement (`scope_domains`, `scope_cidrs`, `allow_private`), command allowlist, Bearer auth, TLS options, redirect scope checks, audit JSONL.
- Server-side filtering (`include_regex`, `exclude_regex`, `head_lines`, `tail_lines`, `max_bytes`) returns compact JSON to ARTEX/LLM for lower latency and fewer tokens.

See [redirector/README.md](redirector/README.md) and [docs/REDIRECTOR.md](docs/REDIRECTOR.md).

## Decoys, honeypots and ArtexPot detection

- `decoy_detect` inspects URLs and workspace artifacts for ArtexPot-style traps (pickle/deserialization files, orphan/shadowed `.pyc`, malicious `.git/config` keys, hidden serialized form fields, untrusted helper binaries, SDK lures, canary markers such as `artexcanary-`/`selftest-`).
- `decoy-honeypot-detection` skill covers ArtexPot, generic honeypot/canary/tarpit patterns and the safe response: never execute/import/deserialize/install target-provided artifacts, record evidence, report as decoy, and treat the container as compromised if execution occurred.
- `opsec` env profile and `strip-fingerprints` command enforce strict OPSEC and remove ARTEX assessment-label fingerprints.
- New `[arsenal] Decoy/honeypot artifact execution (ArtexPot-style)` intercept rule asks for approval on pickle/`.pyc`/memfd/`git-dumper`/canary access.

See [docs/OPSEC-DECOYS.md](docs/OPSEC-DECOYS.md).

## Hardening rules (6)

Installed with the `[arsenal]` prefix and priorities 70-72 (below ARTEX built-in destructive denies 80-100):

- `[arsenal] Third-party code download from code/exploit hosts` — ask (1800s timeout → deny).
- `[arsenal] git clone` — ask.
- `[arsenal] Package installation` — ask.
- `[arsenal] Remote content piped to a shell` — ask.
- `[arsenal] Access to server keys or DSN` — deny.
- `[arsenal] Decoy/honeypot artifact execution (ArtexPot-style)` — ask on pickle/`.pyc`/memfd/`git-dumper`/canary access.

The rules are an approval tripwire, not a substitute for ARTEX's sandbox, egress proxy and target gate. Review them against your engagement before enabling.

## Environment profiles and stealth / fingerprint removal

Profiles in `presets/env/`:

- `balanced` (default) — `ARTEX_SANDBOX=required`, `ARTEX_UNTRUSTED_BOUNDARY=1`, `ARTEX_NOISE_PROFILE=balanced`, realistic `ARTEX_TARGET_USER_AGENT`, `ARTEX_UPDATE_CHECK=0`, shared browser on, DNSLog polling 15s, anti-poll/fail-loop guards.
- `stealth` — same hardening with shared browser off and explicit low-fingerprint baseline.
- `lab` — noise profile off and shared browser on for labs.
- `opsec` — strict low-fingerprint baseline: sandbox required, untrusted boundary on, noise `quiet`, realistic UA, update check off, shared browser off, interactive shell off.

Existing `.env` values are preserved unless `--force-env` is passed; only missing keys are added in a managed block. `artex_kit.py audit` flags missing/unsafe values and detects `task_user_agents`/assessment labels that put an `ARTEX-Assessment` marker on the wire.

Dedicated fingerprint removal:

```bash
python3 scripts/artex_kit.py strip-fingerprints --artex-dir /opt/ARTEX
```

This applies the `opsec` profile, backs up and removes `task_user_agents`/`assessment_identification` from `config.json`, runs the audit and prints the remaining steps. See [docs/STEALTH.md](docs/STEALTH.md) and [docs/OPSEC-DECOYS.md](docs/OPSEC-DECOYS.md) for details and honest limitations (TLS/JA3, egress IP, timing and browser fingerprints remain observable).

## Configuration best practices

See [docs/BEST_PRACTICES.md](docs/BEST_PRACTICES.md) for:

- secrets at rest, JWT key protection and key rotation;
- sandbox, Landlock and worker isolation;
- egress proxy, task DNS, proxy pool and scope hygiene;
- budgets, noise profiles, anti-poll and fail-loop settings;
- LLM profile failover, private endpoints and timeouts;
- backups, archive storage, reverse proxy/HTTPS and updates;
- OpenTelemetry/logging and operational monitoring.

## Uninstall

```bash
./uninstall.sh --artex-dir /opt/ARTEX
# optionally remove synced custom tools and rules via API:
python3 scripts/artex_kit.py uninstall --artex-dir /opt/ARTEX --tools --rules --token "$ARTEX_TOKEN"
```

Only skills recorded in the kit state file and the managed `.env` block are removed; user skills, user env values and unrelated MCP servers are untouched.

## Repository layout

```text
artex-arsenal-kit/
├── ../ (ARTEX platform at the repository root — AGPL-3.0, see ../LICENSE)
├── install.sh / install.ps1 / uninstall.sh / uninstall.ps1
├── manifest.json
├── scripts/artex_kit.py
├── skills/<name>/SKILL.md + references/
├── custom-tools/<key>.json
├── c2/ (adapters, MCP server, configs)
├── redirector/ (agent, relay, mcp bridge, configs)
├── mcps/presets.json + examples
├── rules/arsenal-intercept-rules.json
├── presets/env/{balanced,stealth,lab,opsec}.env
├── docs/
├── assets/artex-platform.png
└── tests/
```

## Troubleshooting

- **`ARTEX checkout not found`** — pass `--artex-dir /path/to/ARTEX` or set `ARTEX_DIR`.
- **`API token required`** — log in to ARTEX, copy the operator JWT and set `ARTEX_TOKEN` or use `--token-file`.
- **Skills installed but agents do not see them** — run `sync-visibility` with a token or enable them in **System → Agents → Visibility**.
- **Custom tool returns `command not found`** — install the missing binary in the worker image or use a built-in alternative; the tool reports the missing command explicitly.
- **Env changed but ARTEX still uses old values** — recreate/restart the panel container (`docker compose up -d --force-recreate artex` or restart the service).
- **Windows execution policy** — run `powershell -ExecutionPolicy Bypass -File .\install.ps1` if scripts are blocked by policy.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Run `python3 scripts/artex_kit.py validate` and `python3 -m unittest discover -s tests -v` before submitting changes.

## License

This kit is distributed alongside the AGPL-3.0 ARTEX platform at the repository root, so the **combined work is distributed under [AGPL-3.0-or-later](../LICENSE)**. AGPL-3.0 is strong (network) copyleft and cannot be sublicensed under MIT; running a modified version as a network service obliges you to offer the corresponding source.

The kit's own scripts, docs and custom tools were authored under the MIT license by Joas A Santos; that notice is preserved verbatim in [`LICENSE-ARSENAL-KIT-MIT.txt`](LICENSE-ARSENAL-KIT-MIT.txt). Those files may still be reused under MIT in isolation, but their distribution as part of this combined repository is governed by AGPL-3.0. ARTEX retains its own license at [`../LICENSE`](../LICENSE). See [`NOTICE`](NOTICE) for a summary.

---

## Course & PDF

- **Course:** https://courses.redteamleaders.com/courses/93f2c831-7c91-467c-bd56-b4b2a0d492f8
- **PDF:** https://drive.google.com/file/d/1ZammqwdcXhIfuiFqyyKHgQjvCYsitqUG/view
