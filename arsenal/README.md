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
- **11 MCP presets + examples** — neurosploit, rea, Ghidra, radare2, Frida, Burp, Metasploit, C2 adapters, redirector, redirector-relay and HexStrike AI (150+ tool MCP; disabled by default, localhost-pinned), plus runner profile and HTTP MCP templates.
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
| `render-docs` | Regenerate the catalog tables in `README.md`, `docs/SKILLS.md`, `docs/CUSTOM_TOOLS.md` and `docs/MCP.md` from the kit files; `validate` fails when any of them is stale |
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

Every skill in the kit, generated from `manifest.json` and each skill's `SKILL.md` description:

<!-- catalog:skills:start -->
| Skill | What it does |
| :--- | :--- |
| `ad-acl-delegation-abuse` | Escalate inside the domain with the rights you already hold — abusable ACLs (GenericAll, GenericWrite, WriteDacl, WriteOwner, AddMember, ForceChangePassword, AllExtendedRights), shadow credentials, unconstrained/constrained/resource-based Kerberos delegation with S4U2Self and S4U2Proxy, GPO abuse, LAPS and gMSA password reads, DACL abuse on OUs and the domain head, and SCCM/Exchange privilege paths. Use after BloodHound shows an edge from an identity you control. |
| `ad-adcs-escalation` | Find and abuse Active Directory Certificate Services — ESC1 through ESC16 (enrollee-supplied SAN, Any Purpose/subCA EKU, enrollment-agent, vulnerable template or CA ACLs, EDITF_ATTRIBUTESUBJECTALTNAME2, web enrollment relay ESC8, NTLM relay to ICPR ESC11, shell-on-CA ESC12, issuance-policy ESC13, weak key mapping ESC14/16, schannel ESC15), plus certificate theft and persistence. Use whenever a CA exists in the domain or certipy reports a vulnerable template. |
| `ad-coercion-relay` | Force a Windows machine to authenticate to you and relay that authentication — PetitPotam/MS-EFSR, PrinterBug/MS-RPRN, DFSCoerce/MS-DFSNM, ShadowCoerce, WebDAV coercion, and ntlmrelayx to SMB, LDAP/LDAPS (RBCD and shadow credentials), ADCS HTTP enrollment (ESC8), and MSSQL. Use when SMB signing or LDAP channel binding is not enforced, or when a machine account's authentication is needed to escalate. |
| `ad-credential-access` | Obtain the first (or next) set of domain credentials — password spraying within the lockout policy, AS-REP roasting, Kerberoasting (standard and targeted), LLMNR/NBT-NS/mDNS/WPAD poisoning, pre-created computer accounts, SYSVOL/GPP and share-hosted secrets, credential reuse across hosts, and offline cracking strategy. Use whenever the engagement needs a credential it does not yet have, or a new password/hash must be recovered to move forward. |
| `ad-engagement-contract` | Read FIRST on any Active Directory / Windows domain engagement. Defines the authorization boundary, the lockout and state-change rules, the evidence contract (what counts as proof), and the NeuroSploit Finding JSON shape with the artifact tags that drive attack-path chaining. Use whenever a task involves a domain, a DC, a Windows host, Kerberos, NTLM, LDAP, SMB, ADCS, or Entra hybrid identity. |
| `ad-recon-enum` | Enumerate an Active Directory domain from zero, from an unauthenticated foothold or with valid credentials — DC and domain discovery, null/guest/anonymous LDAP and SMB, RID cycling, user/group/computer/GPO/OU/trust enumeration, password and Kerberos policy, ADIDNS, SCCM/Exchange/MSSQL discovery, and BloodHound collection. Use at the start of any domain test and whenever a new identity is obtained and the view of the domain must be rebuilt. |
| `ai-redteam` | Invoke this skill for authorized AI/LLM red teaming: direct and indirect prompt injection, jailbreaks, system-prompt and data leakage, RAG poisoning, tool/function-calling abuse, MCP and plugin supply chain, unsafe output handling and excessive agency. Includes OWASP LLM Top 10 reference playbooks in references/. |
| `api-recon` | Invoke this skill for authorized front-end API/attack-surface reconnaissance of a web app: enumerate backend API paths, methods, parameters and response shapes, plus front-end routes and UI trigger points, using the bundled spider/harvest/route-map scripts. Discovery and mapping only, not exploitation. |
| `bugbounty-hunter` | Invoke this skill when hunting an authorized bug bounty or responsible-disclosure program: scope discipline, high-impact triage, zero false positives, clear root cause, practical reproducible PoC, realistic business impact and report-ready findings. Includes report-quality brief in references/. |
| `c2-operations` | Invoke this skill for authorized command-and-control operations with Sliver, Adaptix, Cobalt Strike or other C2 frameworks: architecture and redirectors, listeners and profiles, implant generation, session/task management, OPSEC and detection, ARTEX adapter/MCP usage, audit logging and cleanup. |
| `cicd-supply-chain-security` | Invoke this skill when assessing CI/CD pipelines and software supply chains — GitHub Actions, GitLab CI, Jenkins, poisoned pipeline execution, secret exfiltration, dependency confusion and typosquatting, SLSA levels, SBOM generation and artifact signing. Covers both offensive review of pipeline attack surface and defensive hardening. |
| `cloud-and-infra-security` | Invoke this skill for authorized cloud, Linux, Windows and enterprise infrastructure testing: AWS, Azure, GCP identity and storage exposure, IAM privilege escalation, EOL services/frameworks, Linux/Windows privilege escalation, host and service enumeration. Reference playbooks live in references/. |
| `code-audit-playbooks` | Invoke this skill for authorized white-box source code audits: source-to-sink taint review, authentication/authorization flaws, injection, deserialization, SSRF, secrets, crypto, race conditions, prototype pollution and language/framework-specific sink playbooks. Reference notes live in references/. |
| `container-security-playbooks` | Invoke this skill for authorized container and image security review: image vulnerability scanning, SBOM generation, secret scanning in layers, misconfiguration checks and container escape assessment. Reference playbooks live in references/. |
| `cve-monitoring-triage` | Invoke this skill to monitor, triage and prioritize newly disclosed CVEs against an inventory — ingest from NVD, GitHub Security Advisories and vendor feeds, match to assets via SBOM/version inventory, score with CVSS, EPSS and the CISA KEV catalog, assess reachability, and produce a ranked, SLA-driven remediation list. Defensive and management-oriented, not exploitation. |
| `cve-nday-exploitation` | Invoke this skill to exploit known (n-day / 1-day) CVEs against an authorized target — map the identified product and version to candidate CVEs, locate and vet public PoCs and exploit modules, assess preconditions and exploitability, validate safely in a lab first, then confirm on target with least-impact proof and chain to impact. Not for original vulnerability research or 0-day development. |
| `cve-research-fingerprint` | Invoke this skill to research CVEs from technology fingerprints for authorized testing: collect headers/HTML/JS/version evidence, map product+version to CPE, search NVD/MITRE/KEV/EPSS/vendor advisories/Exploit-DB/GitHub, assess reachability and exploitability, and validate with a safe PoC before reporting. |
| `decoy-honeypot-detection` | Invoke this skill for OPSEC before and during authorized testing: detect decoys, honeypots, canaries and agent-trapping targets (including ArtexPot-style traps that make the agent execute code in its own container), triage suspicious artifacts safely and respond without running untrusted code. |
| `detection-engineering` | Invoke this skill to author, map and validate detections for offensive activity — Sigma, Suricata and YARA rules mapped to MITRE ATT&CK, with test harnesses, false-positive tuning and telemetry-source analysis. Use it on the blue/purple-team side to turn an engagement's techniques (or ARTEX's own run activity) into tested, deployable detection content. |
| `dfir-forensics` | Invoke this skill for digital forensics and incident response — evidence acquisition (disk and memory), triage, timeline reconstruction, artifact and log analysis, and chain-of-custody. Covers host, memory and log forensics with integrity preservation front and center. |
| `end-to-end-pentest` | Invoke this skill to plan and execute a complete authorized penetration test end to end across web apps, APIs/SPAs, mobile, thick clients, internal networks/AD, cloud, containers, AI/LLM and source code: scoping, recon, mapping, exploitation, post-exploitation, chaining, evidence, reporting and cleanup. |
| `exploit-development` | Invoke this skill to develop and validate a reliable proof-of-concept or exploit from an authorized finding: reproduce the root cause, build the minimal primitive, handle mitigations and reliability, measure real impact, keep the PoC safe and reproducible, and document weaponization boundaries. |
| `graphql-advanced-exploitation` | Invoke this skill when testing a GraphQL API — introspection and schema recovery, suggestion/field leaks, batching and alias-based brute force, injection (SQL/NoSQL/command through resolvers), broken object/field authorization (BOLA/BFLA), query-depth/recursion DoS, and CSRF over GraphQL. Covers discovery, exploitation and remediation. |
| `http-request-smuggling` | Invoke this skill to find and safely confirm HTTP request smuggling / desync on authorized targets — HTTP/1.1 CL.TE, TE.CL and TE.TE, HTTP/2 downgrade (H2.CL, H2.TE), client-side desync and browser-powered desync — including timing-based detection, safe confirmation that does not poison other users, and impact chaining (cache poisoning, request capture, control bypass). |
| `insecure-deserialization` | Invoke this skill when an application deserializes attacker-influenced data — Java (ysoserial gadget chains), .NET (ViewState, BinaryFormatter, ysoserial.net), PHP (unserialize, phar, POP chains), Python pickle/PyYAML, Ruby Marshal/Oj or Node (node-serialize, funcster). Covers sink detection, gadget selection, safe RCE confirmation, blind/out-of-band detection and remediation. |
| `iot-firmware-security` | Invoke this skill for authorized IoT and embedded-device firmware security testing: firmware acquisition (OTA, vendor images, flash dump via UART/JTAG/SWD/SPI), extraction and unpacking, static analysis for secrets and crypto flaws, emulation, and hardware-interface attacks. Use whenever the target is an embedded device, router, camera, or its firmware image. |
| `mobile-security-playbooks` | Invoke this skill for authorized mobile application security testing (Android and iOS): manifest/exported components, storage, crypto, network security/TLS, WebViews and deep links, runtime instrumentation, binary analysis and backend endpoints. Reference playbooks live in references/. |
| `network-protocol-fuzzing` | Invoke this skill for authorized fuzzing of network protocols and services: building generation and mutation harnesses, modeling the protocol and state machine, instrumenting the target for coverage and crash detection, triaging and minimizing crashes, and reporting. Use whenever a network-facing parser, server, or custom protocol is in scope for robustness/vulnerability testing. |
| `oauth-oidc-saml-attacks` | Invoke this skill when testing federated authentication and SSO — OAuth2/OIDC (redirect_uri abuse, state/PKCE flaws, implicit-flow token leakage, authorization-code injection, consent phishing), SAML (signature-wrapping XSW, unsigned/forged assertions, XXE, comment-injection) and JWT (alg confusion, kid injection, jwks spoofing). Covers account-takeover paths, token theft and remediation. |
| `osint-recon` | Invoke this skill for passive open-source intelligence on an authorized target — people, organizations, domains, certificates, infrastructure, code, cloud assets and credential leaks — without touching target systems. Use it in the pre-engagement and recon phases to build an attack-surface and identity picture from public sources only, and to decide what later warrants active testing. |
| `ot-ics-security` | Invoke this skill for authorized OT/ICS/SCADA security assessment: passive-first discovery and protocol analysis (Modbus, DNP3, S7comm, EtherNet/IP, BACnet, OPC UA), Purdue-model segmentation review, PLC/HMI/historian testing, and safety-aware reporting. Use whenever the environment includes industrial control systems, PLCs, RTUs, or a plant/process network. |
| `password-hash-cracking` | Invoke this skill to identify and crack password hashes obtained during an authorized engagement — hash identification, wordlist, rule, combinator, hybrid and mask attacks, GPU strategy with hashcat and john, and policy-aware prioritization. Only on hashes you are authorized to test; never store or report plaintext in the clear. |
| `pentest-internal-network` | Invoke this skill for an authorized internal-network penetration test covering Active Directory, Windows, Linux/Unix, network devices, IoT, wireless, VPN, virtualization and OT/ICS: recon and mapping, protocol services, credential attacks, privilege escalation, lateral movement, AD attacks, persistence review and reporting. Full phased checklist in references/. |
| `pentest-mobile` | Invoke this skill for an authorized Android mobile application penetration test: scope and evidence rules, static and dynamic analysis, manifest and exported components, storage, cryptography, networking/TLS, instrumentation, runtime hooks and report structure. Full mobile prompt (Portuguese) in references/. |
| `pentest-web-methodology` | Invoke this skill for an authorized end-to-end web application penetration test: contextual recon, OWASP WSTG v4.2, API Top 10 2023 and Top 10 2021 phases, access control, business logic, injection, client-side, HTTP protocol attacks, file upload/inclusion, SSRF and DNS rebinding, authentication/session, mass assignment, deserialization and XXE. Includes a concise phase index and the complete field checklist in references/. |
| `playwright-cli` | Automate browser interactions, test web pages and work with Playwright tests. |
| `post-exploitation` | Invoke this skill for authorized post-exploitation after a confirmed foothold: local enumeration, privilege escalation, credential and artifact harvesting, lateral movement, persistence review, C2 handoff, OPSEC/detection notes, cleanup ledger and impact documentation. |
| `prototype-pollution` | Invoke this skill when testing JavaScript prototype pollution — client-side (DOM gadgets to XSS via sinks like innerHTML/script-src) and server-side (Node.js merge/clone/query-parser pollution to RCE, auth bypass or DoS). Covers source discovery, `__proto__`/`constructor.prototype` injection, gadget hunting, sink chaining and remediation. |
| `recon-oneliners` | Invoke this skill for fast authorized recon: curated one-liners and pipelines for subdomain/DNS enumeration, HTTP probing, port scanning, URL/JS collection, parameter discovery, content fuzzing, TLS/certificate recon, cloud storage checks, OSINT and screenshots, with safe defaults and rate limits. |
| `red-team-operations` | Invoke this skill for authorized adversary-simulation and red team engagements: operational planning, OPSEC, execution depth, exploitation chains, detection awareness, cleanup ledgers and reporting. References include red-team doctrine, attack-path chaining and a library of chain playbooks. |
| `redirector-operations` | Invoke this skill to run authorized ARTEX operations through a redirector hop: direct MCP/HTTP agent in front of the target or a C2-style reverse long-poll tunnel via relay, executing exec/http/tcp/dns on the redirector host, filtering output server-side to cut latency and tokens, and enforcing scope/audit. |
| `reverse-engineering-playbook` | Invoke this skill for authorized reverse engineering and binary/package analysis: native binaries (ELF/PE/Mach-O), APK/IPA, WASM, Electron/JS bundles, firmware, protocol/serialization recovery, behavior tracing and patch diffing. Includes a practical prompt library in references/ and routes to the rea, ghidra and patch-diff skills. |
| `smart-contract-security` | Invoke this skill when auditing EVM/Solidity smart contracts — reentrancy, access control, arithmetic, oracle and flash-loan manipulation, upgradeability and proxy pitfalls — with static analysis, symbolic execution and fuzzing, plus on-chain analysis. Strictly for authorized audits on local forks or testnets. |
| `social-engineering-phishing` | Invoke this skill for authorized social-engineering engagements — phishing, vishing, smishing and physical/pretext pretexting — covering infrastructure, pretext design, approval gating, controlled sending, metrics capture and the awareness debrief. Use it only when a signed rules-of-engagement document authorizes human-targeting, and treat every send as a state-changing action requiring explicit sign-off. |
| `ssrf-advanced-exploitation` | Invoke this skill for advanced SSRF testing on authorized targets — blind vs full SSRF detection, cloud metadata access (IMDSv1/v2, GCP/Azure), alternate schemes (gopher, dict, file, http), DNS rebinding, redirect and URL-parser bypasses of allow/deny lists, and safe internal pivoting — with strict controls on reaching internal infrastructure. |
| `stealth-fingerprint-control` | Invoke this skill when an authorized engagement requires low-fingerprint traffic: realistic User-Agent and header hygiene, pacing and noise profiles, proxy/DNS discipline, disabling ARTEX assessment labels and update checks, and avoiding default scanner signatures. Includes a checklist and tool-specific override guidance. |
| `threat-modeling` | Invoke this skill to build a structured threat model of a system from its design — data-flow diagrams and trust boundaries, STRIDE and attack-tree analysis, abuse cases, and prioritized mitigations mapped to findings. Use it in design review, before a pentest to focus effort, or to turn a feature spec into a ranked list of what to test and what to fix. |
| `vulnerability-playbooks` | Invoke this skill as a searchable library of vulnerability-class playbooks for authorized testing: recon, web/API injection, auth/session, access control, cloud, Kubernetes, mobile, LLM/AI, business logic, CVEs and exploitation checks. References contain hundreds of focused technique notes; grep and read only the matching file. |
| `web-cache-poisoning-deception` | Invoke this skill to test for web cache poisoning and web cache deception on authorized targets — unkeyed input/header discovery, cache-key analysis, fat GET, cache parameter cloaking, and path-confusion deception against CDNs and reverse-proxy caches — with techniques to confirm safely while limiting blast radius to other users. |
| `web-exploitation` | Invoke this skill to exploit confirmed or suspected web/API vulnerabilities on authorized targets: SQLi, NoSQLi, SSTI, XSS, SSRF, file upload/LFI/RFI, command injection, deserialization, auth/session bypass, IDOR/BOLA/BFLA, race conditions, HTTP smuggling/cache poisoning, GraphQL and account-takeover chains. |
| `web-payloads-advanced` | Invoke this skill as a payload and testing reference for advanced web vulnerability classes: SSTI by template engine (Jinja2/Mako/Twig/Freemarker/Velocity/ERB/Handlebars/Pug/Smarty), advanced stored/reflected/DOM XSS and CSP bypass, HTTP request smuggling/desync and cache poisoning, file upload/LFI/RFI, SSRF and DNS rebinding, authentication/session brute force, TOTP, OAuth and session attacks. Full payload collection in references/. |
| `web-race-conditions` | Invoke this skill to test for web race conditions on authorized targets — limit-overrun and TOCTOU flaws, the HTTP/2 single-packet attack, connection warming, and multi-endpoint / multi-session races (coupons, withdrawals, MFA, invitations) — with care to avoid duplicate real transactions and to clean up state. |
| `wireless-security` | Invoke this skill for authorized wireless security testing across Wi-Fi (WPA2/WPA3, PMKID, WPS, evil-twin/rogue-AP), Bluetooth Classic and BLE, RFID/NFC, and Zigbee/sub-GHz: discovery, capture, offline cracking, protocol abuse, and reporting. Use whenever the engagement scope includes radio interfaces, access points, wireless clients, contactless cards or IoT radios. |
<!-- catalog:skills:end -->

### Highlights by area

#### Web, API and bug bounty

- `pentest-web-methodology` — 20-phase web checklist (OWASP WSTG v4.2, API Top 10 2023, Top 10 2021) with EN/PT full references.
- `api-recon` / `api-security` (built-in) pair with `web-payloads-advanced` — payload reference for SSTI, XSS/CSP/CORS, smuggling, cache poisoning, upload/LFI, SSRF/DNS rebinding, auth/session.
- `bugbounty-hunter` — scope discipline, high-impact triage, zero false positives, reproducible PoC and report quality.

#### Network, Active Directory and infrastructure

- `pentest-internal-network` — PTES/OSSTMM/NIST phases for Windows, Linux, network devices, IoT, wireless, VPN, virtualization and OT/ICS (EN/PT references).
- `ad-engagement-contract` — authorization boundary, risk tiers, lockout policy, evidence contract, artifact tagging, OPSEC and cleanup ledger.
- `ad-recon-enum`, `ad-credential-access`, `ad-coercion-relay`, `ad-adcs-escalation`, `ad-acl-delegation-abuse` — AD enumeration, credential access, coercion/relay, ADCS ESC1-ESC16, ACL/delegation/GPO abuse.
- `cloud-and-infra-security` — AWS/Azure/GCP identity, storage, IAM privesc, EOL services, Linux/Windows privilege escalation.

#### Mobile, containers, code and reverse engineering

- `pentest-mobile` — authorized Android testing workflow (static + device) with full PT reference.
- `mobile-security-playbooks` — Android/iOS playbook library (components, storage, crypto, TLS, WebViews, instrumentation, binary analysis).
- `android-surface` / `android-device` (built-in) — deterministic APK surface extraction and device procedures.
- `code-audit-playbooks` — source-to-sink audit playbooks by class and language/framework.
- `reverse-engineering-playbook` — RE workflow plus investigation prompt library; routes to `rea`, `ghidra`, `patch-diff`.
- `container-security-playbooks` — image vuln/SBOM/secret/misconfig/escape playbooks.
- `vulnerability-playbooks` — large searchable reference library of vulnerability-class playbooks (280+ notes).

#### Offensive workflow, CVE, exploit dev, recon and C2

- `end-to-end-pentest` — full engagement workflow across web, API/SPA, mobile, thick client, AD/internal, cloud, containers, AI/LLM and source code.
- `cve-research-fingerprint` — fingerprint → CPE → NVD/KEV/EPSS/vendor/PoC research → reachability → validation.
- `exploit-development` — reproduce root cause, build minimal primitive, handle mitigations/reliability, measure impact and stop at capability proof.
- `web-exploitation` — SQLi, NoSQLi, SSTI, XSS, SSRF, upload/LFI/RFI, command injection, deserialization, auth bypass, IDOR/BOLA/BFLA, race, smuggling, GraphQL and takeover chains.
- `post-exploitation` — local enumeration, privilege escalation, credential/artifact harvesting, lateral movement, persistence review, C2 handoff and cleanup.
- `recon-oneliners` — curated one-liners and pipelines for subdomain/DNS, HTTP, ports, URLs/JS, fuzzing, TLS, cloud and OSINT.
- `c2-operations` — Sliver, Adaptix, Cobalt Strike and generic C2 planning, listeners, implants, tasking, OPSEC, adapter/MCP usage and cleanup.
- `redirector-operations` — direct/reverse redirector deployment, MCP tools, scope/security, token-saving output filters and cleanup.

#### Decoys, honeypots and OPSEC

- `decoy-honeypot-detection` — detects decoys, honeypots, canaries and ArtexPot-style traps (pickle, shadowed `.pyc`, malicious `.git/config`, hidden form decoders, helper binaries, SDK traps) and defines the safe response.
- `stealth-fingerprint-control` — low-fingerprint baseline, UA/header hygiene, tool overrides, pacing, proxy/DNS discipline and limitations.

#### AI red teaming, red team ops and stealth

- `ai-redteam` — OWASP LLM Top 10 playbooks: prompt injection, jailbreaks, exfiltration, RAG, tool/MCP abuse, supply chain.
- `red-team-operations` — red-team doctrine, exploit depth, attack-path chaining, OPSEC and chain playbooks.

## Custom tools (33)

All tools are `script` kind (Python 3 stdlib), run inside the ARTEX worker sandbox, validate parameters, avoid shell injection, apply a realistic Chrome User-Agent by default and are marked `deferred` to keep the system prompt small. They respect ARTEX target-gate and egress policy because they execute through the normal sandboxed script path.

<!-- catalog:tools:start -->
| Tool | What it does |
| :--- | :--- |
| `cookie_audit` | Fetch a URL and audit its Set-Cookie flags (Secure, HttpOnly, SameSite, Domain scope) for session-handling weaknesses. Passive single GET, no exploitation. |
| `cors_check` | Authorized CORS configuration check: sends one GET with an Origin header and reports ACAO/ACAC/Vary plus whether credentialed cross-origin access appears allowed. |
| `csp_audit` | Analyse a Content-Security-Policy for common weaknesses (unsafe-inline, unsafe-eval, wildcards, data:, missing default-src/object-src/base-uri/frame-ancestors). Accepts a policy string or fetches the CSP header from a URL. Pure offline analysis, no exploitation. |
| `cve_lookup` | Authorized CVE research: query NVD 2.0 by keyword, CVE id or CPE (or read an offline JSON export) and summarize CVSS, description and references. NVD access depends on egress allowlist. |
| `decoy_detect` | OPSEC decoy/honeypot detector including ArtexPot-style traps: analyzes a URL response and/or local workspace artifacts for hidden serialized fields, malicious .git config/hooks, orphan/mismatched .pyc, pickle/deserialization files, untrusted helper binaries, suspicious backup/SDK artifacts and canary markers. Never executes artifacts. |
| `dmarc_spf_check` | Check a domain's email-authentication posture (SPF, DMARC, optional DKIM selector) via DNS-over-HTTPS and grade spoofing exposure. Passive DNS TXT lookups only. |
| `dns_axfr_check` | Authorized DNS zone transfer check: discovers NS records and attempts AXFR with dig, reporting success or refusal. |
| `dns_lookup` | Authorized DNS lookup using dig: resolves A/AAAA/CNAME/MX/NS/TXT/SOA/SRV records for an in-scope target with a safe default record type. |
| `ffuf_fuzz` | Authorized content/parameter fuzzing with ffuf: URL must contain FUZZ (or /FUZZ is appended), wordlist resolved from /opt/wordlists, realistic User-Agent and bounded rate. |
| `graphql_introspect` | Authorized GraphQL introspection probe: POSTs a standard introspection query and summarizes query/mutation fields and types. Optional Authorization header is passed only to this URL without following redirects. |
| `hash_identify` | Identify likely hash/credential format candidates from a hash string (bcrypt, argon2, crypt formats, MD5/SHA family) with ambiguity notes. Offline utility only. |
| `http_probe` | Authorized HTTP probe with a realistic browser User-Agent: status, headers, security-header audit, title, body size and optional redirect/insecure control. Reads at most 200 KB. |
| `httpx_probe` | Authorized HTTP probing with ProjectDiscovery httpx: status, title, tech detection and web server, using a realistic User-Agent and update-check disabled. |
| `jwt_alg_none` | Generate alg=none JWT variants from a supplied token for authorized authentication-bypass testing; decodes header/payload and outputs unsigned tokens. |
| `jwt_crack` | Authorized JWT HMAC secret check: verifies a JWT signed with HS256/384/512 against a built-in common-secret list or a wordlist under /opt/wordlists or /workspace. |
| `jwt_decode` | Decode a JWT header and payload (no signature verification) and report algorithm, claims and expiry status for authorized token testing. |
| `nmap_scan` | Authorized nmap TCP connect scan of an in-scope host: default ports 1-1024, optional light service detection; safe argument validation and no shell. |
| `nuclei_scan` | Authorized nuclei template scan against an in-scope URL: JSONL output, selected severities, update check disabled and a realistic User-Agent. |
| `open_redirect_check` | Authorized open-redirect lead check: tests common redirect payloads on a query parameter and inspects Location/body/meta-refresh without following redirects. |
| `payload_encode` | Encode or decode text for authorized payload testing: url, base64, base64url, hex, html, unicode and rot13. |
| `robots_sitemap` | Authorized discovery of robots.txt and sitemap.xml: reports status, Allow/Disallow rules and sitemap URLs using a realistic User-Agent. |
| `s3_bucket_check` | Authorized S3 bucket exposure check: queries S3 list and website endpoints and reports public listing, AccessDenied or NoSuchBucket for an in-scope bucket. |
| `secret_scan` | Scan files in the authorized workspace for common secret patterns (cloud keys, tokens, private keys, credentials), printing masked evidence. Read-only utility. |
| `security_headers_audit` | Audit a URL's HTTP security response headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP/CORP) and flag missing/weak headers plus version/tech disclosure. Passive single GET, realistic browser UA, no exploitation. |
| `sqlmap_test` | Authorized SQL injection check with sqlmap in batch/smart mode: bounded level/risk, realistic User-Agent, no interactive prompts. |
| `ssti_probe` | Authorized SSTI lead probe: sends arithmetic template payloads to a single parameter and reports whether the evaluated result (49) appears in the response. Not a proof by itself; verify impact safely. |
| `subdomain_takeover_check` | Authorized subdomain takeover check: resolves CNAME chain with dig and checks known provider fingerprints (GitHub Pages, Heroku, S3, Azure, CloudFront, Netlify, Vercel, etc.) in CNAME and HTTP response. |
| `subfinder_enum` | Authorized passive subdomain enumeration with subfinder for an in-scope domain. |
| `tech_fingerprint` | Authorized technology fingerprinting: fetch a URL and report server/framework/CMS/CDN hints, versions, title, cookies, scripts, CPE candidates and CVE search queries. |
| `tls_inspect` | Authorized TLS endpoint inspection: certificate subject/issuer/SAN/expiry, negotiated TLS version and cipher, and hostname verification result. Does not send application data. |
| `whois_lookup` | Authorized WHOIS lookup for an in-scope domain or IP address using the bundled whois client. |
| `wordlist_inventory` | List bundled ARTEX wordlists under /opt/wordlists and workspace wordlists with sizes and line counts so fuzzing tools can pick a valid list. |
| `xss_reflection_check` | Authorized XSS reflection lead check: sends marker payloads to one parameter and reports raw (unescaped) vs escaped reflection with a response snippet. |
<!-- catalog:tools:end -->

See [docs/CUSTOM_TOOLS.md](docs/CUSTOM_TOOLS.md) for the JSON schema and how to add your own tools.

## MCP presets and integrations (11)

<!-- catalog:mcps:start -->
| Preset | Transport | Command or URL |
| :--- | :--- | :--- |
| `burp-mcp` | sse | `http://host.docker.internal:9876/sse` |
| `c2-adapters` | stdio | `python3 /opt/artex-c2/c2_mcp_server.py` |
| `frida-mcp` | stdio | `frida-mcp` |
| `ghidra-mcp` | stdio | `ghidra-mcp` |
| `hexstrike` | stdio | `python3 /opt/hexstrike-ai/hexstrike_mcp.py --server http://127.0.0.1:8888` |
| `metasploit-mcp` | stdio | `msf-mcp` |
| `neurosploit` | stdio | `neurosploit-mcp` |
| `radare2-mcp` | stdio | `r2mcp` |
| `rea` | stdio | `/usr/local/bin/rea-task mcp` |
| `redirector` | http | `http://host.docker.internal:8790/mcp` |
| `redirector-relay` | http | `http://host.docker.internal:8791/mcp` |
<!-- catalog:mcps:end -->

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
- `autonomous` — live, unattended end-to-end engagement with every safety gate kept on: sandbox, Landlock, untrusted boundary, strict target gate and egress enforcement, with per-task and per-intent token/turn/USD budgets raised for long runs.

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
