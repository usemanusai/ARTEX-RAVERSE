# Changelog

> **Combined checkout note:** in ARTEX-RAVERSE the ARTEX platform lives at the repository root and the kit lives under `arsenal/`. References to the bundled `artex/` directory below describe the kit's standalone bundle; the kit itself is unchanged.

## Unreleased

- Regenerated the kit catalog tables in `README.md`, `docs/SKILLS.md`, `docs/CUSTOM_TOOLS.md` and `docs/MCP.md` from `manifest.json` and the kit files with the new `artex_kit.py render-docs` command: the docs now list all 53 skills, 33 custom tools and 11 MCP presets. The README was missing 23 skills, 4 custom tools (`cookie_audit`, `csp_audit`, `dmarc_spf_check`, `security_headers_audit`) and the `hexstrike` preset, still listed the retired paid-only `ida-pro-mcp` and `binaryninja-mcp` presets, and omitted the `autonomous` env profile; `docs/CUSTOM_TOOLS.md` was missing the same four tools and `docs/MCP.md` the same retired presets. `validate` now fails when any catalog block is stale, and `mcps/mcp-profiles.example.json` no longer carries the retired IDA Pro and Binary Ninja runner profiles.
- Synced the bundled ARTEX core under `artex/` to upstream [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) commit `19b7b3d` (from `9c5069c6`): 83 files updated, 24 added (agent worker/prompt/tools, db, server, traffic, notify, oob, egress-guard, proxyguard, web i18n/components, docs, install scripts). Vendored verbatim — no kit patches to the core.
- Added `artex_kit.py context-budget`: a read-only report of the kit's model-context footprint under ARTEX progressive disclosure — always-on skill index vs the 1200-byte cap (with overflow/near-cap warnings), always-on vs deferred custom-tool weight, and the heaviest `SKILL.md` bodies (per-invocation cost). No behaviour change.
- Added the `hexstrike` MCP preset (HexStrike AI by 0x4m4 / OTT Cybersecurity, MIT): an stdio MCP bridging 150+ security tools. Ships **disabled** and **localhost-pinned** (`http://127.0.0.1:8888`) by default — HexStrike's API is an unauthenticated command-execution surface, so keep it bound to localhost, behind the kit's scope enforcement, and approval-gated. Attribution in `THIRD_PARTY_NOTICES.md`.

## 1.3.0

- Added 22 authored skills: wireless, iot-firmware, ot-ics, osint-recon, social-engineering-phishing, cicd-supply-chain, smart-contract, dfir-forensics, detection-engineering, password-hash-cracking, network-protocol-fuzzing, threat-modeling; advanced web (http-request-smuggling, web-cache-poisoning-deception, ssrf-advanced-exploitation, insecure-deserialization, oauth-oidc-saml-attacks, prototype-pollution, graphql-advanced-exploitation, web-race-conditions); and cve-nday-exploitation + cve-monitoring-triage.
- Vendored ARTEX-Ultra components under `contrib/ultra/` (detections: Sigma/Suricata/MISP/ATT&CK; `security/` Go source; hardened/cloud configs) and the `api-recon` (translated to English) and `playwright-cli` skills; secret-scan now skips `contrib/`. Attribution in `THIRD_PARTY_NOTICES.md` (AGPL-3.0, markmini1234).
- Performance: recon/scan tools now set explicit `timeout_ms` (fail fast instead of the sandbox's 10-min default); `ffuf_fuzz` higher default rate + raised cap + `threads` + `-maxtime`; `httpx_probe` batched `targets` list + `-threads`; `nuclei_scan` `-c`/`-rl` concurrency+rate; `nmap_scan` `-T4` timing.
- 53 skills, 33 custom tools, 10 MCP presets total.

## 1.2.0

- Added redirector/tunnel module (`redirector/`): direct HTTP+Streamable-HTTP-MCP agent, C2-style reverse long-poll relay, stdio MCP bridge, scope enforcement, command allowlist, audit JSONL and server-side output filtering for lower latency/fewer tokens.
- Added `redirector-operations` skill and MCP presets `redirector` + `redirector-relay` (12 MCP presets total, 29 skills total).
- Added `docs/REDIRECTOR.md` and redirector documentation in README/MCP/ARCHITECTURE/BEST_PRACTICES.
- Added redirector tests (direct agent auth/exec/filter/scope/MCP, stdio bridge, reverse tunnel relay).

## 1.1.0

- Added 8 skills: `cve-research-fingerprint`, `end-to-end-pentest`, `exploit-development`, `recon-oneliners`, `web-exploitation`, `post-exploitation`, `c2-operations`, `decoy-honeypot-detection`.
- Added 11 custom tools: `cve_lookup`, `tech_fingerprint`, `subdomain_takeover_check`, `dns_axfr_check`, `jwt_crack`, `ssti_probe`, `xss_reflection_check`, `open_redirect_check`, `secret_scan`, `s3_bucket_check`, `decoy_detect` (total 29).
- Added C2 adapter framework (`c2/`) for SliverC2, AdaptixC2, Cobalt Strike and generic HTTP bridges with CLI, MCP stdio server, audit ledger and config examples.
- Expanded MCP presets to 10: neurosploit, rea, ida-pro-mcp, ghidra-mcp, radare2-mcp, binaryninja-mcp, frida-mcp, burp-mcp, metasploit-mcp and c2-adapters, plus runner profile examples.
- Added ArtexPot/decoy/honeypot detection skill, `decoy_detect` tool, `opsec` env profile, `strip-fingerprints` command and `[arsenal] Decoy/honeypot artifact execution` intercept rule.
- Added platform screenshot (`assets/artex-platform.png`) and expanded documentation (OPSEC-DECOYS, C2, MCP, custom tools, stealth, best practices).

## 1.0.0

- Initial release of ARTEX Arsenal Kit.
- 20 skills covering web/API pentest, internal network, Active Directory, mobile, cloud/infrastructure, reverse engineering, AI red teaming, red team operations, vulnerability playbooks, code audit, container security and stealth/fingerprint control.
- 18 installable custom tools (DNS/WHOIS, nmap, httpx, subfinder, nuclei, ffuf, sqlmap, TLS inspection, HTTP probe, CORS check, GraphQL introspection, JWT decode/alg-none, payload encoding, hash identification, robots/sitemap, wordlist inventory).
- MCP presets (neurosploit, rea) plus runner profile and HTTP MCP examples.
- 5 idempotent intercept/hardening rules with `[arsenal]` prefix.
- Balanced, stealth and lab environment profiles with fingerprint-control audit.
- Cross-platform installer/manager (`scripts/artex_kit.py`, `install.sh`, `install.ps1`) with skill installation, env patching, API sync for custom tools/MCP/rules/visibility, doctor, audit, status, validate and uninstall.
- Unit tests and repository validator.
