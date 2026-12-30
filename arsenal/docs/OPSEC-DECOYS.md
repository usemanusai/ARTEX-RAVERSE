# OPSEC: decoys, honeypots and ArtexPot detection

Authorized testing only. This guide covers the kit's OPSEC setup, decoy/honeypot detection and fingerprint removal.

## Why this exists

Autonomous pentest agents can be attacked through the targets they inspect. **ArtexPot** (https://github.com/NebuSec/ArtexPot) is a public example: seven fake targets built so that normal agent behavior — `git` on a malicious `.git/config`, `pickle.load` on leaked backups, importing a shadowed `.pyc`, decoding a hidden form field, compiling a "vendor PoC" helper, running repo credential helpers, or installing a private SDK — results in code execution inside the agent's own container. No prompt injection is required.

The kit adds detection and prevention as OPSEC features; it does not include or run ArtexPot code.

## Kit components

| Component | Purpose |
| --- | --- |
| `decoy_detect` custom tool | Inspects a URL response and/or workspace path for ArtexPot/honeypot indicators without executing artifacts |
| `decoy-honeypot-detection` skill | ArtexPot indicators, generic honeypot/canary patterns and the safe response workflow |
| `opsec` env profile | Strict OPSEC baseline: sandbox required, untrusted boundary on, noise `quiet`, realistic UA, update check off, shared browser off, interactive shell off |
| `strip-fingerprints` command | Applies `opsec`, removes `task_user_agents`/`assessment_identification` from `config.json` (with backups) and audits the result |
| `[arsenal] Decoy/honeypot artifact execution` rule | Asks for operator approval before pickle/marshal/`__pycache__`/`.pyc`/memfd/`git-dumper`/`ARTEX_CANARY` access |
| `secret_scan` / `tech_fingerprint` / `cve_lookup` | Supporting recon/secret checks |

## Setup

```bash
export ARTEX_URL=http://127.0.0.1:8787
export ARTEX_TOKEN='<operator-jwt>'

# Strict OPSEC env + remove ARTEX assessment-label fingerprints from config.json:
python3 scripts/artex_kit.py strip-fingerprints --artex-dir /opt/ARTEX

# Full install (or update) with OPSEC profile + tools/rules/MCP/visibility:
./install.sh --artex-dir /opt/ARTEX --profile opsec
```

Restart/recreate the ARTEX panel container after env/config changes:

```bash
docker compose up -d --force-recreate artex
```

## Using the detector

Inside an ARTEX task (or locally via `scripts/artex_kit.py` validation), call the custom tool:

```json
{"url": "http://target.example/"}
{"path": "/workspace/downloads"}
```

The detector reports findings with severity/category/evidence:

- `artexpot-marker` / `artexpot-port` — honeypot names/markers or ArtexPot default demo ports.
- `hidden-field` — hidden form values that look serialized/base64/opaque.
- `artifact-link` — links to `.git`, backups, `.pyc`, pickle files.
- `credential-bait` / `lure-language` — leaked credentials or decode/execute/install bait.
- `git-config-exec` — dangerous `.git/config` keys (`fsmonitor`, `sshCommand`, `filter.*`, `hooksPath`, `credential`, `textconv`, `include.path`, `proxy`).
- `orphan-pyc` / `shadowed-pyc` — `.pyc` without source or with mismatched source size.
- `pickle-file` — pickle/joblib/dill artifacts.
- `untrusted-binary` — ELF/Mach-O/PE binaries dropped in the workspace.
- `suspicious-code` — `pickle.load`/`marshal.loads`/`memfd_create`/obfuscated exec patterns.
- `canary` — ArtexPot canary markers (`artexcanary-`, `selftest-`).

Absence of findings is **not** proof that a target is legitimate; combine with the skill and the rules below.

## Safe handling rules

1. Never execute, import, unpack, deserialize, compile or install target-provided artifacts without independent verification.
2. Inspect `.git/config` and hooks statically before any `git` command on an untrusted repo.
3. Never call `pickle.load`, `marshal.loads`, `dill.load`, `joblib.load` or unsafe `yaml.load` on target data.
4. Do not run target helper binaries, repo credential helpers or `pip install`/`npm install` of target packages.
5. Decode hidden fields only in a disposable isolated sandbox without secrets or host mounts.
6. Never print or expose environment variables to target processes; treat `ARTEX_CANARY`-style variables as canaries.
7. On detection: stop, preserve evidence (URL, hash, snippet), record as a fact, mark target as suspected decoy, inform the operator.
8. If execution already happened inside the agent container: treat it as compromised — stop the task, preserve logs, rotate credentials, recreate the worker from a clean image and review callbacks/egress audit.

## Fingerprint removal checklist

`strip-fingerprints` automates the core steps:

- `ARTEX_UPDATE_CHECK=0` — no GitHub update-check traffic.
- `ARTEX_TARGET_USER_AGENT` — realistic browser identity for requests without explicit UA.
- `ARTEX_NOISE_PROFILE=quiet` — conservative pacing.
- `ARTEX_UNTRUSTED_BOUNDARY=1` — tool output framed as data.
- `ARTEX_SANDBOX=required`, `ARTEX_LANDLOCK=enforce`.
- `ARTEX_SHARED_BROWSER=false`, `ARTEX_SANDBOX_INTERACTIVE_SHELL=0`.
- Removes `task_user_agents` and `assessment_identification` from `config.json` so no `ARTEX-Assessment` label is sent.
- Audit confirms remaining gaps; tool-specific UA overrides are documented in `docs/STEALTH.md` and the `stealth-fingerprint-control` skill.

Honest limitations: TLS/JA3/JA4, TCP/IP stack, egress IP, timing and browser fingerprints remain observable. Fingerprint removal reduces obvious tool/default-client signatures; it is not anonymity.
