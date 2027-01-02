# ARTEX Arsenal Kit

The ARTEX Arsenal Kit is vendored in-tree under [`arsenal/`](../arsenal/). It
upgrades the ARTEX platform at the repository root with authorized-pentest
skills, custom recon/exploitation tools, MCP presets, hardening rules, C2
adapters, a redirector/relay, detection content and a cross-platform installer.

> **Authorized security testing only.** Every skill, tool and rule in the kit is
> for authorized engagements, labs and bug bounty scopes. The kit does not grant
> authorization and does not bypass ARTEX scope, target-gate or approval
> controls. You are responsible for having written permission before testing any
> target.

## What is included

- **53 skills** under `arsenal/skills/` — web/API, Active Directory, mobile,
  cloud, reverse engineering, exploit development, C2, redirector, wireless,
  IoT/firmware, OT/ICS, OSINT, social engineering, CI/CD supply chain, smart
  contracts, DFIR, detection engineering, password/hash cracking, protocol
  fuzzing, threat modeling, advanced web attacks, CVE n-day exploitation and
  monitoring/triage, plus the vendored `api-recon` and `playwright-cli` skills.
- **33 custom tools** under `arsenal/custom-tools/` — safe Python wrappers
  around bundled CLI tools plus pure-stdlib HTTP, TLS, JWT, GraphQL, CORS, CVE
  lookup, tech fingerprint, takeover/AXFR checks, SSTI/XSS/redirect probes,
  secret scan, S3 exposure check, payload encoding, hash identification and a
  decoy/honeypot detector.
- **11 MCP presets** under `arsenal/mcps/` — neurosploit, rea, Ghidra, radare2,
  Frida, Burp, Metasploit, C2 adapters, redirector, redirector-relay and
  HexStrike AI (disabled and localhost-pinned by default).
- **6 idempotent intercept rules** under `arsenal/rules/` — approval/deny
  tripwires for third-party code, package installation, remote shell piping,
  ARTEX key/DSN access and decoy/honeypot artifact execution.
- **5 environment profiles** under `arsenal/presets/env/` — `balanced`,
  `stealth`, `lab`, `opsec` and `autonomous`.
- **C2 adapters** under `arsenal/c2/` — SliverC2, AdaptixC2, Cobalt Strike and
  generic HTTP bridges with CLI, MCP server, audit logging and cleanup ledger.
- **Redirector / tunnel** under `arsenal/redirector/` — direct MCP+HTTP
  execution hop and a C2-style reverse long-poll relay with scope enforcement,
  command allowlist, audit JSONL and server-side output filtering.
- **Detection content and hardening** under `arsenal/contrib/` — Sigma,
  Suricata, MISP and ATT&CK content, Go security source and hardened/cloud
  configs.
- **Cross-platform installer** — `arsenal/scripts/artex_kit.py` (Python 3.9+,
  stdlib only), `arsenal/install.sh`, `arsenal/install.ps1`,
  `arsenal/uninstall.sh` and `arsenal/uninstall.ps1`.

## Layout

```text
<repository root>/                 ARTEX platform (Go server, web UI, rust/, docs/)
└── arsenal/                       ARTEX Arsenal Kit
    ├── skills/<name>/SKILL.md    53 skills + references
    ├── custom-tools/<key>.json   33 custom tool definitions
    ├── mcps/presets.json         MCP presets + examples
    ├── presets/env/*.env         environment profiles
    ├── rules/                    intercept rules
    ├── c2/                       C2 adapters and configs
    ├── redirector/               redirector, relay and MCP bridge
    ├── contrib/                  detection content and hardening
    ├── scripts/artex_kit.py      installer, validator, doctor, sync, render-docs
    ├── scripts/integrate.sh      one-step offline/API integration
    ├── tests/                    kit unit tests
    ├── docs/                     kit guides
    ├── manifest.json             kit inventory and version
    └── README.md                 full kit reference
```

## Quick start

Run from the repository root:

```bash
# Validate the kit's skills, tools, presets, rules, profiles and secret scan.
python3 arsenal/scripts/artex_kit.py validate

# Run the kit's test suite.
python3 -m unittest discover -s arsenal/tests -v

# Validate the kit and the ARTEX checkout at the repository root.
python3 arsenal/scripts/artex_kit.py doctor --artex-dir .

# Install skills and the managed .env block (offline).
python3 arsenal/scripts/artex_kit.py install --artex-dir . --profile balanced
```

The installer auto-discovers the repository root when run from `arsenal/` or
from the root, so `--artex-dir` is optional. `arsenal/scripts/integrate.sh`
(also available as `make -C arsenal integrate` or `make arsenal-integrate`)
performs the same offline wiring and, when `ARTEX_TOKEN` is set, syncs the
API-backed parts in one step.

The root `Makefile` wraps these steps: `make arsenal-validate`, `make
arsenal-test`, `make arsenal-doctor`, `make arsenal-integrate` and `make
arsenal-sync` (needs `ARTEX_TOKEN`). `make help` lists the targets with their
one-line descriptions.

## API sync

Custom tools, MCP presets, intercept rules and skill visibility are applied
through the ARTEX HTTP API. Start the platform, obtain an operator JWT from
`/api/auth/login` or the browser session, then run:

```bash
export ARTEX_URL=http://127.0.0.1:8787
export ARTEX_TOKEN='<operator-jwt>'
python3 arsenal/scripts/artex_kit.py install --artex-dir . --profile balanced
```

Or sync only the API-backed parts after an offline install:

```bash
python3 arsenal/scripts/artex_kit.py install --artex-dir . --no-skills --no-env
```

The API defaults to `http://127.0.0.1:8787`; override it with `ARTEX_URL` or
`--api-url`. State is recorded in `.artex-arsenal-kit.json` at the platform
root; `.env` backups are written next to `.env` as
`.env.arsenal.bak-<timestamp>`; conflicting skills replaced with `--force` are
backed up under `.arsenal-backups/`.

## Profiles

| Profile | Purpose |
| --- | --- |
| `balanced` | Default profile: useful coverage with conservative pacing. |
| `stealth` | Lower-fingerprint baseline, header/UA hygiene and pacing. |
| `lab` | Lab and benchmark settings with fewer production pacing rules. |
| `opsec` | Decoy/honeypot awareness and strict fingerprint removal. |
| `autonomous` | Live unattended end-to-end engagement with gates kept on. |

Apply a profile with `--profile <name>` or `apply-env --profile <name>`. The
`strip-fingerprints` command applies `opsec` and removes `task_user_agents` and
assessment labels from `config.json` with backups.

## Verification

```bash
python3 arsenal/scripts/artex_kit.py validate
python3 arsenal/scripts/artex_kit.py doctor --artex-dir .
python3 -m unittest discover -s arsenal/tests -v
go build ./...
```

The kit's validator checks every skill's frontmatter, every custom tool's JSON
and Python syntax, MCP transports, intercept-rule regexes, env profile syntax,
secret patterns and forbidden organization identifiers.

## Updating

The kit is a normal directory in this repository. Update it by pulling the
repository or replacing `arsenal/` with a newer kit checkout, then re-run
`validate`, `doctor` and `install`. The installer is idempotent: skills already
recorded in the state file are replaced, existing skills not owned by the kit
are skipped unless `--force` is passed, and existing `.env` values are kept
unless `--force-env` is passed.

## Licensing

The combined repository is distributed under **AGPL-3.0-or-later** because the
ARTEX platform is AGPL-3.0. Kit-original files remain available under MIT; see
[`arsenal/LICENSE-ARSENAL-KIT-MIT.txt`](../arsenal/LICENSE-ARSENAL-KIT-MIT.txt).
Third-party attributions are in
[`arsenal/THIRD_PARTY_NOTICES.md`](../arsenal/THIRD_PARTY_NOTICES.md) and
[`arsenal/NOTICE`](../arsenal/NOTICE).

## Further reading

- [`arsenal/README.md`](../arsenal/README.md) — full kit reference, CLI and
  component inventory.
- [`arsenal/docs/INSTALL.md`](../arsenal/docs/INSTALL.md) — installation guide.
- [`arsenal/docs/BEST_PRACTICES.md`](../arsenal/docs/BEST_PRACTICES.md) —
  operational guidance.
- [`arsenal/docs/ARCHITECTURE.md`](../arsenal/docs/ARCHITECTURE.md) — kit
  architecture.
- [`arsenal/docs/MCP.md`](../arsenal/docs/MCP.md) — MCP presets and examples.
- [`arsenal/docs/REDIRECTOR.md`](../arsenal/docs/REDIRECTOR.md) — redirector
  and relay operations.
- [`arsenal/docs/OPSEC-DECOYS.md`](../arsenal/docs/OPSEC-DECOYS.md) — decoy and
  honeypot detection.
