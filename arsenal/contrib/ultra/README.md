# contrib/ultra — components vendored from ARTEX-Ultra

This directory vendors selected components from **ARTEX-Ultra**
(https://github.com/markmini1234/ARTEX-Ultra), a parallel ARTEX fork, at commit
`54b867dec6a7caae56a148cc06a20d9daf7ad347`.

ARTEX-Ultra is licensed **AGPL-3.0-or-later** — the same license as this combined
repository (see `../../LICENSE`). Attribution is recorded in
`../../THIRD_PARTY_NOTICES.md`. These files are redistributed unmodified except
where noted below.

Everything here is for **authorized security testing only**.

## What is here

### `detections/` — detection engineering content
Blue-team / purple-team detection content, ready to load into the matching tools:

- `sigma/` — Sigma rules (with a `correlation/` set) covering ARTEX/agent
  tradecraft (recording-proxy CA, self-update egress, destructive-command
  hunting, enrich user-agent, guard audit framing).
- `suricata/` — `artex.rules` Suricata signatures.
- `indicators/` — IOC feeds as MISP JSON (`artex_indicators.misp.json`) and CSV.
- `attack/` — MITRE ATT&CK mapping.
- `tests/` — the upstream self-test harness (Sigma lint/match, Suricata, MISP,
  ATT&CK coverage, harness-sync checks). These are reference scripts; run them
  against the detection content, not as part of the kit's own test suite.

Pairs with the kit's `detection-engineering` skill.

### `security/` — ARTEX core Go packages (portable source)
Go packages (`sandbox`, `policy`, `secretbox`, `audit`, `lab`, `intel`) that
harden the ARTEX agent core: sandboxed execution, policy/WAF/taint/honeypot
assessment, encrypted secret storage, tamper-evident audit logging, a lab-gating
guard, and threat-intel parsing (Sigma/Suricata/MISP/STIX).

**These are not built by this kit.** They are ARTEX *core* code: the module path
is `github.com/Autumn-27/artex` and they depend on `github.com/Autumn-27/norma`
and `gopkg.in/yaml.v3`. The import paths are kept intact so the tree drops
straight into an ARTEX checkout:

```bash
# from an ARTEX (Autumn-27/norma-based) checkout root
cp -r /path/to/artex-arsenal-kit/contrib/ultra/security ./security
go build ./security/...
go test ./security/...
```

Source has been syntax-checked here with `gofmt -e`; a full build requires the
ARTEX/norma module graph and Go 1.26+, so it is left to the integrating build.

### Hardened / cloud deployment configs
- `docker-compose.hardened.yml` — hardened Compose stack (dropped capabilities,
  read-only rootfs, tighter resource/pid limits, no-new-privileges, etc.).
- `build-cloud.sh`, `start-cloud.sh` — cloud build/run helpers.

Review and adapt paths, image tags and secrets to your own deployment before
use; they reference ARTEX-Ultra's own service layout.
