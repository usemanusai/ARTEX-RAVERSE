# Stealth and fingerprint control

The kit's `stealth` profile reduces obvious tool/default-client fingerprints in ARTEX. It does not provide anonymity, and it never bypasses scope, authorization, target-gate or egress controls.

## Fingerprint-removal setup

```bash
python3 scripts/artex_kit.py strip-fingerprints --artex-dir /opt/ARTEX
```

This applies the strict `opsec` profile (`ARTEX_NOISE_PROFILE=quiet`, sandbox required, untrusted boundary on, realistic UA, update check off, shared browser off, interactive shell off), backs up and removes `task_user_agents`/`assessment_identification` from `config.json` (no `ARTEX-Assessment` label on the wire), runs the audit and reminds you to recreate the container. Re-run `artex_kit.py audit` to verify.

## What the installer changes

`artex_kit.py apply-env --profile stealth` adds or keeps these keys in `<artex>/.env`:

```dotenv
ARTEX_SANDBOX=required
ARTEX_LANDLOCK=enforce
ARTEX_UNTRUSTED_BOUNDARY=1
ARTEX_NOISE_PROFILE=balanced
ARTEX_TARGET_USER_AGENT=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36
ARTEX_UPDATE_CHECK=0
ARTEX_SHARED_BROWSER=false
ARTEX_DNSLOG_POLL_INTERVAL=15s
ARTEX_ANTIPOLL_REPEAT=3
ARTEX_FAILLOOP_REPEAT=3
```

Why each matters:

- `ARTEX_TARGET_USER_AGENT` gives target requests that have no explicit User-Agent a realistic browser identity.
- `ARTEX_NOISE_PROFILE=balanced` adds per-host pacing, jitter and 429/503 backoff.
- `ARTEX_UPDATE_CHECK=0` prevents ARTEX from contacting GitHub for update checks.
- `ARTEX_SHARED_BROWSER=false` avoids launching an operator-visible browser session when not needed.
- `ARTEX_UNTRUSTED_BOUNDARY=1` frames tool output as data, reducing prompt-injection success from target content.
- `ARTEX_SANDBOX=required` and `ARTEX_LANDLOCK=enforce` keep agent commands isolated.

## OPSEC profile

`presets/env/opsec.env` is the strict profile for decoy/honeypot-aware engagements: `ARTEX_SANDBOX=required`, `ARTEX_LANDLOCK=enforce`, `ARTEX_UNTRUSTED_BOUNDARY=1`, `ARTEX_NOISE_PROFILE=quiet`, realistic `ARTEX_TARGET_USER_AGENT`, `ARTEX_UPDATE_CHECK=0`, `ARTEX_SHARED_BROWSER=false`, `ARTEX_SANDBOX_INTERACTIVE_SHELL=0`, DNSLog polling 15s and anti-poll/fail-loop guards. Pair it with `decoy-honeypot-detection` and `docs/OPSEC-DECOYS.md`.

## Remove ARTEX-specific wire markers

- Do **not** configure `task_user_agents` or `assessment_identification` in `config.json` unless the program explicitly requires an assessment label. Those labels put `ARTEX-Assessment/1.0 ...` in the User-Agent on listed origins.
- Keep engagement names, ticket IDs, organization names and personal identifiers out of headers, payloads, file names and User-Agents.
- Review exported HARs, task archives and screenshots before sharing; they can contain identifying hostnames, cookies and timestamps.

`artex_kit.py audit` flags `task_user_agents`/assessment labels, update checks, empty target UA, noise off and other gaps.

## Tool-specific overrides

| Tool | Default signature | Recommended override |
| --- | --- | --- |
| curl | `curl/<version>` | `-A "<realistic UA>"` or `-H "User-Agent: ..."` |
| httpx | projectdiscovery UA | `-H "User-Agent: <ua>"` (kit `httpx_probe` does it) |
| nuclei | nuclei UA | `-H "User-Agent: <ua>" -duc` (kit `nuclei_scan` does it) |
| ffuf | default UA | `-H "User-Agent: <ua>"`, `-rate` limit (kit `ffuf_fuzz` does it) |
| sqlmap | sqlmap UA | `--user-agent "<ua>"` (kit `sqlmap_test` does it) |
| bbot | bbot UA | configure a custom UA; prefer passive mode when scanners are banned |
| browser | `HeadlessChrome` marker | use shared browser with consistent locale/timezone/viewport |

The kit custom tools (`http_probe`, `httpx_probe`, `nuclei_scan`, `ffuf_fuzz`, `sqlmap_test`, `cors_check`, `graphql_introspect`, `robots_sitemap`, `tls_inspect`) default to the realistic Chrome User-Agent and accept a `user_agent` parameter for consistency with the emulated client.

## Pacing and network path

- Prefer `quiet` or `balanced` noise profile; add delay/jitter for noisy scanners.
- Keep request concurrency low; avoid bursty fuzzing that triggers WAF signatures.
- Route authorized traffic through the configured recording/egress proxy and honor task DNS/scope.
- Rotate egress only within authorized infrastructure; never route around a platform denial.

## Honest limitations

- TLS handshake (JA3/JA4), TCP/IP stack behavior, egress IP, timing patterns and browser fingerprints remain observable.
- HTTP header order and protocol details can still differ from a real browser.
- The kit reduces obvious default signatures; it does not make traffic anonymous or hide authorization metadata at the network layer.
- Report residual fingerprints and detection opportunities in findings; do not claim invisibility.

## Verification

1. Send requests to an authorized local receiver (or a lab target) and inspect exact headers: `User-Agent`, `Accept`, `Accept-Language`, `Referer`, cookies and custom headers.
2. Confirm there is no `ARTEX-Assessment` label and no scanner-specific header or version banner.
3. Run `python3 scripts/artex_kit.py audit --artex-dir /opt/ARTEX` and confirm no warnings.
