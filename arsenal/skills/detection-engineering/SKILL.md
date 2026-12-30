---
name: detection-engineering
description: Invoke this skill to author, map and validate detections for offensive activity — Sigma, Suricata and YARA rules mapped to MITRE ATT&CK, with test harnesses, false-positive tuning and telemetry-source analysis. Use it on the blue/purple-team side to turn an engagement's techniques (or ARTEX's own run activity) into tested, deployable detection content.
---

# Detection engineering (purple team)

A defensive authoring skill. It is safe/non-intrusive — you write and test detection rules against sample telemetry and lab data, not against production. Pair it with red-team output (or ARTEX's own run logs and the bundled `artex/` detections) so each offensive technique gets a tested detection. Keep rules versioned, reviewed and validated before anyone deploys them to a live SIEM/IDS.

## Scope and boundaries

- **Author and validate, don't deploy blindly.** This skill produces rules and evidence they work; production deployment and tuning thresholds are a client decision with change control.
- **Test data only.** Validate against lab captures, attack-range telemetry or sanitized samples — never author rules by running live attacks on production.
- **Map everything to ATT&CK.** Every rule names the technique(s) it detects and the telemetry it needs, so coverage gaps are visible.

## Workflow

1. **Inventory telemetry.** Confirm what log/event sources exist (EDR process events, Sysmon, auth logs, DNS, proxy, netflow, cloud audit) and their fields; a detection is only as good as its source.
2. **Pick techniques.** Take the techniques exercised in the engagement (or ARTEX run activity) and prioritize by impact and by current coverage gap.
3. **Author the rule.** Write portable logic in Sigma (host/log), Suricata (network), or YARA (file/memory) as the data source dictates. Encode the behavioral invariant, not a brittle string, and tag `attack.tXXXX`.
4. **Define true/false positives.** Document expected benign triggers and encode exclusions; estimate noise against the inventory.
5. **Test against known-good and known-bad.** Run the rule over benign baseline telemetry (false-positive check) and over an attack sample that performs the technique (true-positive check). Record both results.
6. **Tune.** Adjust conditions/thresholds to reach an acceptable precision; prefer correlation rules for low-signal techniques.
7. **Package and map.** Emit the rule with metadata (author, date, ATT&CK mapping, data source, FP notes, test evidence) and update an ATT&CK coverage matrix/navigator layer.
8. **Hand off.** Provide rules plus a deployment note (SIEM/IDS backend, index/fields required, suggested severity). Re-test on telemetry-schema changes.

## Tooling

- Rule formats/compilers: Sigma + `sigma-cli`/`pySigma` (convert to Splunk/Elastic/Sentinel/etc.), Suricata (+ `suricata -T` test mode), YARA (+ `yara`/`yara-x`).
- Telemetry/lab: Sysmon + config, an attack range (e.g. DetectionLab-style), Atomic Red Team and Caldera to generate known-bad behavior safely.
- Mapping/coverage: MITRE ATT&CK Navigator, correlation backends.
- Complements the bundled `artex/` detections and ARTEX-Ultra's `detections/` (Sigma/Suricata/MISP/ATT&CK layer) — reuse their format and test harness where present.

## Evidence and reporting

- Each rule ships with: ATT&CK mapping, required data source/fields, false-positive notes, and test evidence (benign run = no alert, attack run = alert).
- Deliverables: the rule set, an ATT&CK coverage layer (before/after), and a deployment/tuning guide per backend.
- Track rule versions and the telemetry schema they assume.

## Safety / OPSEC

- Generate known-bad behavior only in an isolated lab/attack range, never on production, and under its own authorization if real tooling is used.
- Review rules for data-leakage in examples (no real hostnames/users/secrets in rule samples).
- Treat detection logic as sensitive-but-shareable; coordinate disclosure of coverage gaps with the defenders, not publicly.
