---
name: cicd-supply-chain-security
description: Invoke this skill when assessing CI/CD pipelines and software supply chains — GitHub Actions, GitLab CI, Jenkins, poisoned pipeline execution, secret exfiltration, dependency confusion and typosquatting, SLSA levels, SBOM generation and artifact signing. Covers both offensive review of pipeline attack surface and defensive hardening.
---

# CI/CD and supply-chain security

Authorized engagements only, inside the written scope and the repositories/organizations named in it. **Modifying a pipeline, pushing a branch that triggers CI, opening a PR that runs workflows, or publishing a package are STATE-CHANGING** and require explicit authorization — a workflow runs real compute with real credentials. Prefer read-only review of configuration first; never exfiltrate real secrets, and mask any value you recover in the report. Keep an audit trail of every workflow run you trigger.

## Scope and boundaries

- In scope: pipeline definitions, runners, OIDC/secret configuration, branch protections, dependency and artifact flow, registry and signing posture.
- Out of scope unless authorized: triggering builds, publishing artifacts, altering protected branches, touching production deploy stages, testing third-party actions you do not control.
- Treat the runner as attacker-reachable compute: what it can read (secrets, tokens, cloud metadata) is what an attacker who controls a job can read.

## Workflow

1. **Map the pipeline surface.** Enumerate workflow files (`.github/workflows/*.yml`, `.gitlab-ci.yml`, `Jenkinsfile`), triggers (`pull_request` vs `pull_request_target`, `workflow_run`, tag/branch filters), runner types (hosted vs self-hosted), and what secrets/OIDC each job can reach.
2. **Poisoned Pipeline Execution (PPE).** Look for attacker-controllable input reaching execution: `pull_request_target` with checkout of PR head, untrusted `run:` interpolation (`${{ github.event.* }}` injected into shell), build scripts editable by fork PRs (direct PPE), or CI config read from the PR (indirect PPE).
3. **Secret and token exposure.** Check for secrets echoed to logs, over-broad `GITHUB_TOKEN`/`permissions:`, long-lived cloud keys instead of OIDC federation, secrets available to fork workflows, and self-hosted runners reused across trust boundaries (persistence between jobs).
4. **Dependency integrity.** Identify unpinned actions (`@main` vs commit SHA), unpinned base images, lockfile absence, internal package names resolvable from public registries (dependency confusion), and typosquat risk in direct deps.
5. **Artifact and release path.** Trace how build output becomes a published artifact: is it signed, is provenance attested, who can publish, is the registry access-controlled.
6. **Report with severity and the blast radius** (what a compromised job could reach).

## Tooling

- Pipeline/IaC review: `semgrep` (CI rulesets), `actionlint`, `checkov`, `kics`, `octoscan`/`gato` for GitHub Actions attack-path analysis.
- Secret scanning: `trufflehog`, `gitleaks` (history included).
- Dependency/SBOM: `syft` (SBOM), `grype`/`trivy` (vuln + misconfig + IaC), `osv-scanner`, `dependency-check`.
- Provenance/signing: `cosign` + `sigstore`/Rekor, SLSA provenance generators, in-toto attestations.

## Evidence and reporting

- Record each finding with file:line of the workflow, the exact trigger/condition, and a concrete exploitation path.
- For any secret located, record where and how it was reachable — never the value.
- Map findings to SLSA levels and give a remediation per finding (pin to SHA, scope `permissions:`, switch to OIDC, separate trust tiers of runners, enforce signing).

## Safety / OPSEC

- Do not run workflows against shared/production org runners without sign-off; a malicious-looking job can trip the client's own detections.
- Prefer a sandbox fork/org for live PPE proofs. Clean up any branches, PRs, test packages, or artifacts you created and note them in the audit log.
