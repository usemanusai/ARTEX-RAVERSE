---
name: threat-modeling
description: Invoke this skill to build a structured threat model of a system from its design — data-flow diagrams and trust boundaries, STRIDE and attack-tree analysis, abuse cases, and prioritized mitigations mapped to findings. Use it in design review, before a pentest to focus effort, or to turn a feature spec into a ranked list of what to test and what to fix.
---

# Threat modeling

A design-analysis skill, not an active-testing one — it reasons about a system from documents and architecture, so it is non-intrusive. Use the client's own design docs, diagrams and interviews; do not touch production systems from this skill. Keep the model versioned alongside the design so it stays current as the system changes.

## Scope and boundaries

- **Input is design, not live systems.** Work from architecture docs, data-flow diagrams, API specs, infra-as-code and interviews. If something is unknown, record an assumption rather than probing the live system.
- **Model the system that's in scope.** Set an explicit boundary (a service, a feature, a trust zone); note external dependencies as trust boundaries, not as targets.
- **Output is advisory.** The model prioritizes risk and feeds the test plan and the fix backlog; it does not itself exploit anything.

## Workflow

1. **Set objectives and scope.** What are we protecting (assets, data classifications), against whom (threat actors and their capability), and what's the boundary of this model?
2. **Diagram the system.** Build a data-flow diagram: external entities, processes, data stores, data flows, and the **trust boundaries** they cross. Note authn/authz at each boundary.
3. **Enumerate threats with STRIDE.** For each element/flow, walk Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege. Capture concrete, system-specific threats, not generic ones.
4. **Develop attack trees / abuse cases.** For the highest-value assets, build attack trees (goal → sub-goals → leaf techniques) and write abuse cases ("as an attacker I can … because …"). Map leaves to MITRE ATT&CK techniques where applicable.
5. **Rate and prioritize.** Score each threat by impact × likelihood (or DREAD/OWASP Risk Rating); rank. Tie each to the trust boundary and control that should stop it.
6. **Define mitigations.** For each prioritized threat, specify the control (authn, input validation, encryption, rate limiting, least privilege, logging) and who owns it. Distinguish existing vs. missing controls.
7. **Feed downstream.** Emit (a) a test plan for the pentest/active phase focused on the top threats, and (b) a mitigation backlog for engineering. Re-run on design changes.

## Tooling

- Diagramming/modeling: OWASP Threat Dragon, Microsoft Threat Modeling Tool, `pytm` (threat-model-as-code), Mermaid/PlantUML for DFDs.
- Knowledge bases: MITRE ATT&CK, CAPEC, OWASP ASVS/Top 10, cloud provider security pillars.
- Risk scoring: OWASP Risk Rating, CVSS (for concrete vulns), DREAD (lightweight).

## Evidence and reporting

- Deliverables: the data-flow diagram(s) with trust boundaries, the STRIDE threat table, attack trees for key assets, a prioritized risk register, and a mitigation backlog mapped to owners.
- Record assumptions and open questions explicitly so reviewers can close them.
- Keep the model in version control next to the design; note the design version it reflects.

## Safety / OPSEC

- Treat design docs and diagrams as sensitive; store under the engagement's access controls.
- This skill makes no changes to systems — if a threat needs validation, hand it to an active-testing skill under its own authorization.
- Keep the model honest about residual risk: list accepted risks and their sign-off, not just mitigated ones.
