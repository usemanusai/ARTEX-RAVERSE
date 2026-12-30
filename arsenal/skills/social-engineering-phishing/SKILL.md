---
name: social-engineering-phishing
description: Invoke this skill for authorized social-engineering engagements — phishing, vishing, smishing and physical/pretext pretexting — covering infrastructure, pretext design, approval gating, controlled sending, metrics capture and the awareness debrief. Use it only when a signed rules-of-engagement document authorizes human-targeting, and treat every send as a state-changing action requiring explicit sign-off.
---

# Social engineering and phishing

Authorized engagements only, and only when a signed rules-of-engagement (RoE) document explicitly permits human targeting. Sending a phish, placing a vishing call, or deploying a pretext is **STATE-CHANGING and affects real people** — each campaign requires named client approval, an agreed target list, and a start/stop window. Cause no real harm: never collect real credentials you keep, never damage systems, never coerce, and debrief participants afterward. Keep a full audit trail of every message, call and captured interaction.

## Scope and boundaries

- **Written authorization is mandatory.** The RoE must name who may be targeted, allowed channels (email/SMS/voice/in-person), prohibited pretexts, the sending window, and an escalation contact.
- **No real harm.** Credential-capture pages log only that a submission occurred (and optionally username) — never store real passwords; redirect to an awareness page. No malware that persists or damages. No targeting of individuals excluded by the RoE (e.g. named at-risk staff).
- **Pretext limits.** Forbidden by default unless explicitly approved: impersonating real named individuals, government/law-enforcement, medical or emergency themes, or anything exploiting personal crises. Prefer organizational/process pretexts.
- **Stop conditions.** Honor an immediate stop from the client contact; stand down if a target shows distress or if a message escapes the target list.

## Workflow

1. **Authorize and design the RoE.** Lock channels, target list, pretext themes, success metrics, window and emergency contact. Get written sign-off per campaign.
2. **Build infrastructure.** Register/categorize sending domains, warm them, configure SPF/DKIM/DMARC to match the pretext, provision TLS, and stand up a tracked landing page that ends in an awareness message. Keep infra isolated from production red-team C2.
3. **Craft the pretext.** Write the lure and landing flow to the approved theme; keep difficulty calibrated to the objective (awareness vs. access). Peer-review for harm and scope before any send.
4. **Pilot.** Send to a tiny internal approval group first; verify tracking, deliverability and the awareness redirect work end to end.
5. **Launch within the window.** Send in controlled batches; monitor deliverability and target reactions; be ready to stop instantly.
6. **Capture metrics.** Record sent/delivered/opened/clicked/submitted and reporting rate — as aggregate behavior, not retained secrets.
7. **Debrief.** Provide just-in-time awareness on interaction, then a program-level debrief; never name-and-shame individuals.

## Tooling

- Campaign platforms: GoPhish, Evilginx (only where credential-flow realism is explicitly authorized and secrets are not retained), King Phisher.
- Email auth/deliverability: SPF/DKIM/DMARC tooling, domain-reputation and categorization services.
- Vishing/smishing: approved VoIP/SMS gateways with caller-ID set per RoE.
- Pretext OSINT: pair with the `osint-recon` skill for email-format and org-chart modeling (passive only).

## Evidence and reporting

- Audit log: every message/call template, recipient, timestamp and outcome.
- Metrics: click/submit/report rates and time-to-report, by group not by named person where possible.
- Deliverables: executive summary, per-campaign metrics, the pretexts used, detection/response observations, and prioritized awareness and control recommendations (reporting button, DMARC enforcement, MFA).

## Safety / OPSEC

- Isolate phishing infra from production C2; use dedicated domains/certs and tear them down at close.
- Never retain real credentials or sensitive personal data; the landing page records interaction, not secrets.
- Coordinate with the client's SOC per the RoE (blind vs. announced) and provide IOCs for deconfliction.
- Secure the target list and results under the engagement's data-handling terms and delete on completion.
