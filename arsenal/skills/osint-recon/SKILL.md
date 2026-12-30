---
name: osint-recon
description: Invoke this skill for passive open-source intelligence on an authorized target — people, organizations, domains, certificates, infrastructure, code, cloud assets and credential leaks — without touching target systems. Use it in the pre-engagement and recon phases to build an attack-surface and identity picture from public sources only, and to decide what later warrants active testing.
---

# OSINT reconnaissance (passive)

Authorized engagements only, inside the written scope. This skill is **strictly passive**: you query third-party and public sources, never the target's own systems. Anything that sends a packet to in-scope target infrastructure (DNS brute force against their resolvers, port scans, login probes) belongs to active recon, not here. Record every source and timestamp for deconfliction and client reporting, and handle any personal data under the engagement's data-handling and privacy terms.

## Scope and boundaries

- **Passive only.** Allowed: public search, cached pages, passive DNS, certificate-transparency logs, WHOIS/RDAP, public code and package registries, breach-index metadata, public social and job posts. Not allowed here: active DNS resolution against the target's nameservers, crawling the target's own site at volume, credential validation, or contacting people.
- **In-scope identities and assets only.** Confirm which domains, brands, subsidiaries, IP ranges (ASN/CIDR) and named individuals are in scope. Do not pivot into unrelated organizations or third parties even when public data links them.
- **Privacy.** Collect the minimum personal data the objective needs. Never download, store or redistribute full breach corpora; record only that an identity appears in a named dataset, not the plaintext secret.
- **Deconfliction.** Log start/stop times, the sources touched and the operator, so the client can distinguish your activity from a real adversary.

## Workflow

1. **Seed and scope.** Capture the authorized domains, brands, ASNs and people. Build a target dossier skeleton (org, infra, identity, exposure).
2. **Organization footprint.** Map subsidiaries, acquisitions, brands, office locations and key staff from public filings, the company site (cached), and job posts (which leak tech stack and internal tooling).
3. **Domain and infrastructure graph.** Enumerate domains and subdomains from certificate transparency and passive DNS; resolve historical records passively; map ASNs/CIDRs and hosting/CDN/cloud providers; note mail (SPF/DMARC/MX) and exposed service fingerprints from public scan datasets.
4. **Code and secret exposure.** Search public repos, gists, package registries, CI logs and paste sites for the org's domains, internal hostnames, API keys and tokens. Flag — do not use — any live-looking secret.
5. **Credential and breach exposure.** Check breach-index metadata for in-scope email domains; record affected accounts and dataset names for a password-spray risk picture, never the plaintext.
6. **People and social.** Build an org chart and role/email-format model (e.g. `first.last@`) from public profiles and posts, for later phishing-surface and authentication analysis — subject to the engagement's rules of engagement.
7. **Synthesize and hand off.** Produce the attack-surface map and an ranked list of what merits active testing.

## Tooling

- Subdomains / passive DNS / certs: `amass` (passive mode), `subfinder`, `crt.sh`, `dnsx` (for parsing public data, not active brute force in this phase).
- Infra and scan data: Shodan, Censys, FOFA, `asnmap`, RDAP/WHOIS.
- Code/secret exposure: `trufflehog` (against public repos), `gitleaks`, GitHub/GitLab code search, `gau`/`waybackurls` for historical URLs.
- People/org: public professional networks, `theHarvester`, job boards, corporate registries.
- Breach metadata: HIBP-style index lookups (metadata only).

## Evidence and reporting

- Keep a source log: each finding with its public URL/dataset, retrieval timestamp and operator.
- Deliverables: attack-surface map (domains, IPs, services, cloud, mail posture), identity/email-format model, exposed-secret and breach-exposure summary (redacted), and a prioritized active-testing target list.
- Mark confidence and freshness; passive data can be stale.

## Safety / OPSEC

- Query through sources, not the target; avoid any lookup that resolves or connects to the target's own infrastructure.
- Use neutral attribution; do not reveal the client in third-party queries.
- Store collected data in the engagement's approved, access-controlled location; delete per the data-retention terms at close.
- Treat any discovered live secret as a reportable finding, not a credential to use, unless exploitation is explicitly authorized in a later phase.
