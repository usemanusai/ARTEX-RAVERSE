# Skills

ARTEX loads skills from `<artex>/skills/` using the agentskills.io format: one directory per skill with a `SKILL.md` containing YAML frontmatter (`name`, `description`, optional `license`/`compatibility`/`mcps`) followed by Markdown instructions.

## Kit skills

The kit installs 53 skills, including large reference libraries. The full list, generated from
`manifest.json` and each skill's `SKILL.md` description:

<!-- catalog:skills:start -->
| Skill | What it does |
| :--- | :--- |
| `ad-acl-delegation-abuse` | Escalate inside the domain with the rights you already hold — abusable ACLs (GenericAll, GenericWrite, WriteDacl, WriteOwner, AddMember, ForceChangePassword, AllExtendedRights), shadow credentials, unconstrained/constrained/resource-based Kerberos delegation with S4U2Self and S4U2Proxy, GPO abuse, LAPS and gMSA password reads, DACL abuse on OUs and the domain head, and SCCM/Exchange privilege paths. Use after BloodHound shows an edge from an identity you control. |
| `ad-adcs-escalation` | Find and abuse Active Directory Certificate Services — ESC1 through ESC16 (enrollee-supplied SAN, Any Purpose/subCA EKU, enrollment-agent, vulnerable template or CA ACLs, EDITF_ATTRIBUTESUBJECTALTNAME2, web enrollment relay ESC8, NTLM relay to ICPR ESC11, shell-on-CA ESC12, issuance-policy ESC13, weak key mapping ESC14/16, schannel ESC15), plus certificate theft and persistence. Use whenever a CA exists in the domain or certipy reports a vulnerable template. |
| `ad-coercion-relay` | Force a Windows machine to authenticate to you and relay that authentication — PetitPotam/MS-EFSR, PrinterBug/MS-RPRN, DFSCoerce/MS-DFSNM, ShadowCoerce, WebDAV coercion, and ntlmrelayx to SMB, LDAP/LDAPS (RBCD and shadow credentials), ADCS HTTP enrollment (ESC8), and MSSQL. Use when SMB signing or LDAP channel binding is not enforced, or when a machine account's authentication is needed to escalate. |
| `ad-credential-access` | Obtain the first (or next) set of domain credentials — password spraying within the lockout policy, AS-REP roasting, Kerberoasting (standard and targeted), LLMNR/NBT-NS/mDNS/WPAD poisoning, pre-created computer accounts, SYSVOL/GPP and share-hosted secrets, credential reuse across hosts, and offline cracking strategy. Use whenever the engagement needs a credential it does not yet have, or a new password/hash must be recovered to move forward. |
| `ad-engagement-contract` | Read FIRST on any Active Directory / Windows domain engagement. Defines the authorization boundary, the lockout and state-change rules, the evidence contract (what counts as proof), and the NeuroSploit Finding JSON shape with the artifact tags that drive attack-path chaining. Use whenever a task involves a domain, a DC, a Windows host, Kerberos, NTLM, LDAP, SMB, ADCS, or Entra hybrid identity. |
| `ad-recon-enum` | Enumerate an Active Directory domain from zero, from an unauthenticated foothold or with valid credentials — DC and domain discovery, null/guest/anonymous LDAP and SMB, RID cycling, user/group/computer/GPO/OU/trust enumeration, password and Kerberos policy, ADIDNS, SCCM/Exchange/MSSQL discovery, and BloodHound collection. Use at the start of any domain test and whenever a new identity is obtained and the view of the domain must be rebuilt. |
| `ai-redteam` | Invoke this skill for authorized AI/LLM red teaming: direct and indirect prompt injection, jailbreaks, system-prompt and data leakage, RAG poisoning, tool/function-calling abuse, MCP and plugin supply chain, unsafe output handling and excessive agency. Includes OWASP LLM Top 10 reference playbooks in references/. |
| `api-recon` | Invoke this skill for authorized front-end API/attack-surface reconnaissance of a web app: enumerate backend API paths, methods, parameters and response shapes, plus front-end routes and UI trigger points, using the bundled spider/harvest/route-map scripts. Discovery and mapping only, not exploitation. |
| `bugbounty-hunter` | Invoke this skill when hunting an authorized bug bounty or responsible-disclosure program: scope discipline, high-impact triage, zero false positives, clear root cause, practical reproducible PoC, realistic business impact and report-ready findings. Includes report-quality brief in references/. |
| `c2-operations` | Invoke this skill for authorized command-and-control operations with Sliver, Adaptix, Cobalt Strike or other C2 frameworks: architecture and redirectors, listeners and profiles, implant generation, session/task management, OPSEC and detection, ARTEX adapter/MCP usage, audit logging and cleanup. |
| `cicd-supply-chain-security` | Invoke this skill when assessing CI/CD pipelines and software supply chains — GitHub Actions, GitLab CI, Jenkins, poisoned pipeline execution, secret exfiltration, dependency confusion and typosquatting, SLSA levels, SBOM generation and artifact signing. Covers both offensive review of pipeline attack surface and defensive hardening. |
| `cloud-and-infra-security` | Invoke this skill for authorized cloud, Linux, Windows and enterprise infrastructure testing: AWS, Azure, GCP identity and storage exposure, IAM privilege escalation, EOL services/frameworks, Linux/Windows privilege escalation, host and service enumeration. Reference playbooks live in references/. |
| `code-audit-playbooks` | Invoke this skill for authorized white-box source code audits: source-to-sink taint review, authentication/authorization flaws, injection, deserialization, SSRF, secrets, crypto, race conditions, prototype pollution and language/framework-specific sink playbooks. Reference notes live in references/. |
| `container-security-playbooks` | Invoke this skill for authorized container and image security review: image vulnerability scanning, SBOM generation, secret scanning in layers, misconfiguration checks and container escape assessment. Reference playbooks live in references/. |
| `cve-monitoring-triage` | Invoke this skill to monitor, triage and prioritize newly disclosed CVEs against an inventory — ingest from NVD, GitHub Security Advisories and vendor feeds, match to assets via SBOM/version inventory, score with CVSS, EPSS and the CISA KEV catalog, assess reachability, and produce a ranked, SLA-driven remediation list. Defensive and management-oriented, not exploitation. |
| `cve-nday-exploitation` | Invoke this skill to exploit known (n-day / 1-day) CVEs against an authorized target — map the identified product and version to candidate CVEs, locate and vet public PoCs and exploit modules, assess preconditions and exploitability, validate safely in a lab first, then confirm on target with least-impact proof and chain to impact. Not for original vulnerability research or 0-day development. |
| `cve-research-fingerprint` | Invoke this skill to research CVEs from technology fingerprints for authorized testing: collect headers/HTML/JS/version evidence, map product+version to CPE, search NVD/MITRE/KEV/EPSS/vendor advisories/Exploit-DB/GitHub, assess reachability and exploitability, and validate with a safe PoC before reporting. |
| `decoy-honeypot-detection` | Invoke this skill for OPSEC before and during authorized testing: detect decoys, honeypots, canaries and agent-trapping targets (including ArtexPot-style traps that make the agent execute code in its own container), triage suspicious artifacts safely and respond without running untrusted code. |
| `detection-engineering` | Invoke this skill to author, map and validate detections for offensive activity — Sigma, Suricata and YARA rules mapped to MITRE ATT&CK, with test harnesses, false-positive tuning and telemetry-source analysis. Use it on the blue/purple-team side to turn an engagement's techniques (or ARTEX's own run activity) into tested, deployable detection content. |
| `dfir-forensics` | Invoke this skill for digital forensics and incident response — evidence acquisition (disk and memory), triage, timeline reconstruction, artifact and log analysis, and chain-of-custody. Covers host, memory and log forensics with integrity preservation front and center. |
| `end-to-end-pentest` | Invoke this skill to plan and execute a complete authorized penetration test end to end across web apps, APIs/SPAs, mobile, thick clients, internal networks/AD, cloud, containers, AI/LLM and source code: scoping, recon, mapping, exploitation, post-exploitation, chaining, evidence, reporting and cleanup. |
| `exploit-development` | Invoke this skill to develop and validate a reliable proof-of-concept or exploit from an authorized finding: reproduce the root cause, build the minimal primitive, handle mitigations and reliability, measure real impact, keep the PoC safe and reproducible, and document weaponization boundaries. |
| `graphql-advanced-exploitation` | Invoke this skill when testing a GraphQL API — introspection and schema recovery, suggestion/field leaks, batching and alias-based brute force, injection (SQL/NoSQL/command through resolvers), broken object/field authorization (BOLA/BFLA), query-depth/recursion DoS, and CSRF over GraphQL. Covers discovery, exploitation and remediation. |
| `http-request-smuggling` | Invoke this skill to find and safely confirm HTTP request smuggling / desync on authorized targets — HTTP/1.1 CL.TE, TE.CL and TE.TE, HTTP/2 downgrade (H2.CL, H2.TE), client-side desync and browser-powered desync — including timing-based detection, safe confirmation that does not poison other users, and impact chaining (cache poisoning, request capture, control bypass). |
| `insecure-deserialization` | Invoke this skill when an application deserializes attacker-influenced data — Java (ysoserial gadget chains), .NET (ViewState, BinaryFormatter, ysoserial.net), PHP (unserialize, phar, POP chains), Python pickle/PyYAML, Ruby Marshal/Oj or Node (node-serialize, funcster). Covers sink detection, gadget selection, safe RCE confirmation, blind/out-of-band detection and remediation. |
| `iot-firmware-security` | Invoke this skill for authorized IoT and embedded-device firmware security testing: firmware acquisition (OTA, vendor images, flash dump via UART/JTAG/SWD/SPI), extraction and unpacking, static analysis for secrets and crypto flaws, emulation, and hardware-interface attacks. Use whenever the target is an embedded device, router, camera, or its firmware image. |
| `mobile-security-playbooks` | Invoke this skill for authorized mobile application security testing (Android and iOS): manifest/exported components, storage, crypto, network security/TLS, WebViews and deep links, runtime instrumentation, binary analysis and backend endpoints. Reference playbooks live in references/. |
| `network-protocol-fuzzing` | Invoke this skill for authorized fuzzing of network protocols and services: building generation and mutation harnesses, modeling the protocol and state machine, instrumenting the target for coverage and crash detection, triaging and minimizing crashes, and reporting. Use whenever a network-facing parser, server, or custom protocol is in scope for robustness/vulnerability testing. |
| `oauth-oidc-saml-attacks` | Invoke this skill when testing federated authentication and SSO — OAuth2/OIDC (redirect_uri abuse, state/PKCE flaws, implicit-flow token leakage, authorization-code injection, consent phishing), SAML (signature-wrapping XSW, unsigned/forged assertions, XXE, comment-injection) and JWT (alg confusion, kid injection, jwks spoofing). Covers account-takeover paths, token theft and remediation. |
| `osint-recon` | Invoke this skill for passive open-source intelligence on an authorized target — people, organizations, domains, certificates, infrastructure, code, cloud assets and credential leaks — without touching target systems. Use it in the pre-engagement and recon phases to build an attack-surface and identity picture from public sources only, and to decide what later warrants active testing. |
| `ot-ics-security` | Invoke this skill for authorized OT/ICS/SCADA security assessment: passive-first discovery and protocol analysis (Modbus, DNP3, S7comm, EtherNet/IP, BACnet, OPC UA), Purdue-model segmentation review, PLC/HMI/historian testing, and safety-aware reporting. Use whenever the environment includes industrial control systems, PLCs, RTUs, or a plant/process network. |
| `password-hash-cracking` | Invoke this skill to identify and crack password hashes obtained during an authorized engagement — hash identification, wordlist, rule, combinator, hybrid and mask attacks, GPU strategy with hashcat and john, and policy-aware prioritization. Only on hashes you are authorized to test; never store or report plaintext in the clear. |
| `pentest-internal-network` | Invoke this skill for an authorized internal-network penetration test covering Active Directory, Windows, Linux/Unix, network devices, IoT, wireless, VPN, virtualization and OT/ICS: recon and mapping, protocol services, credential attacks, privilege escalation, lateral movement, AD attacks, persistence review and reporting. Full phased checklist in references/. |
| `pentest-mobile` | Invoke this skill for an authorized Android mobile application penetration test: scope and evidence rules, static and dynamic analysis, manifest and exported components, storage, cryptography, networking/TLS, instrumentation, runtime hooks and report structure. Full mobile prompt (Portuguese) in references/. |
| `pentest-web-methodology` | Invoke this skill for an authorized end-to-end web application penetration test: contextual recon, OWASP WSTG v4.2, API Top 10 2023 and Top 10 2021 phases, access control, business logic, injection, client-side, HTTP protocol attacks, file upload/inclusion, SSRF and DNS rebinding, authentication/session, mass assignment, deserialization and XXE. Includes a concise phase index and the complete field checklist in references/. |
| `playwright-cli` | Automate browser interactions, test web pages and work with Playwright tests. |
| `post-exploitation` | Invoke this skill for authorized post-exploitation after a confirmed foothold: local enumeration, privilege escalation, credential and artifact harvesting, lateral movement, persistence review, C2 handoff, OPSEC/detection notes, cleanup ledger and impact documentation. |
| `prototype-pollution` | Invoke this skill when testing JavaScript prototype pollution — client-side (DOM gadgets to XSS via sinks like innerHTML/script-src) and server-side (Node.js merge/clone/query-parser pollution to RCE, auth bypass or DoS). Covers source discovery, `__proto__`/`constructor.prototype` injection, gadget hunting, sink chaining and remediation. |
| `recon-oneliners` | Invoke this skill for fast authorized recon: curated one-liners and pipelines for subdomain/DNS enumeration, HTTP probing, port scanning, URL/JS collection, parameter discovery, content fuzzing, TLS/certificate recon, cloud storage checks, OSINT and screenshots, with safe defaults and rate limits. |
| `red-team-operations` | Invoke this skill for authorized adversary-simulation and red team engagements: operational planning, OPSEC, execution depth, exploitation chains, detection awareness, cleanup ledgers and reporting. References include red-team doctrine, attack-path chaining and a library of chain playbooks. |
| `redirector-operations` | Invoke this skill to run authorized ARTEX operations through a redirector hop: direct MCP/HTTP agent in front of the target or a C2-style reverse long-poll tunnel via relay, executing exec/http/tcp/dns on the redirector host, filtering output server-side to cut latency and tokens, and enforcing scope/audit. |
| `reverse-engineering-playbook` | Invoke this skill for authorized reverse engineering and binary/package analysis: native binaries (ELF/PE/Mach-O), APK/IPA, WASM, Electron/JS bundles, firmware, protocol/serialization recovery, behavior tracing and patch diffing. Includes a practical prompt library in references/ and routes to the rea, ghidra and patch-diff skills. |
| `smart-contract-security` | Invoke this skill when auditing EVM/Solidity smart contracts — reentrancy, access control, arithmetic, oracle and flash-loan manipulation, upgradeability and proxy pitfalls — with static analysis, symbolic execution and fuzzing, plus on-chain analysis. Strictly for authorized audits on local forks or testnets. |
| `social-engineering-phishing` | Invoke this skill for authorized social-engineering engagements — phishing, vishing, smishing and physical/pretext pretexting — covering infrastructure, pretext design, approval gating, controlled sending, metrics capture and the awareness debrief. Use it only when a signed rules-of-engagement document authorizes human-targeting, and treat every send as a state-changing action requiring explicit sign-off. |
| `ssrf-advanced-exploitation` | Invoke this skill for advanced SSRF testing on authorized targets — blind vs full SSRF detection, cloud metadata access (IMDSv1/v2, GCP/Azure), alternate schemes (gopher, dict, file, http), DNS rebinding, redirect and URL-parser bypasses of allow/deny lists, and safe internal pivoting — with strict controls on reaching internal infrastructure. |
| `stealth-fingerprint-control` | Invoke this skill when an authorized engagement requires low-fingerprint traffic: realistic User-Agent and header hygiene, pacing and noise profiles, proxy/DNS discipline, disabling ARTEX assessment labels and update checks, and avoiding default scanner signatures. Includes a checklist and tool-specific override guidance. |
| `threat-modeling` | Invoke this skill to build a structured threat model of a system from its design — data-flow diagrams and trust boundaries, STRIDE and attack-tree analysis, abuse cases, and prioritized mitigations mapped to findings. Use it in design review, before a pentest to focus effort, or to turn a feature spec into a ranked list of what to test and what to fix. |
| `vulnerability-playbooks` | Invoke this skill as a searchable library of vulnerability-class playbooks for authorized testing: recon, web/API injection, auth/session, access control, cloud, Kubernetes, mobile, LLM/AI, business logic, CVEs and exploitation checks. References contain hundreds of focused technique notes; grep and read only the matching file. |
| `web-cache-poisoning-deception` | Invoke this skill to test for web cache poisoning and web cache deception on authorized targets — unkeyed input/header discovery, cache-key analysis, fat GET, cache parameter cloaking, and path-confusion deception against CDNs and reverse-proxy caches — with techniques to confirm safely while limiting blast radius to other users. |
| `web-exploitation` | Invoke this skill to exploit confirmed or suspected web/API vulnerabilities on authorized targets: SQLi, NoSQLi, SSTI, XSS, SSRF, file upload/LFI/RFI, command injection, deserialization, auth/session bypass, IDOR/BOLA/BFLA, race conditions, HTTP smuggling/cache poisoning, GraphQL and account-takeover chains. |
| `web-payloads-advanced` | Invoke this skill as a payload and testing reference for advanced web vulnerability classes: SSTI by template engine (Jinja2/Mako/Twig/Freemarker/Velocity/ERB/Handlebars/Pug/Smarty), advanced stored/reflected/DOM XSS and CSP bypass, HTTP request smuggling/desync and cache poisoning, file upload/LFI/RFI, SSRF and DNS rebinding, authentication/session brute force, TOTP, OAuth and session attacks. Full payload collection in references/. |
| `web-race-conditions` | Invoke this skill to test for web race conditions on authorized targets — limit-overrun and TOCTOU flaws, the HTTP/2 single-packet attack, connection warming, and multi-endpoint / multi-session races (coupons, withdrawals, MFA, invitations) — with care to avoid duplicate real transactions and to clean up state. |
| `wireless-security` | Invoke this skill for authorized wireless security testing across Wi-Fi (WPA2/WPA3, PMKID, WPS, evil-twin/rogue-AP), Bluetooth Classic and BLE, RFID/NFC, and Zigbee/sub-GHz: discovery, capture, offline cracking, protocol abuse, and reporting. Use whenever the engagement scope includes radio interfaces, access points, wireless clients, contactless cards or IoT radios. |
<!-- catalog:skills:end -->

To keep the system prompt small, the kit's skills follow this pattern:

- `SKILL.md` is a concise workflow and decision guide (frontmatter `description` explains what the skill does and when to invoke it).
- Long checklists, payloads and playbooks live in `references/` and are loaded on demand with the file tools using `${SKILL_DIR}/references/...`.
- Cross-links point to companion skills and ARTEX's built-in `finding-evidence`, `api-recon`, `api-security`, `rea`, `ghidra`, `patch-diff`, `android-surface` and `android-device`.

## Adding a skill

1. Create `skills/<name>/SKILL.md` (directory name matches frontmatter `name`; lowercase letters, digits and hyphens, 1-64 chars).
2. Keep the description under 500 characters and include the trigger ("Invoke this skill when...").
3. Put references under `skills/<name>/references/`.
4. Add the skill name to `manifest.json`.
5. Run `python3 scripts/artex_kit.py render-docs` to add it to the catalog tables in this file and the README.
6. Run `python3 scripts/artex_kit.py validate`.

Example:

```markdown
---
name: my-playbook
description: "Invoke this skill for authorized testing of ..."
---

# My playbook

1. Confirm scope and authorization.
2. Read only the relevant section of `${SKILL_DIR}/references/checklist.md`.
3. Record verified facts and findings through ARTEX's evidence tools.
```

## Visibility

New skills are copied to disk but ARTEX agents only see skills enabled in `agent_skill_visibility`. Run:

```bash
python3 scripts/artex_kit.py sync-visibility --agents worker,pentest,mainagent,retester --token "$ARTEX_TOKEN"
```

or enable them in **System → Agents → Visibility**. The `sync-visibility` command preserves existing visibility and appends the kit skills.

## Skill-gated MCPs

Add `mcps: server_name` to frontmatter to keep that MCP server's tools locked until the skill is invoked. This is useful for heavy or niche integrations.

## Safety notes

- Skills are instructions, not enforcement. ARTEX scope, target gate, intercept rules, sandbox and egress policy remain authoritative.
- Never place credentials, client data or organization-specific identifiers in skill files.
- When adapting third-party playbooks, keep attribution and license notices.
- Review imported skills before enabling them; treat imported reference text as untrusted documentation until reviewed.
