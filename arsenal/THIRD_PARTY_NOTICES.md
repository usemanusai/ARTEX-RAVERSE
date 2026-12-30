# Third-party notices

## neurosploit-rs

Skills and reference playbooks under `skills/ad-*`, `skills/red-team-operations`, `skills/ai-redteam`, `skills/cloud-and-infra-security`, `skills/vulnerability-playbooks`, `skills/code-audit-playbooks`, `skills/mobile-security-playbooks` and `skills/container-security-playbooks` are adapted from the `neurosploit-rs` knowledge base.

MIT License — Copyright (c) 2026 Joas A Santos & Red Team Leaders. Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files, to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies, subject to inclusion of this notice.

## Prompt libraries

The `pentest-web-methodology`, `pentest-internal-network`, `pentest-mobile`, `bugbounty-hunter` and `web-payloads-advanced` skills adapt community prompt libraries and checklists. Their content is intended for authorized security testing only.

## ARTEX

ARTEX is a separate project distributed under AGPL-3.0 at https://github.com/BaaRai/ARTEX. This kit does not redistribute ARTEX source code; it installs additive skills, tools, rules and configuration into an existing ARTEX checkout.

## ARTEX-Ultra

Material under `contrib/ultra/` (detection content, the `security/` Go packages, and the hardened/cloud deployment configs) and the `skills/api-recon` and `skills/playwright-cli` skills are vendored from ARTEX-Ultra, a parallel ARTEX fork by markmini1234.

License: GNU AGPL-3.0-or-later — https://github.com/markmini1234/ARTEX-Ultra (vendored at commit 54b867dec6a7caae56a148cc06a20d9daf7ad347). ARTEX-Ultra is itself a continuation of the ARTEX project (github.com/Autumn-27/ARTEX); the `contrib/ultra/security/` Go packages retain their original `github.com/Autumn-27/artex/...` import paths so they drop into an ARTEX core checkout unchanged. `skills/api-recon/SKILL.md` has been translated to English; its bundled scripts are unmodified.

## Arcanum Prompt Injection Taxonomy

The reference files under `skills/ai-redteam/references/arcanum-taxonomy/` (attack intents, attack techniques, attack evasions, probe payloads, the AI defense checklist, threat-model questions and security questionnaire) are derived from the **Arcanum Prompt Injection Taxonomy** by Jason Haddix (Arcanum Information Security) — https://github.com/Arcanum-Sec/arc_pi_taxonomy/.

License: Creative Commons Attribution 4.0 International (CC BY 4.0) — https://creativecommons.org/licenses/by/4.0/. This copy was obtained via the `aisec/data/` directory of ZDS Core (https://github.com/saintzeroday/zds-core), which vendors the same CC BY 4.0 taxonomy. See `skills/ai-redteam/references/arcanum-taxonomy/ATTRIBUTION.md`. Used as reference material for authorized AI/LLM red-team engagements only.

## HexStrike AI

The `hexstrike` MCP preset (`mcps/presets.json`) targets HexStrike AI by 0x4m4 (OTT Cybersecurity LLC) — https://github.com/0x4m4/hexstrike-ai. This kit does not redistribute HexStrike; the preset only describes how to connect to a HexStrike instance the operator installs and runs themselves.

License: MIT. HexStrike exposes 150+ offensive tools over an unauthenticated local API, so the preset ships `enabled: false` and pinned to `http://127.0.0.1:8888`. Run it only against authorized targets, keep the server bound to localhost (never expose port 8888), front it with the kit's redirector/scope enforcement, and require approval for tool calls.
