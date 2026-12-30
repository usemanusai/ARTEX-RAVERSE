# Skills

ARTEX loads skills from `<artex>/skills/` using the agentskills.io format: one directory per skill with a `SKILL.md` containing YAML frontmatter (`name`, `description`, optional `license`/`compatibility`/`mcps`) followed by Markdown instructions.

## Kit skills

The kit installs 53 skills, including large reference libraries. To keep the system prompt small, the kit's skills follow this pattern:

- `SKILL.md` is a concise workflow and decision guide (frontmatter `description` explains what the skill does and when to invoke it).
- Long checklists, payloads and playbooks live in `references/` and are loaded on demand with the file tools using `${SKILL_DIR}/references/...`.
- Cross-links point to companion skills and ARTEX's built-in `finding-evidence`, `api-recon`, `api-security`, `rea`, `ghidra`, `patch-diff`, `android-surface` and `android-device`.

## Adding a skill

1. Create `skills/<name>/SKILL.md` (directory name matches frontmatter `name`; lowercase letters, digits and hyphens, 1-64 chars).
2. Keep the description under 500 characters and include the trigger ("Invoke this skill when...").
3. Put references under `skills/<name>/references/`.
4. Add the skill name to `manifest.json`.
5. Run `python3 scripts/artex_kit.py validate`.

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
