# Contributing

1. Keep every skill in `skills/<name>/SKILL.md` with YAML frontmatter (`name` matching the directory and a concise `description`). Put long checklists or payload libraries in `references/` and reference them with `${SKILL_DIR}/references/...`.
2. Keep custom tools in `custom-tools/<key>.json` using lowercase `key` (`[a-z][a-z0-9_]*`), a JSON Schema with `properties`, and either `command`, `script` (Python 3 stdlib) or `http` exec specs. Prefer script wrappers with safe argument lists, explicit defaults and realistic User-Agent headers.
3. Add new MCP presets to `mcps/presets.json` (never commit real tokens; use `.env`/API secrets). Keep runner profile examples in `mcps/mcp-profiles.example.json`.
4. Add hardening rules to `rules/arsenal-intercept-rules.json` with the `[arsenal] ` name prefix and priorities below built-in destructive denies (80+).
5. Add env profiles in `presets/env/*.env` and update `manifest.json`.
6. Run `python3 scripts/artex_kit.py render-docs` so the catalog tables in `README.md`, `docs/SKILLS.md`, `docs/CUSTOM_TOOLS.md` and `docs/MCP.md` list the new record.
7. Run `python3 scripts/artex_kit.py validate` and `python3 -m unittest discover -s tests -v` before opening a pull request.
8. Never commit client data, credentials, tokens, private keys or organization-specific identifiers.
