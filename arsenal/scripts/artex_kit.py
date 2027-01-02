#!/usr/bin/env python3
import argparse
import ast
import datetime
import json
import os
import pathlib
import re
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "manifest.json"
SKILL_INDEX_MAX = 1200        # mirrors skillIndexMax in agent/deferred.go
SKILL_BODY_WARN_LINES = 150   # SKILL.md bodies above this are heavy per invocation
STATE_NAME = ".artex-arsenal-kit.json"
# Derived from the shipped profile files so a new presets/env/*.env is selectable
# without editing this list (balanced first, then alphabetical).
PROFILES = sorted(
    (p.stem for p in (ROOT / "presets" / "env").glob("*.env")),
    key=lambda n: (n != "balanced", n),
) or ["balanced", "stealth", "lab", "opsec", "autonomous"]
ENV_START = "# >>> artex-arsenal-kit >>>"
ENV_END = "# <<< artex-arsenal-kit <<<"
FORBIDDEN_TERMS = (r"(?i)\bunico\b", r"(?i)@unico\.io", r"(?i)acesso-io", r"(?i)security-offsec")
PLACEHOLDER_SECRETS = ("AKIAIOSFODNN7EXAMPLE", "sk_test_", "your-api-key-here")
SECRET_PATTERNS = (
    r"ghp_[A-Za-z0-9]{20,}",
    r"gho_[A-Za-z0-9]{20,}",
    r"sk-[A-Za-z0-9]{20,}",
    r"AKIA[0-9A-Z]{16}",
    r"BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY",
)

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(code, text):
    return "\033[%sm%s\033[0m" % (code, text) if USE_COLOR else text


def info(msg):
    print(_c("36", "[*]") + " " + msg)


def ok(msg):
    print(_c("32", "[+]") + " " + msg)


def warn(msg):
    print(_c("33", "[!]") + " " + msg)


def fail(msg):
    print(_c("31", "[x]") + " " + msg, file=sys.stderr)


def load_manifest():
    with open(MANIFEST_PATH, encoding="utf-8") as f:
        return json.load(f)


def read_text(path):
    return pathlib.Path(path).read_text(encoding="utf-8", errors="replace")


def iter_text_files(base):
    base = pathlib.Path(base)
    for p in sorted(base.rglob("*")):
        if not p.is_file():
            continue
        if any(part in (".git", "__pycache__", "node_modules", ".next", "artex", "contrib") for part in p.parts):
            continue
        if p.suffix.lower() in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".zip", ".gz", ".sqlite", ".bin"):
            continue
        yield p


def parse_frontmatter(text):
    if not text.startswith("---"):
        return None
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    fm = {}
    key = None
    for line in lines[1:]:
        if line.strip() == "---":
            return fm
        if re.match(r"^[A-Za-z0-9_-]+:\s*", line):
            key, value = line.split(":", 1)
            key = key.strip()
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            fm[key] = value
        elif key and line.startswith((" ", "\t")):
            fm[key] = (fm.get(key, "") + " " + line.strip()).strip()
    return None


# Generated catalog blocks: the docs list every skill, custom tool and MCP
# preset from the kit's own files. `render-docs` rewrites the text between
# each pair of markers; `validate` (and the unit tests) fail when a block is
# stale, so a new record cannot ship without appearing in the documentation.
CATALOG_DOCS = (
    ("README.md", ("skills", "tools", "mcps")),
    ("docs/SKILLS.md", ("skills",)),
    ("docs/CUSTOM_TOOLS.md", ("tools-reference",)),
    ("docs/MCP.md", ("mcps-reference",)),
)


def _catalog_marker(block, edge):
    return "<!-- catalog:%s:%s -->" % (block, edge)


def _md_cell(value):
    return " ".join(str(value).split()).replace("|", "\\|")


def _skill_descriptions(manifest):
    out = {}
    for name in manifest.get("skills", []):
        fm = parse_frontmatter(read_text(ROOT / "skills" / name / "SKILL.md")) or {}
        out[name] = fm.get("description", "")
    return out


def _custom_tools(manifest):
    out = {}
    for name in manifest.get("custom_tools", []):
        out[name] = json.loads(read_text(ROOT / "custom-tools" / (name + ".json")))
    return out


def _mcp_presets(manifest):
    by_name = {p.get("name"): p for p in json.loads(read_text(ROOT / "mcps" / "presets.json"))}
    return [(name, by_name[name]) for name in manifest.get("mcps", []) if name in by_name]


def _mcp_target(preset):
    if preset.get("transport") == "stdio":
        return " ".join([preset.get("command", "")] + [str(a) for a in preset.get("args", [])]).strip()
    return preset.get("url") or preset.get("httpUrl") or ""


def render_catalog_block(block, manifest=None):
    manifest = manifest if manifest is not None else load_manifest()
    rows = []
    if block == "skills":
        rows = ["| Skill | What it does |", "| :--- | :--- |"]
        descriptions = _skill_descriptions(manifest)
        for name in sorted(descriptions):
            rows.append("| `%s` | %s |" % (name, _md_cell(descriptions[name])))
    elif block == "tools":
        rows = ["| Tool | What it does |", "| :--- | :--- |"]
        tools = _custom_tools(manifest)
        for name in sorted(tools):
            rows.append("| `%s` | %s |" % (name, _md_cell(tools[name].get("description", ""))))
    elif block == "mcps":
        rows = ["| Preset | Transport | Command or URL |", "| :--- | :--- | :--- |"]
        for name, preset in sorted(_mcp_presets(manifest)):
            rows.append("| `%s` | %s | `%s` |" % (name, preset.get("transport", ""), _md_cell(_mcp_target(preset))))
    elif block == "tools-reference":
        rows = ["| Tool | Inputs | What it does |", "| :--- | :--- | :--- |"]
        tools = _custom_tools(manifest)
        for name in sorted(tools):
            tool = tools[name]
            schema = tool.get("schema") or {}
            required = set(schema.get("required") or [])
            inputs = []
            for prop, spec in (schema.get("properties") or {}).items():
                spec = spec if isinstance(spec, dict) else {}
                if "default" in spec:
                    rendered = "%s=%s" % (prop, json.dumps(spec["default"], ensure_ascii=False))
                elif prop in required:
                    rendered = prop
                else:
                    rendered = prop + "?"
                inputs.append("`%s`" % rendered)
            rows.append("| `%s` | %s | %s |" % (
                name, ", ".join(inputs) if inputs else "none", _md_cell(tool.get("description", ""))))
    elif block == "mcps-reference":
        rows = ["| Preset | Transport | Command / URL | Enabled by default |", "| :--- | :--- | :--- | :--- |"]
        for name, preset in sorted(_mcp_presets(manifest)):
            rows.append("| `%s` | %s | `%s` | %s |" % (
                name, preset.get("transport", ""), _md_cell(_mcp_target(preset)),
                "yes" if preset.get("enabled") else "no"))
    else:
        raise ValueError("unknown catalog block: %s" % block)
    return "\n".join(rows)


def catalog_docs_blocks(manifest=None):
    manifest = manifest if manifest is not None else load_manifest()
    blocks = {}
    for _rel, names in CATALOG_DOCS:
        for name in names:
            blocks[name] = render_catalog_block(name, manifest)
    return blocks


def _splice_block(text, block, body):
    start = _catalog_marker(block, "start")
    end = _catalog_marker(block, "end")
    if start not in text or end not in text or text.index(end) < text.index(start):
        raise ValueError("missing catalog:%s markers" % block)
    before, rest = text.split(start, 1)
    _current, after = rest.split(end, 1)
    return "%s%s\n%s\n%s%s" % (before, start, body, end, after)


def render_catalog_docs(dry_run=False):
    blocks = catalog_docs_blocks()
    changed = []
    for rel, names in CATALOG_DOCS:
        path = ROOT / rel
        text = read_text(path)
        updated = text
        for name in names:
            updated = _splice_block(updated, name, blocks[name])
        if updated != text:
            changed.append(rel)
            if not dry_run:
                path.write_text(updated, encoding="utf-8")
    return changed


def catalog_docs_problems(manifest=None, texts=None):
    """Return every catalog block that is missing, malformed or stale.

    `texts` maps a relative doc path to its text so the tests can prove a
    tampered block is reported without touching the files on disk.
    """
    problems = []
    try:
        blocks = catalog_docs_blocks(manifest)
    except Exception as ex:  # a record that cannot be read is a docs problem too
        return ["cannot render the catalog: %s" % ex]
    for rel, names in CATALOG_DOCS:
        text = texts.get(rel) if texts is not None else read_text(ROOT / rel)
        if text is None:
            problems.append("%s: missing" % rel)
            continue
        for name in names:
            start = _catalog_marker(name, "start")
            end = _catalog_marker(name, "end")
            if start not in text or end not in text or text.index(end) < text.index(start):
                problems.append("%s: missing %s / %s markers" % (rel, start, end))
                continue
            body = text.split(start, 1)[1].split(end, 1)[0].strip("\n")
            if body != blocks[name]:
                problems.append(
                    "%s: the %s catalog block is out of date; run `python3 scripts/artex_kit.py render-docs`"
                    % (rel, name))
    return problems


def cmd_render_docs(args):
    changed = render_catalog_docs(dry_run=args.dry_run)
    if changed:
        verb = "would update" if args.dry_run else "updated"
        ok("%s %s" % (verb, ", ".join(changed)))
    else:
        ok("catalog blocks are current")
    return 0


def validate_repo():
    errors = []
    warnings = []
    manifest = load_manifest()
    for name in manifest.get("skills", []):
        p = ROOT / "skills" / name / "SKILL.md"
        if not p.is_file():
            errors.append("missing skill file: %s" % p)
            continue
        fm = parse_frontmatter(read_text(p))
        if not fm:
            errors.append("skill %s: invalid or missing YAML frontmatter" % name)
            continue
        if fm.get("name") != name:
            errors.append("skill %s: frontmatter name %r does not match directory" % (name, fm.get("name")))
        if not fm.get("description"):
            errors.append("skill %s: missing description" % name)
        elif len(fm.get("description", "")) > 500:
            warnings.append("skill %s: description longer than 500 chars (%d)" % (name, len(fm.get("description", ""))))
    for name in manifest.get("custom_tools", []):
        p = ROOT / "custom-tools" / (name + ".json")
        if not p.is_file():
            errors.append("missing custom tool: %s" % p)
            continue
        try:
            t = json.loads(read_text(p))
        except Exception as ex:
            errors.append("custom tool %s: invalid JSON: %s" % (name, ex))
            continue
        if t.get("key") != name:
            errors.append("custom tool %s: key field %r mismatch" % (name, t.get("key")))
        if not re.match(r"^[a-z][a-z0-9_]*$", name):
            errors.append("custom tool %s: invalid key" % name)
        if t.get("kind") not in ("command", "script", "http"):
            errors.append("custom tool %s: invalid kind" % name)
        schema = t.get("schema") or {}
        if not isinstance(schema, dict) or not schema.get("properties"):
            errors.append("custom tool %s: schema must have properties" % name)
        exec_spec = t.get("exec") or {}
        if t.get("kind") == "script":
            code = exec_spec.get("code", "")
            if not code.strip():
                errors.append("custom tool %s: empty script code" % name)
            else:
                try:
                    ast.parse(code)
                except SyntaxError as ex:
                    errors.append("custom tool %s: python syntax error: %s" % (name, ex))
        elif t.get("kind") == "command":
            if not exec_spec.get("command", "").strip():
                errors.append("custom tool %s: empty command" % name)
        elif t.get("kind") == "http":
            if not exec_spec.get("url", "").strip():
                errors.append("custom tool %s: empty url" % name)
    for p in sorted((ROOT / "custom-tools").glob("*.json")):
        if p.stem not in manifest.get("custom_tools", []):
            warnings.append("custom tool file not in manifest: %s" % p.name)
    try:
        mcps = json.loads(read_text(ROOT / "mcps" / "presets.json"))
        for m in mcps:
            if m.get("name") not in manifest.get("mcps", []):
                warnings.append("mcp preset not in manifest: %s" % m.get("name"))
            if m.get("transport") not in ("stdio", "http", "sse"):
                errors.append("mcp %s: invalid transport" % m.get("name"))
    except Exception as ex:
        errors.append("mcps/presets.json: %s" % ex)
    try:
        rules = json.loads(read_text(ROOT / "rules" / "arsenal-intercept-rules.json"))
        for r in rules:
            for k in ("name", "match_target", "match_type", "pattern", "action"):
                if not r.get(k):
                    errors.append("rule %s: missing %s" % (r.get("name"), k))
            if r.get("match_type") == "regex":
                try:
                    re.compile(r.get("pattern", ""))
                except re.error as ex:
                    warnings.append("rule %s: regex may not be RE2 compatible: %s" % (r.get("name"), ex))
    except Exception as ex:
        errors.append("rules/arsenal-intercept-rules.json: %s" % ex)
    for profile in manifest.get("env_profiles", []):
        p = ROOT / "presets" / "env" / (profile + ".env")
        if not p.is_file():
            errors.append("missing env profile: %s" % p)
        else:
            for line in read_text(p).splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "=" not in line:
                    errors.append("env profile %s: bad line: %s" % (profile, line))
    self_path = pathlib.Path(__file__).resolve()
    for p in iter_text_files(ROOT):
        if p.resolve() == self_path:
            continue
        text = read_text(p)
        for term in FORBIDDEN_TERMS:
            if re.search(term, text):
                errors.append("forbidden term %r found in %s" % (term, p.relative_to(ROOT)))
        cleaned = text
        for ph in PLACEHOLDER_SECRETS:
            cleaned = cleaned.replace(ph, "")
        for pat in SECRET_PATTERNS:
            if re.search(pat, cleaned):
                errors.append("possible secret matching %s in %s" % (pat, p.relative_to(ROOT)))
    errors.extend(catalog_docs_problems(manifest))
    return errors, warnings


def looks_like_artex(path):
    path = pathlib.Path(path)
    return (path / "cmd" / "artex" / "main.go").is_file() and (path / "skills").is_dir() and (path / "go.mod").is_file()


def find_artex(explicit=None):
    candidates = []
    if explicit:
        candidates.append(pathlib.Path(explicit))
    if os.environ.get("ARTEX_DIR"):
        candidates.append(pathlib.Path(os.environ["ARTEX_DIR"]))
    cwd = pathlib.Path.cwd().resolve()
    # In the combined ARTEX-RAVERSE checkout the kit lives under arsenal/ and the
    # platform is the parent repository root; keep ./artex as a fallback for the
    # standalone kit layout and external checkouts.
    here = pathlib.Path(__file__).resolve().parent.parent  # kit root (arsenal/)
    candidates.extend([here / "artex", here.parent, cwd / "artex"])
    candidates.append(cwd)
    candidates.extend(list(cwd.parents))
    candidates.extend([
        cwd / "ARTEX", cwd.parent / "artex", cwd.parent / "ARTEX",
        pathlib.Path("/opt/ARTEX"), pathlib.Path.home() / "ARTEX",
    ])
    seen = set()
    for c in candidates:
        try:
            r = pathlib.Path(c).resolve()
        except Exception:
            continue
        if r in seen:
            continue
        seen.add(r)
        if looks_like_artex(r):
            return r
    return None


def load_state(artex):
    p = pathlib.Path(artex) / STATE_NAME
    if p.is_file():
        try:
            return json.loads(read_text(p))
        except Exception:
            return {}
    return {}


def save_state(artex, state):
    p = pathlib.Path(artex) / STATE_NAME
    state["updated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    p.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def parse_env_text(text):
    result = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            result[k.strip()] = v.strip()
    return result


def strip_managed_block(text):
    lines = text.splitlines()
    out = []
    skipping = False
    for line in lines:
        if line.strip() == ENV_START:
            skipping = True
            continue
        if line.strip() == ENV_END:
            skipping = False
            continue
        if not skipping:
            out.append(line)
    while out and out[-1].strip() == "":
        out.pop()
    return "\n".join(out)


def apply_env_profile(artex, profile, force=False, dry_run=False):
    p = pathlib.Path(artex) / "presets" / "env" / (profile + ".env")
    if not p.is_file():
        p = ROOT / "presets" / "env" / (profile + ".env")
    if not p.is_file():
        raise SystemExit("env profile not found: %s" % profile)
    desired = []
    for line in read_text(p).splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        desired.append((k.strip(), v.strip()))
    env_path = pathlib.Path(artex) / ".env"
    existing = read_text(env_path) if env_path.is_file() else ""
    base = strip_managed_block(existing)
    lines = base.splitlines() if base else []
    active = {}
    for i, line in enumerate(lines):
        m = re.match(r"^\s*([A-Z][A-Z0-9_]*)\s*=(.*)$", line)
        if m:
            active.setdefault(m.group(1), []).append((i, m.group(2).strip()))
    applied, skipped, block = [], [], []
    for k, v in desired:
        if k in active:
            cur = active[k][0][1]
            if force or cur == "":
                lines[active[k][0][0]] = "%s=%s" % (k, v)
                applied.append(k)
            else:
                skipped.append(k)
        else:
            block.append("%s=%s" % (k, v))
            applied.append(k)
    new_lines = list(lines)
    if block:
        if new_lines and new_lines[-1].strip() != "":
            new_lines.append("")
        new_lines.append(ENV_START)
        new_lines.extend(block)
        new_lines.append(ENV_END)
    new_text = "\n".join(new_lines).rstrip() + "\n"
    changed = new_text != (existing.rstrip() + "\n" if existing else "")
    if dry_run:
        return {"applied": applied, "skipped": skipped, "changed": changed, "path": str(env_path)}
    if changed:
        if env_path.is_file():
            ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            shutil.copy2(env_path, str(env_path) + ".arsenal.bak-" + ts)
        env_path.write_text(new_text, encoding="utf-8")
    return {"applied": applied, "skipped": skipped, "changed": changed, "path": str(env_path)}


def install_skills(artex, force=False, dry_run=False):
    artex = pathlib.Path(artex)
    dest_root = artex / "skills"
    if not dest_root.is_dir():
        raise SystemExit("ARTEX skills directory not found: %s" % dest_root)
    state = load_state(artex)
    ours = set(state.get("installed_skills", []))
    manifest = load_manifest()
    installed, skipped, replaced = [], [], []
    backup_root = artex / ".arsenal-backups" / datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    for name in manifest.get("skills", []):
        src = ROOT / "skills" / name
        dst = dest_root / name
        if not (src / "SKILL.md").is_file():
            skipped.append(name + " (missing in kit)")
            continue
        if dst.exists():
            if name in ours:
                if not dry_run:
                    shutil.rmtree(dst)
                    shutil.copytree(src, dst)
                installed.append(name)
                replaced.append(name)
            elif force:
                if not dry_run:
                    backup_root.mkdir(parents=True, exist_ok=True)
                    shutil.copytree(dst, backup_root / "skills" / name)
                    shutil.rmtree(dst)
                    shutil.copytree(src, dst)
                installed.append(name)
                replaced.append(name)
            else:
                skipped.append(name + " (exists, use --force)")
                continue
        else:
            if not dry_run:
                shutil.copytree(src, dst)
            installed.append(name)
    if not dry_run:
        state["installed_skills"] = sorted(set(state.get("installed_skills", [])) | set(installed))
        state["kit_version"] = manifest.get("version")
        save_state(artex, state)
    return {"installed": installed, "replaced": replaced, "skipped": skipped}


def remove_skills(artex):
    artex = pathlib.Path(artex)
    state = load_state(artex)
    removed, missing = [], []
    for name in state.get("installed_skills", []):
        p = artex / "skills" / name
        if p.is_dir():
            shutil.rmtree(p)
            removed.append(name)
        else:
            missing.append(name)
    return removed, missing


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def api_request(base_url, token, method, path, payload=None, timeout=45):
    base = base_url.rstrip("/")
    url = base + path
    data = None
    headers = {"Accept": "application/json", "User-Agent": "artex-arsenal-kit/1.0"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            try:
                body = json.loads(raw) if raw.strip() else {}
            except Exception:
                body = raw
            return resp.status, body
    except urllib.error.HTTPError as ex:
        raw = ex.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw) if raw.strip() else {}
        except Exception:
            body = raw
        return ex.code, body


def require_api(args):
    url = args.api_url or os.environ.get("ARTEX_URL") or "http://127.0.0.1:8787"
    token = args.token or os.environ.get("ARTEX_TOKEN") or ""
    if not token and getattr(args, "token_file", None):
        token = read_text(args.token_file).strip()
    if not token:
        raise SystemExit("API token required: pass --token / --token-file or set ARTEX_TOKEN (operator JWT)")
    return url, token


def sync_tools(args):
    url, token = require_api(args)
    manifest = load_manifest()
    state = load_state(args.artex_dir) if args.artex_dir else {}
    created, updated, failed = [], [], []
    for name in manifest.get("custom_tools", []):
        tool = json.loads(read_text(ROOT / "custom-tools" / (name + ".json")))
        if args.dry_run:
            info("would sync custom tool %s" % name)
            continue
        code, body = api_request(url, token, "POST", "/api/tools/custom", tool)
        if code == 200:
            created.append(name)
            continue
        if code == 409:
            code2, body2 = api_request(url, token, "PUT", "/api/tools/custom/" + name, tool)
            if code2 == 200:
                updated.append(name)
                continue
            failed.append("%s (update HTTP %s: %s)" % (name, code2, body2))
            continue
        failed.append("%s (HTTP %s: %s)" % (name, code, body))
    return {"created": created, "updated": updated, "failed": failed}


def sync_mcp(args):
    url, token = require_api(args)
    presets = json.loads(read_text(ROOT / "mcps" / "presets.json"))
    code, body = api_request(url, token, "GET", "/api/mcp")
    if code != 200:
        raise SystemExit("failed to list MCP servers: HTTP %s %s" % (code, body))
    existing = {m.get("name"): m for m in body.get("servers", []) if isinstance(m, dict)}
    created, updated, skipped, failed = [], [], [], []
    for preset in presets:
        name = preset.get("name")
        if args.dry_run:
            info("would sync MCP preset %s" % name)
            continue
        if name in existing:
            if not args.force:
                skipped.append(name)
                continue
            cur = existing[name]
            merged = dict(preset)
            merged["id"] = cur.get("id")
            env = cur.get("env") if isinstance(cur.get("env"), dict) else {}
            new_env = dict(env)
            for k, v in (preset.get("env") or {}).items():
                new_env[k] = v
            merged["env"] = new_env
            code, body = api_request(url, token, "POST", "/api/mcp", merged)
            if code == 200:
                updated.append(name)
            else:
                failed.append("%s (HTTP %s: %s)" % (name, code, body))
        else:
            code, body = api_request(url, token, "POST", "/api/mcp", preset)
            if code == 200:
                created.append(name)
            else:
                failed.append("%s (HTTP %s: %s)" % (name, code, body))
    return {"created": created, "updated": updated, "skipped": skipped, "failed": failed}


def sync_rules(args):
    url, token = require_api(args)
    rules = json.loads(read_text(ROOT / "rules" / "arsenal-intercept-rules.json"))
    code, body = api_request(url, token, "GET", "/api/intercept/rules")
    if code != 200:
        raise SystemExit("failed to list intercept rules: HTTP %s %s" % (code, body))
    existing = {r.get("name"): r for r in body.get("rules", []) if isinstance(r, dict)}
    created, updated, failed = [], [], []
    for rule in rules:
        name = rule["name"]
        if args.dry_run:
            info("would sync intercept rule %s" % name)
            continue
        if name in existing:
            rid = existing[name].get("id")
            code, body = api_request(url, token, "PUT", "/api/intercept/rules/%s" % rid, rule)
            if code == 200:
                updated.append(name)
            else:
                failed.append("%s (HTTP %s: %s)" % (name, code, body))
        else:
            code, body = api_request(url, token, "POST", "/api/intercept/rules", rule)
            if code == 200:
                created.append(name)
            else:
                failed.append("%s (HTTP %s: %s)" % (name, code, body))
    return {"created": created, "updated": updated, "failed": failed}


def sync_visibility(args):
    url, token = require_api(args)
    manifest = load_manifest()
    agents = [a.strip() for a in (args.agents or ",".join(manifest.get("default_agents", []))).split(",") if a.strip()]
    skills = manifest.get("skills", [])
    state = load_state(args.artex_dir) if args.artex_dir else {}
    installed = state.get("installed_skills")
    if installed:
        skills = [s for s in skills if s in set(installed)]
    results = {}
    for agent in agents:
        if args.dry_run:
            info("would enable %d skill(s) for agent %s" % (len(skills), agent))
            continue
        code, body = api_request(url, token, "GET", "/api/agents/%s/visibility" % agent)
        if code != 200:
            results[agent] = "skipped (HTTP %s)" % code
            continue
        cur_mcp = body.get("mcp", []) if isinstance(body, dict) else []
        cur_skill = body.get("skill", []) if isinstance(body, dict) else []
        merged = sorted(set(cur_skill) | set(skills))
        if merged == sorted(cur_skill):
            results[agent] = "unchanged"
            continue
        code, resp = api_request(url, token, "PUT", "/api/agents/%s/visibility" % agent, {"mcp": cur_mcp, "skill": merged})
        results[agent] = "updated" if code == 200 else "failed (HTTP %s: %s)" % (code, resp)
    return results


def audit_artex(artex):
    artex = pathlib.Path(artex)
    findings = []
    env_path = artex / ".env"
    env = parse_env_text(read_text(env_path)) if env_path.is_file() else {}
    if not env_path.is_file():
        findings.append(("warn", ".env not found"))
    checks = [
        ("ARTEX_SANDBOX", lambda v: v == "required", "ARTEX_SANDBOX should be required"),
        ("ARTEX_UNTRUSTED_BOUNDARY", lambda v: v.lower() not in ("0", "false", "off", "no"), "ARTEX_UNTRUSTED_BOUNDARY should stay enabled"),
        ("ARTEX_NOISE_PROFILE", lambda v: v.lower() in ("quiet", "balanced", "aggressive"), "ARTEX_NOISE_PROFILE should be quiet or balanced"),
        ("ARTEX_TARGET_USER_AGENT", lambda v: bool(v), "ARTEX_TARGET_USER_AGENT should be set for consistent client identity"),
        ("ARTEX_UPDATE_CHECK", lambda v: v in ("0", "false", "off", "no"), "ARTEX_UPDATE_CHECK should be 0 to avoid outbound update-check traffic"),
        ("ARTEX_SHARED_BROWSER", lambda v: v.lower() not in ("true", "1", "yes"), "ARTEX_SHARED_BROWSER is enabled (live browser integration)"),
        ("ARTEX_LANDLOCK", lambda v: v.lower() in ("enforce", "required"), "ARTEX_LANDLOCK should be enforce or required"),
        ("ARTEX_SANDBOX_INTERACTIVE_SHELL", lambda v: v.lower() in ("", "0", "false", "off", "no"), "ARTEX_SANDBOX_INTERACTIVE_SHELL should stay off for OPSEC"),
        ("ARTEX_WORKER_EXTRA_BINDS", lambda v: not v, "ARTEX_WORKER_EXTRA_BINDS is non-empty (review extra bind mounts)"),
    ]
    for key, pred, msg in checks:
        val = env.get(key, "")
        if not pred(val):
            findings.append(("warn", "%s: %s" % (key, msg)))
    cfg = artex / "config.json"
    if cfg.is_file():
        text = read_text(cfg)
        if "task_user_agents" in text or "assessment_identification" in text:
            findings.append(("warn", "config.json configures task_user_agents/assessment labels (ARTEX-Assessment fingerprint on the wire)"))
    for p in iter_text_files(artex / "skills"):
        text = read_text(p)
        for term in FORBIDDEN_TERMS:
            if re.search(term, text):
                findings.append(("error", "forbidden term %r in %s" % (term, p)))
    state = load_state(artex)
    return findings, state, env


def cmd_validate(args):
    errors, warnings = validate_repo()
    for w in warnings:
        warn(w)
    for e in errors:
        fail(e)
    if errors:
        fail("kit validation failed with %d error(s)" % len(errors))
        return 1
    manifest = load_manifest()
    ok("kit valid: %d skills, %d custom tools, %d MCP presets, %d rules, %d env profiles" % (
        len(manifest.get("skills", [])), len(manifest.get("custom_tools", [])),
        len(manifest.get("mcps", [])), len(manifest.get("intercept_rules", [])),
        len(manifest.get("env_profiles", []))))
    return 0


def cmd_doctor(args):
    rc = cmd_validate(args)
    artex = find_artex(args.artex_dir)
    if not artex:
        fail("ARTEX checkout not found (pass --artex-dir or set ARTEX_DIR)")
        return 1
    ok("ARTEX directory: %s" % artex)
    if (artex / "skills").is_dir():
        ok("skills directory present: %s" % (artex / "skills"))
    else:
        fail("skills directory missing")
        rc = 1
    env_path = artex / ".env"
    if env_path.is_file():
        ok(".env present")
    else:
        warn(".env not found")
    url = args.api_url or os.environ.get("ARTEX_URL") or "http://127.0.0.1:8787"
    try:
        code, body = api_request(url, None, "GET", "/api/health", timeout=5)
        if code == 200:
            ok("ARTEX API reachable at %s" % url)
        else:
            warn("ARTEX API health returned HTTP %s" % code)
    except Exception as ex:
        warn("ARTEX API not reachable at %s: %s" % (url, ex))
    token = args.token or os.environ.get("ARTEX_TOKEN") or ""
    if not token and getattr(args, "token_file", None):
        token = read_text(args.token_file).strip()
    if token:
        try:
            code, body = api_request(url, token, "GET", "/api/me", timeout=5)
            if code == 200:
                ok("API token accepted")
            else:
                warn("API token check returned HTTP %s" % code)
        except Exception as ex:
            warn("API token check failed: %s" % ex)
    findings, state, env = audit_artex(artex)
    for level, msg in findings:
        (fail if level == "error" else warn)(msg)
        if level == "error":
            rc = 1
    if state:
        ok("kit state: %d installed skill(s), profile=%s" % (len(state.get("installed_skills", [])), state.get("env_profile", "?")))
    return rc


def cmd_status(args):
    manifest = load_manifest()
    artex = find_artex(args.artex_dir)
    print("kit version: %s" % manifest.get("version"))
    print("kit contents: %d skills, %d custom tools, %d MCP presets, %d intercept rules, %d env profiles" % (
        len(manifest.get("skills", [])), len(manifest.get("custom_tools", [])),
        len(manifest.get("mcps", [])), len(manifest.get("intercept_rules", [])),
        len(manifest.get("env_profiles", []))))
    if not artex:
        warn("ARTEX checkout not found")
        return 1
    print("ARTEX dir: %s" % artex)
    state = load_state(artex)
    installed = state.get("installed_skills", [])
    present = [s for s in installed if (artex / "skills" / s / "SKILL.md").is_file()]
    print("installed skills: %d/%d present" % (len(present), len(manifest.get("skills", []))))
    print("env profile: %s" % state.get("env_profile", "(none)"))
    print("state file: %s" % (artex / STATE_NAME))
    env_text = read_text(artex / ".env") if (artex / ".env").is_file() else ""
    print("managed env block: %s" % ("present" if ENV_START in env_text else "absent"))
    return 0


def cmd_audit(args):
    artex = find_artex(args.artex_dir)
    if not artex:
        fail("ARTEX checkout not found (pass --artex-dir or set ARTEX_DIR)")
        return 1
    findings, state, env = audit_artex(artex)
    if not findings:
        ok("no fingerprint or hardening findings in %s" % artex)
    for level, msg in findings:
        (fail if level == "error" else warn)(msg)
    return 1 if any(level == "error" for level, _ in findings) else 0


def context_budget():
    """Measure the kit's model-visible context footprint under ARTEX progressive
    disclosure. ARTEX injects a names-only skill index (capped at SKILL_INDEX_MAX
    bytes) and defers skill bodies, skill-gated custom tools and most MCP tools
    until a skill is invoked. A tool's exec.code runs server-side and never enters
    model context, so only its description + schema are counted here."""
    manifest = load_manifest()
    skills = sorted(manifest.get("skills", []))

    # Skill index: replicate SkillIndexBlock's greedy, sorted, byte-capped packing.
    used = shown = 0
    for n in skills:
        sep = 2 if shown > 0 else 0
        if used + sep + len(n) > SKILL_INDEX_MAX:
            break
        used += sep + len(n)
        shown += 1
    index = {"names": len(skills), "shown": shown, "hidden": len(skills) - shown,
             "bytes": used, "cap": SKILL_INDEX_MAX, "headroom": SKILL_INDEX_MAX - used}

    # Custom tools: always-on (deferred != true) vs deferred; visible = desc + schema.
    aon_n = aon_w = dfr_n = dfr_w = 0
    tool_dir = ROOT / "custom-tools"
    for f in (sorted(tool_dir.glob("*.json")) if tool_dir.is_dir() else []):
        try:
            t = json.loads(read_text(f))
        except Exception:
            continue
        w = len(t.get("description", "")) + len(json.dumps(t.get("schema", {}), ensure_ascii=False))
        if t.get("deferred"):
            dfr_n += 1; dfr_w += w
        else:
            aon_n += 1; aon_w += w
    tools = {"always_on_n": aon_n, "always_on_bytes": aon_w,
             "deferred_n": dfr_n, "deferred_bytes": dfr_w}

    # SKILL.md body sizes = per-invocation cost when that skill loads.
    skills_dir = ROOT / "skills"
    bodies = []
    for name in skills:
        p = skills_dir / name / "SKILL.md"
        if p.is_file():
            bodies.append((name, len(read_text(p).splitlines())))
    bodies.sort(key=lambda x: -x[1])
    return {"skill_index": index, "tools": tools, "skill_bodies": bodies,
            "mcps": len(manifest.get("mcps", []))}


def cmd_context_budget(args):
    r = context_budget()
    idx, t = r["skill_index"], r["tools"]
    print("ARTEX context budget (model-visible, under progressive disclosure)\n")
    print("Always-on cost (present on every turn):")
    print("  skill index : %d/%d bytes (~%d tokens), %d bytes headroom, %d/%d names shown"
          % (idx["bytes"], idx["cap"], idx["bytes"] // 4, idx["headroom"], idx["shown"], idx["names"]))
    if idx["hidden"]:
        fail("  skill index OVERFLOW: %d of %d names hidden behind \"(+N more)\" — shorten "
             "names or drop skills so the agent sees them all" % (idx["hidden"], idx["names"]))
    elif idx["headroom"] < 120:
        warn("  skill index near cap: %d bytes headroom (~%d more avg-length names) — adding "
             "skills will soon start hiding names" % (idx["headroom"], max(1, idx["headroom"] // 22)))
    print("  custom tools: %d always-on (%d bytes), %d deferred (%d bytes, revealed on skill load)"
          % (t["always_on_n"], t["always_on_bytes"], t["deferred_n"], t["deferred_bytes"]))
    if t["always_on_n"] == 0 and t["deferred_n"]:
        ok("  all custom tools deferred — zero always-on tool cost")
    print("  MCP presets : %d (skill-gated; unlocked on skill load)" % r["mcps"])
    aon = idx["bytes"] + t["always_on_bytes"]
    print("  => total always-on: ~%d bytes (~%d tokens)\n" % (aon, aon // 4))

    print("Per-invocation cost (only when that skill is loaded), heaviest SKILL.md:")
    for n, ln in r["skill_bodies"][:8]:
        print("  %s %4d lines  %s" % ("!" if ln > SKILL_BODY_WARN_LINES else " ", ln, n))
    extra = len(r["skill_bodies"]) - 8
    if extra > 0:
        print("    ... %d more" % extra)
    heavy = [n for n, ln in r["skill_bodies"] if ln > SKILL_BODY_WARN_LINES]
    if heavy:
        warn("%d SKILL.md over %d lines (heavy when invoked): %s — consider moving inlined "
             "scripts/tables into bundled files the skill reads on demand"
             % (len(heavy), SKILL_BODY_WARN_LINES, ", ".join(heavy)))
    else:
        ok("no SKILL.md body over %d lines" % SKILL_BODY_WARN_LINES)
    return 0


def cmd_apply_env(args):
    artex = find_artex(args.artex_dir)
    if not artex:
        fail("ARTEX checkout not found (pass --artex-dir or set ARTEX_DIR)")
        return 1
    res = apply_env_profile(artex, args.profile, force=args.force, dry_run=args.dry_run)
    if args.dry_run:
        info("dry-run: would apply %d key(s), skip %d, changed=%s" % (len(res["applied"]), len(res["skipped"]), res["changed"]))
    else:
        ok("env profile %s applied: %d set, %d kept, changed=%s" % (args.profile, len(res["applied"]), len(res["skipped"]), res["changed"]))
    if res["skipped"]:
        info("kept existing values: " + ", ".join(res["skipped"]))
    if not args.dry_run:
        state = load_state(artex)
        state["env_profile"] = args.profile
        save_state(artex, state)
    return 0


def strip_fingerprints(artex, dry_run=False):
    res = apply_env_profile(artex, "opsec", force=True, dry_run=dry_run)
    removed = []
    cfg_path = pathlib.Path(artex) / "config.json"
    cfg_changed = False
    if cfg_path.is_file():
        try:
            doc = json.loads(read_text(cfg_path))
            if isinstance(doc, dict):
                for key in ("task_user_agents", "assessment_identification"):
                    if key in doc:
                        doc.pop(key)
                        removed.append(key)
                if removed:
                    cfg_changed = True
                    if not dry_run:
                        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                        shutil.copy2(cfg_path, str(cfg_path) + ".arsenal.bak-" + ts)
                        cfg_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        except Exception as ex:
            warn("could not parse config.json (skipped): %s" % ex)
    return {"env": res, "config_removed": removed, "config_changed": cfg_changed}


def cmd_strip_fingerprints(args):
    artex = find_artex(args.artex_dir)
    if not artex:
        fail("ARTEX checkout not found (pass --artex-dir or set ARTEX_DIR)")
        return 1
    res = strip_fingerprints(artex, dry_run=args.dry_run)
    if args.dry_run:
        info("dry-run: would apply opsec profile (%d keys changed) and remove config keys: %s" % (len(res["env"]["applied"]), ", ".join(res["config_removed"]) or "none"))
        return 0
    ok("fingerprint strip complete: opsec profile applied (%d keys), config keys removed: %s" % (len(res["env"]["applied"]), ", ".join(res["config_removed"]) or "none"))
    state = load_state(artex)
    state["env_profile"] = "opsec"
    save_state(artex, state)
    findings, _, _ = audit_artex(artex)
    for level, msg in findings:
        (fail if level == "error" else warn)(msg)
    if not findings:
        ok("audit clean: no fingerprint or hardening findings")
    info("restart or recreate the ARTEX panel container so .env and config changes take effect")
    return 1 if any(level == "error" for level, _ in findings) else 0


def cmd_install(args):
    errors, warnings = validate_repo()
    for w in warnings:
        warn(w)
    if errors:
        for e in errors:
            fail(e)
        return 1
    artex = find_artex(args.artex_dir)
    if not artex:
        fail("ARTEX checkout not found; pass --artex-dir /path/to/ARTEX or set ARTEX_DIR")
        return 1
    ok("target ARTEX: %s" % artex)
    state = load_state(artex)
    if not args.no_env:
        res = apply_env_profile(artex, args.profile, force=args.force_env, dry_run=args.dry_run)
        info("env profile %s: %d set, %d kept (changed=%s)" % (args.profile, len(res["applied"]), len(res["skipped"]), res["changed"]))
        if not args.dry_run:
            state["env_profile"] = args.profile
    if not args.no_skills:
        res = install_skills(artex, force=args.force, dry_run=args.dry_run)
        info("skills: %d installed, %d replaced, %d skipped" % (len(res["installed"]), len(res["replaced"]), len(res["skipped"])))
        for s in res["skipped"]:
            warn("skipped " + s)
    token = args.token or os.environ.get("ARTEX_TOKEN") or ""
    if not token and args.token_file:
        token = read_text(args.token_file).strip()
    url = args.api_url or os.environ.get("ARTEX_URL") or "http://127.0.0.1:8787"
    api_ready = bool(token) and not args.dry_run
    if not api_ready:
        if not args.no_tools or not args.no_rules or not args.no_mcp or not args.no_visibility:
            warn("API token not provided: skipping custom tools, MCP presets, intercept rules and skill visibility (run again with --token or set ARTEX_TOKEN)")
    else:
        args.artex_dir = str(artex)
        if not args.no_tools:
            res = sync_tools(args)
            info("custom tools: %d created, %d updated, %d failed" % (len(res["created"]), len(res["updated"]), len(res["failed"])))
            for f in res["failed"]:
                warn(f)
        if not args.no_mcp:
            res = sync_mcp(args)
            info("MCP presets: %d created, %d updated, %d skipped, %d failed" % (len(res["created"]), len(res["updated"]), len(res["skipped"]), len(res["failed"])))
            for f in res["failed"]:
                warn(f)
        if not args.no_rules:
            res = sync_rules(args)
            info("intercept rules: %d created, %d updated, %d failed" % (len(res["created"]), len(res["updated"]), len(res["failed"])))
            for f in res["failed"]:
                warn(f)
        if not args.no_visibility:
            res = sync_visibility(args)
            for agent, status in res.items():
                info("visibility %s: %s" % (agent, status))
    if not args.dry_run:
        state["kit_version"] = load_manifest().get("version")
        state["installed_skills"] = sorted(set(state.get("installed_skills", [])) | set(load_manifest().get("skills", [])))
        save_state(artex, state)
    if not args.dry_run:
        ok("installation complete. Restart ARTEX to reload skills/env; custom tools and rules are live through the API.")
    else:
        ok("dry-run complete")
    return 0


def cmd_uninstall(args):
    artex = find_artex(args.artex_dir)
    if not artex:
        fail("ARTEX checkout not found")
        return 1
    state = load_state(artex)
    removed, missing = remove_skills(artex)
    env_path = artex / ".env"
    env_changed = False
    if env_path.is_file():
        text = read_text(env_path)
        new = strip_managed_block(text).rstrip() + "\n"
        if new != text:
            ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            shutil.copy2(env_path, str(env_path) + ".arsenal.bak-" + ts)
            env_path.write_text(new, encoding="utf-8")
            env_changed = True
    if args.tools:
        url, token = require_api(args)
        manifest = load_manifest()
        for name in manifest.get("custom_tools", []):
            code, body = api_request(url, token, "DELETE", "/api/tools/custom/" + name)
            if code == 200:
                info("deleted custom tool " + name)
    if args.rules:
        url, token = require_api(args)
        code, body = api_request(url, token, "GET", "/api/intercept/rules")
        if code == 200:
            for r in body.get("rules", []):
                if isinstance(r, dict) and str(r.get("name", "")).startswith("[arsenal] "):
                    api_request(url, token, "DELETE", "/api/intercept/rules/%s" % r.get("id"))
                    info("deleted rule " + str(r.get("name")))
    state_path = artex / STATE_NAME
    if state_path.is_file() and not args.keep_state:
        state_path.unlink()
    ok("uninstalled kit: %d skill(s) removed, env block removed=%s" % (len(removed), env_changed))
    return 0


def add_common(p, suppress=False):
    d = argparse.SUPPRESS if suppress else None
    p.add_argument("--artex-dir", default=d, help="path to the ARTEX checkout (default: auto-detect)")
    p.add_argument("--api-url", default=d, help="ARTEX API base URL (default: ARTEX_URL or http://127.0.0.1:8787)")
    p.add_argument("--token", default=d, help="ARTEX operator JWT (default: ARTEX_TOKEN)")
    p.add_argument("--token-file", default=d, help="file containing the operator JWT")
    p.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS if suppress else False, help="show actions without writing")


def build_parser():
    p = argparse.ArgumentParser(prog="artex-kit", description="ARTEX Arsenal Kit installer and manager")
    add_common(p, suppress=False)
    sub = p.add_subparsers(dest="command")

    for name, help_text in (
        ("validate", "validate the kit repository (skills, tools, presets, secrets)"),
        ("doctor", "check kit, ARTEX checkout, API and configuration"),
        ("status", "show installed kit status"),
        ("audit", "audit ARTEX env/config for fingerprints and hardening gaps"),
        ("context-budget", "report the kit's model-context footprint (skill index, tools, skill bodies)"),
        ("render-docs", "regenerate the catalog tables in README.md, docs/SKILLS.md, docs/CUSTOM_TOOLS.md and docs/MCP.md from the kit files"),
    ):
        sp = sub.add_parser(name, help=help_text)
        add_common(sp, suppress=True)

    ae = sub.add_parser("apply-env", help="apply an env profile to the ARTEX .env")
    add_common(ae, suppress=True)
    ae.add_argument("--profile", default="balanced", choices=PROFILES)
    ae.add_argument("--force", action="store_true", help="overwrite existing keys")

    ins = sub.add_parser("install", help="install skills, env profile, custom tools, MCP presets, rules and visibility")
    add_common(ins, suppress=True)
    ins.add_argument("--profile", default="balanced", choices=PROFILES)
    ins.add_argument("--force", action="store_true", help="overwrite conflicting skills")
    ins.add_argument("--force-env", action="store_true", help="overwrite existing env keys")
    ins.add_argument("--no-skills", action="store_true")
    ins.add_argument("--no-env", action="store_true")
    ins.add_argument("--no-tools", action="store_true")
    ins.add_argument("--no-mcp", action="store_true")
    ins.add_argument("--no-rules", action="store_true")
    ins.add_argument("--no-visibility", action="store_true")
    ins.add_argument("--agents", default=None, help="comma-separated agent keys for skill visibility")

    for name in ("sync-tools", "sync-mcp", "sync-rules"):
        sp = sub.add_parser(name)
        add_common(sp, suppress=True)
        if name == "sync-mcp":
            sp.add_argument("--force", action="store_true", help="update existing MCP presets")

    sv = sub.add_parser("sync-visibility", help="enable installed kit skills for selected agents")
    add_common(sv, suppress=True)
    sv.add_argument("--agents", default=None)

    sf = sub.add_parser("strip-fingerprints", help="apply the opsec profile and remove ARTEX assessment-label fingerprints from config.json")
    add_common(sf, suppress=True)

    un = sub.add_parser("uninstall", help="remove installed skills and managed env block")
    add_common(un, suppress=True)
    un.add_argument("--tools", action="store_true", help="also delete kit custom tools via API")
    un.add_argument("--rules", action="store_true", help="also delete kit intercept rules via API")
    un.add_argument("--keep-state", action="store_true")
    return p


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0].startswith("-"):
        argv.insert(0, "install")
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = args.command or "install"
    if cmd == "validate":
        return cmd_validate(args)
    if cmd == "doctor":
        return cmd_doctor(args)
    if cmd == "status":
        return cmd_status(args)
    if cmd == "audit":
        return cmd_audit(args)
    if cmd == "context-budget":
        return cmd_context_budget(args)
    if cmd == "render-docs":
        return cmd_render_docs(args)
    if cmd == "apply-env":
        return cmd_apply_env(args)
    if cmd == "install":
        return cmd_install(args)
    if cmd == "strip-fingerprints":
        return cmd_strip_fingerprints(args)
    if cmd == "sync-tools":
        res = sync_tools(args)
        print(json.dumps(res, indent=2))
        return 1 if res.get("failed") else 0
    if cmd == "sync-mcp":
        res = sync_mcp(args)
        print(json.dumps(res, indent=2))
        return 1 if res.get("failed") else 0
    if cmd == "sync-rules":
        res = sync_rules(args)
        print(json.dumps(res, indent=2))
        return 1 if res.get("failed") else 0
    if cmd == "sync-visibility":
        res = sync_visibility(args)
        print(json.dumps(res, indent=2))
        return 1 if any("failed" in str(v) for v in res.values()) else 0
    if cmd == "uninstall":
        return cmd_uninstall(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
