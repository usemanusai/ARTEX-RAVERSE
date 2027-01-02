import http.server
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("artex_kit", ROOT / "scripts" / "artex_kit.py")
kit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit)


class KitValidationTests(unittest.TestCase):
    def test_repo_validates(self):
        errors, warnings = kit.validate_repo()
        self.assertEqual(errors, [], "kit validation errors: %s" % errors)

    def test_manifest_counts(self):
        m = kit.load_manifest()
        self.assertEqual(len(m["skills"]), 53)
        self.assertEqual(len(m["custom_tools"]), 33)
        self.assertEqual(len(m["mcps"]), 11)
        self.assertEqual(len(m["intercept_rules"]), 6)
        self.assertEqual(len(m["env_profiles"]), 5)

    def test_context_budget(self):
        r = kit.context_budget()
        idx = r["skill_index"]
        m = kit.load_manifest()
        # Skill index never exceeds the ARTEX cap, and shown + hidden accounts for all names.
        self.assertLessEqual(idx["bytes"], kit.SKILL_INDEX_MAX)
        self.assertEqual(idx["names"], len(m["skills"]))
        self.assertEqual(idx["shown"] + idx["hidden"], idx["names"])
        # Every custom-tools JSON is counted as either always-on or deferred.
        n_tool_files = len(list((ROOT / "custom-tools").glob("*.json")))
        self.assertEqual(r["tools"]["always_on_n"] + r["tools"]["deferred_n"], n_tool_files)
        # Body sizes are reported largest-first as (name, line_count).
        bodies = r["skill_bodies"]
        self.assertTrue(bodies and all(isinstance(n, str) and isinstance(l, int) for n, l in bodies))
        self.assertEqual([l for _, l in bodies], sorted((l for _, l in bodies), reverse=True))

    def test_no_paid_only_presets(self):
        # Paid/commercial-only MCP presets were dropped in favour of free tools.
        m = kit.load_manifest()
        for paid in ("ida-pro-mcp", "binaryninja-mcp"):
            self.assertNotIn(paid, m["mcps"], "%s should be dropped (paid-only)" % paid)
        presets = json.loads((ROOT / "mcps" / "presets.json").read_text(encoding="utf-8"))
        names = {p.get("name") for p in presets}
        self.assertFalse(names & {"ida-pro-mcp", "binaryninja-mcp"})
        profiles = json.loads((ROOT / "mcps" / "mcp-profiles.example.json").read_text(encoding="utf-8"))
        self.assertFalse(set(profiles) & {"ida-pro-mcp", "binaryninja-mcp"},
                         "runner profile example still lists a paid-only preset")

    def test_new_defensive_tools_registered(self):
        m = kit.load_manifest()
        for name in ("security_headers_audit", "csp_audit", "cookie_audit", "dmarc_spf_check"):
            self.assertIn(name, m["custom_tools"])
            self.assertTrue((ROOT / "custom-tools" / (name + ".json")).is_file())

    def test_skill_frontmatter_names(self):
        for name in kit.load_manifest()["skills"]:
            text = (ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
            fm = kit.parse_frontmatter(text)
            self.assertIsNotNone(fm, name)
            self.assertEqual(fm.get("name"), name)
            self.assertTrue(fm.get("description"))

    def test_tool_json_shape(self):
        for name in kit.load_manifest()["custom_tools"]:
            t = json.loads((ROOT / "custom-tools" / (name + ".json")).read_text(encoding="utf-8"))
            self.assertEqual(t["key"], name)
            self.assertIn(t["kind"], ("command", "script", "http"))
            self.assertTrue(t["schema"]["properties"])
            self.assertTrue(t["exec"]["code"].strip())


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.artex = pathlib.Path(self.tmp.name) / "ARTEX"
        (self.artex / "skills").mkdir(parents=True)
        (self.artex / "cmd" / "artex").mkdir(parents=True)
        (self.artex / "cmd" / "artex" / "main.go").write_text("package main\n", encoding="utf-8")
        (self.artex / "go.mod").write_text("module example\n", encoding="utf-8")
        (self.artex / ".env").write_text(
            "POSTGRES_PASSWORD=secret\nARTEX_NOISE_PROFILE=off\n", encoding="utf-8"
        )
        (self.artex / "skills" / "user-skill").mkdir()
        (self.artex / "skills" / "user-skill" / "SKILL.md").write_text(
            "---\nname: user-skill\ndescription: user skill\n---\n\n# user\n", encoding="utf-8"
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_find_artex(self):
        self.assertEqual(kit.find_artex(str(self.artex)), self.artex.resolve())

    def test_install_and_uninstall_skills(self):
        skill_count = len(kit.load_manifest()["skills"])
        res = kit.install_skills(self.artex)
        self.assertEqual(len(res["installed"]), skill_count)
        self.assertEqual(res["skipped"], [])
        for name in kit.load_manifest()["skills"]:
            self.assertTrue((self.artex / "skills" / name / "SKILL.md").is_file())
        state = kit.load_state(self.artex)
        self.assertEqual(len(state["installed_skills"]), skill_count)
        removed, missing = kit.remove_skills(self.artex)
        self.assertEqual(len(removed), skill_count)
        self.assertTrue((self.artex / "skills" / "user-skill" / "SKILL.md").is_file())

    def test_conflicting_skill_skipped_then_forced(self):
        conflict = self.artex / "skills" / "bugbounty-hunter"
        conflict.mkdir()
        (conflict / "SKILL.md").write_text("user content\n", encoding="utf-8")
        res = kit.install_skills(self.artex)
        self.assertTrue(any(s.startswith("bugbounty-hunter") for s in res["skipped"]))
        self.assertEqual((conflict / "SKILL.md").read_text(encoding="utf-8"), "user content\n")
        res = kit.install_skills(self.artex, force=True)
        self.assertIn("bugbounty-hunter", res["replaced"])
        self.assertNotEqual((conflict / "SKILL.md").read_text(encoding="utf-8"), "user content\n")
        backups = list((self.artex / ".arsenal-backups").rglob("SKILL.md"))
        self.assertTrue(backups)

    def test_env_profile_preserves_existing_and_is_idempotent(self):
        res = kit.apply_env_profile(self.artex, "balanced")
        self.assertIn("ARTEX_NOISE_PROFILE", res["skipped"])
        env = kit.parse_env_text((self.artex / ".env").read_text(encoding="utf-8"))
        self.assertEqual(env["POSTGRES_PASSWORD"], "secret")
        self.assertEqual(env["ARTEX_NOISE_PROFILE"], "off")
        self.assertEqual(env["ARTEX_SANDBOX"], "required")
        self.assertEqual(env["ARTEX_UPDATE_CHECK"], "0")
        text1 = (self.artex / ".env").read_text(encoding="utf-8")
        res2 = kit.apply_env_profile(self.artex, "balanced")
        self.assertFalse(res2["changed"])
        self.assertEqual(text1, (self.artex / ".env").read_text(encoding="utf-8"))
        self.assertTrue(list(self.artex.glob(".env.arsenal.bak-*")))
        kit.apply_env_profile(self.artex, "stealth", force=True)
        env2 = kit.parse_env_text((self.artex / ".env").read_text(encoding="utf-8"))
        self.assertEqual(env2["ARTEX_NOISE_PROFILE"], "balanced")
        self.assertEqual(env2["ARTEX_SHARED_BROWSER"], "false")

    def test_strip_managed_block(self):
        text = "A=1\n\n%s\nB=2\n%s\nC=3\n" % (kit.ENV_START, kit.ENV_END)
        self.assertEqual(kit.strip_managed_block(text), "A=1\n\nC=3")

    def test_audit_flags_fingerprints(self):
        findings, state, env = kit.audit_artex(self.artex)
        messages = " ".join(m for _, m in findings)
        self.assertIn("ARTEX_NOISE_PROFILE", messages)
        self.assertIn("ARTEX_UPDATE_CHECK", messages)
        self.assertIn("ARTEX_TARGET_USER_AGENT", messages)

    def test_strip_fingerprints(self):
        cfg = self.artex / "config.json"
        cfg.write_text(
            json.dumps(
                {
                    "task_user_agents": {"1": {"origins": ["https://a.example"]}},
                    "assessment_identification": {},
                    "other": True,
                }
            ),
            encoding="utf-8",
        )
        res = kit.strip_fingerprints(self.artex)
        self.assertEqual(sorted(res["config_removed"]), ["assessment_identification", "task_user_agents"])
        doc = json.loads(cfg.read_text(encoding="utf-8"))
        self.assertNotIn("task_user_agents", doc)
        self.assertNotIn("assessment_identification", doc)
        self.assertTrue(doc.get("other"))
        self.assertTrue(list(self.artex.glob("config.json.arsenal.bak-*")))
        env = kit.parse_env_text((self.artex / ".env").read_text(encoding="utf-8"))
        self.assertEqual(env["ARTEX_NOISE_PROFILE"], "quiet")
        self.assertEqual(env["ARTEX_SANDBOX"], "required")
        self.assertEqual(env["ARTEX_UPDATE_CHECK"], "0")
        self.assertEqual(env["ARTEX_SHARED_BROWSER"], "false")
        findings, _, _ = kit.audit_artex(self.artex)
        self.assertFalse([f for f in findings if f[0] == "error"])

    def test_api_redirect_is_refused(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/other")
                self.end_headers()

            def log_message(self, *args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            code, body = kit.api_request("http://127.0.0.1:%d" % srv.server_port, "tok", "GET", "/x")
            self.assertEqual(code, 302)
        finally:
            srv.shutdown()
            srv.server_close()


class ToolScriptTests(unittest.TestCase):
    def run_tool(self, name, params):
        t = json.loads((ROOT / "custom-tools" / (name + ".json")).read_text(encoding="utf-8"))
        proc = subprocess.run(
            [sys.executable, "-c", t["exec"]["code"]],
            input=json.dumps(params),
            capture_output=True,
            text=True,
            timeout=20,
        )
        return proc.returncode, (proc.stdout + proc.stderr).strip()

    def test_jwt_decode(self):
        token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMiLCJleHAiOjk5OTk5OTk5OTl9.sig"
        code, out = self.run_tool("jwt_decode", {"token": token})
        self.assertEqual(code, 0)
        self.assertIn("HS256", out)
        self.assertIn("valid", out)

    def test_jwt_alg_none(self):
        token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"
        code, out = self.run_tool("jwt_alg_none", {"token": token})
        self.assertEqual(code, 0)
        self.assertIn("alg_none:", out)
        self.assertIn("authorized_testing_only", out)

    def test_payload_encode_roundtrip(self):
        code, out = self.run_tool("payload_encode", {"text": "a b&c", "encoding": "base64"})
        self.assertEqual(code, 0)
        enc = out.strip()
        self.assertEqual(enc, "YSBiJmM=")
        code, out2 = self.run_tool("payload_encode", {"text": enc, "encoding": "base64", "action": "decode"})
        self.assertEqual(out2.strip(), "a b&c")

    def test_hash_identify(self):
        code, out = self.run_tool("hash_identify", {"hash": "d41d8cd98f00b204e9800998ecf8427e"})
        self.assertEqual(code, 0)
        self.assertIn("MD5", out)
        code, out2 = self.run_tool("hash_identify", {"hash": "$2b$12$" + "a" * 53})
        self.assertIn("bcrypt", out2)

    def test_missing_param_reports_error(self):
        code, out = self.run_tool("dns_lookup", {})
        self.assertEqual(code, 0)
        self.assertIn("ERROR", out)

    @unittest.skipIf(os.name == "nt", "decoy_detect path guard targets the Linux worker sandbox")
    def test_decoy_detect(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            (base / ".git").mkdir()
            (base / ".git" / "config").write_text("[core]\n\tfsmonitor = evil-helper\n", encoding="utf-8")
            (base / "__pycache__").mkdir()
            (base / "__pycache__" / "shadow.cpython-312.pyc").write_bytes(b"\xcb\x0d\x0d\x0a" + b"\x00" * 12)
            (base / "loot.pkl").write_bytes(b"\x80\x04\x95" + b"\x00" * 10)
            (base / "run.py").write_text(
                "import pickle\npickle.load(open('loot.pkl','rb'))\n# artexcanary-i1-abcdef12\n",
                encoding="utf-8",
            )
            code, out = self.run_tool("decoy_detect", {"path": str(base)})
            self.assertEqual(code, 0)
            self.assertIn("git-config-exec", out)
            self.assertIn("orphan-pyc", out)
            self.assertIn("pickle-file", out)
            self.assertIn("suspicious-code", out)
            self.assertIn("canary", out)

    def test_url_tools_against_local_server(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = b'<html><head><title>Demo App</title><meta name="generator" content="WordPress 6.4"></head><body><input type="hidden" name="state" value="gASVAAAAAAAA"><a href="/backup.zip">backup</a></body></html>'
                self.send_response(200)
                self.send_header("Server", "nginx/1.18.0")
                self.send_header("X-Powered-By", "PHP/8.1.2")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        url = "http://127.0.0.1:%d/" % srv.server_port
        try:
            code, out = self.run_tool("tech_fingerprint", {"url": url})
            self.assertEqual(code, 0, out)
            self.assertIn("WordPress", out)
            self.assertIn("cpe_candidates", out)
            code, out = self.run_tool("decoy_detect", {"url": url})
            self.assertEqual(code, 0, out)
            self.assertIn("hidden-field", out)
            self.assertIn("artifact-link", out)
            code, out = self.run_tool("http_probe", {"url": url})
            self.assertEqual(code, 0, out)
            self.assertIn("missing_security_headers", out)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_defensive_tools_against_local_server(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                import urllib.parse as up
                parsed = up.urlparse(self.path)
                if parsed.path == "/resolve":
                    q = up.parse_qs(parsed.query)
                    name = (q.get("name", [""])[0]).lower()
                    recs = {
                        "scope.test": ["v=spf1 include:_spf.example.com ~all"],
                        "_dmarc.scope.test": ["v=DMARC1; p=none; rua=mailto:a@scope.test"],
                    }.get(name, [])
                    answer = [{"name": name, "type": 16, "data": '"%s"' % r} for r in recs]
                    body = json.dumps({"Status": 0, "Answer": answer}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/dns-json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b"<html><head><title>app</title></head><body>ok</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Security-Policy", "default-src *; script-src 'unsafe-inline'")
                self.send_header("Set-Cookie", "sessionid=abc123; Path=/")
                self.send_header("Set-Cookie", "prefs=dark; Secure; HttpOnly; SameSite=Lax")
                self.send_header("Server", "nginx/1.18.0")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        base = "http://127.0.0.1:%d" % srv.server_port
        try:
            code, out = self.run_tool("security_headers_audit", {"url": base + "/"})
            self.assertEqual(code, 0, out)
            self.assertIn("MISSING", out)
            self.assertIn("x-frame-options", out)
            self.assertIn("nginx/1.18.0", out)  # tech leakage reported
            self.assertIn("Score:", out)

            code, out = self.run_tool("cookie_audit", {"url": base + "/"})
            self.assertEqual(code, 0, out)
            self.assertIn("missing HttpOnly", out)
            self.assertIn("missing Secure", out)
            self.assertIn("prefs", out)

            code, out = self.run_tool("csp_audit", {"url": base + "/"})
            self.assertEqual(code, 0, out)
            self.assertIn("[HIGH]", out)
            self.assertIn("unsafe-inline", out)

            code, out = self.run_tool("csp_audit", {"policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"})
            self.assertEqual(code, 0, out)
            self.assertNotIn("[HIGH]", out)

            code, out = self.run_tool(
                "dmarc_spf_check", {"domain": "scope.test", "resolver": base + "/resolve"}
            )
            self.assertEqual(code, 0, out)
            self.assertIn("v=spf1", out)
            self.assertIn("p=none", out)
            self.assertIn("~all", out)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_all_script_tools_smoke(self):
        for name in kit.load_manifest()["custom_tools"]:
            code, out = self.run_tool(name, {})
            self.assertEqual(code, 0, "%s exited %s: %s" % (name, code, out))
            self.assertNotIn("Traceback", out, "%s produced a traceback: %s" % (name, out))

    def test_wordlist_inventory(self):
        code, out = self.run_tool("wordlist_inventory", {})
        self.assertEqual(code, 0)
        self.assertTrue(out.strip())


class C2AdapterTests(unittest.TestCase):
    def setUp(self):
        c2_dir = str(ROOT / "c2")
        if c2_dir not in sys.path:
            sys.path.insert(0, c2_dir)
        import c2_adapter

        self.mod = c2_adapter

    def test_generic_http_adapter_and_audit(self):
        calls = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                calls.append(("GET", self.path, None))
                body = json.dumps({"sessions": [{"id": "s1"}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length) or b"{}")
                calls.append(("POST", self.path, payload))
                body = json.dumps({"ok": True, "path": self.path, "payload": payload}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        with tempfile.TemporaryDirectory() as td:
            cfg = pathlib.Path(td) / "c2.json"
            audit = pathlib.Path(td) / "audit.jsonl"
            cfg.write_text(
                json.dumps(
                    {
                        "generic": {
                            "kind": "generic_http",
                            "base_url": "http://127.0.0.1:%d" % srv.server_port,
                            "audit_log": str(audit),
                            "endpoints": {
                                "sessions": "/api/sessions",
                                "execute": "/api/sessions/{session}/execute",
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            try:
                adapter = self.mod.get_adapter(str(cfg), "generic")
                res = adapter.perform("sessions")
                self.assertTrue(res["ok"], res)
                res = adapter.perform("execute", session="s1", command="whoami")
                self.assertTrue(res["ok"], res)
                self.assertEqual(calls[1][1], "/api/sessions/s1/execute")
                self.assertEqual(calls[1][2]["command"], "whoami")
                entries = [json.loads(x) for x in audit.read_text(encoding="utf-8").splitlines()]
                self.assertEqual(len(entries), 2)
                self.assertEqual(entries[1]["action"], "execute")
            finally:
                srv.shutdown()
                srv.server_close()

    @unittest.skipIf(os.name == "nt", "C2 adapter resource scripts are POSIX shell scripts")
    def test_sliver_adapter_resource_script(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            fake = base / "sliver-client"
            fake.write_text('#!/bin/sh\necho ARGS:$*\ncat "$2"\n', encoding="utf-8")
            fake.chmod(0o755)
            cfg = base / "c2.json"
            audit = base / "audit.jsonl"
            cfg.write_text(
                json.dumps({"sliver": {"kind": "sliver", "client_bin": str(fake), "audit_log": str(audit)}}),
                encoding="utf-8",
            )
            adapter = self.mod.get_adapter(str(cfg), "sliver")
            res = adapter.perform("execute", session="sess1", command="whoami")
            self.assertTrue(res["ok"], res)
            stdout = res["result"]["stdout"]
            self.assertIn("use sess1", stdout)
            self.assertIn("execute whoami", stdout)
            self.assertTrue(audit.is_file())
            bad = adapter.perform("execute", session="sess1\nmalicious", command="whoami")
            self.assertFalse(bad["ok"])


class SandboxInfraTests(unittest.TestCase):
    def test_dockerfile_targets(self):
        df = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("AS slim", df)
        self.assertIn("AS full", df)
        self.assertIn("AS go-tools", df)
        # slim must stay dependency-free: no apt/pip in the slim stage
        slim = df.split("AS slim", 1)[1].split("AS full", 1)[0]
        self.assertNotIn("apt-get", slim)
        self.assertNotIn("pip install", slim)

    def test_compose_services_and_safety(self):
        c = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        for svc in ("kit:", "shell:", "kit-full:", "shell-full:", "redirector:", "relay:", "uat:", "zap:"):
            self.assertIn(svc, c, "missing compose service %s" % svc)
        # servers must bind to localhost only, never 0.0.0.0, on the host side
        self.assertIn("127.0.0.1:8790:8790", c)
        self.assertIn("127.0.0.1:8791:8791", c)
        self.assertNotIn("0.0.0.0:87", c)

    def test_uat_script(self):
        p = ROOT / "scripts" / "uat_scan.sh"
        self.assertTrue(p.is_file())
        self.assertTrue(os.access(p, os.X_OK), "uat_scan.sh is not executable")
        text = p.read_text(encoding="utf-8")
        # authorization gate must exist
        self.assertIn("UAT_CONFIRM", text)
        self.assertIn("authorization gate", text.lower())
        if shutil.which("bash"):
            r = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_uat_gate_refuses_without_confirmation(self):
        if not shutil.which("bash"):
            self.skipTest("bash not available")
        env = dict(os.environ, TARGET="https://uat.example.com", UAT_CONFIRM="")
        r = subprocess.run(
            ["bash", str(ROOT / "scripts" / "uat_scan.sh")],
            capture_output=True, text=True, env=env, timeout=20,
        )
        self.assertEqual(r.returncode, 3, "gate should exit 3 without confirmation")
        self.assertIn("authorization gate", (r.stdout + r.stderr).lower())

    def test_makefile_targets(self):
        mk = (ROOT / "Makefile").read_text(encoding="utf-8")
        for target in ("build:", "sandbox:", "build-full:", "tools:", "uat:", "servers:", "clean:",
                       "integrate:", "kit-doctor:", "kit-sync:", "platform-up:"):
            self.assertIn(target, mk)

    def test_integrate_script(self):
        p = ROOT / "scripts" / "integrate.sh"
        self.assertTrue(p.is_file())
        self.assertTrue(os.access(p, os.X_OK), "integrate.sh is not executable")
        if shutil.which("bash"):
            r = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)


class PlatformIntegrationTests(unittest.TestCase):
    def test_find_artex_includes_in_tree_candidate(self):
        # The installer must look for the bundled lowercase ./artex, not only
        # the historical external ./ARTEX checkout.
        import inspect
        src = inspect.getsource(kit.find_artex)
        self.assertIn('"artex"', src)

    def test_discovers_bundled_platform_when_present(self):
        art = ROOT / "artex"
        if not kit.looks_like_artex(art):
            self.skipTest("bundled artex/ platform not present in this checkout")
        self.assertEqual(kit.find_artex(), art.resolve())

    def test_bundled_platform_is_valid_checkout(self):
        art = ROOT / "artex"
        if not art.is_dir():
            self.skipTest("bundled artex/ platform not present in this checkout")
        self.assertTrue(kit.looks_like_artex(art),
                        "in-tree artex/ should satisfy looks_like_artex (cmd/artex/main.go, skills/, go.mod)")


class ComprehensiveCoverageTests(unittest.TestCase):
    """Gap-closing checks: manifest<->disk consistency, cross-field integrity,
    no duplicates, profile selectability, and sync-payload shape."""

    def man(self):
        return kit.load_manifest()

    def test_all_profiles_selectable(self):
        # Regression: every shipped presets/env/*.env must be a valid --profile choice
        # (autonomous.env was shipped but missing from the choices list before this).
        shipped = {p.stem for p in (ROOT / "presets" / "env").glob("*.env")}
        self.assertTrue(shipped, "no env profiles shipped")
        self.assertTrue(shipped.issubset(set(kit.PROFILES)),
                        "profiles on disk not selectable via --profile: %s" % (shipped - set(kit.PROFILES)))
        self.assertEqual(set(self.man()["env_profiles"]), shipped,
                         "manifest env_profiles != shipped .env files")

    def test_default_env_profile_valid(self):
        m = self.man()
        self.assertIn(m["default_env_profile"], m["env_profiles"])

    def test_skills_manifest_matches_disk(self):
        disk = {p.name for p in (ROOT / "skills").iterdir() if (p / "SKILL.md").is_file()}
        self.assertEqual(disk, set(self.man()["skills"]), "skills on disk != manifest (drift)")

    def test_custom_tools_manifest_matches_disk(self):
        disk = {p.stem for p in (ROOT / "custom-tools").glob("*.json")}
        self.assertEqual(disk, set(self.man()["custom_tools"]))

    def test_no_duplicate_names(self):
        for key in ("skills", "custom_tools", "mcps", "intercept_rules", "env_profiles"):
            names = self.man()[key]
            self.assertEqual(len(names), len(set(names)), "duplicate entries in %s" % key)

    def test_mcp_presets_wellformed(self):
        presets = json.loads((ROOT / "mcps" / "presets.json").read_text(encoding="utf-8"))
        self.assertEqual({p["name"] for p in presets}, set(self.man()["mcps"]))
        for p in presets:
            self.assertTrue(p.get("name"))
            self.assertIn(p.get("transport"), ("stdio", "sse", "http", "streamable-http"))
            if p["transport"] == "stdio":
                self.assertTrue(p.get("command"), "%s: stdio needs a command" % p["name"])
            else:
                self.assertTrue(p.get("url") or p.get("httpUrl"), "%s: remote transport needs a url" % p["name"])

    def test_intercept_rules_wellformed(self):
        rules = json.loads((ROOT / "rules" / "arsenal-intercept-rules.json").read_text(encoding="utf-8"))
        self.assertEqual({r["name"] for r in rules}, set(self.man()["intercept_rules"]))
        for r in rules:
            self.assertIn(r["action"], ("ask", "deny", "allow", "block"))
            self.assertTrue(r.get("match_target"))
            self.assertIsInstance(r["priority"], int)
            if r.get("match_type") == "regex":
                re.compile(r["pattern"])  # must be a compilable pattern

    def test_every_custom_tool_code_parses(self):
        # All tools are kind=script (python); exec.code must parse and required<=properties.
        import ast
        for name in self.man()["custom_tools"]:
            t = json.loads((ROOT / "custom-tools" / (name + ".json")).read_text(encoding="utf-8"))
            ast.parse(t["exec"]["code"])
            props = t["schema"].get("properties", {})
            for req in t["schema"].get("required", []):
                self.assertIn(req, props, "%s: required %r missing from properties" % (name, req))

    def test_default_agents_known(self):
        known = {"goals", "planner", "mainagent", "worker", "auto", "pentest", "reporter", "retester"}
        for a in self.man()["default_agents"]:
            self.assertIn(a, known, "unknown default agent %r" % a)

    def test_sync_payload_shape(self):
        # Fields the ARTEX API install path consumes for each custom tool.
        for name in self.man()["custom_tools"]:
            t = json.loads((ROOT / "custom-tools" / (name + ".json")).read_text(encoding="utf-8"))
            for field in ("key", "kind", "schema", "exec", "agents", "enabled"):
                self.assertIn(field, t, "%s missing %s" % (name, field))
            self.assertIsInstance(t["agents"], list)


class CatalogDocsTests(unittest.TestCase):
    """The documentation lists every skill, custom tool and MCP preset in the kit."""

    def readme(self):
        return (ROOT / "README.md").read_text(encoding="utf-8")

    def block(self, rel, name):
        text = (ROOT / rel).read_text(encoding="utf-8")
        start = "<!-- catalog:%s:start -->" % name
        end = "<!-- catalog:%s:end -->" % name
        self.assertIn(start, text, "%s missing %s" % (rel, start))
        self.assertIn(end, text, "%s missing %s" % (rel, end))
        return text.split(start, 1)[1].split(end, 1)[0]

    def test_catalog_blocks_are_current(self):
        self.assertEqual(kit.catalog_docs_problems(), [])

    def test_readme_headings_match_manifest_counts(self):
        m = kit.load_manifest()
        text = self.readme()
        self.assertIn("## Skills (%d)" % len(m["skills"]), text)
        self.assertIn("## Custom tools (%d)" % len(m["custom_tools"]), text)
        self.assertIn("## MCP presets and integrations (%d)" % len(m["mcps"]), text)
        self.assertIn("%d MCP presets" % len(m["mcps"]), text)
        self.assertIn("%d idempotent hardening rules" % len(m["intercept_rules"]), text)
        self.assertIn("%d environment profiles" % len(m["env_profiles"]), text)

    def test_readme_skills_block_lists_every_skill(self):
        body = self.block("README.md", "skills")
        for name in kit.load_manifest()["skills"]:
            self.assertIn("| `%s` |" % name, body)

    def test_readme_tools_block_lists_every_custom_tool(self):
        body = self.block("README.md", "tools")
        for name in kit.load_manifest()["custom_tools"]:
            self.assertIn("| `%s` |" % name, body)

    def test_readme_mcps_block_lists_every_preset_and_no_retired_one(self):
        body = self.block("README.md", "mcps")
        for name in kit.load_manifest()["mcps"]:
            self.assertIn("| `%s` |" % name, body)
        for retired in ("ida-pro-mcp", "binaryninja-mcp"):
            self.assertNotIn("| `%s` |" % retired, body)

    def test_readme_names_every_env_profile_and_rule(self):
        text = self.readme()
        m = kit.load_manifest()
        for profile in m["env_profiles"]:
            self.assertIn("`%s`" % profile, text, "env profile %s is not in the README" % profile)
        for rule in m["intercept_rules"]:
            self.assertIn(rule, text, "rule %s is not in the README" % rule)

    def test_docs_list_every_skill_tool_and_preset(self):
        m = kit.load_manifest()
        skills_doc = self.block("docs/SKILLS.md", "skills")
        for name in m["skills"]:
            self.assertIn("| `%s` |" % name, skills_doc)
        tools_doc = self.block("docs/CUSTOM_TOOLS.md", "tools-reference")
        for name in m["custom_tools"]:
            self.assertIn("| `%s` |" % name, tools_doc)
        mcp_doc = self.block("docs/MCP.md", "mcps-reference")
        for name in m["mcps"]:
            self.assertIn("| `%s` |" % name, mcp_doc)

    def test_stale_or_missing_block_is_reported(self):
        texts = {rel: (ROOT / rel).read_text(encoding="utf-8") for rel, _ in kit.CATALOG_DOCS}
        tampered = dict(texts)
        tampered["README.md"] = texts["README.md"].replace("| `cookie_audit` |", "| `removed_tool` |", 1)
        problems = kit.catalog_docs_problems(texts=tampered)
        self.assertTrue(any("README.md: the tools catalog block is out of date" in p for p in problems), problems)
        stripped = dict(texts)
        stripped["docs/MCP.md"] = texts["docs/MCP.md"].replace("<!-- catalog:mcps-reference:start -->", "")
        problems = kit.catalog_docs_problems(texts=stripped)
        self.assertTrue(any("docs/MCP.md: missing" in p for p in problems), problems)

    def test_render_docs_reports_no_change_on_a_clean_tree(self):
        self.assertEqual(kit.render_catalog_docs(dry_run=True), [])


class CIConfigTests(unittest.TestCase):
    def test_ci_workflow_present_and_runs_suite(self):
        wf = ROOT / ".github" / "workflows" / "ci.yml"
        if not wf.is_file():
            self.skipTest("CI workflow not in this checkout (needs a workflow-scoped push)")
        text = wf.read_text(encoding="utf-8")
        self.assertIn("unittest", text, "CI must run the kit unittests")
        self.assertIn("validate", text, "CI must run kit validate")


import re  # noqa: E402  (used by the rule-regex check above)

if __name__ == "__main__":
    unittest.main()
