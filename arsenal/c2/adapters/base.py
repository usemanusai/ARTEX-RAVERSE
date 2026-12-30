import datetime
import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request


def expand_env(value):
    if isinstance(value, str):
        return os.path.expandvars(value)
    if isinstance(value, list):
        return [expand_env(v) for v in value]
    if isinstance(value, dict):
        return {k: expand_env(v) for k, v in value.items()}
    return value


def check_single_line(name, value):
    if value is None:
        return ""
    value = str(value)
    if any(ord(c) < 32 for c in value):
        raise ValueError("%s must not contain control characters or newlines" % name)
    return value


def mask_arg(key, value):
    if re.search(r"(?i)(token|secret|password|passwd|api[_-]?key|authorization|cookie)", str(key)):
        return "***"
    return value


class C2Error(Exception):
    pass


class Adapter:
    def __init__(self, name, cfg):
        self.name = name
        self.cfg = expand_env(cfg or {})
        self.timeout = int(self.cfg.get("timeout_seconds", 60) or 60)
        self.audit_path = self.cfg.get("audit_log") or os.environ.get("ARTEX_C2_AUDIT_LOG") or "c2-audit.jsonl"

    def audit(self, action, args, ok, result, error):
        entry = {
            "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "c2": self.name,
            "action": action,
            "args": {k: mask_arg(k, v) for k, v in (args or {}).items()},
            "ok": bool(ok),
            "error": error,
            "result": result if isinstance(result, (dict, list, str, int, float, bool, type(None))) else str(result),
        }
        try:
            parent = os.path.dirname(os.path.abspath(self.audit_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(self.audit_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def perform(self, action, **kwargs):
        fn = getattr(self, action, None)
        if fn is None:
            return {"ok": False, "c2": self.name, "action": action, "error": "unsupported action"}
        try:
            result = fn(**kwargs)
            self.audit(action, kwargs, True, result, None)
            return {"ok": True, "c2": self.name, "action": action, "result": result}
        except Exception as ex:
            self.audit(action, kwargs, False, None, str(ex))
            return {"ok": False, "c2": self.name, "action": action, "error": str(ex)}

    def run_cli(self, argv, timeout=None):
        timeout = timeout or self.timeout
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            return {"exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr, "argv0": argv[0] if argv else ""}
        except FileNotFoundError:
            raise C2Error("command not found: %s" % (argv[0] if argv else ""))
        except subprocess.TimeoutExpired:
            raise C2Error("command timed out after %ss" % timeout)
        except Exception as ex:
            raise C2Error(str(ex))


class EndpointAdapter(Adapter):
    default_endpoints = {}

    def endpoints(self):
        eps = dict(self.default_endpoints)
        eps.update(self.cfg.get("endpoints") or {})
        return eps

    def token(self):
        env_name = self.cfg.get("token_env")
        if env_name:
            return os.environ.get(env_name, "")
        return self.cfg.get("token", "")

    def http_json(self, method, action, values=None, payload=None):
        base = self.cfg.get("base_url", "").rstrip("/")
        if not base:
            raise C2Error("base_url is not configured")
        endpoint = self.endpoints().get(action)
        if not endpoint:
            raise C2Error("endpoint for %s is not configured" % action)
        path = endpoint
        for k, v in (values or {}).items():
            path = path.replace("{" + k + "}", urllib.parse.quote(str(v), safe=""))
        url = base + path
        headers = {"Accept": "application/json", "User-Agent": "artex-c2-adapter/1.0"}
        tok = self.token()
        if tok:
            headers["Authorization"] = "Bearer " + tok
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        ctx = None
        if str(self.cfg.get("verify_tls", True)).lower() in ("0", "false", "no"):
            import ssl
            ctx = ssl._create_unverified_context()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:
                raw = resp.read().decode("utf-8", "replace")
                try:
                    body = json.loads(raw) if raw.strip() else {}
                except Exception:
                    body = raw
                return {"status": resp.status, "body": body}
        except urllib.error.HTTPError as ex:
            raw = ex.read().decode("utf-8", "replace")
            raise C2Error("HTTP %s: %s" % (ex.code, raw[:500]))
        except Exception as ex:
            raise C2Error(str(ex))

    def cli_map(self, action, values):
        cmap = self.cfg.get("command_map") or {}
        if action in cmap:
            argv = list(cmap[action])
            argv = [str(a).format(**values) for a in argv]
            bin_override = self.cfg.get("cli_bin")
            if bin_override:
                argv = [bin_override] + argv
            return argv
        return None

    def _http_or_cli(self, action, method, values=None, payload=None, cli_values=None):
        if str(self.cfg.get("mode", "http")).lower() == "cli":
            argv = self.cli_map(action, cli_values or values or {})
            if argv is None:
                raise C2Error("cli mode: command_map missing action %s" % action)
            for v in argv:
                check_single_line("argument", v)
            return self.run_cli(argv)
        return self.http_json(method, action, values=values, payload=payload)

    def status(self):
        return self._http_or_cli("status", "GET")

    def sessions(self):
        return self._http_or_cli("sessions", "GET")

    def listeners(self):
        return self._http_or_cli("listeners", "GET")

    def execute(self, session, command):
        check_single_line("session", session)
        check_single_line("command", command)
        if not session or not command:
            raise C2Error("session and command are required")
        return self._http_or_cli(
            "execute", "POST",
            values={"session": session},
            payload={"session": session, "command": command},
            cli_values={"session": session, "command": command},
        )

    def upload(self, session, local, remote):
        check_single_line("session", session)
        check_single_line("local", local)
        check_single_line("remote", remote)
        return self._http_or_cli(
            "upload", "POST",
            values={"session": session},
            payload={"session": session, "local": local, "remote": remote},
            cli_values={"session": session, "local": local, "remote": remote},
        )

    def download(self, session, remote, local):
        check_single_line("session", session)
        check_single_line("remote", remote)
        check_single_line("local", local)
        return self._http_or_cli(
            "download", "POST",
            values={"session": session},
            payload={"session": session, "remote": remote, "local": local},
            cli_values={"session": session, "remote": remote, "local": local},
        )

    def generate(self, protocol="https", host="", port=443, os_name="linux", arch="amd64", save="", fmt=""):
        for k, v in (("protocol", protocol), ("host", host), ("os", os_name), ("arch", arch), ("save", save)):
            check_single_line(k, v)
        if not host:
            raise C2Error("host is required")
        try:
            port = int(port)
        except Exception:
            raise C2Error("port must be an integer")
        payload = {"protocol": protocol, "host": host, "port": port, "os": os_name, "arch": arch, "save": save}
        if fmt:
            payload["format"] = fmt
        return self._http_or_cli(
            "generate", "POST",
            payload=payload,
            cli_values={"protocol": protocol, "host": host, "port": port, "os": os_name, "arch": arch, "save": save, "format": fmt},
        )

    def kill(self, session):
        check_single_line("session", session)
        if not session:
            raise C2Error("session is required")
        return self._http_or_cli(
            "kill", "POST",
            values={"session": session},
            payload={"session": session},
            cli_values={"session": session},
        )
