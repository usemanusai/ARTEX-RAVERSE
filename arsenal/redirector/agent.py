#!/usr/bin/env python3
import argparse
import hmac
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from core import load_config, token_from_config, dispatch, audit_log
import mcp_proto


def auth_ok(header, token):
    if not token:
        return False
    return hmac.compare_digest(str(header or ""), "Bearer " + token)


class Handler(BaseHTTPRequestHandler):
    server_version = "artex-redirector/1.0"
    timeout = 30

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except Exception:
            length = 0
        if length <= 0:
            return {}
        if length > 10 * 1024 * 1024:
            raise ValueError("request body too large")
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8", "replace")) if raw.strip() else {}

    def _mcp(self):
        cfg = self.server.cfg
        if not auth_ok(self.headers.get("Authorization"), token_from_config(cfg)):
            self._send(401, {"error": "unauthorized"})
            return
        try:
            msg = self._read_json()
        except Exception as ex:
            self._send(400, {"error": str(ex)})
            return
        if isinstance(msg, list):
            out = []
            for item in msg:
                resp = mcp_proto.process_message(
                    item, lambda name, args: dispatch(mcp_proto.TOOL_ROUTES[name][0], args, cfg)
                )
                if resp is not None:
                    out.append(resp)
            self._send(200, out)
            return
        resp = mcp_proto.process_message(
            msg, lambda name, args: dispatch(mcp_proto.TOOL_ROUTES[name][0], args, cfg)
        )
        if resp is None:
            self._send(202, {})
        else:
            self._send(200, resp)

    def do_GET(self):
        cfg = self.server.cfg
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path == "/health":
            status, res = dispatch("/health", {}, cfg)
            self._send(status, res)
            return
        if path == "/mcp":
            self._mcp()
            return
        if not auth_ok(self.headers.get("Authorization"), token_from_config(cfg)):
            self._send(401, {"ok": False, "error": "unauthorized"})
            return
        status, res = dispatch(path, {}, cfg)
        self._send(status, res)

    def do_POST(self):
        cfg = self.server.cfg
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path == "/mcp":
            self._mcp()
            return
        if not auth_ok(self.headers.get("Authorization"), token_from_config(cfg)):
            self._send(401, {"ok": False, "error": "unauthorized"})
            return
        try:
            payload = self._read_json()
        except Exception as ex:
            self._send(400, {"ok": False, "error": str(ex)})
            return
        if not isinstance(payload, dict):
            self._send(400, {"ok": False, "error": "JSON object required"})
            return
        status, res = dispatch(path, payload, cfg)
        self._send(status, res)


def make_server(cfg):
    host = cfg.get("listen_host", "127.0.0.1")
    port = int(cfg.get("listen_port", 8790))
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.cfg = cfg
    tls_cert = cfg.get("tls_cert")
    tls_key = cfg.get("tls_key")
    if tls_cert and tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def run_reverse(cfg, relay_url, agent_name, token):
    relay = relay_url.rstrip("/")
    poll_url = relay + "/agent/poll?" + urllib.parse.urlencode({"name": agent_name, "timeout": 25})
    result_url = relay + "/agent/result"
    headers = {"Authorization": "Bearer " + token, "User-Agent": "artex-redirector-agent/1.0"}
    ssl_ctx = None
    ca_cert = cfg.get("relay_ca_cert")
    if ca_cert:
        ssl_ctx = ssl.create_default_context(cafile=ca_cert)
    print("[redirector] reverse tunnel polling %s as %s" % (relay, agent_name), file=sys.stderr)
    while True:
        req = urllib.request.Request(poll_url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=40, context=ssl_ctx) as resp:
                if resp.status == 204:
                    continue
                job = json.loads(resp.read().decode("utf-8", "replace") or "{}")
        except urllib.error.HTTPError as ex:
            if ex.code == 204:
                continue
            print(
                "[redirector] poll HTTP %s: %s"
                % (ex.code, ex.read(300).decode("utf-8", "replace")),
                file=sys.stderr,
            )
            time.sleep(2)
            continue
        except Exception as ex:
            print("[redirector] poll failed: %s" % ex, file=sys.stderr)
            time.sleep(2)
            continue
        job_id = job.get("job_id")
        if not job_id:
            continue
        path = job.get("path", "/status")
        payload = job.get("payload") or {}
        t0 = time.time()
        try:
            status, body = dispatch(path, payload, cfg)
        except Exception as ex:
            status, body = 500, {"ok": False, "error": str(ex)}
        duration_ms = int((time.time() - t0) * 1000)
        result = {"job_id": job_id, "status": status, "body": body}
        try:
            r = urllib.request.Request(
                result_url,
                data=json.dumps(result).encode("utf-8"),
                method="POST",
                headers=dict(headers, **{"Content-Type": "application/json"}),
            )
            with urllib.request.urlopen(r, timeout=20, context=ssl_ctx) as _:
                pass
        except Exception as ex:
            print("[redirector] result post failed for %s: %s" % (job_id, ex), file=sys.stderr)
        audit_log(
            cfg,
            "reverse",
            {"job_id": job_id, "path": path},
            True,
            status,
            "duration_ms=%d" % duration_ms,
            duration_ms,
        )


def main():
    p = argparse.ArgumentParser(description="ARTEX redirector agent (authorized use only)")
    p.add_argument("--config", default=os.environ.get("REDIRECTOR_CONFIG", "redirector-config.json"))
    p.add_argument("--reverse", action="store_true", help="run in reverse long-poll mode against a relay")
    p.add_argument("--relay-url", default="")
    p.add_argument("--name", default="")
    args = p.parse_args()
    cfg = load_config(args.config)
    token = token_from_config(cfg)
    if not token:
        print(
            "ERROR: redirector token is required (set token_env environment variable or token in config)",
            file=sys.stderr,
        )
        return 1
    mode = str(cfg.get("mode", "direct")).lower()
    if args.reverse or mode == "reverse":
        relay_url = args.relay_url or cfg.get("relay_url")
        name = args.name or cfg.get("agent_name") or "redirector-1"
        relay_token = token_from_config(cfg, env_key="relay_token_env", literal_key="relay_token") or token
        if not relay_url:
            print("ERROR: relay_url is required for reverse mode", file=sys.stderr)
            return 1
        try:
            run_reverse(cfg, relay_url, name, relay_token)
        except KeyboardInterrupt:
            return 0
    srv = make_server(cfg)
    host, port = srv.server_address[:2]
    print(
        "[redirector] listening on %s:%s (agent=%s, auth=required)"
        % (host, port, cfg.get("agent_name", "redirector")),
        file=sys.stderr,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
