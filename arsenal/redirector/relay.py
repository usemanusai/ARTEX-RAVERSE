#!/usr/bin/env python3
import argparse
import hmac
import json
import os
import queue
import sys
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from core import load_config, token_from_config, audit_log
import mcp_proto


def token_ok(header, token):
    if not token:
        return False
    return hmac.compare_digest(str(header or ""), "Bearer " + token)


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.agents = {}
        self.jobs = {}
        self.stats = {"jobs": 0, "completed": 0, "timeouts": 0, "polls": 0}

    def queue_for(self, name):
        with self.lock:
            q = self.agents.get(name)
            if q is None:
                q = queue.Queue()
                self.agents[name] = q
            return q

    def create_job(self, agent, path, payload):
        job_id = uuid.uuid4().hex
        job = {"job_id": job_id, "path": path, "payload": payload, "agent": agent,
               "event": threading.Event(), "status": 504, "body": None, "created": time.time()}
        with self.lock:
            self.jobs[job_id] = job
            self.stats["jobs"] += 1
        return job

    def complete_job(self, job_id, status, body):
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                return False
            job["status"] = status
            job["body"] = body
            job["event"].set()
            self.stats["completed"] += 1
            return True

    def drop_job(self, job_id):
        with self.lock:
            self.jobs.pop(job_id, None)


def choose_agent(state, header_target, payload):
    if header_target:
        return header_target.strip()
    if isinstance(payload, dict) and payload.get("target"):
        return str(payload.pop("target"))
    with state.lock:
        names = list(state.agents.keys())
    if len(names) == 1:
        return names[0]
    if not names:
        return ""
    raise ValueError("multiple redirector agents registered; set X-Redirector-Target or target")


class Handler(BaseHTTPRequestHandler):
    server_version = "artex-redirector-relay/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, obj):
        if code == 204:
            self.send_response(204)
            self.end_headers()
            return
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

    def _api_token(self):
        cfg = self.server.cfg
        return token_from_config(cfg, env_key="api_token_env", literal_key="token")

    def _agent_token(self):
        cfg = self.server.cfg
        tok = token_from_config(cfg, env_key="agent_token_env", literal_key="agent_token")
        return tok or self._api_token()

    def _execute(self, path, payload, target_override=None):
        cfg = self.server.cfg
        state = self.server.state
        try:
            target = target_override or choose_agent(state, self.headers.get("X-Redirector-Target", ""), payload)
        except ValueError as ex:
            return 409, {"ok": False, "error": str(ex)}
        if not target:
            return 503, {"ok": False, "error": "no redirector agent registered (is the agent polling the relay?)"}
        with state.lock:
            if target not in state.agents:
                return 503, {"ok": False, "error": "redirector agent %r is not registered" % target}
        timeout_s = float((payload or {}).get("timeout_s") or cfg.get("default_timeout_s") or 30)
        wait_s = max(5.0, min(1830.0, timeout_s + 15.0))
        job = state.create_job(target, path, payload or {})
        state.queue_for(target).put({"job_id": job["job_id"], "path": path, "payload": payload or {}})
        start = time.time()
        finished = job["event"].wait(wait_s)
        duration_ms = int((time.time() - start) * 1000)
        if not finished:
            state.drop_job(job["job_id"])
            with state.lock:
                state.stats["timeouts"] += 1
            audit_log(cfg, "relay", {"target": target, "path": path}, False, 504, "timeout", duration_ms)
            return 504, {"ok": False, "error": "redirector agent %r timed out after %ss" % (target, int(wait_s)), "duration_ms": duration_ms}
        state.drop_job(job["job_id"])
        audit_log(cfg, "relay", {"target": target, "path": path}, job["status"] < 400, job["status"], "completed", duration_ms)
        return job["status"], job["body"]

    def _mcp(self):
        cfg = self.server.cfg
        if not token_ok(self.headers.get("Authorization"), self._api_token()):
            self._send(401, {"error": "unauthorized"})
            return
        try:
            msg = self._read_json()
        except Exception as ex:
            self._send(400, {"error": str(ex)})
            return
        target_header = self.headers.get("X-Redirector-Target", "")

        def call_tool(name, args):
            path, _method, _props = mcp_proto.TOOL_ROUTES[name]
            status, res = self._execute(path, args, target_override=target_header or None)
            return status, res

        if isinstance(msg, list):
            out = []
            for item in msg:
                resp = mcp_proto.process_message(item, call_tool)
                if resp is not None:
                    out.append(resp)
            self._send(200, out)
            return
        resp = mcp_proto.process_message(msg, call_tool)
        if resp is None:
            self._send(202, {})
        else:
            self._send(200, resp)

    def do_GET(self):
        cfg = self.server.cfg
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path == "/health":
            self._send(200, {"ok": True, "service": "artex-redirector-relay", "version": "1.0.0"})
            return
        if path == "/agent/poll":
            if not token_ok(self.headers.get("Authorization"), self._agent_token()):
                self._send(401, {"ok": False, "error": "unauthorized"})
                return
            qs = urllib.parse.parse_qs(parsed.query)
            name = (qs.get("name") or [""])[0].strip()
            if not name:
                self._send(400, {"ok": False, "error": "name is required"})
                return
            try:
                timeout_s = float((qs.get("timeout") or ["25"])[0])
            except Exception:
                timeout_s = 25.0
            timeout_s = max(0.0, min(60.0, timeout_s))
            q = self.server.state.queue_for(name)
            with self.server.state.lock:
                self.server.state.stats["polls"] += 1
            try:
                job = q.get(timeout=timeout_s) if timeout_s > 0 else q.get_nowait()
            except queue.Empty:
                self._send(204, {})
                return
            self._send(200, job)
            return
        if not token_ok(self.headers.get("Authorization"), self._api_token()):
            self._send(401, {"ok": False, "error": "unauthorized"})
            return
        if path in ("/status", "/status/"):
            st = self.server.state
            with st.lock:
                agents = sorted(st.agents.keys())
                jobs = len(st.jobs)
                stats = dict(st.stats)
            self._send(200, {"ok": True, "agents": agents, "pending_jobs": jobs, "stats": stats})
            return
        if path in ("/v1/exec", "/v1/http", "/v1/tcp", "/v1/dns"):
            status, res = self._execute(path, {})
            self._send(status, res)
            return
        self._send(404, {"ok": False, "error": "unknown path"})

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path == "/mcp":
            self._mcp()
            return
        if path == "/agent/result":
            if not token_ok(self.headers.get("Authorization"), self._agent_token()):
                self._send(401, {"ok": False, "error": "unauthorized"})
                return
            try:
                payload = self._read_json()
            except Exception as ex:
                self._send(400, {"ok": False, "error": str(ex)})
                return
            ok = self.server.state.complete_job(payload.get("job_id"), int(payload.get("status", 200)), payload.get("body"))
            self._send(200 if ok else 404, {"ok": bool(ok)})
            return
        if not token_ok(self.headers.get("Authorization"), self._api_token()):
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
        if path in ("/v1/exec", "/v1/http", "/v1/tcp", "/v1/dns"):
            status, res = self._execute(path, payload)
            self._send(status, res)
            return
        self._send(404, {"ok": False, "error": "unknown path"})


def make_server(cfg):
    host = cfg.get("listen_host", "127.0.0.1")
    port = int(cfg.get("listen_port", 8791))
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.cfg = cfg
    srv.state = State()
    return srv


def main():
    p = argparse.ArgumentParser(description="ARTEX redirector relay (reverse tunnel, authorized use only)")
    p.add_argument("--config", default=os.environ.get("REDIRECTOR_RELAY_CONFIG", "relay-config.json"))
    args = p.parse_args()
    cfg = load_config(args.config)
    api_tok = token_from_config(cfg, env_key="api_token_env", literal_key="token")
    if not api_tok:
        print("ERROR: relay api token is required (set api_token_env environment variable or token in config)", file=sys.stderr)
        return 1
    srv = make_server(cfg)
    host, port = srv.server_address[:2]
    print("[relay] listening on %s:%s (api auth=required, agent tunnel=/agent/poll)" % (host, port), file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
