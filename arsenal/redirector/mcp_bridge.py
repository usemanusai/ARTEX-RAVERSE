#!/usr/bin/env python3
import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mcp_proto


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_token(args):
    if args.token:
        return args.token
    if os.environ.get("REDIRECTOR_TOKEN"):
        return os.environ["REDIRECTOR_TOKEN"]
    for key in ("REDIRECTOR_AUTH_FILE", "REDIRECTOR_TOKEN_FILE"):
        path = os.environ.get(key)
        if path and os.path.isfile(path):
            return open(path, encoding="utf-8").read().strip()
    return ""


def call_tool(base_url, token, target, timeout, name, args):
    path, method, _props = mcp_proto.TOOL_ROUTES[name]
    url = base_url.rstrip("/") + path
    headers = {"Accept": "application/json", "User-Agent": "artex-redirector-mcp/1.0"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if target:
        headers["X-Redirector-Target"] = target
    data = None
    if method == "POST":
        data = json.dumps(args or {}).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            try:
                body = json.loads(raw) if raw.strip() else {}
            except Exception:
                body = {"raw": raw}
            return resp.status, body
    except urllib.error.HTTPError as ex:
        raw = ex.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw) if raw.strip() else {}
        except Exception:
            body = {"error": raw}
        return ex.code, body


def main():
    p = argparse.ArgumentParser(description="ARTEX redirector MCP stdio bridge")
    p.add_argument("--url", default=os.environ.get("REDIRECTOR_URL", ""))
    p.add_argument("--token", default="")
    p.add_argument("--target", default=os.environ.get("REDIRECTOR_TARGET", ""))
    p.add_argument("--timeout", type=int, default=int(os.environ.get("REDIRECTOR_TIMEOUT", "90") or 90))
    args = p.parse_args()
    if not args.url:
        print("ERROR: REDIRECTOR_URL or --url is required", file=sys.stderr)
        return 1
    token = read_token(args)
    def send(obj):
        sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            send(mcp_proto.rpc_error(None, -32700, "parse error"))
            continue
        resp = mcp_proto.process_message(msg, lambda name, a: call_tool(args.url, token, args.target, args.timeout, name, a))
        if resp is not None:
            send(resp)
    return 0


if __name__ == "__main__":
    sys.exit(main())
