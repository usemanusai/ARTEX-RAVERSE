#!/usr/bin/env python3
import json
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from c2_adapter import load_adapters
from adapters.base import C2Error

TOOLS = [
    {"name": "c2_status", "description": "Check connectivity/status of a configured C2 adapter (authorized use only).", "inputSchema": {"type": "object", "properties": {"c2": {"type": "string", "description": "adapter name from config"}}}},
    {"name": "c2_sessions", "description": "List C2 sessions/beacons for a configured adapter.", "inputSchema": {"type": "object", "properties": {"c2": {"type": "string"}}}},
    {"name": "c2_listeners", "description": "List C2 listeners/jobs for a configured adapter.", "inputSchema": {"type": "object", "properties": {"c2": {"type": "string"}}}},
    {"name": "c2_execute", "description": "Execute a command in an authorized C2 session; logged to the audit ledger.", "inputSchema": {"type": "object", "properties": {"c2": {"type": "string"}, "session": {"type": "string"}, "command": {"type": "string"}}, "required": ["session", "command"]}},
    {"name": "c2_upload", "description": "Upload a local file to an authorized C2 session.", "inputSchema": {"type": "object", "properties": {"c2": {"type": "string"}, "session": {"type": "string"}, "local": {"type": "string"}, "remote": {"type": "string"}}, "required": ["session", "local", "remote"]}},
    {"name": "c2_download", "description": "Download a remote file from an authorized C2 session.", "inputSchema": {"type": "object", "properties": {"c2": {"type": "string"}, "session": {"type": "string"}, "remote": {"type": "string"}, "local": {"type": "string"}}, "required": ["session", "remote", "local"]}},
    {"name": "c2_generate", "description": "Generate a C2 payload/implant through the configured adapter (authorized targets only).", "inputSchema": {"type": "object", "properties": {"c2": {"type": "string"}, "protocol": {"type": "string"}, "host": {"type": "string"}, "port": {"type": "integer"}, "os": {"type": "string"}, "arch": {"type": "string"}, "save": {"type": "string"}, "format": {"type": "string"}}, "required": ["host"]}},
    {"name": "c2_kill", "description": "Terminate an authorized C2 session/beacon.", "inputSchema": {"type": "object", "properties": {"c2": {"type": "string"}, "session": {"type": "string"}}, "required": ["session"]}},
]


def send(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def error(id_, code, message):
    return {"jsonrpc": "2.0", "id": id_, "error": {"code": code, "message": message}}


def call_tool(config_path, name, args):
    adapters, default_name = load_adapters(config_path)
    chosen = args.get("c2") or default_name
    if chosen not in adapters:
        raise C2Error("unknown C2 adapter %r" % chosen)
    adapter = adapters[chosen]
    action = name[3:] if name.startswith("c2_") else name
    kwargs = {k: v for k, v in args.items() if k != "c2"}
    if action == "generate" and "os" in kwargs:
        kwargs["os_name"] = kwargs.pop("os")
    if action in ("status", "sessions", "listeners"):
        kwargs = {}
    return adapter.perform(action, **kwargs)


def main():
    config_path = os.environ.get("ARTEX_C2_CONFIG") or (sys.argv[1] if len(sys.argv) > 1 else "c2-config.json")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            send(error(None, -32700, "parse error"))
            continue
        method = msg.get("method")
        id_ = msg.get("id")
        if method == "initialize":
            send({"jsonrpc": "2.0", "id": id_, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "artex-c2-adapters", "version": "1.0.0"}}})
        elif method in ("notifications/initialized", "notifications/cancelled"):
            continue
        elif method == "ping":
            send({"jsonrpc": "2.0", "id": id_, "result": {}})
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": id_, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            params = msg.get("params") or {}
            name = params.get("name", "")
            args = params.get("arguments") or {}
            if name not in {t["name"] for t in TOOLS}:
                send(error(id_, -32602, "unknown tool: %s" % name))
                continue
            try:
                res = call_tool(config_path, name, args)
                send({"jsonrpc": "2.0", "id": id_, "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}], "isError": not res.get("ok", False)}})
            except Exception as ex:
                send({"jsonrpc": "2.0", "id": id_, "result": {"content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(ex)})}], "isError": True}})
        else:
            if id_ is not None:
                send(error(id_, -32601, "method not found: %s" % method))


if __name__ == "__main__":
    main()
