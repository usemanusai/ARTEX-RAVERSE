import json

TOOL_ROUTES = {
    "redirector_status": ("/status", "GET", {}),
    "redirector_exec": ("/v1/exec", "POST", {
        "command": {"type": "string", "description": "Shell command to run on the redirector host"},
        "argv": {"type": "array", "items": {"type": "string"}, "description": "Argument list (no shell)"},
        "timeout_s": {"type": "integer", "minimum": 1, "maximum": 1800},
        "cwd": {"type": "string"},
        "max_bytes": {"type": "integer", "minimum": 256, "maximum": 1048576},
        "include_regex": {"type": "string", "description": "Keep only output lines matching this regex"},
        "exclude_regex": {"type": "string", "description": "Drop output lines matching this regex"},
        "head_lines": {"type": "integer", "minimum": 1},
        "tail_lines": {"type": "integer", "minimum": 1}
    }),
    "redirector_http": ("/v1/http", "POST", {
        "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]},
        "url": {"type": "string"},
        "headers": {"type": "object"},
        "body": {"type": "string"},
        "timeout_s": {"type": "integer", "minimum": 1, "maximum": 600},
        "follow_redirects": {"type": "boolean"},
        "verify_tls": {"type": "boolean"},
        "max_bytes": {"type": "integer", "minimum": 256, "maximum": 1048576},
        "user_agent": {"type": "string"},
        "include_headers": {"type": "boolean"},
        "include_regex": {"type": "string"},
        "exclude_regex": {"type": "string"},
        "head_lines": {"type": "integer"},
        "tail_lines": {"type": "integer"}
    }),
    "redirector_tcp": ("/v1/tcp", "POST", {
        "host": {"type": "string"},
        "port": {"type": "integer", "minimum": 1, "maximum": 65535},
        "timeout_s": {"type": "number", "minimum": 0.2, "maximum": 120},
        "send": {"type": "string"},
        "read_bytes": {"type": "integer", "minimum": 0, "maximum": 65536}
    }),
    "redirector_dns": ("/v1/dns", "POST", {
        "name": {"type": "string"},
        "record": {"type": "string", "enum": ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "SRV"]},
        "resolver": {"type": "string"},
        "timeout_s": {"type": "integer", "minimum": 1, "maximum": 60}
    }),
}

TOOLS = []
for _name, (_path, _method, _props) in TOOL_ROUTES.items():
    req = []
    if _name == "redirector_exec":
        req = []
    elif _name == "redirector_http":
        req = ["url"]
    elif _name == "redirector_tcp":
        req = ["host", "port"]
    elif _name == "redirector_dns":
        req = ["name"]
    schema = {"type": "object", "properties": _props}
    if req:
        schema["required"] = req
    TOOLS.append({
        "name": _name,
        "description": {
            "redirector_status": "Check the redirector agent status, scope and capabilities (authorized use only).",
            "redirector_exec": "Execute a command on the redirector host and return compact filtered output (reduces latency and tokens).",
            "redirector_http": "Send an HTTP request from the redirector host to an in-scope target; returns status, headers and filtered body.",
            "redirector_tcp": "Open a TCP connection from the redirector host to an in-scope host/port and optionally read a banner.",
            "redirector_dns": "Resolve DNS records from the redirector host for an in-scope name.",
        }[_name],
        "inputSchema": schema,
    })


def rpc_error(id_, code, message):
    return {"jsonrpc": "2.0", "id": id_, "error": {"code": code, "message": message}}


def process_message(msg, call_tool):
    if not isinstance(msg, dict):
        return rpc_error(None, -32600, "invalid request")
    method = msg.get("method")
    id_ = msg.get("id")
    if method == "initialize":
        params = msg.get("params") or {}
        version = params.get("protocolVersion") or "2025-11-25"
        return {"jsonrpc": "2.0", "id": id_, "result": {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "artex-redirector", "version": "1.0.0"},
        }}
    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": id_, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": id_, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name", "")
        args = params.get("arguments") or {}
        if name not in TOOL_ROUTES:
            return rpc_error(id_, -32602, "unknown tool: %s" % name)
        try:
            status, res = call_tool(name, args)
            is_err = status >= 400 or (isinstance(res, dict) and res.get("ok") is False)
            return {"jsonrpc": "2.0", "id": id_, "result": {
                "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                "isError": bool(is_err),
            }}
        except Exception as ex:
            return {"jsonrpc": "2.0", "id": id_, "result": {
                "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(ex)})}],
                "isError": True,
            }}
    if id_ is not None:
        return rpc_error(id_, -32601, "method not found: %s" % method)
    return None
