import datetime
import ipaddress
import json
import os
import re
import shlex
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
DEFAULT_TIMEOUT = 30
DEFAULT_MAX_BYTES = 65536
MAX_MAX_BYTES = 1048576
SENSITIVE_HEADER = re.compile(r"(?i)(authorization|cookie|set-cookie|x-api-key|api[_-]?key|token|secret)")


class ScopeError(Exception):
    pass


class ConfigError(Exception):
    pass


def expand_env(value):
    if isinstance(value, str):
        return os.path.expandvars(value)
    if isinstance(value, list):
        return [expand_env(v) for v in value]
    if isinstance(value, dict):
        return {k: expand_env(v) for k, v in value.items()}
    return value


def load_config(path):
    with open(path, encoding="utf-8") as f:
        cfg = expand_env(json.load(f))
    return cfg


def config_value(cfg, key, default=None):
    v = cfg.get(key, default)
    return v


def token_from_config(cfg, env_key="token_env", literal_key="token"):
    env_name = cfg.get(env_key)
    if env_name:
        tok = os.environ.get(env_name, "")
    else:
        tok = ""
    if not tok:
        tok = cfg.get(literal_key, "")
    return tok or ""


def audit_log(cfg, action, args, ok, status, summary, duration_ms):
    path = cfg.get("audit_log") or os.environ.get("REDIRECTOR_AUDIT_LOG") or ""
    if not path:
        return
    safe_args = {}
    for k, v in (args or {}).items():
        if isinstance(v, dict):
            safe_args[k] = {hk: ("***" if SENSITIVE_HEADER.search(str(hk)) else hv) for hk, hv in v.items()}
        elif SENSITIVE_HEADER.search(str(k)):
            safe_args[k] = "***"
        elif isinstance(v, str) and len(v) > 500:
            safe_args[k] = v[:500] + "..."
        else:
            safe_args[k] = v
    entry = {
        "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "agent": cfg.get("agent_name", "redirector"),
        "action": action,
        "args": safe_args,
        "ok": bool(ok),
        "status": status,
        "summary": str(summary)[:500],
        "duration_ms": duration_ms,
    }
    try:
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _is_private_ip(ip):
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified)


def check_host_scope(host, cfg):
    host = (host or "").strip().strip("[]")
    if not host:
        raise ScopeError("empty host")
    allow_private = bool(cfg.get("allow_private", False))
    scope_domains = [str(d).lower().strip(".") for d in (cfg.get("scope_domains") or []) if str(d).strip()]
    scope_cidrs = [str(c) for c in (cfg.get("scope_cidrs") or []) if str(c).strip()]
    try:
        ip = ipaddress.ip_address(host)
        if scope_cidrs:
            for cidr in scope_cidrs:
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                    if ip in net:
                        return True
                except Exception:
                    continue
            raise ScopeError("IP %s is outside scope_cidrs" % host)
        if _is_private_ip(ip) and not allow_private:
            raise ScopeError("private/loopback/link-local IP %s is not allowed (set allow_private or scope_cidrs)" % host)
        return True
    except ValueError:
        pass
    low = host.lower().rstrip(".")
    if scope_domains:
        if any(low == d or low.endswith("." + d) for d in scope_domains):
            return True
        raise ScopeError("domain %s is outside scope_domains" % host)
    return True


def check_url_scope(url, cfg):
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https"):
        raise ScopeError("only http/https URLs are allowed")
    if not u.hostname:
        raise ScopeError("URL has no host")
    check_host_scope(u.hostname, cfg)
    return u


def extract_targets(text):
    targets = []
    for m in re.finditer(r"https?://[^\s'\"<>]+", text):
        try:
            h = urllib.parse.urlsplit(m.group(0)).hostname
            if h:
                targets.append(("url", h))
        except Exception:
            pass
    for m in re.finditer(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])", text):
        targets.append(("ip", m.group(0)))
    return targets


def check_command_scope(command_text, cfg):
    for kind, value in extract_targets(command_text):
        check_host_scope(value, cfg)
    return True


def mask_headers(headers):
    if not headers:
        return {}
    return {k: ("***" if SENSITIVE_HEADER.search(str(k)) else v) for k, v in headers.items()}


def filter_text(text, include_regex=None, exclude_regex=None, head_lines=None, tail_lines=None, max_bytes=DEFAULT_MAX_BYTES):
    if text is None:
        return "", False
    data = text
    truncated = False
    if include_regex:
        try:
            rx = re.compile(include_regex)
            data = "\n".join(line for line in data.splitlines() if rx.search(line))
        except re.error:
            pass
    if exclude_regex:
        try:
            rx = re.compile(exclude_regex)
            data = "\n".join(line for line in data.splitlines() if not rx.search(line))
        except re.error:
            pass
    lines = data.splitlines()
    if head_lines is not None and head_lines > 0 and len(lines) > head_lines:
        lines = lines[:head_lines]
        truncated = True
    if tail_lines is not None and tail_lines > 0 and len(lines) > tail_lines:
        lines = lines[-tail_lines:]
        truncated = True
    data = "\n".join(lines)
    max_bytes = max(256, min(MAX_MAX_BYTES, int(max_bytes or DEFAULT_MAX_BYTES)))
    raw = data.encode("utf-8", "replace")
    if len(raw) > max_bytes:
        data = raw[:max_bytes].decode("utf-8", "replace")
        truncated = True
    return data, truncated


class _ScopeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, cfg):
        self.cfg = cfg

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url_scope(newurl, self.cfg)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener(cfg, follow=True, verify_tls=True):
    handlers = []
    handlers.append(_ScopeRedirectHandler(cfg) if follow else _NoRedirect())
    if not cfg.get("use_env_proxy", False):
        handlers.append(urllib.request.ProxyHandler({}))
    if not verify_tls:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    return urllib.request.build_opener(*handlers)


def do_exec(payload, cfg):
    command = payload.get("command")
    argv = payload.get("argv")
    timeout_s = int(payload.get("timeout_s") or cfg.get("default_timeout_s") or DEFAULT_TIMEOUT)
    timeout_s = max(1, min(1800, timeout_s))
    max_bytes = payload.get("max_bytes") or cfg.get("max_output_bytes") or DEFAULT_MAX_BYTES
    include_regex = payload.get("include_regex")
    exclude_regex = payload.get("exclude_regex")
    head_lines = payload.get("head_lines")
    tail_lines = payload.get("tail_lines")
    cwd = payload.get("cwd") or cfg.get("work_dir") or None
    if argv is not None:
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            return 400, {"ok": False, "error": "argv must be a non-empty list of strings"}
        args = argv
        cmd_text = " ".join(argv)
        shell = False
        first = os.path.basename(argv[0])
    elif command:
        if not isinstance(command, str):
            return 400, {"ok": False, "error": "command must be a string"}
        if not bool(cfg.get("allow_shell", True)):
            return 403, {"ok": False, "error": "shell commands are disabled (allow_shell=false); use argv"}
        args = command
        cmd_text = command
        shell = True
        try:
            parts = shlex.split(command)
        except Exception:
            parts = command.split()
        first = os.path.basename(parts[0]) if parts else ""
    else:
        return 400, {"ok": False, "error": "provide command or argv"}
    allowed = cfg.get("allowed_commands") or []
    if allowed and first not in allowed and "*" not in allowed:
        return 403, {"ok": False, "error": "command %r is not in allowed_commands" % first}
    try:
        check_command_scope(cmd_text, cfg)
    except ScopeError as ex:
        return 403, {"ok": False, "error": str(ex)}
    start = time.time()
    try:
        proc = subprocess.run(args, shell=shell, capture_output=True, text=True, timeout=timeout_s, cwd=cwd)
        out, t1 = filter_text(proc.stdout or "", include_regex, exclude_regex, head_lines, tail_lines, max_bytes)
        err, t2 = filter_text(proc.stderr or "", include_regex, exclude_regex, head_lines, tail_lines, max_bytes)
        duration_ms = int((time.time() - start) * 1000)
        res = {"ok": True, "exit_code": proc.returncode, "stdout": out, "stderr": err, "truncated": bool(t1 or t2), "duration_ms": duration_ms}
        audit_log(cfg, "exec", {"command": cmd_text, "cwd": cwd, "timeout_s": timeout_s}, True, 200, "exit_code=%s" % proc.returncode, duration_ms)
        return 200, res
    except subprocess.TimeoutExpired as ex:
        duration_ms = int((time.time() - start) * 1000)
        out = ex.stdout.decode("utf-8", "replace") if isinstance(ex.stdout, bytes) else (ex.stdout or "")
        err = ex.stderr.decode("utf-8", "replace") if isinstance(ex.stderr, bytes) else (ex.stderr or "")
        out, t1 = filter_text(out, include_regex, exclude_regex, head_lines, tail_lines, max_bytes)
        err, t2 = filter_text(err, include_regex, exclude_regex, head_lines, tail_lines, max_bytes)
        audit_log(cfg, "exec", {"command": cmd_text}, False, 124, "timeout", duration_ms)
        return 124, {"ok": False, "error": "command timed out after %ss" % timeout_s, "exit_code": None, "stdout": out, "stderr": err, "truncated": bool(t1 or t2), "duration_ms": duration_ms}
    except FileNotFoundError:
        duration_ms = int((time.time() - start) * 1000)
        audit_log(cfg, "exec", {"command": cmd_text}, False, 127, "not found", duration_ms)
        return 404, {"ok": False, "error": "command not found: %s" % first, "duration_ms": duration_ms}
    except Exception as ex:
        duration_ms = int((time.time() - start) * 1000)
        audit_log(cfg, "exec", {"command": cmd_text}, False, 500, str(ex), duration_ms)
        return 500, {"ok": False, "error": str(ex), "duration_ms": duration_ms}


def do_http(payload, cfg):
    method = str(payload.get("method") or "GET").upper()
    if method not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
        return 400, {"ok": False, "error": "unsupported method"}
    url = payload.get("url")
    if not url or not isinstance(url, str):
        return 400, {"ok": False, "error": "url is required"}
    try:
        check_url_scope(url, cfg)
    except ScopeError as ex:
        return 403, {"ok": False, "error": str(ex)}
    timeout_s = int(payload.get("timeout_s") or cfg.get("default_timeout_s") or DEFAULT_TIMEOUT)
    timeout_s = max(1, min(600, timeout_s))
    follow = bool(payload.get("follow_redirects", True))
    verify_tls = bool(payload.get("verify_tls", cfg.get("verify_tls", True)))
    max_bytes = payload.get("max_bytes") or cfg.get("max_output_bytes") or DEFAULT_MAX_BYTES
    ua = payload.get("user_agent") or cfg.get("user_agent") or DEFAULT_UA
    headers = payload.get("headers") or {}
    if not isinstance(headers, dict):
        return 400, {"ok": False, "error": "headers must be an object"}
    headers = {str(k): str(v) for k, v in headers.items()}
    headers.setdefault("User-Agent", ua)
    headers.setdefault("Accept", "*/*")
    body = payload.get("body")
    data = None
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode()
            headers.setdefault("Content-Type", "application/json")
        else:
            data = str(body).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    opener = _opener(cfg, follow=follow, verify_tls=verify_tls)
    start = time.time()
    try:
        resp = opener.open(req, timeout=timeout_s)
        status = resp.status
        hdrs = resp.headers
        final_url = resp.geturl()
        raw = resp.read(max(256, min(MAX_MAX_BYTES, int(max_bytes or DEFAULT_MAX_BYTES))) + 1)
    except urllib.error.HTTPError as ex:
        status = ex.code
        hdrs = ex.headers
        final_url = url
        try:
            raw = ex.read(max(256, min(MAX_MAX_BYTES, int(max_bytes or DEFAULT_MAX_BYTES))) + 1)
        except Exception:
            raw = b""
    except ScopeError as ex:
        return 403, {"ok": False, "error": str(ex)}
    except Exception as ex:
        duration_ms = int((time.time() - start) * 1000)
        audit_log(cfg, "http", {"method": method, "url": url, "headers": mask_headers(headers)}, False, 0, str(ex), duration_ms)
        return 502, {"ok": False, "error": str(ex), "duration_ms": duration_ms}
    truncated = len(raw) > int(max_bytes or DEFAULT_MAX_BYTES)
    body_text = raw[:int(max_bytes or DEFAULT_MAX_BYTES)].decode("utf-8", "replace")
    if payload.get("include_regex") or payload.get("exclude_regex"):
        body_text, t2 = filter_text(body_text, payload.get("include_regex"), payload.get("exclude_regex"), payload.get("head_lines"), payload.get("tail_lines"), max_bytes)
        truncated = truncated or t2
    duration_ms = int((time.time() - start) * 1000)
    out_headers = {k: v for k, v in hdrs.items()} if payload.get("include_headers", True) else {}
    res = {"ok": True, "status": status, "final_url": final_url, "headers": out_headers, "body": body_text, "body_bytes": len(raw), "truncated": truncated, "duration_ms": duration_ms}
    audit_log(cfg, "http", {"method": method, "url": url, "headers": mask_headers(headers)}, True, status, "bytes=%d" % len(raw), duration_ms)
    return 200, res


def do_tcp(payload, cfg):
    host = payload.get("host")
    port = payload.get("port")
    if not host or not isinstance(host, str):
        return 400, {"ok": False, "error": "host is required"}
    try:
        check_host_scope(host, cfg)
    except ScopeError as ex:
        return 403, {"ok": False, "error": str(ex)}
    try:
        port = int(port)
        if not (1 <= port <= 65535):
            raise ValueError
    except Exception:
        return 400, {"ok": False, "error": "port must be 1-65535"}
    timeout_s = float(payload.get("timeout_s") or cfg.get("default_timeout_s") or DEFAULT_TIMEOUT)
    timeout_s = max(0.2, min(120.0, timeout_s))
    read_bytes = int(payload.get("read_bytes") or 1024)
    read_bytes = max(0, min(65536, read_bytes))
    send = payload.get("send")
    start = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout_s) as s:
            s.settimeout(timeout_s)
            if send:
                s.sendall(str(send).encode("utf-8", "replace"))
            banner = b""
            if read_bytes > 0:
                try:
                    banner = s.recv(read_bytes)
                except socket.timeout:
                    banner = b""
        duration_ms = int((time.time() - start) * 1000)
        text, trunc = filter_text(banner.decode("utf-8", "replace"), max_bytes=read_bytes)
        res = {"ok": True, "open": True, "host": host, "port": port, "banner": text, "banner_bytes": len(banner), "truncated": trunc, "duration_ms": duration_ms}
        audit_log(cfg, "tcp", {"host": host, "port": port}, True, 200, "open", duration_ms)
        return 200, res
    except Exception as ex:
        duration_ms = int((time.time() - start) * 1000)
        res = {"ok": True, "open": False, "host": host, "port": port, "error": str(ex), "duration_ms": duration_ms}
        audit_log(cfg, "tcp", {"host": host, "port": port}, True, 200, "closed: %s" % ex, duration_ms)
        return 200, res


def do_dns(payload, cfg):
    name = payload.get("name")
    record = str(payload.get("record") or "A").upper()
    resolver = payload.get("resolver") or ""
    if not name or not re.match(r"^[A-Za-z0-9._-]+$", str(name)):
        return 400, {"ok": False, "error": "name is required and must be a valid hostname"}
    if record not in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "SRV"):
        return 400, {"ok": False, "error": "record must be A,AAAA,CNAME,MX,NS,TXT,SOA,SRV"}
    try:
        check_host_scope(name, cfg)
    except ScopeError as ex:
        return 403, {"ok": False, "error": str(ex)}
    if resolver and not re.match(r"^[A-Za-z0-9._:-]+$", str(resolver)):
        return 400, {"ok": False, "error": "invalid resolver"}
    timeout_s = int(payload.get("timeout_s") or 15)
    start = time.time()
    args = ["dig", "+short", "-type", record, name]
    if resolver:
        args.append("@" + str(resolver))
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout_s)
        records = [l.strip() for l in (proc.stdout or "").splitlines() if l.strip()]
        duration_ms = int((time.time() - start) * 1000)
        audit_log(cfg, "dns", {"name": name, "record": record, "resolver": resolver}, True, 200, "records=%d" % len(records), duration_ms)
        return 200, {"ok": True, "name": name, "record": record, "records": records, "duration_ms": duration_ms}
    except FileNotFoundError:
        if record in ("A", "AAAA"):
            try:
                infos = socket.getaddrinfo(name, None, socket.AF_INET if record == "A" else socket.AF_INET6)
                records = sorted(set(i[4][0] for i in infos))
                duration_ms = int((time.time() - start) * 1000)
                return 200, {"ok": True, "name": name, "record": record, "records": records, "duration_ms": duration_ms, "note": "dig not installed; used getaddrinfo"}
            except Exception as ex:
                return 502, {"ok": False, "error": str(ex)}
        return 501, {"ok": False, "error": "dig not installed and record type requires dig"}
    except subprocess.TimeoutExpired:
        return 124, {"ok": False, "error": "dns lookup timed out"}
    except Exception as ex:
        return 500, {"ok": False, "error": str(ex)}


def dispatch(path, payload, cfg):
    if path in ("/health", "health"):
        return 200, {"ok": True, "service": "artex-redirector", "agent": cfg.get("agent_name", "redirector"), "version": "1.0.0"}
    if path in ("/status", "status"):
        return 200, {"ok": True, "agent": cfg.get("agent_name", "redirector"), "hostname": socket.gethostname(), "pid": os.getpid(), "scope_domains": cfg.get("scope_domains") or [], "scope_cidrs": cfg.get("scope_cidrs") or [], "allow_private": bool(cfg.get("allow_private", False)), "allowed_commands_count": len(cfg.get("allowed_commands") or [])}
    if path in ("/v1/exec", "exec"):
        return do_exec(payload or {}, cfg)
    if path in ("/v1/http", "http"):
        return do_http(payload or {}, cfg)
    if path in ("/v1/tcp", "tcp"):
        return do_tcp(payload or {}, cfg)
    if path in ("/v1/dns", "dns"):
        return do_dns(payload or {}, cfg)
    return 404, {"ok": False, "error": "unknown action"}
