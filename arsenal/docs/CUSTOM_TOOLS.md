# Custom tools

The kit ships 33 custom tools in `custom-tools/<key>.json`. Each file matches the ARTEX `POST /api/tools/custom` request shape:

```json
{
  "key": "http_probe",
  "description": "Authorized HTTP probe with a realistic browser User-Agent...",
  "schema": {
    "type": "object",
    "properties": {
      "url": {"type": "string", "description": "Target URL (http/https)"}
    },
    "required": ["url"]
  },
  "agents": ["worker", "pentest", "mainagent", "auto", "retester"],
  "enabled": true,
  "kind": "script",
  "deferred": true,
  "exec": {
    "code": "import json, os, sys ...",
    "timeout_ms": 60000
  }
}
```

## Supported kinds

- `script` — Python 3 code run by the worker's interpreter with the parameters JSON on stdin and scalar parameters mirrored as `TOOL_<NAME>` environment variables. This is what the kit uses: it gives safe argument lists, defaults and realistic User-Agent headers without shell interpolation.
- `command` — shell command template rendered with `{param}` placeholders and shell-quoted by ARTEX.
- `http` — native HTTP request; requires a schema with properties; tools with stored headers/body must use a fixed origin.
- `shell` — environment declaration only (no callable tool).

## Sync with ARTEX

```bash
export ARTEX_URL=http://127.0.0.1:8787
export ARTEX_TOKEN='<operator-jwt>'
python3 scripts/artex_kit.py sync-tools
```

The sync is idempotent: `POST /api/tools/custom` creates a tool, `409` triggers `PUT /api/tools/custom/{key}` to update it.

Without an API token you can still import a tool manually in **System → Tools → Custom** by pasting the JSON fields.

## Design rules for new tools

1. Key must match `^[a-z][a-z0-9_]*$` and be unique.
2. Always define a JSON Schema with `properties` and `required` for mandatory inputs.
3. Use a Python script wrapper with `subprocess.run([...])` and a list of arguments (never `shell=True`).
4. Validate parameters before running: reject values starting with `-` for host/domain arguments, validate port/rate/level ranges, restrict wordlists to `/opt/wordlists/` or `/workspace/`.
5. Keep output bounded (truncate large output) and return clear `ERROR:` messages.
6. Use `deferred: true` for tools that are not needed on every turn; agents discover them with `SearchExtraTools` and call them with `ExecuteExtraTool`.
7. Tools run inside the worker sandbox and go through ARTEX target-gate, stateful guard and egress policy. Do not add logic that bypasses those controls.

## Bundled tool reference

| Tool | Inputs (main) | Notes |
| --- | --- | --- |
| `dns_lookup` | `target`, `record=A` | Uses `dig +short`; record enum A/AAAA/CNAME/MX/NS/TXT/SOA/SRV |
| `whois_lookup` | `target` | Uses bundled `whois` |
| `nmap_scan` | `target`, `ports=1-1024`, `service_detection=false` | TCP connect scan, bounded timeout, validates ports |
| `httpx_probe` | `target`, `tech_detect=true`, `user_agent` | Adds realistic UA, `-duc` |
| `subfinder_enum` | `domain`, `all_sources=false` | Passive subdomain enumeration |
| `nuclei_scan` | `target`, `severity=low,medium,high,critical` | JSONL, `-duc`, realistic UA |
| `ffuf_fuzz` | `url`, `wordlist=common.txt`, `match_codes`, `rate=20` | Resolves wordlist under `/opt/wordlists`; appends `/FUZZ` when missing |
| `sqlmap_test` | `url`, `level=1`, `risk=1` | Batch/smart mode; bounds level 1-5 and risk 1-3 |
| `tls_inspect` | `host`, `port=443` | Cert subject/issuer/SAN/expiry, TLS version/cipher, verification result |
| `http_probe` | `url`, `method=GET`, `follow_redirects=true`, `insecure=false` | Security-header audit, title, body size; caps read at 200 KB |
| `cors_check` | `url`, `origin=https://evil.example` | Single GET with Origin; reports ACAO/ACAC/Vary verdict |
| `graphql_introspect` | `url`, optional `authorization` | No redirects; summarizes query/mutation fields and types |
| `jwt_decode` | `token` | Header/payload/exp/timestamps; no signature verification |
| `jwt_alg_none` | `token` | Generates `alg=none` variants for authorized testing |
| `payload_encode` | `text`, `encoding=url`, `action=encode` | url/base64/base64url/hex/html/unicode/rot13 |
| `hash_identify` | `hash` | Heuristic format candidates with ambiguity notes |
| `robots_sitemap` | `base_url` | Fetches `/robots.txt` and `/sitemap.xml` |
| `wordlist_inventory` | none | Lists `/opt/wordlists` and `/workspace/wordlists` with line counts |
| `tech_fingerprint` | `url`, `insecure=false` | Server/framework/CMS/CDN/version fingerprints, CPE candidates and CVE search queries |
| `cve_lookup` | `keyword`/`cve`/`cpe`/`data_file` | NVD 2.0 CVE lookup with CVSS/description/references (egress allowlist needed) |
| `subdomain_takeover_check` | `domain` | CNAME chain + provider error-page takeover detection |
| `dns_axfr_check` | `domain`, `nameserver` | NS discovery and AXFR misconfiguration check |
| `jwt_crack` | `token`, `wordlist` | HS256/384/512 secret check against built-in list or wordlist |
| `ssti_probe` | `url`, `param`, `method=GET` | Arithmetic template payload lead probe (reports `49` evaluation candidates) |
| `xss_reflection_check` | `url`, `param`, `method=GET` | Raw vs escaped reflection lead check with snippet |
| `open_redirect_check` | `url`, `param` | Redirect payload probe without following redirects |
| `secret_scan` | `path`, `max_files`, `max_bytes` | Masked secret-pattern scan of authorized workspace files |
| `s3_bucket_check` | `bucket`, `region` | S3 listing/website exposure and NoSuchBucket check |
| `decoy_detect` | `url` and/or `path` | ArtexPot/honeypot/decoy OPSEC inspection without executing artifacts |

## Security notes

- `graphql_introspect` sends an optional `authorization` parameter only to the supplied URL and refuses redirects, so tokens do not follow a cross-origin redirect.
- `http_probe` and `cors_check` refuse redirects only when configured (`follow_redirects=false`); prefer this when sending credentials/cookies.
- None of the tools store secrets in their exec specs.
- Tools are for authorized targets only; the worker sandbox, target gate and egress proxy remain enforced.
