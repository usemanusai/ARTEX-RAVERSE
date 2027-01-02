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

Every tool in `custom-tools/`, generated from its JSON file: `?` marks an optional input and `=value` its default.

<!-- catalog:tools-reference:start -->
| Tool | Inputs | What it does |
| :--- | :--- | :--- |
| `cookie_audit` | `url`, `timeout=15` | Fetch a URL and audit its Set-Cookie flags (Secure, HttpOnly, SameSite, Domain scope) for session-handling weaknesses. Passive single GET, no exploitation. |
| `cors_check` | `url`, `origin="https://evil.example"`, `timeout=15`, `user_agent?` | Authorized CORS configuration check: sends one GET with an Origin header and reports ACAO/ACAC/Vary plus whether credentialed cross-origin access appears allowed. |
| `csp_audit` | `policy?`, `url?`, `timeout=15` | Analyse a Content-Security-Policy for common weaknesses (unsafe-inline, unsafe-eval, wildcards, data:, missing default-src/object-src/base-uri/frame-ancestors). Accepts a policy string or fetches the CSP header from a URL. Pure offline analysis, no exploitation. |
| `cve_lookup` | `keyword?`, `cve?`, `cpe?`, `data_file?`, `api_key?`, `limit=20`, `timeout=30` | Authorized CVE research: query NVD 2.0 by keyword, CVE id or CPE (or read an offline JSON export) and summarize CVSS, description and references. NVD access depends on egress allowlist. |
| `decoy_detect` | `url?`, `path?`, `timeout=10`, `user_agent?` | OPSEC decoy/honeypot detector including ArtexPot-style traps: analyzes a URL response and/or local workspace artifacts for hidden serialized fields, malicious .git config/hooks, orphan/mismatched .pyc, pickle/deserialization files, untrusted helper binaries, suspicious backup/SDK artifacts and canary markers. Never executes artifacts. |
| `dmarc_spf_check` | `domain`, `dkim_selector?`, `resolver="https://dns.google/resolve"` | Check a domain's email-authentication posture (SPF, DMARC, optional DKIM selector) via DNS-over-HTTPS and grade spoofing exposure. Passive DNS TXT lookups only. |
| `dns_axfr_check` | `domain`, `nameserver?`, `timeout=20` | Authorized DNS zone transfer check: discovers NS records and attempts AXFR with dig, reporting success or refusal. |
| `dns_lookup` | `target`, `record="A"`, `timeout=20` | Authorized DNS lookup using dig: resolves A/AAAA/CNAME/MX/NS/TXT/SOA/SRV records for an in-scope target with a safe default record type. |
| `ffuf_fuzz` | `url`, `wordlist="common.txt"`, `match_codes="200,204,301,302,307,401,403"`, `rate=50`, `timeout=300`, `user_agent?`, `threads=40` | Authorized content/parameter fuzzing with ffuf: URL must contain FUZZ (or /FUZZ is appended), wordlist resolved from /opt/wordlists, realistic User-Agent and bounded rate. |
| `graphql_introspect` | `url`, `authorization?`, `timeout=20`, `user_agent?` | Authorized GraphQL introspection probe: POSTs a standard introspection query and summarizes query/mutation fields and types. Optional Authorization header is passed only to this URL without following redirects. |
| `hash_identify` | `hash` | Identify likely hash/credential format candidates from a hash string (bcrypt, argon2, crypt formats, MD5/SHA family) with ambiguity notes. Offline utility only. |
| `http_probe` | `url`, `method="GET"`, `timeout=15`, `follow_redirects=true`, `insecure=false`, `user_agent?` | Authorized HTTP probe with a realistic browser User-Agent: status, headers, security-header audit, title, body size and optional redirect/insecure control. Reads at most 200 KB. |
| `httpx_probe` | `target`, `timeout=10`, `user_agent?`, `tech_detect=true`, `targets?`, `threads=50` | Authorized HTTP probing with ProjectDiscovery httpx: status, title, tech detection and web server, using a realistic User-Agent and update-check disabled. |
| `jwt_alg_none` | `token` | Generate alg=none JWT variants from a supplied token for authorized authentication-bypass testing; decodes header/payload and outputs unsigned tokens. |
| `jwt_crack` | `token`, `wordlist?`, `timeout=60` | Authorized JWT HMAC secret check: verifies a JWT signed with HS256/384/512 against a built-in common-secret list or a wordlist under /opt/wordlists or /workspace. |
| `jwt_decode` | `token` | Decode a JWT header and payload (no signature verification) and report algorithm, claims and expiry status for authorized token testing. |
| `nmap_scan` | `target`, `ports="1-1024"`, `service_detection=false`, `timeout=300` | Authorized nmap TCP connect scan of an in-scope host: default ports 1-1024, optional light service detection; safe argument validation and no shell. |
| `nuclei_scan` | `target`, `severity="low,medium,high,critical"`, `timeout=300`, `user_agent?`, `concurrency=50`, `rate_limit=150` | Authorized nuclei template scan against an in-scope URL: JSONL output, selected severities, update check disabled and a realistic User-Agent. |
| `open_redirect_check` | `url`, `param`, `timeout=10`, `user_agent?` | Authorized open-redirect lead check: tests common redirect payloads on a query parameter and inspects Location/body/meta-refresh without following redirects. |
| `payload_encode` | `text`, `encoding="url"`, `action="encode"` | Encode or decode text for authorized payload testing: url, base64, base64url, hex, html, unicode and rot13. |
| `robots_sitemap` | `base_url`, `timeout=15`, `user_agent?` | Authorized discovery of robots.txt and sitemap.xml: reports status, Allow/Disallow rules and sitemap URLs using a realistic User-Agent. |
| `s3_bucket_check` | `bucket`, `region="us-east-1"`, `timeout=15`, `user_agent?` | Authorized S3 bucket exposure check: queries S3 list and website endpoints and reports public listing, AccessDenied or NoSuchBucket for an in-scope bucket. |
| `secret_scan` | `path`, `max_files=200`, `max_bytes=2000000` | Scan files in the authorized workspace for common secret patterns (cloud keys, tokens, private keys, credentials), printing masked evidence. Read-only utility. |
| `security_headers_audit` | `url`, `timeout=15`, `insecure=false` | Audit a URL's HTTP security response headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP/CORP) and flag missing/weak headers plus version/tech disclosure. Passive single GET, realistic browser UA, no exploitation. |
| `sqlmap_test` | `url`, `level=1`, `risk=1`, `timeout=300`, `user_agent?` | Authorized SQL injection check with sqlmap in batch/smart mode: bounded level/risk, realistic User-Agent, no interactive prompts. |
| `ssti_probe` | `url`, `param`, `method="GET"`, `timeout=10`, `user_agent?` | Authorized SSTI lead probe: sends arithmetic template payloads to a single parameter and reports whether the evaluated result (49) appears in the response. Not a proof by itself; verify impact safely. |
| `subdomain_takeover_check` | `domain`, `timeout=10`, `user_agent?` | Authorized subdomain takeover check: resolves CNAME chain with dig and checks known provider fingerprints (GitHub Pages, Heroku, S3, Azure, CloudFront, Netlify, Vercel, etc.) in CNAME and HTTP response. |
| `subfinder_enum` | `domain`, `all_sources=false`, `timeout=120` | Authorized passive subdomain enumeration with subfinder for an in-scope domain. |
| `tech_fingerprint` | `url`, `timeout=15`, `user_agent?`, `insecure=false` | Authorized technology fingerprinting: fetch a URL and report server/framework/CMS/CDN hints, versions, title, cookies, scripts, CPE candidates and CVE search queries. |
| `tls_inspect` | `host`, `port=443`, `timeout=10` | Authorized TLS endpoint inspection: certificate subject/issuer/SAN/expiry, negotiated TLS version and cipher, and hostname verification result. Does not send application data. |
| `whois_lookup` | `target`, `timeout=30` | Authorized WHOIS lookup for an in-scope domain or IP address using the bundled whois client. |
| `wordlist_inventory` | `path?` | List bundled ARTEX wordlists under /opt/wordlists and workspace wordlists with sizes and line counts so fuzzing tools can pick a valid list. |
| `xss_reflection_check` | `url`, `param`, `method="GET"`, `timeout=10`, `user_agent?` | Authorized XSS reflection lead check: sends marker payloads to one parameter and reports raw (unescaped) vs escaped reflection with a response snippet. |
<!-- catalog:tools-reference:end -->

## Security notes

- `graphql_introspect` sends an optional `authorization` parameter only to the supplied URL and refuses redirects, so tokens do not follow a cross-origin redirect.
- `http_probe` and `cors_check` refuse redirects only when configured (`follow_redirects=false`); prefer this when sending credentials/cookies.
- None of the tools store secrets in their exec specs.
- Tools are for authorized targets only; the worker sandbox, target gate and egress proxy remain enforced.
