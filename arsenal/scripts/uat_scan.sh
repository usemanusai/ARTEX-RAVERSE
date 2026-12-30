#!/usr/bin/env bash
#
# uat_scan.sh — pre-production attack simulation for a UAT environment.
#
# AUTHORIZED SECURITY TESTING ONLY. This runs real scanners against the host you
# name. Only point it at systems you own or are explicitly authorized to test.
# It does not grant authorization. Prefer a UAT/staging host over production.
#
# Usage:
#   TARGET=https://uat.example.com UAT_CONFIRM=uat.example.com ./scripts/uat_scan.sh
#
# Env:
#   TARGET       Required. URL (https assumed) or host of the system under test.
#   UAT_CONFIRM  Required. Must equal TARGET's hostname — an explicit
#                acknowledgement that you are authorized to test it.
#   UAT_ACTIVE   Optional. "1" enables active injection/XSS probes (sqlmap,
#                dalfox). Default 0 = passive/assessment only.
#   OUTDIR       Optional. Report directory (default /workspace/reports or ./reports).
#
# Each phase is best-effort: a missing tool is skipped with a note, so this also
# works on partial installs. Every tool's raw output is saved under OUTDIR.

set -u

# ---------------------------------------------------------------- setup ------
TARGET="${TARGET:-}"
UAT_CONFIRM="${UAT_CONFIRM:-}"
UAT_ACTIVE="${UAT_ACTIVE:-0}"
KIT_TOOLS="${KIT_TOOLS:-/app/custom-tools}"
[ -d "$KIT_TOOLS" ] || KIT_TOOLS="$(cd "$(dirname "$0")/../custom-tools" 2>/dev/null && pwd || echo)"

usage() {
  sed -n '2,25p' "$0"
  exit 2
}
[ -n "$TARGET" ] || { echo "ERROR: TARGET is required."; echo; usage; }

# Derive scheme/host/url
case "$TARGET" in
  http://*|https://*) URL="$TARGET" ;;
  *)                  URL="https://$TARGET" ;;
esac
HOST="$(printf '%s' "$URL" | sed -E 's#^[a-z]+://##; s#/.*$##; s#:.*$##')"
SCHEME="$(printf '%s' "$URL" | sed -E 's#://.*##')"

# Authorization gate
if [ "$UAT_CONFIRM" != "$HOST" ]; then
  echo "ERROR: authorization gate not satisfied."
  echo "  Set UAT_CONFIRM to the exact target host to confirm you are authorized:"
  echo "      UAT_CONFIRM=$HOST"
  echo "  (you passed: '${UAT_CONFIRM:-<empty>}')"
  exit 3
fi

TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUTDIR="${OUTDIR:-/workspace/reports}"
[ -w "$(dirname "$OUTDIR")" ] 2>/dev/null || OUTDIR="./reports"
RUN="$OUTDIR/uat-$HOST-$TS"
mkdir -p "$RUN"
SUMMARY="$RUN/summary.txt"

have() { command -v "$1" >/dev/null 2>&1; }

log() { echo "$*" | tee -a "$SUMMARY"; }

# Run a bundled stdlib kit tool by name with a JSON params string.
run_kit_tool() {
  name="$1"; params="$2"
  f="$KIT_TOOLS/$name.json"
  [ -f "$f" ] || { echo "(kit tool $name not found)"; return; }
  code="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["exec"]["code"])' "$f")"
  printf '%s' "$params" | python3 -c "$code"
}

# Run a phase: phase <label> <logfile> <command...>
phase() {
  label="$1"; logf="$2"; shift 2
  tool="$1"
  if ! have "$tool"; then
    log "  [skip] $label — '$tool' not installed"
    return
  fi
  log "  [run ] $label ($tool)"
  { echo "# $label"; echo "# $(date -u) :: $*"; echo; "$@"; } >"$RUN/$logf" 2>&1
  log "         -> $logf ($(wc -l <"$RUN/$logf" | tr -d ' ') lines)"
}

# ---------------------------------------------------------------- banner -----
{
  echo "============================================================"
  echo " ARTEX UAT attack simulation"
  echo " target : $URL  (host=$HOST scheme=$SCHEME)"
  echo " mode   : $([ "$UAT_ACTIVE" = 1 ] && echo 'ACTIVE (injection/XSS enabled)' || echo 'passive/assessment')"
  echo " time   : $TS"
  echo " report : $RUN"
  echo "============================================================"
} | tee "$SUMMARY"

# ---------------------------------------------------- 1. recon / surface -----
log ""
log "[1] Recon & attack surface"
phase "TCP port/service scan (top 1000)" nmap.txt \
  nmap -Pn -sT --top-ports 1000 -sV --version-light --max-retries 1 "$HOST"
phase "HTTP probe (title/status/tech)" httpx.txt \
  httpx -silent -title -status-code -tech-detect -server -u "$URL"
phase "Subdomain enumeration (passive)" subfinder.txt \
  subfinder -silent -d "$HOST"
phase "DNS enumeration" dnsrecon.txt \
  dnsrecon -d "$HOST"

# ---------------------------------------------------- 2. TLS posture ---------
if [ "$SCHEME" = "https" ]; then
  log ""
  log "[2] TLS / certificate posture"
  phase "sslscan" sslscan.txt sslscan "$HOST"
  phase "sslyze"  sslyze.txt  sslyze "$HOST"
else
  log ""
  log "[2] TLS — skipped (target is http)"
fi

# ------------------------------------------- 3. HTTP hardening (kit tools) ---
log ""
log "[3] HTTP hardening (headers / cookies / CSP)"
log "  [run ] security headers audit"
run_kit_tool security_headers_audit "{\"url\":\"$URL\"}" >"$RUN/headers.txt" 2>&1
log "         -> headers.txt"
log "  [run ] cookie audit"
run_kit_tool cookie_audit "{\"url\":\"$URL\"}" >"$RUN/cookies.txt" 2>&1
log "         -> cookies.txt"
log "  [run ] CSP audit"
run_kit_tool csp_audit "{\"url\":\"$URL\"}" >"$RUN/csp.txt" 2>&1
log "         -> csp.txt"
log "  [run ] email auth (SPF/DMARC)"
run_kit_tool dmarc_spf_check "{\"domain\":\"$HOST\"}" >"$RUN/email-auth.txt" 2>&1
log "         -> email-auth.txt"

# ---------------------------------------------------- 4. WAF detection -------
log ""
log "[4] WAF / edge detection"
phase "wafw00f" wafw00f.txt wafw00f "$URL"

# ---------------------------------------------------- 5. vuln scanning -------
log ""
log "[5] Known-vuln & misconfiguration scanning"
phase "nuclei (info..critical)" nuclei.txt \
  nuclei -silent -severity info,low,medium,high,critical -u "$URL"
phase "nikto web server scan" nikto.txt \
  nikto -ask no -nointeractive -host "$URL"

# ---------------------------------------------------- 6. active probes -------
log ""
if [ "$UAT_ACTIVE" = "1" ]; then
  log "[6] ACTIVE injection / XSS probes (UAT_ACTIVE=1)"
  phase "sqlmap (light crawl, batch)" sqlmap.txt \
    sqlmap -u "$URL" --batch --crawl=1 --level=1 --risk=1 --smart --flush-session \
           --output-dir="$RUN/sqlmap-out"
  phase "dalfox XSS scan" dalfox.txt \
    dalfox url "$URL" --silence --no-color
else
  log "[6] ACTIVE probes — skipped (set UAT_ACTIVE=1 to enable sqlmap/dalfox)"
fi

# ---------------------------------------------------- done -------------------
log ""
log "============================================================"
log " UAT simulation complete. Review findings in:"
log "   $RUN"
log "   (start with summary.txt, then nuclei.txt / nikto.txt / headers.txt)"
log "============================================================"
