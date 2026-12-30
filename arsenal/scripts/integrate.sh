#!/usr/bin/env bash
#
# integrate.sh — wire the arsenal kit into the ARTEX platform checkout (the parent repo root).
#
# The kit lives at the repo root (skills/, custom-tools/, mcps/, rules/,
# presets/) and the platform is the parent ARTEX checkout. This installs the
# kit into that platform: it copies skills into <artex>/skills, patches the kit's
# managed block in <artex>/.env, and — when an operator JWT is available — syncs
# custom tools, MCP presets, intercept rules and skill visibility via the API.
#
# Idempotent: safe to re-run. Authorized security testing only.
#
# Env:
#   PROFILE       env profile to apply (balanced|stealth|lab|opsec). Default balanced.
#   ARTEX_DIR     platform dir. Default: <kit>/.. (the repository root).
#   ARTEX_TOKEN   operator JWT; when set, the API-synced parts run too.
#   ARTEX_URL     API base URL. Default http://127.0.0.1:8787.

set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PY="${PY:-python3}"
PROFILE="${PROFILE:-balanced}"
ARTEX_DIR="${ARTEX_DIR:-$ROOT/..}"

echo "[integrate] repo root : $ROOT"
echo "[integrate] platform  : $ARTEX_DIR"
echo "[integrate] profile   : $PROFILE"

if [ ! -f "$ARTEX_DIR/go.mod" ] || [ ! -d "$ARTEX_DIR/skills" ] || [ ! -f "$ARTEX_DIR/cmd/artex/main.go" ]; then
  echo "[integrate] ERROR: $ARTEX_DIR is not a valid ARTEX checkout (need cmd/artex/main.go, skills/, go.mod)."
  exit 1
fi

echo "[integrate] installing kit (skills + env; API sync runs automatically when ARTEX_TOKEN is set)..."
if [ -n "${ARTEX_TOKEN:-}" ]; then
  echo "[integrate] ARTEX_TOKEN present -> will also sync tools/MCP/rules/visibility via ${ARTEX_URL:-http://127.0.0.1:8787}"
fi
"$PY" scripts/artex_kit.py install --artex-dir "$ARTEX_DIR" --profile "$PROFILE"

echo
echo "[integrate] current state:"
"$PY" scripts/artex_kit.py status --artex-dir "$ARTEX_DIR" 2>&1 | sed 's/^/    /' || true

if [ -z "${ARTEX_TOKEN:-}" ]; then
  cat <<EOF

[integrate] Offline wiring done (skills copied into <artex>/skills, <artex>/.env patched).
            The platform picks up skills live via its ./skills bind mount — no rebuild.

            To finish the API-synced parts (custom tools, MCP presets, intercept
            rules, skill visibility):
              1) start the platform:  make platform-up   (needs <artex>/.env w/ ARTEX_RUNNER_TOKEN)
              2) get an operator JWT  (from /api/auth/login or the browser session)
              3) sync:                ARTEX_TOKEN=<jwt> make kit-sync
EOF
fi

echo
echo "[integrate] done."
