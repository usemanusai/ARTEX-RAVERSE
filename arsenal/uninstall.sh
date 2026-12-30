#!/usr/bin/env sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if command -v python3 >/dev/null 2>&1; then
  PY=python3
elif command -v python >/dev/null 2>&1; then
  PY=python
else
  echo "Python 3.9+ is required (python3 or python not found)" >&2
  exit 1
fi
exec "$PY" "$ROOT/scripts/artex_kit.py" uninstall "$@"
