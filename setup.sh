#!/usr/bin/env bash
# Threat Intel Platform — one-time local setup.
# Usage: bash setup.sh
# Creates a venv + installs deps for each app. Needs Python 3.10+
# (the pinned FastAPI and uvicorn both require it). Nothing here
# touches GitHub — run it in a clone you already have.
set -euo pipefail
cd "$(dirname "$0")"

# Pick a Python 3.10+ interpreter.
PY=""
for cand in python3.12 python3.11 python3.10 python3; do
  if command -v "$cand" >/dev/null 2>&1; then
    if "$cand" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" 2>/dev/null; then
      PY="$cand"; break
    fi
  fi
done
if [ -z "$PY" ]; then
  echo "No Python 3.10+ found (python3 is $(python3 --version 2>&1))."
  echo "Install Python 3.12, then run: bash setup.sh"
  echo "  brew install python@3.12"
  echo "  (or the installer at https://www.python.org/downloads/)"
  exit 1
fi
echo "Using $PY ($($PY --version))"

for app in attack-surface-api cve-intel-api vulnerability-management platform-shell; do
  dir="apps/$app"
  venv_py="$dir/.venv/bin/python"
  if [ -x "$venv_py" ]; then
    # A venv built with Python 3.9 can't install the pinned deps;
    # rebuild it with the newer interpreter.
    if ! "$venv_py" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" 2>/dev/null; then
      echo "--- $app: venv is too old ($("$venv_py" --version 2>&1)), rebuilding"
      rm -rf "$dir/.venv"
    fi
  fi
  if [ ! -x "$dir/.venv/bin/python" ]; then
    echo "--- $app: creating venv"
    "$PY" -m venv "$dir/.venv"
  fi
  echo "--- $app: installing deps"
  "$dir/.venv/bin/pip" install -q --upgrade pip
  "$dir/.venv/bin/pip" install -q -r "$dir/requirements.txt"
done

chmod +x start.sh stop.sh
echo ""
echo "Setup done. Start everything with: ./start.sh"
echo "Stop everything with: bash stop.sh"
echo "Front door: http://127.0.0.1:8000/"
