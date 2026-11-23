#!/usr/bin/env bash
# Threat Intel Platform — start the shell plus all three apps.
# Usage: ./start.sh  (Ctrl-C stops all four)
# Ports: shell 8000 (the front door), attack-surface 8001,
# cve-intel 8002, vuln-mgmt 8003.
# Each app uses its own .venv when present, else the uvicorn on PATH.
set -euo pipefail
cd "$(dirname "$0")"

start() {
  local name="$1" dir="$2" port="$3"
  local uv="uvicorn"
  # Absolute path: the subshell below cds into $dir first, so a
  # relative venv path would resolve against the wrong directory.
  if [ -x "$dir/.venv/bin/uvicorn" ]; then uv="$PWD/$dir/.venv/bin/uvicorn"; fi
  (cd "$dir" && exec "$uv" main:app --port "$port") &
  echo "started $name on http://127.0.0.1:$port (pid $!)"
}

trap 'kill $(jobs -p) 2>/dev/null' EXIT INT TERM
start "attack-surface" "apps/attack-surface-api" 8001
start "cve-intel" "apps/cve-intel-api" 8002
start "vuln-mgmt" "apps/vulnerability-management" 8003
start "platform-shell" "apps/platform-shell" 8000
echo "Front door: http://127.0.0.1:8000/ (all three tools, one address)"
wait
