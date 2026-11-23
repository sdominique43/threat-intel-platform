#!/usr/bin/env bash
# Threat Intel Platform — stop all four services.
# Usage: bash stop.sh
# Kills whatever is listening on ports 8000–8003 (the shell plus the
# three apps). Use it when the terminal that ran ./start.sh is closed,
# or when you just want everything off. Safe to run when nothing is
# running — it just says so.
set -uo pipefail

# Find the PIDs listening on a port: lsof on macOS, ss on Linux.
pids_for_port() {
  local port="$1"
  if command -v lsof >/dev/null 2>&1; then
    lsof -ti ":$port" 2>/dev/null
  elif command -v ss >/dev/null 2>&1; then
    ss -ltnp 2>/dev/null | grep ":$port " | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u
  fi
}

stopped=0
for port in 8000 8001 8002 8003; do
  pids=$(pids_for_port "$port")
  if [ -z "$pids" ]; then
    echo "port $port: nothing running"
    continue
  fi
  # TERM first, then KILL anything still there after a short wait.
  kill $pids 2>/dev/null
  for _ in 1 2 3 4 5; do
    sleep 1
    still=$(pids_for_port "$port")
    [ -z "$still" ] && break
  done
  still=$(pids_for_port "$port")
  if [ -n "$still" ]; then
    kill -9 $still 2>/dev/null
    sleep 1
  fi
  if [ -z "$(pids_for_port "$port")" ]; then
    echo "port $port: stopped (was $pids)"
    stopped=1
  else
    echo "port $port: could not stop $pids — check manually"
  fi
done

if [ "$stopped" = 1 ]; then
  echo "All platform services stopped."
else
  echo "Nothing was running."
fi
