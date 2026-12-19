#!/usr/bin/env bash
set -euo pipefail
# Stop the tsnet userspace relay sidecar (does NOT touch cloudflared).
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -z "${TSNET_DIR:-}" ]; then
  [ -d /data ] && TSNET_DIR="/data/tsnet-gw" || TSNET_DIR="$HOME/.tsnet-gw"
fi
PIDF="$TSNET_DIR/tsnet-gw.pid"
if [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then
  kill "$(cat "$PIDF")"
  rm -f "$PIDF"
  echo "[stop] tsnet-gw stopped."
else
  if pgrep -f 'tsnet-gw' >/dev/null 2>&1; then
    pkill -f 'tsnet-gw' || true
    echo "[stop] tsnet-gw stopped (matched by name)."
  else
    echo "[stop] tsnet-gw not running."
  fi
fi
