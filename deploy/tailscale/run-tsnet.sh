#!/usr/bin/env bash
set -euo pipefail
# Start (or ensure running) the tsnet userspace relay sidecar ON THE GATEWAY BOX.
# Idempotent. Does NOT touch cloudflared.
#
# Auto-start with the service: append to the Render start command (one line):
#   bash /app/deploy/tailscale/run-tsnet.sh &
# (or whatever absolute path the kit lands in the container at). The sidecar
# then re-joins the tailnet and re-advertises the relay on every deploy/restart.
#
# Secrets come from the environment — never hardcode:
#   TS_AUTH_KEY   required: Tailscale auth key for your normal account.
#   TSNET_DIR     optional: persistent state dir (Render disk mount, e.g. /data/tsnet-gw).
#   TS_HOSTNAME / TS_SERVICE_PORT / TS_FORWARD_TARGET / TSNET_BIN / TS_CONTROL_URL
#   SSH_PORT      optional: local sshd port the sidecar forwards to (default 22,
#                 matching gateway.py SSH_PORT; the tailnet listener stays 2222).
HERE="$(cd "$(dirname "$0")" && pwd)"
SSH_PORT="${SSH_PORT:-22}"

# --- resolve the sidecar binary -------------------------------------------------
TSNET_BIN="${TSNET_BIN:-$HERE/../bin/tsnet-gw-linux-amd64}"
[ -x "$TSNET_BIN" ] || TSNET_BIN="$HERE/tsnet-gw"
[ -x "$TSNET_BIN" ] || { echo "ERROR: tsnet-gw binary not found. Build it (make build-tsnet) or set TSNET_BIN." >&2; exit 2; }

# --- resolve a (persistent) state dir ------------------------------------------
if [ -z "${TSNET_DIR:-}" ]; then
  [ -d /data ] && TSNET_DIR="/data/tsnet-gw" || TSNET_DIR="$HOME/.tsnet-gw"
fi
mkdir -p "$TSNET_DIR"
PIDF="$TSNET_DIR/tsnet-gw.pid"
LOGF="$TSNET_DIR/tsnet-gw.log"

# --- idempotency ----------------------------------------------------------------
if [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then
  echo "[run] tsnet-gw already running (pid $(cat "$PIDF"))."
  [ -f "$TSNET_DIR/fqdn.txt" ] && echo "[run] connect: ssh -p ${TS_SERVICE_PORT:-2222} admin@$(head -1 "$TSNET_DIR/fqdn.txt")"
  exit 0
fi

# --- required secret -------------------------------------------------------------
# Either env name works (TS_AUTH_KEY wins), same as gateway.py.
export TS_AUTH_KEY="${TS_AUTH_KEY:-${TAILSCALE_AUTHKEY:-}}"
: "${TS_AUTH_KEY:?ERROR: export TS_AUTH_KEY or TAILSCALE_AUTHKEY before starting the sidecar.}"

export TS_HOSTNAME="${TS_HOSTNAME:-ssh-commandor}"
export TS_SERVICE_PORT="${TS_SERVICE_PORT:-2222}"
export TS_FORWARD_TARGET="${TS_FORWARD_TARGET:-127.0.0.1:$SSH_PORT}"
export TSNET_DIR

nohup "$TSNET_BIN" >>"$LOGF" 2>&1 &
echo $! > "$PIDF"
sleep 2
if kill -0 "$(cat "$PIDF")" 2>/dev/null; then
  echo "[run] tsnet-gw started (pid $(cat "$PIDF")). Log: $LOGF"
  echo "[run] Once joined:  ssh -p ${TS_SERVICE_PORT} admin@$( { [ -f "$TSNET_DIR/fqdn.txt" ] && head -1 "$TSNET_DIR/fqdn.txt" || echo "<fqdn from $LOGF>"; } )"
else
  echo "[run] tsnet-gw failed to stay up; last log lines:" >&2
  tail -n 25 "$LOGF" >&2 || true
  exit 1
fi
