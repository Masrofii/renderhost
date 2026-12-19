#!/usr/bin/env bash
set -euo pipefail
# Stop the legacy "cloudflared access ssh" relay. REVERSIBLE: the next deploy
# restarts it. The Makefile gates this behind `make verify` so the legacy relay
# is only retired after the Tailscale relay is confirmed green.
if pgrep -f 'cloudflared.*access ssh' >/dev/null 2>&1; then
  pkill -f 'cloudflared access ssh' || true
  echo "[drop-cloudflared] stopped the 'cloudflared access ssh' relay (reversible on next deploy)."
else
  echo "[drop-cloudflared] no 'cloudflared access ssh' process found (already stopped, or different cmdline)."
fi
echo "[drop-cloudflared] The Tailscale relay (tsnet-gw) is now the primary SSH path."
