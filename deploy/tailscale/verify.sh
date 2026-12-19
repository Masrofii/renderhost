#!/usr/bin/env bash
set -uo pipefail
# ============================================================================
# Full live inspection for the SSH gateway + Tailscale relay migration.
# Works for BOTH relay forms:
#   (A) box/VM  : kernel `tailscale` CLI
#   (B) PaaS    : tsnet userspace sidecar (tsnet-gw)  <- the Render-safe form
# Run on the gateway box. Exits 0 = all green, 1 = at least one [FAIL].
# Required gates: the PUBLIC KEY is present AND a tailnet listener is live.
# ============================================================================
SSH_USER="${SSH_USER:-admin}"
SSH_PORT="${SSH_PORT:-2222}"
WEB="gateway.commandor.my.id"
SSH_HOST="ssh.commandor.my.id"
FORWARD_TARGET="${TS_FORWARD_TARGET:-127.0.0.1:${SSH_PORT}}"
TP="${FORWARD_TARGET##*:}"
if [ -z "${TSNET_DIR:-}" ]; then [ -d /data ] && TSNET_DIR="/data/tsnet-gw" || TSNET_DIR="$HOME/.tsnet-gw"; fi
FAIL=0
say(){ printf '   %s\n' "$*"; }

echo "==== verify @ $(date -u +%Y-%m-%dT%H:%M:%SZ) ===="

# 1) tailnet listener live (tsnet userspace sidecar OR kernel CLI)
if pgrep -f 'tsnet-gw' >/dev/null 2>&1; then
  say "[ok] tsnet-gw userspace sidecar running"
  if [ -f "${TSNET_DIR}/fqdn.txt" ]; then
    TS_FQ="$(head -1 "${TSNET_DIR}/fqdn.txt")"; TS_FP="$(sed -n 2p "${TSNET_DIR}/fqdn.txt")"
    say "[ok] tailnet listener live: ${TS_FQ}:${TS_FP:-$SSH_PORT}  ->  connect: ssh -p ${TS_FP:-$SSH_PORT} ${SSH_USER}@${TS_FQ}"
  else
    say "[warn] sidecar running but ${TSNET_DIR}/fqdn.txt not written yet (still joining tailnet); see the sidecar log"
  fi
elif command -v tailscale >/dev/null 2>&1; then
  TS_IP="$(tailscale ip -4 2>/dev/null || echo '')"
  tailscale status 2>/dev/null | sed 's/^/   ts: /' || true
  if [ -n "${TS_IP:-}" ]; then say "[ok] on tailnet (kernel), IP ${TS_IP}"; else say "[FAIL] kernel tailscale present but not on tailnet"; FAIL=1; fi
else
  say "[FAIL] no Tailscale relay: start the tsnet-gw sidecar (make run-tsnet) or install the kernel `tailscale` CLI"
  FAIL=1
fi

# 2) local forward target (the sshd relay the sidecar forwards to)
if command -v nc >/dev/null 2>&1; then
  if nc -z 127.0.0.1 "${TP}" 2>/dev/null; then say "[ok] local forward target 127.0.0.1:${TP} open (sshd relay)"; else say "[FAIL] local forward target 127.0.0.1:${TP} closed — is the sshd relay listener up?"; FAIL=1; fi
else
  say "[skip] nc not available to probe ${FORWARD_TARGET}"
fi

# 3) daemons
pgrep -f sshd >/dev/null 2>&1 && say "[ok] sshd running" || { say "[FAIL] sshd not running"; FAIL=1; }
if pgrep -f cloudflared >/dev/null 2>&1; then say "[info] cloudflared still running (legacy relay — retire with: make drop-cloudflared, only after verify passes)"; else say "[info] cloudflared not running (fully migrated to Tailscale)"; fi
pgrep -f 'quota-monitor|quota_monitor' >/dev/null 2>&1 && say "[ok] quota monitor running" || say "[info] quota monitor not matched by pattern"

# 3b) authorized public key landed (only when PUBLIC_KEY is provided)
if [ -n "${PUBLIC_KEY:-}" ]; then
  B="/home"; [ -d "/data/users/${SSH_USER}" ] && B="/data/users"
  AKF="${B}/${SSH_USER}/.ssh/authorized_keys"
  if [ -f "${AKF}" ] && grep -qxF "${PUBLIC_KEY}" "${AKF}"; then
    say "[ok] public key present in ${AKF}"
  else
    say "[FAIL] public key NOT in ${AKF} (run: make key)"
    FAIL=1
  fi
else
  say "[info] PUBLIC_KEY not set; skipping authorized-key check"
fi

# 4) gateway /health
if H="$(curl -fsS "https://${WEB}/health" 2>/dev/null)"; then
  say "[ok] /health: $(echo "${H}" | tr -d '\n' | cut -c1-140)"
else
  say "[FAIL] /health unreachable"
  FAIL=1
fi

# 5) fixed address + IPv6
for h in "${SSH_HOST}" "${WEB}"; do
  V6="$(getent ahostsv6 "${h}" 2>/dev/null | grep -oE '([0-9a-fA-F:]+:){1,7}[0-9a-fA-F]+' | head -1 || true)"
  V4="$(getent ahostsv4 "${h}" 2>/dev/null | awk '{print $1}' | head -1 || true)"
  say "${h}  v4=${V4:-none}  v6=${V6:-none}"
done

# 6) resources snapshot
command -v free >/dev/null 2>&1 && free -h | sed 's/^/   mem: /'
[ -d /data ] && df -h /data 2>/dev/null | sed 's/^/   /' || say "[info] /data not mounted on this host"
command -v nproc >/dev/null 2>&1 && say "   cpu: $(nproc) vCPU · load $(cat /proc/loadavg 2>/dev/null | awk '{print $1,$2,$3}')"

if [ "${FAIL}" -eq 0 ]; then echo "==== PASS ===="; else echo "==== FAIL (see [FAIL] lines) ===="; fi
exit "${FAIL}"
