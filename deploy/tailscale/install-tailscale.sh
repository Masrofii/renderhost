#!/usr/bin/env bash
set -euo pipefail
# ============================================================================
# Tailscale relay migration for the ssh-gateway
# Replaces the `cloudflared access ssh` relay with Tailscale: sshd listens on
# 127.0.0.1:2222 and is reached over the tailnet (no per-device CF Access).
#
# RUN ON THE GATEWAY BOX. Secrets come from the environment — never hardcode.
#
#   TS_AUTH_KEY     Tailscale auth key (required). Create it in your tailnet,
#                   or from a self-hosted Tailscale-in-a-Box (TIAAB) server.
#   TS_COORDINATION Optional: self-hosted TIAAB base URL (cloud-free, $0).
#                   If unset, the official Tailscale cloud (free personal) is used.
#   SSH_USER        default admin
#   SSH_PORT        default 2222
#   PUBLIC_KEY      optional: also authorize this public key line now
#   DROP_CLOUDFLARED=1   (or pass --drop-cloudflared) stop the legacy relay
#
# Free options that satisfy "remove cloudflared":
#   (a) Tailscale-in-a-Box — self-hosted coordination server, $0, no cloud.
#   (b) Tailscale cloud personal plan — free, auth key from the admin console.
# ============================================================================

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64|arm) ARCH=arm64 ;;
  *) echo "unsupported arch: $ARCH" >&2; exit 1 ;;
esac

SSH_USER="${SSH_USER:-admin}"
SSH_PORT="${SSH_PORT:-2222}"
HOSTNAME_TAG="${TS_HOSTNAME:-ssh-commandor}"

echo "==== install-tailscale @ $(date -u +%Y-%m-%dT%H:%M:%SZ) ===="

# 1) Tailscale binary (userspace-friendly; TUN/NET_ADMIN is NOT required).
if ! command -v tailscale >/dev/null 2>&1; then
  echo "[install] fetching Tailscale CLI (${ARCH})..."
  curl -fsSL "https://pkgs.tailscale.com/stable/tailscale-${ARCH}.deb" -o /tmp/tailscale.deb || \
    curl -fsSL "https://github.com/tailscale/tailscale/releases/latest/download/tailscale_${ARCH}.deb" -o /tmp/tailscale.deb
  # PaaS note: on Render the dpkg lock is non-root-restricted; fall back to a
  # vendored binary so the service's start command can drop it in PATH.
  if command -v apt-get >/dev/null 2>&1; then
    dpkg -i /tmp/tailscale.deb 2>/dev/null || \
      sudo -n dpkg -i /tmp/tailscale.deb 2>/dev/null || \
      { command -v install >/dev/null 2>&1 && install -m0755 -D /tmp/tailscale.deb /usr/local/bin/tailscale || echo "  ! place a tailscale binary in PATH"; }
  fi
fi
tailscale version 2>/dev/null | head -1 || { echo "ERROR: tailscale not on PATH — install a binary (see README)." >&2; exit 1; }

# 2) Authorize on the tailnet.
if [ -n "${TS_COORDINATION:-}" ]; then
  echo "[up] self-hosted TIAAB: ${TS_COORDINATION}"
  export TS_SERVER="${TS_COORDINATION}"
fi
if [ -z "${TS_AUTH_KEY:-}" ]; then
  echo "ERROR: set TS_AUTH_KEY (Tailscale auth key) before running." >&2
  exit 2
fi
tailscale up \
  --hostname="${HOSTNAME_TAG}" \
  --auth-key="${TS_AUTH_KEY}" \
  --advertise-tags=tagssh \
  --ssh=false \
  --accept-routes || true
tailscale status 2>/dev/null || true
TS_IP="$(tailscale ip -4 2>/dev/null || echo "")"
echo "[up] tailnet IP: ${TS_IP:-unknown}  ·  FQDN hint: ${HOSTNAME_TAG}.tail1.net (cloud) or TIAAB MagicDNS"

# 3) Dedicated sshd listener on 127.0.0.1:SSH_PORT (reached via the tailnet).
mkdir -p /etc/ssh
cat > "/etc/ssh/sshd_rel_${SSH_PORT}.conf" <<EOF
Port ${SSH_PORT}
ListenAddress 127.0.0.1
AllowUsers ${SSH_USER}
PubkeyAuthentication yes
PasswordAuthentication no
EOF
echo "[sshd] relay listener config: /etc/ssh/sshd_rel_${SSH_PORT}.conf (ensure it is Include'd + sshd reloaded)"

# 4) Optionally authorize a public key now.
if [ -n "${PUBLIC_KEY:-}" ]; then
  export SSH_USER
  bash "$(cd "$(dirname "$0")" && pwd)/add-public-key.sh"
fi

# 5) Optionally retire the cloudflared SSH relay (reversible on next deploy).
if { [ "${DROP_CLOUDFLARED:-0}" = "1" ] || [ "${1:-}" = "--drop-cloudflared" ]; }; then
  echo "[cloudflared] stopping legacy SSH relay (reversible)."
  pgrep -f 'cloudflared.*access ssh' >/dev/null 2>&1 && pkill -f 'cloudflared access ssh' || true
fi

cat <<EOF

[done] Tailscale relay configured.
  Client connect (from any device on the tailnet):
    ssh -p ${SSH_PORT} ${SSH_USER}@${TS_IP:-ssh-commandor.tail1.net}
  Verify:
    bash $(cd "$(dirname "$0")" && pwd)/verify.sh
EOF
