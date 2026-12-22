#!/bin/sh
# One-command stable SSH relay installer — run as ROOT on your own VPS
# (public IP required; shared/FTP hosting cannot do this):
#   FRP_TOKEN='long-random-secret' sh install.sh
# Optional: FRP_REMOTE_PORT=22022 (default), FRP_PUBLIC_HOST=ssh.commandor.my.id
set -eu
FRP_VERSION="${FRP_VERSION:-0.72.1}"
REMOTE_PORT="${FRP_REMOTE_PORT:-22022}"
PUBLIC_HOST="${FRP_PUBLIC_HOST:-ssh.commandor.my.id}"
if [ "$(id -u)" != "0" ]; then echo "Run as root on your own VPS." >&2; exit 1; fi
if [ -z "${FRP_TOKEN:-}" ] || [ "${#FRP_TOKEN}" -lt 16 ]; then
  echo "Set FRP_TOKEN to a long random secret (16+ chars). Do not paste it in chat." >&2; exit 1
fi
case "$(uname -m)" in
  x86_64|amd64) arch=amd64; sha=2cd1ea94ad059d457d52a74a5346fa7807ed196187405e834f5547df20ee4394 ;;
  aarch64|arm64) arch=arm64; sha=3e871c34999cc25a20078fe3ccd3e58c6bdd339abe7a07320c5431cb08f0ce2d ;;
  *) echo "Unsupported arch $(uname -m)" >&2; exit 1 ;;
esac
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
url="https://github.com/fatedier/frp/releases/download/v${FRP_VERSION}/frp_${FRP_VERSION}_linux_${arch}.tar.gz"
curl -fsSL -o "$tmp/frp.tar.gz" "$url"
echo "${sha}  $tmp/frp.tar.gz" | sha256sum -c -
tar -xzf "$tmp/frp.tar.gz" -C "$tmp"
install -m 0755 "$tmp/frp_${FRP_VERSION}_linux_${arch}/frps" /usr/local/bin/frps
mkdir -p /etc/frp
umask 077
cat > /etc/frp/frps.toml <<EOF
bindPort = 7000
auth.method = "token"
auth.token = "${FRP_TOKEN}"
allowPorts = [
  { start = 22001, end = 22999 }
]
log.level = "info"
EOF
chmod 600 /etc/frp/frps.toml
cat > /etc/systemd/system/frps.service <<'EOF'
[Unit]
Description=frps stable SSH relay
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/local/bin/frps -c /etc/frp/frps.toml
Restart=always
RestartSec=5
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now frps
# Firewall (best effort; also open these in your VPS provider panel):
if command -v ufw >/dev/null 2>&1; then ufw allow 7000/tcp || true; ufw allow "${REMOTE_PORT}/tcp" || true; fi
IP="$(curl -fsS https://api.ipify.org || hostname -I | awk '{print $1}')"
cat <<EOF

frps is running. Finish in 3 steps:
1. DNS: A record  ${PUBLIC_HOST}  ->  ${IP}   (DNS-only / grey cloud, NOT proxied)
2. VPS provider firewall: open TCP 7000 and TCP ${REMOTE_PORT}
3. Render -> gateway service -> Environment, set:
     FRP_SERVER_ADDR=${PUBLIC_HOST}
     FRP_SERVER_PORT=7000
     FRP_TOKEN=<same secret you used here>
     FRP_REMOTE_PORT=${REMOTE_PORT}
     FRP_PUBLIC_HOST=${PUBLIC_HOST}
   Redeploy. Termius forever: host ${PUBLIC_HOST} port ${REMOTE_PORT}
EOF
