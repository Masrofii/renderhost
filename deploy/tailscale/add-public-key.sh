#!/usr/bin/env bash
set -euo pipefail
# Append an SSH public key to the (isolated) user's authorized_keys.
#   PUBLIC_KEY  required, full public key line, e.g. "ssh-ed25519 AAAA... you@host"
#   SSH_USER    default admin
#   SSH_BASE    default /home (auto-detects the isolated /data/users base on this gateway)
SSH_USER="${SSH_USER:-admin}"
[ -n "${PUBLIC_KEY:-}" ] || { echo "ERROR: set PUBLIC_KEY to the full public key line." >&2; exit 2; }

# Isolated accounts live under /data/users on this gateway; fall back to /home.
SSH_BASE="/home"
[ -d "/data/users/${SSH_USER}" ] && SSH_BASE="/data/users"
HOME_DIR="${SSH_BASE}/${SSH_USER}"
SSH_DIR="${HOME_DIR}/.ssh"
KEYS="${SSH_DIR}/authorized_keys"

mkdir -p "${SSH_DIR}"
chmod 700 "${SSH_DIR}" 2>/dev/null || true
touch "${KEYS}"

if grep -qxF "${PUBLIC_KEY}" "${KEYS}"; then
  echo "[key] already present for ${SSH_USER}."
else
  printf '%s\n' "${PUBLIC_KEY}" >> "${KEYS}"
  echo "[key] added to ${KEYS}"
fi
chmod 600 "${KEYS}" 2>/dev/null || true
chown "${SSH_USER}:${SSH_USER}" "${KEYS}" 2>/dev/null || true
echo "[key] ${SSH_USER} authorized keys: $(wc -l < "${KEYS}" 2>/dev/null || echo n/a)"
