#!/bin/sh
# Hermes on Render entrypoint.
#
# Permission model (the crash this fixes): the container starts as root, but
# the `hermes` process runs as the non-root `hermes` user. Seeding
# /opt/data/.env as root with mode 600 therefore made it unreadable to Hermes
# (PermissionError: '/opt/data/.env', crash loop). So: seed as root, then
# chown everything Hermes needs to the hermes uid/gid, self-heal any
# root-owned files left on the persistent disk by earlier boots, and drop
# privileges before starting the gateway.
set -eu
DATA="${HERMES_DATA_DIR:-/opt/data}"
HERMES_BIN="${HERMES_BIN:-hermes}"
PROXY_SCRIPT="${PROXY_SCRIPT:-/proxy.py}"

# --- Resolve the uid/gid Hermes runs as -------------------------------------
# Prefer the image's `hermes` account; fall back to HERMES_UID/HERMES_GID
# (the official image's remap knobs), then 1000:1000.
HUID="${HERMES_UID:-}"
HGID="${HERMES_GID:-}"
if [ -z "$HUID" ]; then HUID="$(id -u hermes 2>/dev/null || echo 1000)"; fi
if [ -z "$HGID" ]; then HGID="$(id -g hermes 2>/dev/null || echo "$HUID")"; fi
case "$HUID" in ''|*[!0-9]*) HUID=1000 ;; esac
case "$HGID" in ''|*[!0-9]*) HGID="$HUID" ;; esac
export HERMES_UID="$HUID" HERMES_GID="$HGID"
export HERMES_HOME="${HERMES_HOME:-$DATA}"

AM_ROOT=0
[ "$(id -u)" = "0" ] && AM_ROOT=1

mkdir -p "$DATA"

# --- Seed / sync .env from Render env vars ----------------------------------
# Secrets come only from Render env, never baked into the image. Known keys
# are synced on EVERY boot (not just first seed), so setting e.g.
# TELEGRAM_BOT_TOKEN in Render after first boot actually takes effect.
# Values are never printed.
ENV_FILE="$DATA/.env"
touch "$ENV_FILE"
sync_env_key() {
  # $1 = key name; value taken from the environment of the same name.
  eval "val=\${$1:-}"
  [ -n "$val" ] || return 0
  tmp="$ENV_FILE.tmp.$$"
  grep -v "^$1=" "$ENV_FILE" > "$tmp" || true
  printf '%s=%s\n' "$1" "$val" >> "$tmp"
  cat "$tmp" > "$ENV_FILE"
  rm -f "$tmp"
}
for v in OPENROUTER_API_KEY OPENAI_API_KEY ANTHROPIC_API_KEY \
         TELEGRAM_BOT_TOKEN TELEGRAM_ALLOWED_USERS DISCORD_BOT_TOKEN \
         DISCORD_ALLOWED_USERS API_SERVER_KEY; do
  sync_env_key "$v"
done
if [ -n "${HERMES_MODEL_BASE_URL:-}" ]; then
  OPENAI_BASE_URL="$HERMES_MODEL_BASE_URL" sync_env_key OPENAI_BASE_URL
fi
chmod 600 "$ENV_FILE" || true
echo "Synced $ENV_FILE from environment (values not logged)"

# --- Seed config.yaml if absent ---------------------------------------------
if [ ! -f "$DATA/config.yaml" ]; then
  MODEL="${HERMES_MODEL:-anthropic/claude-sonnet-4}"
  PROVIDER="${HERMES_PROVIDER:-openrouter}"
  [ -n "${HERMES_MODEL_BASE_URL:-}" ] && PROVIDER="custom"
  {
    printf 'model:\n'
    printf '  provider: %s\n' "$PROVIDER"
    printf '  default: "%s"\n' "$MODEL"
    [ -n "${HERMES_MODEL_BASE_URL:-}" ] && \
      printf '  base_url: "%s"\n' "$HERMES_MODEL_BASE_URL"
  } > "$DATA/config.yaml"
  echo "Seeded $DATA/config.yaml (provider=$PROVIDER model=$MODEL)"
fi
chmod 644 "$DATA/config.yaml" || true

# --- Ownership: self-heal + hand /opt/data to the hermes user ---------------
if [ "$AM_ROOT" = "1" ]; then
  chown "$HUID:$HGID" "$DATA" || true
  chmod 700 "$DATA" || true
  # Seeded / well-known files Hermes must read (and usually rewrite).
  for f in .env config.yaml SOUL.md auth.json; do
    [ -e "$DATA/$f" ] && chown "$HUID:$HGID" "$DATA/$f" || true
  done
  chmod 600 "$ENV_FILE" || true
  # Repair root-owned leftovers from earlier boots without scanning the
  # whole disk every start: only recurse into top-level entries that are
  # still root-owned (sessions/, skills/, memories/, logs/, ...).
  for entry in "$DATA"/* "$DATA"/.[!.]*; do
    [ -e "$entry" ] || continue
    owner="$(stat -c %u "$entry" 2>/dev/null || echo "$HUID")"
    if [ "$owner" = "0" ] && [ "$HUID" != "0" ]; then
      echo "Fixing ownership of $entry -> $HUID:$HGID"
      chown -R "$HUID:$HGID" "$entry" || true
    fi
  done
else
  # Not root (local test / user override): best-effort modes only.
  chmod 700 "$DATA" 2>/dev/null || true
  chmod 600 "$ENV_FILE" 2>/dev/null || true
fi

export HERMES_DASHBOARD="${HERMES_DASHBOARD:-1}"
export API_SERVER_ENABLED="${API_SERVER_ENABLED:-true}"
export API_SERVER_HOST="${API_SERVER_HOST:-0.0.0.0}"
export API_SERVER_PORT="${API_SERVER_PORT:-8642}"
# Root's HOME (/root) is unreadable to the hermes user; keep HOME on the disk.
if [ "$AM_ROOT" = "1" ] || [ -z "${HOME:-}" ] || [ "${HOME:-}" = "/root" ]; then
  HOME="$DATA"
fi
export HOME

# --- Drop privileges and start ----------------------------------------------
# Run both processes as the hermes user when we start as root, so files they
# create on the disk stay owned by hermes. Cascade through whatever
# privilege-drop tool the image provides; last resort run directly (the
# chown above still lets a self-dropping `hermes` wrapper read .env).
run_as_hermes() {
  if [ "$AM_ROOT" != "1" ] || [ "$HUID" = "0" ]; then
    exec "$@"
  elif command -v runuser >/dev/null 2>&1 && id hermes >/dev/null 2>&1; then
    exec runuser -u hermes -- env \
      HOME="$HOME" HERMES_HOME="$HERMES_HOME" \
      HERMES_UID="$HUID" HERMES_GID="$HGID" \
      HERMES_DASHBOARD="$HERMES_DASHBOARD" \
      API_SERVER_ENABLED="$API_SERVER_ENABLED" \
      API_SERVER_HOST="$API_SERVER_HOST" API_SERVER_PORT="$API_SERVER_PORT" \
      PORT="${PORT:-10000}" PATH="$PATH" "$@"
  elif command -v setpriv >/dev/null 2>&1; then
    exec setpriv --reuid="$HUID" --regid="$HGID" --clear-groups "$@"
  elif command -v gosu >/dev/null 2>&1; then
    exec gosu "$HUID:$HGID" "$@"
  elif command -v su >/dev/null 2>&1 && id hermes >/dev/null 2>&1; then
    # shellcheck disable=SC2016
    exec su -s /bin/sh hermes -c 'exec "$@"' sh "$@"
  else
    echo "WARNING: no privilege-drop tool found; starting as root" >&2
    exec "$@"
  fi
}

# Hermes gateway: dashboard side-process on 9119, API server on 8642.
( run_as_hermes "$HERMES_BIN" gateway run ) &
HERMES_PID=$!
# Render $PORT proxy: /health shim, /api/*+/v1/* -> 8642, else dashboard.
( run_as_hermes python3 "$PROXY_SCRIPT" ) &
PROXY_PID=$!
trap 'kill $HERMES_PID $PROXY_PID 2>/dev/null || true' TERM INT
# Exit if either dies so Render restarts the service.
while kill -0 $HERMES_PID 2>/dev/null && kill -0 $PROXY_PID 2>/dev/null; do
  sleep 5
done
echo "Hermes or proxy exited" >&2
kill $HERMES_PID $PROXY_PID 2>/dev/null || true
exit 1
