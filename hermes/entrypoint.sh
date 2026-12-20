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

# --- Seed / sync config.yaml model block ------------------------------------
# Sync provider/default/base_url from env on EVERY boot (preserving the rest
# of config.yaml), so switching Hermes brain DeepSeek<->Qwen is just an env
# change in Render + redeploy, no disk wipe needed.
# Default brain = own Qwen service (faster, non-reasoning) when a base URL
# is wired; otherwise keep the OpenRouter default. Parent sets env:
# HERMES_MODEL_BASE_URL=https://qwen-uncensored.onrender.com/v1
# HERMES_MODEL=qwen-uncensored  (switch to deepseek-uncensored + its URL
# for the reasoning model; config syncs on boot, no disk wipe.)
if [ -n "${HERMES_MODEL_BASE_URL:-}" ]; then
  MODEL="${HERMES_MODEL:-qwen-uncensored}"; PROVIDER="custom"
else
  MODEL="${HERMES_MODEL:-anthropic/claude-sonnet-4}"
  PROVIDER="${HERMES_PROVIDER:-openrouter}"
fi
# Own-model speed: server ctx is 4096, but Hermes refuses declared context
# <64000, so declare 64000 (minimum) and compress very early (5% = 3200
# tokens) to keep prompts inside the real 4096 window. Override via
# HERMES_CONTEXT_LENGTH / HERMES_COMPRESSION_THRESHOLD in Render env.
DATA="$DATA" MODEL="$MODEL" PROVIDER="$PROVIDER" \
BASE_URL="${HERMES_MODEL_BASE_URL:-}" \
CTX_LEN="${HERMES_CONTEXT_LENGTH:-64000}" \
COMP_THRESHOLD="${HERMES_COMPRESSION_THRESHOLD:-0.05}" python3 - <<'PYEOF'
import os, pathlib, re
data = pathlib.Path(os.environ["DATA"]); cfg = data / "config.yaml"
model, provider, base = os.environ["MODEL"], os.environ["PROVIDER"], os.environ["BASE_URL"]
lines = cfg.read_text().splitlines() if cfg.exists() else []
out, in_model, seen = [], False, set()
for line in lines:
    if re.match(r"^model:\s*$", line):
        in_model = True; out.append(line); continue
    if in_model and re.match(r"^\S", line):
        in_model = False
    if in_model:
        m = re.match(r"^(\s+)(provider|default|base_url|context_length):", line)
        if m:
            key = m.group(2); seen.add(key)
            val = {"provider": provider, "default": f'"{model}"',
                   "base_url": f'"{base}"',
                   "context_length": os.environ.get("CTX_LEN", "64000")}[key]
            if key == "base_url" and not base:
                continue
            out.append(f"{m.group(1)}{key}: {val}"); continue
    out.append(line)
if not any(re.match(r"^model:\s*$", l) for l in out):
    out += ["model:", f"  provider: {provider}", f'  default: "{model}"']
    seen = {"provider", "default"}
    if base: out.append(f'  base_url: "{base}"')
    if base: out.append(f"  context_length: {os.environ.get('CTX_LEN','64000')}")
else:
    # insert missing keys right after the model: line
    idx = next(i for i, l in enumerate(out) if re.match(r"^model:\s*$", l))
    add = []
    if "provider" not in seen: add.append(f"  provider: {provider}")
    if "default" not in seen: add.append(f'  default: "{model}"')
    if base and "base_url" not in seen: add.append(f'  base_url: "{base}"')
    if base and "context_length" not in seen:
        add.append(f"  context_length: {os.environ.get('CTX_LEN','64000')}")
    out[idx+1:idx+1] = add
if base:
    thr = os.environ.get("COMP_THRESHOLD", "0.05")
    if any(re.match(r"^compression:\s*$", l) for l in out):
        out2, in_c, seen_t = [], False, False
        for line in out:
            if re.match(r"^compression:\s*$", line): in_c = True
            elif in_c and re.match(r"^\S", line): in_c = False
            if in_c and re.match(r"^\s+threshold:", line):
                out2.append(f"  threshold: {thr}"); seen_t = True; continue
            out2.append(line)
            if in_c and re.match(r"^compression:\s*$", line) and not seen_t:
                pass
        if not seen_t:
            idx = next(i for i, l in enumerate(out2) if re.match(r"^compression:\s*$", l))
            out2[idx+1:idx+1] = [f"  threshold: {thr}"]
        out = out2
    else:
        out += ["compression:", "  enabled: true", f"  threshold: {thr}",
                "  target_ratio: 0.20", "  protect_last_n: 10"]
cfg.write_text("\n".join(out) + "\n")
print(f"Synced config.yaml model block (provider={provider} model={model})")
PYEOF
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
