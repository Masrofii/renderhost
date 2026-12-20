#!/bin/sh
set -eu
DATA="${HERMES_DATA_DIR:-/opt/data}"
mkdir -p "$DATA"
# Seed .env from Render env vars if absent (secrets only from Render env, never baked)
if [ ! -f "$DATA/.env" ]; then
  : > "$DATA/.env"; chmod 600 "$DATA/.env" || true
  for v in OPENROUTER_API_KEY OPENAI_API_KEY ANTHROPIC_API_KEY TELEGRAM_BOT_TOKEN TELEGRAM_ALLOWED_USERS DISCORD_BOT_TOKEN API_SERVER_KEY; do
    eval "val=\${$v:-}"
    [ -n "$val" ] && printf '%s=%s\n' "$v" "$val" >> "$DATA/.env"
  done
  [ -n "${HERMES_MODEL_BASE_URL:-}" ] && printf 'OPENAI_BASE_URL=%s\n' "$HERMES_MODEL_BASE_URL" >> "$DATA/.env"
  echo "Seeded $DATA/.env from environment"
fi
# Seed config.yaml if absent
if [ ! -f "$DATA/config.yaml" ]; then
  MODEL="${HERMES_MODEL:-anthropic/claude-sonnet-4}"
  PROVIDER="${HERMES_PROVIDER:-openrouter}"
  [ -n "${HERMES_MODEL_BASE_URL:-}" ] && PROVIDER="custom"
  cat > "$DATA/config.yaml" <<YAML
model:
  provider: $PROVIDER
  default: "$MODEL"
YAML
  [ -n "${HERMES_MODEL_BASE_URL:-}" ] && printf '  base_url: "%s"\n' "$HERMES_MODEL_BASE_URL" >> "$DATA/config.yaml"
  echo "Seeded $DATA/config.yaml (provider=$PROVIDER model=$MODEL)"
fi
export HERMES_DASHBOARD="${HERMES_DASHBOARD:-1}"
export API_SERVER_ENABLED="${API_SERVER_ENABLED:-true}"
export API_SERVER_HOST="${API_SERVER_HOST:-0.0.0.0}"
# Start Hermes gateway (dashboard side-process on 9119, API on 8642), proxy on $PORT
hermes gateway run &
HERMES_PID=$!
python3 /proxy.py &
PROXY_PID=$!
trap 'kill $HERMES_PID $PROXY_PID 2>/dev/null || true' TERM INT
# Exit if either dies so Render restarts the service
while kill -0 $HERMES_PID 2>/dev/null && kill -0 $PROXY_PID 2>/dev/null; do sleep 5; done
echo "Hermes or proxy exited" >&2
kill $HERMES_PID $PROXY_PID 2>/dev/null || true
exit 1
