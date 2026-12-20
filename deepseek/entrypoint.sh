#!/bin/sh
set -eu
PORT="${PORT:-10000}"
MODEL_DIR="${MODEL_DIR:-/data/models}"
mkdir -p "$MODEL_DIR"
MODEL_PATH="$MODEL_DIR/$MODEL_FILE"
URL="https://huggingface.co/${MODEL_REPO}/resolve/main/${MODEL_FILE}"
size_of() { wc -c < "$1" 2>/dev/null | tr -d ' '; }
if [ ! -f "$MODEL_PATH" ] || [ "$(size_of "$MODEL_PATH")" != "$MODEL_SIZE_BYTES" ]; then
  echo "Downloading $MODEL_REPO/$MODEL_FILE ($MODEL_SIZE_BYTES bytes) -> $MODEL_PATH"
  # Resume-capable download; HF_TOKEN optional for gated repos (set in Render env only)
  AUTH=""
  [ -n "${HF_TOKEN:-}" ] && AUTH="Authorization: Bearer $HF_TOKEN"
  if command -v curl >/dev/null 2>&1; then
    if [ -n "$AUTH" ]; then curl -L --fail --retry 5 --retry-delay 10 -C - -H "$AUTH" -o "$MODEL_PATH" "$URL";
    else curl -L --fail --retry 5 --retry-delay 10 -C - -o "$MODEL_PATH" "$URL"; fi
  else
    wget -c -O "$MODEL_PATH" "$URL"
  fi
fi
ACTUAL="$(size_of "$MODEL_PATH")"
if [ "$ACTUAL" != "$MODEL_SIZE_BYTES" ]; then
  echo "ERROR: model size $ACTUAL != expected $MODEL_SIZE_BYTES" >&2; exit 1
fi
echo "Model ready: $MODEL_PATH ($ACTUAL bytes), alias $MODEL_ALIAS, port $PORT"
# llama-server binary location varies by image version
BIN="$(command -v llama-server || true)"
[ -z "$BIN" ] && [ -x /app/llama-server ] && BIN=/app/llama-server
[ -z "$BIN" ] && BIN=/llama-server
# Max-speed CPU tuning: 14B Q4_K_M, small ctx, single slot, big prompt batches,
# flash-attn + q8_0 KV cache + mlock when the llama.cpp build supports them.
HELP="$("$BIN" --help 2>&1 || true)"
has() { printf '%s' "$HELP" | grep -q -- "$1"; }
set -- "$BIN" --host 0.0.0.0 --port "$PORT" -m "$MODEL_PATH" \
  -c "${CTX_SIZE:-8192}" -t "${THREADS:-12}" --alias "$MODEL_ALIAS" \
  --parallel "${PARALLEL:-1}" --cont-batching \
  -b "${BATCH_SIZE:-2048}" -ub "${UBATCH_SIZE:-1024}"
if has '--flash-attn'; then set -- "$@" --flash-attn on; fi
if has '--cache-type-k'; then set -- "$@" -ctk q8_0 -ctv q8_0; fi
if has '--mlock'; then set -- "$@" --mlock; fi
echo "llama-server args: $*"
[ -n "${MODEL_API_KEY:-}" ] && set -- "$@" --api-key "$MODEL_API_KEY"
exec "$@"
