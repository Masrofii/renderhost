#!/bin/sh
set -eu
PORT="${PORT:-10000}"
MODEL_DIR="${MODEL_DIR:-/data/models}"
mkdir -p "$MODEL_DIR"
# Model selection: image defaults below; override any of these in Render env
# (no code change) to revert/switch, e.g. back to 14B/32B:
#   MODEL_REPO MODEL_FILE MODEL_SIZE_BYTES  (HF repo/file/exact bytes)
#   MODEL_URL  (full download URL, wins over repo/file)
#   MODEL_SIZE_BYTES=0  skips the exact-size check for custom models.
MODEL_REPO="${MODEL_REPO:-mradermacher/DeepSeek-R1-Distill-Llama-8B-Abliterated-GGUF}"
MODEL_FILE="${MODEL_FILE:-DeepSeek-R1-Distill-Llama-8B-Abliterated.Q4_K_M.gguf}"
MODEL_SIZE_BYTES="${MODEL_SIZE_BYTES:-4920737344}"
MODEL_ALIAS="${MODEL_ALIAS:-deepseek-uncensored}"
MODEL_PATH="$MODEL_DIR/$MODEL_FILE"
URL="${MODEL_URL:-https://huggingface.co/${MODEL_REPO}/resolve/main/${MODEL_FILE}}"
size_of() { wc -c < "$1" 2>/dev/null | tr -d ' '; }
need_download=0
if [ ! -f "$MODEL_PATH" ]; then need_download=1;
elif [ "$MODEL_SIZE_BYTES" != "0" ] && [ "$(size_of "$MODEL_PATH")" != "$MODEL_SIZE_BYTES" ]; then need_download=1; fi
if [ "$need_download" = "1" ]; then
  echo "Downloading $URL ($MODEL_SIZE_BYTES bytes) -> $MODEL_PATH"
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
if [ "$MODEL_SIZE_BYTES" != "0" ] && [ "$ACTUAL" != "$MODEL_SIZE_BYTES" ]; then
  echo "ERROR: model size $ACTUAL != expected $MODEL_SIZE_BYTES" >&2; exit 1
fi
echo "Model ready: $MODEL_PATH ($ACTUAL bytes), alias $MODEL_ALIAS, port $PORT"
BIN="$(command -v llama-server || true)"
[ -z "$BIN" ] && [ -x /app/llama-server ] && BIN=/app/llama-server
[ -z "$BIN" ] && BIN=/llama-server
# Max Render-CPU speed: 8B Q4_K_M, ctx 4096, single slot, all 12 threads for
# both generation and prompt batch, flash-attn, q8 KV, mlock+no-mmap (96GB
# RAM: weights fully resident, no page faults; slower cold load only),
# prompt cache reuse. Optional flags are capability-guarded via --help.
HELP="$("$BIN" --help 2>&1 || true)"
has() { printf '%s' "$HELP" | grep -q -- "$1"; }
set -- "$BIN" --host 0.0.0.0 --port "$PORT" -m "$MODEL_PATH" \
  -c "${CTX_SIZE:-4096}" -t "${THREADS:-12}" --alias "$MODEL_ALIAS" \
  --parallel "${PARALLEL:-1}" --cont-batching \
  -b "${BATCH_SIZE:-2048}" -ub "${UBATCH_SIZE:-1024}"
if has '--threads-batch'; then set -- "$@" --threads-batch "${THREADS_BATCH:-12}"; fi
if has '--flash-attn'; then set -- "$@" --flash-attn on; fi
if has '--cache-type-k'; then set -- "$@" -ctk q8_0 -ctv q8_0; fi
if has '--mlock'; then set -- "$@" --mlock; fi
if [ "${NO_MMAP:-1}" != "0" ] && has '--no-mmap'; then set -- "$@" --no-mmap; fi
if has '--cache-reuse'; then set -- "$@" --cache-reuse "${CACHE_REUSE:-256}"; fi
# Speculative decoding: OFF by default. A verified Qwen3-0.6B abliterated
# draft exists, but on CPU with an 8B Q4 target, draft+verify overhead is
# usually net-neutral/negative in llama-server; DeepSeek-Llama has no
# verified small abliterated Llama-tokenizer draft. Opt in only by placing
# a draft GGUF on disk and setting DRAFT_MODEL_PATH (+ DRAFT_MAX).
if [ -n "${DRAFT_MODEL_PATH:-}" ] && [ -f "$DRAFT_MODEL_PATH" ] && has '--model-draft'; then
  set -- "$@" --model-draft "$DRAFT_MODEL_PATH" --draft-max "${DRAFT_MAX:-8}"
fi
# Reasoning cap (DeepSeek R1 distill): set REASONING_BUDGET=0..N in Render
# env to cap thinking tokens if this llama.cpp build supports it.
if [ -n "${REASONING_BUDGET:-}" ] && has '--reasoning-budget'; then
  set -- "$@" --reasoning-budget "$REASONING_BUDGET"
fi
echo "llama-server args: $*"
[ -n "${MODEL_API_KEY:-}" ] && set -- "$@" --api-key "$MODEL_API_KEY"
exec "$@"
