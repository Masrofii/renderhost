# Qwen Uncensored (Render)
Model: `mradermacher/Qwen3-32B-abliterated-GGUF` /
`Qwen3-32B-abliterated.Q6_K.gguf` (26,883,306,848 bytes, verified via HF API).
Base: huihui-ai Qwen3-32B-abliterated. llama.cpp server, CPU, ctx 32768, 12 threads.
Alias: `qwen-uncensored`. Disk `/data` (model in `/data/models`, downloaded once, resume+size check).
Endpoints: `GET /health`, `GET /v1/models`, `POST /v1/chat/completions` (OpenAI-compatible).
```bash
curl https://<service>.onrender.com/v1/chat/completions -H "Authorization: Bearer $MODEL_API_KEY" -H 'Content-Type: application/json' -d '{"model":"qwen-uncensored","messages":[{"role":"user","content":"hi"}]}'
```
Env (Render only): `MODEL_API_KEY` (strongly recommended — public endpoint!), optional `HF_TOKEN`, `CTX_SIZE`, `THREADS`, `PARALLEL`.
⚠️ Cost: plan 12c-96g ≈ $1,500/mo + 100GB disk ≈ $25/mo. CPU inference is slow vs GPU.

## Max-speed tuning (2026-12-21)
14B abliterated Q4_K_M (9,001,753,408 B, mradermacher) replaces 32B Q6_K:
~3x less weight traffic per token. Args: ctx 8192, parallel 1, threads 12,
batch 2048/ubatch 1024, flash-attn on, KV q8_0, mlock (capability-guarded).
Honest CPU expectation on 12 cores: roughly 10-20 tok/s generation,
vs ~3-8 for 32B Q6. Default Hermes brain (non-reasoning = faster replies).
Old 32B file stays on disk, not auto-deleted. Env: CTX_SIZE/PARALLEL/
THREADS/BATCH_SIZE/UBATCH_SIZE/MODEL_API_KEY.

## Max Render-CPU speed (8B, 2026-12-21)
Now `mradermacher/Qwen3-8B-abliterated-GGUF` /
`Qwen3-8B-abliterated.Q4_K_M.gguf` (5,027,783,936 B, HF-API verified).
Args: ctx 4096, parallel 1, threads 12 + threads-batch 12, batch 2048/
ubatch 1024, flash-attn, KV q8_0, mlock + no-mmap, cache-reuse 256
(capability-guarded). Speculative decoding OFF by default: verified
Qwen3-0.6B abliterated draft exists, but CPU draft+verify is usually
net-neutral/negative vs 8B Q4; opt in via DRAFT_MODEL_PATH on disk.
Honest expectation 12 CPU cores: ~20-35 tok/s generation (vs 10-20 at
14B, 3-8 at 32B Q6); prompt processing much faster at ctx 4096.
Quality tradeoff: 8B < 14B < 32B reasoning/knowledge; still uncensored.
Disable thinking for fastest replies per request:
`"chat_template_kwargs":{"enable_thinking":false}`.
Revert/switch without code: Render env MODEL_REPO/MODEL_FILE/
MODEL_SIZE_BYTES (exact bytes; 0 skips check) or MODEL_URL (full URL),
plus CTX_SIZE etc. Old larger files stay on disk, not auto-deleted.
