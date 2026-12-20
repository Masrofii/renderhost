# DeepSeek Uncensored (Render)
Model: `bartowski/DeepSeek-R1-Distill-Qwen-32B-abliterated-GGUF` /
`DeepSeek-R1-Distill-Qwen-32B-abliterated-Q6_K.gguf` (26,886,154,848 bytes, verified via HF API).
Base: huihui-ai abliterated DeepSeek-R1-Distill-Qwen-32B. llama.cpp server, CPU, ctx 32768, 12 threads.
Alias: `deepseek-uncensored`. Disk `/data` (model in `/data/models`, downloaded once, resume+size check).
Endpoints: `GET /health`, `GET /v1/models`, `POST /v1/chat/completions` (OpenAI-compatible).
```bash
curl https://<service>.onrender.com/v1/chat/completions -H "Authorization: Bearer $MODEL_API_KEY" -H 'Content-Type: application/json' -d '{"model":"deepseek-uncensored","messages":[{"role":"user","content":"hi"}]}'
```
Env (Render only): `MODEL_API_KEY` (strongly recommended — public endpoint!), optional `HF_TOKEN`, `CTX_SIZE`, `THREADS`, `PARALLEL`.
⚠️ Cost: plan 12c-96g ≈ $1,500/mo + 100GB disk ≈ $25/mo. CPU inference is slow vs GPU.

## Max-speed tuning (2026-12-21)
14B abliterated Q4_K_M (8,988,110,880 B, mradermacher) replaces 32B Q6_K:
~3x less weight traffic per token. Args: ctx 8192, parallel 1, threads 12,
batch 2048/ubatch 1024, flash-attn on, KV q8_0, mlock (capability-guarded).
Honest CPU expectation on 12 cores: roughly 10-20 tok/s generation,
vs ~3-8 for 32B Q6. Quality tradeoff: 14B reasoning < 32B, still strong.
Old 32B file stays on the 100GB disk (not auto-deleted); remove manually
in Render shell if desired. Env overrides: CTX_SIZE/PARALLEL/THREADS/
BATCH_SIZE/UBATCH_SIZE/MODEL_API_KEY.
