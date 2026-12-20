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
