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
