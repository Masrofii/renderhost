# Hermes Agent (Render)
Image `nousresearch/hermes-agent:stable`, gateway mode, dashboard (9119) + API server (8642)
behind a $PORT proxy (`/health` shim, `/api/*`+`/v1/*` -> 8642, else dashboard).
Disk `/opt/data`: config.yaml, .env, memory, skills, sessions (seeded from env on first boot only).
Env (Render only, never chat): `OPENROUTER_API_KEY` (or `ANTHROPIC_API_KEY`/`OPENAI_API_KEY`),
`TELEGRAM_BOT_TOKEN`, `TELEGRAM_ALLOWED_USERS` (your Telegram user ID), `API_SERVER_KEY` (min 8 chars),
optional `HERMES_MODEL`, `HERMES_PROVIDER`, `HERMES_MODEL_BASE_URL` (e.g. https://<deepseek>.onrender.com/v1
to use own DeepSeek/Qwen service; then set `OPENAI_API_KEY` = that service's MODEL_API_KEY and
`HERMES_MODEL=deepseek-uncensored`).
⚠️ Cost: plan 12c-96g ≈ $1,500/mo + 10GB disk. Dashboard is public URL — protect with API_SERVER_KEY/allowed users.
