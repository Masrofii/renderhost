# Hermes Agent (Render)
Image `nousresearch/hermes-agent:stable`, gateway mode, dashboard (9119) + API server (8642)
behind a $PORT proxy (`/health` shim, `/api/*`+`/v1/*` -> 8642, else dashboard).
Disk `/opt/data`: config.yaml, .env, memory, skills, sessions.

## Permissions (fixed crash loop)
The container starts as root but Hermes runs as the non-root `hermes` user, so a
root-owned mode-600 `/opt/data/.env` caused `PermissionError: '/opt/data/.env'` and a
restart loop. `entrypoint.sh` now: resolves the hermes uid/gid (`id -u hermes`, else
`HERMES_UID`/`HERMES_GID`, else 1000), seeds/syncs `.env` (600) + `config.yaml` (644),
chowns `/opt/data` (700) and any root-owned leftovers from earlier boots to that uid/gid
every start (self-healing, no disk wipe needed), then drops privileges
(runuser/setpriv/gosu/su) before starting the gateway and proxy.

## Env (Render only, never chat)
`OPENROUTER_API_KEY` (or `ANTHROPIC_API_KEY`/`OPENAI_API_KEY`),
`TELEGRAM_BOT_TOKEN`, `TELEGRAM_ALLOWED_USERS` (your Telegram user ID),
`API_SERVER_KEY` (min 8 chars). Known keys are synced from Render env into
`/opt/data/.env` on **every** boot, so adding/changing them in Render takes effect on
the next restart/deploy — no need to delete the disk.

⚠️ If a Telegram bot token (or any key) is ever pasted in chat, logs, or a screenshot,
treat it as leaked: rotate it first (Telegram: @BotFather → `/revoke`, then issue a new
token), and put only the new value in Render env. Never paste the replacement in chat.

## Use own DeepSeek / Qwen models as the brain
Set in Render env on this service:
- `HERMES_MODEL_BASE_URL=https://<deepseek-or-qwen-service>.onrender.com/v1`
- `HERMES_MODEL=deepseek-uncensored` (or `qwen-uncensored`)
- `OPENAI_API_KEY=` that model service's `MODEL_API_KEY`
`config.yaml` is seeded with provider `custom` + that `base_url` on first boot; if the
disk already has a `config.yaml` from an earlier provider, update its `model:` block
(provider/default/base_url) or delete just that file and restart to re-seed.

⚠️ Cost: plan 12c-96g ≈ $1,500/mo + 10GB disk. Dashboard is a public URL — protect
with `API_SERVER_KEY` / Telegram allowed-users.

## Fast own-model brain
Set in Render env: HERMES_MODEL_BASE_URL=https://qwen-uncensored.onrender.com/v1,
HERMES_MODEL=qwen-uncensored, OPENAI_API_KEY=<model MODEL_API_KEY>.
Config model block syncs from env every boot (rest of config.yaml preserved),
so switching to deepseek-uncensored + its URL needs only env change + redeploy.

## Own-model speed config
Model services now run ctx 4096 for CPU speed. Hermes refuses declared
context <64000, so entrypoint syncs model.context_length=64000 (minimum)
+ compression.threshold=0.05 (compress at ~3200 tokens, inside the real
4096 window), target_ratio 0.20, protect_last_n 10. Override:
HERMES_CONTEXT_LENGTH / HERMES_COMPRESSION_THRESHOLD in Render env.
⚠️ Hermes system prompt + tools can approach/exceed 4096 tokens; if tool
calls truncate, raise qwen CTX_SIZE to 8192 (slower prompt processing)
and HERMES_COMPRESSION_THRESHOLD to 0.10.
