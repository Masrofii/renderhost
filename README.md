# SSH Gateway + VPS/Bot Panel (Render + Cloudflare Tunnel + sshd)

A self-contained SSH gateway deployed as a Render Docker web service:

- **`sshd`** on port 22 (only reachable through the Cloudflare Tunnel).
- **`cloudflared`** tunnel (`TUNNEL_TOKEN` env, never argv):
  - `ssh.commandor.my.id` -> `ssh://localhost:22`
  - `gateway.commandor.my.id` -> `http://localhost:8080` (login/status page + admin manager)
- **Isolated accounts**: one Linux user per `GATEWAY_USERS` entry, private home
  `/data/users/<name>` (mode 700), per-user `authorized_keys`, no root, no
  password auth, no forwarding/X11/agent, per-user folder quota.
- **Quotas**: `RLIMIT_FSIZE` caps any single file at the user's quota; a 2-second
  monitor kills sessions exceeding the total folder quota; the next interactive
  login opens a restricted cleanup shell (`ls`, `du`, `rm`, `rmdir`, ...).
- **Login screen**: dynamic MOTD on SSH login and web page showing static address,
  edge IPv6/IPv4, container egress, CPU/RAM/disk/uptime, quotas, host fingerprint.
- **Health check + auto-repair**: 60-second deep health check (`sshd` process +
  TCP 22 + `cloudflared` + tunnel `/ready` + HTTP) and a 1-second supervisor that
  restarts crashed components automatically. `/health` reflects live status.
- **Admin manager**: hosted single-page dashboard at `/admin` (users CRUD with
  safety guards, live logs, component restarts, connection info). User create/
  update/delete rewrites the persistent `users.json`, syncs Linux accounts,
  regenerates `sshd_config` and restarts sshd. Deletion refuses env-managed and
  last users and keeps the user's data folder.
- **Signup requests**: public “Get an account” form / `POST /signup`
  (`{name, pubkey, quota_mb?}`, quota capped at 256 MB) stores a *pending*
  request in `config/signup_requests.json` — it never creates an account by
  itself. Admin reviews via `GET /admin/signup-requests` (or the admin page)
  and `POST /admin/signup-requests/approve|reject` (`X-Admin-Token`); approve
  creates the user through the normal admin upsert path.
- **Sellable panel (VPS + bot hosting)**: landing page with plans/pricing at
  `/`, panel accounts at `/register` + `/login`, dashboard at `/panel`.
  Customers choose a plan and create servers: **SSH VPS** (isolated SSH
  account provisioned instantly with their public key, plan quota) or **bot
  server** (Python/Node/Bash/static template in its own workspace, editable
  startup command + env vars, start/stop/restart, console log, file manager
  with 1 MB cap, watchdog auto-restart with backoff). Plans are honest for a
  single Render container + persistent disk: Free $0 (1 server, 128 MB),
  Starter $1/30d (3, 512 MB), Premium $3/30d (5, 1024 MB), Plus $5/30d
  (10, 2048 MB) — a "server" is an isolated account/process inside the one
  container, not a separate VM. Paid plans are **activated manually by the
  admin** after payment (set `PANEL_PAYMENT_INFO` to your crypto/payment
  instructions; there is no payment integration and no auto-activation).
  Expired paid plans fall back to Free limits without deleting servers.
  Admin (`/admin`, `GATEWAY_ADMIN_TOKEN`) can set plan/expiry, suspend/
  unsuspend panel users (blocks login, stops bots, revokes sessions) and
  stop/delete panel servers. Panel data is `config/panel.json` (0600,
  pbkdf2 password hashes, hashed session tokens, HttpOnly SameSite cookie,
  CSRF header required on panel POSTs). Bot processes run in their own
  process group with file-size/CPU/nofile rlimits, as the customer's isolated
  Linux user when one exists, otherwise as the container user.
- **Optional Tailscale direct connect** (`TS_AUTH_KEY`): the tsnet sidecar
  baked into the image joins your tailnet as `ssh-commandor`, listens on
  tailnet port 2222 and forwards to sshd on 127.0.0.1:22, so any client on
  the same tailnet connects with `ssh -p 2222 <user>@ssh-commandor.<tailnet>.ts.net`
  — no local `cloudflared`. The homepage shows the real node name once joined.

## Environment variables

| Name | Required | Description |
| --- | --- | --- |
| `TUNNEL_TOKEN` | yes | Cloudflare Tunnel token for the gateway tunnel |
| `GATEWAY_USERS` | yes | JSON: `{"admin":{"pubkeys":["ssh-ed25519 AAAA..."],"quota_mb":128}}` |
| `GATEWAY_ADMIN_TOKEN` | optional | Enables the admin API + `/admin` actions: `GET/POST/DELETE /admin/users`, `GET /admin/logs`, `POST /admin/repair` (`X-Admin-Token` header, `component=sshd|cloudflared|tailscale`), `GET /admin/diagnostics`, panel admin `GET /admin/panel/users|servers`, `POST /admin/panel/users/plan|suspend`, `POST /admin/panel/servers/<id>/stop|delete` |
| `PANEL_PAYMENT_INFO` | optional | Payment instructions shown on pricing/dashboard (e.g. crypto address + contact). Paid plans stay manual: customer pays, admin sets the plan in `/admin` |
| `TS_AUTH_KEY` | optional | Tailscale auth key for the tsnet sidecar baked into the image; enables direct connect `ssh -p 2222 <user>@ssh-commandor.<tailnet>.ts.net` (sidecar forwards to sshd :22). This is the one to set on Render |
| `TAILSCALE_AUTHKEY` | optional | Legacy Funnel relay in gateway.py (needs tailscaled, not in the image). Do not set both this and `TS_AUTH_KEY` |
| `TAILSCALE_FUNNEL_PORT` | no | Node port exposed by Tailscale Funnel (default 22 = sshd) |
| `TAILSCALE_FUNNEL_ARGS` | no | Extra args appended to `tailscale funnel` (e.g. `--tcp` for raw TCP/SSH on port 443) |
| `HEALTH_INTERVAL_SEC` | no | Deep health check interval (default 60) |
| `GATEWAY_QUOTA_CHECK_INTERVAL_SEC` | no | Quota scan interval (default 2) |
| `GATEWAY_DEFAULT_QUOTA_MB` | no | Default per-user quota when omitted (default 256) |

## Files

- `gateway.py` — orchestrator, HTTP server, supervisor, deep health check, quota monitor, admin API, tailscale relay
- `gwcommon.py` — config, quota helpers, stats, DNS/network info, offline status, admin guards
- `gwweb.py` — SSH MOTD renderer, landing/status page, hosted admin manager page
- `gwpanel.py` — sellable panel: accounts/sessions, plans, bot process manager + watchdog, file manager, SSH-VPS provisioning, landing/dashboard rendering

## Panel routes

- Pages: `/` landing + pricing + live status, `/register`, `/login`, `/panel` dashboard, `/admin` admin manager
- Panel API (session cookie + `X-Panel-Request: 1` header on POSTs):
  `POST /panel/api/register|login|logout`, `GET /panel/api/me`,
  `POST /panel/api/servers`, `POST /panel/api/servers/<id>/start|stop|restart|delete|settings|ssh-key`,
  `GET /panel/api/servers/<id>/log|files|files/read`,
  `POST /panel/api/servers/<id>/files/write|upload|delete`
- Existing routes unchanged: `/health`, `/api/status`, `POST /signup`,
  `/admin/users`, `/admin/signup-requests`, `/admin/logs`, `/admin/repair`
- `gwshell.py` — login shell wrapper, RLIMIT setup, restricted cleanup shell
- `gw-shell` — login shell entrypoint installed as `/usr/local/bin/gw-shell`
- `Dockerfile` — Debian bookworm + OpenSSH + Python 3 + cloudflared + tailscale
- `test_gateway.py` — local unit tests (`python test_gateway.py`)
