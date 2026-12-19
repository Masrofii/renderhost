# SSH Gateway + VPS/Bot Panel (Render + Cloudflare Tunnel + sshd)

A self-contained SSH gateway deployed as a Render Docker web service:

- **`sshd`** on port 22 (only reachable through the Cloudflare Tunnel).
- **`cloudflared`** tunnel (`TUNNEL_TOKEN` env, never argv):
  - `ssh.commandor.my.id` -> `ssh://localhost:22`
  - `gateway.commandor.my.id` -> `http://localhost:8080` (login/status page + admin manager)
- **Isolated accounts**: one Linux user per `GATEWAY_USERS` entry, private home
  `/data/users/<name>` (mode 700), per-user `authorized_keys` and/or SSH
  password login, no root, no forwarding/X11/agent, per-user folder quota.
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
  account provisioned instantly with a public key and/or SSH password,
  plan quota) or **bot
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
  Admin (`/admin`) can set plan/expiry, suspend/unsuspend panel users
  (blocks login, stops bots, revokes sessions), reset 2FA, delete panel
  users (bot workspaces deleted, SSH account removed with home data kept),
  stop/delete any panel server, approve/reject signup requests and manage
  SSH users. Panel data is `config/panel.json` (0600,
  pbkdf2 password hashes, hashed session tokens, HttpOnly SameSite cookie,
  CSRF header required on panel POSTs). Bot processes run in their own
  process group with file-size/CPU/nofile rlimits, as the customer's isolated
  Linux user when one exists, otherwise as the container user.
- **Panel owner**: the owner gets the unlimited **Owner** plan (999 servers,
  4096 MB, no expiry, no upgrade UI) and full admin control from their panel
  login — no `GATEWAY_ADMIN_TOKEN` needed (the token still works as a
  fallback). Claim it either way: **register first** (with
  `PANEL_OWNER_USERNAMES` unset, the very first registered panel user
  automatically becomes owner, persisted as `role: "owner"`), or set
  `PANEL_OWNER_USERNAMES=yourname` (comma-separated, case-insensitive) in
  Render and register with that username. **Set the env to lock it**: when
  set, env wins — listed users are owners and everyone else (including a
  bootstrap owner) is not, which is also how you revoke ownership. Owner
  cannot be suspended, plan-set or deleted from the admin UI/API; a
  suspended owner still cannot log in. Cookie-authenticated admin
  mutations require the `X-Panel-Request: 1` CSRF header; non-owner panel
  users get 403 on all admin APIs.
- **Panel 2FA (authenticator TOTP)**: in the dashboard under
  **Security · Two-factor authentication**, click **Set up 2FA**, scan the
  QR code (rendered locally with `python3-qrcode`; the secret never goes to
  an external QR service) or type the secret into any authenticator app
  (Google Authenticator, Authy, 1Password…), then enter the 6-digit code to
  enable. You get **8 one-time recovery codes, shown once** (stored hashed) —
  save them. Login then is username + password, then the authenticator (or a
  recovery) code; codes are RFC 6238 (30 s, 6 digits, ±1 step window) with
  replay protection, and the pending login token dies after 5 minutes or 5
  wrong codes. Disabling (or replacing) 2FA needs password + a valid code
  and revokes all sessions. Locked out? Admin clicks **Reset 2FA** next to
  the user in `/admin`. The TOTP secret lives in `config/panel.json` (0600,
  like the other panel secrets) and is never returned by `/panel/api/me`
  (only `twofa_enabled`), logged, or shown again after setup. Set
  `PANEL_NAME` to change the issuer name shown in the authenticator app
  (default `SSH Gateway Panel`).
- **Easy Termius connect (no client apps)**: `tailscale`/`tailscaled` are
  baked into the image (official `tailscale/tailscale` stage) and supervised
  by `gateway.py` in userspace mode, state persisted in
  `/data/state/tailscale`. On every start it idempotently runs
  `tailscale up --hostname=ssh-commandor` (auth key from `TS_AUTH_KEY` or
  legacy `TAILSCALE_AUTHKEY` — either name, one key),
  `tailscale serve --bg --yes --tcp=2222 tcp://127.0.0.1:22` (tailnet), and
  `tailscale funnel --bg --yes --tcp=443 tcp://127.0.0.1:22` (public).
  Connect order everywhere (homepage, panel, MOTD): **1. Termius** —
  Host `ssh-commandor.<tailnet>.ts.net`, Port `443`, username + SSH
  password or key
  (`ssh -p 443 <user>@ssh-commandor.<tailnet>.ts.net`); **2. tailnet**
  `ssh -p 2222 <user>@ssh-commandor.<tailnet>.ts.net`; **3. cloudflared**
  fallback. The real node name is captured from `tailscale status --json`
  into `state/tailscale/fqdn.txt` and shown on the homepage/panel/MOTD;
  `/health` + `/api/status` report `tailscale.funnel/serve/error` honestly
  (configured ≠ plain-SSH verified: Funnel's public ingress is TLS/SNI
  routed, so a plain-SSH client may still be refused there — verify live
  after deploy, keep the fallbacks until then).
  **Admin toggle required once**: in the Tailscale admin console enable
  MagicDNS + HTTPS certificates, and grant the `funnel` node attribute in
  the tailnet policy (Access Controls), e.g.
  `"nodeAttrs": [{"target": ["autogroup:member"], "attr": ["funnel"]}]`
  (or target the node/tag). Without it the funnel command fails and the
  error shows in health/logs. If the old tsnet node still exists, the new
  tailscaled node may join as `ssh-commandor-1` (captured name is used) or
  fail if the auth key was one-time/consumed — use a reusable auth key or
  delete the old node in the admin console. The legacy tsnet sidecar is
  **opt-in only** (`TSNET_ENABLED=1`) so only one node joins.
- **VPS tools preinstalled** (SSH users are non-root — no `apt`/`sudo`
  inside): `neofetch git curl wget nano vim-tiny htop zip unzip
  python3 python3-pip nodejs npm`. Install your own with
  `pip install --user <pkg>` or `npm install -g --prefix ~/.local <pkg>`;
  `~/.local/bin` is first on `PATH`.

## Environment variables

| Name | Required | Description |
| --- | --- | --- |
| `TUNNEL_TOKEN` | yes | Cloudflare Tunnel token for the gateway tunnel |
| `GATEWAY_USERS` | yes | JSON: `{"admin":{"pubkeys":["ssh-ed25519 AAAA..."],"quota_mb":128}}` |
| `GATEWAY_ADMIN_TOKEN` | optional | Fallback admin credential (`X-Admin-Token` header) for the admin API + `/admin` actions. A logged-in panel owner needs no token. Covers `GET/POST/DELETE /admin/users`, signup requests, `GET /admin/logs`, `POST /admin/repair`, `GET /admin/diagnostics`, panel admin `GET /admin/panel/users|servers`, `POST /admin/panel/users/plan|suspend|reset-2fa|delete`, `POST /admin/panel/servers/<id>/stop|delete` |
| `PANEL_OWNER_USERNAMES` | optional (recommended) | Comma-separated panel usernames that are owners (unlimited Owner plan + full admin control via panel login). When set, env wins over the first-registered bootstrap owner. Set it to lock/revoke ownership |
| `PANEL_PAYMENT_INFO` | optional | Payment instructions shown on pricing/dashboard (e.g. crypto address + contact). Paid plans stay manual: customer pays, admin sets the plan in `/admin` |
| `PANEL_NAME` | optional | Issuer name for panel 2FA authenticator entries (default `SSH Gateway Panel`) |
| `TS_AUTH_KEY` | optional | Tailscale auth key for tailscaled (Funnel :443 + tailnet serve :2222). Preferred name; set this one on Render. Use a reusable key |
| `TAILSCALE_AUTHKEY` | optional | Legacy alias for the same key — either name works, `TS_AUTH_KEY` wins if both set |
| `TAILSCALE_HOSTNAME` | no | Node hostname (default `ssh-commandor`) |
| `TAILSCALE_FUNNEL_PORT` | no | Public Funnel TCP port: 443 (default), 8443 or 10000 only |
| `TSNET_ENABLED` | no | `1` re-enables the legacy tsnet sidecar instead of tailscaled (one node only; then leave the auth key for the sidecar and expect tailnet :2222 only, no Funnel) |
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
  `POST /panel/api/login/2fa` (authenticator/recovery code after password),
  `POST /panel/api/2fa/setup|enable|disable`,
  `POST /panel/api/servers`, `POST /panel/api/servers/<id>/start|stop|restart|delete|settings|ssh-key|ssh-password`,
  `GET /panel/api/servers/<id>/log|files|files/read`,
  `POST /panel/api/servers/<id>/files/write|upload|delete`;
  admin (owner session or `X-Admin-Token`; cookie mutations need
  `X-Panel-Request: 1`): `GET /admin/panel/users|servers`,
  `POST /admin/panel/users/plan|suspend|reset-2fa|delete` (delete needs
  `confirm: true`), `POST /admin/panel/servers/<id>/stop|delete`
- Existing routes unchanged: `/health`, `/api/status`, `POST /signup`,
  `/admin/users`, `/admin/signup-requests`, `/admin/logs`, `/admin/repair`
- `gwshell.py` — login shell wrapper, RLIMIT setup, restricted cleanup shell
- `gw-shell` — login shell entrypoint installed as `/usr/local/bin/gw-shell`
- `Dockerfile` — Debian bookworm + OpenSSH + Python 3 + cloudflared + tailscale
- `test_gateway.py` — local unit tests (`python test_gateway.py`)

## SSH password login

- Panel SSH VPS create accepts a public key, an SSH password (min 12
  characters, strength-checked), a generated password (shown once), or
  key + password — at least one auth method is required. The server card
  can set/change/generate the password or disable password login (key-only
  again; disabling is refused if no key remains). Admin SSH user CRUD
  (`POST /admin/users`) accepts the same `password` /
  `generate_password` (returned once as `generated_password`) /
  `disable_password` fields. The public signup-request flow stays key-only.
- Persistence: plaintext is never stored. Only a sha512crypt hash
  (`$6$rounds=100000$…`) is kept, in `config/password_hashes.json`
  (mode 0600, root-only — deliberately separate from `users.json`, which
  the unprivileged MOTD reads and which only carries `password_login: true`,
  and from `panel.json`). On every user sync (boot, upsert, delete) the
  hash is applied to the Linux account with `chpasswd -e` (hash on stdin,
  never argv/logs), so passwords survive redeploys on the persistent disk.
  No hash → shadow `*` (password login impossible, key login still works).
  Hashes are never returned by status/panel/admin/diagnostics payloads
  (only the `password_login` bool).
- sshd: `PermitRootLogin no`, password auth **only** inside
  `Match Group gwusers` (gateway users are added to that group on sync;
  globally `PasswordAuthentication no`), pubkey auth still works,
  `PermitEmptyPasswords no`, `MaxAuthTries 3`, `LoginGraceTime 30`,
  `MaxStartups 10:30:60`, `PerSourceMaxStartups 3`. PAM/faillock is not
  enabled (`UsePAM no` in this container), so brute-force resistance is
  strong/generated passwords + the sshd limits above — prefer generated
  passwords or keys for internet-facing accounts. 2FA (TOTP) protects
  panel login, not SSH.
