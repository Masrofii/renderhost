# COMMANDOR VPS STUDIO — SSH Gateway + VPS/Bot Panel (Render + Cloudflare Tunnel + sshd)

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
- **Dedicated VPS (own Render instance per buyer)**: dashboard **Buy
  dedicated VPS** — customer chooses specs (Starter 0.5 CPU/512 MB $10/30d,
  Standard 1 CPU/2 GB $30, Pro 2 CPU/4 GB $95, Pro Plus 4 CPU/8 GB $190,
  up to COLOSSUS MAX 12 CPU/96 GB $1,750; disk 5/10/25/50/100/250/500 GB;
  sell prices/labels overridable via `VPS_CATALOG_JSON`), SSH
  username, and a password (set or generated, shown once) and/or public
  key, then buys. The panel creates a **brand-new Render web service** in
  the owner's account running this repo (Docker, branch `ssh-gateway`,
  own persistent disk at `/data`, health check `/health`) with only that
  customer as SSH user, `PANEL_REGISTRATION=off`, owner usernames locked,
  Pinggy relay on (own Termius host/port, shown in **My dedicated VPS**
  after status refresh polls Render + the child's `/api/status`), and the
  SSH password seeded as a sha512crypt **hash only**
  (`GATEWAY_PASSWORD_HASHES_JSON`, materialized into the child's
  `password_hashes.json` on first boot). No `TUNNEL_TOKEN` and never the
  `RENDER_API_KEY` is passed to a child. Orders/instances are stored in
  `panel.json` (`pending_payment|awaiting_setup|provisioning|live|
  suspended|deleted|failed`, 30-day expiry). **Cost risk — read this:**
  by default `VPS_AUTO_PROVISION=1`, so *every logged-in buy immediately
  creates a real paid Render service on the owner's account* (guardrails:
  max 1 dedicated VPS per non-owner customer, buy rate limit, owner
  unlimited). Render charges the owner roughly $7/$25/$85/$175 per month
  for starter/standard/pro/pro_plus plus ~$0.25/GB disk — shown only in
  the owner/admin view next to the sell price. Payment itself is manual
  (`PANEL_PAYMENT_INFO`); with auto-provision on, a customer who never
  pays still costs you an instance until you suspend/delete it in
  `/admin` (Dedicated VPS orders: approve/provision, refresh, suspend,
  resume, delete service with confirm). Set `VPS_AUTO_PROVISION=0` to
  make buys wait as `pending_payment` for your one-tap approve after
  payment. If `RENDER_API_KEY`/`RENDER_OWNER_ID` are unset, buys land in
  `awaiting_setup` with a clear owner message — no fake success.
- **Panel owner**: the owner gets the unlimited **Owner** plan (9999 servers,
  512000 MB / 500 GB, no expiry, no upgrade UI) and full admin control from their panel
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
  users get 403 on all admin APIs. The owner can do everything from
  `/admin`: **Create panel user** (username, set or generated password
  shown once with copy/download, assign plan free/starter/premium/plus +
  days — the customer just logs in and enables 2FA themselves; created-by
  is recorded), **Assign plan** per user (plan + days → Apply), and
  **Assign dedicated VPS** to any user without the buy flow (specs/disk,
  SSH password or key, comp $0 by default, bypasses the 1-per-customer
  limit, provisions immediately or lands in `awaiting_setup`). Creating
  another **owner** (`plan: "owner"`) is owner-session-only — the admin
  token cannot — needs `confirm: true`, and with
  `PANEL_OWNER_USERNAMES` set the new owner must be listed there first
  (env wins).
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
  (main default `SSH Gateway Panel`; dedicated children are provisioned
  with `PANEL_NAME=<service name>` so they brand as themselves).
- **Easy Termius connect (no client apps) — Pinggy public TCP relay**:
  `gateway.py` supervises an `ssh` client (`openssh-client` in the image)
  running `ssh -p 443 -R0:127.0.0.1:22 tcp@free.pinggy.io` (free) or
  `ssh -p 443 -R0:127.0.0.1:22 <token>+tcp@pro.pinggy.io` when
  `PINGGY_TOKEN` is set. Pinggy assigns a public `tcp://<host>:<port>`
  endpoint; the gateway parses it, publishes it atomically to
  `state/public_ssh.json`, and homepage/panel/MOTD show it as the
  **Termius Host/Port** (username + SSH password or key, plain SSH, no
  Tailscale/cloudflared app). On disconnect the endpoint is cleared (the
  UI shows “public endpoint starting…” instead of a dead address) and
  the supervisor restarts the relay with exponential backoff
  (10 s → 300 s). `/health` + `/api/status` report
  `pinggy.{alive,address,provider,error}`; the token is masked in logs.
  `PINGGY_ENABLED=0` disables the relay.
  **Free limits**: free Pinggy sessions are time-limited and the
  assigned host/port **changes on reconnect** — customers must always
  copy the current endpoint from the panel/homepage. For selling,
  set `PINGGY_TOKEN` (paid Pinggy: persistent address/session) or use a
  stable relay of your own (small public VPS running frp, or Cloudflare
  Spectrum) and point it at sshd :22.
  Connect order everywhere: **1. Termius** via the public relay
  host:port; **2. tailnet** `ssh -p 2222 <user>@ssh-commandor.<tailnet>.ts.net`
  (Tailscale app + same tailnet); **3. cloudflared** fallback.
- **Tailscale (tailnet access, optional)**: `tailscale`/`tailscaled` are
  baked into the image and supervised in userspace mode, state in
  `/data/state/tailscale`; on every start it idempotently runs
  `tailscale up --hostname=ssh-commandor` (auth key `TS_AUTH_KEY` or
  legacy `TAILSCALE_AUTHKEY`), `serve --tcp=2222` (tailnet) and
  `funnel --tcp=443` (public). Note the Funnel `*.ts.net:443` name does
  **not** resolve publicly and Funnel ingress is TLS/SNI-routed, so it
  is not the Termius endpoint — the Pinggy relay above is. Funnel still
  needs MagicDNS + HTTPS certs + the `funnel` node attribute in the
  Tailscale admin console; a one-time/consumed auth key makes
  `tailscale up` fail (error in health/logs) — use a reusable key.
  The legacy tsnet sidecar is **opt-in only** (`TSNET_ENABLED=1`).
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
| `GATEWAY_ADMIN_TOKEN` | optional | Fallback admin credential (`X-Admin-Token` header) for the admin API + `/admin` actions. A logged-in panel owner needs no token. Covers `GET/POST/DELETE /admin/users`, signup requests, `GET /admin/logs`, `POST /admin/repair`, `GET /admin/diagnostics`, panel admin `GET /admin/panel/users|servers|vps-orders`, `POST /admin/panel/users/create|plan|suspend|reset-2fa|delete`, `POST /admin/panel/vps/assign`, `POST /admin/panel/servers/<id>/stop|delete` (token cannot create an owner — owner session only) |
| `PANEL_OWNER_USERNAMES` | optional (recommended) | Comma-separated panel usernames that are owners (unlimited Owner plan + full admin control via panel login). When set, env wins over the first-registered bootstrap owner. Set it to lock/revoke ownership |
| `PANEL_PAYMENT_INFO` | optional | Payment instructions shown on pricing/dashboard (e.g. crypto address + contact). Paid plans stay manual: customer pays, admin sets the plan in `/admin` |
| `PANEL_NAME` | optional | Issuer name for panel 2FA authenticator entries (default `SSH Gateway Panel`) |
| `PANEL_REGISTRATION` | no | `off` disables panel signup (403 + UI hidden). Set automatically on dedicated-VPS child instances |
| `RENDER_API_KEY` | for dedicated VPS | Owner's Render API key (main panel only; never logged, returned, or passed to child instances) |
| `RENDER_OWNER_ID` | for dedicated VPS | Render owner/workspace ID (`tea-…`) new VPS services are created under |
| `RENDER_REPO_URL` | no | Repo child VPS services build from (default `https://github.com/Masrofii/renderhost`) |
| `RENDER_BRANCH` | no | Branch child VPS services deploy (default `ssh-gateway`) |
| `RENDER_REGION` | no | Region for child VPS services (default `frankfurt`) |
| `VPS_AUTO_PROVISION` | no | Default `1`: buy = provision immediately (real paid Render service per buy, max 1/customer). `0` = buys wait `pending_payment` for owner approve after manual payment |
| `VPS_CATALOG_JSON` | no | Override sell prices/labels, e.g. `{"starter":{"price_usd":8}}` |
| `GATEWAY_PASSWORD_HASHES_JSON` | child only | Seed SSH password hashes `{"user":"$6$…"}` set by the main panel on dedicated-VPS children; materialized into `password_hashes.json` (0600) on first boot, then the file wins |
| `VPS_SINGLE_USER` | child only | The one SSH customer on a dedicated-VPS child instance; with `VPS_NAME` it marks the instance as a child, so landing/MOTD/status brand as that VPS (own hostname, Termius relay SSH address, allocated specs), never as the main gateway |
| `PUBLIC_HOSTNAME` / `PANEL_DOMAIN` | child optional | Custom domain attached to this instance (e.g. `vps.example.com`); wins over the Render hostname in landing/MOTD/status. Set it in Render after attaching the domain there |
| `RENDER_EXTERNAL_HOSTNAME` / `RENDER_EXTERNAL_URL` | set by Render | This service's own public hostname/URL; child identity uses it automatically — do not set it manually |
| `VPS_NAME` / `VPS_PLAN_NAME` / `VPS_CPU_CORES` / `VPS_RAM_MB` / `VPS_DISK_GB` | child only, set at provisioning | Allocated plan specs: neofetch/Monitor/MOTD show these (or finite cgroup limits, which win), never the shared host under the container; no plan env + no cgroup limit = host values labelled `host shared` |
| `TS_AUTH_KEY` | optional | Tailscale auth key for tailscaled (Funnel :443 + tailnet serve :2222). Preferred name; set this one on Render. Use a reusable key |
| `TAILSCALE_AUTHKEY` | optional | Legacy alias for the same key — either name works, `TS_AUTH_KEY` wins if both set |
| `TAILSCALE_HOSTNAME` | no | Node hostname (default `ssh-commandor`) |
| `TAILSCALE_FUNNEL_PORT` | no | Public Funnel TCP port: 443 (default), 8443 or 10000 only |
| `PINGGY_ENABLED` | no | Public TCP relay (Termius host:port) is on by default; `0` disables it |
| `PINGGY_TOKEN` | optional | Pinggy paid token for a persistent public endpoint (`<token>+tcp@pro.pinggy.io`); masked in logs. Without it the free relay address changes on reconnect |
| `TSNET_ENABLED` | no | `1` re-enables the legacy tsnet sidecar instead of tailscaled (one node only; then leave the auth key for the sidecar and expect tailnet :2222 only, no Funnel) |
| `HEALTH_INTERVAL_SEC` | no | Deep health check interval (default 60) |
| `GATEWAY_QUOTA_CHECK_INTERVAL_SEC` | no | Quota scan interval (default 2) |
| `GATEWAY_DEFAULT_QUOTA_MB` | no | Default per-user quota when omitted (default 256) |
| `PORT` | set by Render | Public HTTP port Render routes to; the app also binds `GATEWAY_HTTP_TUNNEL_PORT` |
| `GATEWAY_HTTP_TUNNEL_PORT` | no | Local HTTP port behind the Cloudflare Tunnel (default 8080) |
| `GATEWAY_DATA_DIR` | no | Persistent data root (default `/data`; point the Render disk mount here) |
| `GATEWAY_SSH_HOSTNAME` | main only | Public SSH hostname shown in connect info (main default `ssh.commandor.my.id`; ignored on a child unless set to a non-main host) |
| `GATEWAY_WEB_HOSTNAME` | main only | Public web hostname shown in connect info (main default `gateway.commandor.my.id`; on a child, `PUBLIC_HOSTNAME`/`PANEL_DOMAIN` then `RENDER_EXTERNAL_HOSTNAME` win) |
| `GW_CGROUP_ROOT` | no (debug/tests) | Override the cgroup root read for allocated CPU/RAM limits (default `/sys/fs/cgroup`) |
| `TSNET_DIR` | no | Legacy tsnet sidecar state dir (default `$GATEWAY_DATA_DIR/tsnet-gw`) |
| `NO_COLOR` | no | Set (any value) to disable ANSI colour in MOTD/neofetch |

## Files

- `gateway.py` — orchestrator, HTTP server, supervisor, deep health check, quota monitor, admin API, Pinggy public relay + tailscale relay
- `gwcommon.py` — config, quota helpers, stats, DNS/network info, offline status, admin guards
- `gwweb.py` — SSH MOTD renderer, landing/status page, hosted admin manager page
- `gwpanel.py` — sellable panel: accounts/sessions, plans, bot process manager + watchdog, file manager, SSH-VPS provisioning, dedicated-VPS orders, landing/dashboard rendering
- `gwui.py` — shared COMMANDOR VPS STUDIO design system (tokens, cards/buttons/inputs/pills/tables, top nav, footer, favicon, session-aware nav + live Online pill) reused by landing, login, register, panel and admin
- `gwmonitor.py` — VPS STUDIO Monitor backend (allocated CPU/memory/disk via `gwcommon.allocated_specs`, network/processes, masked cmdlines, kill safety gate)
- `gw-neofetch` — beast neofetch (instant stdlib: allocated plan RAM/CPU/disk bars, relay endpoint, quota; `neofetch` alias points here)
- `gwrender.py` — dedicated-VPS catalog + Render API client (injectable transport), child create-payload builder, child status/Termius endpoint parsing

## Panel routes

- Pages (one connected COMMANDOR VPS STUDIO site, shared `gwui.py`
  design system + top nav/footer, session-aware Login/Register vs
  Panel/Admin, live Online pill from `/health`): `/` landing + plans +
  dedicated specs (single-source catalog) + live status/connect/signup,
  `/register`, `/login` (2FA step), `/panel` Studio (sidebar Terminal /
  File Explorer / Hosting / Monitor, live graphs + processes, all panel
  features), `/admin` Studio admin (Users / Dedicated VPS orders / SSH
  users / Signup requests / Processes / Logs-Diagnostics sections)
- Panel API (session cookie + `X-Panel-Request: 1` header on POSTs):
  `POST /panel/api/register|login|logout`, `GET /panel/api/me`,
  `POST /panel/api/login/2fa` (authenticator/recovery code after password),
  `POST /panel/api/2fa/setup|enable|disable`,
  `POST /panel/api/servers`, `POST /panel/api/servers/<id>/start|stop|restart|delete|settings|ssh-key|ssh-password`,
  `GET /panel/api/servers/<id>/log|files|files/read`,
  `POST /panel/api/servers/<id>/files/write|upload|delete`,
  `POST /panel/api/vps/buy`, `POST /panel/api/vps/<id>/refresh`,
  `GET /panel/api/monitor` (Studio Monitor snapshot, auth),
  `POST /panel/api/monitor/kill` {pid} (own processes only; owner any
  non-critical; pid1/sshd/gateway refused)
  (dedicated VPS; `GET /panel/api/me` also returns `vps_orders` + catalog);
  admin (owner session or `X-Admin-Token`; cookie mutations need
  `X-Panel-Request: 1`): `GET /admin/panel/users|servers|vps-orders`,
  `POST /admin/panel/users/create` (create user + assign plan; generated
  password shown once; `plan: "owner"` is owner-session-only + confirm),
  `POST /admin/panel/users/plan|suspend|reset-2fa|delete` (delete needs
  `confirm: true`), `POST /admin/panel/servers/<id>/stop|delete`,
  `POST /admin/panel/vps/assign` (assign dedicated VPS to a user, comp by
  default, bypasses 1-per-customer),
  `POST /admin/panel/vps/<id>/approve|refresh|suspend|resume|delete`
  (delete needs `confirm: true`)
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

## Selling flow (owner checklist)

1. **Main panel env first**: set `PANEL_OWNER_USERNAMES=<you>`,
   `PANEL_PAYMENT_INFO=<how customers pay + contact>`,
   `RENDER_API_KEY` + `RENDER_OWNER_ID` (dedicated VPS), and decide
   `VPS_AUTO_PROVISION` (see cost warning below). Register your owner
   account and enable 2FA; save the recovery codes offline.
2. **Customer** registers at `/register`, enables 2FA, then either
   creates an in-container SSH VPS / bot server (plan limits apply) or
   buys a **dedicated VPS** (own Render service) from the dashboard:
   plan + disk, SSH username, password (set or generated, shown once)
   and/or public key.
3. **Payment is manual** — there is no payment integration. The customer
   pays per `PANEL_PAYMENT_INFO`; you verify receipt yourself.
   - `VPS_AUTO_PROVISION=1` (default): the buy provisions immediately,
     before payment. You then collect payment or suspend/delete.
   - `VPS_AUTO_PROVISION=0` (recommended until payment is proven): the
     order waits as `pending_payment`; after payment, approve it in
     `/admin` → Dedicated VPS orders (one tap provisions it).
   - Paid in-container plans: assign plan + days in `/admin` after
     payment; expiry falls back to Free limits, nothing is deleted.
4. **Delivery**: the order goes `provisioning` → `live` when the child
   service answers; **My dedicated VPS** then shows the child's current
   Termius host/port. The customer connects with the SSH username +
   password/key they chose. Status refresh polls Render + the child's
   `/api/status`; the relay endpoint is never guessed.
5. **Renewal/expiry**: dedicated orders carry a 30-day expiry. Before it
   lapses, collect payment and extend/keep the service; if unpaid,
   suspend (stops billing usage, data kept on the disk) or delete the
   Render service from `/admin` (confirm required, irreversible).

> **⚠ Cost warning — auto-provision spends real money.**
> With `VPS_AUTO_PROVISION=1`, *every* logged-in buy immediately creates
> a real paid Render service on **your** account (guardrails: max 1
> dedicated VPS per non-owner customer, buy rate limit, owner
> unlimited). Render charges you the plan cost (e.g. ~$7/mo Starter,
> ~$175/mo Pro Plus, up to ~$1,500/mo COLOSSUS MAX) plus ~$0.25/GB
> disk, whether or not the customer ever pays. Owner/admin views show
> Render cost next to sell price. If you are not ready to float that,
> set `VPS_AUTO_PROVISION=0` and approve only after payment.

## Termius connect (customer steps)

1. Open the panel → **My dedicated VPS** (or the homepage connect card)
   and copy the **current** Termius Host/Port.
2. Termius → **New Host**: Host = copied host, Port = copied port,
   Username = the SSH username from the order.
3. Auth: the SSH password (shown once at buy — save it) or the public
   key's private half. Connect; the MOTD shows plan, quota and tools.
4. Plain SSH works too: `ssh -p <port> <user>@<host>`.
5. **Free relay addresses change on reconnect.** If a saved Termius
   host stops working, re-copy the current host/port from the panel —
   do not keep retrying the old one. A paid `PINGGY_TOKEN` gives a
   persistent endpoint. Fallbacks, in order: tailnet
   `ssh -p 2222 <user>@ssh-commandor.<tailnet>.ts.net` (Tailscale app,
   same tailnet), then cloudflared (see connect card).

## Stable SSH address (same host:port forever)

Preference order: **Railway relay > FRP > playit > Pinggy (rotates)**.

### Railway auto-relay for every dedicated VPS (one-time owner setup)
1. Railway → Account Settings → Tokens → create token; copy project ID
   from Railway project Settings (SSH Relay Tunnel project).
2. Render **MAIN ssh-gateway only** → Environment: `RAILWAY_API_TOKEN`
   and `RAILWAY_PROJECT_ID` (never chat, never on child services).
3. Done: every new dedicated VPS automatically gets its own Railway
   `ssh-relay-<order>` service + TCP proxy (internal 7000) + generated
   token, child env `RELAY_ADDR`/`RELAY_TOKEN` set for it, fixed
   Termius host:port on the order. Existing VPS migrate on Refresh
   status. Failure keeps Pinggy fallback and Refresh retries. Optional:
   `RAILWAY_ENVIRONMENT_ID`, `RAILWAY_RELAY_REPO` (default
   `Masrofii/ssh-relay`), `RAILWAY_RELAY_BRANCH` (default `main`).
   Note each relay service uses Railway free-plan credit; many VPS =
   many small relay services. Free relay addresses always change;
a forever address needs one of these:

### Option A — playit.gg (free static)
1. Create account at playit.gg, then **Agents → New Docker Agent**
   (https://playit.gg/account/agents/new-docker), copy the secret key.
2. Render → gateway → Environment: `PLAYIT_SECRET_KEY=<secret>`
   (never paste it in chat), redeploy — agent comes online.
3. playit dashboard → **Tunnels → Add Tunnel**: type **TCP**,
   agent = yours, local address `127.0.0.1`, local port `22`.
   Playit assigns a static address like `name.gl.at.ply.gg:12345`.
4. Render env: `PLAYIT_ADDRESS=name.gl.at.ply.gg:12345`, redeploy.
   Termius host/port now stay the same while the tunnel exists.

### Option B — FRP relay on your own root VPS (full control)
See `deploy/relay/README.md`: one-command `install.sh` on the VPS,
DNS A `ssh.commandor.my.id` → relay IP (DNS-only/grey cloud, open
TCP 7000 + remote port), then Render env `FRP_SERVER_ADDR`,
`FRP_SERVER_PORT=7000`, `FRP_TOKEN`, `FRP_REMOTE_PORT=22022`,
`FRP_PUBLIC_HOST=ssh.commandor.my.id`. Each extra instance needs
its own `FRP_REMOTE_PORT`.

### Option C — Tailscale (private, fixed name; Funnel caveat)
1. Tailscale admin → **Settings → Keys**: create auth key with
   **Reusable ON, Ephemeral OFF** (one-time keys get consumed and
   the node dies on redeploy), tag e.g. `tag:gateway`.
2. Render env: `TS_AUTH_KEY=<key>` (never in chat). State persists
   on the disk, node name stays `ssh-commandor.<tailnet>.ts.net`.
3. Admin → **DNS**: enable MagicDNS + HTTPS certificates.
4. Admin → **Access controls** policy file, add funnel attribute:
   `"nodeAttrs": [{"target": ["tag:gateway"], "attr": ["funnel"]}]`
   (or target your user), and approve the machine if prompted.
5. Tailnet connect (Tailscale app, same tailnet):
   `ssh -p 2222 <user>@ssh-commandor.<tailnet>.ts.net` — fixed.
   Funnel TCP 443 is configured too, but its public ingress is
   TLS/SNI-routed, so plain SSH from Termius may be refused;
   health reports funnel configured, not plain-SSH verified.
   For public Termius without Tailscale app use playit/FRP above.

## Owner ops (`/admin`, owner login or `X-Admin-Token`)

- **Create user**: *Create panel user* — username, set or generated
  password (shown once, copy/download), assign plan + days. The
  customer logs in and enables 2FA themselves.
- **Assign plan**: per user, pick plan + days → **Apply plan** (this is
  the approve-after-payment step for in-container plans).
- **Assign dedicated VPS**: provision for any user without the buy flow
  (specs/disk, SSH password or key, comp $0 by default, bypasses the
  1-per-customer limit). Without Render env it lands in
  `awaiting_setup` instead of faking success.
- **Approve dedicated order**: with `VPS_AUTO_PROVISION=0`, orders wait
  as `pending_payment`; approve after payment to provision. Also:
  refresh status, suspend/resume, delete service (confirm required).
- **Suspend user**: blocks login, stops bots, revokes sessions;
  unsuspend restores. The owner cannot be suspended/plan-set/deleted.
- **Delete user**: confirm required; bot workspaces are deleted, the
  SSH account is removed and its home data is kept on disk.
- **Reset 2FA**: for a locked-out customer (they re-enrol next login).
- **SSH users / signup requests**: CRUD isolated SSH accounts, approve
  or reject public signup requests, view logs/diagnostics/processes.

## Architecture (one project, one image)

Pages (shared `gwui.py` design system): `/` landing + plans + live
status/connect, `/register`, `/login` (+2FA step), `/panel` Studio
(Terminal / File Explorer / Hosting / Monitor), `/admin` Studio admin.
APIs: `/health`, `/api/status`, `POST /signup`, panel API under
`/panel/api/*` (session cookie, `X-Panel-Request: 1` on POSTs), admin
API under `/admin/*` (owner session or `X-Admin-Token`).

| File | Role |
| --- | --- |
| `gateway.py` | Orchestrator: sshd/cloudflared/tailscale/Pinggy supervision, HTTP routing, health + auto-repair, quota monitor, admin API |
| `gwcommon.py` | Shared core: config/users/quotas, allocated specs (cgroup > `VPS_*` env > host shared), status/MOTD helpers, secret masking, connect info |
| `gwpanel.py` | Sellable panel: accounts/sessions/2FA, plans, bot manager + watchdog, file manager, SSH-VPS + dedicated-VPS orders |
| `gwweb.py` | SSH MOTD renderer, landing/status page, admin manager page |
| `gwui.py` | COMMANDOR VPS STUDIO design system shared by every page |
| `gwmonitor.py` | Monitor backend: /proc CPU/memory/disk/network/processes, masked cmdlines, kill safety gate |
| `gwrender.py` | Dedicated-VPS catalog, Render API client, child create-payload, child status/Termius parsing |
| `gw-neofetch` | Beast neofetch: allocated plan/CPU/RAM/disk bars, quota, relay endpoint (`neofetch` alias) |
| `gwshell.py` / `gw-shell` | Login shell wrapper: rlimits, MOTD, restricted cleanup shell |
| `Dockerfile` | Debian bookworm + OpenSSH + Python 3 + cloudflared + tailscale |
| `test_gateway.py` | Local tests: `python3 test_gateway.py` (no network, fake Render transport) |

State lives on the persistent disk (`/data`): `config/panel.json`
(0600), `config/users.json`, `config/password_hashes.json` (0600,
hashes only), `config/signup_requests.json`, `state/health.json`,
`state/public_ssh.json` (current relay endpoint), `users/<name>/`
homes. A dedicated-VPS child is this same image/repo with registration
off, one SSH user, owner usernames locked, and `VPS_*` allocated-spec
env — never the owner's `RENDER_API_KEY` or `TUNNEL_TOKEN`.

## Security notes

- Secrets stay in env / 0600 files: `RENDER_API_KEY`, `TUNNEL_TOKEN`,
  `PINGGY_TOKEN`, `TS_AUTH_KEY`, `GATEWAY_ADMIN_TOKEN` are never logged
  (masked in logs/cmdlines), never returned by APIs, and never passed
  to child VPS services. If one ever appears in chat/logs, rotate it.
- SSH passwords are stored only as sha512crypt hashes; generated
  passwords are shown once. Prefer keys or generated passwords —
  password login is internet-facing via the relay.
- Panel: pbkdf2 password hashes, hashed session tokens, HttpOnly
  SameSite cookie, CSRF header on POSTs, TOTP 2FA with hashed one-time
  recovery codes. Set `PANEL_OWNER_USERNAMES` to lock ownership.
- SSH users are non-root, no sudo/apt, no forwarding/X11/agent,
  per-user home (700) + folder quota; Monitor can only end your own
  processes (owner: any non-critical; pid 1/sshd/gateway refused).
- Allocated specs are honest: cgroup limit > provisioned `VPS_*` plan
  env > host values labelled **host shared** — the shared physical box
  is never sold as the customer's VPS.

## Troubleshooting

- **Termius host stopped working / relay changed**: free Pinggy
  endpoints change on reconnect. Copy the current host/port from the
  panel/homepage. "Public endpoint starting…" means the relay is
  reconnecting (backoff 10 s → 300 s) — wait and refresh. For a stable
  address set a paid `PINGGY_TOKEN`. Check `/health` → `pinggy`.
- **Specs look like a huge shared host ("host shared")**: no finite
  cgroup limit and no `VPS_*` plan env reached this instance, so
  neofetch/Monitor/MOTD label host values honestly instead of faking a
  plan. On a dedicated child, check `VPS_PLAN_NAME` / `VPS_CPU_CORES` /
  `VPS_RAM_MB` / `VPS_DISK_GB` in its Render env; on the main panel this
  label is expected.
- **Dedicated buy stuck in `awaiting_setup`**: `RENDER_API_KEY` /
  `RENDER_OWNER_ID` are unset on the main panel. Set them, then
  approve/refresh the order in `/admin`.
- **Buy stuck in `pending_payment`**: `VPS_AUTO_PROVISION=0` is on —
  approve it in `/admin` after payment (by design).
- **2FA lockout**: use a saved recovery code, or owner clicks
  **Reset 2FA** for the user in `/admin`. Lost owner 2FA + recovery
  codes: use `GATEWAY_ADMIN_TOKEN` for admin API access and reset the
  owner's 2FA, then re-enrol.
- **Tailscale Funnel name won't connect in Termius**: expected — the
  `*.ts.net` Funnel name does not resolve publicly and Funnel ingress
  is TLS/SNI-routed. Use the Pinggy Termius host/port; tailnet
  `:2222` needs the Tailscale app on the same tailnet. A consumed
  one-time `TS_AUTH_KEY` also breaks `tailscale up` — use a reusable
  key (set `TS_AUTH_KEY`, not only the legacy `TAILSCALE_AUTHKEY`).
- **Over quota / cleanup shell on login**: delete files with the
  restricted shell (`ls`, `du`, `rm`), or the owner raises the quota.
- **Child VPS live but no Termius endpoint yet**: refresh the order —
  the endpoint appears once the child's relay publishes it via its
  `/api/status`.

## Packages manager (panel → Packages)
Install tools without root into your own `~/.local` (first in PATH):
pip (`--user`), npm (`-g --prefix ~/.local`), and apt packages via
`apt-get download` + `dpkg-deb -x` extraction with binaries symlinked to
`~/.local/bin`. Apt dependencies are not auto-resolved. There is no real
root/sudo for SSH users in this container; the manager is the honest
user-space alternative. Jobs run as your SSH user with live logs.
