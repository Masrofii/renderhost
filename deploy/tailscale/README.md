# Tailscale relay — replace the Cloudflare Access SSH relay

Goal: drop the `cloudflared access ssh` relay and reach the isolated gateway SSH
(sshd on **127.0.0.1:22**, tailnet listener on **2222**) over a **Tailscale tailnet** instead. No per-device
Cloudflare Access client cert; one free tailnet.

## What changes
| | Before (Cloudflare Access) | After (Tailscale) |
|---|---|---|
| Relay | `cloudflared` tunnel + CF Access | Tailscale tailnet (free) |
| SSH listener | sshd :22 behind tunnel | sshd :2222 reached via tailnet |
| Client cmd | `ssh -o ProxyCommand="cloudflared access ssh --hostname %h" admin@ssh.commandor.my.id` | `ssh -p 2222 admin@ssh-commandor.tail1.net` |

## Prerequisites (3, all free)
1. **A tailnet.** Either
   - **Tailscale cloud** (free personal plan) → create an auth key in the admin console, or
   - **Tailscale-in-a-Box (TIAAB)** (self-hosted, $0, no cloud) → set `TS_COORDINATION` to its URL.
2. **`TS_AUTH_KEY`** — a tailnet auth key (one-time, never committed).
3. **`PUBLIC_KEY`** — the full public key line you want authorized on `admin`.

## Run it (on the gateway box)
```bash
cd deploy/tailscale
export TS_AUTH_KEY="<tailscale auth key>"
export TS_COORDINATION="https://<tsiaab-server>"   # only for the cloud-free TIAAB option
export PUBLIC_KEY="ssh-ed25519 AAAA... you@host"

make up        # install Tailscale, join tailnet, write sshd:2222 listener, add key
make verify    # full live inspection (tailnet, port 2222, sshd, /health, IPv6, resources)
# later, when Tailscale is confirmed:
make drop-cloudflared   # stop the legacy relay (reversible on next deploy)
```

## Client connect
```bash
ssh -p 2222 admin@ssh-commandor.tail1.net      # MagicDNS (cloud tailnet)
ssh -p 2222 admin@<tailscale 4-v6 ip>          # or by tailnet IP
# inside: gw-status · df -h /data · du -sh ~
```

## PaaS / Render — tsnet userspace form (recommended, source-only, no tags)
Render containers are **non-root and TUN-less**, and `admin` is an isolated
uid-only account (`apt install` hits the dpkg lock — expected). So the kernel
`tailscaled` TUN form (`make up`) won't work there. Instead use the **tsnet
userspace sidecar** (`tsnet-sidecar/main.go`), which needs no TUN/`CAP_NET_ADMIN`:

- It joins your **normal Tailscale account** with `TS_AUTH_KEY` (no TIAAB /
  coordination server — `TS_CONTROL_URL` stays empty).
- It opens a **plain tailnet TCP listener** (`tsnet.Listen("tcp", ":2222")`) and
  **forwards it to `127.0.0.1:22`** (your local sshd; gateway.py `SSH_PORT`). Plain `Listen`
  needs **no tagged node / no ACL tag** (unlike `ListenService`). Any peer on the
  same tailnet reaches it directly.
- **Source-only:** the binary is **not** committed. A **multi-stage Dockerfile**
  (`Dockerfile.multi-stage.snippet`) compiles it in-image from `main.go`.

```bash
# on the box (Render container), one-time + auto-start:
export TS_AUTH_KEY="tskey-auth-…"          # your normal-account auth key
export TSNET_DIR=/data/tsnet-gw           # persistent disk mount (state survives restarts)
make run-tsnet                            # starts the sidecar (idempotent), writes fqdn.txt
make verify                              # gates on: public key present + tailnet listener live
make drop-cloudflared                    # ONLY runs if verify passed; retires the legacy relay (reversible)
```

**Auto-start with the service:** `ssh-gateway` is a **Docker** service (repo
`github.com/Masrofii/renderhost` @ `main` (default; branch configurable in the
Render service — today the live service still builds from `Masrofii/Solver_cf`
@ `ssh-gateway`, switch it to `renderhost` once the stack is pushed), image from `./Dockerfile`, 5GB
disk at `/data`). So auto-start = bake the sidecar into the image (multi-stage)
and start it in the CMD. See **`Dockerfile.multi-stage.snippet`** for the exact
merge (build stage + the `COPY --from=tsnet-build …` + `CMD` lines). Quick test
without a rebuild: Render SSH into the running container and start it by hand:
```
ssh srv-dcii40dbedkc73ev63dg@ssh.frankfurt.render.com   # (Render account, 1-click key)
# inside: TS_AUTH_KEY="tskey-auth-…" TSNET_DIR=/data/tsnet-gw bash /usr/local/bin/run-tsnet.sh
```
(Hand-start won't survive a redeploy; the multi-stage Dockerfile is the durable form.)

> **Connect:** once joined, the node's MagicDNS name/IP + port are printed at start
> and written to `$TSNET_DIR/fqdn.txt`. Connect with
> `ssh -p 2222 admin@$(head -1 /data/tsnet-gw/fqdn.txt)` (or `@100.x.y.z`). No tag needed.

`make drop-cloudflared` is gated behind `make verify` and is safe/reversible: it
only stops the SSH-via-Cloudflare relay; the next deploy restarts it.

## Files
- `install-tailscale.sh`   — (box/VM) TUN kernel form: join tailnet, write sshd:2222, add key
- `add-public-key.sh`      — append `PUBLIC_KEY` to the isolated account's authorized_keys
- `tsnet-sidecar/main.go`  — (PaaS) userspace relay: plain `Listen("tcp",":2222")` → forward to 127.0.0.1:22 (no tags)
- `tsnet-sidecar/go.mod` + `go.sum` — pinned to `tailscale.com` (source-only build input)
- `build-tsnet.sh`         — local cross-compile helper (optional; the Docker build stage does this in-image)
- `run-tsnet.sh`           — start/ensure the sidecar (idempotent, PID+log in `$TSNET_DIR`)
- `stop-tsnet.sh`          — stop the sidecar
- `stop-cloudflared.sh`   — retire the legacy relay (gated behind verify)
- `verify.sh`              — full live inspection (gates on public key + tailnet listener; both forms)
- `Dockerfile.multi-stage.snippet` — source-only multi-stage build + CMD auto-start (no committed binary)
- `.gitignore`             — ignores `bin/` + any local binaries (keeps the patch source-only)
- `Makefile`               — `up / key / verify / build-tsnet / run-tsnet / stop-tsnet / drop-cloudflared`
