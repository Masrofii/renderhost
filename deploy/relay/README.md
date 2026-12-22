# Stable SSH address forever (FRP relay)

Free Pinggy addresses rotate on reconnect. For one fixed Termius
`host:port` forever, run **frps** on your own root VPS with a public IP
(a cheap $5 VPS is enough; shared/FTP hosting cannot do this) and let
the gateway's built-in **frpc** dial out to it.

## 1. Relay VPS (one command, as root)

```sh
FRP_TOKEN='long-random-secret-16plus' FRP_REMOTE_PORT=22022 sh install.sh
```

Installs pinned frps 0.72.1 (sha256-verified), systemd service,
`/etc/frp/frps.toml` (600), opens ufw 7000 + remote port if present.

## 2. DNS

A record `ssh.commandor.my.id` → relay VPS public IP.
**DNS-only / grey cloud** in Cloudflare (proxied breaks raw SSH).
Also open TCP 7000 + 22022 in the VPS provider firewall panel.

## 3. Render env (gateway service, never paste token in chat)

```
FRP_SERVER_ADDR=ssh.commandor.my.id
FRP_SERVER_PORT=7000
FRP_TOKEN=<same secret as install>
FRP_REMOTE_PORT=22022
FRP_PUBLIC_HOST=ssh.commandor.my.id
```

Redeploy. Preference: FRP stable > Pinggy token > free Pinggy.
Termius forever: host `ssh.commandor.my.id`, port `22022`.
Each extra customer VPS instance needs its own `FRP_REMOTE_PORT`
(22023, 22024, … within the frps allowPorts range).

Alternatives: Pinggy Pro token (`PINGGY_TOKEN`, persistent-ish, paid),
Cloudflare Spectrum (paid). Free relay will always rotate.
