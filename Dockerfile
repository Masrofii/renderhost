# SSH Gateway — isolated SSH accounts over Cloudflare Tunnel
# Runs on a Render Docker web service with a persistent disk mounted at /data.
FROM cloudflare/cloudflared:latest AS cloudflared
# Official Tailscale binaries (tailscale + tailscaled) for Funnel/serve.
FROM tailscale/tailscale:latest AS tailscale

# Tiny LD_PRELOAD shim so sshd works without CAP_AUDIT_WRITE (Render drops it).
FROM debian:bookworm-slim AS audit-shim
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
COPY noaudit.c /tmp/noaudit.c
RUN gcc -shared -fPIC -O2 -Wall -o /libnoaudit.so /tmp/noaudit.c

# Tailscale tsnet userspace relay: compile the sidecar from source (static, no CGO).
# Source-only: no binary is committed; this stage builds it in-image.
FROM golang:1.27.5 AS tsnet-build
WORKDIR /src
COPY deploy/tailscale/tsnet-sidecar/go.mod deploy/tailscale/tsnet-sidecar/go.sum ./
RUN go mod download
COPY deploy/tailscale/tsnet-sidecar/ ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -buildvcs=false -trimpath -ldflags "-s -w" -o /out/tsnet-gw .

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    GATEWAY_DATA_DIR=/data \
    GATEWAY_SSH_HOSTNAME=ssh.commandor.my.id \
    GATEWAY_WEB_HOSTNAME=gateway.commandor.my.id \
    HEALTH_INTERVAL_SEC=60 \
    GATEWAY_QUOTA_CHECK_INTERVAL_SEC=2

# VPS tools preinstalled: SSH users are non-root (no apt/sudo inside).
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server \
        openssh-client \
        python3 \
        python3-pip \
        python3-qrcode \
        nodejs \
        npm \
        neofetch \
        git \
        curl \
        wget \
        nano \
        vim-tiny \
        htop \
        tmux \
        screen \
        zip \
        unzip \
        ca-certificates \
        tini \
        procps \
        coreutils \
        util-linux \
        passwd \
        adduser \
    && rm -rf /var/lib/apt/lists/*

COPY --from=cloudflared /usr/local/bin/cloudflared /usr/local/bin/cloudflared
COPY --from=tailscale /usr/local/bin/tailscale /usr/local/bin/tailscale
COPY --from=tailscale /usr/local/bin/tailscaled /usr/local/bin/tailscaled
COPY --from=audit-shim /libnoaudit.so /usr/local/lib/libnoaudit.so
# tsnet userspace relay (source-only build; opt-in via TSNET_ENABLED=1, see CMD)
COPY --from=tsnet-build /out/tsnet-gw /usr/local/bin/tsnet-gw
COPY deploy/tailscale/run-tsnet.sh /usr/local/bin/run-tsnet.sh
COPY deploy/tailscale/verify.sh /usr/local/bin/verify.tsnet.sh
RUN chmod +x /usr/local/bin/tsnet-gw /usr/local/bin/run-tsnet.sh /usr/local/bin/verify.tsnet.sh
# state dir on the persistent disk; relay logs/PID/fqdn.txt land here
ENV TSNET_DIR=/data/tsnet-gw

RUN mkdir -p /data /run/sshd /usr/local/bin \
    && chmod 755 /usr/local/bin/cloudflared /usr/local/bin/tailscale \
        /usr/local/bin/tailscaled /usr/local/lib/libnoaudit.so


# frpc: stable SSH relay client (owner's own frps VPS, see deploy/relay/).
# Pinned + sha256-verified; opt-in at runtime via FRP_* env.
ARG FRP_VERSION=0.72.1
RUN arch="$(dpkg --print-architecture)" \
    && case "$arch" in \
         amd64) frp_arch=amd64; frp_sha=2cd1ea94ad059d457d52a74a5346fa7807ed196187405e834f5547df20ee4394 ;; \
         arm64) frp_arch=arm64; frp_sha=3e871c34999cc25a20078fe3ccd3e58c6bdd339abe7a07320c5431cb08f0ce2d ;; \
         *) echo "unsupported arch $arch for frpc" >&2; exit 1 ;; \
       esac \
    && curl -fsSL -o /tmp/frp.tar.gz "https://github.com/fatedier/frp/releases/download/v${FRP_VERSION}/frp_${FRP_VERSION}_linux_${frp_arch}.tar.gz" \
    && echo "${frp_sha}  /tmp/frp.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/frp.tar.gz -C /tmp \
    && install -m 0755 "/tmp/frp_${FRP_VERSION}_linux_${frp_arch}/frpc" /usr/local/bin/frpc \
    && rm -rf /tmp/frp.tar.gz "/tmp/frp_${FRP_VERSION}_linux_${frp_arch}" \
    && /usr/local/bin/frpc --version

# playit agent: free static SSH address (opt-in PLAYIT_SECRET_KEY +
# PLAYIT_ADDRESS, see README). Pinned release binary.
ARG PLAYIT_VERSION=2.1.1
RUN arch="$(dpkg --print-architecture)" \
    && case "$arch" in amd64) pa=amd64 ;; arm64) pa=aarch64 ;; *) echo "unsupported arch $arch for playit" >&2; exit 1 ;; esac \
    && curl -fsSL -o /usr/local/bin/playit "https://github.com/playit-cloud/playit-agent/releases/download/v${PLAYIT_VERSION}/playit-linux-${pa}" \
    && chmod 755 /usr/local/bin/playit

COPY gwcommon.py gwui.py gwweb.py gateway.py gwshell.py gwpanel.py gwrender.py gwmonitor.py gwrelay.py gwrailway.py gwpackages.py /usr/local/bin/
COPY gw-neofetch /usr/local/bin/gw-neofetch
COPY gw-shell /usr/local/bin/gw-shell

RUN chmod 755 /usr/local/bin/gw-neofetch /usr/local/bin/gateway.py /usr/local/bin/gwshell.py /usr/local/bin/gwweb.py /usr/local/bin/gwpanel.py /usr/local/bin/gw-shell \
    && printf '#!/bin/sh\nexec python3 /usr/local/bin/gwweb.py --motd "$@"\n' > /usr/local/bin/gw-motd \
    && chmod 755 /usr/local/bin/gw-motd

# 8080: HTTP login/status page for Cloudflare Tunnel ingress
# $PORT (set by Render, default 8080): Render web service health check + routing
EXPOSE 8080

# tailscaled (gateway.py supervisor) is the one Tailscale node:
# Funnel TCP 443 + tailnet serve 2222, state in /data/state/tailscale.
# The legacy tsnet sidecar would join a SECOND node with the same
# hostname, so it is opt-in only: TSNET_ENABLED=1 (then keep the
# tailscaled auth key unset). Needs TS_AUTH_KEY or TAILSCALE_AUTHKEY.
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/bin/sh", "-c", "if [ \"$TSNET_ENABLED\" = 1 ]; then /usr/local/bin/run-tsnet.sh & fi; exec python3 -u /usr/local/bin/gateway.py"]
