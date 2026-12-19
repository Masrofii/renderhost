# SSH Gateway — isolated SSH accounts over Cloudflare Tunnel
# Runs on a Render Docker web service with a persistent disk mounted at /data.
FROM cloudflare/cloudflared:latest AS cloudflared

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

RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server \
        python3 \
        nodejs \
        ca-certificates \
        tini \
        procps \
        coreutils \
        util-linux \
        passwd \
        adduser \
    && rm -rf /var/lib/apt/lists/*

COPY --from=cloudflared /usr/local/bin/cloudflared /usr/local/bin/cloudflared
COPY --from=audit-shim /libnoaudit.so /usr/local/lib/libnoaudit.so
# tsnet userspace relay (source-only build above; auto-started in CMD below)
COPY --from=tsnet-build /out/tsnet-gw /usr/local/bin/tsnet-gw
COPY deploy/tailscale/run-tsnet.sh /usr/local/bin/run-tsnet.sh
COPY deploy/tailscale/verify.sh /usr/local/bin/verify.tsnet.sh
RUN chmod +x /usr/local/bin/tsnet-gw /usr/local/bin/run-tsnet.sh /usr/local/bin/verify.tsnet.sh
# state dir on the persistent disk; relay logs/PID/fqdn.txt land here
ENV TSNET_DIR=/data/tsnet-gw

RUN mkdir -p /data /run/sshd /usr/local/bin \
    && chmod 755 /usr/local/bin/cloudflared /usr/local/lib/libnoaudit.so

COPY gwcommon.py gwweb.py gateway.py gwshell.py gwpanel.py /usr/local/bin/
COPY gw-shell /usr/local/bin/gw-shell

RUN chmod 755 /usr/local/bin/gateway.py /usr/local/bin/gwshell.py /usr/local/bin/gwweb.py /usr/local/bin/gwpanel.py /usr/local/bin/gw-shell \
    && printf '#!/bin/sh\nexec python3 /usr/local/bin/gwweb.py --motd "$@"\n' > /usr/local/bin/gw-motd \
    && chmod 755 /usr/local/bin/gw-motd

# 8080: HTTP login/status page for Cloudflare Tunnel ingress
# $PORT (set by Render, default 8080): Render web service health check + routing
EXPOSE 8080

# Auto-start the tsnet userspace relay in the background, then keep the
# gateway in the foreground. cloudflared stays UNTOUCHED until `verify`
# (verify.tsnet.sh) passes. The sidecar needs TS_AUTH_KEY; without it it
# exits and the legacy Cloudflare relay keeps working (graceful degrade).
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/bin/sh", "-c", "/usr/local/bin/run-tsnet.sh & exec python3 -u /usr/local/bin/gateway.py"]
