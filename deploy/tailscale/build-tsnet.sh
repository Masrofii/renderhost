#!/usr/bin/env bash
set -euo pipefail
# Build the static linux/amd64 tsnet sidecar binary (PaaS-safe, no TUN/CGO).
# Needs Go (1.21+). Output: deploy/tailscale/bin/tsnet-gw-linux-amd64
# You can also skip this and use the prebuilt binary already in bin/.
cd "$(cd "$(dirname "$0")" && pwd)/tsnet-sidecar"
OUT="${OUT:-$(cd .. && pwd)/bin/tsnet-gw-linux-amd64}"
mkdir -p "$(dirname "$OUT")"
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
go build -buildvcs=false -trimpath -ldflags "-s -w" -o "$OUT" .
echo "[build] wrote $OUT ($(du -h "$OUT" | cut -f1))"
