# Tailscale relay migration for the ssh-gateway.
# Scripts read secrets from the environment — export them in the same shell.
#
#   export TS_AUTH_KEY=<tailscale auth key>          # required
#   export TS_COORDINATION=https://tsiaab.example     # optional (free, self-hosted; empty = your normal Tailscale account)
#   export PUBLIC_KEY="ssh-ed25519 AAAA... you@host"  # optional (authorize now)
#   export SSH_USER=admin  SSH_PORT=2222  TSNET_DIR=/data/tsnet-gw
#
# Two forms of the SAME migration (pick the one that fits the host):
#   (A) box/VM  : TUN kernel tailscaled   ->  make up
#   (B) PaaS     : tsnet userspace sidecar ->  make run-tsnet   (Render-safe; no TUN)
#
# cloudflared is left UNTOUCHED until `make verify` passes:
#   make drop-cloudflared   (gated: runs verify first, only stops the relay if it is all green)

TS_AUTH_KEY ?=
PUBLIC_KEY  ?=
SSH_USER    ?= admin
SSH_PORT    ?= 2222
TS_COORDINATION ?=
TSNET_DIR   ?=

.PHONY: up key verify build-tsnet run-tsnet stop-tsnet drop-cloudflared help

help:
	@echo "make up | key | verify | build-tsnet | run-tsnet | stop-tsnet | drop-cloudflared"

# --- (A) box/VM form: TUN kernel tailscaled -----------------------------------
up:
	TS_AUTH_KEY="$(TS_AUTH_KEY)" TS_COORDINATION="$(TS_COORDINATION)" \
	SSH_USER="$(SSH_USER)" SSH_PORT="$(SSH_PORT)" PUBLIC_KEY="$(PUBLIC_KEY)" \
	bash install-tailscale.sh

key:
	@[ -n "$(PUBLIC_KEY)" ] || { echo "Set PUBLIC_KEY first: export PUBLIC_KEY=\"ssh-ed25519 AAAA... you@host\""; exit 1; }
	PUBLIC_KEY="$(PUBLIC_KEY)" SSH_USER="$(SSH_USER)" bash add-public-key.sh

# --- (B) PaaS form: tsnet userspace sidecar (Render-safe) ----------------------
build-tsnet:
	bash build-tsnet.sh

run-tsnet:
	TS_AUTH_KEY="$(TS_AUTH_KEY)" TSNET_DIR="$(TSNET_DIR)" SSH_PORT="$(SSH_PORT)" \
	bash run-tsnet.sh

stop-tsnet:
	TSNET_DIR="$(TSNET_DIR)" bash stop-tsnet.sh

# --- full live inspection (both forms) ----------------------------------------
verify:
	TSNET_DIR="$(TSNET_DIR)" PUBLIC_KEY="$(PUBLIC_KEY)" SSH_PORT="$(SSH_PORT)" \
	bash verify.sh

# --- retire the legacy relay, ONLY after verify passes ------------------------
drop-cloudflared: verify
	bash stop-cloudflared.sh
