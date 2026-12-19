// tsnet-gw — userspace Tailscale relay sidecar for the ssh-gateway (PaaS-safe).
//
// It joins your NORMAL Tailscale account (no TIAAB / coordination server, no
// tagged node / ACL requirement) and opens a PLAIN tailnet TCP listener on the
// node's own address at the configured port, forwarding each connection to the
// local sshd on 127.0.0.1:22 (gateway.py SSH_PORT).
//
// Userspace (tsnet) needs no TUN / CAP_NET_ADMIN, so it runs in a Render
// container as the isolated non-root `admin` account.
//
// Connect model (no tags needed): any node on the same tailnet reaches this
// node's listening port directly (default personal-account ACL). Once running:
//   ssh -p 2222 admin@<node-hostname>.<magicdns-suffix>     (or @<100.x.y.z>)
// The connect host is printed at start and written to $TSNET_DIR/fqdn.txt.
//
// Environment (secrets via env, never hardcode):
//   TS_AUTH_KEY        (required) Tailscale auth key for your account.
//   TS_HOSTNAME        default "ssh-commandor"
//   TS_SERVICE_PORT    default "2222"  (tailnet port the listener binds)
//   TS_FORWARD_TARGET  default "127.0.0.1:22" (the local sshd)
//   TSNET_DIR          default "/data/tsnet-gw" if /data exists else "$HOME/.tsnet-gw"
//   TS_CONTROL_URL     optional; EMPTY = your normal Tailscale cloud account.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"tailscale.com/tsnet"
)

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func defaultDir() string {
	if _, err := os.Stat("/data"); err == nil {
		return "/data/tsnet-gw"
	}
	home, _ := os.UserHomeDir()
	if home == "" {
		home = "."
	}
	return home + "/.tsnet-gw"
}

// pipePair copies bytes both ways until either side closes.
func pipePair(a, b net.Conn) {
	defer a.Close()
	defer b.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
}

func main() {
	hostname := envOr("TS_HOSTNAME", "ssh-commandor")
	authKey := os.Getenv("TS_AUTH_KEY")
	if authKey == "" {
		log.Fatal("TS_AUTH_KEY is required (Tailscale auth key for your normal account)")
	}
	dir := envOr("TSNET_DIR", defaultDir())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatalf("mkdir %s: %v", dir, err)
	}

	port, err := strconv.Atoi(envOr("TS_SERVICE_PORT", "2222"))
	if err != nil || port < 1 || port > 65535 {
		log.Fatalf("invalid TS_SERVICE_PORT %q", envOr("TS_SERVICE_PORT", "2222"))
	}
	target := envOr("TS_FORWARD_TARGET", "127.0.0.1:22")
	controlURL := os.Getenv("TS_CONTROL_URL") // empty => your normal Tailscale account

	srv := &tsnet.Server{
		Dir:        dir,
		Hostname:   hostname,
		AuthKey:    authKey,
		ControlURL: controlURL,
		UserLogf:   log.Printf,
	}
	log.Printf("tsnet-gw: joining tailnet host=%s control=%q (empty = your normal Tailscale account)", hostname, controlURL)

	// Join + wait until Running. No tag/ACL requirement for a plain listener.
	ctx := context.Background()
	st, err := srv.Up(ctx)
	if err != nil {
		log.Fatalf("join tailnet: %v", err)
	}

	// Derive the connect address: prefer the MagicDNS FQDN, fall back to the IP.
	var v4 netip.Addr
	for _, ip := range st.TailscaleIPs {
		if ip.Is4() {
			v4 = ip
			break
		}
	}
	dnsName := ""
	if st.Self != nil {
		dnsName = strings.TrimSuffix(st.Self.DNSName, ".")
	}
	if dnsName == "" {
		suffix := st.MagicDNSSuffix // deprecated fallback
		if st.CurrentTailnet != nil {
			suffix = st.CurrentTailnet.MagicDNSSuffix
		}
		if suffix != "" {
			dnsName = hostname + "." + suffix
		}
	}
	primary := dnsName
	if primary == "" {
		primary = v4.String()
	}

	// Plain tailnet listener on the node's own address; forward to local sshd.
	ln, err := srv.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		log.Fatalf("listen tailnet :%d: %v", port, err)
	}
	log.Printf("tsnet-gw: tailnet listener live on %s:%d -> %s (also %s:%d)", primary, port, target, v4.String(), port)

	// Persist the connect address for verify.sh / humans.
	if err := os.WriteFile(dir+"/fqdn.txt", []byte(primary+"\n"+strconv.Itoa(port)+"\n"), 0o644); err != nil {
		log.Printf("warn: could not write %s/fqdn.txt: %v", dir, err)
	}

	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			l, err := net.Dial("tcp", target)
			if err != nil {
				log.Printf("tsnet-gw: dial %s: %v (dropping connection)", target, err)
				c.Close()
				continue
			}
			wg.Add(1)
			go func() { pipePair(c, l); wg.Done() }()
		}
	}()

	// Graceful shutdown: closing the server closes its listeners + backend.
	ctx2, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-ctx2.Done()
	log.Printf("tsnet-gw: shutting down")
	ln.Close()
	srv.Close()
	wg.Wait()
}
