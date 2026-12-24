#!/usr/bin/env python3
"""SSH Gateway orchestrator.

Runs inside a Render Docker web service:
  * sshd listening on 0.0.0.0:22, reachable only through the Cloudflare Tunnel
  * cloudflared using TUNNEL_TOKEN from the environment (never argv)
  * HTTP status/login page on $PORT and 8080 (tunnel ingress -> localhost:8080)
  * 60-second deep health checks + ~1s crash supervisor auto-repair
  * 2-second per-user quota monitor with cleanup shell on next login
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import pwd
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import gwcommon as C
import gwpanel
import gwweb

SSH_PORT = 22
LOCAL_HTTP_PORT = int(os.environ.get("GATEWAY_HTTP_TUNNEL_PORT", "8080"))
METRICS_PORT = 20241
GW_SHELL = "/usr/local/bin/gw-shell"
SSHD_BIN = "/usr/sbin/sshd"
CLOUDFLARED_BIN = "/usr/local/bin/cloudflared"
TAILSCALE_BIN = "/usr/local/bin/tailscale"
TAILSCALED_BIN = "/usr/local/bin/tailscaled"
SSH_CLIENT_BIN = "/usr/bin/ssh"
FRPC_BIN = "/usr/local/bin/frpc"
PLAYIT_BIN = "/usr/local/bin/playit"


def _flag(value) -> bool:
    """Strict boolean: JSON true / 1 / 'true'/'yes'/'on' only.
    'false' (string) must NOT act as true."""
    if value is True:
        return True
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value == 1
    return str(value or "").strip().lower() in ("true", "yes", "on", "1")

def tailscale_configured() -> bool:
    # One key, either name: TS_AUTH_KEY (current) or TAILSCALE_AUTHKEY (legacy).
    return C.tailscale_configured()


def tailscale_funnel_port() -> int:
    return C.tailscale_funnel_port()


def mask_secret(text: str, secret: str) -> str:
    """Never let a credential leak into component logs: exact secret
    first, then the generic secret-shape masking from gwcommon."""
    if secret and secret in text:
        text = text.replace(secret, "***")
    return C.mask_secret_text(text)


# --------------------------------------------------------------------------- small utils
def check_tcp(host: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def tunnel_state(timeout: float = 0.6) -> tuple[bool, int | None]:
    ready = False
    connections = None
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{METRICS_PORT}/ready",
                                    timeout=timeout) as resp:
            ready = 200 <= resp.status < 300
    except urllib.error.HTTPError as exc:
        ready = 200 <= exc.code < 300
    except Exception:
        ready = False
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{METRICS_PORT}/metrics",
                                    timeout=timeout) as resp:
            text = resp.read(200000).decode("utf-8", "replace")
        for line in text.splitlines():
            if line.startswith("cloudflared_tunnel_ha_connections"):
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        connections = int(float(parts[-1]))
                    except ValueError:
                        pass
                break
    except Exception:
        pass
    return ready, connections


def _rotate_log(path: str) -> None:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.exists(path) and os.path.getsize(path) > 2 * 1024 * 1024:
            os.replace(path, path + ".1")
    except OSError:
        pass


# --------------------------------------------------------------------------- users / ssh
def _run_cmd(cmd: list[str], runtime=None) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0 and runtime is not None:
        runtime.log(f"command failed rc={res.returncode}: {' '.join(cmd)} :: {(res.stderr or res.stdout).strip()[:400]}")
    return res


def ensure_gw_motd_helper() -> None:
    path = "/usr/local/bin/gw-motd"
    content = "#!/bin/sh\nexec python3 /usr/local/bin/gwweb.py --motd \"$@\"\n"
    try:
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            os.chmod(path, 0o755)
    except OSError:
        pass


GW_GROUP = "gwusers"


def sync_linux_users(users: dict, runtime: "GatewayRuntime") -> None:
    ensure_gw_motd_helper()
    # Password auth is Match-Group scoped to gateway users in sshd_config.
    _run_cmd(["groupadd", "-f", GW_GROUP], runtime)
    runtime.log(f"syncing {len(users)} user account(s): {', '.join(users) or '(none)'}")
    for name, entry in users.items():
        if not C.valid_username(name):
            runtime.log(f"skip invalid username: {name!r}")
            continue
        home = C.user_home(name)
        try:
            pw = pwd.getpwnam(name)
            if pw.pw_dir != home or pw.pw_shell != GW_SHELL:
                _run_cmd(["usermod", "-d", home, "-s", GW_SHELL, name], runtime)
        except KeyError:
            res = _run_cmd(["useradd", "-M", "-U", "-d", home, "-s", GW_SHELL,
                            "-c", "SSH Gateway user", name])
            if res.returncode != 0:
                runtime.log(f"useradd failed for {name}: {(res.stderr or res.stdout).strip()[:300]}")
                continue
        try:
            pw = pwd.getpwnam(name)
        except KeyError:
            runtime.log(f"user {name} missing after creation")
            continue
        _run_cmd(["usermod", "-aG", GW_GROUP, name], runtime)
        # Password login: apply the persisted sha512crypt hash via
        # chpasswd -e (hash on stdin, never argv/logs). No hash -> "*"
        # (no password can match; also unlocks the account for key login,
        # since UsePAM=no denies "!" locked accounts).
        pw_hash = entry.get("password_hash") or ""
        if C.valid_password_hash(pw_hash):
            res = subprocess.run(["chpasswd", "-e"], input=f"{name}:{pw_hash}\n",
                                 capture_output=True, text=True, timeout=30)
            if res.returncode != 0:
                runtime.log(f"chpasswd failed for {name} rc={res.returncode}")
            else:
                runtime.log(f"password login enabled: {name}")
        else:
            un = _run_cmd(["usermod", "-p", "*", name], runtime)
            if un.returncode != 0:
                runtime.log(f"password disable failed for {name}")
        uid, gid = pw.pw_uid, pw.pw_gid
        os.makedirs(home, exist_ok=True)
        os.chown(home, uid, gid)
        os.chmod(home, 0o700)
        ssh_dir_u = os.path.join(home, ".ssh")
        os.makedirs(ssh_dir_u, exist_ok=True)
        os.chown(ssh_dir_u, uid, gid)
        os.chmod(ssh_dir_u, 0o700)
        key_lines = []
        for key in entry.get("pubkeys", []):
            key_lines.append("no-port-forwarding,no-agent-forwarding,no-X11-forwarding " + key)
        auth_path = os.path.join(ssh_dir_u, "authorized_keys")
        tmp = auth_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("\n".join(key_lines) + "\n")
        os.chown(tmp, uid, gid)
        os.chmod(tmp, 0o600)
        os.replace(tmp, auth_path)
        bashrc = os.path.join(home, ".bashrc")
        if not os.path.exists(bashrc):
            with open(bashrc, "w", encoding="utf-8") as f:
                f.write(
                    "# ~/.bashrc - SSH Gateway\n"
                    "export PS1='\\[\\e[1;32m\\]\\u@gw\\[\\e[0m\\]:\\[\\e[1;34m\\]\\w\\[\\e[0m\\]\\$ '\n"
                    "export HISTSIZE=2000\n"
                    "export HISTFILESIZE=2000\n"
                    "alias ll='ls -alF'\nalias la='ls -A'\nalias l='ls -CF'\n"
                    "alias gw-status='gw-motd'\n"
                    "alias neofetch='gw-neofetch'\n"
                    "[ -f \"$HOME/.bash_aliases\" ] && . \"$HOME/.bash_aliases\"\n"
                )
            os.chown(bashrc, uid, gid)
            os.chmod(bashrc, 0o644)
        else:
            try:
                with open(bashrc, encoding="utf-8") as f:
                    _rc = f.read()
                if "gw-neofetch" not in _rc:
                    with open(bashrc, "a", encoding="utf-8") as f:
                        f.write("alias neofetch='gw-neofetch'\n")
            except OSError:
                pass
        runtime.log(f"user ready: {name} (uid={uid}, home={home}, quota={entry['quota_mb']}MB, "
                    f"keys={len(key_lines)}, password_login={bool(entry.get('password_login'))})")


def ensure_host_keys(runtime: "GatewayRuntime") -> str:
    os.makedirs(C.ssh_dir(), exist_ok=True)
    try:
        os.chmod(C.ssh_dir(), 0o700)
    except OSError:
        pass
    key_path = os.path.join(C.ssh_dir(), "ssh_host_ed25519_key")
    if not os.path.isfile(key_path):
        runtime.log("generating sshd ed25519 host key")
        res = _run_cmd(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ssh-gateway", "-f", key_path], runtime)
        if res.returncode != 0:
            raise RuntimeError("ssh-keygen failed: " + (res.stderr or res.stdout))
    try:
        os.chmod(key_path, 0o600)
        os.chmod(key_path + ".pub", 0o644)
    except OSError:
        pass
    fp = ""
    try:
        res = _run_cmd(["ssh-keygen", "-lf", key_path + ".pub"], runtime)
        if res.returncode == 0:
            parts = res.stdout.strip().split()
            if len(parts) >= 2:
                fp = parts[1]
    except Exception:
        pass
    os.makedirs(C.state_dir(), exist_ok=True)
    try:
        with open(C.fingerprint_file(), "w", encoding="utf-8") as f:
            f.write(fp + "\n")
        os.chmod(C.fingerprint_file(), 0o644)
    except OSError:
        pass
    return fp


def write_sshd_config(users: dict) -> str:
    os.makedirs("/run/sshd", exist_ok=True)
    try:
        os.chmod("/run/sshd", 0o755)
    except OSError:
        pass
    key_path = os.path.join(C.ssh_dir(), "ssh_host_ed25519_key")
    allow_line = ("AllowUsers " + " ".join(sorted(users))) if users else "DenyUsers *"
    lines = [
        "# Managed by gateway.py - do not edit in the container (changes are overwritten).",
        f"Port {SSH_PORT}",
        "ListenAddress 0.0.0.0",
        "PidFile /run/sshd.pid",
        f"HostKey {key_path}",
        "PermitRootLogin no",
        # Password auth only for gateway users (Match block at the end);
        # everyone else (incl. root/system) gets no password path at all.
        "PasswordAuthentication no",
        "KbdInteractiveAuthentication no",
        "PubkeyAuthentication yes",
        "AuthorizedKeysFile .ssh/authorized_keys",
        "StrictModes yes",
        "UsePAM no",
        "UseDNS no",
        "LogLevel DEBUG1",
        allow_line,
        "AllowTcpForwarding no",
        "AllowStreamLocalForwarding no",
        "AllowAgentForwarding no",
        "X11Forwarding no",
        "PermitTunnel no",
        "GatewayPorts no",
        "PermitUserEnvironment no",
        "PermitEmptyPasswords no",
        "PrintMotd no",
        "PrintLastLog no",
        "Banner none",
        "MaxAuthTries 3",
        "MaxSessions 4",
        "MaxStartups 10:30:60",
        "PerSourceMaxStartups 3",
        "LoginGraceTime 30",
        "ClientAliveInterval 30",
        "ClientAliveCountMax 3",
        "TCPKeepAlive yes",
        "AcceptEnv LANG LC_*",
        "Subsystem sftp internal-sftp",
        "",
        f"Match Group {GW_GROUP}",
        "    PasswordAuthentication yes",
        "    KbdInteractiveAuthentication yes",
        "    PubkeyAuthentication yes",
        "    PermitRootLogin no",
        "    MaxAuthTries 3",
        "",
    ]
    cfg_path = os.path.join(C.ssh_dir(), "sshd_config")
    tmp = cfg_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    os.chmod(tmp, 0o600)
    os.replace(tmp, cfg_path)
    return cfg_path


# --------------------------------------------------------------------------- runtime
class GatewayRuntime:
    def __init__(self):
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.procs: dict[str, subprocess.Popen | None] = {"sshd": None, "cloudflared": None, "tailscale": None, "pinggy": None, "frp": None, "playit": None}
        self.pinggy_failures = 0
        self._pinggy_exit_pid = None
        self.frp_failures = 0
        self._frp_exit_pid = None
        self.playit_failures = 0
        self._playit_exit_pid = None
        self.tailscale_failures = 0
        self._tailscale_exit_pid = None
        self.log_handles: dict[str, object] = {}
        self.pending_repairs: dict[str, str] = {}
        self.next_retry: dict[str, float] = {}
        self.started_mono: dict[str, float] = {}
        self.users: dict = {}
        self.usage: dict = {}
        self.net: dict = {}
        self.host_fingerprint = ""
        self.tunnel_configured = bool(os.environ.get("TUNNEL_TOKEN", "").strip())
        self.tailscale_configured = tailscale_configured()
        self.http_servers: list = []
        self.http_threads: list[threading.Thread] = []
        self.ssh_config_path = os.path.join(C.ssh_dir(), "sshd_config")
        self.panel = gwpanel.Panel(ssh_upsert=self.admin_user_upsert,
                                   ssh_delete=self.admin_user_delete, logger=self.log)
        self.health: dict = {
            "ok": False,
            "updated_at": C.iso_time(),
            "updated_at_iso": C.iso_time(),
            "last_check": None,
            "last_check_iso": None,
            "next_check": None,
            "next_check_iso": None,
            "interval_sec": C.health_interval_sec(),
            "checks": 0,
            "repairs": 0,
            "last_repair": None,
            "host_key_fingerprint": "",
            "components": {
                "sshd": {"alive": False, "pid": None, "port_open": False,
                         "restarts": 0, "last_restart": None},
                "cloudflared": {"alive": False, "pid": None, "tunnel_ready": False,
                                "connections": None, "restarts": 0, "last_restart": None},
                "http": {"alive": False, "ports": [], "restarts": 0, "last_restart": None},
                "tailscale": {"alive": False, "pid": None, "restarts": 0, "last_restart": None,
                               "configured": self.tailscale_configured, "address": None,
                               "funnel": False, "serve": False, "error": None,
                               "funnel_port": C.tailscale_funnel_port(),
                               "tailnet_port": 2222, "bootstrapping": False},
                "pinggy": {"alive": False, "pid": None, "restarts": 0, "last_restart": None,
                            "enabled": C.pinggy_enabled(), "address": None,
                            "provider": "pinggy", "error": None},
                "frp": {"alive": False, "pid": None, "restarts": 0, "last_restart": None,
                        "enabled": C.frp_enabled(), "configured": C.frp_configured(),
                        "address": None, "provider": "frp", "error": None},
                "playit": {"alive": False, "pid": None, "restarts": 0, "last_restart": None,
                           "enabled": C.playit_enabled(), "configured": C.playit_configured(),
                           "address": None, "provider": "playit", "error": None},
                "railway": {"alive": False, "pid": None, "restarts": 0, "last_restart": None,
                            "enabled": C.relay_config()["any_set"], "configured": C.relay_configured(),
                            "ready": False, "pool": 0, "address": None,
                            "provider": "railway", "error": None},
            },
            "quota": {"interval_sec": C.quota_interval_sec(), "over_quota": [], "last_kill": None},
        }

    # ------------------------------------------------------------------ logging / state
    def log(self, msg: str, file_name: str = "gateway.log") -> None:
        line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
        with self.lock:
            try:
                print(line, flush=True)
            except Exception:
                pass
            try:
                os.makedirs(C.log_dir(), exist_ok=True)
                with open(os.path.join(C.log_dir(), file_name), "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError:
                pass

    def write_health_locked(self) -> None:
        try:
            self.health["updated_at"] = time.time()
            self.health["updated_at_iso"] = C.iso_time()
            self.health["host_key_fingerprint"] = self.host_fingerprint
            C.atomic_write_json(C.health_file(), self.health, mode=0o644)
        except OSError as exc:
            self.log(f"health file write error: {exc}")

    def update_usage(self, usage: dict, over_list: list, write: bool = True) -> None:
        with self.lock:
            self.usage = usage
            if "quota" not in self.health:
                self.health["quota"] = {}
            self.health["quota"]["interval_sec"] = C.quota_interval_sec()
            self.health["quota"]["over_quota"] = sorted(over_list)
            changed = over_list or bool(self.health["quota"].get("last_kill"))
        if write:
            doc = {"updated_at": time.time(), "updated_at_iso": C.iso_time(), "users": usage}
            try:
                C.atomic_write_json(C.usage_file(), doc, mode=0o644)
            except OSError:
                pass

    def record_quota_kill(self, name: str, used: int, quota_bytes: int, killed: int) -> None:
        now_iso = C.iso_time()
        with self.lock:
            self.health.setdefault("quota", {})
            self.health["quota"]["last_kill"] = {
                "at": now_iso, "user": name, "used_bytes": used,
                "quota_bytes": quota_bytes, "killed_processes": killed,
            }
            self.write_health_locked()
        self.log(f"QUOTA EXCEEDED user={name} used={C.format_bytes(used)} quota={C.format_bytes(quota_bytes)} killed={killed} process(es)")

    # ------------------------------------------------------------------ components
    def _close_log_handle_locked(self, name: str) -> None:
        handle = self.log_handles.pop(name, None)
        if handle is not None:
            try:
                handle.close()
            except Exception:
                pass

    def _open_component_log_locked(self, name: str):
        path = os.path.join(C.log_dir(), name + ".log")
        _rotate_log(path)
        return open(path, "ab", buffering=0)

    def _spawn_component_locked(self, name: str) -> bool:
        self._close_log_handle_locked(name)
        try:
            os.makedirs(C.log_dir(), exist_ok=True)
            os.chmod(C.log_dir(), 0o700)
        except OSError:
            pass
        try:
            handle = self._open_component_log_locked(name)
            self.log_handles[name] = handle
            stamp = f"\n===== starting {name} at {C.iso_time()} =====\n".encode()
            handle.write(stamp)
            if name == "sshd":
                os.makedirs("/run/sshd", exist_ok=True)
                cmd = [SSHD_BIN, "-D", "-e", "-f", self.ssh_config_path]
                env = os.environ.copy()
                shim = "/usr/local/lib/libnoaudit.so"
                if os.path.isfile(shim):
                    existing = env.get("LD_PRELOAD", "").strip()
                    env["LD_PRELOAD"] = (existing + ":" + shim) if existing else shim
                proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=handle,
                                        stderr=subprocess.STDOUT, env=env,
                                        start_new_session=True)
            elif name == "cloudflared":
                token = os.environ.get("TUNNEL_TOKEN", "").strip()
                if not token:
                    self.log("TUNNEL_TOKEN is not set; cloudflared cannot start")
                    self.health["components"]["cloudflared"]["alive"] = False
                    return False
                exe = CLOUDFLARED_BIN if os.path.isfile(CLOUDFLARED_BIN) else (shutil_which("cloudflared") or CLOUDFLARED_BIN)
                cmd = [exe, "tunnel", "--no-autoupdate", "--metrics", f"127.0.0.1:{METRICS_PORT}", "run"]
                env = os.environ.copy()
                env["TUNNEL_TOKEN"] = token
                env["TUNNEL_LOGFILE"] = ""  # logs go to stdout/stderr -> component log
                proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=handle,
                                        stderr=subprocess.STDOUT, env=env, start_new_session=True)
            elif name == "tailscale":
                if not self.tailscale_configured:
                    return False
                ts_dir = os.path.join(C.state_dir(), "tailscale")
                try:
                    os.makedirs(ts_dir, exist_ok=True)
                    os.chmod(ts_dir, 0o700)
                except OSError:
                    pass
                exe_daemon = shutil_which("tailscaled") or TAILSCALED_BIN
                if not os.path.isfile(exe_daemon):
                    self.log("tailscaled not in image (Dockerfile bakes it from "
                             "tailscale/tailscale); relay stays down")
                    self.health["components"]["tailscale"]["alive"] = False
                    return False
                sock = os.path.join(ts_dir, "tailscaled.sock")
                # State file on the persistent disk (/data/state/tailscale):
                # node identity survives restarts/deploys. Userspace TUN:
                # no /dev/net/tun or CAP_NET_ADMIN needed on Render.
                cmd = [exe_daemon, f"--state={os.path.join(ts_dir, 'tailscaled.state')}",
                       f"--socket={sock}", "--tun=userspace"]
                proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=handle,
                                        stderr=subprocess.STDOUT, start_new_session=True)
                first_run = True  # bootstrap is idempotent; run it every start
            elif name == "pinggy":
                if not C.pinggy_enabled():
                    return False
                exe = shutil_which("ssh") or SSH_CLIENT_BIN
                if not os.path.isfile(exe):
                    self.log("ssh client not in image (Dockerfile installs "
                             "openssh-client); Pinggy relay stays down")
                    comp0 = self.health["components"]["pinggy"]
                    comp0["alive"] = False
                    comp0["error"] = "ssh client missing from image"
                    return False
                # Stale endpoint from a previous run must not be shown
                # as working while the new relay connects.
                C.clear_public_ssh("pinggy")
                comp0 = self.health["components"]["pinggy"]
                comp0["address"] = None
                comp0["error"] = None
                comp0["enabled"] = True
                cmd = [exe] + C.pinggy_args()
                # PIPE, not the log handle: a reader thread parses the
                # assigned tcp://host:port, masks the token, and only
                # then writes lines to pinggy.log.
                proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT,
                                        start_new_session=True)
            elif name == "frp":
                if not C.frp_configured():
                    return False
                exe = FRPC_BIN if os.path.isfile(FRPC_BIN) else (shutil_which("frpc") or FRPC_BIN)
                comp0 = self.health["components"]["frp"]
                if not os.path.isfile(exe):
                    self.log("frpc not in image (Dockerfile installs pinned frp); stable relay stays down")
                    comp0["alive"] = False
                    comp0["error"] = "frpc missing from image"
                    return False
                try:
                    cfg_path = C.write_frp_client_config()
                except (OSError, ValueError) as exc:
                    comp0["alive"] = False
                    comp0["error"] = str(exc)
                    self.log(f"frp config error: {exc}")
                    return False
                C.clear_public_ssh("frp")
                comp0["address"] = None
                comp0["error"] = None
                comp0["enabled"] = True
                comp0["configured"] = True
                proc = subprocess.Popen([exe, "-c", cfg_path], stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        start_new_session=True)
            elif name == "playit":
                if not C.playit_configured():
                    return False
                exe = PLAYIT_BIN if os.path.isfile(PLAYIT_BIN) else (shutil_which("playit") or PLAYIT_BIN)
                comp0 = self.health["components"]["playit"]
                if not os.path.isfile(exe):
                    comp0["alive"] = False; comp0["error"] = "playit agent missing from image"
                    self.log("playit agent not in image; static relay stays down")
                    return False
                C.clear_public_ssh("playit")
                comp0["address"] = None; comp0["error"] = None
                comp0["enabled"] = True; comp0["configured"] = True
                env = os.environ.copy()
                env["SECRET_KEY"] = C.playit_secret()
                proc = subprocess.Popen([exe], stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        env=env, start_new_session=True)
            elif name == "railway":
                if not C.relay_configured():
                    return False
                C.clear_public_ssh("railway")
                self.health["components"]["railway"].update(
                    {"address": None, "ready": False, "pool": 0, "error": None})
                script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gwrelay.py")
                proc = subprocess.Popen([sys.executable, "-u", script], stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        start_new_session=True)
            else:
                return False
            self.procs[name] = proc
            self.started_mono[name] = time.time()
            comp = self.health["components"][name]
            comp["alive"] = True
            comp["pid"] = proc.pid
            comp["started_at"] = C.iso_time()
            self.log(f"started {name} pid={proc.pid}")
            if name == "tailscale" and first_run:
                self._bootstrap_tailscale(sock)
            if name == "pinggy":
                threading.Thread(target=self._pinggy_reader, args=(proc,),
                                 daemon=True, name="pinggy-reader").start()
            if name == "frp":
                threading.Thread(target=self._frp_reader, args=(proc,),
                                 daemon=True, name="frp-reader").start()
            if name == "railway":
                threading.Thread(target=self._railway_reader, args=(proc,),
                                 daemon=True, name="railway-reader").start()
            if name == "playit":
                threading.Thread(target=self._playit_reader, args=(proc,),
                                 daemon=True, name="playit-reader").start()
            return True
        except Exception as exc:
            self.log(f"failed to start {name}: {exc}")
            self.health["components"][name]["alive"] = False
            return False

    def _pinggy_reader(self, proc) -> None:
        """Drain Pinggy ssh output: mask token, log, publish endpoint.

        On EOF (relay disconnected / free session expired) the public
        endpoint is cleared so the UI stops showing a dead host:port;
        the supervisor restarts the component with backoff."""
        token = C.pinggy_token()
        comp = self.health["components"]["pinggy"]
        log_path = os.path.join(C.log_dir(), "pinggy.log")
        try:
            if proc.stdout is not None:
                for raw in proc.stdout:
                    line = raw.decode("utf-8", "replace").rstrip("\r\n")
                    safe = mask_secret(line, token)
                    try:
                        os.makedirs(C.log_dir(), exist_ok=True)
                        with open(log_path, "a", encoding="utf-8") as f:
                            f.write(safe + "\n")
                    except OSError:
                        pass
                    addr = C.parse_pinggy_address(line)
                    if addr:
                        try:
                            C.write_public_ssh(addr["host"], addr["port"],
                                               addr["provider"])
                        except (OSError, ValueError) as exc:
                            comp["error"] = f"public endpoint write failed: {exc}"
                            continue
                        comp["address"] = f"{addr['host']}:{addr['port']}"
                        comp["provider"] = addr["provider"]
                        comp["error"] = None
                        self.pinggy_failures = 0
                        self.log("pinggy relay ready: Termius host "
                                 f"{addr['host']} port {addr['port']} "
                                 "(public TCP -> sshd 127.0.0.1:22)")
                        with self.lock:
                            self.write_health_locked()
        except Exception as exc:  # reader must never kill the gateway
            comp["error"] = f"pinggy reader error: {exc}"
        finally:
            # Only clear if this proc is still the current one (a newer
            # relay may already have published a fresh address).
            if self.procs.get("pinggy") is proc:
                C.clear_public_ssh("pinggy")
                comp["address"] = None
                if not self.stop_event.is_set():
                    comp["error"] = comp.get("error") or \
                        "pinggy relay disconnected; restarting with backoff"
                with self.lock:
                    self.write_health_locked()

    def _frp_reader(self, proc) -> None:
        """Drain frpc output: mask token, log, publish stable endpoint
        only on proxy-start success (login alone is not proof)."""
        comp = self.health["components"]["frp"]
        log_path = os.path.join(C.log_dir(), "frp.log")
        try:
            if proc.stdout is not None:
                for raw in proc.stdout:
                    line = raw.decode("utf-8", "replace").rstrip("\r\n")
                    safe = mask_secret(line, C.frp_token())
                    try:
                        os.makedirs(C.log_dir(), exist_ok=True)
                        with open(log_path, "a", encoding="utf-8") as f:
                            f.write(safe + "\n")
                    except OSError:
                        pass
                    event = C.frp_log_event(line)
                    if event == "ready":
                        cfg = C.frp_config()
                        host, port = cfg["public_host"], cfg["remote_port"]
                        try:
                            C.write_public_ssh(host, port, "frp")
                        except (OSError, ValueError) as exc:
                            comp["error"] = f"public endpoint write failed: {exc}"
                            continue
                        comp["address"] = f"{host}:{port}"
                        comp["error"] = None
                        self.frp_failures = 0
                        self.log(f"frp relay ready: stable Termius host {host} port {port} (fixed, does not rotate)")
                        with self.lock:
                            self.write_health_locked()
                    elif event == "error":
                        comp["error"] = safe[:300]
        except Exception as exc:
            comp["error"] = f"frp reader error: {exc}"
        finally:
            if self.procs.get("frp") is proc:
                C.clear_public_ssh("frp")
                comp["address"] = None
                if not self.stop_event.is_set():
                    comp["error"] = comp.get("error") or "frp relay disconnected; restarting with backoff"
                with self.lock:
                    self.write_health_locked()

    def _playit_reader(self, proc) -> None:
        """Drain playit output, mask secret, publish static PLAYIT_ADDRESS
        once agent reports ready (or after first output line if address
        configured and no error seen)."""
        comp = self.health["components"]["playit"]
        log_path = os.path.join(C.log_dir(), "playit.log")
        published = False
        try:
            if proc.stdout is not None:
                for raw in proc.stdout:
                    line = raw.decode("utf-8", "replace").rstrip("\r\n")
                    safe = mask_secret(line, C.playit_secret())
                    try:
                        os.makedirs(C.log_dir(), exist_ok=True)
                        with open(log_path, "a", encoding="utf-8") as f:
                            f.write(safe + "\n")
                    except OSError:
                        pass
                    event = C.playit_log_event(line)
                    if event == "error":
                        comp["error"] = safe[:300]
                    if not published and event != "error":
                        addr = C.playit_address()
                        if addr:
                            try:
                                C.write_public_ssh(addr["host"], addr["port"], "playit")
                                comp["address"] = f"{addr['host']}:{addr['port']}"
                                comp["error"] = None
                                self.playit_failures = 0
                                published = True
                                self.log(f"playit relay ready: static Termius host {addr['host']} port {addr['port']}")
                                with self.lock:
                                    self.write_health_locked()
                            except (OSError, ValueError) as exc:
                                comp["error"] = f"public endpoint write failed: {exc}"
        except Exception as exc:
            comp["error"] = f"playit reader error: {exc}"
        finally:
            if self.procs.get("playit") is proc:
                C.clear_public_ssh("playit")
                comp["address"] = None
                if not self.stop_event.is_set():
                    comp["error"] = comp.get("error") or "playit relay disconnected; restarting with backoff"
                with self.lock:
                    self.write_health_locked()

    def _restore_fallback_endpoint(self) -> None:
        """Republish a live lower-ranked relay after railway drops."""
        for name in ("frp", "playit", "pinggy"):
            proc = self.procs.get(name)
            address = self.health["components"][name].get("address")
            if proc is None or proc.poll() is not None or not address:
                continue
            host, _, port = str(address).rpartition(":")
            try:
                C.write_public_ssh(host, int(port), name)
            except (OSError, ValueError):
                continue
            return

    def _railway_reader(self, proc) -> None:
        """Publish the relay address only while gwrelay reports a pooled,
        authenticated connection."""
        comp = self.health["components"]["railway"]
        log_path = os.path.join(C.log_dir(), "railway.log")

        def down() -> None:
            C.clear_public_ssh("railway")
            comp.update({"ready": False, "pool": 0, "address": None})
            self._restore_fallback_endpoint()

        try:
            for raw in proc.stdout or []:
                safe = mask_secret(raw.decode("utf-8", "replace").rstrip("\r\n"), C.relay_token())
                words = safe.split()
                if len(words) == 2 and words[0] == "READY" and words[1].isdigit():
                    if self.procs.get("railway") is not proc:
                        continue
                    count, was_ready = int(words[1]), comp.get("ready")
                    if count:
                        cfg = C.relay_config()
                        C.write_public_ssh(cfg["host"], cfg["port"], "railway")
                        comp.update({"ready": True, "pool": count, "error": None,
                                     "address": f"{cfg['host']}:{cfg['port']}"})
                        self.railway_failures = 0
                    else:
                        down()
                    if bool(count) == bool(was_ready):
                        comp["pool"] = count
                        continue
                    self.log("railway relay " + ("ready" if count else "disconnected"))
                    with self.lock:
                        self.write_health_locked()
                    continue
                if "error" in safe or "failed" in safe:
                    comp["error"] = safe[:300]
                try:
                    os.makedirs(C.log_dir(), exist_ok=True)
                    _rotate_log(log_path)
                    with open(log_path, "a", encoding="utf-8") as f:
                        f.write(safe + "\n")
                except OSError:
                    pass
        except Exception as exc:
            comp["error"] = f"railway reader error: {type(exc).__name__}"
        finally:
            if self.procs.get("railway") is proc:
                down()
                with self.lock:
                    self.write_health_locked()

    def _bootstrap_tailscale(self, sock: str) -> None:
        """Join tailnet (once; state persists) + (re)apply serve/funnel.

        Runs on every tailscaled start, all steps idempotent:
          tailscale up --hostname=ssh-commandor --authkey=<TS_AUTH_KEY|TAILSCALE_AUTHKEY>
          tailscale serve  --bg --yes --tcp=2222 tcp://127.0.0.1:22   (tailnet)
          tailscale funnel --bg --yes --tcp=443  tcp://127.0.0.1:22   (public)
        Funnel needs MagicDNS + HTTPS certs + the `funnel` node attribute
        enabled in the Tailscale admin console; if missing, the funnel
        command fails and health reports funnel=False with the error.
        Runs in a thread: _spawn_component_locked holds the runtime lock
        and these CLI calls can take ~a minute."""
        comp = self.health["components"]["tailscale"]
        if comp.get("bootstrapping"):
            return
        comp["bootstrapping"] = True
        threading.Thread(target=self._bootstrap_tailscale_run, args=(sock,),
                         daemon=True, name="tailscale-bootstrap").start()

    def _bootstrap_tailscale_run(self, sock: str) -> None:
        comp = self.health["components"]["tailscale"]
        key = C.tailscale_auth_key()
        exe_cli = shutil_which("tailscale") or TAILSCALE_BIN
        ts_dir = os.path.join(C.state_dir(), "tailscale")
        try:
            if not os.path.isfile(exe_cli):
                self.log("tailscale CLI not in image; cannot bootstrap relay")
                comp["error"] = "tailscale CLI missing from image"
                return
            cli = [exe_cli, f"--socket={sock}"]

            def _status() -> dict:
                res = subprocess.run(cli + ["status", "--json"],
                                     capture_output=True, text=True, timeout=15)
                if res.returncode == 0:
                    try:
                        return json.loads(res.stdout)
                    except ValueError:
                        return {}
                return {}

            def _dns(st: dict) -> str:
                return str(((st.get("Self") or {}).get("DNSName") or "")).rstrip(".")

            status = {}
            for _ in range(30):
                status = _status()
                if status:
                    break
                time.sleep(1.0)
            dns = _dns(status)
            if status.get("BackendState") != "Running" or not dns:
                res = subprocess.run(cli + C.tailscale_up_args(key),
                                     capture_output=True, text=True, timeout=120)
                out = mask_secret((res.stdout or "") + (res.stderr or ""), key)
                self.log(f"tailscale up rc={res.returncode}: {out.strip()[:300]}")
                if res.returncode != 0:
                    comp["error"] = "tailscale up failed: " + C.tailscale_error_hint(out)
                    comp["funnel"] = False
                    comp["serve"] = False
                    return
                for _ in range(30):
                    status = _status()
                    dns = _dns(status)
                    if dns and status.get("BackendState") == "Running":
                        break
                    time.sleep(1.0)
            if dns:
                comp["address"] = dns
                try:
                    os.makedirs(ts_dir, exist_ok=True)
                    with open(os.path.join(ts_dir, "fqdn.txt"), "w",
                              encoding="utf-8") as f:
                        f.write(dns + "\n")
                except OSError:
                    pass
                self.log(f"tailscale node: {dns} (Termius host {dns} port "
                         f"{C.tailscale_funnel_port()}, tailnet ssh -p 2222)")
            # Tailnet :2222 (serve) then public Funnel :443 — idempotent.
            for label, args in (("serve", C.tailscale_serve_args()),
                                ("funnel", C.tailscale_funnel_args())):
                res = subprocess.run(cli + args, capture_output=True,
                                     text=True, timeout=90)
                out = mask_secret((res.stdout or "") + (res.stderr or ""), key)
                self.log(f"tailscale {label} rc={res.returncode}: {out.strip()[:300]}")
                comp[label] = res.returncode == 0
                if res.returncode != 0:
                    comp["error"] = (f"tailscale {label} failed: "
                                     + C.tailscale_error_hint(out)
                                     + " | " + out.strip()[-160:])
                elif label == "funnel":
                    comp["error"] = None
            if comp.get("funnel"):
                self.tailscale_failures = 0
                self.log("tailscale funnel configured: public TCP "
                         f"{C.tailscale_funnel_port()} -> 127.0.0.1:22 "
                         "(ingress is TLS/SNI-routed; plain SSH not verified)")
        except subprocess.TimeoutExpired:
            comp["error"] = "tailscale bootstrap timed out"
            self.log("tailscale bootstrap timed out")
        except OSError as exc:
            comp["error"] = f"tailscale bootstrap error: {exc}"
            self.log(f"tailscale bootstrap error: {exc}")
        finally:
            comp["bootstrapping"] = False
            with self.lock:
                self.write_health_locked()

    def _record_repair_locked(self, name: str, reason: str) -> None:
        now_iso = C.iso_time()
        comp = self.health["components"][name]
        comp["restarts"] = int(comp.get("restarts", 0)) + 1
        comp["last_restart"] = now_iso
        self.health["repairs"] = int(self.health.get("repairs", 0)) + 1
        self.health["last_repair"] = {
            "at": now_iso, "component": name, "reason": reason, "via": "auto-repair",
        }
        self.health["updated_at_iso"] = now_iso
        self.log(f"AUTO-REPAIR component={name} reason={reason} restarts={comp['restarts']} total_repairs={self.health['repairs']}")

    def ensure_component(self, name: str, initial: bool = False, reason: str | None = None) -> bool:
        with self.lock:
            proc = self.procs.get(name)
            if proc is not None and proc.poll() is None:
                return True
            now = time.time()
            if now < self.next_retry.get(name, 0):
                return False
            if not initial:
                self._record_repair_locked(name, reason or "component was not running")
            ok = self._spawn_component_locked(name)
            self.health["components"][name]["attempted"] = True
            if ok:
                self.next_retry.pop(name, None)
            elif name in ("pinggy", "frp", "playit", "railway"):
                if name == "pinggy":
                    self.pinggy_failures += 1
                    failures = self.pinggy_failures
                elif name == "frp":
                    self.frp_failures += 1
                    failures = self.frp_failures
                elif name == "railway":
                    self.railway_failures += 1
                    failures = self.railway_failures
                else:
                    self.playit_failures += 1
                    failures = self.playit_failures
                delay = min(300, 10 * (2 ** min(failures - 1, 5)))
                self.next_retry[name] = time.time() + delay
            else:
                self.next_retry[name] = time.time() + (600 if name == "tailscale" else 10)
            self.write_health_locked()
            return ok

    def request_repair(self, name: str, reason: str) -> None:
        with self.lock:
            proc = self.procs.get(name)
            if proc is None or proc.poll() is not None:
                return
            self.pending_repairs[name] = reason
            self.log(f"repair requested for {name}: {reason}")
            try:
                proc.kill()
            except OSError:
                pass

    def supervise_children(self) -> None:
        with self.lock:
            names = ["sshd"]
            if self.tunnel_configured:
                names.append("cloudflared")
            if self.tailscale_configured:
                names.append("tailscale")
            if C.pinggy_enabled():
                names.append("pinggy")
            if C.frp_configured():
                names.append("frp")
            if C.playit_configured():
                names.append("playit")
            if C.relay_configured():
                names.append("railway")
            for name in names:
                proc = self.procs.get(name)
                alive = proc is not None and proc.poll() is None
                comp = self.health["components"][name]
                if alive:
                    comp["alive"] = True
                    comp["pid"] = proc.pid
                    continue
                reason = None
                if proc is not None:
                    reason = self.pending_repairs.pop(name, f"process exited rc={proc.returncode}")
                elif comp.get("attempted"):
                    reason = self.pending_repairs.pop(name, "process not running")
                initial = not comp.get("attempted")
                if not initial and not reason:
                    reason = "component down"
                if name == "tailscale" and proc is not None \
                        and self._tailscale_exit_pid != proc.pid:
                    # tailscaled exited (bad/consumed auth key, state
                    # clash): exponential backoff 10s..300s like the
                    # other relays. Without this the supervisor
                    # respawned it every tick (33k+ restarts overnight
                    # 2026-12-22/23, load > allocated 0.5 CPU).
                    self._tailscale_exit_pid = proc.pid
                    comp["alive"] = False
                    comp["pid"] = None
                    self.tailscale_failures += 1
                    delay = min(300, 10 * (2 ** min(self.tailscale_failures - 1, 5)))
                    self.next_retry[name] = time.time() + delay
                    self.log(f"tailscale exited rc={proc.returncode}; "
                             f"restart in {delay}s (failure #{self.tailscale_failures})")
                    continue
                if name == "frp" and proc is not None \
                        and self._frp_exit_pid != proc.pid:
                    self._frp_exit_pid = proc.pid
                    comp["alive"] = False
                    comp["pid"] = None
                    self.frp_failures += 1
                    delay = min(300, 10 * (2 ** min(self.frp_failures - 1, 5)))
                    self.next_retry[name] = time.time() + delay
                    self.log(f"frp relay exited rc={proc.returncode}; restart in {delay}s (failure #{self.frp_failures})")
                    continue
                if name == "playit" and proc is not None \
                        and self._playit_exit_pid != proc.pid:
                    self._playit_exit_pid = proc.pid
                    comp["alive"] = False; comp["pid"] = None
                    self.playit_failures += 1
                    delay = min(300, 10 * (2 ** min(self.playit_failures - 1, 5)))
                    self.next_retry[name] = time.time() + delay
                    self.log(f"playit relay exited rc={proc.returncode}; restart in {delay}s (failure #{self.playit_failures})")
                    continue
                if name == "railway" and proc is not None \
                        and self._railway_exit_pid != proc.pid:
                    self._railway_exit_pid = proc.pid
                    comp["alive"] = False; comp["pid"] = None
                    self.railway_failures += 1
                    delay = min(300, 10 * (2 ** min(self.railway_failures - 1, 5)))
                    self.next_retry[name] = time.time() + delay
                    self.log(f"railway relay exited rc={proc.returncode}; restart in {delay}s")
                    continue
                if name == "pinggy" and proc is not None \
                        and self._pinggy_exit_pid != proc.pid:
                    # Relay exited (free session expired / network):
                    # exponential backoff 10s..300s instead of hammering
                    # Pinggy every supervisor tick. A long healthy run
                    # resets the failure count in the reader.
                    self._pinggy_exit_pid = proc.pid
                    comp["alive"] = False
                    comp["pid"] = None
                    self.pinggy_failures += 1
                    delay = min(300, 10 * (2 ** min(self.pinggy_failures - 1, 5)))
                    self.next_retry[name] = time.time() + delay
                    self.log(f"pinggy relay exited rc={proc.returncode}; "
                             f"restart in {delay}s (failure #{self.pinggy_failures})")
                    continue
                if time.time() < self.next_retry.get(name, 0):
                    continue
                self.ensure_component(name, initial=initial, reason=reason)

    def admin_repair(self, component: str) -> tuple[bool, str]:
        with self.lock:
            allowed = ["sshd", "cloudflared"]
            if self.tailscale_configured:
                allowed.append("tailscale")
            if C.pinggy_enabled():
                allowed.append("pinggy")
            if C.frp_configured():
                allowed.append("frp")
            if C.playit_configured():
                allowed.append("playit")
            if C.relay_configured():
                allowed.append("railway")
            if component not in allowed:
                return False, "unknown component"
            if component == "cloudflared" and not self.tunnel_configured:
                return False, "cloudflared is not configured"
            if component == "tailscale" and not self.tailscale_configured:
                return False, "tailscale relay is not configured"
            if component == "pinggy" and not C.pinggy_enabled():
                return False, "pinggy relay is disabled"
            if component == "frp" and not C.frp_configured():
                return False, "frp relay is not configured"
            if component == "railway" and not C.relay_configured():
                return False, "railway relay is not configured"
            if component == "playit" and not C.playit_configured():
                return False, "playit relay is not configured"
            prob = self.procs.get(component)
            if prob is None or prob.poll() is not None:
                return False, "component is not running"
            self.pending_repairs[component] = "admin-requested repair test"
            self.log(f"admin repair test requested for {component} pid={prob.pid}")
            # Kill shortly after returning so this HTTP response can flush;
            # killing cloudflared synchronously would cut the tunnel carrying it.
            def _delayed_kill(p=prob, c=component) -> None:
                time.sleep(0.5)
                try:
                    p.kill()
                    self.log(f"admin repair test: killed {c} pid={p.pid}")
                except OSError as exc:
                    self.log(f"admin repair test: kill {c} failed: {exc}")
            threading.Thread(target=_delayed_kill, daemon=True,
                             name=f"repair-{component}").start()
            return True, f"killing {component} pid={prob.pid} in 0.5s; auto-repair will restart it"

    # ------------------------------------------------------------------ admin API
    def admin_list_users(self) -> dict:
        with self.lock:
            file_users = C.read_users_file()
            merged = C.merged_users_config()
            usage = {k: dict(v) for k, v in self.usage.items()}
            env_names = C.env_user_names()
        out = []
        for name in sorted(merged):
            entry = merged[name]
            quota_mb = int(entry.get("quota_mb", C.default_quota_mb()))
            used = int(usage.get(name, {}).get("used_bytes", 0))
            out.append({
                "name": name,
                "source": "env" if name in env_names else "file",
                "pubkeys": list(entry.get("pubkeys", [])),
                "password_login": bool(entry.get("password_login")),
                "quota_mb": quota_mb,
                "used_bytes": used,
                "percent": round(used * 100.0 / max(1, quota_mb * 1048576), 1),
                "over_quota": bool(usage.get(name, {}).get("over_quota")) or used > quota_mb * 1048576,
                "cleanup_active": bool(usage.get(name, {}).get("cleanup_active")),
                "home": C.user_home(name),
            })
        return {
            "users": out,
            "env_users": env_names,
            "file_users": sorted(file_users),
            "default_quota_mb": C.default_quota_mb(),
            "max_quota_mb": C.ADMIN_MAX_QUOTA_MB,
        }

    def admin_user_upsert(self, payload: dict) -> tuple[int, dict]:
        """Create/update an SSH user. Payload: name, pubkeys?, quota_mb?,
        password? (set SSH password), generate_password? (bool, returned
        once as generated_password), disable_password? (bool).
        At least one auth method (key or password) must remain."""
        name = str(payload.get("name", "")).strip().lower()
        has_pubkeys = "pubkeys" in payload
        pubkeys = payload.get("pubkeys")
        quota_mb = payload.get("quota_mb")
        set_password = payload.get("password")
        generate = _flag(payload.get("generate_password"))
        disable_pw = _flag(payload.get("disable_password")) or \
            payload.get("password_login") is False
        if set_password is not None and not isinstance(set_password, str):
            return 400, {"ok": False, "error": "password must be a string"}
        if generate and set_password:
            return 400, {"ok": False, "error": "provide password or generate_password, not both"}
        if disable_pw and (generate or set_password):
            return 400, {"ok": False, "error": "cannot set and disable password together"}
        pw_action = bool(generate or set_password or disable_pw)
        if not has_pubkeys and quota_mb is None and not pw_action:
            return 400, {"ok": False, "error":
                         "nothing to update (provide pubkeys, quota_mb and/or password)"}
        generated = None
        if generate:
            generated = C.generate_ssh_password()
            set_password = generated
        if set_password:
            err_msg = C.validate_ssh_password(set_password, name)
            if err_msg:
                return 400, {"ok": False, "error": err_msg}
        with self.lock:
            env_names = C.env_user_names()
            file_users = C.read_users_file()
            hashes = C.read_password_hashes()
            existing = file_users.get(name, {})
            existing_keys = list(existing.get("pubkeys", [])) or \
                list(C.merged_users_config().get(name, {}).get("pubkeys", []))
            final_keys = C.normalize_pubkeys(pubkeys) if has_pubkeys else existing_keys
            final_pw_login = bool(hashes.get(name))
            if set_password:
                final_pw_login = True
            if disable_pw:
                final_pw_login = False
            if not final_keys and not final_pw_login:
                return 400, {"ok": False, "error":
                             "at least one auth method is required: SSH public key or password"}
            # Env-managed users: keys/quota stay in Render env, but a
            # password-only change is allowed (hash store is separate).
            env_pw_only = name in env_names and pw_action and not has_pubkeys \
                and quota_mb is None
            if name in env_names and not env_pw_only:
                return 409, {"ok": False, "error":
                             "user is defined in the GATEWAY_USERS env; change the Render env instead"}
            if not env_pw_only:
                err = C.admin_upsert_error(
                    name, pubkeys if has_pubkeys else None, quota_mb,
                    env_names, file_users, allow_no_keys=final_pw_login)
                if err:
                    return err[1], {"ok": False, "error": err[0]}
                base_quota = quota_mb if quota_mb is not None else \
                    existing.get("quota_mb", C.default_quota_mb())
                file_users[name] = {"pubkeys": final_keys, "quota_mb": int(base_quota),
                                    "password_login": final_pw_login}
            if set_password:
                hashes[name] = C.hash_ssh_password(set_password)
                C.write_password_hashes(hashes)
            elif disable_pw and hashes.pop(name, None) is not None:
                C.write_password_hashes(hashes)
            if not env_pw_only:
                C.write_users_file(file_users)
            merged = C.merged_users_config()
            self.users = merged
            try:
                sync_linux_users(merged, self)
            except Exception as exc:
                self.log(f"admin upsert user sync error: {exc}")
            try:
                self.ssh_config_path = write_sshd_config(merged)
            except Exception as exc:
                self.log(f"admin upsert sshd config error: {exc}")
            self.request_repair("sshd", f"admin user upsert {name}")
        self.log(f"ADMIN upsert user={name} quota_mb={quota_mb} "
                 f"pubkeys={'updated' if has_pubkeys else 'kept'} "
                 f"password_login={final_pw_login}")
        obj = {"ok": True, "user": name, "password_login": final_pw_login}
        if generated:
            obj["generated_password"] = generated  # shown once, never stored
        return 200, obj

    def admin_user_delete(self, name: str) -> tuple[int, dict]:
        name = str(name or "").strip().lower()
        with self.lock:
            env_names = C.env_user_names()
            file_users = C.read_users_file()
            merged = C.merged_users_config()
        err = C.admin_delete_error(name, env_names, file_users, len(merged))
        if err:
            return err[1], {"ok": False, "error": err[0]}
        with self.lock:
            file_users.pop(name, None)
            C.write_users_file(file_users)
            hashes = C.read_password_hashes()
            if hashes.pop(name, None) is not None:
                C.write_password_hashes(hashes)
            merged = C.merged_users_config()
            self.users = merged
            res = _run_cmd(["userdel", name], None)  # no -r: keep the user's data folder
            if res.returncode != 0:
                self.log(f"userdel {name} rc={res.returncode}: "
                         f"{(res.stderr or res.stdout).strip()[:200]} "
                         f"(config removed regardless; sshd AllowUsers now excludes {name})")
            try:
                sync_linux_users(merged, self)
            except Exception as exc:
                self.log(f"admin delete user sync error: {exc}")
            try:
                self.ssh_config_path = write_sshd_config(merged)
            except Exception as exc:
                self.log(f"admin delete sshd config error: {exc}")
            self.request_repair("sshd", f"admin user delete {name}")
        self.log(f"ADMIN delete user={name} (home data kept at {C.user_home(name)})")
        return 200, {"ok": True, "user": name, "home_kept": True}

    # ------------------------------------------------------------------ signup requests
    def signup_request(self, payload: dict) -> tuple[int, dict]:
        with self.lock:
            code, obj = C.create_signup_request(payload)
        if obj.get("ok"):
            self.log(f"SIGNUP request pending user={obj.get('user')}")
        return code, obj

    def admin_list_signup_requests(self) -> dict:
        with self.lock:
            requests = C.read_signup_requests()
        return {"requests": requests, "count": len(requests)}

    def admin_signup_decide(self, name: str, approve: bool) -> tuple[int, dict]:
        name = str(name or "").strip().lower()
        if not C.valid_username(name):
            return 400, {"ok": False, "error": "invalid username"}
        with self.lock:
            req = C.get_signup_request(name)
            if req is None:
                return 404, {"ok": False, "error": "no pending signup request for this username"}
            if not approve:
                C.remove_signup_request(name)
                self.log(f"ADMIN signup rejected user={name}")
                return 200, {"ok": True, "user": name, "status": "rejected"}
            code, obj = self.admin_user_upsert(
                {"name": name, "pubkeys": req["pubkeys"], "quota_mb": req["quota_mb"]})
            if code != 200 or not obj.get("ok"):
                return code, obj  # keep the request pending so the admin can retry/fix
            C.remove_signup_request(name)
        self.log(f"ADMIN signup approved user={name}")
        return 200, {"ok": True, "user": name, "status": "approved"}

    def admin_processes(self) -> dict:
        procs = C.list_processes()
        markers = ("sshd", "cloudflared", "gateway.py", "tailscaled", "pinggy", "frpc", "playit", "gwrelay")
        for p in procs:
            hay = p["cmdline"] + " " + p["comm"]
            p["managed"] = any(m in hay for m in markers)
        return {"processes": procs, "count": len(procs)}

    def admin_logs(self, file_name: str, n: int) -> tuple[int, dict]:
        base = os.path.basename(file_name or "")
        allowed = {"gateway.log", "sshd.log", "cloudflared.log", "tailscale.log", "pinggy.log", "frp.log", "playit.log", "railway.log", "quota.log"}
        if base not in allowed:
            return 400, {"ok": False, "error": "invalid log file"}
        path = os.path.join(C.log_dir(), base)
        try:
            n = max(1, min(int(n), 2000))
        except (TypeError, ValueError):
            n = 300
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            return 200, {"file": base, "lines": [], "total": 0, "note": "log file not present yet"}
        return 200, {"file": base, "lines": lines[-n:], "total": len(lines)}

    def diagnostics(self) -> dict:
        """Protected debug snapshot: permissions, key fingerprints, sshd logs (no secrets)."""
        import base64
        with self.lock:
            users_cfg = dict(self.users)
        users = []
        for name, entry in users_cfg.items():
            info: dict = {"name": name, "configured_quota_mb": entry.get("quota_mb"),
                          "password_login": bool(entry.get("password_login"))}
            try:
                pw = pwd.getpwnam(name)
                info.update({"uid": pw.pw_uid, "gid": pw.pw_gid, "home": pw.pw_dir,
                             "shell": pw.pw_shell, "gecos": pw.pw_gecos})
            except KeyError:
                info["passwd_entry"] = "MISSING"
            home = C.user_home(name)
            auth = os.path.join(home, ".ssh", "authorized_keys")
            key_info: dict = {"path": auth}
            try:
                st = os.stat(auth)
                key_info.update({"exists": True, "mode": oct(st.st_mode & 0o777),
                                 "uid": st.st_uid, "gid": st.st_gid, "size": st.st_size})
                fingerprints = []
                with open(auth, "r", encoding="utf-8", errors="replace") as f:
                    lines = [ln.strip() for ln in f if ln.strip()]
                for line in lines:
                    parts = line.split()
                    # authorized_keys may start with options (comma list);
                    # the key type token is the first ssh-/ecdsa-/sk- token.
                    kidx = None
                    for i, tok in enumerate(parts[:2]):
                        if tok.startswith(("ssh-", "ecdsa-", "sk-")):
                            kidx = i
                            break
                    if kidx is None or kidx + 1 >= len(parts):
                        fingerprints.append("INVALID_LINE")
                        continue
                    try:
                        blob = base64.b64decode(parts[kidx + 1], validate=True)
                        digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
                        fingerprints.append("SHA256:" + digest)
                    except Exception:
                        fingerprints.append("INVALID_BLOB")
                key_info.update({"lines": len(lines), "fingerprints": fingerprints})
            except OSError as exc:
                key_info.update({"exists": False, "error": str(exc)})
            info["authorized_keys"] = key_info
            try:
                st = os.stat(home)
                info["home_stat"] = {"mode": oct(st.st_mode & 0o777), "uid": st.st_uid, "gid": st.st_gid}
            except OSError as exc:
                info["home_stat"] = {"error": str(exc)}
            try:
                res = subprocess.run(["passwd", "-S", name], capture_output=True, text=True, timeout=10)
                info["passwd_status"] = (res.stdout or res.stderr).strip()
            except Exception as exc:
                info["passwd_status"] = f"error: {exc}"
            try:
                res = subprocess.run(["namei", "-l", auth], capture_output=True, text=True, timeout=10)
                info["namei"] = (res.stdout or res.stderr).strip().splitlines()
            except Exception as exc:
                info["namei"] = [f"error: {exc}"]
            users.append(info)

        def tail(path: str, n: int = 140) -> list[str]:
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    return [ln.rstrip("\n") for ln in f.readlines()[-n:]]
            except OSError:
                return []

        sshd_test = ""
        sshd_effective = ""
        try:
            res = subprocess.run([SSHD_BIN, "-t", "-f", self.ssh_config_path],
                                 capture_output=True, text=True, timeout=10)
            sshd_test = (res.stdout + res.stderr).strip() or f"rc={res.returncode}"
        except Exception as exc:
            sshd_test = f"error: {exc}"
        try:
            res = subprocess.run([SSHD_BIN, "-T", "-f", self.ssh_config_path],
                                 capture_output=True, text=True, timeout=10)
            wanted = ("port ", "listenaddress ", "hostkey ", "authorizedkeysfile ",
                      "allowusers ", "denyusers ", "permitrootlogin ", "passwordauthentication ",
                      "pubkeyauthentication ", "usepam ", "strictmodes ", "loglevel ",
                      "subsystem ", "allowtcpforwarding ", "permittunnel ")
            sshd_effective = "\n".join(
                ln for ln in res.stdout.splitlines() if ln.lower().startswith(wanted)
            )
        except Exception as exc:
            sshd_effective = f"error: {exc}"
        config_text = ""
        try:
            with open(self.ssh_config_path, "r", encoding="utf-8") as f:
                config_text = f.read()
        except OSError as exc:
            config_text = f"error: {exc}"
        sshd_raw = tail(os.path.join(C.log_dir(), "sshd.log"), 4000)
        sshd_filtered = []
        for ln in sshd_raw:
            low = ln.lower()
            if "kex_exchange_identification: connection closed by remote host" in low:
                continue
            if low.startswith("connection closed by 127.0.0.1 port"):
                continue
            if "connection from 127.0.0.1 port" in low and "rdomain" in low:
                continue
            sshd_filtered.append(ln)
        sshd_version = ""
        try:
            res = subprocess.run([SSHD_BIN, "-V"], capture_output=True, text=True, timeout=10)
            sshd_version = (res.stderr or res.stdout).strip()
        except Exception as exc:
            sshd_version = f"error: {exc}"
        return {
            "sshd_version": sshd_version,
            "users": users,
            "sshd_test": sshd_test,
            "sshd_effective": sshd_effective,
            "sshd_config": config_text,
            "logs": {
                "sshd": sshd_filtered[-400:],
                "sshd_raw_lines": len(sshd_raw),
                "cloudflared": tail(os.path.join(C.log_dir(), "cloudflared.log"), 40),
                "pinggy": [mask_secret(ln, C.pinggy_token()) for ln in tail(os.path.join(C.log_dir(), "pinggy.log"), 40)],
                "frp": [mask_secret(ln, C.frp_token()) for ln in tail(os.path.join(C.log_dir(), "frp.log"), 40)],
                "playit": [mask_secret(ln, C.playit_secret()) for ln in tail(os.path.join(C.log_dir(), "playit.log"), 40)],
                "railway": [mask_secret(ln, C.relay_token()) for ln in tail(os.path.join(C.log_dir(), "railway.log"), 40)],
                "gateway": tail(os.path.join(C.log_dir(), "gateway.log"), 80),
            },
            "host_key_fingerprint": self.host_fingerprint,
        }

    # ------------------------------------------------------------------ quota monitor
    def quota_scan_once(self) -> None:
        with self.lock:
            users = dict(self.users)
        usage: dict = {}
        over_list: list[str] = []
        for name, entry in users.items():
            home = C.user_home(name)
            quota_mb = int(entry.get("quota_mb", C.default_quota_mb()))
            quota_bytes = quota_mb * 1024 * 1024
            used = C.directory_usage(home)
            try:
                uid = pwd.getpwnam(name).pw_uid
            except KeyError:
                continue
            cleanup_active = C.cleanup_session_active(uid)
            over = used > quota_bytes
            if over:
                over_list.append(name)
                if not cleanup_active:
                    killed = C.kill_user_processes(uid)
                    if killed:
                        self.record_quota_kill(name, used, quota_bytes, killed)
            usage[name] = {
                "used_bytes": used,
                "quota_mb": quota_mb,
                "quota_bytes": quota_bytes,
                "percent": round(used * 100.0 / quota_bytes, 1) if quota_bytes else 0.0,
                "over_quota": over,
                "cleanup_active": cleanup_active,
                "home": home,
                "updated_at": C.iso_time(),
            }
        self.update_usage(usage, over_list, write=True)

    # ------------------------------------------------------------------ health checks
    def live_health(self) -> dict:
        with self.lock:
            sshd_proc = self.procs.get("sshd")
            cf_proc = self.procs.get("cloudflared")
            sshd_alive = sshd_proc is not None and sshd_proc.poll() is None
            cf_alive = cf_proc is not None and cf_proc.poll() is None
            http_alive = bool(self.http_threads) and all(t.is_alive() for t in self.http_threads)
            last_check = self.health.get("last_check_iso")
            checks = int(self.health.get("checks", 0))
            repairs = int(self.health.get("repairs", 0))
            interval = int(self.health.get("interval_sec", C.health_interval_sec()))
            pg_proc = self.procs.get("pinggy")
            pg_alive = pg_proc is not None and pg_proc.poll() is None
            pg_comp = dict(self.health.get("components", {}).get("pinggy", {}) or {})
            frp_proc = self.procs.get("frp")
            frp_alive = frp_proc is not None and frp_proc.poll() is None
            frp_comp = dict(self.health.get("components", {}).get("frp", {}) or {})
            pl_proc = self.procs.get("playit")
            pl_alive = pl_proc is not None and pl_proc.poll() is None
            pl_comp = dict(self.health.get("components", {}).get("playit", {}) or {})
            rw_proc = self.procs.get("railway")
            rw_alive = rw_proc is not None and rw_proc.poll() is None
            rw_comp = dict(self.health.get("components", {}).get("railway", {}) or {})
        port_open = check_tcp("127.0.0.1", SSH_PORT, 0.5) if sshd_alive else False
        t_ready, conns = tunnel_state(0.5) if cf_alive else (False, None)
        # Child VPS instances have no Cloudflare tunnel: health must not
        # require cloudflared when no TUNNEL_TOKEN is configured.
        ok = bool(sshd_alive and port_open and http_alive
                  and (not self.tunnel_configured or (cf_alive and t_ready)))
        return {
            "ok": ok,
            "sshd": {"alive": sshd_alive, "port_open": port_open},
            "cloudflared": {"alive": cf_alive, "tunnel_ready": t_ready, "connections": conns},
            "pinggy": {"alive": pg_alive, "enabled": C.pinggy_enabled(),
                       "address": pg_comp.get("address"),
                       "provider": pg_comp.get("provider") or "pinggy",
                       "error": pg_comp.get("error")},
            "frp": {"alive": frp_alive, "enabled": C.frp_enabled(),
                    "configured": C.frp_configured(),
                    "address": frp_comp.get("address"),
                    "provider": "frp", "error": frp_comp.get("error")},
            "playit": {"alive": pl_alive, "enabled": C.playit_enabled(),
                       "configured": C.playit_configured(),
                       "address": pl_comp.get("address"),
                       "provider": "playit", "error": pl_comp.get("error")},
            "railway": {"alive": rw_alive, "configured": C.relay_configured(),
                        "ready": bool(rw_comp.get("ready")), "pool": rw_comp.get("pool", 0),
                        "address": rw_comp.get("address"),
                        "provider": "railway", "error": rw_comp.get("error")},
            "http": {"alive": http_alive},
            "interval_sec": interval,
            "checks": checks,
            "repairs": repairs,
            "last_deep_check": last_check,
        }

    def run_deep_health_check(self) -> None:
        interval = C.health_interval_sec()
        with self.lock:
            checks = int(self.health.get("checks", 0)) + 1
            self.health["checks"] = checks
        net = C.refresh_net_cache(timeout=0.8, write=True)
        with self.lock:
            sshd_proc = self.procs.get("sshd")
            cf_proc = self.procs.get("cloudflared")
            sshd_alive = sshd_proc is not None and sshd_proc.poll() is None
            cf_alive = cf_proc is not None and cf_proc.poll() is None
            started_cf = self.started_mono.get("cloudflared", 0.0)
        port_open = check_tcp("127.0.0.1", SSH_PORT, 0.6) if sshd_alive else False
        t_ready, conns = tunnel_state(0.7) if cf_alive else (False, None)
        with self.lock:
            http_alive = bool(self.http_threads) and all(t.is_alive() for t in self.http_threads)
        ok = bool(sshd_alive and port_open and http_alive
                  and (not self.tunnel_configured or (cf_alive and t_ready)))
        now = time.time()
        iso = C.iso_time(now)
        next_iso = C.iso_time(now + interval)
        with self.lock:
            h = self.health
            h["ok"] = ok
            h["last_check"] = now
            h["last_check_iso"] = iso
            h["next_check"] = now + interval
            h["next_check_iso"] = next_iso
            h["interval_sec"] = interval
            h["updated_at_iso"] = iso
            comps = h["components"]
            comps["sshd"].update({
                "alive": sshd_alive,
                "pid": sshd_proc.pid if sshd_alive and sshd_proc else None,
                "port_open": port_open,
            })
            comps["cloudflared"].update({
                "alive": cf_alive,
                "pid": cf_proc.pid if cf_alive and cf_proc else None,
                "tunnel_ready": t_ready,
                "connections": conns,
            })
            ports = []
            for srv in self.http_servers:
                try:
                    ports.append(int(srv.server_address[1]))
                except Exception:
                    pass
            comps["http"].update({"alive": http_alive, "ports": ports})
            self.net = net
            self.write_health_locked()
            repairs = h.get("repairs", 0)
        self.log(f"healthcheck #{checks} ok={ok} sshd={sshd_alive}/{port_open} cloudflared={cf_alive}/{t_ready} http={http_alive} repairs={repairs}")
        if sshd_alive and not port_open:
            self.request_repair("sshd", "deep health check: sshd alive but port 22 is closed")
        if cf_alive and not t_ready and started_cf and (time.time() - started_cf) > 15:
            self.request_repair("cloudflared", "deep health check: tunnel not ready")

    def build_status(self) -> dict:
        resources = C.collect_resources()
        with self.lock:
            users = dict(self.users)
            usage = {k: dict(v) for k, v in self.usage.items()}
            health = copy.deepcopy(self.health)
            net = copy.deepcopy(self.net)
            fp = self.host_fingerprint
            for name in ("sshd", "cloudflared", "tailscale", "pinggy", "frp", "playit", "railway"):
                proc = self.procs.get(name)
                alive = proc is not None and proc.poll() is None
                comp = health.get("components", {}).get(name, {})
                comp["alive"] = alive
                comp["pid"] = proc.pid if alive and proc is not None else None
            http_alive = bool(self.http_threads) and all(t.is_alive() for t in self.http_threads)
            health.setdefault("components", {}).setdefault("http", {})["alive"] = http_alive
        ts_comp = health.get("components", {}).get("tailscale", {}) or {}
        relay = {
            "tailscale": {
                "configured": bool(ts_comp.get("configured", self.tailscale_configured)),
                "alive": bool(ts_comp.get("alive")),
                "bootstrapping": bool(ts_comp.get("bootstrapping")),
                "funnel": bool(ts_comp.get("funnel")),
                "serve": bool(ts_comp.get("serve")),
                "error": ts_comp.get("error"),
                "address": ts_comp.get("address") or C.tailscale_address().get("address"),
                "funnel_port": tailscale_funnel_port(),
                "tailnet_port": 2222,
            },
            "tsnet": C.tsnet_address(),
            "pinggy": {
                "enabled": C.pinggy_enabled(),
                "alive": bool((health.get("components", {}).get("pinggy", {}) or {}).get("alive")),
                "address": (health.get("components", {}).get("pinggy", {}) or {}).get("address"),
                "provider": "pinggy",
                "error": (health.get("components", {}).get("pinggy", {}) or {}).get("error"),
            },
            "frp": {**C.frp_status(),
                    "alive": bool((health.get("components", {}).get("frp", {}) or {}).get("alive")),
                    "error": (health.get("components", {}).get("frp", {}) or {}).get("error")},
            "playit": {**C.playit_status(),
                       "alive": bool((health.get("components", {}).get("playit", {}) or {}).get("alive")),
                       "error": (health.get("components", {}).get("playit", {}) or {}).get("error")},
            "railway": {**C.relay_status(),
                        **{k: (health.get("components", {}).get("railway", {}) or {}).get(k)
                           for k in ("alive", "ready", "pool", "error")}},
            "public_ssh": C.public_ssh_address(),
            "connect": C.connect_info("user"),
        }
        user_stats = []
        for name, entry in users.items():
            quota_mb = int(entry.get("quota_mb", C.default_quota_mb()))
            quota_bytes = quota_mb * 1024 * 1024
            u = usage.get(name, {})
            used = int(u.get("used_bytes", 0))
            percent = round(used * 100.0 / quota_bytes, 1) if quota_bytes else 0.0
            user_stats.append({
                "name": name,
                "home": C.user_home(name),
                "quota_mb": quota_mb,
                "quota_bytes": quota_bytes,
                "used_bytes": used,
                "percent": percent,
                "over_quota": used > quota_bytes,
                "cleanup_active": bool(u.get("cleanup_active")),
                "password_login": bool(entry.get("password_login")),
            })
        health.setdefault("interval_sec", C.health_interval_sec())
        health.setdefault("quota", {"interval_sec": C.quota_interval_sec(), "over_quota": []})
        ident = C.instance_identity()
        pub = relay.get("public_ssh") or {}
        if ident["is_child"] and pub.get("host"):
            ssh_host, ssh_port = pub["host"], int(pub.get("port") or 22)
        else:
            ssh_host, ssh_port = ident["ssh_host"], SSH_PORT
        net = dict(net) if isinstance(net, dict) else {}
        net.update({"ssh_host": ssh_host, "web_host": ident["web_host"],
                    "web_url": ident["web_url"],
                    "is_child": ident["is_child"],
                    "instance_name": ident["name"]})
        return {
            "gateway": {
                "version": C.VERSION,
                "ssh_host": ssh_host,
                "web_host": ident["web_host"],
                "web_url": ident["web_url"],
                "ssh_port": ssh_port,
                "ssh_via": ident["ssh_via"],
                "mode": ident["mode"],
                "kind": ident["kind"],
                "is_child": ident["is_child"],
                "name": ident["name"],
                "brand": ident["brand"],
                "panel_name": ident["panel_name"],
                "plan_name": ident["plan_name"] or resources.get("plan_name"),
                "custom_domain": ident["custom_domain"],
                "generated_at": C.iso_time(),
            },
            "network": net,
            "resources": resources,
            "users": user_stats,
            "relay": relay,
            "health": health,
            "host_key_fingerprint": fp,
            "current_user": None,
        }

    # ------------------------------------------------------------------ HTTP servers
    def start_http_servers(self) -> None:
        ports: list[int] = []
        env_port = os.environ.get("PORT", "").strip()
        for candidate in (int(env_port) if env_port.isdigit() else 0, LOCAL_HTTP_PORT):
            if candidate and candidate not in ports:
                ports.append(candidate)
        bound: list[int] = []
        for port in ports:
            try:
                srv = GatewayHTTPServer(("0.0.0.0", port), GatewayHandler)
                srv.runtime = self
                thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.4},
                                          daemon=True, name=f"http-{port}")
                thread.start()
                self.http_servers.append(srv)
                self.http_threads.append(thread)
                bound.append(port)
            except OSError as exc:
                self.log(f"HTTP bind failed on port {port}: {exc}")
        with self.lock:
            self.health["components"]["http"].update({"alive": bool(bound), "ports": bound})
        self.log(f"HTTP status/login server listening on port(s): {bound}")

    def shutdown(self) -> None:
        self.stop_event.set()
        for srv in list(self.http_servers):
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        with self.lock:
            for name, proc in list(self.procs.items()):
                if proc is not None and proc.poll() is None:
                    try:
                        proc.terminate()
                    except OSError:
                        pass
            deadline = time.time() + 4
            for name, proc in list(self.procs.items()):
                if proc is None:
                    continue
                left = max(0.0, deadline - time.time())
                try:
                    proc.wait(timeout=left)
                except Exception:
                    try:
                        proc.kill()
                    except OSError:
                        pass
            for name in list(self.log_handles):
                self._close_log_handle_locked(name)
        try:
            self.panel.shutdown()
        except Exception:
            pass
        self.log("gateway stopped")


def shutil_which(name: str) -> str | None:
    import shutil
    return shutil.which(name)


# --------------------------------------------------------------------------- HTTP handler
class GatewayHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class GatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SSHGateway/1.0"
    server: GatewayHTTPServer

    def log_message(self, fmt, *args):  # silence default request logging (health checks are frequent)
        return

    def _send(self, code: int, body: bytes, content_type: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def _json(self, code: int, obj) -> None:
        # Friendly, consistent API errors: every error body carries
        # ok:false + a human message; 429s tell clients when to retry.
        extra = None
        if code >= 400 and isinstance(obj, dict):
            obj = dict(obj)
            obj.setdefault("ok", False)
            obj.setdefault("error", "request failed")
            if code == 404:
                obj.setdefault("hint", "check the URL, or open / for the panel")
            elif code == 401:
                obj.setdefault("hint", "log in at /login, then try again")
            elif code == 429:
                obj.setdefault("hint", "wait a minute, then try again")
                obj.setdefault("retry_after_seconds", 60)
                extra = {"Retry-After": "60"}
            elif code >= 500:
                obj.setdefault("hint", "try again; if it keeps failing, check /health")
        self._send(code, json.dumps(obj, indent=2).encode("utf-8"),
                   "application/json; charset=utf-8", extra=extra)

    def _admin_auth(self) -> int | None:
        """None when authorized; otherwise the HTTP status to answer with.

        Authorized by either the GATEWAY_ADMIN_TOKEN header or a logged-in
        panel owner session. Cookie-authenticated mutations also require
        the X-Panel-Request CSRF header (token auth is unchanged).
        Non-owner panel users -> 403. No owner session and
        GATEWAY_ADMIN_TOKEN unset -> 404 (hide the endpoints), bad token -> 403.
        """
        return self._admin_actor()[0]

    def _admin_actor(self) -> tuple[int | None, str | None, bool]:
        """(error_code, owner_username, via_token). error_code None means
        authorized. A valid owner session wins over the token so actions
        reserved for owners (e.g. creating another owner) work from the
        admin UI even when a token is also saved in the browser; a valid
        token still authorizes when there is no owner session."""
        expected = os.environ.get("GATEWAY_ADMIN_TOKEN", "")
        got = self.headers.get("X-Admin-Token", "")
        token_ok = bool(expected and got and hmac.compare_digest(
            got.encode("utf-8"), expected.encode("utf-8")))
        name = self._panel_user()
        if name and self.server.runtime.panel.is_owner(name):
            if getattr(self, "command", "GET") in ("POST", "DELETE", "PUT", "PATCH") \
                    and self.headers.get("X-Panel-Request") != "1":
                # CSRF header missing: token auth (not cookie) may still pass.
                return (None, None, True) if token_ok else (403, None, False)
            return None, name, False
        if token_ok:
            return None, None, True
        if name:
            return 403, None, False
        if not expected:
            return 404, None, False
        return 403, None, False

    def _admin_unauthorized(self, code: int) -> None:
        self._json(code, {"error": "forbidden" if code == 403 else "not found"})

    def _panel_token(self) -> str:
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "gw_panel_session":
                return v
        return ""

    def _panel_user(self) -> str | None:
        return self.server.runtime.panel.user_for_token(self._panel_token())

    def _html(self, page: str) -> None:
        self._send(200, page.encode("utf-8"), "text/html; charset=utf-8",
                   extra={"Content-Security-Policy":
                          "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; img-src data:"})

    def do_GET(self):
        runtime: GatewayRuntime = self.server.runtime
        path = urllib.parse.urlsplit(self.path).path
        try:
            if path == "/health":
                live = runtime.live_health()
                self._json(200 if live.get("ok") else 503, live)
                return
            if path == "/api/status":
                self._json(200, runtime.build_status())
                return
            if path in ("/", "/index.html"):
                page = gwweb.render_html(runtime.build_status())
                self._send(200, page.encode("utf-8"), "text/html; charset=utf-8",
                           extra={"Content-Security-Policy":
                                  "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; img-src data:"})
                return
            if path in ("/login", "/register", "/panel", "/panel/"):
                if path.startswith("/panel"):
                    self._html(gwpanel.render_dashboard())
                else:
                    self._html(gwpanel.render_auth_page(path.strip("/")))
                return
            if path == "/panel/api/monitor":
                name = self._panel_user()
                if not name:
                    self._json(401, {"ok": False, "error": "login required"})
                    return
                self._json(200, runtime.panel.monitor(name))
                return
            if path == "/panel/api/packages":
                name = self._panel_user()
                if not name:
                    self._json(401, {"ok": False, "error": "login required"})
                    return
                code, obj = runtime.panel.packages_overview(name)
                self._json(code, obj)
                return
            if path == "/panel/api/me":
                name = self._panel_user()
                if not name:
                    self._json(401, {"ok": False, "error": "login required"})
                    return
                self._json(200, runtime.panel.list_servers(name))
                return
            m = __import__("re").match(r"^/panel/api/servers/([a-f0-9]+)/(log|files|files/read)$", path)
            if m:
                name = self._panel_user()
                if not name:
                    self._json(401, {"ok": False, "error": "login required"})
                    return
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                if m.group(2) == "log":
                    code, obj = runtime.panel.console_log(name, m.group(1))
                elif m.group(2) == "files":
                    code, obj = runtime.panel.files_list(name, m.group(1), (qs.get("path") or [""])[0])
                else:
                    code, obj = runtime.panel.files_read(name, m.group(1), (qs.get("path") or [""])[0])
                self._json(code, obj)
                return
            if path in ("/admin/panel/users", "/admin/panel/servers",
                        "/admin/panel/vps-orders"):
                code = self._admin_auth()
                if code:
                    self._admin_unauthorized(code)
                    return
                self._json(200, runtime.panel.admin_users() if path.endswith("users")
                           else runtime.panel.admin_servers()
                           if path.endswith("servers")
                           else runtime.panel.admin_vps_orders())
                return
            if path == "/motd":
                text = gwweb.render_motd(runtime.build_status(), color=False, user=None)
                self._send(200, text.encode("utf-8"), "text/plain; charset=utf-8")
                return
            if path in ("/admin", "/admin/"):
                page = gwweb.render_admin(runtime.build_status())
                self._send(200, page.encode("utf-8"), "text/html; charset=utf-8",
                           extra={"Content-Security-Policy":
                                  "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:"})
                return
            if path == "/admin/users":
                code = self._admin_auth()
                if code:
                    self._admin_unauthorized(code)
                    return
                self._json(200, runtime.admin_list_users())
                return
            if path == "/admin/signup-requests":
                code = self._admin_auth()
                if code:
                    self._admin_unauthorized(code)
                    return
                self._json(200, runtime.admin_list_signup_requests())
                return
            if path == "/admin/logs":
                code = self._admin_auth()
                if code:
                    self._admin_unauthorized(code)
                    return
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                file_name = (qs.get("file") or ["gateway.log"])[0]
                raw_n = (qs.get("n") or ["300"])[0]
                status_code, payload = runtime.admin_logs(file_name, raw_n)
                self._json(status_code, payload)
                return
            if path == "/admin/processes":
                code = self._admin_auth()
                if code:
                    self._admin_unauthorized(code)
                    return
                self._json(200, runtime.admin_processes())
                return
            if path == "/admin/diagnostics":
                code = self._admin_auth()
                if code:
                    self._admin_unauthorized(code)
                    return
                self._json(200, runtime.diagnostics())
                return
            if path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
                return
            self._json(404, {"error": "not found"})
        except Exception as exc:
            runtime.log(f"HTTP GET error path={path}: {exc}")
            self._json(500, {"error": "internal error"})

    def _read_payload(self, max_bytes: int) -> dict | None:
        """Read a JSON or form-urlencoded body; sends the error itself, None on failure."""
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        if length <= 0 or length > max_bytes:
            self._json(400, {"ok": False, "error": f"expected a body (<= {max_bytes // 1024} KB)"})
            return None
        try:
            raw = self.rfile.read(length).decode("utf-8")
        except UnicodeDecodeError:
            self._json(400, {"ok": False, "error": "invalid body encoding"})
            return None
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype == "application/x-www-form-urlencoded":
            return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}
        try:
            payload = json.loads(raw)
        except ValueError:
            self._json(400, {"ok": False, "error": "invalid JSON"})
            return None
        if not isinstance(payload, dict):
            self._json(400, {"ok": False, "error": "payload must be a JSON object"})
            return None
        return payload

    def do_POST(self):
        runtime: GatewayRuntime = self.server.runtime
        parsed = urllib.parse.urlsplit(self.path)
        try:
            if parsed.path == "/signup":
                payload = self._read_payload(8192)
                if payload is None:
                    return
                status_code, obj = runtime.signup_request(payload)
                self._json(status_code, obj)
                return
            if parsed.path.startswith("/panel/api/"):
                if self.headers.get("X-Panel-Request") != "1":
                    self._json(403, {"ok": False, "error": "missing panel request header"})
                    return
                payload = self._read_payload(2 * 1024 * 1024)
                if payload is None:
                    return
                ip = self.client_address[0] if self.client_address else ""
                panel = runtime.panel
                if parsed.path in ("/panel/api/register", "/panel/api/login",
                                   "/panel/api/login/2fa"):
                    fn = (panel.register if parsed.path.endswith("register")
                          else panel.login_2fa if parsed.path.endswith("/2fa")
                          else panel.login)
                    code, obj, token = fn(payload, ip=ip)
                    extra = {}
                    if token:
                        extra["Set-Cookie"] = (f"gw_panel_session={token}; Path=/; HttpOnly; "
                                               f"SameSite=Lax; Secure; Max-Age={gwpanel.SESSION_TTL}")
                    self._send(code, json.dumps(obj).encode(), "application/json", extra=extra)
                    return
                if parsed.path == "/panel/api/logout":
                    panel.logout(self._panel_token())
                    self._send(200, b'{"ok": true}', "application/json",
                               extra={"Set-Cookie": "gw_panel_session=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0"})
                    return
                name = self._panel_user()
                if not name:
                    self._json(401, {"ok": False, "error": "login required"})
                    return
                if parsed.path == "/panel/api/packages/action":
                    code, obj = panel.packages_action(name, payload)
                    self._json(code, obj)
                    return
                if parsed.path == "/panel/api/packages/job":
                    code, obj = panel.packages_job(name, payload)
                    self._json(code, obj)
                    return
                if parsed.path == "/panel/api/monitor/kill":
                    code, obj = panel.kill_process(name, payload)
                    self._json(code, obj)
                    return
                if parsed.path == "/panel/api/servers":
                    code, obj = panel.create_server(name, payload)
                    self._json(code, obj)
                    return
                if parsed.path == "/panel/api/vps/buy":
                    code, obj = panel.buy_vps(name, payload)
                    self._json(code, obj)
                    return
                mv = __import__("re").match(
                    r"^/panel/api/vps/([a-f0-9]+)/refresh$", parsed.path)
                if mv:
                    code, obj = panel.refresh_vps_order(name, mv.group(1))
                    self._json(code, obj)
                    return
                if parsed.path in ("/panel/api/2fa/setup", "/panel/api/2fa/enable",
                                   "/panel/api/2fa/disable"):
                    fn = {"setup": panel.twofa_setup, "enable": panel.twofa_enable,
                          "disable": panel.twofa_disable}[parsed.path.rsplit("/", 1)[1]]
                    code, obj = fn(name, payload)
                    extra = {}
                    if parsed.path.endswith("/disable") and obj.get("ok"):
                        # sessions were revoked server-side; drop the cookie too
                        extra["Set-Cookie"] = ("gw_panel_session=; Path=/; HttpOnly; "
                                               "SameSite=Lax; Secure; Max-Age=0")
                    self._send(code, json.dumps(obj).encode(),
                               "application/json", extra=extra)
                    return
                m = __import__("re").match(
                    r"^/panel/api/servers/([a-f0-9]+)/(start|stop|restart|delete|settings|ssh-key|ssh-password|files/write|files/upload|files/delete)$",
                    parsed.path)
                if not m:
                    self._json(404, {"ok": False, "error": "not found"})
                    return
                sid, action = m.group(1), m.group(2)
                if action in ("start", "stop", "restart"):
                    code, obj = panel.power(name, sid, action)
                elif action == "delete":
                    code, obj = panel.delete_server(name, sid)
                elif action == "settings":
                    code, obj = panel.update_settings(name, sid, payload)
                elif action == "ssh-key":
                    code, obj = panel.update_ssh_key(name, sid, payload)
                elif action == "ssh-password":
                    code, obj = panel.update_ssh_password(name, sid, payload)
                elif action == "files/write":
                    code, obj = panel.files_write(name, sid, payload)
                elif action == "files/upload":
                    code, obj = panel.files_write(name, sid, payload, upload=True)
                else:
                    code, obj = panel.files_delete(name, sid, payload)
                self._json(code, obj)
                return
            if parsed.path.startswith("/admin/panel/"):
                code, actor, via_token = self._admin_actor()
                if code:
                    self._admin_unauthorized(code)
                    return
                payload = self._read_payload(65536)
                if payload is None:
                    return
                panel = runtime.panel
                if parsed.path == "/admin/panel/users/create":
                    code, obj = panel.admin_create_user(
                        payload, actor=actor, via_token=via_token)
                elif parsed.path == "/admin/panel/vps/assign":
                    code, obj = panel.admin_assign_vps(payload, actor=actor)
                elif parsed.path == "/admin/panel/users/plan":
                    code, obj = panel.admin_set_plan(payload)
                elif parsed.path == "/admin/panel/users/suspend":
                    code, obj = panel.admin_suspend(payload)
                elif parsed.path == "/admin/panel/users/reset-2fa":
                    code, obj = panel.admin_reset_2fa(payload)
                elif parsed.path == "/admin/panel/users/delete":
                    code, obj = panel.admin_delete_user(payload)
                elif __import__("re").match(
                        r"^/admin/panel/vps/([a-f0-9]+)/(approve|refresh|suspend|resume|delete)$",
                        parsed.path):
                    mv = __import__("re").match(
                        r"^/admin/panel/vps/([a-f0-9]+)/(approve|refresh|suspend|resume|delete)$",
                        parsed.path)
                    code, obj = panel.admin_vps_action(mv.group(1), mv.group(2),
                                                       payload)
                else:
                    m = __import__("re").match(r"^/admin/panel/servers/([a-f0-9]+)/(stop|delete)$", parsed.path)
                    if not m:
                        self._json(404, {"ok": False, "error": "not found"})
                        return
                    if m.group(2) == "stop":
                        code, obj = panel.power("", m.group(1), "stop", admin=True)
                    else:
                        code, obj = panel.delete_server("", m.group(1), admin=True)
                self._json(code, obj)
                return
            if parsed.path not in ("/admin/repair", "/admin/users",
                                   "/admin/signup-requests/approve",
                                   "/admin/signup-requests/reject"):
                self._json(404, {"ok": False, "error": "not found"})
                return
            code = self._admin_auth()
            if code:
                self._admin_unauthorized(code)
                return
            if parsed.path == "/admin/users":
                payload = self._read_payload(65536)
                if payload is None:
                    return
                status_code, obj = runtime.admin_user_upsert(payload)
                self._json(status_code, obj)
                return
            if parsed.path.startswith("/admin/signup-requests/"):
                qs = urllib.parse.parse_qs(parsed.query)
                name = (qs.get("name") or [""])[0]
                if not name:
                    payload = self._read_payload(4096)
                    if payload is None:
                        return
                    name = str(payload.get("name") or payload.get("username") or "")
                status_code, obj = runtime.admin_signup_decide(
                    name, approve=parsed.path.endswith("/approve"))
                self._json(status_code, obj)
                return
            qs = urllib.parse.parse_qs(parsed.query)
            component = (qs.get("component") or [""])[0]
            try:
                length = int(self.headers.get("Content-Length", "0") or "0")
            except ValueError:
                length = 0
            if length > 0 and length <= 4096:
                try:
                    body = json.loads(self.rfile.read(length).decode("utf-8"))
                    if isinstance(body, dict) and body.get("component"):
                        component = str(body["component"])
                except Exception:
                    pass
            ok, message = runtime.admin_repair(component)
            self._json(200 if ok else 409, {"ok": ok, "component": component, "message": message})
            if ok:
                runtime.log(f"admin repair endpoint: {message}")
        except Exception as exc:
            runtime.log(f"HTTP POST error path={parsed.path}: {exc}")
            self._json(500, {"ok": False, "error": "internal error"})

    def do_DELETE(self):
        runtime: GatewayRuntime = self.server.runtime
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != "/admin/users":
            self._json(404, {"ok": False, "error": "not found"})
            return
        code = self._admin_auth()
        if code:
            self._admin_unauthorized(code)
            return
        qs = urllib.parse.parse_qs(parsed.query)
        name = (qs.get("name") or [""])[0]
        status_code, obj = runtime.admin_user_delete(name)
        self._json(status_code, obj)


# --------------------------------------------------------------------------- loops
def quota_loop(runtime: GatewayRuntime) -> None:
    while not runtime.stop_event.is_set():
        try:
            runtime.quota_scan_once()
        except Exception as exc:
            runtime.log(f"quota monitor error: {exc}")
        if runtime.stop_event.wait(C.quota_interval_sec()):
            break


def deep_health_loop(runtime: GatewayRuntime) -> None:
    interval = C.health_interval_sec()
    with runtime.lock:
        runtime.health["next_check"] = time.time() + 8
        runtime.health["next_check_iso"] = C.iso_time(time.time() + 8)
        runtime.write_health_locked()
    if runtime.stop_event.wait(8.0):
        return
    relay_tick = 0
    while not runtime.stop_event.is_set():
        try:
            runtime.run_deep_health_check()
            relay_tick += 1
            if relay_tick % 5 == 1 and not C.instance_identity()["is_child"]:
                threading.Thread(target=runtime.panel.ensure_all_relays,
                                 daemon=True, name="relay-auto").start()
        except Exception as exc:
            runtime.log(f"deep health check error: {exc}")
        nxt = time.time() + interval
        with runtime.lock:
            runtime.health["next_check"] = nxt
            runtime.health["next_check_iso"] = C.iso_time(nxt)
            runtime.write_health_locked()
        if runtime.stop_event.wait(max(0.1, nxt - time.time())):
            break


# --------------------------------------------------------------------------- main
def main() -> int:
    runtime = GatewayRuntime()
    C.ensure_layout()
    try:
        os.chmod(C.log_dir(), 0o700)
    except OSError:
        pass
    runtime.log(f"SSH Gateway v{C.VERSION} starting (data={C.data_dir()}, ssh_host={C.ssh_hostname()})")
    if os.geteuid() != 0:
        runtime.log("WARNING: not running as root; cannot manage sshd users or bind port 22")
    users = C.merged_users_config()
    if not users:
        runtime.log("WARNING: no valid users configured (set GATEWAY_USERS JSON with at least one pubkey)")
    C.write_users_file(users)
    runtime.users = users
    try:
        sync_linux_users(users, runtime)
    except Exception as exc:
        runtime.log(f"user sync error: {exc}")
    try:
        runtime.host_fingerprint = ensure_host_keys(runtime)
        runtime.health["host_key_fingerprint"] = runtime.host_fingerprint
    except Exception as exc:
        runtime.log(f"host key error: {exc}")
    try:
        runtime.ssh_config_path = write_sshd_config(users)
    except Exception as exc:
        runtime.log(f"sshd config error: {exc}")
    try:
        runtime.net = C.refresh_net_cache(timeout=0.8, write=True)
    except Exception as exc:
        runtime.log(f"network info error: {exc}")
    runtime.start_http_servers()
    runtime.panel.start_watchdog()
    runtime.ensure_component("sshd", initial=True)
    if runtime.tunnel_configured:
        runtime.ensure_component("cloudflared", initial=True)
    else:
        runtime.log("TUNNEL_TOKEN not set; cloudflared will not start")
    if runtime.tailscale_configured:
        runtime.health["components"]["tailscale"]["configured"] = True
        runtime.log("Tailscale auth key set (TS_AUTH_KEY/TAILSCALE_AUTHKEY); starting tailscaled (Funnel :443 + tailnet :2222)")
        runtime.ensure_component("tailscale", initial=True)
    else:
        runtime.log("no Tailscale auth key (TS_AUTH_KEY/TAILSCALE_AUTHKEY); tailscaled off, cloudflared fallback only")
    if C.frp_configured():
        _fc = C.frp_config()
        runtime.log(f"FRP stable relay enabled: {_fc['public_host']}:{_fc['remote_port']} fixed Termius address")
        runtime.ensure_component("frp", initial=True)
    elif C.frp_config()["any_set"]:
        runtime.log("FRP relay env set but incomplete/invalid: " + "; ".join(C.frp_config()["errors"] or ["missing FRP_SERVER_ADDR/FRP_TOKEN/FRP_REMOTE_PORT"]))
    if C.relay_configured():
        runtime.log("Railway relay enabled")
        runtime.ensure_component("railway", initial=True)
    else:
        C.clear_public_ssh("railway")
        if C.relay_config()["any_set"]:
            runtime.log("Railway relay env invalid: " + "; ".join(C.relay_config()["errors"]))
    if C.playit_configured():
        _pa = C.playit_address()
        runtime.log(f"playit static relay enabled: {_pa['host']}:{_pa['port']}")
        runtime.ensure_component("playit", initial=True)
    elif C.playit_config()["errors"]:
        runtime.log("playit env invalid: " + "; ".join(C.playit_config()["errors"]))
    if C.pinggy_enabled():
        runtime.log("Pinggy public TCP relay enabled (Termius host:port); "
                    + ("token form" if C.pinggy_token() else "free form, address can change"))
        runtime.ensure_component("pinggy", initial=True)
    else:
        C.clear_public_ssh("pinggy")
        runtime.log("PINGGY_ENABLED=0; public TCP relay off")
    try:
        runtime.quota_scan_once()
    except Exception as exc:
        runtime.log(f"initial quota scan error: {exc}")

    def _on_signal(signum, _frame):
        runtime.log(f"received signal {signum}; stopping")
        runtime.stop_event.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _on_signal)
        except (ValueError, OSError):
            pass

    quota_thread = threading.Thread(target=quota_loop, args=(runtime,), daemon=True, name="quota-monitor")
    health_thread = threading.Thread(target=deep_health_loop, args=(runtime,), daemon=True, name="deep-health")
    quota_thread.start()
    health_thread.start()
    runtime.log(f"watchdog active: deep health check every {C.health_interval_sec()}s, quota monitor every {C.quota_interval_sec():g}s, crash supervisor 1s")
    try:
        while not runtime.stop_event.wait(1.0):
            try:
                runtime.supervise_children()
            except Exception as exc:
                runtime.log(f"supervisor error: {exc}")
    finally:
        runtime.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
