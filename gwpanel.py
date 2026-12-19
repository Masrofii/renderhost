#!/usr/bin/env python3
"""Sellable VPS + bot-hosting panel on top of the SSH gateway.

Honest capacity: everything runs inside the single gateway container on its
persistent disk. A "server" is either an isolated SSH account (ssh-vps) or a
supervised bot process in its own workspace (bot) -- not a separate VM.
Panel data (accounts, servers, hashed sessions) lives in
config_dir()/panel.json, mode 0600. Passwords are pbkdf2_hmac hashes with a
per-user salt; session tokens are stored only as SHA-256 hashes.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import os
import pwd
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time

import gwcommon as C

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX
    resource = None

PLANS = {
    "free":    {"label": "Free",    "price_usd": 0, "servers": 1,  "quota_mb": 128},
    "starter": {"label": "Starter", "price_usd": 1, "servers": 3,  "quota_mb": 512},
    "premium": {"label": "Premium", "price_usd": 3, "servers": 5,  "quota_mb": 1024},
    "plus":    {"label": "Plus",    "price_usd": 5, "servers": 10, "quota_mb": 2048},
}
TEMPLATES = {
    "python": {"label": "Python bot / API", "command": "python3 main.py",
               "files": {"main.py": "import os, time\nprint('bot online', flush=True)\n"
                                    "print('token set:', bool(os.environ.get('BOT_TOKEN')), flush=True)\n"
                                    "while True:\n    time.sleep(60)\n",
                         "README.md": "# Python server\nPut your code in main.py, set BOT_TOKEN in env vars, press Start.\n"}},
    "node":   {"label": "Node.js / Discord.js", "command": "node index.js",
               "files": {"index.js": "console.log('bot online');\n"
                                     "console.log('token set:', Boolean(process.env.BOT_TOKEN));\n"
                                     "setInterval(() => {}, 60000);\n",
                         "package.json": '{\n  "name": "bot",\n  "private": true,\n  "main": "index.js"\n}\n',
                         "README.md": "# Node server\nPut your code in index.js, set BOT_TOKEN in env vars, press Start.\n"}},
    "bash":   {"label": "Bash script", "command": "bash main.sh",
               "files": {"main.sh": "#!/bin/bash\necho \"server online\"\nwhile true; do sleep 60; done\n",
                         "README.md": "# Bash server\nEdit main.sh, press Start.\n"}},
    "static": {"label": "Static site", "command": "python3 -m http.server 8000 --bind 127.0.0.1",
               "files": {"index.html": "<!doctype html><title>My site</title><h1>Hello from my server</h1>\n",
                         "README.md": "# Static site\nEdit index.html. Served on 127.0.0.1:8000 inside the gateway.\n"}},
}
SESSION_TTL = 7 * 86400
MAX_FILE_BYTES = 1024 * 1024
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
SERVER_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
PBKDF2_ROUNDS = 200_000


def panel_path() -> str:
    return os.path.join(C.config_dir(), "panel.json")


def panel_root() -> str:
    return os.path.join(C.data_dir(), "panel")


def payment_info() -> str:
    return os.environ.get("PANEL_PAYMENT_INFO", "").strip()


def _esc(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
    return base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_b64, digest_b64 = str(stored).split("$", 1)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
    except Exception:
        return False
    got = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
    return hmac.compare_digest(got, expected)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def effective_plan(user: dict, now: float | None = None) -> str:
    plan = str(user.get("plan") or "free")
    if plan not in PLANS or plan == "free":
        return "free"
    expires = user.get("plan_expires")
    if expires and float(expires) < (now or time.time()):
        return "free"
    return plan


class Panel:
    """Panel state + bot process manager. ssh_upsert/ssh_delete are the
    gateway runtime's admin_user_upsert/admin_user_delete callables."""

    def __init__(self, ssh_upsert=None, ssh_delete=None, logger=None):
        self.lock = threading.RLock()
        self.ssh_upsert = ssh_upsert
        self.ssh_delete = ssh_delete
        self.logger = logger or (lambda msg: None)
        self.procs: dict[str, subprocess.Popen] = {}
        self.log_handles: dict[str, object] = {}
        self.restart_state: dict[str, dict] = {}
        self.auth_attempts: dict[str, list[float]] = {}
        self._watchdog_stop = threading.Event()
        self._watchdog_thread = None

    # -------------------------------------------------------------- storage
    def _load(self) -> dict:
        raw = C.read_json(panel_path(), {})
        if not isinstance(raw, dict):
            raw = {}
        return {"users": raw.get("users") or {}, "servers": raw.get("servers") or {},
                "sessions": raw.get("sessions") or {}}

    def _save(self, data: dict) -> None:
        os.makedirs(C.config_dir(), exist_ok=True)
        C.atomic_write_json(panel_path(), data, mode=0o600)

    # -------------------------------------------------------------- auth
    def _rate_limited(self, key: str) -> bool:
        now = time.time()
        attempts = [t for t in self.auth_attempts.get(key, []) if now - t < 300]
        self.auth_attempts[key] = attempts
        return len(attempts) >= 10

    def _note_attempt(self, key: str) -> None:
        self.auth_attempts.setdefault(key, []).append(time.time())

    def register(self, payload: dict, ip: str = "") -> tuple[int, dict, str | None]:
        name = str(payload.get("username") or payload.get("name") or "").strip().lower()
        password = str(payload.get("password") or "")
        if not C.valid_username(name):
            return 400, {"ok": False, "error": "invalid username (lowercase a-z0-9_- , no reserved names)"}, None
        if len(password) < 8 or len(password) > 128:
            return 400, {"ok": False, "error": "password must be 8-128 characters"}, None
        if self._rate_limited(f"reg:{ip}"):
            return 429, {"ok": False, "error": "too many attempts, try again later"}, None
        with self.lock:
            data = self._load()
            if name in data["users"]:
                return 409, {"ok": False, "error": "username already taken"}, None
            if len(data["users"]) >= 500:
                return 429, {"ok": False, "error": "panel is full"}, None
            data["users"][name] = {"pw": hash_password(password), "plan": "free",
                                   "plan_expires": None, "suspended": False,
                                   "created_at": C.iso_time()}
            token = self._new_session_locked(data, name)
            self._save(data)
        self._note_attempt(f"reg:{ip}")
        self.logger(f"PANEL register user={name}")
        return 201, {"ok": True, "user": name}, token

    def _new_session_locked(self, data: dict, name: str) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        data["sessions"] = {h: s for h, s in data["sessions"].items()
                            if float(s.get("expires", 0)) > now}
        data["sessions"][_token_hash(token)] = {"user": name, "expires": now + SESSION_TTL}
        return token

    def login(self, payload: dict, ip: str = "") -> tuple[int, dict, str | None]:
        name = str(payload.get("username") or payload.get("name") or "").strip().lower()
        password = str(payload.get("password") or "")
        key = f"login:{ip}:{name}"
        if self._rate_limited(key):
            return 429, {"ok": False, "error": "too many attempts, try again later"}, None
        with self.lock:
            data = self._load()
            user = data["users"].get(name)
            if not user or not verify_password(password, user.get("pw", "")):
                self._note_attempt(key)
                return 401, {"ok": False, "error": "wrong username or password"}, None
            if user.get("suspended"):
                return 403, {"ok": False, "error": "account suspended, contact the admin"}, None
            token = self._new_session_locked(data, name)
            self._save(data)
        return 200, {"ok": True, "user": name}, token

    def logout(self, token: str) -> None:
        if not token:
            return
        with self.lock:
            data = self._load()
            if data["sessions"].pop(_token_hash(token), None) is not None:
                self._save(data)

    def user_for_token(self, token: str) -> str | None:
        if not token:
            return None
        with self.lock:
            data = self._load()
            session = data["sessions"].get(_token_hash(token))
            if not session or float(session.get("expires", 0)) < time.time():
                return None
            name = session.get("user")
            user = data["users"].get(name)
            if not user or user.get("suspended"):
                return None
            return name

    # -------------------------------------------------------------- helpers
    def _user_servers(self, data: dict, name: str) -> list[dict]:
        return [s for s in data["servers"].values() if s.get("owner") == name]

    def workspace(self, server: dict) -> str:
        return os.path.join(panel_root(), server["owner"], server["id"])

    def usage_bytes(self, name: str, data: dict | None = None) -> int:
        data = data or self._load()
        total = 0
        for server in self._user_servers(data, name):
            if server.get("type") == "bot":
                total += C.directory_usage(self.workspace(server))
        return total

    def public_user(self, name: str, data: dict | None = None) -> dict:
        data = data or self._load()
        user = data["users"].get(name, {})
        plan = effective_plan(user)
        return {"username": name, "plan": plan, "plan_label": PLANS[plan]["label"],
                "stored_plan": user.get("plan", "free"),
                "plan_expires": user.get("plan_expires"),
                "suspended": bool(user.get("suspended")),
                "limits": PLANS[plan],
                "servers_used": len(self._user_servers(data, name)),
                "usage_bytes": self.usage_bytes(name, data),
                "quota_bytes": PLANS[plan]["quota_mb"] * 1024 * 1024,
                "payment_info": payment_info(),
                "plans": PLANS}

    def public_server(self, server: dict) -> dict:
        proc = self.procs.get(server["id"])
        running = bool(proc and proc.poll() is None)
        out = {k: server.get(k) for k in
               ("id", "owner", "name", "type", "template", "command", "desired",
                "created_at", "quota_mb")}
        out["status"] = "running" if running else "stopped"
        if server.get("type") == "ssh-vps":
            out["status"] = "active"
        out["pid"] = proc.pid if running else None
        out["env_keys"] = sorted((server.get("env") or {}).keys())
        out["env_masked"] = {k: "••••••••" for k in out["env_keys"]}
        if server.get("type") == "bot":
            out["usage_bytes"] = C.directory_usage(self.workspace(server))
        if server.get("type") == "ssh-vps":
            ts = C.tsnet_address()
            node = ts.get("address") or "ssh-commandor.<your-tailnet>.ts.net"
            port = ts.get("port") or 2222
            out["connect"] = {
                "tailscale": f"ssh -p {port} {server['owner']}@{node}",
                "cloudflared": ('ssh -o ProxyCommand="cloudflared access ssh --hostname %h" '
                                f"{server['owner']}@{C.ssh_hostname()}"),
            }
        return out

    def list_servers(self, name: str) -> dict:
        with self.lock:
            data = self._load()
            servers = [self.public_server(s) for s in self._user_servers(data, name)]
        servers.sort(key=lambda s: s.get("created_at") or "")
        return {"ok": True, "user": self.public_user(name), "servers": servers}

    def _owned_server(self, data: dict, name: str, server_id: str) -> dict | None:
        server = data["servers"].get(str(server_id or ""))
        if not server or server.get("owner") != name:
            return None
        return server

    # -------------------------------------------------------------- servers
    def create_server(self, name: str, payload: dict) -> tuple[int, dict]:
        stype = str(payload.get("type") or "bot").strip().lower()
        template = str(payload.get("template") or "python").strip().lower()
        sname = str(payload.get("name") or "").strip().lower()
        if stype not in ("bot", "ssh-vps"):
            return 400, {"ok": False, "error": "type must be bot or ssh-vps"}
        if not SERVER_NAME_RE.match(sname):
            return 400, {"ok": False, "error": "invalid server name (a-z0-9_-)"}
        if stype == "bot" and template not in TEMPLATES:
            return 400, {"ok": False, "error": "unknown template"}
        with self.lock:
            data = self._load()
            user = data["users"].get(name)
            if not user:
                return 404, {"ok": False, "error": "user not found"}
            if user.get("suspended"):
                return 403, {"ok": False, "error": "account suspended"}
            plan = PLANS[effective_plan(user)]
            mine = self._user_servers(data, name)
            if len(mine) >= plan["servers"]:
                return 409, {"ok": False, "error":
                             f"plan limit reached ({plan['servers']} server(s)) — upgrade to add more"}
            if any(s.get("name") == sname for s in mine):
                return 409, {"ok": False, "error": "you already have a server with that name"}
            if self.usage_bytes(name, data) >= plan["quota_mb"] * 1024 * 1024:
                return 409, {"ok": False, "error": "storage quota full"}
            server = {"id": secrets.token_hex(6), "owner": name, "name": sname,
                      "type": stype, "template": template if stype == "bot" else None,
                      "command": TEMPLATES[template]["command"] if stype == "bot" else "",
                      "env": {}, "desired": "stopped", "created_at": C.iso_time(),
                      "quota_mb": plan["quota_mb"]}
            if stype == "ssh-vps":
                if any(s.get("type") == "ssh-vps" for s in mine):
                    return 409, {"ok": False, "error": "you already have an SSH VPS server"}
                code, obj = self._provision_ssh_locked(name, payload, plan["quota_mb"], data)
                if code != 200:
                    return code, obj
                server["desired"] = "running"
            else:
                ws = self.workspace(server)
                os.makedirs(ws, exist_ok=True)
                for fname, content in TEMPLATES[template]["files"].items():
                    fpath = os.path.join(ws, fname)
                    if not os.path.exists(fpath):
                        with open(fpath, "w", encoding="utf-8") as fh:
                            fh.write(content)
            data["servers"][server["id"]] = server
            self._save(data)
        self.logger(f"PANEL create server user={name} type={stype} name={sname}")
        return 201, {"ok": True, "server": self.public_server(server)}

    def _provision_ssh_locked(self, name: str, payload: dict, quota_mb: int,
                              data: dict) -> tuple[int, dict]:
        raw_key = payload.get("pubkey") or payload.get("pubkeys") or ""
        if isinstance(raw_key, str) and len(raw_key) > 4096:
            return 400, {"ok": False, "error": "public key too long"}
        keys = C.normalize_pubkeys(raw_key)
        if not keys or len(keys) > 3:
            return 400, {"ok": False, "error": "a valid SSH public key is required (max 3)"}
        key_ids = {C._pubkey_id(k) for k in keys}
        for other, entry in C.merged_users_config().items():
            if other != name and key_ids & {C._pubkey_id(k) for k in entry.get("pubkeys", [])}:
                return 409, {"ok": False, "error": "that SSH key is already used by another account"}
        if name in C.env_user_names():
            return 409, {"ok": False, "error": "SSH account is env-managed; ask the admin"}
        if self.ssh_upsert is None:
            return 503, {"ok": False, "error": "SSH provisioning unavailable"}
        code, obj = self.ssh_upsert({"name": name, "pubkeys": keys, "quota_mb": quota_mb})
        if code != 200 or not obj.get("ok"):
            return code, {"ok": False, "error": obj.get("error", "SSH provisioning failed")}
        return 200, {"ok": True}

    def update_ssh_key(self, name: str, server_id: str, payload: dict) -> tuple[int, dict]:
        with self.lock:
            data = self._load()
            server = self._owned_server(data, name, server_id)
            if not server or server.get("type") != "ssh-vps":
                return 404, {"ok": False, "error": "server not found"}
            plan = PLANS[effective_plan(data["users"][name])]
            code, obj = self._provision_ssh_locked(name, payload, plan["quota_mb"], data)
            if code != 200:
                return code, obj
            server["quota_mb"] = plan["quota_mb"]
            self._save(data)
            return 200, {"ok": True, "server": self.public_server(server)}

    def delete_server(self, name: str, server_id: str, admin: bool = False) -> tuple[int, dict]:
        with self.lock:
            data = self._load()
            server = data["servers"].get(str(server_id or ""))
            if not server or (not admin and server.get("owner") != name):
                return 404, {"ok": False, "error": "server not found"}
            owner = server["owner"]
            if server.get("type") == "ssh-vps":
                if self.ssh_delete is not None and owner not in C.env_user_names():
                    code, obj = self.ssh_delete(owner)
                    if code != 200 and "not found" not in str(obj.get("error", "")):
                        return code, {"ok": False, "error": obj.get("error", "SSH delete failed")}
                note = "SSH account removed; home data folder kept"
            else:
                self._stop_locked(server, save=False)
                ws = self.workspace(server)
                if os.path.isdir(ws):
                    shutil.rmtree(ws, ignore_errors=True)
                note = "server and its workspace files deleted"
            data["servers"].pop(server["id"], None)
            self._save(data)
        self.logger(f"PANEL delete server owner={owner} id={server_id} admin={admin}")
        return 200, {"ok": True, "note": note}

    # -------------------------------------------------------------- processes
    def _log_path(self, server: dict) -> str:
        return os.path.join(panel_root(), server["owner"], server["id"] + ".log")

    def _preexec(self, server: dict):
        quota = int(server.get("quota_mb") or 128) * 1024 * 1024
        uid = gid = None
        # Drop to the isolated Linux user when one exists and we are root;
        # otherwise the bot runs as the container user (documented in README).
        if os.geteuid() == 0:
            try:
                pw = pwd.getpwnam(server["owner"])
                if pw.pw_uid != 0:
                    uid, gid = pw.pw_uid, pw.pw_gid
            except KeyError:
                pass

        def setup():
            os.setsid()
            if resource is not None:
                for res, limit in ((resource.RLIMIT_FSIZE, quota),
                                   (resource.RLIMIT_NOFILE, 256),
                                   (resource.RLIMIT_CPU, 86400)):
                    try:
                        resource.setrlimit(res, (limit, limit))
                    except (ValueError, OSError):
                        pass
            if uid is not None:
                os.setgid(gid)
                os.setuid(uid)
        return setup

    def _start_locked(self, server: dict) -> tuple[int, dict]:
        if server.get("type") != "bot":
            return 400, {"ok": False, "error": "only bot servers can be started"}
        proc = self.procs.get(server["id"])
        if proc and proc.poll() is None:
            return 200, {"ok": True, "server": self.public_server(server)}
        try:
            argv = shlex.split(str(server.get("command") or ""))
        except ValueError:
            return 400, {"ok": False, "error": "invalid startup command"}
        if not argv or len(argv) > 32:
            return 400, {"ok": False, "error": "invalid startup command"}
        exe = argv[0]
        if "/" not in exe and shutil.which(exe) is None:
            return 400, {"ok": False, "error":
                         f"'{exe}' is not installed in this container image"}
        ws = self.workspace(server)
        os.makedirs(ws, exist_ok=True)
        if os.geteuid() == 0:
            try:
                pw = pwd.getpwnam(server["owner"])
                if pw.pw_uid != 0:
                    for root, dirs, files in os.walk(ws):
                        os.chown(root, pw.pw_uid, pw.pw_gid)
                        for f in files:
                            os.chown(os.path.join(root, f), pw.pw_uid, pw.pw_gid)
            except (KeyError, OSError):
                pass
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
               "HOME": ws, "LANG": "C.UTF-8", "PYTHONUNBUFFERED": "1"}
        env.update({k: str(v) for k, v in (server.get("env") or {}).items()})
        os.makedirs(os.path.dirname(self._log_path(server)), exist_ok=True)
        handle = open(self._log_path(server), "ab", buffering=0)
        try:
            proc = subprocess.Popen(argv, cwd=ws, env=env, stdout=handle,
                                    stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                    preexec_fn=self._preexec(server))
        except OSError as exc:
            handle.close()
            return 400, {"ok": False, "error": f"could not start: {exc}"}
        self.procs[server["id"]] = proc
        self.log_handles[server["id"]] = handle
        self.restart_state[server["id"]] = {"restarts": 0, "next": 0, "started": time.time()}
        server["desired"] = "running"
        self.logger(f"PANEL start server owner={server['owner']} name={server['name']} pid={proc.pid}")
        return 200, {"ok": True, "server": self.public_server(server)}

    def _stop_locked(self, server: dict, save: bool = True) -> None:
        proc = self.procs.pop(server["id"], None)
        server["desired"] = "stopped"
        if proc and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.terminate()
                except OSError:
                    pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    proc.kill()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
        handle = self.log_handles.pop(server["id"], None)
        if handle:
            try:
                handle.close()
            except OSError:
                pass
        if save:
            data = self._load()
            if server["id"] in data["servers"]:
                data["servers"][server["id"]]["desired"] = "stopped"
                self._save(data)

    def power(self, name: str, server_id: str, action: str,
              admin: bool = False) -> tuple[int, dict]:
        with self.lock:
            data = self._load()
            server = data["servers"].get(str(server_id or ""))
            if not server or (not admin and server.get("owner") != name):
                return 404, {"ok": False, "error": "server not found"}
            owner = server["owner"]
            user = data["users"].get(owner, {})
            if action in ("start", "restart"):
                if user.get("suspended"):
                    return 403, {"ok": False, "error": "account suspended"}
                plan = PLANS[effective_plan(user)]
                running = sum(1 for s in self._user_servers(data, owner)
                              if s["id"] != server["id"]
                              and self.procs.get(s["id"])
                              and self.procs[s["id"]].poll() is None)
                if running >= plan["servers"]:
                    return 409, {"ok": False, "error":
                                 "plan server limit reached — upgrade or stop another server"}
                if self.usage_bytes(owner, data) > plan["quota_mb"] * 1024 * 1024:
                    return 409, {"ok": False, "error": "storage quota exceeded — delete files or upgrade"}
            if action == "stop":
                self._stop_locked(server, save=False)
                data["servers"][server["id"]] = server
                self._save(data)
                return 200, {"ok": True, "server": self.public_server(server)}
            if action == "restart":
                self._stop_locked(server, save=False)
            code, obj = self._start_locked(server)
            if code == 200:
                data["servers"][server["id"]] = server
                self._save(data)
            return code, obj

    def update_settings(self, name: str, server_id: str, payload: dict) -> tuple[int, dict]:
        with self.lock:
            data = self._load()
            server = self._owned_server(data, name, server_id)
            if not server or server.get("type") != "bot":
                return 404, {"ok": False, "error": "server not found"}
            if "command" in payload:
                command = str(payload.get("command") or "").strip()
                if not command or len(command) > 500 or "\n" in command:
                    return 400, {"ok": False, "error": "invalid startup command"}
                try:
                    if not shlex.split(command):
                        raise ValueError
                except ValueError:
                    return 400, {"ok": False, "error": "invalid startup command"}
                server["command"] = command
            if "env" in payload:
                env_in = payload.get("env")
                if not isinstance(env_in, dict) or len(env_in) > 50:
                    return 400, {"ok": False, "error": "env must be an object (max 50 vars)"}
                env = dict(server.get("env") or {})
                for k, v in env_in.items():
                    if not ENV_KEY_RE.match(str(k)):
                        return 400, {"ok": False, "error": f"invalid env var name: {k}"}
                    if v is None or str(v) == "":
                        env.pop(str(k), None)
                    elif len(str(v)) > 4096:
                        return 400, {"ok": False, "error": f"env var {k} too long"}
                    else:
                        env[str(k)] = str(v)
                server["env"] = env
            self._save(data)
            return 200, {"ok": True, "server": self.public_server(server)}

    def console_log(self, name: str, server_id: str, lines: int = 200) -> tuple[int, dict]:
        with self.lock:
            data = self._load()
            server = self._owned_server(data, name, server_id)
            if not server:
                return 404, {"ok": False, "error": "server not found"}
            path = self._log_path(server)
            text = ""
            if os.path.isfile(path):
                with open(path, "rb") as fh:
                    fh.seek(0, os.SEEK_END)
                    size = fh.tell()
                    fh.seek(max(0, size - 65536))
                    text = fh.read().decode("utf-8", errors="replace")
            tail = text.splitlines()[-max(1, min(int(lines or 200), 1000)):]
            return 200, {"ok": True, "lines": tail,
                         "status": self.public_server(server)["status"]}

    # -------------------------------------------------------------- watchdog
    def watchdog_once(self) -> None:
        with self.lock:
            data = self._load()
            for server in list(data["servers"].values()):
                if server.get("type") != "bot" or server.get("desired") != "running":
                    continue
                proc = self.procs.get(server["id"])
                if proc and proc.poll() is None:
                    state = self.restart_state.get(server["id"], {})
                    if state.get("restarts") and time.time() - state.get("started", 0) > 60:
                        state["restarts"] = 0
                    continue
                user = data["users"].get(server["owner"], {})
                if user.get("suspended"):
                    continue
                state = self.restart_state.setdefault(
                    server["id"], {"restarts": 0, "next": 0, "started": 0})
                if state["restarts"] >= 5 or time.time() < state.get("next", 0):
                    continue
                state["restarts"] += 1
                state["next"] = time.time() + min(30, 2 ** state["restarts"])
                handle = self.log_handles.pop(server["id"], None)
                if handle:
                    try:
                        handle.close()
                    except OSError:
                        pass
                code, _obj = self._start_locked(server)
                if code == 200:
                    # keep the backoff counter across the restart
                    self.restart_state[server["id"]]["restarts"] = state["restarts"]
                    self.restart_state[server["id"]]["next"] = state["next"]
                    self.logger(f"PANEL watchdog restarted {server['owner']}/{server['name']} "
                                f"(#{state['restarts']})")

    def start_watchdog(self) -> None:
        if self._watchdog_thread and self._watchdog_thread.is_alive():
            return
        def loop():
            while not self._watchdog_stop.wait(2.0):
                try:
                    self.watchdog_once()
                except Exception as exc:  # never kill the gateway
                    self.logger(f"PANEL watchdog error: {exc}")
        self._watchdog_thread = threading.Thread(target=loop, daemon=True,
                                                 name="panel-watchdog")
        self._watchdog_thread.start()

    def shutdown(self) -> None:
        self._watchdog_stop.set()
        with self.lock:
            data = self._load()
            for server in list(data["servers"].values()):
                if server["id"] in self.procs:
                    desired = server.get("desired")
                    self._stop_locked(server, save=False)
                    server["desired"] = desired  # restore on next boot
            self._save(data)

    # -------------------------------------------------------------- files
    def _safe_path(self, server: dict, rel: str) -> str | None:
        ws = os.path.realpath(self.workspace(server))
        rel = str(rel or "").strip().lstrip("/")
        if not rel or len(rel) > 300 or "\x00" in rel:
            return None
        target = os.path.realpath(os.path.join(ws, rel))
        if target != ws and os.path.commonpath([ws, target]) != ws:
            return None
        return target

    def files_list(self, name: str, server_id: str, rel: str = "") -> tuple[int, dict]:
        with self.lock:
            data = self._load()
            server = self._owned_server(data, name, server_id)
            if not server or server.get("type") != "bot":
                return 404, {"ok": False, "error": "server not found"}
            ws = os.path.realpath(self.workspace(server))
            target = ws if not str(rel or "").strip("/") else self._safe_path(server, rel)
            if target is None or not os.path.isdir(target):
                return 404, {"ok": False, "error": "folder not found"}
            entries = []
            for entry in sorted(os.scandir(target), key=lambda e: e.name)[:500]:
                try:
                    st = entry.stat(follow_symlinks=False)
                    entries.append({"name": entry.name,
                                    "path": os.path.relpath(entry.path, ws),
                                    "dir": entry.is_dir(follow_symlinks=False),
                                    "size": st.st_size})
                except OSError:
                    continue
            return 200, {"ok": True, "path": os.path.relpath(target, ws), "entries": entries}

    def files_read(self, name: str, server_id: str, rel: str) -> tuple[int, dict]:
        with self.lock:
            data = self._load()
            server = self._owned_server(data, name, server_id)
            if not server or server.get("type") != "bot":
                return 404, {"ok": False, "error": "server not found"}
            target = self._safe_path(server, rel)
            if target is None or not os.path.isfile(target):
                return 404, {"ok": False, "error": "file not found"}
            if os.path.getsize(target) > MAX_FILE_BYTES:
                return 413, {"ok": False, "error": "file too large to edit (max 1 MB)"}
            with open(target, "rb") as fh:
                raw = fh.read()
            try:
                content = raw.decode("utf-8")
            except UnicodeDecodeError:
                return 400, {"ok": False, "error": "binary file, cannot edit as text"}
            return 200, {"ok": True, "path": rel, "content": content}

    def files_write(self, name: str, server_id: str, payload: dict,
                    upload: bool = False) -> tuple[int, dict]:
        rel = str(payload.get("path") or "")
        if upload and payload.get("content_b64") is not None:
            try:
                raw = base64.b64decode(str(payload["content_b64"]), validate=True)
            except Exception:
                return 400, {"ok": False, "error": "invalid base64 content"}
        else:
            raw = str(payload.get("content") or "").encode()
        if len(raw) > MAX_FILE_BYTES:
            return 413, {"ok": False, "error": "file too large (max 1 MB)"}
        with self.lock:
            data = self._load()
            server = self._owned_server(data, name, server_id)
            if not server or server.get("type") != "bot":
                return 404, {"ok": False, "error": "server not found"}
            target = self._safe_path(server, rel)
            if target is None or target == os.path.realpath(self.workspace(server)):
                return 400, {"ok": False, "error": "invalid path"}
            plan = PLANS[effective_plan(data["users"][name])]
            existing = os.path.getsize(target) if os.path.isfile(target) else 0
            if self.usage_bytes(name, data) - existing + len(raw) > plan["quota_mb"] * 1024 * 1024:
                return 409, {"ok": False, "error": "storage quota exceeded"}
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as fh:
                fh.write(raw)
            return 200, {"ok": True, "path": rel, "size": len(raw)}

    def files_delete(self, name: str, server_id: str, payload: dict) -> tuple[int, dict]:
        with self.lock:
            data = self._load()
            server = self._owned_server(data, name, server_id)
            if not server or server.get("type") != "bot":
                return 404, {"ok": False, "error": "server not found"}
            target = self._safe_path(server, str(payload.get("path") or ""))
            if target is None or target == os.path.realpath(self.workspace(server)):
                return 400, {"ok": False, "error": "invalid path"}
            if os.path.isdir(target) and not os.path.islink(target):
                shutil.rmtree(target, ignore_errors=True)
            elif os.path.lexists(target):
                os.remove(target)
            else:
                return 404, {"ok": False, "error": "file not found"}
            return 200, {"ok": True}

    # -------------------------------------------------------------- admin
    def admin_users(self) -> dict:
        with self.lock:
            data = self._load()
            users = []
            for name in sorted(data["users"]):
                pub = self.public_user(name, data)
                pub["created_at"] = data["users"][name].get("created_at")
                users.append(pub)
            return {"ok": True, "users": users, "plans": PLANS}

    def admin_servers(self) -> dict:
        with self.lock:
            data = self._load()
            return {"ok": True, "servers": [self.public_server(s)
                                           for s in data["servers"].values()]}

    def admin_set_plan(self, payload: dict) -> tuple[int, dict]:
        name = str(payload.get("username") or payload.get("name") or "").strip().lower()
        plan = str(payload.get("plan") or "").strip().lower()
        if plan not in PLANS:
            return 400, {"ok": False, "error": "unknown plan"}
        with self.lock:
            data = self._load()
            user = data["users"].get(name)
            if not user:
                return 404, {"ok": False, "error": "user not found"}
            user["plan"] = plan
            if plan == "free":
                user["plan_expires"] = None
            elif payload.get("expires") is not None:
                try:
                    user["plan_expires"] = float(payload["expires"])
                except (TypeError, ValueError):
                    return 400, {"ok": False, "error": "expires must be a unix timestamp"}
            else:
                try:
                    days = float(payload.get("days") or 30)
                except (TypeError, ValueError):
                    return 400, {"ok": False, "error": "days must be a number"}
                user["plan_expires"] = time.time() + max(1.0, days) * 86400
            self._save(data)
            # keep the SSH quota in step with the new plan
            if self.ssh_upsert is not None and name in C.read_users_file():
                self.ssh_upsert({"name": name, "quota_mb": PLANS[plan]["quota_mb"]})
        self.logger(f"PANEL admin set plan user={name} plan={plan}")
        return 200, {"ok": True, "user": self.public_user(name)}

    def admin_suspend(self, payload: dict) -> tuple[int, dict]:
        name = str(payload.get("username") or payload.get("name") or "").strip().lower()
        suspended = bool(payload.get("suspended", True))
        with self.lock:
            data = self._load()
            user = data["users"].get(name)
            if not user:
                return 404, {"ok": False, "error": "user not found"}
            user["suspended"] = suspended
            if suspended:
                data["sessions"] = {h: s for h, s in data["sessions"].items()
                                    if s.get("user") != name}
                for server in self._user_servers(data, name):
                    if server.get("type") == "bot" and server["id"] in self.procs:
                        self._stop_locked(server, save=False)
            self._save(data)
        self.logger(f"PANEL admin suspend user={name} suspended={suspended}")
        return 200, {"ok": True, "user": self.public_user(name)}


# --------------------------------------------------------------------------- HTML
PANEL_CSS = """
:root{--bg:#070b14;--panel:#0e1626;--panel2:#121d33;--line:#1e2d4a;--txt:#e6edf7;
--muted:#8aa0c2;--accent:#38bdf8;--accent2:#a78bfa;--ok:#34d399;--warn:#fbbf24;--bad:#f87171}
*{box-sizing:border-box}body{margin:0;font-family:'Segoe UI',Tahoma,system-ui,sans-serif;color:var(--txt);
background:radial-gradient(1100px 600px at 85% -10%,rgba(56,189,248,.16),transparent 60%),var(--bg);
min-height:100vh;padding:28px 18px 44px}
.wrap{max-width:1080px;margin:0 auto}h1{font-size:30px;margin:0 0 8px}h2{font-size:18px;margin:0 0 10px}
.sub{color:var(--muted);line-height:1.7;font-size:14px}.card{background:var(--panel);border:1px solid var(--line);
border-radius:16px;padding:18px 20px;margin-top:16px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px}
.price{font-size:30px;font-weight:800}.btn{display:inline-block;background:var(--panel2);color:var(--txt);
border:1px solid var(--line);border-radius:10px;padding:9px 15px;cursor:pointer;font-size:14px;text-decoration:none}
.btn.pr{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#06101f;font-weight:700;border:0}
.btn.danger{border-color:rgba(248,113,113,.5);color:#fecaca}.inp{width:100%;background:#060a12;color:var(--txt);
border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin-top:6px;font-size:14px}
textarea.inp{min-height:90px;font-family:Consolas,monospace}label{font-size:12px;color:var(--muted);
text-transform:uppercase;letter-spacing:.8px;display:block;margin-top:12px}
.msg{margin-top:12px;font-size:14px}.msg.ok{color:var(--ok)}.msg.err{color:var(--bad)}
.tag{display:inline-block;padding:3px 9px;border-radius:99px;border:1px solid var(--line);font-size:12px}
.tag.ok{color:#bbf7d0}.tag.bad{color:#fecaca}pre{background:#060a12;border:1px solid var(--line);
border-radius:11px;padding:12px;overflow:auto;font-size:12.5px;color:#a5f3fc;max-height:320px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;justify-content:space-between}
.mono{font-family:Consolas,monospace}a{color:var(--accent)}
"""


def _page(title: str, body: str) -> str:
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{_esc(title)}</title><style>{PANEL_CSS}</style></head><body>"
            f"<div class=\"wrap\">{body}</div></body></html>")


def render_landing_section() -> str:
    cards = []
    for key, plan in PLANS.items():
        price = "Free" if plan["price_usd"] == 0 else f"${plan['price_usd']}<span class='sub'>/30 days</span>"
        cards.append(
            f"<div class='card' style='margin-top:0'><h2>{_esc(plan['label'])}</h2>"
            f"<div class='price' style='font-size:28px;font-weight:800'>{price}</div><div class='sub'>{plan['servers']} server(s) · "
            f"{plan['quota_mb']} MB storage<br>SSH VPS + bot servers<br>Console, files, env vars, auto-restart</div>"
            f"<div style='margin-top:12px'><a class='btn pr' href='/register'>Choose {_esc(plan['label'])}</a></div></div>")
    pay = payment_info()
    pay_html = (f"<div class='sub' style='margin-top:12px'>Paid plans: {_esc(pay)} "
                "— activated manually by the admin after payment.</div>") if pay else \
        "<div class='sub' style='margin-top:12px'>Paid plans are activated manually by the admin after payment.</div>"
    templates = " · ".join(_esc(t["label"]) for t in TEMPLATES.values())
    return f"""
<section class="card" style="margin-bottom:16px">
  <h1>Your SSH VPS + bot servers, one panel</h1>
  <div class="sub">Create an account, choose a plan, launch an isolated SSH VPS or a 24/7 bot
  server (Discord / Telegram / Python / Node / Bash / static), then control it from the panel:
  start, stop, live console, file manager and env vars. Honest small plans on one node —
  no fake terabytes.</div>
  <div class="row" style="justify-content:flex-start;margin-top:14px">
    <a class="btn pr" href="/register">Create free account</a>
    <a class="btn" href="/login">Login</a>
    <a class="btn" href="/panel">Open panel</a>
  </div>
  <div class="sub" style="margin-top:12px">Templates: {templates}</div>
</section>
<section style="margin-bottom:16px"><h2>Plans</h2><div class="grid">{''.join(cards)}</div>{pay_html}</section>
"""


def render_auth_page(mode: str) -> str:
    is_login = mode == "login"
    title = "Login" if is_login else "Create account"
    endpoint = "/panel/api/login" if is_login else "/panel/api/register"
    other = ("New here? <a href='/register'>Create a free account</a>" if is_login
             else "Already have an account? <a href='/login'>Login</a>")
    body = f"""
<div class="card" style="max-width:440px;margin:40px auto">
  <h1>{title}</h1>
  <div class="sub">SSH VPS + bot hosting panel</div>
  <form id="authForm">
    <label>Username</label>
    <input class="inp" id="username" pattern="[a-z_][a-z0-9_-]{{0,31}}" required autocomplete="username">
    <label>Password</label>
    <input class="inp" id="password" type="password" required minlength="8"
           autocomplete="{'current-password' if is_login else 'new-password'}">
    <div style="margin-top:16px"><button class="btn pr" type="submit" style="width:100%">{title}</button></div>
    <div id="msg" class="msg"></div>
  </form>
  <div class="sub" style="margin-top:14px">{other} · <a href="/">Home</a></div>
</div>
<script>
document.getElementById('authForm').addEventListener('submit',function(e){{
  e.preventDefault();
  var msg=document.getElementById('msg');
  fetch('{endpoint}',{{method:'POST',headers:{{'Content-Type':'application/json','X-Panel-Request':'1'}},
    body:JSON.stringify({{username:document.getElementById('username').value.trim().toLowerCase(),
                          password:document.getElementById('password').value}})}})
  .then(function(r){{return r.json().catch(function(){{return{{}};}}).then(function(j){{return{{s:r.status,j:j}};}});}})
  .then(function(x){{ if(x.j.ok) location.href='/panel';
    else {{msg.className='msg err';msg.textContent='✗ '+(x.j.error||('HTTP '+x.s));}} }})
  .catch(function(){{msg.className='msg err';msg.textContent='✗ network error';}});
}});
</script>"""
    return _page(title + " · Panel", body)


DASHBOARD_JS = r"""
"use strict";
function $(id){return document.getElementById(id);}
function esc(s){var d=document.createElement("span");d.textContent=(s==null?"":String(s));return d.innerHTML;}
function fmtBytes(n){n=+n||0;var u=["B","KB","MB","GB"];var i=0;while(n>=1024&&i<3){n/=1024;i++;}return n.toFixed(1)+" "+u[i];}
var ME=null,SERVERS=[],CURRENT=null;
function api(path,method,body){
  var o={method:method||"GET",headers:{"Content-Type":"application/json","X-Panel-Request":"1"}};
  if(body!==undefined)o.body=JSON.stringify(body);
  return fetch(path,o).then(function(r){return r.json().catch(function(){return{};})
    .then(function(j){return{s:r.status,j:j};});});
}
function msg(t,ok){var m=$("msg");m.textContent=t||"";m.className="msg "+(ok?"ok":"err");}
function refresh(){
  return api("/panel/api/me").then(function(x){
    if(x.s===401){location.href="/login";return;}
    ME=x.j.user;SERVERS=x.j.servers||[];
    $("who").textContent=ME.username+" · "+ME.plan_label+" plan";
    $("usage").textContent="Servers "+ME.servers_used+"/"+ME.limits.servers+
      " · storage "+fmtBytes(ME.usage_bytes)+" / "+ME.limits.quota_mb+" MB"+
      (ME.plan_expires?" · plan expires "+new Date(ME.plan_expires*1000).toLocaleDateString():"");
    $("payInfo").textContent=ME.payment_info?("Upgrade: "+ME.payment_info+" — admin activates manually after payment.")
      :"Paid plans are activated manually by the admin after payment.";
    renderServers();
  });
}
function renderServers(){
  var html="";
  SERVERS.forEach(function(s){
    var tag=s.status==="running"||s.status==="active"?"tag ok":"tag";
    html+="<div class='card'><div class='row'><strong>"+esc(s.name)+"</strong><span class='"+tag+"'>"+esc(s.status)+"</span></div>"+
      "<div class='sub'>"+esc(s.type)+(s.template?" · "+esc(s.template):"")+
      (s.pid?" · pid "+s.pid:"")+(s.usage_bytes!=null?" · "+fmtBytes(s.usage_bytes):"")+"</div>";
    if(s.type==="bot"){
      html+="<div class='row' style='justify-content:flex-start;margin-top:10px'>"+
        "<button class='btn pr' onclick=\"power('"+s.id+"','start')\">Start</button>"+
        "<button class='btn' onclick=\"power('"+s.id+"','stop')\">Stop</button>"+
        "<button class='btn' onclick=\"power('"+s.id+"','restart')\">Restart</button>"+
        "<button class='btn' onclick=\"openServer('"+s.id+"')\">Console & files</button>"+
        "<button class='btn danger' onclick=\"delServer('"+s.id+"')\">Delete</button></div>"+
        "<label>Startup command</label><input class='inp mono' id='cmd-"+s.id+"' value=\""+esc(s.command)+"\">"+
        "<label>Env vars (KEY=value per line; existing: "+esc((s.env_keys||[]).join(", ")||"none")+" — values hidden, empty value deletes)</label>"+
        "<textarea class='inp mono' id='env-"+s.id+"' placeholder='BOT_TOKEN=...'></textarea>"+
        "<div style='margin-top:8px'><button class='btn' onclick=\"saveSettings('"+s.id+"')\">Save command & env</button></div>";
    }else{
      html+="<pre>"+esc(s.connect.tailscale)+"\n"+esc(s.connect.cloudflared)+"</pre>"+
        "<label>Replace SSH public key</label><textarea class='inp mono' id='key-"+s.id+"' placeholder='ssh-ed25519 AAAA...'></textarea>"+
        "<div class='row' style='justify-content:flex-start;margin-top:8px'>"+
        "<button class='btn' onclick=\"saveKey('"+s.id+"')\">Update key</button>"+
        "<button class='btn danger' onclick=\"delServer('"+s.id+"')\">Remove SSH VPS</button></div>"+
        "<div class='sub'>Removing deletes the SSH account; your home data folder is kept.</div>";
    }
    html+="</div>";
  });
  $("servers").innerHTML=html||"<div class='card sub'>No servers yet — create your first one above.</div>";
}
function power(id,action){api("/panel/api/servers/"+id+"/"+action,"POST",{}).then(function(x){
  msg(x.j.ok?action+" ok":(x.j.error||"failed"),x.j.ok);refresh();if(CURRENT===id)loadLog();});}
function delServer(id){if(!confirm("Delete this server? Bot workspace files are deleted."))return;
  api("/panel/api/servers/"+id+"/delete","POST",{}).then(function(x){
    msg(x.j.ok?(x.j.note||"deleted"):(x.j.error||"failed"),x.j.ok);refresh();});}
function saveSettings(id){
  var env={};$("env-"+id).value.split("\n").forEach(function(line){
    var i=line.indexOf("=");if(i>0)env[line.slice(0,i).trim()]=line.slice(i+1).trim();});
  api("/panel/api/servers/"+id+"/settings","POST",
      {command:$("cmd-"+id).value.trim(),env:env}).then(function(x){
    msg(x.j.ok?"saved — restart to apply":(x.j.error||"failed"),x.j.ok);refresh();});}
function saveKey(id){api("/panel/api/servers/"+id+"/ssh-key","POST",
  {pubkey:$("key-"+id).value.trim()}).then(function(x){
    msg(x.j.ok?"SSH key updated":(x.j.error||"failed"),x.j.ok);refresh();});}
function openServer(id){CURRENT=id;$("consoleCard").style.display="block";loadLog();loadFiles("");}
function loadLog(){if(!CURRENT)return;api("/panel/api/servers/"+CURRENT+"/log").then(function(x){
  $("console").textContent=(x.j.lines||[]).join("\n")||"(no output yet)";});}
function loadFiles(path){if(!CURRENT)return;
  api("/panel/api/servers/"+CURRENT+"/files?path="+encodeURIComponent(path||"")).then(function(x){
    if(!x.j.ok){msg(x.j.error||"files failed");return;}
    var html="<div class='sub'>/"+esc(x.j.path==="."?"":x.j.path)+"</div>";
    (x.j.entries||[]).forEach(function(e){
      html+="<div class='row'><span class='mono'>"+(e.dir?"📁 ":"")+esc(e.name)+
        " <span class='sub'>"+(e.dir?"":fmtBytes(e.size))+"</span></span><span>"+
        (e.dir?"<button class='btn' onclick=\"loadFiles('"+esc(e.path)+"')\">Open</button>"
              :"<button class='btn' onclick=\"readFile('"+esc(e.path)+"')\">Edit</button>")+
        " <button class='btn danger' onclick=\"delFile('"+esc(e.path)+"')\">Delete</button></span></div>";});
    $("files").innerHTML=html;});}
function readFile(path){api("/panel/api/servers/"+CURRENT+"/files/read?path="+encodeURIComponent(path))
  .then(function(x){if(!x.j.ok){msg(x.j.error||"read failed");return;}
    $("filePath").value=path;$("fileContent").value=x.j.content;});}
function writeFile(){api("/panel/api/servers/"+CURRENT+"/files/write","POST",
  {path:$("filePath").value.trim(),content:$("fileContent").value}).then(function(x){
    msg(x.j.ok?"file saved":(x.j.error||"failed"),x.j.ok);loadFiles("");refresh();});}
function uploadFile(input){var f=input.files[0];if(!f)return;
  if(f.size>1048576){msg("file too large (max 1 MB)");return;}
  var reader=new FileReader();
  reader.onload=function(){var b64=String(reader.result).split(",")[1];
    api("/panel/api/servers/"+CURRENT+"/files/upload","POST",
        {path:f.name,content_b64:b64}).then(function(x){
      msg(x.j.ok?"uploaded":(x.j.error||"failed"),x.j.ok);loadFiles("");refresh();});};
  reader.readAsDataURL(f);}
function delFile(path){if(!confirm("Delete "+path+"?"))return;
  api("/panel/api/servers/"+CURRENT+"/files/delete","POST",{path:path}).then(function(x){
    msg(x.j.ok?"deleted":(x.j.error||"failed"),x.j.ok);loadFiles("");});}
document.addEventListener("DOMContentLoaded",function(){
  refresh();
  $("createForm").addEventListener("submit",function(e){e.preventDefault();
    var body={name:$("cName").value.trim().toLowerCase(),type:$("cType").value,
              template:$("cTemplate").value,pubkey:$("cKey").value.trim()};
    api("/panel/api/servers","POST",body).then(function(x){
      msg(x.j.ok?"server created":(x.j.error||"failed"),x.j.ok);refresh();});});
  $("cType").addEventListener("change",function(){
    $("keyWrap").style.display=$("cType").value==="ssh-vps"?"block":"none";
    $("tplWrap").style.display=$("cType").value==="bot"?"block":"none";});
  $("logout").addEventListener("click",function(){
    api("/panel/api/logout","POST",{}).then(function(){location.href="/";});});
  setInterval(function(){refresh();if(CURRENT)loadLog();},10000);
});
"""


def render_dashboard() -> str:
    plan_rows = "".join(
        f"<div class='sub'><strong style='color:var(--txt)'>{_esc(p['label'])}</strong> — "
        f"{'Free' if p['price_usd'] == 0 else '$' + str(p['price_usd']) + '/30 days'} · "
        f"{p['servers']} server(s) · {p['quota_mb']} MB</div>" for p in PLANS.values())
    body = f"""
<div class="row"><div><h1>Panel</h1><div class="sub" id="who">loading…</div>
<div class="sub" id="usage"></div></div>
<div class="row"><a class="btn" href="/">Home</a><button class="btn" id="logout">Logout</button></div></div>
<div id="msg" class="msg"></div>
<div class="card"><h2>Create server</h2>
<form id="createForm">
  <label>Server name</label><input class="inp" id="cName" pattern="[a-z0-9][a-z0-9_-]{{0,31}}" required placeholder="my-bot">
  <label>Type</label>
  <select class="inp" id="cType"><option value="bot">Bot server</option>
  <option value="ssh-vps">SSH VPS</option></select>
  <div id="tplWrap"><label>Template</label><select class="inp" id="cTemplate">
  {''.join(f'<option value="{k}">{_esc(v["label"])}</option>' for k, v in TEMPLATES.items())}
  </select></div>
  <div id="keyWrap" style="display:none"><label>SSH public key</label>
  <textarea class="inp mono" id="cKey" placeholder="ssh-ed25519 AAAA... you@host"></textarea></div>
  <div style="margin-top:14px"><button class="btn pr" type="submit">Create server</button></div>
</form></div>
<div class="card"><h2>Plans & upgrade</h2>{plan_rows}<div class="sub" id="payInfo" style="margin-top:8px"></div></div>
<h2 style="margin-top:20px">My servers</h2>
<div id="servers"></div>
<div class="card" id="consoleCard" style="display:none"><h2>Console</h2>
<pre id="console">(select a bot server)</pre>
<button class="btn" onclick="loadLog()">Refresh log</button>
<h2 style="margin-top:18px">Files</h2><div id="files"></div>
<label>File path</label><input class="inp mono" id="filePath" placeholder="main.py">
<label>Content</label><textarea class="inp mono" id="fileContent" style="min-height:180px"></textarea>
<div class="row" style="justify-content:flex-start;margin-top:10px">
<button class="btn pr" onclick="writeFile()">Save file</button>
<label class="btn" style="margin:0;text-transform:none;letter-spacing:0">Upload ≤1MB
<input type="file" style="display:none" onchange="uploadFile(this)"></label></div></div>
<script>{DASHBOARD_JS}</script>"""
    return _page("Panel · SSH VPS + bots", body)
