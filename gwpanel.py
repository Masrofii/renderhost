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
import io
import os
import pwd
import re
import secrets
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

import gwcommon as C
import gwmonitor as M
import gwrender as R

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
# Owner: unlimited for practical purposes (still bounded by the disk itself).
OWNER_PLAN = {"label": "Owner", "price_usd": 0, "servers": 999, "quota_mb": 4096}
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
TWOFA_PENDING_TTL = 300          # 5 minutes to enter the authenticator code
TWOFA_MAX_ATTEMPTS = 5           # wrong codes before the pending token dies
TWOFA_RECOVERY_CODES = 8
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


def registration_enabled() -> bool:
    """PANEL_REGISTRATION=off locks panel signup (dedicated-VPS child
    instances: only the SSH user + locked owner exist there)."""
    return os.environ.get("PANEL_REGISTRATION", "on").strip().lower() not in (
        "off", "0", "false", "no")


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


# ---------------------------------------------------------- TOTP 2FA (RFC 6238)
def panel_name() -> str:
    return os.environ.get("PANEL_NAME", "").strip() or "SSH Gateway Panel"


def _b32_decode(secret: str) -> bytes:
    s = re.sub(r"[^A-Z2-7]", "", str(secret or "").upper())
    return base64.b32decode(s + "=" * (-len(s) % 8))


def totp_secret() -> str:
    """Fresh 160-bit secret, base32 without padding (authenticator-friendly)."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def hotp_code(secret: str, counter: int, digits: int = 6) -> str:
    digest = hmac.new(_b32_decode(secret), struct.pack(">Q", counter),
                      hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def totp_code(secret: str, at: float | None = None, digits: int = 6) -> str:
    return hotp_code(secret, int((time.time() if at is None else at) // 30), digits)


def verify_totp(secret: str, code: str, at: float | None = None,
                last_counter: int | None = None) -> int | None:
    """Return the matched counter (window +-1 step) or None. A counter at or
    below last_counter is a replay and is rejected."""
    given = re.sub(r"\s+", "", str(code or ""))
    if not re.fullmatch(r"\d{6}", given) or not secret:
        return None
    counter = int((time.time() if at is None else at) // 30)
    matched = None
    for cand in (counter - 1, counter, counter + 1):
        if cand < 0:
            continue
        if hmac.compare_digest(hotp_code(secret, cand), given):
            matched = cand
    if matched is None or (last_counter is not None and matched <= last_counter):
        return None
    return matched


def otpauth_uri(username: str, secret: str) -> str:
    issuer = panel_name()
    label = urllib.parse.quote(f"{issuer}:{username}", safe="")
    query = urllib.parse.urlencode(
        {"secret": secret, "issuer": issuer, "algorithm": "SHA1",
         "digits": 6, "period": 30})
    return f"otpauth://totp/{label}?{query}"


def qr_data_uri(text: str) -> str | None:
    """Locally rendered QR (SVG data URI) or None if qrcode isn't installed.
    The secret never leaves this machine: no external QR service."""
    try:
        import qrcode
        import qrcode.image.svg
    except ImportError:
        return None
    try:
        img = qrcode.make(text, image_factory=qrcode.image.svg.SvgPathImage)
        buf = io.BytesIO()
        img.save(buf)
        return ("data:image/svg+xml;base64,"
                + base64.b64encode(buf.getvalue()).decode())
    except Exception:
        return None


_RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _recovery_normalize(code: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", str(code or "").upper())


def _recovery_hash(code: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.sha256(salt + _recovery_normalize(code).encode()).digest()
    return base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def _recovery_matches(code: str, stored: str) -> bool:
    try:
        salt = base64.b64decode(str(stored).split("$", 1)[0])
    except Exception:
        return False
    return hmac.compare_digest(_recovery_hash(code, salt), str(stored))


def _new_recovery_codes() -> tuple[list[str], list[str]]:
    plain, hashed = [], []
    for _ in range(TWOFA_RECOVERY_CODES):
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(12))
        code = "-".join((raw[:4], raw[4:8], raw[8:]))
        plain.append(code)
        hashed.append(_recovery_hash(code))
    return plain, hashed


def effective_plan(user: dict, now: float | None = None) -> str:
    plan = str(user.get("plan") or "free")
    if plan not in PLANS or plan == "free":
        return "free"
    expires = user.get("plan_expires")
    if expires and float(expires) < (now or time.time()):
        return "free"
    return plan


def owner_usernames_env() -> set[str] | None:
    """PANEL_OWNER_USERNAMES (comma-separated, case-insensitive), or None
    when unset/empty. When set, env wins over the stored bootstrap role:
    listed users are owners, unlisted users are not (revocation path)."""
    raw = os.environ.get("PANEL_OWNER_USERNAMES", "")
    names = {n.strip().lower() for n in raw.split(",") if n.strip()}
    return names or None


def is_owner_name(name: str, user: dict | None = None) -> bool:
    env = owner_usernames_env()
    if env is not None:
        return str(name or "").strip().lower() in env
    return bool(user) and user.get("role") == "owner"


class Panel:
    """Panel state + bot process manager. ssh_upsert/ssh_delete are the
    gateway runtime's admin_user_upsert/admin_user_delete callables."""

    def __init__(self, ssh_upsert=None, ssh_delete=None, logger=None,
                 render_client=None, child_transport=None):
        self.lock = threading.RLock()
        self.ssh_upsert = ssh_upsert
        self.ssh_delete = ssh_delete
        # Injectable for tests (fake transport); default builds from env.
        self.render_client = render_client
        self.child_transport = child_transport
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
                "sessions": raw.get("sessions") or {},
                "pending_2fa": raw.get("pending_2fa") or {},
                "vps_orders": raw.get("vps_orders") or {}}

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
        if not registration_enabled():
            return 403, {"ok": False,
                         "error": "registration is disabled on this panel"}, None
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
            # Owner bootstrap: env-listed users are owners; with no env set,
            # the very first registered user becomes owner (persisted role).
            # Set PANEL_OWNER_USERNAMES to lock ownership to named accounts.
            env_owners = owner_usernames_env()
            bootstrap = env_owners is None and not data["users"]
            role = "owner" if (bootstrap or (env_owners and name in env_owners)) else "user"
            data["users"][name] = {"pw": hash_password(password), "plan": "free",
                                   "plan_expires": None, "suspended": False,
                                   "role": role,
                                   "created_at": C.iso_time()}
            token = self._new_session_locked(data, name)
            self._save(data)
        self._note_attempt(f"reg:{ip}")
        self.logger(f"PANEL register user={name} role={role}")
        return 201, {"ok": True, "user": name, "role": role,
                     "is_owner": role == "owner"}, token

    def _new_session_locked(self, data: dict, name: str) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        data["sessions"] = {h: s for h, s in data["sessions"].items()
                            if float(s.get("expires", 0)) > now}
        data["sessions"][_token_hash(token)] = {"user": name, "expires": now + SESSION_TTL}
        return token

    # -------------------------------------------------------------- 2FA
    @staticmethod
    def _twofa(user: dict) -> dict:
        tf = user.get("twofa")
        return tf if isinstance(tf, dict) else {}

    def _clear_twofa_locked(self, data: dict, name: str) -> None:
        user = data["users"].get(name)
        if user is not None:
            user.pop("twofa", None)
        data["pending_2fa"] = {h: p for h, p in data["pending_2fa"].items()
                               if p.get("user") != name}

    def _verify_second_factor_locked(self, user: dict, code: str) -> bool:
        """TOTP (with replay protection) or a one-time recovery code.
        Mutates last_counter / consumes the recovery code on success;
        caller saves."""
        tf = self._twofa(user)
        if not tf.get("enabled"):
            return False
        counter = verify_totp(tf.get("secret", ""), code,
                              last_counter=tf.get("last_counter"))
        if counter is not None:
            tf["last_counter"] = counter
            return True
        recovery = tf.get("recovery") or []
        for idx, stored in enumerate(recovery):
            if _recovery_matches(code, stored):
                del recovery[idx]
                tf["recovery"] = recovery
                return True
        return False

    def twofa_setup(self, name: str, payload: dict) -> tuple[int, dict]:
        with self.lock:
            data = self._load()
            user = data["users"].get(name)
            if not user:
                return 404, {"ok": False, "error": "user not found"}
            tf = self._twofa(user)
            if tf.get("enabled"):
                # Replacing a live 2FA needs password + current code, so a
                # hijacked session alone cannot swap the authenticator.
                if not verify_password(str(payload.get("password") or ""),
                                       user.get("pw", "")):
                    return 401, {"ok": False, "error": "password required to replace 2FA"}
                if not self._verify_second_factor_locked(
                        user, str(payload.get("code") or "")):
                    return 401, {"ok": False, "error": "valid 2FA code required to replace 2FA"}
            secret = totp_secret()
            tf = dict(tf)
            tf["pending_secret"] = secret
            user["twofa"] = tf
            self._save(data)
        uri = otpauth_uri(name, secret)
        self.logger(f"PANEL 2fa setup started user={name}")
        return 200, {"ok": True, "secret": secret, "otpauth_uri": uri,
                     "qr_data_uri": qr_data_uri(uri),
                     "issuer": panel_name(), "account": name}

    def twofa_enable(self, name: str, payload: dict) -> tuple[int, dict]:
        code = str(payload.get("code") or "")
        with self.lock:
            data = self._load()
            user = data["users"].get(name)
            if not user:
                return 404, {"ok": False, "error": "user not found"}
            tf = self._twofa(user)
            pending = tf.get("pending_secret") or ""
            if not pending:
                return 400, {"ok": False, "error": "start 2FA setup first"}
            counter = verify_totp(pending, code)
            if counter is None:
                return 401, {"ok": False, "error": "wrong authenticator code"}
            plain, hashed = _new_recovery_codes()
            user["twofa"] = {"enabled": True, "secret": pending,
                             "last_counter": counter, "recovery": hashed,
                             "enabled_at": C.iso_time()}
            self._save(data)
        self.logger(f"PANEL 2fa enabled user={name}")
        return 200, {"ok": True, "twofa_enabled": True,
                     "recovery_codes": plain}

    def twofa_disable(self, name: str, payload: dict) -> tuple[int, dict]:
        with self.lock:
            data = self._load()
            user = data["users"].get(name)
            if not user:
                return 404, {"ok": False, "error": "user not found"}
            if not self._twofa(user).get("enabled"):
                return 400, {"ok": False, "error": "2FA is not enabled"}
            if not verify_password(str(payload.get("password") or ""),
                                   user.get("pw", "")):
                return 401, {"ok": False, "error": "wrong password"}
            if not self._verify_second_factor_locked(
                    user, str(payload.get("code") or "")):
                return 401, {"ok": False, "error": "wrong authenticator or recovery code"}
            self._clear_twofa_locked(data, name)
            # Invalidate every session: log in again with password only.
            data["sessions"] = {h: s for h, s in data["sessions"].items()
                                if s.get("user") != name}
            self._save(data)
        self.logger(f"PANEL 2fa disabled user={name}")
        return 200, {"ok": True, "twofa_enabled": False}

    def login_2fa(self, payload: dict, ip: str = "") -> tuple[int, dict, str | None]:
        pending_token = str(payload.get("pending_token") or "")
        code = str(payload.get("code") or "")
        if not pending_token:
            return 401, {"ok": False, "error": "login session expired, start again"}, None
        with self.lock:
            data = self._load()
            now = time.time()
            data["pending_2fa"] = {h: p for h, p in data["pending_2fa"].items()
                                   if float(p.get("expires", 0)) > now}
            entry = data["pending_2fa"].get(_token_hash(pending_token))
            if not entry:
                self._save(data)
                return 401, {"ok": False, "error": "login session expired, start again"}, None
            name = entry.get("user")
            user = data["users"].get(name)
            if not user or user.get("suspended") \
                    or not self._twofa(user).get("enabled"):
                data["pending_2fa"].pop(_token_hash(pending_token), None)
                self._save(data)
                return 401, {"ok": False, "error": "login session expired, start again"}, None
            if not self._verify_second_factor_locked(user, code):
                entry["attempts"] = int(entry.get("attempts", 0)) + 1
                if entry["attempts"] >= TWOFA_MAX_ATTEMPTS:
                    data["pending_2fa"].pop(_token_hash(pending_token), None)
                    self._save(data)
                    return 429, {"ok": False,
                                 "error": "too many wrong codes, start login again"}, None
                self._save(data)
                return 401, {"ok": False, "error": "wrong authenticator or recovery code"}, None
            data["pending_2fa"].pop(_token_hash(pending_token), None)
            token = self._new_session_locked(data, name)
            self._save(data)
        return 200, {"ok": True, "user": name}, token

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
            if self._twofa(user).get("enabled"):
                # Password ok, but no session yet: short-lived pending token
                # (stored hashed) for the authenticator step.
                pending_token = secrets.token_urlsafe(32)
                now = time.time()
                data["pending_2fa"] = {
                    h: p for h, p in data["pending_2fa"].items()
                    if float(p.get("expires", 0)) > now and p.get("user") != name}
                data["pending_2fa"][_token_hash(pending_token)] = {
                    "user": name, "expires": now + TWOFA_PENDING_TTL,
                    "attempts": 0}
                self._save(data)
                return 200, {"ok": False, "need_2fa": True,
                             "pending_token": pending_token}, None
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

    def is_owner(self, name: str, data: dict | None = None) -> bool:
        if not name:
            return False
        env = owner_usernames_env()
        if env is not None:
            return name.strip().lower() in env
        data = data or self._load()
        return is_owner_name(name, data["users"].get(name))

    def limits_for(self, name: str, user: dict) -> dict:
        """Effective limits dict: Owner plan for owners, else stored plan."""
        if is_owner_name(name, user):
            return dict(OWNER_PLAN)
        return PLANS[effective_plan(user)]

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
        owner = is_owner_name(name, user)
        plan = "owner" if owner else effective_plan(user)
        limits = dict(OWNER_PLAN) if owner else PLANS[plan]
        return {"username": name, "plan": plan, "plan_label": limits["label"],
                "stored_plan": user.get("plan", "free"),
                "plan_expires": None if owner else user.get("plan_expires"),
                "role": "owner" if owner else "user",
                "is_owner": owner,
                "suspended": bool(user.get("suspended")),
                "created_by": user.get("created_by"),
                "twofa_enabled": bool(self._twofa(user).get("enabled")),
                "limits": limits,
                "servers_used": len(self._user_servers(data, name)),
                "usage_bytes": self.usage_bytes(name, data),
                "quota_bytes": limits["quota_mb"] * 1024 * 1024,
                "payment_info": "" if owner else payment_info(),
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
            # Termius via public Pinggy relay first, tailnet :2222, cloudflared last.
            out["connect"] = C.connect_info(server["owner"])
            entry = C.merged_users_config().get(server["owner"], {})
            out["password_login"] = bool(entry.get("password_login"))
            out["has_pubkey"] = bool(entry.get("pubkeys"))
        return out

    def list_servers(self, name: str) -> dict:
        with self.lock:
            data = self._load()
            servers = [self.public_server(s) for s in self._user_servers(data, name)]
        servers.sort(key=lambda s: s.get("created_at") or "")
        return {"ok": True, "user": self.public_user(name), "servers": servers,
                "vps_orders": self.list_vps_orders(name),
                "vps_catalog": R.public_catalog(),
                "vps_disk_choices_gb": list(R.DISK_CHOICES_GB),
                "vps_auto_provision": R.auto_provision(),
                "registration_enabled": registration_enabled()}

    # -------------------------------------------------------------- monitor
    def monitor(self, name: str) -> dict:
        snap = M.monitor_snapshot()
        snap["user"] = self.public_user(name)
        snap["connect"] = C.connect_info(name)
        return snap

    def kill_process(self, name: str, payload: dict) -> tuple[int, dict]:
        try:
            pid = int(payload.get("pid"))
        except (TypeError, ValueError):
            return 400, {"ok": False, "error": "pid required"}
        with self.lock:
            data = self._load()
            owner = self.is_owner(name, data)
            own = {self.procs[s["id"]].pid for s in self._user_servers(data, name)
                   if s["id"] in self.procs and self.procs[s["id"]].poll() is None}
            # include children of own bot processes
            allowed, reason, _st = M.kill_allowed(pid, name, owner, own)
            if not allowed and not owner and own:
                for proc in M.list_processes(limit=500):
                    if proc["pid"] == pid and proc["ppid"] in own:
                        allowed, reason = True, ""
                        break
        if not allowed:
            code = 404 if reason == "process not found" else 403
            return code, {"ok": False, "error": reason}
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return 404, {"ok": False, "error": "process not found"}
        except PermissionError:
            return 403, {"ok": False, "error": "permission denied"}
        return 200, {"ok": True, "pid": pid, "message": f"sent SIGTERM to {pid}"}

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
            plan = self.limits_for(name, user)
            mine = self._user_servers(data, name)
            if len(mine) >= plan["servers"]:
                return 409, {"ok": False, "error":
                             f"plan limit reached ({plan['servers']} server(s)) — upgrade to add more"}
            if any(s.get("name") == sname for s in mine):
                return 409, {"ok": False, "error": "you already have a server with that name"}
            if self.usage_bytes(name, data) >= plan["quota_mb"] * 1024 * 1024:
                return 409, {"ok": False, "error": "storage quota full"}
            generated_pw = None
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
                generated_pw = obj.get("generated_password")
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
        out = {"ok": True, "server": self.public_server(server)}
        if stype == "ssh-vps" and generated_pw:
            out["generated_password"] = generated_pw  # shown once
        return 201, out

    def _provision_ssh_locked(self, name: str, payload: dict, quota_mb: int,
                              data: dict) -> tuple[int, dict]:
        """Provision/update the SSH account: public key and/or password.
        Payload may carry pubkey(s), password, generate_password, or
        disable_password. Passwords pass straight to the upsert (hashed
        there); panel.json never stores them."""
        raw_key = payload.get("pubkey") or payload.get("pubkeys") or ""
        if isinstance(raw_key, str) and len(raw_key) > 4096:
            return 400, {"ok": False, "error": "public key too long"}
        has_key_input = bool(str(raw_key).strip()) if isinstance(raw_key, str) else bool(raw_key)
        keys = C.normalize_pubkeys(raw_key)
        if has_key_input and (not keys or len(keys) > 3):
            return 400, {"ok": False, "error": "a valid SSH public key is required (max 3)"}
        password = payload.get("password")
        generate = bool(payload.get("generate_password"))
        disable_pw = bool(payload.get("disable_password"))
        if password is not None and not isinstance(password, str):
            return 400, {"ok": False, "error": "password must be a string"}
        if password:
            err = C.validate_ssh_password(password, name)
            if err:
                return 400, {"ok": False, "error": err}
        existing = C.merged_users_config().get(name, {})
        final_has_key = bool(keys) or bool(existing.get("pubkeys"))
        # Replacing keys with an empty set is not offered here; key removal
        # happens by deleting the VPS. So existing keys keep counting.
        final_pw = bool(existing.get("password_login"))
        if password or generate:
            final_pw = True
        if disable_pw:
            final_pw = False
        if not final_has_key and not final_pw:
            return 400, {"ok": False, "error":
                         "add an SSH public key and/or a password (min 12 characters)"}
        if keys:
            key_ids = {C._pubkey_id(k) for k in keys}
            for other, entry in C.merged_users_config().items():
                if other != name and key_ids & {C._pubkey_id(k) for k in entry.get("pubkeys", [])}:
                    return 409, {"ok": False, "error": "that SSH key is already used by another account"}
        if name in C.env_user_names() and not (password or generate or disable_pw):
            return 409, {"ok": False, "error": "SSH account is env-managed; ask the admin"}
        if name in C.env_user_names() and keys:
            return 409, {"ok": False, "error":
                         "SSH keys are env-managed; password can be set here, keys in Render env"}
        if self.ssh_upsert is None:
            return 503, {"ok": False, "error": "SSH provisioning unavailable"}
        upsert_payload: dict = {"name": name}
        if name not in C.env_user_names():
            upsert_payload["quota_mb"] = quota_mb
        if keys:
            upsert_payload["pubkeys"] = keys
        elif not existing.get("pubkeys") and name not in C.env_user_names():
            upsert_payload["pubkeys"] = []
        if password:
            upsert_payload["password"] = password
        if generate:
            upsert_payload["generate_password"] = True
        if disable_pw:
            upsert_payload["disable_password"] = True
        code, obj = self.ssh_upsert(upsert_payload)
        if code != 200 or not obj.get("ok"):
            return code, {"ok": False, "error": obj.get("error", "SSH provisioning failed")}
        out = {"ok": True, "password_login": bool(obj.get("password_login", final_pw))}
        if obj.get("generated_password"):
            out["generated_password"] = obj["generated_password"]
        return 200, out

    def update_ssh_key(self, name: str, server_id: str, payload: dict) -> tuple[int, dict]:
        with self.lock:
            data = self._load()
            server = self._owned_server(data, name, server_id)
            if not server or server.get("type") != "ssh-vps":
                return 404, {"ok": False, "error": "server not found"}
            plan = self.limits_for(name, data["users"][name])
            code, obj = self._provision_ssh_locked(name, payload, plan["quota_mb"], data)
            if code != 200:
                return code, obj
            server["quota_mb"] = plan["quota_mb"]
            self._save(data)
            out = {"ok": True, "server": self.public_server(server)}
            if obj.get("generated_password"):
                out["generated_password"] = obj["generated_password"]
            return 200, out

    def update_ssh_password(self, name: str, server_id: str,
                            payload: dict) -> tuple[int, dict]:
        """Set / generate / disable the SSH password on an existing VPS."""
        with self.lock:
            data = self._load()
            server = self._owned_server(data, name, server_id)
            if not server or server.get("type") != "ssh-vps":
                return 404, {"ok": False, "error": "server not found"}
            if not (payload.get("password") or payload.get("generate_password")
                    or payload.get("disable_password")):
                return 400, {"ok": False, "error":
                             "provide password, generate_password or disable_password"}
            plan = self.limits_for(name, data["users"][name])
            code, obj = self._provision_ssh_locked(name, payload, plan["quota_mb"], data)
            if code != 200:
                return code, obj
            server["quota_mb"] = plan["quota_mb"]
            self._save(data)
            out = {"ok": True, "server": self.public_server(server),
                   "password_login": obj.get("password_login")}
            if obj.get("generated_password"):
                out["generated_password"] = obj["generated_password"]
            return 200, out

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
                plan = self.limits_for(owner, user)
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
            plan = self.limits_for(name, data["users"][name])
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

    # ---------------------------------------------------- dedicated VPS
    def _render_client(self):
        return self.render_client or R.RenderClient()

    def _owner_usernames_for_child(self, data: dict) -> str:
        env = owner_usernames_env()
        if env:
            return ",".join(sorted(env))
        owners = sorted(n for n, u in data["users"].items()
                        if u.get("role") == "owner")
        return ",".join(owners)

    def public_vps_order(self, order: dict, admin: bool = False) -> dict:
        spec = R.catalog().get(order.get("plan"), {})
        endpoint = order.get("termius") or {}
        out = {
            "id": order.get("id"), "user": order.get("user"),
            "ssh_username": order.get("ssh_username"),
            "plan": order.get("plan"), "label": spec.get("label"),
            "cpu": spec.get("cpu"), "ram_mb": spec.get("ram_mb"),
            "disk_gb": order.get("disk_gb"),
            "price_usd": order.get("price_usd"),
            "status": order.get("status"),
            "render_service_id": order.get("render_service_id"),
            "service_url": order.get("service_url"),
            "termius": ({"host": endpoint.get("host"),
                         "port": endpoint.get("port"),
                         "username": order.get("ssh_username"),
                         "auth": "SSH password or key"}
                        if endpoint.get("host") else None),
            "password_login": bool(order.get("password_hash")),
            "has_pubkey": bool(order.get("pubkeys")),
            "created_at": order.get("created_at"),
            "assigned_by": order.get("assigned_by"),
            "note": order.get("note") or None,
            "expires_at": order.get("expires_at"),
            "error": order.get("error") or None,
            "payment_info": payment_info()
                            if order.get("status") == "pending_payment" else "",
        }
        if admin:
            # Owner-only: what Render charges the owner for this instance.
            out["render_cost_usd"] = spec.get("render_cost_usd")
            out["disk_cost_usd"] = round(
                int(order.get("disk_gb") or 0) * R.DISK_COST_PER_GB_USD, 2)
        return out

    def _provision_order_locked(self, data: dict, order: dict) -> tuple[int, dict]:
        """Create the Render service for an order. Caller holds the lock
        and saves. Never logs/returns the API key or password hash."""
        if not R.render_configured():
            order["status"] = "awaiting_setup"
            order["error"] = ("owner setup incomplete: set RENDER_API_KEY and "
                              "RENDER_OWNER_ID on the main panel")
            return 503, {"ok": False, "error": order["error"],
                         "order": self.public_vps_order(order)}
        order["status"] = "provisioning"
        order["error"] = None
        payload = R.build_create_payload(
            order, owner_usernames=self._owner_usernames_for_child(data),
            panel_name=panel_name())
        try:
            resp = self._render_client().create_service(payload)
        except R.RenderError as exc:
            order["status"] = "failed"
            order["error"] = R.sanitize_error(str(exc),
                                              R.render_config()["api_key"])
            self.logger(f"VPS provision failed order={order['id']} "
                        f"user={order['user']} error={order['error']}")
            return 502, {"ok": False, "error": order["error"],
                         "order": self.public_vps_order(order)}
        svc = resp.get("service") if isinstance(resp.get("service"), dict) else resp
        details = svc.get("serviceDetails") or {}
        order["render_service_id"] = svc.get("id")
        order["service_url"] = details.get("url") or svc.get("url")
        order["status"] = "provisioning"  # deploy running; refresh -> live
        self.logger(f"VPS provisioning order={order['id']} user={order['user']} "
                    f"plan={order['plan']} service={order['render_service_id']}")
        return 201, {"ok": True, "order": self.public_vps_order(order)}

    def buy_vps(self, name: str, payload: dict, *,
                admin_assign: bool = False,
                actor: str | None = None) -> tuple[int, dict]:
        """Customer buy (default) or owner/admin assign to `name`.

        Admin assign bypasses the 1-per-customer guard and buy rate limit,
        always attempts provisioning (Render configured -> create service,
        otherwise awaiting_setup; VPS_AUTO_PROVISION only gates customer
        buys), and records price 0/comp unless a price is given."""

        plan = str(payload.get("plan") or "").strip().lower()
        catalog = R.catalog()
        if plan not in catalog:
            return 400, {"ok": False, "error": "unknown VPS plan"}
        try:
            disk_gb = int(payload.get("disk_gb") or 5)
        except (TypeError, ValueError):
            return 400, {"ok": False, "error": "disk_gb must be a number"}
        if disk_gb not in R.DISK_CHOICES_GB:
            return 400, {"ok": False, "error":
                         f"disk must be one of {list(R.DISK_CHOICES_GB)} GB"}
        ssh_user = str(payload.get("ssh_username") or name).strip().lower()
        if not C.valid_username(ssh_user):
            return 400, {"ok": False, "error": "invalid SSH username"}
        raw_key = payload.get("pubkey") or payload.get("pubkeys") or ""
        if isinstance(raw_key, str) and len(raw_key) > 4096:
            return 400, {"ok": False, "error": "public key too long"}
        has_key_input = bool(str(raw_key).strip()) if isinstance(raw_key, str) \
            else bool(raw_key)
        keys = C.normalize_pubkeys(raw_key)
        if has_key_input and (not keys or len(keys) > 3):
            return 400, {"ok": False, "error": "a valid SSH public key is required (max 3)"}
        password = payload.get("password")
        generate = bool(payload.get("generate_password"))
        if password is not None and not isinstance(password, str):
            return 400, {"ok": False, "error": "password must be a string"}
        if password and generate:
            return 400, {"ok": False, "error": "provide password or generate_password, not both"}
        if not keys and not password and not generate:
            return 400, {"ok": False, "error":
                         "add an SSH public key and/or a password (min 12 characters)"}
        if password:
            err = C.validate_ssh_password(password, ssh_user)
            if err:
                return 400, {"ok": False, "error": err}
        # Price: catalog sell price for buys; owner assign is comp (0)
        # unless comp=false / an explicit price_usd is given.
        price_usd = catalog[plan]["price_usd"]
        note = str(payload.get("note") or "").strip()[:200] or None
        if admin_assign:
            if payload.get("price_usd") is not None:
                try:
                    price_usd = float(payload["price_usd"])
                except (TypeError, ValueError):
                    return 400, {"ok": False, "error": "price_usd must be a number"}
                if not 0 <= price_usd <= 100000:
                    return 400, {"ok": False, "error": "price_usd out of range"}
                price_usd = int(price_usd) if price_usd == int(price_usd) else price_usd
            elif payload.get("comp", True):
                price_usd = 0
                note = note or "comp — assigned by owner"
        if not admin_assign and self._rate_limited(f"vps:{name}"):
            return 429, {"ok": False, "error": "too many buy attempts, try again later"}
        generated = None
        with self.lock:
            data = self._load()
            user = data["users"].get(name)
            if not user:
                return 404, {"ok": False, "error": "user not found"}
            if user.get("suspended") and not admin_assign:
                return 403, {"ok": False, "error": "account suspended"}
            owner = is_owner_name(name, user)
            active = [o for o in data["vps_orders"].values()
                      if o.get("user") == name
                      and o.get("status") in R.ACTIVE_STATUSES]
            if active and not owner and not admin_assign:
                return 409, {"ok": False, "error":
                             "you already have a dedicated VPS (max 1 per customer)"}
            if generate:
                generated = C.generate_ssh_password()
                password = generated
            now = time.time()
            order = {
                "id": secrets.token_hex(6), "user": name,
                "ssh_username": ssh_user, "plan": plan, "disk_gb": disk_gb,
                "price_usd": price_usd,
                "assigned_by": (actor or "admin-token") if admin_assign else None,
                "note": note if admin_assign else None,
                "status": "pending_payment", "pubkeys": keys,
                # Hash only (0600 panel.json); plaintext never stored.
                "password_hash": C.hash_ssh_password(password) if password else "",
                "render_service_id": None, "service_url": None,
                "termius": None, "error": None,
                "created_at": C.iso_time(now), "expires_at": now + 30 * 86400,
            }
            data["vps_orders"][order["id"]] = order
            if admin_assign or R.auto_provision():
                code, obj = self._provision_order_locked(data, order)
            else:
                code, obj = 201, {"ok": True,
                                  "order": self.public_vps_order(order)}
            if admin_assign and obj.get("order"):
                obj["order"] = self.public_vps_order(order, admin=True)
            self._save(data)
        if not admin_assign:
            self._note_attempt(f"vps:{name}")
        self.logger(f"VPS {'assign' if admin_assign else 'buy'} user={name} "
                    f"plan={plan} disk={disk_gb}GB status={order['status']} "
                    f"actor={actor or '-'}")
        if generated:
            # Shown once whenever the order was recorded (live, pending,
            # awaiting setup or failed) so it is never lost.
            obj["generated_password"] = generated
        return code, obj

    def admin_assign_vps(self, payload: dict,
                         actor: str | None = None) -> tuple[int, dict]:
        """Owner/admin assigns a dedicated VPS to an existing panel user
        without the buy flow. Bypasses the 1-per-customer guard; comp
        price 0 by default (comp=false or price_usd to record a price)."""
        target = str(payload.get("username") or payload.get("user")
                     or "").strip().lower()
        if not target:
            return 400, {"ok": False, "error": "username is required"}
        with self.lock:
            if target not in self._load()["users"]:
                return 404, {"ok": False, "error": "user not found"}
        return self.buy_vps(target, payload, admin_assign=True, actor=actor)

    def list_vps_orders(self, name: str) -> list[dict]:
        with self.lock:
            data = self._load()
            mine = [o for o in data["vps_orders"].values()
                    if o.get("user") == name]
        mine.sort(key=lambda o: o.get("created_at") or "")
        return [self.public_vps_order(o) for o in mine]

    def _refresh_order_locked(self, order: dict) -> None:
        """Poll Render + child status; update order in place (caller saves).
        Best-effort: failures keep the last known state."""
        if order.get("status") in ("deleted", "pending_payment",
                                   "awaiting_setup", "failed"):
            return
        service_id = order.get("render_service_id")
        if service_id and R.render_configured():
            client = self._render_client()
            try:
                svc = client.get_service(service_id)
                svc = svc.get("service") if isinstance(svc.get("service"), dict) else svc
                details = svc.get("serviceDetails") or {}
                if details.get("url"):
                    order["service_url"] = details["url"]
                if svc.get("suspended") or details.get("suspended"):
                    order["status"] = "suspended"
                elif order.get("status") == "suspended":
                    order["status"] = "provisioning"
                deploys = client.list_deploys(service_id, limit=1)
                if deploys:
                    dep = deploys[0].get("deploy") or deploys[0]
                    if dep.get("status") == "live" \
                            and order.get("status") == "provisioning":
                        order["status"] = "live"
                    elif dep.get("status") in ("build_failed", "update_failed",
                                               "canceled", "deactivated"):
                        order["error"] = f"Render deploy {dep.get('status')}"
            except R.RenderError as exc:
                order["error"] = R.sanitize_error(
                    str(exc), R.render_config()["api_key"])
        if order.get("service_url") and order.get("status") != "suspended":
            child = R.fetch_child_status(order["service_url"],
                                         transport=self.child_transport)
            endpoint = R.child_termius_endpoint(child)
            if endpoint:
                order["termius"] = endpoint
                order["status"] = "live"
                order["error"] = None

    def refresh_vps_order(self, name: str, order_id: str,
                          admin: bool = False) -> tuple[int, dict]:
        with self.lock:
            data = self._load()
            order = data["vps_orders"].get(str(order_id or ""))
            if not order or (not admin and order.get("user") != name):
                return 404, {"ok": False, "error": "VPS order not found"}
            self._refresh_order_locked(order)
            self._save(data)
            return 200, {"ok": True,
                         "order": self.public_vps_order(order, admin=admin)}

    def admin_vps_orders(self) -> dict:
        with self.lock:
            data = self._load()
            orders = [self.public_vps_order(o, admin=True)
                      for o in data["vps_orders"].values()]
        orders.sort(key=lambda o: o.get("created_at") or "")
        return {"ok": True, "orders": orders, "catalog": R.catalog(),
                "disk_choices_gb": list(R.DISK_CHOICES_GB),
                "auto_provision": R.auto_provision(),
                "render_configured": R.render_configured(),
                "warning": ("Auto-provision is ON: every logged-in buy creates "
                            "a real paid Render service on your account "
                            "immediately (max 1 per customer). Set "
                            "VPS_AUTO_PROVISION=0 to approve after payment."
                            if R.auto_provision() else
                            "Auto-provision OFF: buys wait as pending_payment "
                            "until you approve/provision them.")}

    def admin_vps_action(self, order_id: str, action: str,
                         payload: dict | None = None) -> tuple[int, dict]:
        payload = payload or {}
        with self.lock:
            data = self._load()
            order = data["vps_orders"].get(str(order_id or ""))
            if not order:
                return 404, {"ok": False, "error": "VPS order not found"}
            if action == "approve":
                if order.get("status") not in ("pending_payment",
                                               "awaiting_setup", "failed"):
                    return 409, {"ok": False, "error":
                                 f"cannot provision from status {order.get('status')}"}
                code, obj = self._provision_order_locked(data, order)
                self._save(data)
                if obj.get("order"):
                    obj["order"] = self.public_vps_order(order, admin=True)
                return code, obj
            if action == "refresh":
                self._refresh_order_locked(order)
                self._save(data)
                return 200, {"ok": True,
                             "order": self.public_vps_order(order, admin=True)}
            if action in ("suspend", "resume", "delete"):
                if action == "delete" and payload.get("confirm") is not True:
                    return 400, {"ok": False, "error":
                                 "confirm=true is required to delete a dedicated VPS"}
                service_id = order.get("render_service_id")
                if service_id:
                    if not R.render_configured():
                        return 503, {"ok": False, "error":
                                     "RENDER_API_KEY/RENDER_OWNER_ID not set"}
                    client = self._render_client()
                    try:
                        if action == "suspend":
                            client.suspend_service(service_id)
                        elif action == "resume":
                            client.resume_service(service_id)
                        else:
                            client.delete_service(service_id)
                    except R.RenderError as exc:
                        err = R.sanitize_error(str(exc),
                                               R.render_config()["api_key"])
                        order["error"] = err
                        self._save(data)
                        return 502, {"ok": False, "error": err,
                                     "order": self.public_vps_order(order, admin=True)}
                order["status"] = {"suspend": "suspended", "resume": "provisioning",
                                   "delete": "deleted"}[action]
                if action == "delete":
                    order["termius"] = None
                order["error"] = None
                self._save(data)
                self.logger(f"VPS admin {action} order={order['id']} "
                            f"user={order['user']} service={service_id}")
                return 200, {"ok": True,
                             "order": self.public_vps_order(order, admin=True)}
            return 400, {"ok": False, "error": "unknown VPS action"}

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

    @staticmethod
    def _plan_expiry(payload: dict, plan: str) -> tuple[float | None, str | None]:
        """(plan_expires, error) from days/expiry fields for a paid plan."""
        if plan in ("free", "owner"):
            return None, None
        if payload.get("expires") is not None:
            try:
                return float(payload["expires"]), None
            except (TypeError, ValueError):
                return None, "expires must be a unix timestamp"
        try:
            days = float(payload.get("days") or 30)
        except (TypeError, ValueError):
            return None, "days must be a number"
        if days <= 0 or days > 3650:
            return None, "days must be between 1 and 3650"
        return time.time() + days * 86400, None

    def admin_create_user(self, payload: dict, actor: str | None = None,
                          via_token: bool = False) -> tuple[int, dict]:
        """Owner/admin creates a panel user and assigns their plan.

        Password: set (min 8) or generate_password (also the default when
        no password is given) — generated password returned once, only the
        pbkdf2 hash is stored. 2FA starts off; the user enables it.
        plan='owner' creates another owner and is allowed ONLY for a
        logged-in owner session (actor), never via the admin token, and
        needs confirm=true. With PANEL_OWNER_USERNAMES set, the new owner
        must also be listed there (env wins) or creation is refused."""
        name = str(payload.get("username") or payload.get("name")
                   or "").strip().lower()
        plan = str(payload.get("plan") or "free").strip().lower()
        if not C.valid_username(name):
            return 400, {"ok": False, "error":
                         "invalid username (lowercase a-z0-9_- , no reserved names)"}
        if plan != "owner" and plan not in PLANS:
            return 400, {"ok": False, "error": "unknown plan"}
        password = payload.get("password")
        generate = bool(payload.get("generate_password")) or not password
        if password is not None and not isinstance(password, str):
            return 400, {"ok": False, "error": "password must be a string"}
        if password and payload.get("generate_password"):
            return 400, {"ok": False,
                         "error": "provide password or generate_password, not both"}
        if password and not 8 <= len(password) <= 128:
            return 400, {"ok": False,
                         "error": "password must be 8-128 characters"}
        expires, err = self._plan_expiry(payload, plan)
        if err:
            return 400, {"ok": False, "error": err}
        with self.lock:
            data = self._load()
            if name in data["users"]:
                return 409, {"ok": False, "error": "username already taken"}
            if len(data["users"]) >= 500:
                return 429, {"ok": False, "error": "panel is full"}
            role = "user"
            if plan == "owner":
                if via_token or not actor or not self.is_owner(actor, data):
                    return 403, {"ok": False, "error":
                                 "only a logged-in owner can create another owner "
                                 "(admin token cannot)"}
                if payload.get("confirm") is not True \
                        and payload.get("confirm_owner") is not True:
                    return 400, {"ok": False, "error":
                                 "confirm=true is required to create an owner"}
                env_owners = owner_usernames_env()
                if env_owners is not None and name not in env_owners:
                    return 409, {"ok": False, "error":
                                 "PANEL_OWNER_USERNAMES is set and does not list "
                                 f"'{name}' — add them there first (env wins)"}
                role = "owner"
            generated = None
            if generate:
                generated = C.generate_ssh_password()
                password = generated
            data["users"][name] = {
                "pw": hash_password(password),
                "plan": "free" if plan == "owner" else plan,
                "plan_expires": expires, "suspended": False, "role": role,
                "created_at": C.iso_time(),
                "created_by": actor or "admin-token",
            }
            self._save(data)
            pub = self.public_user(name, data)
        self.logger(f"PANEL admin create user={name} plan={plan} role={role} "
                    f"by={actor or 'admin-token'}")
        obj = {"ok": True, "user": pub}
        if generated:
            obj["generated_password"] = generated  # shown once
        return 201, obj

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
            if is_owner_name(name, user):
                return 409, {"ok": False, "error":
                             "owner already has the unlimited Owner plan; plan cannot be set"}
            expires, err = self._plan_expiry(payload, plan)
            if err:
                return 400, {"ok": False, "error": err}
            user["plan"] = plan
            user["plan_expires"] = expires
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
            if suspended and is_owner_name(name, user):
                return 409, {"ok": False, "error": "owner cannot be suspended"}
            user["suspended"] = suspended
            if suspended:
                data["sessions"] = {h: s for h, s in data["sessions"].items()
                                    if s.get("user") != name}
                data["pending_2fa"] = {h: p for h, p in data["pending_2fa"].items()
                                       if p.get("user") != name}
                for server in self._user_servers(data, name):
                    if server.get("type") == "bot" and server["id"] in self.procs:
                        self._stop_locked(server, save=False)
            self._save(data)
        self.logger(f"PANEL admin suspend user={name} suspended={suspended}")
        return 200, {"ok": True, "user": self.public_user(name)}

    def admin_reset_2fa(self, payload: dict) -> tuple[int, dict]:
        """Lockout recovery: clear 2FA + recovery codes + pending logins and
        revoke the user's sessions."""
        name = str(payload.get("username") or payload.get("name") or "").strip().lower()
        with self.lock:
            data = self._load()
            if name not in data["users"]:
                return 404, {"ok": False, "error": "user not found"}
            self._clear_twofa_locked(data, name)
            data["sessions"] = {h: s for h, s in data["sessions"].items()
                                if s.get("user") != name}
            self._save(data)
        self.logger(f"PANEL admin reset 2fa user={name}")
        return 200, {"ok": True, "user": self.public_user(name)}

    def admin_delete_user(self, payload: dict) -> tuple[int, dict]:
        """Delete a panel user entirely: stops + deletes their bot servers
        and workspaces, removes their SSH account (home data folder kept,
        matching SSH delete semantics), revokes sessions/pending 2FA.
        Owner is protected. Requires explicit confirm=true."""
        name = str(payload.get("username") or payload.get("name") or "").strip().lower()
        if payload.get("confirm") is not True:
            return 400, {"ok": False, "error": "confirm=true is required to delete a panel user"}
        with self.lock:
            data = self._load()
            user = data["users"].get(name)
            if not user:
                return 404, {"ok": False, "error": "user not found"}
            if is_owner_name(name, user):
                return 409, {"ok": False, "error": "owner cannot be deleted"}
            servers = self._user_servers(data, name)
            has_ssh = any(s.get("type") == "ssh-vps" for s in servers) \
                or name in C.read_users_file()
            for server in servers:
                if server.get("type") == "bot":
                    self._stop_locked(server, save=False)
            # Remove SSH account first; if that fails, keep the panel user
            # so the admin can retry instead of orphaning the account.
            ssh_note = "no SSH account"
            if has_ssh and name in C.env_user_names():
                ssh_note = "SSH account is env-managed and was kept"
            elif has_ssh and self.ssh_delete is not None:
                code, obj = self.ssh_delete(name)
                if code != 200 and "not found" not in str(obj.get("error", "")):
                    return code, {"ok": False,
                                  "error": obj.get("error", "SSH delete failed")}
                ssh_note = "SSH account removed; home data folder kept"
            user_panel_dir = os.path.join(panel_root(), name)
            if os.path.isdir(user_panel_dir):
                shutil.rmtree(user_panel_dir, ignore_errors=True)
            for server in servers:
                data["servers"].pop(server["id"], None)
            data["sessions"] = {h: s for h, s in data["sessions"].items()
                                if s.get("user") != name}
            data["pending_2fa"] = {h: p for h, p in data["pending_2fa"].items()
                                   if p.get("user") != name}
            data["users"].pop(name, None)
            self._save(data)
        self.logger(f"PANEL admin delete user={name} servers={len(servers)}")
        return 200, {"ok": True, "user": name, "servers_deleted": len(servers),
                     "note": f"panel user deleted; bot workspaces deleted; {ssh_note}"}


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

/* COMMANDOR VPS STUDIO shell */
:root{--bg:#090b0a;--panel:#111614;--panel2:#161c19;--line:#1f2e28;--txt:#f8fafc;--muted:#94a39b;--accent:#10b981;--accent2:#22c55e;--ok:#22c55e}
body{background:#090b0a;padding:0}
.studio{display:flex;min-height:100vh}
.sidebar{width:230px;flex:0 0 230px;background:#0d100f;border-right:1px solid var(--line);padding:20px 14px;display:flex;flex-direction:column;position:sticky;top:0;height:100vh;box-sizing:border-box}
.brand{font-weight:800;letter-spacing:.4px;font-size:17px;line-height:1.35;margin:2px 8px 22px}
.brand span{color:var(--accent)}
.navbtn{display:flex;align-items:center;gap:10px;width:100%;text-align:left;background:transparent;border:1px solid transparent;color:var(--txt);padding:11px 12px;border-radius:10px;cursor:pointer;font-size:15px;margin-bottom:4px}
.navbtn:hover{background:var(--panel2)}
.navbtn.active{background:var(--panel2);border-color:var(--line);color:#fff}
.navbtn .dot{width:8px;height:8px;border-radius:99px;background:#334155;flex:0 0 8px}
.navbtn.active .dot{background:var(--accent);box-shadow:0 0 10px rgba(16,185,129,.8)}
.sidefoot{margin-top:auto;border-top:1px solid var(--line);padding-top:14px}
.sideuser{font-family:Consolas,monospace;font-size:12.5px;color:var(--muted);margin:0 8px 10px;word-break:break-all}
.disconnect{width:100%;background:rgba(248,113,113,.08);border:1px solid rgba(248,113,113,.35);color:#fca5a5;padding:10px;border-radius:10px;cursor:pointer;font-weight:700}
.main{flex:1;min-width:0;padding:22px 26px 44px;max-width:1440px;margin:0 auto;width:100%;box-sizing:border-box}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:14px;margin-bottom:6px}
.topbar h1{font-size:26px;margin:0}
.online{display:inline-flex;align-items:center;gap:8px;border:1px solid rgba(34,197,94,.4);color:#86efac;padding:7px 14px;border-radius:99px;font-weight:700;background:rgba(34,197,94,.08)}
.online i{width:9px;height:9px;border-radius:99px;background:var(--ok);box-shadow:0 0 10px rgba(34,197,94,.9)}
.view{display:none}.view.active{display:block}
.card{background:var(--panel);border-color:var(--line);border-radius:14px}
.btn.pr{background:var(--accent);color:#04120c}
.statgrid{display:grid;grid-template-columns:repeat(5,1fr);gap:14px;margin-top:16px}
.graphgrid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-top:14px}
.statcard,.graphcard{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 18px;min-width:0}
.statlabel{font-size:12.5px;color:var(--muted);margin-bottom:7px}
.statvalue{font-size:17px;font-weight:800;line-height:1.45;word-break:break-word}
.statsub{font-size:13px;color:var(--muted);margin-top:3px}
.membar{height:6px;background:#0d110f;border:1px solid var(--line);border-radius:99px;margin-top:10px;overflow:hidden}
.membar i{display:block;height:100%;background:linear-gradient(90deg,#10b981,#22c55e);width:0%}
.graphcard canvas{width:100%;height:74px;display:block;margin-top:10px}
.bigmetric{font-size:21px;font-weight:800}
table.proc{width:100%;border-collapse:collapse;font-size:13.5px}
table.proc th{text-align:left;color:var(--muted);font-weight:600;padding:10px 8px;border-bottom:1px solid var(--line)}
table.proc td{padding:9px 8px;border-bottom:1px solid rgba(31,46,40,.55);font-family:Consolas,monospace;vertical-align:top}
table.proc tr{cursor:pointer}table.proc tr.sel td{background:rgba(16,185,129,.09)}
.procwrap{overflow:auto;max-height:520px}
@media(max-width:1100px){.statgrid{grid-template-columns:repeat(2,1fr)}.graphgrid{grid-template-columns:1fr}}
@media(max-width:760px){.studio{flex-direction:column}.sidebar{width:100%;flex:none;height:auto;position:static;flex-direction:row;flex-wrap:wrap;align-items:center}.brand{width:100%}.navbtn{width:auto}.sidefoot{margin:0 0 0 auto;border:0;padding:0}.sideuser{display:none}.main{padding:16px 14px 36px}.statgrid{grid-template-columns:1fr}}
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
    reg = registration_enabled()
    cta = ('<a class="btn pr" href="/register">Create free account</a>' if reg
           else '<span class="tag bad">Registration disabled</span>')
    vps_cards = []
    for key, spec in R.public_catalog().items():
        vps_cards.append(
            f"<div class='card' style='margin-top:0'><h2>{_esc(spec['label'])} VPS</h2>"
            f"<div class='price' style='font-size:28px;font-weight:800'>${spec['price_usd']}"
            f"<span class='sub'>/30 days</span></div><div class='sub'>{_esc(spec['cpu'])} · "
            f"{spec['ram_mb']} MB RAM<br>Disk 5-500 GB · your own dedicated instance<br>"
            f"SSH password or key · Termius endpoint</div>"
            f"<div style='margin-top:12px'><a class='btn pr' href='/panel'>Buy {_esc(spec['label'])}</a></div></div>")
    return f"""
<section class="card" style="margin-bottom:16px">
  <h1>COMMANDOR VPS STUDIO</h1><div class="sub" style="font-size:16px;color:var(--txt)">Your SSH VPS + bot servers, one clean studio: Terminal · File Explorer · Hosting · Monitor.</div>
  <div class="sub">Create an account, choose a plan, launch an isolated SSH VPS or a 24/7 bot
  server (Discord / Telegram / Python / Node / Bash / static), then control it from the panel:
  start, stop, live console, file manager and env vars. Or buy a <b>dedicated VPS</b>:
  your own instance with chosen CPU/RAM/disk specs. Honest plans — no fake terabytes.</div>
  <div class="row" style="justify-content:flex-start;margin-top:14px">
    {cta}
    <a class="btn" href="/login">Login</a>
    <a class="btn" href="/panel">Open panel</a>
  </div>
  <div class="sub" style="margin-top:12px">Templates: {templates}</div>
</section>
<section style="margin-bottom:16px"><h2>Dedicated VPS — choose your specs</h2>
<div class="grid">{''.join(vps_cards)}</div>
<div class="sub" style="margin-top:12px">Each buyer gets a brand-new dedicated instance with its
own disk and SSH login. Payment is manual{(': ' + _esc(pay)) if pay else ''}.</div></section>
<section style="margin-bottom:16px"><h2>Plans (shared)</h2><div class="grid">{''.join(cards)}</div>{pay_html}</section>
"""


def render_auth_page(mode: str) -> str:
    is_login = mode == "login"
    if not is_login and not registration_enabled():
        return _page("Registration disabled · Panel", """
<div class="card" style="max-width:440px;margin:40px auto">
  <h1>Registration disabled</h1>
  <div class="sub">Signups are closed on this panel (dedicated instance).
  Use your SSH login, or sign in if you already have an account.</div>
  <div style="margin-top:16px"><a class="btn pr" href="/login">Login</a>
  <a class="btn" href="/">Home</a></div>
</div>""")
    title = "Login" if is_login else "Create account"
    endpoint = "/panel/api/login" if is_login else "/panel/api/register"
    other = ("New here? <a href='/register'>Create a free account</a>"
             if is_login and registration_enabled()
             else "Already have an account? <a href='/login'>Login</a>"
             if not is_login else "Registration is disabled on this panel")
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
  <form id="twofaForm" style="display:none">
    <label>Authenticator code</label>
    <input class="inp" id="twofaCode" inputmode="numeric" autocomplete="one-time-code"
           placeholder="123456 or recovery code">
    <div class="sub" style="margin-top:8px">Enter the 6-digit code from your authenticator
    app, or one of your recovery codes.</div>
    <div style="margin-top:16px"><button class="btn pr" type="submit" style="width:100%">Verify & login</button></div>
    <div id="msg2" class="msg"></div>
  </form>
  <div class="sub" style="margin-top:14px">{other} · <a href="/">Home</a></div>
</div>
<script>
var pendingToken=null;
function postJson(url,body){{
  return fetch(url,{{method:'POST',headers:{{'Content-Type':'application/json','X-Panel-Request':'1'}},
    body:JSON.stringify(body)}})
  .then(function(r){{return r.json().catch(function(){{return{{}};}}).then(function(j){{return{{s:r.status,j:j}};}});}});
}}
document.getElementById('authForm').addEventListener('submit',function(e){{
  e.preventDefault();
  var msg=document.getElementById('msg');
  postJson('{endpoint}',{{username:document.getElementById('username').value.trim().toLowerCase(),
                          password:document.getElementById('password').value}})
  .then(function(x){{
    if(x.j.ok) location.href='/panel';
    else if(x.j.need_2fa && x.j.pending_token){{
      pendingToken=x.j.pending_token;
      document.getElementById('authForm').style.display='none';
      document.getElementById('twofaForm').style.display='block';
      document.getElementById('twofaCode').focus();
    }}
    else {{msg.className='msg err';msg.textContent='✗ '+(x.j.error||('HTTP '+x.s));}} }})
  .catch(function(){{msg.className='msg err';msg.textContent='✗ network error';}});
}});
document.getElementById('twofaForm').addEventListener('submit',function(e){{
  e.preventDefault();
  var msg=document.getElementById('msg2');
  postJson('/panel/api/login/2fa',{{pending_token:pendingToken,
    code:document.getElementById('twofaCode').value.trim()}})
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
var ME=null,SERVERS=[],CURRENT=null,VPS_ORDERS=[],VPS_CATALOG={},VPS_DISKS=[5,10,25];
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
    ME=x.j.user;SERVERS=x.j.servers||[];VPS_ORDERS=x.j.vps_orders||[];
    VPS_CATALOG=x.j.vps_catalog||{};VPS_DISKS=x.j.vps_disk_choices_gb||[5,10,25];
    $("who").innerHTML=esc(ME.username)+" · "+esc(ME.plan_label)+" plan"+
      (ME.is_owner?" <span class='tag ok'>Owner</span>":"");
    $("adminLink").style.display=ME.is_owner?"inline-block":"none";
    $("usage").textContent=ME.is_owner
      ?("Servers "+ME.servers_used+" · unlimited · storage "+fmtBytes(ME.usage_bytes)+" / "+ME.limits.quota_mb+" MB")
      :("Servers "+ME.servers_used+"/"+ME.limits.servers+
        " · storage "+fmtBytes(ME.usage_bytes)+" / "+ME.limits.quota_mb+" MB"+
        (ME.plan_expires?" · plan expires "+new Date(ME.plan_expires*1000).toLocaleDateString():""));
    $("plansCard").style.display=ME.is_owner?"none":"block";
    $("payInfo").textContent=ME.is_owner?"Owner — unlimited plan, no upgrade needed."
      :(ME.payment_info?("Upgrade: "+ME.payment_info+" — admin activates manually after payment.")
      :"Paid plans are activated manually by the admin after payment.");
    if($("sideUser"))$("sideUser").textContent=ME.username+"@"+location.hostname;
    render2fa();
    renderVps();
    renderServers();
    renderTerminal();
  });
}
function renderVps(){
  var cards="";
  Object.keys(VPS_CATALOG).forEach(function(key){
    var p=VPS_CATALOG[key];
    cards+="<div class='card' style='margin-top:0'><h2>"+esc(p.label)+"</h2>"+
      "<div class='price'>$"+esc(p.price_usd)+"<span class='sub'>/30 days</span></div>"+
      "<div class='sub'>"+esc(p.cpu)+" · "+esc(p.ram_mb)+" MB RAM<br>Your own dedicated instance + disk<br>SSH password or key · Termius endpoint</div>"+
      "<div style='margin-top:10px'><button class='btn pr' onclick=\"selectVpsPlan('"+esc(key)+"')\">Choose "+esc(p.label)+"</button></div></div>";
  });
  $("vpsCards").innerHTML=cards;
  var sel=$("vpsPlan");
  if(sel&&!sel.options.length){
    Object.keys(VPS_CATALOG).forEach(function(key){
      var o=document.createElement("option");o.value=key;
      o.textContent=VPS_CATALOG[key].label+" — $"+VPS_CATALOG[key].price_usd+"/30 days";
      sel.appendChild(o);});
    VPS_DISKS.forEach(function(gb){
      var o=document.createElement("option");o.value=gb;o.textContent=gb+" GB disk";
      $("vpsDisk").appendChild(o);});
    if(ME&&!$("vpsUser").value)$("vpsUser").value=ME.username;
  }
  var html="";
  VPS_ORDERS.forEach(function(o){
    var tag=o.status==="live"?"tag ok":(o.status==="failed"||o.status==="suspended"?"tag bad":"tag");
    html+="<div class='card'><div class='row'><strong>"+esc(o.label||o.plan)+" dedicated VPS</strong>"+
      "<span class='"+tag+"'>"+esc(o.status)+"</span></div>"+
      "<div class='sub'>"+esc(o.cpu)+" · "+esc(o.ram_mb)+" MB RAM · "+esc(o.disk_gb)+" GB disk · $"+esc(o.price_usd)+"/30 days"+
      (o.expires_at?" · expires "+new Date(o.expires_at*1000).toLocaleDateString():"")+"</div>";
    if(o.termius){
      html+="<div class='sub'><b>Termius easy connect</b> — no apps:</div><pre>Host: "+esc(o.termius.host)+
        "\nPort: "+esc(o.termius.port)+"\nUsername: "+esc(o.termius.username)+
        "\nAuth: SSH password or key\n\nssh -p "+esc(o.termius.port)+" "+esc(o.termius.username)+"@"+esc(o.termius.host)+"</pre>";
    }else if(o.status==="pending_payment"){
      html+="<div class='sub'>Waiting for payment confirmation. "+esc(o.payment_info||"Pay the owner, then your VPS is provisioned.")+"</div>";
    }else if(o.status==="awaiting_setup"){
      html+="<div class='sub'>Order received — owner setup incomplete, provisioning starts once configured.</div>";
    }else if(o.status!=="deleted"){
      html+="<div class='sub'>Provisioning… your Termius host/port appears here when the instance is live. Tap Refresh status.</div>";
    }
    if(o.service_url)html+="<div class='sub'>Instance: <a href='"+esc(o.service_url)+"' target='_blank' rel='noopener'>"+esc(o.service_url)+"</a></div>";
    if(o.error)html+="<div class='sub' style='color:var(--bad)'>"+esc(o.error)+"</div>";
    if(o.status!=="deleted")
      html+="<div style='margin-top:10px'><button class='btn' onclick=\"refreshVps('"+esc(o.id)+"')\">Refresh status</button></div>";
    html+="</div>";
  });
  $("vpsOrders").innerHTML=html||"<div class='card sub'>No dedicated VPS yet — choose specs above and buy.</div>";
}
function selectVpsPlan(key){$("vpsPlan").value=key;$("vpsBuyCard").scrollIntoView({behavior:"smooth"});}
function refreshVps(id){
  api("/panel/api/vps/"+id+"/refresh","POST",{}).then(function(x){
    msg(x.j.ok?"status: "+x.j.order.status:(x.j.error||"failed"),x.j.ok);refresh();});}
function buyVps(){
  var body={plan:$("vpsPlan").value,disk_gb:parseInt($("vpsDisk").value,10),
    ssh_username:$("vpsUser").value.trim().toLowerCase(),
    pubkey:$("vpsKey").value.trim()};
  if($("vpsPw").value)body.password=$("vpsPw").value;
  if($("vpsGenPw").checked)body.generate_password=true;
  if(!confirm("Buy "+body.plan+" dedicated VPS ("+body.disk_gb+" GB disk)?"))return;
  api("/panel/api/vps/buy","POST",body).then(function(x){
    if(x.j.generated_password){
      var out=$("vpsGenPwOut");out.style.display="block";
      out.textContent="Generated SSH password — save it now, shown once:\n"+x.j.generated_password;
    }
    msg(x.j.ok?"VPS order created: "+x.j.order.status:(x.j.error||"buy failed"),x.j.ok);
    refresh();});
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
      var t=s.connect.termius||{};
      var termBlock=(t.host&&t.port)
        ? "Host: "+esc(t.host)+"\nPort: "+esc(t.port)+"\nUsername: "+esc(t.username)+"\nAuth: "+esc(t.auth||"SSH password or key")+"\n\n"+esc(s.connect.ssh)
        : esc(t.note||"public endpoint starting…");
      html+="<div class='sub'><b>Termius easy connect</b> — no Tailscale/cloudflared app:</div>"+
        "<pre>"+termBlock+"\nTailnet: "+esc(s.connect.tailscale)+"\nFallback: "+esc(s.connect.cloudflared)+"</pre>"+
        (t.note?"<div class='sub'>"+esc(t.note)+"</div>":"")+
        "<div class='sub'>Password login: <b>"+(s.password_login?"ON — Termius username + password works":"OFF (key only)")+"</b></div>"+
        "<label>SSH password (min 12 chars; leave empty to keep current)</label>"+
        "<input class='inp' type='password' id='pw-"+s.id+"' autocomplete='new-password' placeholder='new SSH password'>"+
        "<div class='row' style='justify-content:flex-start;margin-top:8px'>"+
        "<button class='btn pr' onclick=\"saveSshPassword('"+s.id+"')\">Set password</button>"+
        "<button class='btn' onclick=\"generateSshPassword('"+s.id+"')\">Generate password</button>"+
        (s.password_login?"<button class='btn danger' onclick=\"disableSshPassword('"+s.id+"')\">Disable password login</button>":"")+
        "</div><pre class='mono' id='genpw-"+s.id+"' style='display:none'></pre>"+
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
function render2fa(){
  if(!ME)return;
  var on=!!ME.twofa_enabled;
  $("twofaStatus").innerHTML=on
    ?"<span class='tag ok'>2FA enabled</span> Login needs password + authenticator code."
    :"<span class='tag bad'>2FA off</span> Protect your account with an authenticator app (Google Authenticator, Authy, 1Password…).";
  $("twofaSetupBtn").textContent=on?"Replace authenticator":"Set up 2FA";
  $("twofaDisableWrap").style.display=on?"block":"none";
}
function setup2fa(){
  var body={};
  if(ME&&ME.twofa_enabled){
    body.password=$("twofaPw").value;body.code=$("twofaCode").value.trim();
    if(!body.password||!body.code){msg("enter password + current code below first, then Replace");return;}
  }
  api("/panel/api/2fa/setup","POST",body).then(function(x){
    if(!x.j.ok){msg(x.j.error||"setup failed");return;}
    $("twofaSetup").style.display="block";
    $("twofaQr").innerHTML=x.j.qr_data_uri
      ?"<img alt='2FA QR code' style='background:#fff;padding:8px;border-radius:10px;width:200px;height:200px' src='"+x.j.qr_data_uri+"'>"
      :"<div class='sub'>QR unavailable — add the secret manually in your authenticator app.</div>";
    $("twofaSecret").textContent=x.j.secret;
    $("twofaUri").textContent=x.j.otpauth_uri;
    msg("scan the QR, then enter the 6-digit code to enable",true);
  });
}
function enable2fa(){
  api("/panel/api/2fa/enable","POST",{code:$("twofaEnableCode").value.trim()}).then(function(x){
    if(!x.j.ok){msg(x.j.error||"enable failed");return;}
    $("twofaSetup").style.display="none";
    $("twofaRecovery").style.display="block";
    $("twofaRecoveryCodes").textContent=(x.j.recovery_codes||[]).join("\n");
    msg("2FA enabled — save your recovery codes now, they are shown once",true);
    refresh();
  });
}
function downloadRecoveryCodes(){
  var codes=$("twofaRecoveryCodes").textContent.trim();
  if(!codes){msg("no recovery codes to download");return;}
  var user=(ME&&ME.username)||"panel";
  var text="SSH Gateway Panel — 2FA recovery codes\nAccount: "+user+
    "\nSaved: "+new Date().toISOString()+
    "\nEach code works one time if you lose your authenticator. Keep this file safe.\n\n"+codes+"\n";
  var blob=new Blob([text],{type:"text/plain"});
  var a=document.createElement("a");
  a.href=URL.createObjectURL(blob);
  a.download="recovery-codes-"+user+".txt";
  document.body.appendChild(a);a.click();a.remove();
  setTimeout(function(){URL.revokeObjectURL(a.href);},1000);
  msg("recovery codes downloaded — keep the file safe",true);
}
function copyRecoveryCodes(){
  var codes=$("twofaRecoveryCodes").textContent.trim();
  if(!codes){msg("no recovery codes to copy");return;}
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(codes).then(function(){msg("recovery codes copied",true);},
      function(){msg("copy failed — use Download instead");});
  }else msg("copy unavailable — use Download instead");
}
function disable2fa(){
  if(!confirm("Disable 2FA? You will be logged out everywhere."))return;
  api("/panel/api/2fa/disable","POST",
      {password:$("twofaPw").value,code:$("twofaCode").value.trim()}).then(function(x){
    if(x.j.ok){location.href="/login";}
    else msg(x.j.error||"disable failed");
  });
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
function showGenerated(id,pw){
  if(!pw)return;
  var el=$("genpw-"+id);
  if(el){el.style.display="block";
    el.textContent="Generated SSH password — save it now, shown once:\n"+pw;}
  else alert("Generated SSH password — save it now, shown once:\n"+pw);
}
function saveSshPassword(id){
  var pw=$("pw-"+id).value;
  if(!pw){msg("enter a password first (min 12 characters)");return;}
  api("/panel/api/servers/"+id+"/ssh-password","POST",{password:pw}).then(function(x){
    msg(x.j.ok?"SSH password set — Termius username + password works":(x.j.error||"failed"),x.j.ok);
    if(x.j.ok)refresh();});}
function generateSshPassword(id){
  api("/panel/api/servers/"+id+"/ssh-password","POST",{generate_password:true}).then(function(x){
    if(x.j.ok){refresh().then(function(){showGenerated(id,x.j.generated_password);});
      msg("SSH password generated — save it now, shown once",true);}
    else msg(x.j.error||"failed");});}
function disableSshPassword(id){
  if(!confirm("Disable password login? SSH key login keeps working."))return;
  api("/panel/api/servers/"+id+"/ssh-password","POST",{disable_password:true}).then(function(x){
    msg(x.j.ok?"password login disabled (key only)":(x.j.error||"failed"),x.j.ok);refresh();});}
function saveKey(id){api("/panel/api/servers/"+id+"/ssh-key","POST",
  {pubkey:$("key-"+id).value.trim()}).then(function(x){
    msg(x.j.ok?"SSH key updated":(x.j.error||"failed"),x.j.ok);refresh();});}
function openServer(id){CURRENT=id;$("consoleCard").style.display="block";$("filesCard").style.display="block";showView("terminal");loadLog();loadFiles("");}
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

var VIEW="monitor",MON_HIST={cpu:[],mem:[],down:[],up:[]},SEL_PID=null,MON_TIMER=null;
function showView(name){
  VIEW=name;
  ["terminal","files","hosting","monitor"].forEach(function(v){
    var el=$("view-"+v);if(el)el.classList.toggle("active",v===name);
    var b=$("nav-"+v);if(b)b.classList.toggle("active",v===name);
  });
  var titles={terminal:"Terminal",files:"File Explorer",hosting:"Hosting",monitor:"Monitor"};
  if($("viewTitle"))$("viewTitle").textContent=titles[name]||name;
  if(name==="monitor")loadMonitor();
  if(name==="terminal")renderTerminal();
}
function copyText(t,label){
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(t).then(function(){msg((label||"copied")+" ✓",true);},
      function(){msg("copy failed");});
  }else msg("copy unavailable");
}
function renderTerminal(){
  var el=$("termConnect");if(!el)return;
  var html="";
  (SERVERS||[]).filter(function(x){return x.type==="ssh-vps";}).forEach(function(sv){
    var t=(sv.connect||{}).termius||{};
    if(t.host&&t.port){
      var cmd="ssh -p "+t.port+" "+t.username+"@"+t.host;
      html+="<div class='card' style='margin-top:0'><h2>"+esc(sv.name)+" · Termius</h2>"+
        "<pre>Host: "+esc(t.host)+"\nPort: "+esc(t.port)+"\nUsername: "+esc(t.username)+
        "\nAuth: SSH password or key\n\n"+esc(cmd)+"</pre>"+
        "<div class='row' style='justify-content:flex-start'>"+
        "<button class='btn pr' onclick=\"copyText('"+esc(t.host)+"','host copied')\">Copy host</button>"+
        "<button class='btn' onclick=\"copyText('"+esc(String(t.port))+"','port copied')\">Copy port</button>"+
        "<button class='btn' onclick=\"copyText('"+esc(cmd)+"','ssh command copied')\">Copy ssh command</button></div></div>";
    }else{
      html+="<div class='card sub' style='margin-top:0'>"+esc(sv.name)+": public endpoint starting… refresh in a few seconds.</div>";
    }
  });
  (VPS_ORDERS||[]).forEach(function(o){
    if(o.termius){
      var cmd="ssh -p "+o.termius.port+" "+o.termius.username+"@"+o.termius.host;
      html+="<div class='card' style='margin-top:0'><h2>"+esc(o.label||o.plan)+" dedicated · Termius</h2>"+
        "<pre>Host: "+esc(o.termius.host)+"\nPort: "+esc(o.termius.port)+"\nUsername: "+esc(o.termius.username)+"\n\n"+esc(cmd)+"</pre>"+
        "<button class='btn pr' onclick=\"copyText('"+esc(cmd)+"','ssh command copied')\">Copy ssh command</button></div>";
    }
  });
  el.innerHTML=html||"<div class='card sub' style='margin-top:0'>No SSH VPS yet — create one in Hosting, then connect here with Termius (host / port / username / password or key). Bot console below.</div>";
}
function drawGraph(id,data,color,maxV){
  var c=$(id);if(!c)return;
  var dpr=window.devicePixelRatio||1,w=c.clientWidth||300,h=74;
  c.width=w*dpr;c.height=h*dpr;
  var x=c.getContext("2d");x.scale(dpr,dpr);x.clearRect(0,0,w,h);
  if(data.length<2)return;
  var max=maxV||Math.max.apply(null,data.concat([1]))*1.2;
  x.beginPath();
  data.forEach(function(v,i){
    var px=i/(Math.max(data.length-1,29))*w;
    var py=h-4-(Math.min(v,max)/max)*(h-10);
    if(i===0)x.moveTo(px,py);else x.lineTo(px,py);
  });
  x.strokeStyle=color;x.lineWidth=1.8;x.stroke();
  x.lineTo((data.length-1)/Math.max(data.length-1,29)*w,h);x.lineTo(0,h);x.closePath();
  x.fillStyle=color+"22";x.fill();
}
function fmtGB(bytes){return (bytes/1073741824).toFixed(1)+" GB";}
function loadMonitor(){
  return api("/panel/api/monitor").then(function(x){
    if(x.s===401){location.href="/login";return;}
    if(!x.j.ok)return;
    var d=x.j;
    $("monSystem").innerHTML=esc(d.system.os)+"<div class='statsub'>"+esc(d.system.hostname)+" · "+esc(d.system.kernel)+"</div>";
    $("monCpuCard").innerHTML=esc(d.cpu.model)+"<div class='statsub'>"+esc(d.cpu.cores)+" cores · "+esc(d.cpu.percent)+"%</div>";
    $("monMem").textContent=fmtGB(d.memory.used_bytes)+" / "+fmtGB(d.memory.total_bytes)+" ("+d.memory.percent+"%)";
    $("monMemBar").style.width=Math.min(100,d.memory.percent)+"%";
    $("monDisk").innerHTML=fmtGB(d.disk.used_bytes)+" / "+fmtGB(d.disk.total_bytes)+
      "<div class='statsub'>"+esc(d.disk.mount)+" · "+esc(d.disk.percent)+"%</div>";
    $("monUptime").innerHTML=esc(d.uptime)+"<div class='statsub'>load "+esc((d.cpu.load||[]).join(" · "))+"</div>";
    $("monCpuBig").textContent=d.cpu.percent+"%";
    $("monMemBig").textContent=fmtGB(d.memory.used_bytes)+" / "+fmtGB(d.memory.total_bytes);
    $("monNetBig").textContent="down "+d.network.down_kbps+" KB/s  up "+d.network.up_kbps+" KB/s";
    [["cpu",d.cpu.percent],["mem",d.memory.percent],
     ["down",d.network.down_kbps],["up",d.network.up_kbps]].forEach(function(kv){
      MON_HIST[kv[0]].push(kv[1]);if(MON_HIST[kv[0]].length>30)MON_HIST[kv[0]].shift();});
    drawGraph("graphCpu",MON_HIST.cpu,"#22c55e",100);
    drawGraph("graphMem",MON_HIST.mem,"#4edea3",100);
    drawGraph("graphNet",MON_HIST.down,"#38bdf8");
    var rows="";
    (d.processes||[]).forEach(function(pr){
      rows+="<tr data-pid='"+pr.pid+"' class='"+(SEL_PID===pr.pid?"sel":"")+
        "' onclick='selectPid("+pr.pid+")'><td>"+pr.pid+"</td><td>"+esc(pr.user)+
        "</td><td>"+pr.cpu_percent+"</td><td>"+pr.mem_percent+"</td><td>"+
        fmtBytes(pr.rss_bytes)+"</td><td>"+esc(pr.command)+"</td></tr>";
    });
    $("procBody").innerHTML=rows||"<tr><td colspan='6'>no processes</td></tr>";
  }).catch(function(){});
}
function selectPid(pid){
  SEL_PID=pid;
  document.querySelectorAll("#procBody tr").forEach(function(tr){
    tr.classList.toggle("sel",+tr.getAttribute("data-pid")===pid);});
  $("endProcBtn").textContent="End process "+pid;
}
function endProcess(){
  if(!SEL_PID){msg("select a process row first");return;}
  if(!confirm("End process "+SEL_PID+"? (SIGTERM)"))return;
  api("/panel/api/monitor/kill","POST",{pid:SEL_PID}).then(function(x){
    msg(x.j.ok?x.j.message:(x.j.error||"failed"),x.j.ok);
    if(x.j.ok)SEL_PID=null;
    loadMonitor();});
}
document.addEventListener("DOMContentLoaded",function(){
  refresh();
  $("createForm").addEventListener("submit",function(e){e.preventDefault();
    var body={name:$("cName").value.trim().toLowerCase(),type:$("cType").value,
              template:$("cTemplate").value,pubkey:$("cKey").value.trim()};
    if(body.type==="ssh-vps"){
      if($("cPw").value)body.password=$("cPw").value;
      if($("cGenPw").checked)body.generate_password=true;
    }
    api("/panel/api/servers","POST",body).then(function(x){
      if(x.j.ok&&x.j.generated_password){
        var out=$("cGenPwOut");out.style.display="block";
        out.textContent="Generated SSH password — save it now, shown once:\n"+x.j.generated_password;
      }
      msg(x.j.ok?"server created":(x.j.error||"failed"),x.j.ok);refresh();});});
  $("cType").addEventListener("change",function(){
    $("keyWrap").style.display=$("cType").value==="ssh-vps"?"block":"none";
    $("tplWrap").style.display=$("cType").value==="bot"?"block":"none";});
  $("logout").addEventListener("click",function(){
    api("/panel/api/logout","POST",{}).then(function(){location.href="/";});});
  showView("monitor");
  setInterval(function(){refresh();if(CURRENT)loadLog();},10000);
  setInterval(function(){if(VIEW==="monitor")loadMonitor();},2000);
});
"""


def render_dashboard() -> str:
    plan_rows = "".join(
        f"<div class='sub'><strong style='color:var(--txt)'>{_esc(p['label'])}</strong> — "
        f"{'Free' if p['price_usd'] == 0 else '$' + str(p['price_usd']) + '/30 days'} · "
        f"{p['servers']} server(s) · {p['quota_mb']} MB</div>" for p in PLANS.values())
    body = f"""
<div class="studio">
<aside class="sidebar">
  <div class="brand">COMMANDOR<br><span>VPS STUDIO</span></div>
  <button class="navbtn" id="nav-terminal" onclick="showView('terminal')"><span class="dot"></span>Terminal</button>
  <button class="navbtn" id="nav-files" onclick="showView('files')"><span class="dot"></span>File Explorer</button>
  <button class="navbtn" id="nav-hosting" onclick="showView('hosting')"><span class="dot"></span>Hosting</button>
  <button class="navbtn active" id="nav-monitor" onclick="showView('monitor')"><span class="dot"></span>Monitor</button>
  <a class="navbtn" id="adminLink" href="/admin" style="display:none;text-decoration:none"><span class="dot"></span>Admin</a>
  <a class="navbtn" href="/" style="text-decoration:none"><span class="dot"></span>Home</a>
  <div class="sidefoot">
    <div class="sideuser" id="sideUser">user@host</div>
    <button class="disconnect" id="logout">Disconnect</button>
  </div>
</aside>
<main class="main">
<div class="topbar"><h1 id="viewTitle">Monitor</h1><span class="online"><i></i>Online</span></div>
<div class="sub" id="who">loading…</div>
<div class="sub" id="usage"></div>
<div id="msg" class="msg"></div>

<section class="view active" id="view-monitor">
  <div class="statgrid">
    <div class="statcard"><div class="statlabel">System</div><div class="statvalue" id="monSystem">…</div></div>
    <div class="statcard"><div class="statlabel">CPU</div><div class="statvalue" id="monCpuCard">…</div></div>
    <div class="statcard"><div class="statlabel">Memory</div><div class="statvalue" id="monMem">…</div><div class="membar"><i id="monMemBar"></i></div></div>
    <div class="statcard"><div class="statlabel">Disk</div><div class="statvalue" id="monDisk">…</div></div>
    <div class="statcard"><div class="statlabel">Uptime / Load</div><div class="statvalue" id="monUptime">…</div></div>
  </div>
  <div class="graphgrid">
    <div class="graphcard"><div class="statlabel">CPU usage</div><div class="bigmetric" id="monCpuBig">…</div><canvas id="graphCpu"></canvas></div>
    <div class="graphcard"><div class="statlabel">Memory usage</div><div class="bigmetric" id="monMemBig">…</div><canvas id="graphMem"></canvas></div>
    <div class="graphcard"><div class="statlabel">Network (down + up)</div><div class="bigmetric" id="monNetBig">…</div><canvas id="graphNet"></canvas></div>
  </div>
  <div class="card"><div class="row"><h2 style="margin:0">Processes</h2>
  <button class="btn danger" id="endProcBtn" onclick="endProcess()">End process</button></div>
  <div class="sub">Live from /proc, sorted by CPU. Select a row, then End process.
  Normal users can end only their own processes; owner can end any non-critical process.</div>
  <div class="procwrap"><table class="proc"><thead><tr>
  <th>PID</th><th>User</th><th>CPU %</th><th>Mem %</th><th>RAM</th><th>Command</th>
  </tr></thead><tbody id="procBody"><tr><td colspan="6">loading…</td></tr></tbody></table></div></div>
</section>

<section class="view" id="view-terminal">
  <div class="grid" id="termConnect" style="margin-top:16px"></div>
  <div class="card" id="consoleCard" style="display:none"><h2>Bot console</h2>
  <pre id="console">(select a bot server in Hosting → Console &amp; files)</pre>
  <button class="btn" onclick="loadLog()">Refresh log</button>
  <div class="sub" style="margin-top:8px">Live bot output. Start/stop/restart and startup command/env vars are in Hosting.</div></div>
</section>

<section class="view" id="view-files">
  <div class="card" id="filesCard" style="display:none"><h2>File Explorer</h2>
  <div id="files"></div>
  <label>File path</label><input class="inp mono" id="filePath" placeholder="main.py">
  <label>Content</label><textarea class="inp mono" id="fileContent" style="min-height:180px"></textarea>
  <div class="row" style="justify-content:flex-start;margin-top:10px">
  <button class="btn pr" onclick="writeFile()">Save file</button>
  <label class="btn" style="margin:0;text-transform:none;letter-spacing:0">Upload ≤1MB
  <input type="file" style="display:none" onchange="uploadFile(this)"></label></div></div>
  <div class="card sub" id="filesHint">Pick a bot server in Hosting → Console &amp; files, then edit its files here.</div>
</section>

<section class="view" id="view-hosting">
<div class="card" id="vpsBuyCard"><h2>Buy dedicated VPS — your own instance</h2>
<div class="sub">Choose specs and buy: a brand-new dedicated instance is created for you with its
own disk, SSH user (password or key) and Termius host/port. Max 1 dedicated VPS per customer.
Payment is manual — see payment info in Plans below.</div>
<div class="grid" id="vpsCards" style="margin-top:14px"></div>
<label>Specs</label><select class="inp" id="vpsPlan"></select>
<label>Disk</label><select class="inp" id="vpsDisk"></select>
<label>SSH username</label><input class="inp" id="vpsUser" pattern="[a-z_][a-z0-9_-]{{0,31}}">
<label>SSH public key (optional if password set)</label>
<textarea class="inp mono" id="vpsKey" placeholder="ssh-ed25519 AAAA... you@host"></textarea>
<label>SSH password (optional if key set, min 12 characters)</label>
<input class="inp" type="password" id="vpsPw" autocomplete="new-password" placeholder="strong SSH password">
<label style="text-transform:none;letter-spacing:0"><input type="checkbox" id="vpsGenPw">
Generate a password for me (shown once)</label>
<pre class="mono" id="vpsGenPwOut" style="display:none"></pre>
<div style="margin-top:14px"><button class="btn pr" onclick="buyVps()">Buy VPS</button></div>
<h2 style="margin-top:22px">My dedicated VPS</h2>
<div id="vpsOrders"></div></div>
<div class="card"><h2>Create server</h2>
<form id="createForm">
  <label>Server name</label><input class="inp" id="cName" pattern="[a-z0-9][a-z0-9_-]{{0,31}}" required placeholder="my-bot">
  <label>Type</label>
  <select class="inp" id="cType"><option value="bot">Bot server</option>
  <option value="ssh-vps">SSH VPS</option></select>
  <div id="tplWrap"><label>Template</label><select class="inp" id="cTemplate">
  {''.join(f'<option value="{k}">{_esc(v["label"])}</option>' for k, v in TEMPLATES.items())}
  </select></div>
  <div id="keyWrap" style="display:none">
  <div class="sub" style="margin-top:10px">SSH login: add a public key, a password, or both (at least one).
  Password = easy Termius username + password. 2FA protects panel login, not SSH.</div>
  <label>SSH public key (optional if password set)</label>
  <textarea class="inp mono" id="cKey" placeholder="ssh-ed25519 AAAA... you@host"></textarea>
  <label>SSH password (optional if key set, min 12 characters)</label>
  <input class="inp" type="password" id="cPw" autocomplete="new-password" placeholder="strong SSH password">
  <label style="text-transform:none;letter-spacing:0"><input type="checkbox" id="cGenPw">
  Generate a password for me (shown once)</label>
  <pre class="mono" id="cGenPwOut" style="display:none"></pre></div>
  <div style="margin-top:14px"><button class="btn pr" type="submit">Create server</button></div>
</form></div>
<div class="card" id="plansCard"><h2>Plans & upgrade</h2>{plan_rows}<div class="sub" id="payInfo" style="margin-top:8px"></div></div>
<div class="card"><h2>Security · Two-factor authentication (2FA)</h2>
<div class="sub" id="twofaStatus">loading…</div>
<div style="margin-top:12px"><button class="btn pr" id="twofaSetupBtn" onclick="setup2fa()">Set up 2FA</button></div>
<div id="twofaSetup" style="display:none;margin-top:14px">
  <div id="twofaQr"></div>
  <label>Secret (manual entry, shown once)</label>
  <pre id="twofaSecret" class="mono"></pre>
  <label>otpauth URI</label>
  <pre id="twofaUri" class="mono" style="word-break:break-all;white-space:pre-wrap"></pre>
  <label>Code from your authenticator app</label>
  <input class="inp" id="twofaEnableCode" inputmode="numeric" autocomplete="one-time-code" placeholder="123456">
  <div style="margin-top:10px"><button class="btn pr" onclick="enable2fa()">Enable 2FA</button></div>
</div>
<div id="twofaRecovery" style="display:none;margin-top:14px">
  <div class="sub"><b>Recovery codes — save them now, shown once.</b>
  Each code works one time if you lose your authenticator.</div>
  <pre id="twofaRecoveryCodes" class="mono"></pre>
  <div class="row" style="justify-content:flex-start;margin-top:10px">
  <button class="btn pr" onclick="downloadRecoveryCodes()">⬇ Download recovery codes (.txt)</button>
  <button class="btn" onclick="copyRecoveryCodes()">Copy codes</button></div>
</div>
<div id="twofaDisableWrap" style="display:none;margin-top:14px">
  <label>Password</label>
  <input class="inp" id="twofaPw" type="password" autocomplete="current-password">
  <label>Authenticator or recovery code</label>
  <input class="inp" id="twofaCode" autocomplete="one-time-code" placeholder="123456">
  <div style="margin-top:10px"><button class="btn danger" onclick="disable2fa()">Disable 2FA</button></div>
  <div class="sub">Disabling logs you out everywhere. Replacing the authenticator also needs the password + current code above.</div>
</div></div>
<h2 style="margin-top:20px">My servers</h2>
<div id="servers"></div>
</section>
</main>
</div>
<script>{DASHBOARD_JS}</script>"""
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>COMMANDOR VPS STUDIO</title>"
            f"<style>{PANEL_CSS}</style></head><body>{body}</body></html>")
