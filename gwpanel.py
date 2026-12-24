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
import math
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
import gwui
import gwrender as R
import gwrailway as RW
import gwpackages as PKG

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
OWNER_PLAN = {"label": "Owner", "price_usd": 0, "servers": 9999, "quota_mb": 512000}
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


def _flag(payload: dict, key: str, default: bool = False) -> bool:
    """Strict boolean flag: only True / 1 / "true"-like strings count.
    A form-encoded "false" must never enable generate/disable/comp."""
    value = payload.get(key, default)
    if value is True or (type(value) is int and value == 1):
        return True
    return isinstance(value, str) and value.strip().lower() in (
        "true", "1", "yes", "on")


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
    # Child: its own instance name (2FA issuer too), never the main brand.
    return C.instance_identity()["panel_name"]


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
    if expires:
        try:
            expiry = float(expires)
        except (TypeError, ValueError):
            return "free"  # corrupt expiry must not crash or grant forever
        if not math.isfinite(expiry) or expiry < (now or time.time()):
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
                 render_client=None, child_transport=None, railway_client=None):
        self.lock = threading.RLock()
        self.ssh_upsert = ssh_upsert
        self.ssh_delete = ssh_delete
        # Injectable for tests (fake transport); default builds from env.
        self.render_client = render_client
        self.child_transport = child_transport
        self.railway_client = railway_client
        self.logger = logger or (lambda msg: None)
        self.procs: dict[str, subprocess.Popen] = {}
        self.log_handles: dict[str, object] = {}
        self.restart_state: dict[str, dict] = {}
        self.auth_attempts: dict[str, list[float]] = {}
        self._watchdog_stop = threading.Event()
        self._watchdog_thread = None
        self._owner_quota_sync_at = 0.0

    # -------------------------------------------------------------- storage
    def _load(self) -> dict:
        raw = C.read_json(panel_path(), {})
        if not isinstance(raw, dict):
            raw = {}
        def _map(key):
            value = raw.get(key)
            return value if isinstance(value, dict) else {}
        return {"users": _map("users"), "servers": _map("servers"),
                "sessions": _map("sessions"),
                "pending_2fa": _map("pending_2fa"),
                "vps_orders": _map("vps_orders")}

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
        if len(self.auth_attempts) > 512:
            # Rotating usernames/IPs must not grow this dict forever:
            # drop keys whose attempts have all aged out of the window.
            cutoff = time.time() - 300
            self.auth_attempts = {
                k: [t for t in v if t > cutoff]
                for k, v in self.auth_attempts.items()
                if any(t > cutoff for t in v)}

    def register(self, payload: dict, ip: str = "") -> tuple[int, dict, str | None]:
        if not registration_enabled():
            return 403, {"ok": False,
                         "error": "registration is disabled on this panel"}, None
        name = str(payload.get("username") or payload.get("name") or "").strip().lower()
        password = str(payload.get("password") or "")
        if self._rate_limited(f"reg:{ip}"):
            return 429, {"ok": False, "error": "too many attempts, try again later"}, None
        # Count failures too, not just successes, or username probing /
        # duplicate spam from one IP is unlimited.
        self._note_attempt(f"reg:{ip}")
        if not C.valid_username(name):
            return 400, {"ok": False, "error": "invalid username (lowercase a-z0-9_- , no reserved names)"}, None
        if len(password) < 8 or len(password) > 128:
            return 400, {"ok": False, "error": "password must be 8-128 characters"}, None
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
            tf["pending_attempts"] = 0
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
                # Cap guesses against the pending secret, then force a
                # fresh setup (new secret) instead of unlimited tries.
                attempts = int(tf.get("pending_attempts") or 0) + 1
                if attempts >= TWOFA_MAX_ATTEMPTS:
                    tf.pop("pending_secret", None)
                    tf.pop("pending_attempts", None)
                    user["twofa"] = tf
                    self._save(data)
                    return 429, {"ok": False, "error":
                                 "too many wrong codes, start 2FA setup again"}
                tf["pending_attempts"] = attempts
                user["twofa"] = tf
                self._save(data)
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
        if self._rate_limited(f"2fa-disable:{name}"):
            return 429, {"ok": False, "error": "too many attempts, try again later"}
        with self.lock:
            data = self._load()
            user = data["users"].get(name)
            if not user:
                return 404, {"ok": False, "error": "user not found"}
            if not self._twofa(user).get("enabled"):
                return 400, {"ok": False, "error": "2FA is not enabled"}
            if not verify_password(str(payload.get("password") or ""),
                                   user.get("pw", "")):
                self._note_attempt(f"2fa-disable:{name}")
                return 401, {"ok": False, "error": "wrong password"}
            if not self._verify_second_factor_locked(
                    user, str(payload.get("code") or "")):
                self._note_attempt(f"2fa-disable:{name}")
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

    def packages_overview(self, name: str) -> tuple[int, dict]:
        return PKG.overview(name)

    def packages_action(self, name: str, payload: dict) -> tuple[int, dict]:
        return PKG.start_job(name, str(payload.get("kind") or ""),
                             str(payload.get("action") or ""),
                             str(payload.get("package") or ""))

    def packages_job(self, name: str, payload: dict) -> tuple[int, dict]:
        return PKG.job_status(name, str(payload.get("job_id") or ""))

    def kill_process(self, name: str, payload: dict) -> tuple[int, dict]:
        raw_pid = payload.get("pid")
        if isinstance(raw_pid, bool) or not isinstance(raw_pid, (int, str)) \
                or (isinstance(raw_pid, str)
                    and not re.fullmatch(r"-?\d+", raw_pid.strip())):
            # Reject floats: int(123.9) would silently target pid 123.
            return 400, {"ok": False, "error": "pid required"}
        pid = int(raw_pid)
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
                try:
                    os.makedirs(ws, exist_ok=True)
                    for fname, content in TEMPLATES[template]["files"].items():
                        fpath = os.path.join(ws, fname)
                        if not os.path.exists(fpath):
                            with open(fpath, "w", encoding="utf-8") as fh:
                                fh.write(content)
                except OSError as exc:
                    return 500, {"ok": False,
                                 "error": f"could not create workspace: {exc}"}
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
        generate = _flag(payload, "generate_password")
        disable_pw = _flag(payload, "disable_password")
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
            if not (payload.get("password")
                    or _flag(payload, "generate_password")
                    or _flag(payload, "disable_password")):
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
        try:
            os.makedirs(os.path.dirname(self._log_path(server)), exist_ok=True)
            handle = open(self._log_path(server), "ab", buffering=0)
        except OSError as exc:
            return 500, {"ok": False, "error": f"could not open log: {exc}"}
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
            if action not in ("start", "stop", "restart"):
                # Never fall through to start on an unknown action.
                return 400, {"ok": False, "error": "unknown power action"}
            if server.get("type") != "bot":
                return 400, {"ok": False,
                             "error": "only bot servers can be started/stopped"}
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
            # Validate everything before mutating, so a bad env entry
            # cannot leave a half-applied command change behind.
            new_command = None
            if "command" in payload:
                command = str(payload.get("command") or "").strip()
                if not command or len(command) > 500 or any(
                        ord(c) < 32 or ord(c) == 127 for c in command):
                    return 400, {"ok": False, "error": "invalid startup command"}
                try:
                    if not shlex.split(command):
                        raise ValueError
                except ValueError:
                    return 400, {"ok": False, "error": "invalid startup command"}
                new_command = command
            new_env = None
            if "env" in payload:
                env_in = payload.get("env")
                if not isinstance(env_in, dict) or len(env_in) > 50:
                    return 400, {"ok": False, "error": "env must be an object (max 50 vars)"}
                env = dict(server.get("env") or {})
                for k, v in env_in.items():
                    # fullmatch: "$" in match() would let "ABC\n" through.
                    if not ENV_KEY_RE.fullmatch(str(k)):
                        return 400, {"ok": False, "error": f"invalid env var name: {k}"}
                    if v is None or str(v) == "":
                        env.pop(str(k), None)
                    elif len(str(v)) > 4096:
                        return 400, {"ok": False, "error": f"env var {k} too long"}
                    else:
                        env[str(k)] = str(v)
                if len(env) > 50:
                    return 400, {"ok": False,
                                 "error": "env must be an object (max 50 vars total)"}
                new_env = env
            if new_command is not None:
                server["command"] = new_command
            if new_env is not None:
                server["env"] = new_env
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
                try:
                    with open(path, "rb") as fh:
                        fh.seek(0, os.SEEK_END)
                        size = fh.tell()
                        fh.seek(max(0, size - 65536))
                        text = fh.read().decode("utf-8", errors="replace")
                except OSError:
                    text = ""
            tail = text.splitlines()[-max(1, min(int(lines or 200), 1000)):]
            return 200, {"ok": True, "lines": tail,
                         "status": self.public_server(server)["status"]}

    def sync_owner_quotas(self) -> int:
        """Raise existing owner SSH/server quotas to max (disk upgrades).
        Idempotent; returns owners updated. Safe to call periodically."""
        if self.ssh_upsert is None:
            return 0
        if time.time() - self._owner_quota_sync_at < 60:
            return 0
        self._owner_quota_sync_at = time.time()
        updated = 0
        with self.lock:
            data = self._load()
            changed = False
            for name, user in data["users"].items():
                if not is_owner_name(name, user):
                    continue
                entry = C.merged_users_config().get(name, {})
                if entry and int(entry.get("quota_mb") or 0) < OWNER_PLAN["quota_mb"] \
                        and name not in C.env_user_names():
                    code, obj = self.ssh_upsert(
                        {"name": name, "quota_mb": OWNER_PLAN["quota_mb"]})
                    if code == 200 and obj.get("ok"):
                        updated += 1
                for server in data["servers"].values():
                    if server.get("owner") == name and \
                            int(server.get("quota_mb") or 0) < OWNER_PLAN["quota_mb"]:
                        server["quota_mb"] = OWNER_PLAN["quota_mb"]
                        changed = True
            if changed:
                self._save(data)
        if updated:
            self.logger(f"PANEL owner quota raised to {OWNER_PLAN['quota_mb']}MB "
                        f"for {updated} owner(s)")
        return updated

    # -------------------------------------------------------------- watchdog
    def watchdog_once(self) -> None:
        try:
            self.sync_owner_quotas()
        except Exception as exc:
            self.logger(f"PANEL owner quota sync error: {exc}")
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
            try:
                scanned = sorted(os.scandir(target), key=lambda e: e.name)
            except OSError:
                return 404, {"ok": False, "error": "folder not found"}
            for entry in scanned[:500]:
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
            try:
                if os.path.getsize(target) > MAX_FILE_BYTES:
                    return 413, {"ok": False, "error": "file too large to edit (max 1 MB)"}
                with open(target, "rb") as fh:
                    raw = fh.read()
            except OSError:
                return 404, {"ok": False, "error": "file not found"}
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
            if os.path.isdir(target):
                return 400, {"ok": False, "error": "path is a folder, not a file"}
            plan = self.limits_for(name, data["users"][name])
            existing = os.path.getsize(target) if os.path.isfile(target) else 0
            if self.usage_bytes(name, data) - existing + len(raw) > plan["quota_mb"] * 1024 * 1024:
                return 409, {"ok": False, "error": "storage quota exceeded"}
            try:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "wb") as fh:
                    fh.write(raw)
            except OSError as exc:
                # e.g. a path component is an existing file
                return 400, {"ok": False, "error": f"could not write file: {exc}"}
            return 200, {"ok": True, "path": rel, "size": len(raw)}

    def files_delete(self, name: str, server_id: str, payload: dict) -> tuple[int, dict]:
        with self.lock:
            data = self._load()
            server = self._owned_server(data, name, server_id)
            if not server or server.get("type") != "bot":
                return 404, {"ok": False, "error": "server not found"}
            rel = str(payload.get("path") or "")
            target = self._safe_path(server, rel)
            if target is None:
                # A symlink inside the workspace pointing outside resolves
                # outside and _safe_path rejects it; still allow removing
                # the link itself (never its target).
                ws = os.path.realpath(self.workspace(server))
                lexical = os.path.normpath(
                    os.path.join(ws, rel.strip().lstrip("/")))
                parent = os.path.realpath(os.path.dirname(lexical))
                if os.path.commonpath([ws, lexical]) == ws \
                        and os.path.commonpath([ws, parent]) == ws \
                        and os.path.islink(lexical):
                    try:
                        os.remove(lexical)
                    except OSError as exc:
                        return 400, {"ok": False,
                                     "error": f"could not delete: {exc}"}
                    return 200, {"ok": True}
                return 400, {"ok": False, "error": "invalid path"}
            if target == os.path.realpath(self.workspace(server)):
                return 400, {"ok": False, "error": "invalid path"}
            try:
                if os.path.isdir(target) and not os.path.islink(target):
                    shutil.rmtree(target, ignore_errors=True)
                    if os.path.isdir(target):
                        return 500, {"ok": False,
                                     "error": "could not delete folder"}
                elif os.path.lexists(target):
                    os.remove(target)
                else:
                    return 404, {"ok": False, "error": "file not found"}
            except OSError as exc:
                return 400, {"ok": False, "error": f"could not delete: {exc}"}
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
                         "auth": "SSH password or key",
                         "provider": endpoint.get("provider") or "pinggy"}
                        if endpoint.get("host") else None),
            "password_login": bool(order.get("password_hash")),
            "has_pubkey": bool(order.get("pubkeys")),
            "created_at": order.get("created_at"),
            "assigned_by": order.get("assigned_by"),
            "note": order.get("note") or None,
            "expires_at": order.get("expires_at"),
            "error": order.get("error") or None,
            "relay_note": ("Fixed Railway address active for this VPS."
                           if (endpoint.get("provider") == "railway") else
                           (order.get("relay_error") or
                            "Address above is Pinggy and can rotate. " +
                            (RW.SETUP_NOTE if not RW.configured() else
                             "Fixed Railway address will be created "
                             "automatically; tap Refresh status to retry."))),
            "relay_provider": endpoint.get("provider") or "pinggy",
            "railway_configured": RW.configured(),
            "payment_info": payment_info()
                            if order.get("status") == "pending_payment" else "",
        }
        if admin:
            # Owner-only: what Render charges the owner for this instance.
            out["render_cost_usd"] = spec.get("render_cost_usd")
            out["disk_cost_usd"] = round(
                int(order.get("disk_gb") or 0) * R.DISK_COST_PER_GB_USD, 2)
        return out

    def _railway_client(self):
        return self.railway_client or RW.RailwayClient()

    def _ensure_railway_relay_locked(self, order: dict) -> None:
        """Create/repair this VPS's own fixed Railway relay. Best-effort:
        failure keeps Pinggy fallback + relay_error, Refresh retries.
        relay_token stored only in panel.json (0600), never returned."""
        if order.get("status") in ("deleted", "suspended", "pending_payment",
                                   "awaiting_setup", "failed"):
            return
        if (order.get("termius") or {}).get("provider") == "railway" \
                and order.get("relay_service_id"):
            order["relay_error"] = None
            return
        if not order.get("render_service_id"):
            return
        if not RW.configured() and self.railway_client is None:
            order["relay_error"] = ("Pinggy address can rotate. " + RW.SETUP_NOTE)
            return
        token = order.get("relay_token") or secrets.token_urlsafe(32)
        order["relay_token"] = token
        name = "ssh-relay-" + re.sub(r"[^a-z0-9]", "", str(order.get("id") or "").lower())[:12]
        try:
            relay = self._railway_client().ensure_relay(name, token)
            client = self._render_client()
            client.set_env_var(order["render_service_id"], "RELAY_ADDR",
                               f"{relay['host']}:{relay['port']}")
            client.set_env_var(order["render_service_id"], "RELAY_TOKEN", token)
            try:
                client.trigger_deploy(order["render_service_id"])
            except R.RenderError:
                pass  # env change itself triggers deploy on Render
            order["relay_service_id"] = relay["service_id"]
            order["termius"] = {"host": relay["host"], "port": relay["port"],
                                "provider": "railway"}
            order["relay_error"] = None
            self.logger(f"VPS fixed relay ready order={order['id']} "
                        f"host={relay['host']} port={relay['port']}")
        except Exception as exc:
            order["relay_error"] = ("Fixed address pending (Pinggy fallback "
                "active, tap Refresh to retry): " +
                RW.sanitize(str(exc), RW.config()["token"]))
            self.logger(f"VPS relay pending order={order['id']} error={order['relay_error']}")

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
        svc = resp.get("service") if isinstance(resp, dict) \
            and isinstance(resp.get("service"), dict) else resp
        if not isinstance(svc, dict) or not svc.get("id"):
            # No service id = nothing to refresh/approve later; marking
            # this "provisioning" would stick the order forever and block
            # the customer from buying again. Fail it so approve can retry.
            order["status"] = "failed"
            order["error"] = "Render did not return a service id; retry approve"
            self.logger(f"VPS provision no service id order={order['id']} "
                        f"user={order['user']}")
            return 502, {"ok": False, "error": order["error"],
                         "order": self.public_vps_order(order)}
        details = svc.get("serviceDetails") or {}
        order["render_service_id"] = svc.get("id")
        order["service_url"] = details.get("url") or svc.get("url")
        order["status"] = "provisioning"  # deploy running; refresh -> live
        self._ensure_railway_relay_locked(order)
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
        raw_disk = payload.get("disk_gb")
        if raw_disk is None or raw_disk == "":
            raw_disk = 5
        if isinstance(raw_disk, bool) or (
                isinstance(raw_disk, float) and not raw_disk.is_integer()):
            # int(10.9) would silently sell a 10 GB disk instead.
            return 400, {"ok": False, "error": "disk_gb must be a whole number"}
        try:
            disk_gb = int(raw_disk)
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
        generate = _flag(payload, "generate_password")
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
            elif _flag(payload, "comp", True):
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
        created_pw = None
        with self.lock:
            exists = target in self._load()["users"]
        if not exists:
            # One-click assign: SSH-only users (e.g. bandit) may have no
            # panel account yet — create it instead of dead-ending 404.
            code, obj = self.admin_create_user(
                {"username": target, "plan": "free",
                 "generate_password": True}, actor=actor)
            if code not in (200, 201):
                return code, obj
            created_pw = obj.get("generated_password")
        code, obj = self.buy_vps(target, payload, admin_assign=True,
                                 actor=actor)
        if created_pw:
            obj["panel_user_created"] = target
            obj["generated_panel_password"] = created_pw
        return code, obj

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
                if R.service_is_suspended(svc):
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
                if getattr(exc, "status", None) == 404 or \
                        "HTTP 404" in str(exc):
                    # Service deleted outside panel (e.g. fresh reset):
                    # mark order deleted cleanly, stop error spam/retries.
                    order["status"] = "deleted"
                    order["error"] = None
                    order["relay_error"] = None
                    order["termius"] = None
                    self.logger(f"VPS order marked deleted (Render service "
                                f"gone) order={order.get('id')} "
                                f"service={service_id}")
                    return
                order["error"] = R.sanitize_error(
                    str(exc), R.render_config()["api_key"])
        self._ensure_railway_relay_locked(order)
        if order.get("service_url") and order.get("status") != "suspended":
            child = R.fetch_child_status(order["service_url"],
                                         transport=self.child_transport)
            endpoint = R.child_termius_endpoint(child)
            if endpoint and not ((order.get("termius") or {}).get("provider") == "railway"
                                 and endpoint.get("provider") != "railway"):
                order["termius"] = endpoint
                order["status"] = "live"
                order["error"] = None
            elif endpoint:
                order["status"] = "live"
                order["error"] = None

    def ensure_all_relays(self) -> int:
        """Auto-migrate live/provisioning orders to fixed Railway relay
        without waiting for a Refresh tap. Returns orders attempted."""
        with self.lock:
            data = self._load()
            n = 0
            for order in data["vps_orders"].values():
                if order.get("status") in ("live", "provisioning", "suspended"):
                    self.logger(f"VPS auto-relay check order={order.get('id')} status={order.get('status')}")
                    self._refresh_order_locked(order); n += 1
            if n:
                self._save(data)
            return n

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
                "railway_configured": RW.configured(),
                "railway_setup": "" if RW.configured() else RW.SETUP_NOTE,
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
                if action in ("suspend", "resume") and not service_id:
                    # Nothing provisioned yet: flipping the status here
                    # (e.g. pending -> provisioning via resume) strands
                    # the order where approve can no longer provision it.
                    return 409, {"ok": False, "error":
                                 "no Render service yet — approve/provision "
                                 "it first, or delete the order"}
                if action in ("suspend", "resume") \
                        and order.get("status") == "deleted":
                    return 409, {"ok": False, "error":
                                 "this VPS was deleted; it cannot be "
                                 "suspended or resumed"}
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
                if action == "delete" and order.get("relay_service_id") \
                        and (RW.configured() or self.railway_client is not None):
                    try:
                        self._railway_client().delete_service(order["relay_service_id"])
                    except Exception:
                        pass
                order["status"] = {"suspend": "suspended", "resume": "provisioning",
                                   "delete": "deleted"}[action]
                if action == "delete":
                    order["termius"] = None
                    order["relay_service_id"] = None
                    order["relay_token"] = None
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
                expires = float(payload["expires"])
            except (TypeError, ValueError):
                return None, "expires must be a unix timestamp"
            # NaN/inf (JSON accepts both) would store invalid JSON and
            # make the paid plan never expire; cap at ~10 years out.
            if not math.isfinite(expires) \
                    or expires > time.time() + 3650 * 86400:
                return None, "expires must be a unix timestamp within 10 years"
            return expires, None
        try:
            days = float(payload.get("days") or 30)
        except (TypeError, ValueError):
            return None, "days must be a number"
        if not math.isfinite(days) or days <= 0 or days > 3650:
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
        generate = _flag(payload, "generate_password") or not password
        if password is not None and not isinstance(password, str):
            return 400, {"ok": False, "error": "password must be a string"}
        if password and _flag(payload, "generate_password"):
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
        raw_suspended = payload.get("suspended", True)
        if isinstance(raw_suspended, bool):
            suspended = raw_suspended
        elif isinstance(raw_suspended, str) and raw_suspended.strip().lower() in (
                "true", "1", "yes", "on", "false", "0", "no", "off"):
            # bool("false") is True: a form-encoded unsuspend must not suspend.
            suspended = raw_suspended.strip().lower() in ("true", "1", "yes", "on")
        elif type(raw_suspended) is int and raw_suspended in (0, 1):
            suspended = bool(raw_suspended)
        else:
            return 400, {"ok": False, "error": "suspended must be true or false"}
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
            live_orders = [o for o in data["vps_orders"].values()
                           if o.get("user") == name
                           and o.get("status") != "deleted"]
            if live_orders:
                # Deleting the user would orphan a (possibly paid, still
                # billing) Render service, and a later re-register of the
                # same name would inherit the order + Termius endpoint.
                return 409, {"ok": False, "error":
                             "user has a dedicated VPS order — delete that "
                             "VPS service first, then delete the user"}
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
PANEL_CSS = gwui.CSS  # shared COMMANDOR VPS STUDIO design system (gwui.py)

# Panel-only additions on top of the shared Studio CSS (gwui.CSS untouched):
# inline field errors, empty states, usage bars, order timeline, numbered
# connection steps, graph axis captions, sortable headers, mobile/focus fixes.
PANEL_EXTRA_CSS = """
.field-err{display:none;color:#fb7185;font-size:11px;margin-top:5px;line-height:1.5}
.field-err.show{display:block}
.inp[aria-invalid="true"]{border-color:#f43f5e;box-shadow:0 0 0 2px rgb(244 63 94/.15)}
.empty{display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:40px 20px;color:var(--muted);line-height:1.6}
.empty b{color:#e5e7eb;display:block;margin-bottom:4px;font-size:12px;font-weight:600}
.usagebars{margin-top:10px;display:grid;gap:8px;max-width:624px}
.usagebar-row{font-size:12px;color:var(--muted)}
.usagebar-row .row{margin-bottom:4px}
.usagebar{height:6px;background:var(--panel2);border-radius:99px;overflow:hidden}
.usagebar i{display:block;height:100%;border-radius:99px;background:var(--accent);transition:width .3s}
.usagebar i.warn{background:#f59e0b}
.timeline{display:flex;gap:0;list-style:none;margin:12px 0 4px;padding:0;flex-wrap:wrap}
.timeline li{flex:1;min-width:96px;text-align:center;color:var(--muted);font-size:11px;font-weight:500;position:relative;padding-top:18px}
.timeline li:before{content:"";position:absolute;top:4px;left:50%;transform:translateX(-50%);width:9px;height:9px;border-radius:50%;background:var(--panel);border:2px solid var(--line2)}
.timeline li:after{content:"";position:absolute;top:8px;left:calc(-50% + 8px);right:calc(50% + 8px);height:2px;background:var(--line)}
.timeline li:first-child:after{display:none}
.timeline li.done{color:#34d399}.timeline li.done:before{background:var(--accent);border-color:var(--accent)}
.timeline li.done:after{background:var(--accent)}
.timeline li.current{color:var(--txt);font-weight:600}
.timeline li.current:before{border-color:var(--accent);box-shadow:0 0 0 3px rgb(246 130 31/.18)}
.connsteps{margin:10px 0 10px 20px;padding:0;line-height:1.75;color:var(--muted);font-size:13px}
.connsteps b,.connsteps code{color:var(--txt)}
.graphmeta{display:flex;justify-content:space-between;gap:8px;font-size:10px;color:var(--faint);margin-top:6px;font-family:var(--mono)}
.sortbtn{background:none;border:0;color:inherit;font:inherit;cursor:pointer;padding:2px 0;text-transform:inherit;letter-spacing:inherit}
.sortbtn:hover{color:var(--txt)}
.buysummary{border:1px solid rgb(124 58 13/.6);background:rgb(67 29 4/.25);border-radius:12px;padding:16px;margin-top:16px;line-height:1.7;font-size:13px}
.relayline{font-size:13px;margin:6px 0}
.btn[aria-busy="true"]{opacity:.65;cursor:wait}
#console{max-height:420px;overflow:auto}
.authwrap{max-width:360px;margin:48px auto;width:100%}
.authwrap .card{padding:24px}
"""


def _ui_js_tag() -> str:
    """Shared gwui toast/copy/busy helpers (window.gwToast/gwCopy/gwBusy)
    when gwui provides UI_JS; empty string otherwise. Panel JS always
    feature-detects them and falls back to its own message elements."""
    js = getattr(gwui, "UI_JS", "") or ""
    if not isinstance(js, str) or not js.strip():
        return ""
    return js if "<script" in js else f"<script>{js}</script>"



def _page(title: str, body: str) -> str:
    return (gwui.head(title) + "<body>" + gwui.topnav()
            + f"<div class=\"wrap\">{body}" + gwui.footer()
            + "</div></body></html>")


def render_landing_hero() -> str:
    """Landing hero only (what it is + primary CTA). gwweb orders the
    full page: hero, live status/connect, plans, dedicated, how it
    works, features, signup request, FAQ, footer."""
    ident = C.instance_identity()
    if ident["is_child"]:
        alloc = C.allocated_specs()
        specs = (f"{alloc['cpu_cores']} CPU · "
                 f"{C.format_bytes(alloc['ram_total_bytes'])} RAM · "
                 f"{C.format_bytes(alloc['disk_total_bytes'])} disk"
                 if alloc["label"] == "allocated" else "dedicated instance")
        plan = (f" · {_esc(ident['plan_name'])}" if ident.get("plan_name")
                else "")
        return f"""
<section class="card hero" id="home" style="margin-bottom:16px">
  <h1>{_esc(ident['brand'])} <span>VPS</span></h1>
  <div class="sub" style="font-size:16px;color:var(--txt)">Your dedicated VPS{plan} — {specs}.</div>
  <div class="sub">This is your own instance at <b>{_esc(ident['web_host'])}</b>:
  Terminal · File Explorer · Hosting · Monitor, with your SSH login and
  Termius endpoint in the panel. Allocated specs only — no shared-host numbers.</div>
  <div class="row" style="justify-content:flex-start;margin-top:14px">
    <a class="btn pr" href="/panel">Open my panel</a>
    <a class="btn" href="/login">Login</a>
    <a class="btn" href="/#connect">Termius connect</a>
  </div>
</section>
"""
    reg = registration_enabled()
    cta = ('<a class="btn pr" href="/register">Create free account</a>' if reg
           else '<span class="tag bad">Registration disabled</span>')
    return f"""
<section class="card hero" id="home" style="margin-bottom:16px">
  <h1>COMMANDOR <span>VPS STUDIO</span></h1><div class="sub" style="font-size:16px;color:var(--txt)">Your SSH VPS + bot servers, one clean studio: Terminal · File Explorer · Hosting · Monitor.</div>
  <div class="sub">Create an account, choose a plan, launch an isolated SSH VPS or a 24/7 bot
  server (Discord / Telegram / Python / Node / Bash / static), then control it from the panel:
  start, stop, live console, file manager and env vars. Or buy a <b>dedicated VPS</b>:
  your own instance with chosen CPU/RAM/disk specs. Honest plans — no fake terabytes.</div>
  <div class="row" style="justify-content:flex-start;margin-top:14px">
    {cta}
    <a class="btn" href="/#plans">See plans</a>
    <a class="btn" href="/#connect">How to connect</a>
  </div>
</section>
"""


def render_landing_plans() -> str:
    """Shared plans, single source: PLANS. Empty on a child instance."""
    if C.instance_identity()["is_child"]:
        return ""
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
    return f"""
<section class="landing-section" id="plans"><h2>Plans (shared)</h2>
<div class="sub">Shared hosting on this gateway — SSH VPS + bot servers in one panel.
Start free, upgrade when you need more servers or storage.</div>
<div class="grid">{''.join(cards)}</div>{pay_html}</section>
"""


def render_landing_dedicated() -> str:
    """Dedicated VPS catalog, single source: gwrender.public_catalog().
    Empty on a child instance (it already is a dedicated VPS)."""
    if C.instance_identity()["is_child"]:
        return ""
    disks = R.DISK_CHOICES_GB
    disk_txt = f"{min(disks)}-{max(disks)} GB"
    vps_cards = []
    for key, spec in R.public_catalog().items():
        vps_cards.append(
            f"<div class='card' style='margin-top:0'><h2>{_esc(spec['label'])} VPS</h2>"
            f"<div class='price' style='font-size:28px;font-weight:800'>${spec['price_usd']}"
            f"<span class='sub'>/30 days</span></div><div class='sub'>{_esc(spec['cpu'])} · "
            f"{spec['ram_mb']} MB RAM<br>Disk {disk_txt} · your own dedicated instance<br>"
            f"SSH password or key · Termius endpoint</div>"
            f"<div style='margin-top:12px'><a class='btn pr' href='/panel'>Buy {_esc(spec['label'])}</a></div></div>")
    return f"""
<section class="landing-section" id="dedicated"><h2>Dedicated VPS — choose your specs</h2>
<div class="sub">Your own instance, not shared: its own disk, panel and SSH login,
with the CPU/RAM you pick. Prices are per 30 days; payment details are under Plans above.</div>
<div class="grid">{''.join(vps_cards)}</div></section>
"""


def render_landing_how() -> str:
    if C.instance_identity()["is_child"]:
        steps = [
            ("Log in to your panel",
             "Open <a href='/panel'>your panel</a> with the username and password "
             "you were given (plus your authenticator code if 2FA is on)."),
            ("Copy the current SSH endpoint",
             "In Terminal / Hosting, copy the current Termius host and port. "
             "The free relay address can change when it reconnects, so always "
             "copy the current one instead of reusing an old saved host."),
            ("Connect and control",
             "Add the host in Termius with your SSH password or key, then use "
             "the panel for Monitor, File Explorer and Hosting."),
        ]
    else:
        steps = [
            ("Create your account",
             "<a href='/register'>Register free</a>, then log in to the panel. "
             "Paid plans and dedicated VPS are activated manually by the admin after payment."),
            ("Launch a server",
             "In Hosting, create an SSH VPS or a bot server from a template, "
             "or buy a dedicated VPS with your chosen specs."),
            ("Connect with Termius",
             "Copy the current host/port from the panel (or <a href='/#connect'>Connect</a> "
             "below) into Termius — no extra app on your phone or PC. The free relay "
             "address can change on reconnect, so always copy the current one."),
        ]
    cards = "".join(
        f"<div class='step'><div class='n'>{i}</div><h3>{title}</h3>"
        f"<div class='sub'>{text}</div></div>"
        for i, (title, text) in enumerate(steps, 1))
    return f"""
<section class="landing-section" id="how"><h2>How it works</h2>
<div class="steps">{cards}</div></section>
"""


def render_landing_features() -> str:
    child = C.instance_identity()["is_child"]
    templates = " · ".join(_esc(t["label"]) for t in TEMPLATES.values())
    feats = [
        ("Terminal", "Termius-ready SSH (password or key) plus a live bot console in the panel."),
        ("File Explorer", "Browse, edit and upload files for your bot servers without leaving the panel."),
        ("Hosting", "Start, stop and restart servers, set env vars and startup commands, auto-restart on crash."),
        ("Monitor", "Allocated CPU/RAM/disk, graphs and processes — real numbers for your instance, not the shared host."),
        ("Security", "Panel login with optional authenticator 2FA and recovery codes; isolated accounts with quotas."),
    ]
    if not child:
        feats.append(("Templates", templates))
    cards = "".join(
        f"<div class='card' style='margin-top:0'><h2 class='plain'>{_esc(t)}</h2>"
        f"<div class='sub'>{text}</div></div>" for t, text in feats)
    return f"""
<section class="landing-section" id="features"><h2>Features</h2>
<div class="grid">{cards}</div></section>
"""


def render_landing_faq() -> str:
    if C.instance_identity()["is_child"]:
        items = [
            ("Is this my own VPS?",
             "Yes — this address is your dedicated instance with its own panel, "
             "disk and SSH login. The specs shown are your allocated specs."),
            ("Why did my Termius host/port change?",
             "The free public relay address can rotate when it reconnects. "
             "Your web/panel address stays the same; for SSH always copy the "
             "current host and port from this page or your panel."),
            ("Password or key?",
             "Either: SSH accepts your password or your public key. Panel login "
             "can also require an authenticator code if you enabled 2FA."),
        ]
    else:
        items = [
            ("Shared plan or dedicated VPS — what is the difference?",
             "Shared plans run your SSH VPS / bot servers on this gateway under "
             "a server + storage quota. A dedicated VPS is a brand-new instance "
             "of your own with chosen CPU/RAM/disk, its own panel and SSH login."),
            ("How do I pay?",
             "Payment is manual: pay the admin using the payment info under "
             "Plans, and your plan or dedicated VPS is activated after payment. "
             "Prices are per 30 days."),
            ("Why can the Termius host/port change?",
             "The easy Termius endpoint uses a free public relay, so its "
             "host/port can rotate when it reconnects — always copy the current "
             "one from Connect above or your panel. The stable SSH address "
             "works via the cloudflared / tailnet fallbacks listed there."),
            ("Do I get root or apt?",
             "No root and no apt/sudo inside. Accounts are isolated with quotas; "
             "use pip install --user / npm --prefix ~/.local for extra tools. "
             "Tools like git, python3, node, nano and neofetch are preinstalled."),
            ("Panel account vs SSH account request?",
             "Registering creates a panel account for SSH VPS + bot hosting. "
             "The request form below asks the admin for a key-only SSH account "
             "on this gateway; it needs admin approval before you can log in."),
        ]
    body = "".join(
        f"<details class='faq'><summary>{_esc(q)}</summary>"
        f"<div class='sub'>{a}</div></details>" for q, a in items)
    return f"""
<section class="landing-section" id="faq"><h2>FAQ</h2>{body}</section>
"""


def render_landing_section() -> str:
    """All landing marketing sections in logical order (gwweb interleaves
    live status/connect after the hero and the signup request before FAQ)."""
    return (render_landing_hero() + render_landing_plans()
            + render_landing_dedicated() + render_landing_how()
            + render_landing_features() + render_landing_faq())


def render_auth_page(mode: str) -> str:
    is_login = mode == "login"
    if not is_login and not registration_enabled():
        return _page("Registration disabled · " + gwui.brand(), f"""
<style>{PANEL_EXTRA_CSS}</style>
<div class="card" style="max-width:408px;margin:48px auto;padding:24px">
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
<style>{PANEL_EXTRA_CSS}</style>
<div class="card" style="max-width:408px;margin:48px auto;padding:24px">
  <h1>{title}</h1>
  <div class="sub">{_esc(gwui.brand())} · {_esc(C.instance_identity()["web_host"])}</div>
  <div class="sub" style="margin-top:6px">{'Welcome back — log in to your panel (Monitor · Hosting · Terminal · File Explorer).' if is_login else 'Create your free panel account for SSH VPS + bot servers. You can upgrade or buy a dedicated VPS later.'}</div>
  <form id="authForm" novalidate>
    <label for="username">Username</label>
    <input class="inp" id="username" pattern="[a-z_][a-z0-9_-]{{0,31}}" required autocomplete="username" aria-describedby="usernameErr">
    <div class="field-err" id="usernameErr" role="alert"></div>
    <label for="password">Password</label>
    <input class="inp" id="password" type="password" required minlength="8" aria-describedby="passwordErr"
           autocomplete="{'current-password' if is_login else 'new-password'}">
    <div class="field-err" id="passwordErr" role="alert"></div>
    <div style="margin-top:16px"><button class="btn pr" id="authBtn" type="submit" style="width:100%">{title}</button></div>
    <div id="msg" class="msg" role="status" aria-live="polite"></div>
  </form>
  <form id="twofaForm" style="display:none" novalidate>
    <label for="twofaCode">Authenticator code</label>
    <input class="inp" id="twofaCode" inputmode="numeric" autocomplete="one-time-code" aria-describedby="twofaErr"
           placeholder="123456 or recovery code">
    <div class="field-err" id="twofaErr" role="alert"></div>
    <div class="sub" style="margin-top:8px">Enter the 6-digit code from your authenticator
    app, or one of your recovery codes.</div>
    <div style="margin-top:16px"><button class="btn pr" id="twofaBtn" type="submit" style="width:100%">Verify & login</button></div>
    <div id="msg2" class="msg" role="status" aria-live="polite"></div>
  </form>
  <div class="sub" style="margin-top:14px">{other} · <a href="/">Home</a></div>
</div>
{_ui_js_tag()}
<script>
var pendingToken=null,AUTH_BUSY=false;
function $(id){{return document.getElementById(id);}}
function toast(t,ok){{try{{if(window.gwToast)window.gwToast(t,ok?"success":"error");}}catch(e){{}}}}
function setMsg(id,t,ok){{var m=$(id);m.className="msg "+(ok?"ok":"err");m.textContent=t;toast(t,ok);}}
function fieldErr(inputId,errId,t){{var e=$(errId),i=$(inputId);
  if(e){{e.textContent=t||"";e.className="field-err"+(t?" show":"");}}
  if(i){{if(t)i.setAttribute("aria-invalid","true");else i.removeAttribute("aria-invalid");}}
  return !t;}}
function busy(btn,on,label){{if(!btn)return;
  /* manual busy state; gwBusy(btn,label,promise) is used in the panel */
  if(on){{btn.dataset.orig=btn.textContent;btn.disabled=true;btn.setAttribute("aria-busy","true");
    if(label)btn.textContent=label;}}
  else{{btn.disabled=false;btn.removeAttribute("aria-busy");
    if(btn.dataset.orig)btn.textContent=btn.dataset.orig;}}}}
function postJson(url,body){{
  return fetch(url,{{method:'POST',headers:{{'Content-Type':'application/json','X-Panel-Request':'1'}},
    body:JSON.stringify(body)}})
  .then(function(r){{return r.json().catch(function(){{return{{}};}}).then(function(j){{return{{s:r.status,j:j}};}});}});
}}
$('authForm').addEventListener('submit',function(e){{
  e.preventDefault();if(AUTH_BUSY)return;
  var user=$('username').value.trim().toLowerCase(),pw=$('password').value,valid=true;
  if(!/^[a-z_][a-z0-9_-]{{0,31}}$/.test(user)){{fieldErr('username','usernameErr','Use lowercase letters, digits, _ or - (start with a letter or _).');valid=false;}}
  else fieldErr('username','usernameErr','');
  if(pw.length<8){{fieldErr('password','passwordErr','Password must be at least 8 characters.');valid=false;}}
  else fieldErr('password','passwordErr','');
  if(!valid){{(user&&pw.length>=8?$('username'):$('password')).focus();return;}}
  AUTH_BUSY=true;busy($('authBtn'),true,'Please wait…');
  postJson('{endpoint}', {{username:user,password:pw}})
  .then(function(x){{
    if(x.j.ok){{setMsg('msg','✓ Success — opening your panel…',true);location.href='/panel';return;}}
    AUTH_BUSY=false;busy($('authBtn'),false);
    if(x.j.need_2fa && x.j.pending_token){{
      pendingToken=x.j.pending_token;
      $('authForm').style.display='none';$('twofaForm').style.display='block';
      setMsg('msg2','Password accepted — now enter your authenticator code.',true);
      $('twofaCode').focus();
    }}else setMsg('msg','✗ '+(x.j.error||('HTTP '+x.s))+' — check your details and try again.');}})
  .catch(function(){{AUTH_BUSY=false;busy($('authBtn'),false);
    setMsg('msg','✗ Network error — check your connection and try again.');}});
}});
$('twofaForm').addEventListener('submit',function(e){{
  e.preventDefault();if(AUTH_BUSY)return;
  var code=$('twofaCode').value.trim();
  if(!code){{fieldErr('twofaCode','twofaErr','Enter the 6-digit authenticator code or a recovery code.');$('twofaCode').focus();return;}}
  fieldErr('twofaCode','twofaErr','');
  AUTH_BUSY=true;busy($('twofaBtn'),true,'Verifying…');
  postJson('/panel/api/login/2fa',{{pending_token:pendingToken,code:code}})
  .then(function(x){{
    if(x.j.ok){{setMsg('msg2','✓ Verified — opening your panel…',true);location.href='/panel';return;}}
    AUTH_BUSY=false;busy($('twofaBtn'),false);
    setMsg('msg2','✗ '+(x.j.error||('HTTP '+x.s)));}})
  .catch(function(){{AUTH_BUSY=false;busy($('twofaBtn'),false);
    setMsg('msg2','✗ Network error — check your connection and try again.');}});
}});
</script>"""
    return _page(title + " · " + gwui.brand(), body)


DASHBOARD_JS = r"""
"use strict";
function $(id){return document.getElementById(id);}
function esc(s){var d=document.createElement("span");d.textContent=(s==null?"":String(s));
  /* innerHTML escapes &<> only; quotes must go too, esc() is used inside
     value="..." attributes and onclick='fn("...")' / loadFiles('...') */
  return d.innerHTML.replace(/"/g,"&quot;").replace(/'/g,"&#39;");}
function fmtBytes(n){n=+n||0;var u=["B","KB","MB","GB"];var i=0;while(n>=1024&&i<3){n/=1024;i++;}return n.toFixed(1)+" "+u[i];}
var ME=null,SERVERS=[],CURRENT=null,VPS_ORDERS=[],VPS_CATALOG={},VPS_DISKS=[5,10,25];
function api(path,method,body){
  var o={method:method||"GET",headers:{"Content-Type":"application/json","X-Panel-Request":"1"}};
  if(body!==undefined)o.body=JSON.stringify(body);
  return fetch(path,o).then(function(r){return r.json().catch(function(){return{};})
    .then(function(j){return{s:r.status,j:j};});});
}
function toast(t,ok){try{if(window.gwToast)window.gwToast(t,ok?"success":"error");}catch(e){}}
function msg(t,ok){var m=$("msg");if(m){m.textContent=t||"";m.className="msg "+(ok?"ok":"err");}
  if(t)toast(t,ok);}
/* Double-submit guard + loading state. Uses gwui.gwBusy when present,
   always also disables the button itself so it works standalone. */
function withBusy(btn,label,fn){
  if(btn&&btn.dataset&&btn.dataset.busy)return Promise.resolve();
  if(btn&&window.gwBusy){
    return window.gwBusy(btn,label||"Working…",fn).catch(function(){
      msg("✗ network error — check your connection and try again");});}
  var orig=btn?btn.textContent:"";
  if(btn){btn.dataset.busy="1";btn.disabled=true;btn.setAttribute("aria-busy","true");
    if(label)btn.textContent=label;}
  function done(){if(btn){delete btn.dataset.busy;btn.disabled=false;
    btn.removeAttribute("aria-busy");if(label)btn.textContent=orig;}}
  return Promise.resolve().then(fn).then(function(r){done();return r;},
    function(){done();msg("✗ network error — check your connection and try again");});
}
function fieldErr(inputId,errId,t){var e=$(errId),i=$(inputId);
  if(e){e.textContent=t||"";e.className="field-err"+(t?" show":"");}
  if(i){if(t)i.setAttribute("aria-invalid","true");else i.removeAttribute("aria-invalid");}
  return !t;}
function daysLeft(ts){if(!ts)return null;return Math.ceil((ts*1000-Date.now())/86400000);}
function expiryText(ts,label){var d=daysLeft(ts);if(d===null)return "";
  var date=new Date(ts*1000).toLocaleDateString();
  if(d<0)return label+" expired "+date;
  if(d===0)return label+" expires today ("+date+")";
  if(d===1)return label+" expires tomorrow ("+date+")";
  return label+" expires in "+d+" days ("+date+")";}
function statusBadge(st){
  var map={running:["● Running","tag ok"],active:["● Active — SSH ready","tag ok"],
    stopped:["■ Stopped","tag"],live:["● Live","tag ok"],
    pending_payment:["◐ Pending payment","tag"],awaiting_setup:["◐ Awaiting setup","tag"],
    provisioning:["◐ Provisioning","tag"],failed:["✗ Failed","tag bad"],
    suspended:["✗ Suspended","tag bad"],deleted:["Deleted","tag bad"]};
  var m=map[st]||[st||"unknown","tag"];
  return "<span class='"+m[1]+"'>"+esc(m[0])+"</span>";}
function emptyHtml(title,hint,btnHtml){
  return "<div class='empty'><b>"+esc(title)+"</b>"+esc(hint)+
    (btnHtml?"<div style='margin-top:12px'>"+btnHtml+"</div>":"")+"</div>";}
function usageBar(label,used,limit,usedText,limitText){
  var pct=limit>0?Math.min(100,Math.round(used/limit*100)):0;
  return "<div class='usagebar-row'><div class='row'><span>"+esc(label)+"</span><span>"+
    esc(usedText)+" / "+esc(limitText)+(limit>0?" ("+pct+"%)":"")+"</span></div>"+
    "<div class='usagebar' role='progressbar' aria-label='"+esc(label)+"' aria-valuenow='"+pct+
    "' aria-valuemin='0' aria-valuemax='100'><i class='"+(pct>=85?"warn":"")+
    "' style='width:"+pct+"%'></i></div></div>";}
function renderUsageBars(){
  var el=$("usageBars");if(!el||!ME)return;
  var quota=ME.limits.quota_mb*1024*1024;
  el.innerHTML=
    usageBar("Servers used",ME.servers_used,ME.is_owner?0:ME.limits.servers,
      String(ME.servers_used),ME.is_owner?"unlimited (Owner)":String(ME.limits.servers))+
    usageBar("Storage quota",ME.usage_bytes,quota,fmtBytes(ME.usage_bytes),ME.limits.quota_mb+" MB")+
    (ME.plan_expires?"<div class='usagebar-row'>"+esc(expiryText(ME.plan_expires,"Plan"))+"</div>":"");
}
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
        (ME.plan_expires?" · "+expiryText(ME.plan_expires,"plan"):""));
    renderUsageBars();
    $("plansCard").style.display=ME.is_owner?"none":"block";
    $("payInfo").textContent=ME.is_owner?"Owner — unlimited plan, no upgrade needed."
      :(ME.payment_info?("Upgrade: "+ME.payment_info+" — admin activates manually after payment.")
      :"Paid plans are activated manually by the admin after payment.");
    if($("sideUser"))$("sideUser").textContent=ME.username+"@"+location.hostname;
    render2fa();
    renderVps();
    renderServers();
    renderTerminal();
    updateBuySummary();
  }).catch(function(){msg("✗ could not load your panel — check connection and refresh");});
}
function vpsTimeline(o){
  var stage=o.status==="live"?2:(o.status==="pending_payment"?0:1);
  var labels=["Ordered","Provisioning","Live"];
  var sub=o.status==="pending_payment"?"waiting for payment":
    o.status==="awaiting_setup"?"owner setup pending":
    o.status==="failed"?"failed — see error below":
    o.status==="suspended"?"suspended":o.status==="deleted"?"deleted":"";
  return "<ol class='timeline' aria-label='Dedicated VPS status'>"+labels.map(function(l,i){
    var cls=i<stage||o.status==="live"?"done":(i===stage?"current":"");
    return "<li class='"+cls+"'"+(cls==="current"?" aria-current='step'":"")+">"+l+
      (i===stage&&sub?"<br><span class='sub'>"+esc(sub)+"</span>":"")+"</li>";}).join("")+"</ol>";
}
function connDetailsText(t){
  return "Host: "+t.host+"\nPort: "+t.port+"\nUsername: "+t.username+
    "\nAuth: SSH password or key\n\nssh -p "+t.port+" "+t.username+"@"+t.host;}
function copyOrderConn(id,btn){var o=(VPS_ORDERS||[]).filter(function(x){return x.id===id;})[0];
  if(o&&o.termius)copyText(connDetailsText(o.termius),"connection details copied",btn);}
function copyServerConn(id,btn){var sv=(SERVERS||[]).filter(function(x){return x.id===id;})[0];
  var t=sv&&sv.connect?sv.connect.termius:null;
  if(t&&t.host)copyText(connDetailsText(t),"connection details copied",btn);
  else msg("relay endpoint not ready yet — refresh in a few seconds");}
function updateBuySummary(){
  var el=$("vpsBuySummary");if(!el)return;
  var key=$("vpsPlan")?$("vpsPlan").value:"",p=VPS_CATALOG[key];
  if(!p){el.innerHTML="<b>Order summary</b><div class='sub'>Choose specs above — price and disk update here before you confirm.</div>";return;}
  var disk=$("vpsDisk")?$("vpsDisk").value:"",user=$("vpsUser")?$("vpsUser").value.trim():"";
  el.innerHTML="<b>Order summary</b>"+
    "<div>"+esc(p.label)+" dedicated VPS · "+esc(p.cpu)+" · "+esc(p.ram_mb)+" MB RAM</div>"+
    "<div>Disk: "+esc(disk)+" GB (included)"+(user?" · SSH user: <code>"+esc(user)+"</code>":"")+"</div>"+
    "<div style='font-size:18px'><b>Total: $"+esc(p.price_usd)+" / 30 days</b></div>"+
    "<div class='sub'>Payment is manual — after buying, pay the owner and your instance is provisioned. Max 1 dedicated VPS per customer.</div>";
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
  $("vpsCards").innerHTML=cards||emptyHtml("No dedicated VPS plans available",
    "The catalog is empty right now — check back later or ask the owner.");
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
    html+="<div class='card'><div class='row'><strong>"+esc(o.label||o.plan)+" dedicated VPS</strong>"+
      statusBadge(o.status)+"</div>"+vpsTimeline(o)+
      "<div class='sub'>"+esc(o.cpu)+" · "+esc(o.ram_mb)+" MB RAM · "+esc(o.disk_gb)+" GB disk · $"+esc(o.price_usd)+"/30 days"+
      (o.expires_at?" · "+esc(expiryText(o.expires_at,"VPS")):"")+"</div>";
    if(o.termius){
      html+="<div class='sub'><b>Termius easy connect</b> — no apps:</div><pre>Host: "+esc(o.termius.host)+
        "\nPort: "+esc(o.termius.port)+"\nUsername: "+esc(o.termius.username)+
        "\nAuth: SSH password or key\n\nssh -p "+esc(o.termius.port)+" "+esc(o.termius.username)+"@"+esc(o.termius.host)+"</pre>"+
        "<button class='btn pr' onclick=\"copyOrderConn('"+esc(o.id)+"',this)\">Copy all connection details</button>"+
        (o.relay_note?"<div class='sub'>"+esc(o.relay_note)+"</div>":"");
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
      html+="<div style='margin-top:10px'><button class='btn' onclick=\"refreshVps('"+esc(o.id)+"',this)\">Refresh status</button></div>";
    html+="</div>";
  });
  $("vpsOrders").innerHTML=html||"<div class='card'>"+emptyHtml("No dedicated VPS yet",
    "Choose specs above, check the order summary, then Buy VPS. Your Termius host/port appears here once it is live.")+"</div>";
}
function selectVpsPlan(key){$("vpsPlan").value=key;updateBuySummary();
  $("vpsBuyCard").scrollIntoView({behavior:"smooth"});
  var b=$("vpsBuyBtn");if(b)b.focus({preventScroll:true});}
function refreshVps(id,btn){
  return withBusy(btn,"Refreshing…",function(){
    return api("/panel/api/vps/"+id+"/refresh","POST",{}).then(function(x){
      msg(x.j.ok?"✓ VPS status: "+x.j.order.status:(x.j.error||"refresh failed"),x.j.ok);
      return refresh();});});}
function buyVps(btn){
  var body={plan:$("vpsPlan").value,disk_gb:parseInt($("vpsDisk").value,10),
    ssh_username:$("vpsUser").value.trim().toLowerCase(),
    pubkey:$("vpsKey").value.trim()};
  if($("vpsPw").value)body.password=$("vpsPw").value;
  if($("vpsGenPw").checked)body.generate_password=true;
  var valid=true;
  if(!/^[a-z_][a-z0-9_-]{0,31}$/.test(body.ssh_username)){
    fieldErr("vpsUser","vpsUserErr","SSH username: lowercase letters, digits, _ or - (start with a letter or _).");valid=false;}
  else fieldErr("vpsUser","vpsUserErr","");
  if(body.password&&body.password.length<12){
    fieldErr("vpsPw","vpsAuthErr","SSH password must be at least 12 characters.");valid=false;}
  else if(!body.pubkey&&!body.password&&!body.generate_password){
    fieldErr("vpsPw","vpsAuthErr","Add an SSH public key, set a password (min 12 chars), or tick Generate.");valid=false;}
  else fieldErr("vpsPw","vpsAuthErr","");
  if(!valid){msg("fix the highlighted fields, then buy again");return;}
  var p=VPS_CATALOG[body.plan]||{};
  if(!confirm("Buy "+(p.label||body.plan)+" dedicated VPS — "+(p.cpu||"")+", "+
      (p.ram_mb||"")+" MB RAM, "+body.disk_gb+" GB disk, $"+(p.price_usd||"?")+"/30 days?"))return;
  return withBusy(btn||$("vpsBuyBtn"),"Creating order…",function(){
    return api("/panel/api/vps/buy","POST",body).then(function(x){
      if(x.j.generated_password){
        var out=$("vpsGenPwOut");out.style.display="block";
        out.textContent="Generated SSH password — save it now, shown once:\n"+x.j.generated_password;
      }
      if(x.j.ok){$("vpsPw").value="";
        msg("✓ VPS order created ("+x.j.order.status+") — pay the owner, then watch Ordered → Provisioning → Live below",true);}
      else msg("✗ "+(x.j.error||"buy failed")+" — nothing was charged, fix and retry");
      return refresh();});});
}
function renderServers(){
  var html="";
  SERVERS.forEach(function(s){
    html+="<div class='card'><div class='row'><strong>"+esc(s.name)+"</strong>"+statusBadge(s.status)+"</div>"+
      "<div class='sub'>"+esc(s.type)+(s.template?" · "+esc(s.template):"")+
      (s.pid?" · pid "+s.pid:"")+(s.usage_bytes!=null?" · "+fmtBytes(s.usage_bytes):"")+"</div>";
    if(s.type==="bot"){
      html+="<div class='row' style='justify-content:flex-start;margin-top:10px'>"+
        "<button class='btn pr' onclick=\"power('"+s.id+"','start',this)\""+(s.status==="running"?" disabled":"")+">Start</button>"+
        "<button class='btn' onclick=\"power('"+s.id+"','stop',this)\""+(s.status!=="running"?" disabled":"")+">Stop</button>"+
        "<button class='btn' onclick=\"power('"+s.id+"','restart',this)\">Restart</button>"+
        "<button class='btn' onclick=\"openServer('"+s.id+"')\">Console & files</button>"+
        "<button class='btn danger' onclick=\"delServer('"+s.id+"',this)\">Delete</button></div>"+
        "<label>Startup command</label><input class='inp mono' id='cmd-"+s.id+"' value=\""+esc(s.command)+"\">"+
        "<label>Env vars (KEY=value per line; existing: "+esc((s.env_keys||[]).join(", ")||"none")+" — values hidden, empty value deletes)</label>"+
        "<textarea class='inp mono' id='env-"+s.id+"' placeholder='BOT_TOKEN=...'></textarea>"+
        "<div class='field-err' id='seterr-"+s.id+"' role='alert'></div>"+
        "<div style='margin-top:8px'><button class='btn' onclick=\"saveSettings('"+s.id+"',this)\">Save command & env</button></div>";
    }else{
      var t=s.connect.termius||{};
      var termBlock=(t.host&&t.port)
        ? "Host: "+esc(t.host)+"\nPort: "+esc(t.port)+"\nUsername: "+esc(t.username)+"\nAuth: "+esc(t.auth||"SSH password or key")+"\n\n"+esc(s.connect.ssh)
        : esc(t.note||"public endpoint starting…");
      html+="<div class='sub'><b>Termius easy connect</b> — no Tailscale/cloudflared app:</div>"+
        "<pre>"+termBlock+(s.connect.tailscale?"\nTailnet: "+esc(s.connect.tailscale):"")+(s.connect.cloudflared?"\nFallback: "+esc(s.connect.cloudflared):"")+"</pre>"+
        "<div class='row' style='justify-content:flex-start'><button class='btn pr' onclick=\"copyServerConn('"+s.id+"',this)\">Copy all connection details</button>"+
        "<button class='btn' onclick=\"showView('terminal')\">Termius steps</button></div>"+
        (t.note?"<div class='sub'>"+esc(t.note)+"</div>":"")+
        "<div class='sub'>Password login: <b>"+(s.password_login?"ON — Termius username + password works":"OFF (key only)")+"</b></div>"+
        "<label>SSH password (min 12 chars; leave empty to keep current)</label>"+
        "<input class='inp' type='password' id='pw-"+s.id+"' autocomplete='new-password' placeholder='new SSH password' aria-describedby='pwerr-"+s.id+"'>"+
        "<div class='field-err' id='pwerr-"+s.id+"' role='alert'></div>"+
        "<div class='row' style='justify-content:flex-start;margin-top:8px'>"+
        "<button class='btn pr' onclick=\"saveSshPassword('"+s.id+"',this)\">Set password</button>"+
        "<button class='btn' onclick=\"generateSshPassword('"+s.id+"',this)\">Generate password</button>"+
        (s.password_login?"<button class='btn danger' onclick=\"disableSshPassword('"+s.id+"',this)\">Disable password login</button>":"")+
        "</div><pre class='mono' id='genpw-"+s.id+"' style='display:none'></pre>"+
        "<label>Replace SSH public key</label><textarea class='inp mono' id='key-"+s.id+"' placeholder='ssh-ed25519 AAAA...' aria-describedby='keyerr-"+s.id+"'></textarea>"+
        "<div class='field-err' id='keyerr-"+s.id+"' role='alert'></div>"+
        "<div class='row' style='justify-content:flex-start;margin-top:8px'>"+
        "<button class='btn' onclick=\"saveKey('"+s.id+"',this)\">Update key</button>"+
        "<button class='btn danger' onclick=\"delServer('"+s.id+"',this)\">Remove SSH VPS</button></div>"+
        "<div class='sub'>Removing deletes the SSH account; your home data folder is kept.</div>";
    }
    html+="</div>";
  });
  $("servers").innerHTML=html||"<div class='card'>"+emptyHtml("No servers yet",
    "Create your first bot server or SSH VPS with the form above — it appears here with Start/Stop and Termius details.",
    "<button class='btn pr' onclick=\"document.getElementById('cName').focus()\">Create a server</button>")+"</div>";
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
function setup2fa(btn){
  var body={};
  if(ME&&ME.twofa_enabled){
    body.password=$("twofaPw").value;body.code=$("twofaCode").value.trim();
    if(!body.password||!body.code){
      fieldErr("twofaPw","twofaDisableErr","Enter your password + current code below first, then Replace.");return;}
  }
  fieldErr("twofaPw","twofaDisableErr","");
  return withBusy(btn,"Preparing…",function(){
  return api("/panel/api/2fa/setup","POST",body).then(function(x){
    if(!x.j.ok){msg(x.j.error||"setup failed");return;}
    $("twofaSetup").style.display="block";
    $("twofaQr").innerHTML=x.j.qr_data_uri
      ?"<img alt='2FA QR code' style='background:#fff;padding:8px;border-radius:10px;width:200px;height:200px' src='"+x.j.qr_data_uri+"'>"
      :"<div class='sub'>QR unavailable — add the secret manually in your authenticator app.</div>";
    $("twofaSecret").textContent=x.j.secret;
    $("twofaUri").textContent=x.j.otpauth_uri;
    msg("scan the QR, then enter the 6-digit code to enable",true);
  });});
}
function enable2fa(btn){
  var code=$("twofaEnableCode").value.trim();
  if(!/^\d{6}$/.test(code)){fieldErr("twofaEnableCode","twofaEnableErr",
    "Enter the 6-digit code from your authenticator app.");$("twofaEnableCode").focus();return;}
  fieldErr("twofaEnableCode","twofaEnableErr","");
  return withBusy(btn,"Enabling…",function(){
  return api("/panel/api/2fa/enable","POST",{code:code}).then(function(x){
    if(!x.j.ok){msg(x.j.error||"enable failed");return;}
    $("twofaSetup").style.display="none";
    $("twofaRecovery").style.display="block";
    $("twofaRecoveryCodes").textContent=(x.j.recovery_codes||[]).join("\n");
    msg("✓ 2FA enabled — save your recovery codes now, they are shown once",true);
    return refresh();
  });});
}
function downloadRecoveryCodes(btn){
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
function copyRecoveryCodes(btn){
  var codes=$("twofaRecoveryCodes").textContent.trim();
  if(!codes){msg("no recovery codes to copy");return;}
  copyText(codes,"recovery codes copied",btn);
}
function disable2fa(btn){
  if(!$("twofaPw").value||!$("twofaCode").value.trim()){
    fieldErr("twofaPw","twofaDisableErr","Enter your password and a current authenticator/recovery code.");return;}
  fieldErr("twofaPw","twofaDisableErr","");
  if(!confirm("Disable 2FA? You will be logged out everywhere."))return;
  return withBusy(btn,"Disabling…",function(){
  return api("/panel/api/2fa/disable","POST",
      {password:$("twofaPw").value,code:$("twofaCode").value.trim()}).then(function(x){
    if(x.j.ok){msg("✓ 2FA disabled — logging you out",true);location.href="/login";}
    else msg("✗ "+(x.j.error||"disable failed"));
  });});
}
function power(id,action,btn){
  var label={start:"Starting…",stop:"Stopping…",restart:"Restarting…"}[action]||"Working…";
  return withBusy(btn,label,function(){
  return api("/panel/api/servers/"+id+"/"+action,"POST",{}).then(function(x){
    msg(x.j.ok?"✓ "+action+" ok":("✗ "+(x.j.error||action+" failed")),x.j.ok);
    return refresh().then(function(){if(CURRENT===id)loadLog();});});});}
function delServer(id,btn){if(!confirm("Delete this server? Bot workspace files are deleted."))return;
  return withBusy(btn,"Deleting…",function(){
  return api("/panel/api/servers/"+id+"/delete","POST",{}).then(function(x){
    msg(x.j.ok?"✓ "+(x.j.note||"deleted"):("✗ "+(x.j.error||"delete failed")),x.j.ok);
    if(CURRENT===id)CURRENT=null;
    return refresh();});});}
function saveSettings(id,btn){
  var cmd=$("cmd-"+id).value.trim(),env={},bad="";
  if(!cmd)bad="Startup command cannot be empty (e.g. python3 main.py).";
  $("env-"+id).value.split("\n").forEach(function(line){
    line=line.trim();if(!line)return;
    var i=line.indexOf("=");
    if(i<=0||!/^[A-Za-z_][A-Za-z0-9_]*$/.test(line.slice(0,i).trim()))
      bad="Env vars must be KEY=value per line (bad line: "+line.slice(0,40)+").";
    else env[line.slice(0,i).trim()]=line.slice(i+1).trim();});
  if(bad){fieldErr("cmd-"+id,"seterr-"+id,bad);return;}
  fieldErr("cmd-"+id,"seterr-"+id,"");
  return withBusy(btn,"Saving…",function(){
  return api("/panel/api/servers/"+id+"/settings","POST",
      {command:cmd,env:env}).then(function(x){
    msg(x.j.ok?"✓ saved — restart the server to apply":("✗ "+(x.j.error||"save failed")),x.j.ok);
    return refresh();});});}
function showGenerated(id,pw){
  if(!pw)return;
  var el=$("genpw-"+id);
  if(el){el.style.display="block";
    el.textContent="Generated SSH password — save it now, shown once:\n"+pw;}
  else msg("Generated SSH password — save it now, shown once:\n"+pw,true);
}
function saveSshPassword(id,btn){
  var pw=$("pw-"+id).value;
  if(pw.length<12){fieldErr("pw-"+id,"pwerr-"+id,
    "SSH password must be at least 12 characters.");$("pw-"+id).focus();return;}
  fieldErr("pw-"+id,"pwerr-"+id,"");
  return withBusy(btn,"Setting…",function(){
  return api("/panel/api/servers/"+id+"/ssh-password","POST",{password:pw}).then(function(x){
    msg(x.j.ok?"✓ SSH password set — Termius username + password works":("✗ "+(x.j.error||"failed")),x.j.ok);
    if(x.j.ok)return refresh();});});}
function generateSshPassword(id,btn){
  return withBusy(btn,"Generating…",function(){
  return api("/panel/api/servers/"+id+"/ssh-password","POST",{generate_password:true}).then(function(x){
    if(x.j.ok){msg("✓ SSH password generated — save it now, shown once",true);
      return refresh().then(function(){showGenerated(id,x.j.generated_password);});}
    else msg("✗ "+(x.j.error||"failed"));});});}
function disableSshPassword(id,btn){
  if(!confirm("Disable password login? SSH key login keeps working."))return;
  return withBusy(btn,"Disabling…",function(){
  return api("/panel/api/servers/"+id+"/ssh-password","POST",{disable_password:true}).then(function(x){
    msg(x.j.ok?"✓ password login disabled (key only)":("✗ "+(x.j.error||"failed")),x.j.ok);
    return refresh();});});}
function saveKey(id,btn){
  var key=$("key-"+id).value.trim();
  if(!/^(ssh-|ecdsa-|sk-)/.test(key)){fieldErr("key-"+id,"keyerr-"+id,
    "Paste a full SSH public key (starts with ssh-ed25519, ssh-rsa, ecdsa-… or sk-…).");
    $("key-"+id).focus();return;}
  fieldErr("key-"+id,"keyerr-"+id,"");
  return withBusy(btn,"Updating…",function(){
  return api("/panel/api/servers/"+id+"/ssh-key","POST",{pubkey:key}).then(function(x){
    msg(x.j.ok?"✓ SSH key updated":("✗ "+(x.j.error||"failed")),x.j.ok);
    return refresh();});});}
function openServer(id){CURRENT=id;$("consoleCard").style.display="block";$("filesCard").style.display="block";
  if($("filesHint"))$("filesHint").style.display="none";
  var sv=(SERVERS||[]).filter(function(x){return x.id===id;})[0];
  if($("consoleTitle"))$("consoleTitle").textContent="Bot console"+(sv?" · "+sv.name+" ("+sv.status+")":"");
  showView("terminal");loadLog();loadFiles("");}
var CONSOLE_CLEARED="";
function clearConsole(){CONSOLE_CLEARED=$("console").textContent;
  $("console").textContent="(view cleared — new output will appear here; the log file is untouched)";
  msg("console view cleared",true);}
function loadLog(){if(!CURRENT)return Promise.resolve();
  return api("/panel/api/servers/"+CURRENT+"/log").then(function(x){
    var text=(x.j.lines||[]).join("\n");
    if(CONSOLE_CLEARED&&text===CONSOLE_CLEARED)return;
    CONSOLE_CLEARED="";
    $("console").textContent=text||"(no output yet — start the server in Hosting, output appears here)";
    var auto=$("consoleAutoScroll");
    if(!auto||auto.checked)$("console").scrollTop=$("console").scrollHeight;
  }).catch(function(){$("console").textContent="(could not load log — check connection, then Refresh log)";});}
function loadFiles(path){if(!CURRENT)return Promise.resolve();
  return api("/panel/api/servers/"+CURRENT+"/files?path="+encodeURIComponent(path||"")).then(function(x){
    if(!x.j.ok){$("files").innerHTML=emptyHtml("Could not load files",
      x.j.error||"files failed","<button class='btn' onclick=\"loadFiles('')\">Retry</button>");
      msg("✗ "+(x.j.error||"files failed"));return;}
    var html="<div class='sub'>/"+esc(x.j.path==="."?"":x.j.path)+"</div>";
    if(!(x.j.entries||[]).length)
      html+=emptyHtml("This folder is empty",
        "Save a file below (e.g. main.py) or Upload ≤1MB, then Start the server in Hosting.");
    (x.j.entries||[]).forEach(function(e){
      html+="<div class='row'><span class='mono'>"+(e.dir?"📁 ":"")+esc(e.name)+
        " <span class='sub'>"+(e.dir?"":fmtBytes(e.size))+"</span></span><span>"+
        (e.dir?"<button class='btn' onclick=\"loadFiles('"+esc(e.path)+"')\">Open</button>"
              :"<button class='btn' onclick=\"readFile('"+esc(e.path)+"')\">Edit</button>")+
        " <button class='btn danger' onclick=\"delFile('"+esc(e.path)+"',this)\">Delete</button></span></div>";});
    $("files").innerHTML=html;}).catch(function(){
    $("files").innerHTML=emptyHtml("Could not load files","Network error.",
      "<button class='btn' onclick=\"loadFiles('')\">Retry</button>");});}
function readFile(path){api("/panel/api/servers/"+CURRENT+"/files/read?path="+encodeURIComponent(path))
  .then(function(x){if(!x.j.ok){msg(x.j.error||"read failed");return;}
    $("filePath").value=path;$("fileContent").value=x.j.content;});}
function writeFile(btn){
  if(!CURRENT){msg("pick a bot server in Hosting first");return;}
  var path=$("filePath").value.trim();
  if(!path){fieldErr("filePath","fileErr","Enter a file path first (e.g. main.py).");
    $("filePath").focus();return;}
  fieldErr("filePath","fileErr","");
  return withBusy(btn,"Saving…",function(){
  return api("/panel/api/servers/"+CURRENT+"/files/write","POST",
    {path:path,content:$("fileContent").value}).then(function(x){
    msg(x.j.ok?"✓ file saved: "+path:("✗ "+(x.j.error||"save failed")),x.j.ok);
    return loadFiles("").then(function(){return refresh();});});});}
function uploadFile(input){var f=input.files[0];if(!f)return;
  if(f.size>1048576){msg("✗ file too large (max 1 MB) — nothing uploaded");input.value="";return;}
  msg("uploading "+f.name+"…",true);
  var reader=new FileReader();
  reader.onload=function(){var b64=String(reader.result).split(",")[1];
    api("/panel/api/servers/"+CURRENT+"/files/upload","POST",
        {path:f.name,content_b64:b64}).then(function(x){
      msg(x.j.ok?"✓ uploaded "+f.name:("✗ "+(x.j.error||"upload failed")),x.j.ok);
      input.value="";loadFiles("");refresh();});};
  reader.readAsDataURL(f);}
function delFile(path,btn){if(!confirm("Delete "+path+"?"))return;
  return withBusy(btn,"Deleting…",function(){
  return api("/panel/api/servers/"+CURRENT+"/files/delete","POST",{path:path}).then(function(x){
    msg(x.j.ok?"✓ deleted "+path:("✗ "+(x.j.error||"delete failed")),x.j.ok);
    return loadFiles("");});});}

var PKG_DATA=null,PKG_JOB_TIMER=null;
function loadPackages(){
  return api("/panel/api/packages").then(function(x){
    if(!x.j.ok){msg("✗ "+(x.j.error||"packages failed"));return;}
    PKG_DATA=x.j;renderPackages();
  }).catch(function(){msg("✗ could not load packages");});
}
function pkgRow(kind,name,desc,installed,actionLabel){
  return "<div class='row pkg-row' data-search='"+esc((name+" "+desc).toLowerCase())+"'>"+
    "<span><b>"+esc(name)+"</b> <span class='sub'>"+esc(desc)+"</span></span>"+
    (installed?"<span class='tag ok'>installed</span>":"")+
    (actionLabel?"<button class='btn"+(actionLabel==="Install"?" pr":" danger")+
      "' onclick=\"pkgAction('"+kind+"','"+(actionLabel==="Install"?"install":"uninstall")+
      "','"+esc(name)+"',this)\">"+actionLabel+"</button>":"")+"</div>";
}
function renderPackages(){
  if(!PKG_DATA)return;
  var q=($("pkgSearch")?$("pkgSearch").value:"").trim().toLowerCase();
  function filt(html){return html;}
  $("pkgSudoNote").textContent=PKG_DATA.sudo_note||"";
  $("pkgPreinstalled").innerHTML=PKG_DATA.preinstalled.map(function(t){
    return pkgRow("apt",t.name,"preinstalled in image",t.installed,"");}).join("");
  var aptIn={};PKG_DATA.apt_installed.forEach(function(n){aptIn[n]=1;});
  $("pkgApt").innerHTML=PKG_DATA.apt_catalog.map(function(t){
    var inst=!!aptIn[t.name];
    return pkgRow("apt",t.name,t.desc+" · command: "+t.binary,inst,
      t.name==="sudo"?"":(inst?"Uninstall":"Install"));}).join("")+
    PKG_DATA.apt_installed.filter(function(n){
      return !PKG_DATA.apt_catalog.some(function(t){return t.name===n;});})
      .map(function(n){return pkgRow("apt",n,"user-space apt package",true,"Uninstall");}).join("");
  $("pkgPip").innerHTML=PKG_DATA.pip_installed.length?PKG_DATA.pip_installed.map(function(t){
    return pkgRow("pip",t.name,"pip "+t.version,true,"Uninstall");}).join("")
    :"<div class='sub'>No pip user packages yet — install one above (e.g. requests, yt-dlp).</div>";
  $("pkgNpm").innerHTML=PKG_DATA.npm_installed.length?PKG_DATA.npm_installed.map(function(t){
    return pkgRow("npm",t.name,"npm "+t.version,true,"Uninstall");}).join("")
    :"<div class='sub'>No npm user packages yet — install one above (e.g. pm2, nodemon).</div>";
  if(q){document.querySelectorAll(".pkg-row").forEach(function(r){
    r.style.display=r.dataset.search.indexOf(q)>=0?"":"none";});}
  var jobs=PKG_DATA.jobs||[];
  if(jobs.length)showPkgJob(jobs[0]);
}
function showPkgJob(job){
  var el=$("pkgJob");if(!el)return;
  el.style.display="block";
  $("pkgJobTitle").textContent=job.action+" "+job.kind+" "+job.package+" — "+job.status;
  $("pkgJobLog").textContent=job.log||"(working…)";
  $("pkgJobLog").scrollTop=$("pkgJobLog").scrollHeight;
  if(job.status==="running"){
    clearTimeout(PKG_JOB_TIMER);
    PKG_JOB_TIMER=setTimeout(function(){
      api("/panel/api/packages/job","POST",{job_id:job.id}).then(function(x){
        if(x.j.ok){showPkgJob(x.j.job);
          if(x.j.job.status!=="running"){msg(x.j.job.status==="done"?"✓ package job done":"✗ package job failed — see log",x.j.job.status==="done");loadPackages();}}
      });},2000);
  }
}
function pkgAction(kind,action,name,btn){
  if(action==="uninstall"&&!confirm("Uninstall "+kind+" package "+name+"?"))return;
  return withBusy(btn,action==="install"?"Installing…":"Removing…",function(){
    return api("/panel/api/packages/action","POST",
      {kind:kind,action:action,package:name}).then(function(x){
      if(x.j.ok){msg("package job started — watch log below",true);showPkgJob(x.j.job);}
      else msg("✗ "+(x.j.error||"failed"));
    });});
}
function pkgCustomInstall(btn){
  var kind=$("pkgKind").value,name=$("pkgName").value.trim();
  if(!name){fieldErr("pkgName","pkgNameErr","Enter a package name (e.g. jq, requests, pm2).");return;}
  fieldErr("pkgName","pkgNameErr","");
  return pkgAction(kind,"install",name,btn);
}

var VIEW="monitor",MON_HIST={cpu:[],mem:[],down:[],up:[]},SEL_PID=null,MON_TIMER=null;
var PROCS=[],PROC_SORT={key:"cpu_percent",dir:-1},VIEW_SHOWN=false;
function showView(name){
  VIEW=name;
  ["terminal","files","hosting","monitor","packages"].forEach(function(v){
    var el=$("view-"+v);if(el)el.classList.toggle("active",v===name);
    var b=$("nav-"+v);if(b){b.classList.toggle("active",v===name);
      if(v===name)b.setAttribute("aria-current","page");else b.removeAttribute("aria-current");}
  });
  var titles={terminal:"Terminal",files:"File Explorer",hosting:"Hosting",monitor:"Monitor",packages:"Packages"};
  if($("viewTitle")){$("viewTitle").textContent=titles[name]||name;
    if(VIEW_SHOWN)$("viewTitle").focus({preventScroll:true});}
  VIEW_SHOWN=true;
  if(name==="monitor")loadMonitor();
  if(name==="terminal")renderTerminal();
  if(name==="packages")loadPackages();
}
function copyText(t,label,btn){
  function ok(){msg("✓ "+(label||"copied"),true);
    if(btn){var orig=btn.textContent;btn.textContent="Copied ✓";
      setTimeout(function(){btn.textContent=orig;},1600);}}
  function fallback(){
    if(navigator.clipboard&&navigator.clipboard.writeText){
      navigator.clipboard.writeText(t).then(ok,function(){msg("✗ copy failed — select the text and copy manually");});
    }else{
      var ta=document.createElement("textarea");ta.value=t;ta.style.position="fixed";ta.style.opacity="0";
      document.body.appendChild(ta);ta.select();
      try{if(document.execCommand("copy"))ok();else msg("✗ copy unavailable — select the text and copy manually");}
      catch(e){msg("✗ copy unavailable — select the text and copy manually");}
      ta.remove();
    }}
  try{
    if(window.gwCopy){
      var name=String(label||"copied").replace(/ copied$/,"");
      return window.gwCopy(t,name,btn).then(function(doneOk){
        var m=$("msg");if(m){m.textContent=doneOk?"✓ "+(label||"copied"):"✗ copy failed";
          m.className="msg "+(doneOk?"ok":"err");}});
    }
  }catch(e){}
  fallback();
}
function termiusSteps(t){
  return "<ol class='connsteps'>"+
    "<li>Open <b>Termius</b> → <b>+</b> → <b>New Host</b>.</li>"+
    "<li>Host: <code>"+esc(t.host)+"</code> · Port: <code>"+esc(t.port)+"</code></li>"+
    "<li>Username: <code>"+esc(t.username)+"</code></li>"+
    "<li>Password: your <b>SSH password</b> (set in Hosting) — or add your <b>SSH key</b> under Keys and select it.</li>"+
    "<li><b>Save</b>, tap the host to connect, and accept the fingerprint the first time.</li></ol>";
}
function refreshRelay(btn){
  return withBusy(btn,"Checking relay…",function(){
    return refresh().then(function(){
      var ready=(SERVERS||[]).some(function(x){return x.type==="ssh-vps"&&x.connect&&
        x.connect.termius&&x.connect.termius.host;})||
        (VPS_ORDERS||[]).some(function(o){return o.termius&&o.termius.host;});
      msg(ready?"✓ relay live — Termius host/port below are ready"
               :"relay endpoint not ready yet — wait a few seconds and refresh again",ready);
    });});
}
function renderTerminal(){
  var el=$("termConnect");if(!el)return;
  var html="";
  (SERVERS||[]).filter(function(x){return x.type==="ssh-vps";}).forEach(function(sv){
    var t=(sv.connect||{}).termius||{};
    if(t.host&&t.port){
      var cmd="ssh -p "+t.port+" "+t.username+"@"+t.host;
      html+="<div class='card' style='margin-top:0'><div class='row'><h2 style='margin:0'>"+
        esc(sv.name)+" · Termius</h2><span class='tag ok'>● Relay live</span></div>"+
        "<div class='relayline'>Public relay endpoint is up — connect from anywhere, no Tailscale/cloudflared app.</div>"+
        termiusSteps(t)+
        "<pre>Host: "+esc(t.host)+"\nPort: "+esc(t.port)+"\nUsername: "+esc(t.username)+
        "\nAuth: SSH password or key\n\n"+esc(cmd)+"</pre>"+
        "<div class='row' style='justify-content:flex-start'>"+
        "<button class='btn pr' onclick=\"copyServerConn('"+esc(sv.id)+"',this)\">Copy all connection details</button>"+
        "<button class='btn' onclick=\"copyText('"+esc(t.host)+"','host copied',this)\">Copy host</button>"+
        "<button class='btn' onclick=\"copyText('"+esc(String(t.port))+"','port copied',this)\">Copy port</button>"+
        "<button class='btn' onclick=\"copyText('"+esc(cmd)+"','ssh command copied',this)\">Copy ssh command</button>"+
        "<button class='btn' onclick=\"refreshRelay(this)\">Refresh relay</button></div></div>";
    }else{
      html+="<div class='card' style='margin-top:0'><div class='row'><h2 style='margin:0'>"+
        esc(sv.name)+" · Termius</h2><span class='tag'>◐ Relay starting</span></div>"+
        "<div class='relayline'>Public endpoint starting… it usually appears within a few seconds. "+
        "Refresh in a few seconds — the current host/port appears here.</div>"+
        "<button class='btn pr' onclick=\"refreshRelay(this)\">Refresh relay status</button></div>";
    }
  });
  (VPS_ORDERS||[]).forEach(function(o){
    if(o.termius){
      var cmd="ssh -p "+o.termius.port+" "+o.termius.username+"@"+o.termius.host;
      html+="<div class='card' style='margin-top:0'><div class='row'><h2 style='margin:0'>"+
        esc(o.label||o.plan)+" dedicated · Termius</h2>"+statusBadge(o.status)+"</div>"+
        (o.expires_at?"<div class='relayline'>"+esc(expiryText(o.expires_at,"VPS"))+"</div>":"")+
        termiusSteps(o.termius)+
        "<pre>Host: "+esc(o.termius.host)+"\nPort: "+esc(o.termius.port)+"\nUsername: "+esc(o.termius.username)+"\n\n"+esc(cmd)+"</pre>"+
        "<div class='row' style='justify-content:flex-start'>"+
        "<button class='btn pr' onclick=\"copyOrderConn('"+esc(o.id)+"',this)\">Copy all connection details</button>"+
        "<button class='btn' onclick=\"copyText('"+esc(cmd)+"','ssh command copied',this)\">Copy ssh command</button>"+
        "<button class='btn' onclick=\"refreshRelay(this)\">Refresh relay</button></div></div>";
    }
  });
  el.innerHTML=html||"<div class='card' style='margin-top:0'>"+emptyHtml("No SSH VPS yet",
    "Create an SSH VPS (or buy a dedicated VPS) in Hosting — then connect here with Termius: host, port, username, password or key. Bot console is below once you open a bot server.",
    "<button class='btn pr' onclick=\"showView('hosting')\">Go to Hosting</button>")+"</div>";
}
function smooth(data,win){win=win||3;return data.map(function(_,i){
  var a=data.slice(Math.max(0,i-win+1),i+1);
  return a.reduce(function(x,y){return x+y;},0)/a.length;});}
function graphMeta(id,data,unit){
  var el=$(id);if(!el)return;
  if(!data.length){el.innerHTML="<span>min –</span><span>now –</span><span>max –</span>";return;}
  var f=function(v){return (Math.round(v*10)/10)+unit;};
  el.innerHTML="<span>min "+f(Math.min.apply(null,data))+"</span>"+
    "<span>now "+f(data[data.length-1])+"</span>"+
    "<span>max "+f(Math.max.apply(null,data))+"</span>"+
    "<span>last ~"+(data.length*2)+"s → now</span>";
}
function drawGraph(id,data,color,maxV,unit){
  var c=$(id);if(!c)return;
  var dpr=window.devicePixelRatio||1,w=c.clientWidth||300,h=88,padL=34,padB=14;
  c.width=w*dpr;c.height=h*dpr;
  var x=c.getContext("2d");x.scale(dpr,dpr);x.clearRect(0,0,w,h);
  var max=maxV||Math.max.apply(null,(data.length?data:[1]).concat([1]))*1.2;
  var iw=w-padL-6,ih=h-padB-8;
  x.font="10px monospace";x.fillStyle="#8aa79a";x.strokeStyle="rgba(138,167,154,.18)";
  [0,0.5,1].forEach(function(fr){
    var py=4+ih*(1-fr);
    x.beginPath();x.moveTo(padL,py);x.lineTo(padL+iw,py);x.stroke();
    x.fillText(String(Math.round(max*fr))+(unit||""),2,py+3);});
  x.fillText("-60s",padL,h-2);x.fillText("now",padL+iw-22,h-2);
  if(data.length<2){x.fillText("collecting…",padL+8,4+ih/2);return;}
  var pts=smooth(data,3);
  x.beginPath();
  pts.forEach(function(v,i){
    var px=padL+i/(Math.max(pts.length-1,29))*iw;
    var py=4+ih-(Math.min(v,max)/max)*ih;
    if(i===0)x.moveTo(px,py);else x.lineTo(px,py);
  });
  x.strokeStyle=color;x.lineWidth=1.8;x.stroke();
  var lastX=padL+(pts.length-1)/Math.max(pts.length-1,29)*iw;
  x.lineTo(lastX,4+ih);x.lineTo(padL,4+ih);x.closePath();
  x.fillStyle=color+"22";x.fill();
}
function fmtGB(bytes){return (bytes/1073741824).toFixed(1)+" GB";}
var MON_BUSY=false;
function renderProcesses(){
  var q=($("procSearch")?$("procSearch").value:"").trim().toLowerCase();
  var rows=PROCS.filter(function(pr){
    return !q||String(pr.pid).indexOf(q)>=0||(pr.user||"").toLowerCase().indexOf(q)>=0||
      (pr.command||"").toLowerCase().indexOf(q)>=0;});
  var k=PROC_SORT.key,dir=PROC_SORT.dir;
  rows=rows.slice().sort(function(a,b){return ((+a[k]||0)-(+b[k]||0))*dir;});
  document.querySelectorAll("[data-sort]").forEach(function(b){
    var on=b.getAttribute("data-sort")===k;
    b.textContent=b.getAttribute("data-label")+(on?(dir<0?" ↓":" ↑"):"");
    b.closest("th").setAttribute("aria-sort",on?(dir<0?"descending":"ascending"):"none");});
  $("procBody").innerHTML=rows.map(function(pr){
    return "<tr data-pid='"+pr.pid+"' class='"+(SEL_PID===pr.pid?"sel":"")+
      "' tabindex='0' onclick='selectPid("+pr.pid+")' onkeydown='if(event.key===\"Enter\")selectPid("+pr.pid+")'>"+
      "<td>"+pr.pid+"</td><td>"+esc(pr.user)+"</td><td>"+pr.cpu_percent+"</td><td>"+
      pr.mem_percent+"</td><td>"+fmtBytes(pr.rss_bytes)+"</td><td>"+esc(pr.command)+"</td></tr>";
  }).join("")||"<tr><td colspan='6'>"+(q?"No processes match “"+esc(q)+"” — clear the search to see all.":
    "No processes reported right now.")+"</td></tr>";
  if($("procCount"))$("procCount").textContent=rows.length+" of "+PROCS.length+" processes";
}
function sortProcesses(key){
  if(PROC_SORT.key===key)PROC_SORT.dir*=-1;
  else PROC_SORT={key:key,dir:key==="pid"?1:-1};
  renderProcesses();
}
function loadMonitor(){
  if(MON_BUSY)return Promise.resolve();
  MON_BUSY=true;
  return api("/panel/api/monitor").then(function(x){
    MON_BUSY=false;
    if(x.s===401){location.href="/login";return;}
    if(!x.j.ok)throw new Error(x.j.error||("HTTP "+x.s));
    var d=x.j;
    if($("monError"))$("monError").style.display="none";
    if($("monUpdated"))$("monUpdated").textContent=
      "Updated "+new Date().toLocaleTimeString()+" · refreshes every 2s (pauses in background tab)";
    var alloc=d.allocated||{},specsLbl=d.specs_label||(d.shared_host?"host shared":"allocated");
    if($("monAlloc"))$("monAlloc").innerHTML=
      "<b>"+esc(d.plan_name?("Plan: "+d.plan_name):"This instance")+"</b> · "+esc(specsLbl)+
      (d.shared_host?" — CPU/RAM shown are the shared host, not a dedicated slice."
                    :" — percentages are of your allocated specs.")+
      (ME?"<br>Panel plan: "+esc(ME.plan_label)+" · "+ME.servers_used+
        (ME.is_owner?" servers (unlimited)":"/"+ME.limits.servers+" servers")+
        " · storage quota "+ME.limits.quota_mb+" MB":"");
    $("monSystem").innerHTML=esc(d.system.os)+"<div class='statsub'>"+esc(d.system.hostname)+" · "+esc(d.system.kernel)+
      (d.plan_name?"<br>Plan: "+esc(d.plan_name):"")+" · "+esc(specsLbl)+"</div>";
    $("monCpuCard").innerHTML=esc(d.cpu.model)+"<div class='statsub'>"+esc(d.cpu.cores)+
      (d.cpu.source==="host"?" cores (host shared)":" allocated cores")+" · "+esc(d.cpu.percent)+"%</div>";
    $("monMem").textContent=fmtGB(d.memory.used_bytes)+" / "+fmtGB(d.memory.total_bytes)+" ("+d.memory.percent+"%)"+
      (d.memory.source==="host"?" host shared":"");
    $("monMemBar").style.width=Math.min(100,d.memory.percent)+"%";
    $("monDisk").innerHTML=fmtGB(d.disk.used_bytes)+" / "+fmtGB(d.disk.total_bytes)+
      "<div class='statsub'>"+esc(d.disk.mount)+" · "+esc(d.disk.percent)+"%"+
      (d.disk.source==="env"?" · allocated":"")+"</div>";
    $("monUptime").innerHTML=esc(d.uptime)+"<div class='statsub'>host load "+esc((d.cpu.load||[]).join(" · "))+"</div>";
    $("monCpuBig").textContent=d.cpu.percent+"%";
    $("monMemBig").textContent=fmtGB(d.memory.used_bytes)+" / "+fmtGB(d.memory.total_bytes);
    $("monNetBig").textContent="down "+d.network.down_kbps+" KB/s  up "+d.network.up_kbps+" KB/s";
    [["cpu",d.cpu.percent],["mem",d.memory.percent],
     ["down",d.network.down_kbps],["up",d.network.up_kbps]].forEach(function(kv){
      MON_HIST[kv[0]].push(kv[1]);if(MON_HIST[kv[0]].length>30)MON_HIST[kv[0]].shift();});
    drawGraph("graphCpu",MON_HIST.cpu,"#22c55e",100,"%");
    drawGraph("graphMem",MON_HIST.mem,"#4edea3",100,"%");
    drawGraph("graphNet",MON_HIST.down,"#38bdf8",null,"");
    graphMeta("graphCpuMeta",MON_HIST.cpu,"%");
    graphMeta("graphMemMeta",MON_HIST.mem,"%");
    graphMeta("graphNetMeta",MON_HIST.down," KB/s ↓");
    PROCS=d.processes||[];
    renderProcesses();
  }).catch(function(e){
    MON_BUSY=false;
    if($("monError")){$("monError").style.display="block";
      $("monErrorText").textContent="Monitor unavailable ("+(e&&e.message?e.message:"network error")+
        ") — graphs keep the last values. ";}
    if($("monUpdated"))$("monUpdated").textContent="Last update failed "+new Date().toLocaleTimeString();
  });
}
function selectPid(pid){
  SEL_PID=pid;
  document.querySelectorAll("#procBody tr").forEach(function(tr){
    tr.classList.toggle("sel",+tr.getAttribute("data-pid")===pid);});
  $("endProcBtn").textContent="End process "+pid;
}
function endProcess(btn){
  if(!SEL_PID){msg("select a process row first, then End process");return;}
  if(!confirm("End process "+SEL_PID+"? (SIGTERM)"))return;
  return withBusy(btn,"Ending…",function(){
  return api("/panel/api/monitor/kill","POST",{pid:SEL_PID}).then(function(x){
    msg(x.j.ok?"✓ "+x.j.message:("✗ "+(x.j.error||"could not end process")),x.j.ok);
    if(x.j.ok){SEL_PID=null;$("endProcBtn").textContent="End process";}
    return loadMonitor();});});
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
    var valid=true;
    if(!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(body.name)){
      fieldErr("cName","cNameErr","Server name: lowercase letters, digits, _ or - (start with a letter/digit).");valid=false;}
    else fieldErr("cName","cNameErr","");
    if(body.type==="ssh-vps"&&body.password&&body.password.length<12){
      fieldErr("cPw","cAuthErr","SSH password must be at least 12 characters.");valid=false;}
    else if(body.type==="ssh-vps"&&!body.pubkey&&!body.password&&!body.generate_password){
      fieldErr("cPw","cAuthErr","Add an SSH public key, set a password (min 12 chars), or tick Generate.");valid=false;}
    else fieldErr("cPw","cAuthErr","");
    if(!valid){msg("fix the highlighted fields, then create again");return;}
    withBusy($("createBtn"),"Creating…",function(){
    return api("/panel/api/servers","POST",body).then(function(x){
      if(x.j.ok&&x.j.generated_password){
        var out=$("cGenPwOut");out.style.display="block";
        out.textContent="Generated SSH password — save it now, shown once:\n"+x.j.generated_password;
      }
      if(x.j.ok){msg("✓ server created: "+body.name+" ("+body.type+")",true);
        $("cName").value="";$("cPw").value="";$("cKey").value="";}
      else msg("✗ "+(x.j.error||"create failed"));
      return refresh();});});});
  $("cType").addEventListener("change",function(){
    $("keyWrap").style.display=$("cType").value==="ssh-vps"?"block":"none";
    $("tplWrap").style.display=$("cType").value==="bot"?"block":"none";});
  ["vpsPlan","vpsDisk","vpsUser"].forEach(function(id){
    var el=$(id);if(el){el.addEventListener("change",updateBuySummary);
      el.addEventListener("input",updateBuySummary);}});
  if($("procSearch"))$("procSearch").addEventListener("input",renderProcesses);
  $("logout").addEventListener("click",function(){
    withBusy($("logout"),"Disconnecting…",function(){
      return api("/panel/api/logout","POST",{}).then(function(){location.href="/";});});});
  showView("monitor");
  /* Pause polling in background tabs; resume immediately on return. */
  setInterval(function(){if(document.hidden)return;refresh();if(CURRENT)loadLog();},10000);
  setInterval(function(){if(document.hidden)return;if(VIEW==="monitor")loadMonitor();},2000);
  document.addEventListener("visibilitychange",function(){
    if(document.hidden)return;
    refresh();if(VIEW==="monitor")loadMonitor();if(CURRENT)loadLog();});
});
"""


def render_dashboard() -> str:
    plan_rows = "".join(
        f"<div class='sub'><strong style='color:var(--txt)'>{_esc(p['label'])}</strong> — "
        f"{'Free' if p['price_usd'] == 0 else '$' + str(p['price_usd']) + '/30 days'} · "
        f"{p['servers']} server(s) · {p['quota_mb']} MB</div>" for p in PLANS.values())
    body = f"""
<style>{PANEL_EXTRA_CSS}</style>
<div class="studio">
<aside class="sidebar">
  <div class="brand">{gwui.brand_html()}</div>
  <button class="navbtn active" id="nav-monitor" onclick="showView('monitor')" aria-current="page"><span class="dot"></span>Monitor</button>
  <button class="navbtn" id="nav-hosting" onclick="showView('hosting')"><span class="dot"></span>Hosting</button>
  <button class="navbtn" id="nav-terminal" onclick="showView('terminal')"><span class="dot"></span>Terminal</button>
  <button class="navbtn" id="nav-packages" onclick="showView('packages')"><span class="dot"></span>Packages</button>
  <button class="navbtn" id="nav-files" onclick="showView('files')"><span class="dot"></span>File Explorer</button>
  <a class="navbtn" id="adminLink" href="/admin" style="display:none;text-decoration:none"><span class="dot"></span>Admin</a>
  <a class="navbtn" href="/" style="text-decoration:none"><span class="dot"></span>Home</a>
  <div class="sidefoot">
    <div class="sideuser" id="sideUser">user@host</div>
    <button class="disconnect" id="logout">Disconnect</button>
  </div>
</aside>
<main class="main">
<div class="topbar"><h1 id="viewTitle" tabindex="-1">Monitor</h1><span class="online"><i></i>Online</span></div>
<div class="sub" id="who">loading…</div>
<div class="sub" id="usage"></div>
<div class="usagebars" id="usageBars" aria-label="Plan usage"></div>
<div id="msg" class="msg" role="status" aria-live="polite"></div>

<section class="view active" id="view-monitor">
  <div class="card" style="margin-top:16px"><div id="monAlloc">loading allocated specs…</div>
  <div class="sub" id="monUpdated">loading…</div>
  <div id="monError" style="display:none;margin-top:8px"><span id="monErrorText" style="color:#fecaca"></span>
  <button class="btn" onclick="loadMonitor()">Retry monitor</button></div></div>
  <div class="statgrid">
    <div class="statcard"><div class="statlabel">System</div><div class="statvalue" id="monSystem">…</div></div>
    <div class="statcard"><div class="statlabel">CPU</div><div class="statvalue" id="monCpuCard">…</div></div>
    <div class="statcard"><div class="statlabel">Memory</div><div class="statvalue" id="monMem">…</div><div class="membar"><i id="monMemBar"></i></div></div>
    <div class="statcard"><div class="statlabel">Disk</div><div class="statvalue" id="monDisk">…</div></div>
    <div class="statcard"><div class="statlabel">Uptime / Load</div><div class="statvalue" id="monUptime">…</div></div>
  </div>
  <div class="graphgrid">
    <div class="graphcard"><div class="statlabel">CPU usage (% of allocated, smoothed)</div><div class="bigmetric" id="monCpuBig">…</div><canvas id="graphCpu" role="img" aria-label="CPU usage graph, percent"></canvas><div class="graphmeta" id="graphCpuMeta"></div></div>
    <div class="graphcard"><div class="statlabel">Memory usage (% , smoothed)</div><div class="bigmetric" id="monMemBig">…</div><canvas id="graphMem" role="img" aria-label="Memory usage graph, percent"></canvas><div class="graphmeta" id="graphMemMeta"></div></div>
    <div class="graphcard"><div class="statlabel">Network down (KB/s, smoothed)</div><div class="bigmetric" id="monNetBig">…</div><canvas id="graphNet" role="img" aria-label="Network download graph, kilobytes per second"></canvas><div class="graphmeta" id="graphNetMeta"></div></div>
  </div>
  <div class="card"><div class="row"><h2 style="margin:0">Processes</h2>
  <button class="btn danger" id="endProcBtn" onclick="endProcess(this)">End process</button></div>
  <div class="sub">Live from /proc. Click PID / CPU % / Mem % headers to sort. Select a row, then End process.
  Normal users can end only their own processes; owner can end any non-critical process.</div>
  <label for="procSearch">Search processes</label>
  <input class="inp" id="procSearch" type="search" placeholder="PID, user or command…" autocomplete="off">
  <div class="sub" id="procCount" style="margin:6px 0"></div>
  <div class="procwrap"><table class="proc"><thead><tr>
  <th><button class="sortbtn" data-sort="pid" data-label="PID" onclick="sortProcesses('pid')">PID</button></th><th>User</th><th><button class="sortbtn" data-sort="cpu_percent" data-label="CPU %" onclick="sortProcesses('cpu_percent')">CPU %</button></th><th><button class="sortbtn" data-sort="mem_percent" data-label="Mem %" onclick="sortProcesses('mem_percent')">Mem %</button></th><th>RAM</th><th>Command</th>
  </tr></thead><tbody id="procBody"><tr><td colspan="6">loading…</td></tr></tbody></table></div></div>
</section>

<section class="view" id="view-terminal">
  <div class="grid" id="termConnect" style="margin-top:16px"></div>
  <div class="card" id="consoleCard" style="display:none"><h2 id="consoleTitle">Bot console</h2>
  <pre id="console" tabindex="0" aria-label="Bot console output">(select a bot server in Hosting → Console &amp; files)</pre>
  <div class="row" style="justify-content:flex-start">
  <button class="btn" onclick="loadLog()">Refresh log</button>
  <button class="btn" onclick="clearConsole()">Clear view</button>
  <label style="margin:0;text-transform:none;letter-spacing:0"><input type="checkbox" id="consoleAutoScroll" checked> Auto-scroll</label></div>
  <div class="sub" style="margin-top:8px">Live bot output. Start/stop/restart and startup command/env vars are in Hosting.</div></div>
</section>

<section class="view" id="view-files">
  <div class="card" id="filesCard" style="display:none"><h2>File Explorer</h2>
  <div id="files"></div>
  <label>File path</label><input class="inp mono" id="filePath" placeholder="main.py" aria-describedby="fileErr">
  <div class="field-err" id="fileErr" role="alert"></div>
  <label>Content</label><textarea class="inp mono" id="fileContent" style="min-height:180px"></textarea>
  <div class="row" style="justify-content:flex-start;margin-top:10px">
  <button class="btn pr" onclick="writeFile(this)">Save file</button>
  <label class="btn" style="margin:0;text-transform:none;letter-spacing:0">Upload ≤1MB
  <input type="file" style="display:none" onchange="uploadFile(this)"></label></div></div>
  <div class="card sub" id="filesHint">Pick a bot server in Hosting → Console &amp; files, then edit its files here.</div>
</section>


<section class="view" id="view-packages">
  <div class="card" style="margin-top:16px"><h2>Packages — install tools without root</h2>
  <div class="sub">Installs into your own <code>~/.local</code> (already first in PATH), per SSH user.
  pip = Python packages · npm = Node packages · apt = Debian .deb extracted user-space
  (dependencies not auto-installed; missing-library errors show in the job log).</div>
  <div class="sub" id="pkgSudoNote" style="margin-top:8px"></div>
  <label>Search packages</label>
  <input class="inp" id="pkgSearch" type="search" placeholder="tmux, jq, requests, pm2…" autocomplete="off" oninput="renderPackages()">
  <label>Install custom package</label>
  <div class="row" style="justify-content:flex-start">
    <select class="inp" id="pkgKind" style="max-width:120px"><option value="apt">apt</option><option value="pip">pip</option><option value="npm">npm</option></select>
    <input class="inp mono" id="pkgName" placeholder="package name" aria-describedby="pkgNameErr" style="flex:1">
    <button class="btn pr" onclick="pkgCustomInstall(this)">Install</button>
  </div>
  <div class="field-err" id="pkgNameErr" role="alert"></div>
  <div id="pkgJob" style="display:none;margin-top:12px"><b id="pkgJobTitle"></b>
  <pre id="pkgJobLog" class="mono" tabindex="0" aria-label="Package job log"></pre></div>
  </div>
  <div class="card"><h2>Apt tools (user-space)</h2><div id="pkgApt">loading…</div></div>
  <div class="card"><h2>pip packages (yours)</h2><div id="pkgPip">loading…</div></div>
  <div class="card"><h2>npm packages (yours)</h2><div id="pkgNpm">loading…</div></div>
  <div class="card"><h2>Preinstalled tools</h2><div id="pkgPreinstalled">loading…</div></div>
</section>

<section class="view" id="view-hosting">
<h2 style="margin-top:20px">My servers</h2>
<div id="servers"></div>
<div class="card"><h2>Create server</h2>
<form id="createForm" novalidate>
  <label>Server name</label><input class="inp" id="cName" pattern="[a-z0-9][a-z0-9_-]{{0,31}}" required placeholder="my-bot" aria-describedby="cNameErr">
  <div class="field-err" id="cNameErr" role="alert"></div>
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
  <input class="inp" type="password" id="cPw" autocomplete="new-password" placeholder="strong SSH password" aria-describedby="cAuthErr">
  <div class="field-err" id="cAuthErr" role="alert"></div>
  <label style="text-transform:none;letter-spacing:0"><input type="checkbox" id="cGenPw">
  Generate a password for me (shown once)</label>
  <pre class="mono" id="cGenPwOut" style="display:none"></pre></div>
  <div style="margin-top:14px"><button class="btn pr" id="createBtn" type="submit">Create server</button></div>
</form></div>
<div class="card" id="vpsBuyCard"><h2>Buy dedicated VPS — your own instance</h2>
<div class="sub">Choose specs and buy: a brand-new dedicated instance is created for you with its
own disk, SSH user (password or key) and Termius host/port. Max 1 dedicated VPS per customer.
Payment is manual — see payment info in Plans below.</div>
<div class="grid" id="vpsCards" style="margin-top:14px"></div>
<label>Specs</label><select class="inp" id="vpsPlan"></select>
<label>Disk</label><select class="inp" id="vpsDisk"></select>
<label>SSH username</label><input class="inp" id="vpsUser" pattern="[a-z_][a-z0-9_-]{{0,31}}" aria-describedby="vpsUserErr">
<div class="field-err" id="vpsUserErr" role="alert"></div>
<label>SSH public key (optional if password set)</label>
<textarea class="inp mono" id="vpsKey" placeholder="ssh-ed25519 AAAA... you@host"></textarea>
<label>SSH password (optional if key set, min 12 characters)</label>
<input class="inp" type="password" id="vpsPw" autocomplete="new-password" placeholder="strong SSH password" aria-describedby="vpsAuthErr">
<div class="field-err" id="vpsAuthErr" role="alert"></div>
<label style="text-transform:none;letter-spacing:0"><input type="checkbox" id="vpsGenPw">
Generate a password for me (shown once)</label>
<pre class="mono" id="vpsGenPwOut" style="display:none"></pre>
<div class="buysummary" id="vpsBuySummary" aria-live="polite"><b>Order summary</b>
<div class="sub">Choose specs above — price and disk update here before you confirm.</div></div>
<div style="margin-top:14px"><button class="btn pr" id="vpsBuyBtn" onclick="buyVps(this)">Buy VPS</button></div>
<h2 style="margin-top:22px">My dedicated VPS</h2>
<div id="vpsOrders"></div></div>
<div class="card" id="plansCard"><h2>Plans & upgrade</h2>{plan_rows}<div class="sub" id="payInfo" style="margin-top:8px"></div></div>
<div class="card"><h2>Security · Two-factor authentication (2FA)</h2>
<div class="sub" id="twofaStatus">loading…</div>
<div style="margin-top:12px"><button class="btn pr" id="twofaSetupBtn" onclick="setup2fa(this)">Set up 2FA</button></div>
<div id="twofaSetup" style="display:none;margin-top:14px">
  <div id="twofaQr"></div>
  <label>Secret (manual entry, shown once)</label>
  <pre id="twofaSecret" class="mono"></pre>
  <label>otpauth URI</label>
  <pre id="twofaUri" class="mono" style="word-break:break-all;white-space:pre-wrap"></pre>
  <label>Code from your authenticator app</label>
  <input class="inp" id="twofaEnableCode" inputmode="numeric" autocomplete="one-time-code" placeholder="123456" aria-describedby="twofaEnableErr">
  <div class="field-err" id="twofaEnableErr" role="alert"></div>
  <div style="margin-top:10px"><button class="btn pr" onclick="enable2fa(this)">Enable 2FA</button></div>
</div>
<div id="twofaRecovery" style="display:none;margin-top:14px">
  <div class="sub"><b>Recovery codes — save them now, shown once.</b>
  Each code works one time if you lose your authenticator.</div>
  <pre id="twofaRecoveryCodes" class="mono"></pre>
  <div class="row" style="justify-content:flex-start;margin-top:10px">
  <button class="btn pr" onclick="downloadRecoveryCodes(this)">⬇ Download recovery codes (.txt)</button>
  <button class="btn" onclick="copyRecoveryCodes(this)">Copy codes</button></div>
</div>
<div id="twofaDisableWrap" style="display:none;margin-top:14px">
  <label>Password</label>
  <input class="inp" id="twofaPw" type="password" autocomplete="current-password">
  <label>Authenticator or recovery code</label>
  <input class="inp" id="twofaCode" autocomplete="one-time-code" placeholder="123456" aria-describedby="twofaDisableErr">
  <div class="field-err" id="twofaDisableErr" role="alert"></div>
  <div style="margin-top:10px"><button class="btn danger" onclick="disable2fa(this)">Disable 2FA</button></div>
  <div class="sub">Disabling logs you out everywhere. Replacing the authenticator also needs the password + current code above.</div>
</div></div>
</section>
</main>
</div>
{_ui_js_tag()}
<script>{DASHBOARD_JS}</script>"""
    return gwui.head(gwui.brand() + " · Panel") + f"<body>{body}</body></html>"
