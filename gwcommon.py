#!/usr/bin/env python3
"""Shared helpers for the SSH Gateway: config, quotas, stats, network, status."""
from __future__ import annotations

import ipaddress
import json
import math
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"
START_TIME = time.time()

DEFAULT_SSH_HOST = "ssh.commandor.my.id"
DEFAULT_WEB_HOST = "gateway.commandor.my.id"
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
RESERVED_USERS = {
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail",
    "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "nobody",
    "sshd", "messagebus", "systemd-network", "systemd-resolve", "_apt",
    "tss", "uuidd", "tcpdump", "sshd", "operator", "adm",
}


# --------------------------------------------------------------------------- paths
def data_dir() -> str:
    return os.environ.get("GATEWAY_DATA_DIR", "/data")


def config_dir() -> str:
    return os.path.join(data_dir(), "config")


def users_dir() -> str:
    return os.path.join(data_dir(), "users")


def state_dir() -> str:
    return os.path.join(data_dir(), "state")


def log_dir() -> str:
    return os.path.join(data_dir(), "logs")


def ssh_dir() -> str:
    return os.path.join(data_dir(), "ssh")


def user_home(name: str) -> str:
    return os.path.join(users_dir(), name)


def users_config_path() -> str:
    return os.path.join(config_dir(), "users.json")


def signup_requests_path() -> str:
    return os.path.join(config_dir(), "signup_requests.json")


def password_hashes_path() -> str:
    """SSH password hashes (sha512crypt), root-only. Kept OUT of users.json
    (which the unprivileged MOTD reads) and out of panel.json; users.json
    only carries the password_login bool. Applied via `chpasswd -e` on
    every user sync so passwords survive container redeploys."""
    return os.path.join(config_dir(), "password_hashes.json")


def health_file() -> str:
    return os.path.join(state_dir(), "health.json")


def usage_file() -> str:
    return os.path.join(state_dir(), "usage.json")


def net_cache_file() -> str:
    return os.path.join(state_dir(), "net_cache.json")


def fingerprint_file() -> str:
    return os.path.join(state_dir(), "host_fingerprint.txt")


_GENERIC_PANEL_NAMES = {"ssh gateway panel", "ssh gateway", "commandor vps studio",
                        "vps studio", "panel"}


def _clean_hostname(value) -> str:
    """Hostname from a bare host, host:port, or URL; '' if not a hostname."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        raw = urllib.parse.urlparse(raw).hostname or ""
    else:
        raw = raw.split("/")[0].split("?")[0].split("#")[0]
        raw = raw.rsplit("@", 1)[-1]
        if raw.startswith("[") and "]" in raw:  # IPv6 literal: not a web host
            return ""
        raw = raw.split(":")[0]
    raw = raw.strip().rstrip(".").lower()
    if len(raw) > 253 or "_" in raw:
        return ""
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*", raw):
        return ""
    return raw


def _clean_label(value, limit: int = 60) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()[:limit]


def is_child_instance(env: dict | None = None) -> bool:
    """A dedicated buyer VPS (provisioned child), not the main gateway."""
    env = os.environ if env is None else env
    return bool(str(env.get("VPS_SINGLE_USER") or "").strip()
                or str(env.get("VPS_NAME") or "").strip())


def instance_identity(env: dict | None = None) -> dict:
    """Who THIS instance is: main gateway vs a dedicated child VPS.

    Child identity comes from its own env, never the main gateway's
    domains: PUBLIC_HOSTNAME/PANEL_DOMAIN (custom domain the owner
    attached) > RENDER_EXTERNAL_HOSTNAME/URL (Render-provided) >
    <VPS_NAME>.onrender.com. SSH on a child is the Termius relay
    host:port (see connect_info/status), not a commandor hostname.
    The main gateway (no VPS env) keeps ssh/gateway.commandor.my.id
    unless GATEWAY_SSH_HOSTNAME/GATEWAY_WEB_HOSTNAME override them.
    """
    env = os.environ if env is None else env
    if not hasattr(env, "get"):
        env = {}
    child = is_child_instance(env)
    vps_name = _clean_label(env.get("VPS_NAME"), 63)
    if vps_name and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", vps_name):
        vps_name = ""
    plan_name = _clean_label(env.get("VPS_PLAN_NAME"))
    panel_env = _clean_label(env.get("PANEL_NAME"))
    custom_host = (_clean_hostname(env.get("PUBLIC_HOSTNAME"))
                   or _clean_hostname(env.get("PANEL_DOMAIN")))
    render_host = (_clean_hostname(env.get("RENDER_EXTERNAL_HOSTNAME"))
                   or _clean_hostname(env.get("RENDER_EXTERNAL_URL")))
    gw_web = _clean_hostname(env.get("GATEWAY_WEB_HOSTNAME"))
    gw_ssh = _clean_hostname(env.get("GATEWAY_SSH_HOSTNAME"))
    if child:
        web_host = (custom_host or render_host
                    or (gw_web if gw_web and gw_web != DEFAULT_WEB_HOST else "")
                    or (f"{vps_name.lower()}.onrender.com" if vps_name else "")
                    or DEFAULT_WEB_HOST)
        # Relay host replaces this in status once known; until then the
        # instance's own web host is the honest placeholder, never main's.
        ssh_host = (gw_ssh if gw_ssh and gw_ssh != DEFAULT_SSH_HOST else web_host)
        ssh_via = "termius-relay"
        if panel_env and panel_env.lower() not in _GENERIC_PANEL_NAMES:
            brand = panel_env
        else:
            brand = vps_name or plan_name or web_host.split(".")[0]
        panel_name = brand
        mode = "dedicated-vps"
    else:
        web_host = custom_host or gw_web or DEFAULT_WEB_HOST
        ssh_host = gw_ssh or DEFAULT_SSH_HOST
        ssh_via = "cloudflare-tunnel"
        brand = "COMMANDOR VPS STUDIO"
        panel_name = panel_env or "SSH Gateway Panel"
        mode = "ssh-over-cloudflare-tunnel"
    return {
        "kind": "child" if child else "main",
        "is_child": child,
        "name": vps_name or web_host.split(".")[0],
        "brand": brand,
        "display_name": brand,
        "panel_name": panel_name,
        "plan_name": plan_name or None,
        "web_host": web_host,
        "web_url": f"https://{web_host}",
        "ssh_host": ssh_host,
        "ssh_via": ssh_via,
        "custom_domain": bool(custom_host),
        "render_host": render_host or None,
        "mode": mode,
    }


def ssh_hostname() -> str:
    return instance_identity()["ssh_host"]


def web_hostname() -> str:
    return instance_identity()["web_host"]


def default_quota_mb() -> int:
    try:
        return max(1, int(os.environ.get("GATEWAY_DEFAULT_QUOTA_MB", "256")))
    except ValueError:
        return 256


def health_interval_sec() -> int:
    try:
        return max(5, int(os.environ.get("HEALTH_INTERVAL_SEC", "60")))
    except ValueError:
        return 60


def quota_interval_sec() -> float:
    try:
        return max(0.5, float(os.environ.get("GATEWAY_QUOTA_CHECK_INTERVAL_SEC", "2")))
    except ValueError:
        return 2.0


# --------------------------------------------------------------------------- io
def iso_time(ts: float | None = None) -> str:
    if ts is None:
        ts = time.time()
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def atomic_write_json(path: str, data, mode: int | None = None) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp." + str(os.getpid())
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")
    if mode is not None:
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
    os.replace(tmp, path)


def read_json(path: str, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def ensure_layout() -> None:
    """Create persistent directories with safe permissions."""
    os.makedirs(data_dir(), exist_ok=True)
    os.makedirs(users_dir(), exist_ok=True)
    os.makedirs(config_dir(), exist_ok=True)
    os.makedirs(state_dir(), exist_ok=True)
    os.makedirs(log_dir(), exist_ok=True)
    os.makedirs(ssh_dir(), exist_ok=True)
    for path, mode in (
        (data_dir(), 0o711), (users_dir(), 0o711), (config_dir(), 0o755),
        (state_dir(), 0o755), (log_dir(), 0o700), (ssh_dir(), 0o700),
    ):
        try:
            os.chmod(path, mode)
        except OSError:
            pass


# --------------------------------------------------------------------------- users
def valid_username(name) -> bool:
    return (isinstance(name, str) and bool(USERNAME_RE.fullmatch(name))
            and name not in RESERVED_USERS)


def normalize_pubkeys(value) -> list[str]:
    """Return a de-duplicated list of valid single-line OpenSSH public keys."""
    if value is None:
        return []
    raw: list[str] = []
    if isinstance(value, str):
        raw = value.replace("\r", "").split("\n")
    elif isinstance(value, (list, tuple)):
        for item in value:
            raw.extend(normalize_pubkeys(item))
    out: list[str] = []
    seen: set[str] = set()
    for line in raw:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        key_type, blob = parts[0], parts[1]
        if not (key_type.startswith("ssh-") or key_type.startswith("ecdsa-")
                or key_type.startswith("sk-ssh-") or key_type.startswith("sk-ecdsa-")):
            continue
        if any(ord(c) < 32 or ord(c) == 127 for c in line):
            continue
        try:
            decoded = __import__("base64").b64decode(blob, validate=True)
        except Exception:
            continue
        if not decoded:
            continue
        fingerprint = key_type + ":" + blob
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        out.append(line)
    return out


def parse_user_entry(value, default_quota: int | None = None) -> dict:
    if default_quota is None:
        default_quota = default_quota_mb()
    quota = default_quota
    raw_keys = None
    password_login = False
    if isinstance(value, dict):
        password_login = bool(value.get("password_login"))
        for qk in ("quota_mb", "quota", "quotaMB"):
            if qk in value and value[qk] is not None:
                try:
                    quota = max(1, int(value[qk]))
                except (TypeError, ValueError):
                    quota = default_quota
                break
        for kk in ("pubkeys", "pubkey", "keys", "key"):
            if kk in value:
                raw_keys = value[kk]
                break
    else:
        raw_keys = value
    return {"pubkeys": normalize_pubkeys(raw_keys), "quota_mb": quota,
            "password_login": password_login}


# --------------------------------------------------------------------------- SSH passwords
SSH_PASSWORD_MIN = 12
SSH_PASSWORD_MAX = 128
_PASSWORD_HASH_RE = re.compile(r"^\$6\$(rounds=\d+\$)?[./A-Za-z0-9]{8,16}\$[./A-Za-z0-9]{86}$")
_COMMON_PASSWORDS = {
    "password1234", "password12345", "123456789012", "qwerty123456",
    "letmein12345", "admin1234567", "changeme1234", "iloveyou1234",
}


def valid_password_hash(value) -> bool:
    return isinstance(value, str) and bool(_PASSWORD_HASH_RE.match(value))


def validate_ssh_password(password, username: str = "") -> str | None:
    """Return an error message, or None when the SSH password is acceptable."""
    if not isinstance(password, str) or not password:
        return "password is required"
    if len(password) < SSH_PASSWORD_MIN:
        return f"SSH password must be at least {SSH_PASSWORD_MIN} characters"
    if len(password) > SSH_PASSWORD_MAX:
        return f"SSH password must be at most {SSH_PASSWORD_MAX} characters"
    if any(ord(c) < 32 or ord(c) == 127 for c in password):
        return "SSH password must not contain control characters"
    if password.strip() != password:
        return "SSH password must not start or end with a space"
    if username and password.lower() == username.lower():
        return "SSH password must not equal the username"
    if password.lower() in _COMMON_PASSWORDS:
        return "that password is too common"
    classes = sum(bool(re.search(p, password)) for p in
                  (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    if classes < 3 and len(password) < 20:
        return ("SSH password needs at least 3 of: lowercase, uppercase, "
                "digit, symbol (or 20+ characters)")
    return None


def generate_ssh_password() -> str:
    """Strong one-time password shown once: 4 groups of 5, unambiguous chars."""
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
    while True:
        groups = ["".join(secrets.choice(alphabet) for _ in range(5))
                  for _ in range(4)]
        pw = "-".join(groups)
        if validate_ssh_password(pw) is None:
            return pw


def hash_ssh_password(password: str) -> str:
    """sha512crypt hash for shadow / chpasswd -e. Plaintext is never stored."""
    try:
        import crypt  # stdlib on the image's Python 3.11; removed in 3.13
        salt = crypt.mksalt(crypt.METHOD_SHA512, rounds=100000)
        hashed = crypt.crypt(password, salt)
    except (ImportError, AttributeError, ValueError):
        hashed = None
    if not valid_password_hash(hashed):
        # Fallback: openssl passwd reads the password from stdin (not argv).
        res = subprocess.run(["openssl", "passwd", "-6", "-stdin"],
                             input=password + "\n", capture_output=True,
                             text=True, timeout=30)
        hashed = (res.stdout or "").strip()
    if not valid_password_hash(hashed):
        raise RuntimeError("could not hash SSH password")
    return hashed


def env_password_hashes() -> dict:
    """Seed hashes from GATEWAY_PASSWORD_HASHES_JSON (dedicated-VPS child
    instances: the main panel provisions the child with the customer's
    sha512crypt hash only, never plaintext)."""
    raw = os.environ.get("GATEWAY_PASSWORD_HASHES_JSON", "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        return {}
    if not isinstance(parsed, dict):
        return {}
    return {n: h for n, h in parsed.items()
            if valid_username(n) and valid_password_hash(h)}


def read_password_hashes() -> dict:
    if not os.path.isfile(password_hashes_path()):
        # First boot of a dedicated-VPS child: materialize the env seed
        # into the 0600 store once. After that the file is authoritative,
        # so changing/disabling the password on the child sticks and the
        # seed never resurrects a disabled password.
        seed = env_password_hashes()
        if seed:
            try:
                write_password_hashes(seed)
            except OSError:
                pass
            return seed
        return {}
    raw = read_json(password_hashes_path(), {})
    if not isinstance(raw, dict):
        return {}
    return {n: h for n, h in raw.items()
            if valid_username(n) and valid_password_hash(h)}


def write_password_hashes(hashes: dict) -> None:
    clean = {n: h for n, h in (hashes or {}).items()
             if valid_username(n) and valid_password_hash(h)}
    os.makedirs(config_dir(), exist_ok=True)
    atomic_write_json(password_hashes_path(), clean, mode=0o600)


def read_users_file() -> dict:
    raw = read_json(users_config_path(), {})
    out: dict = {}
    if not isinstance(raw, dict):
        return out
    for name, value in raw.items():
        if not valid_username(name):
            continue
        entry = parse_user_entry(value)
        if entry["pubkeys"] or entry["password_login"]:
            out[name] = entry
    return out


def merged_users_config() -> dict:
    """Merge persisted users.json with env GATEWAY_USERS (env entry overrides/adds)."""
    default_q = default_quota_mb()
    merged: dict = {}
    if os.path.isfile(users_config_path()):
        raw = read_json(users_config_path(), {})
        if isinstance(raw, dict):
            for name, value in raw.items():
                if not valid_username(name):
                    continue
                entry = parse_user_entry(value, default_q)
                if entry["pubkeys"] or entry["password_login"]:
                    merged[name] = entry
    raw_env = os.environ.get("GATEWAY_USERS", "").strip()
    if raw_env:
        try:
            env_parsed = json.loads(raw_env)
        except ValueError:
            env_parsed = None
        if isinstance(env_parsed, dict):
            for name, value in env_parsed.items():
                if not valid_username(name):
                    continue
                entry = parse_user_entry(value, default_q)
                if name in merged and not (isinstance(value, dict)
                                           and "password_login" in value):
                    entry["password_login"] = merged[name]["password_login"]
                if not entry["pubkeys"] and name in merged:
                    entry["pubkeys"] = list(merged[name]["pubkeys"])
                    if isinstance(value, dict) and not any(
                            qk in value for qk in ("quota_mb", "quota", "quotaMB")):
                        entry["quota_mb"] = merged[name]["quota_mb"]
                if entry["pubkeys"] or entry["password_login"]:
                    merged[name] = entry
    # Owner(s) pinned via PANEL_OWNER_USERNAMES always get max quota,
    # even if their stored entry predates a disk upgrade.
    _owners = {n.strip().lower() for n in
               os.environ.get("PANEL_OWNER_USERNAMES", "").split(",") if n.strip()}
    for _name, _entry in merged.items():
        if _name.lower() in _owners:
            _entry["quota_mb"] = max(int(_entry.get("quota_mb") or 0), OWNER_QUOTA_MB)
    # Attach hashes for the internal sync path only. Callers that expose
    # user data must pick fields explicitly (never dump entries raw).
    hashes = read_password_hashes()
    for name, entry in merged.items():
        if name in hashes:
            entry["password_hash"] = hashes[name]
            entry["password_login"] = True
        else:
            entry["password_login"] = False
    return dict(sorted(merged.items()))


def write_users_file(users: dict) -> None:
    normalized = {}
    for name, entry in users.items():
        if not valid_username(name):
            continue
        if entry.get("pubkeys") or entry.get("password_login"):
            # Bool only here; the hash lives in password_hashes.json (0600).
            normalized[name] = {
                "pubkeys": normalize_pubkeys(entry.get("pubkeys")),
                "quota_mb": max(1, int(entry.get("quota_mb", default_quota_mb()))),
                "password_login": bool(entry.get("password_login")),
            }
    os.makedirs(config_dir(), exist_ok=True)
    atomic_write_json(users_config_path(), normalized, mode=0o644)
    try:
        os.chmod(config_dir(), 0o755)
    except OSError:
        pass


def env_user_names() -> list[str]:
    """Usernames defined in the GATEWAY_USERS env (managed outside the data file)."""
    raw = os.environ.get("GATEWAY_USERS", "").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except ValueError:
        return []
    if not isinstance(parsed, dict):
        return []
    return sorted(n for n in parsed if valid_username(n))


MAX_QUOTA_MB = 512000  # 500 GB disk, max sensible per-user quota
ADMIN_MAX_QUOTA_MB = MAX_QUOTA_MB
OWNER_QUOTA_MB = MAX_QUOTA_MB


def admin_upsert_error(name, pubkeys, quota_mb, env_names, file_users,
                       allow_no_keys: bool = False) -> tuple[str, int] | None:
    """Validate an admin user create/update. Returns (message, http_code) or None when ok.

    pubkeys=None means "leave existing keys unchanged" (update-only edit).
    allow_no_keys=True when a password login will exist instead of a key.
    """
    if not valid_username(name):
        return ("invalid username (lowercase a-z0-9_- , no reserved names)", 400)
    if name in (env_names or []):
        return ("user is defined in the GATEWAY_USERS env; change the Render env instead", 409)
    if pubkeys is not None and not allow_no_keys:
        keys = normalize_pubkeys(pubkeys)
        if not keys:
            return ("at least one valid SSH public key or an SSH password is required", 400)
    if pubkeys is None and name not in file_users and not allow_no_keys:
        return ("user does not exist", 404)
    if quota_mb is not None:
        try:
            q = int(quota_mb)
        except (TypeError, ValueError):
            return ("quota_mb must be an integer", 400)
        if not (1 <= q <= ADMIN_MAX_QUOTA_MB):
            return (f"quota_mb must be between 1 and {ADMIN_MAX_QUOTA_MB}", 400)
    return None


def admin_delete_error(name, env_names, file_users, merged_count: int) -> tuple[str, int] | None:
    """Validate an admin user removal. Returns (message, http_code) or None when ok.

    merged_count = number of distinct users after merging file + env config;
    removing the last one is refused so the gateway always has at least one account.
    """
    if not valid_username(name):
        return ("invalid username", 400)
    if name in (env_names or []):
        return ("user is defined in the GATEWAY_USERS env and cannot be removed", 409)
    if name not in file_users:
        return ("user not found in the file config", 404)
    if merged_count <= 1:
        return ("cannot remove the last configured user", 409)
    return None


# --------------------------------------------------------------------------- signup requests
# Public signup is a *request* only: nothing here creates an account. An admin
# approves a pending request, which then goes through the normal admin upsert.
SIGNUP_MAX_QUOTA_MB = 256
SIGNUP_MAX_PENDING = 100
SIGNUP_MAX_KEYS = 3
SIGNUP_MAX_KEY_CHARS = 4096


def _pubkey_id(line: str) -> str:
    parts = str(line).split()
    return (parts[0] + ":" + parts[1]) if len(parts) >= 2 else str(line)


def read_signup_requests() -> list[dict]:
    raw = read_json(signup_requests_path(), [])
    if not isinstance(raw, list):
        return []
    out = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip().lower()
        keys = normalize_pubkeys(item.get("pubkeys"))
        if not valid_username(name) or not keys:
            continue
        try:
            quota = int(item.get("quota_mb") or min(default_quota_mb(), SIGNUP_MAX_QUOTA_MB))
        except (TypeError, ValueError):
            quota = min(default_quota_mb(), SIGNUP_MAX_QUOTA_MB)
        out.append({
            "name": name,
            "pubkeys": keys[:SIGNUP_MAX_KEYS],
            "quota_mb": max(1, min(quota, SIGNUP_MAX_QUOTA_MB)),
            "created_at": str(item.get("created_at") or ""),
            "status": "pending",
        })
    return sorted(out, key=lambda r: (r["created_at"], r["name"]))


def write_signup_requests(requests: list[dict]) -> None:
    os.makedirs(config_dir(), exist_ok=True)
    atomic_write_json(signup_requests_path(), requests, mode=0o600)


def validate_signup_request(payload, existing_users: dict,
                            pending: list[dict]) -> tuple[dict | None, tuple[str, int] | None]:
    """Validate a public signup request. Returns (entry, None) or (None, (msg, code))."""
    if not isinstance(payload, dict):
        return None, ("payload must be a JSON object", 400)
    name = str(payload.get("name") or payload.get("username") or "").strip().lower()
    if not valid_username(name):
        return None, ("invalid username (lowercase a-z0-9_- , no reserved names)", 400)
    if name in (existing_users or {}):
        return None, ("username is already taken", 409)
    if any(r.get("name") == name for r in pending):
        return None, ("a signup request for this username is already pending", 409)
    if len(pending) >= SIGNUP_MAX_PENDING:
        return None, ("too many pending signup requests; try again later", 429)
    raw_keys = None
    for kk in ("pubkeys", "pubkey", "keys", "key"):
        if kk in payload:
            raw_keys = payload[kk]
            break
    raw_text = raw_keys if isinstance(raw_keys, str) else json.dumps(raw_keys or "")
    if len(raw_text) > SIGNUP_MAX_KEY_CHARS:
        return None, (f"public key input too large (max {SIGNUP_MAX_KEY_CHARS} chars)", 400)
    keys = normalize_pubkeys(raw_keys)
    if not keys:
        return None, ("at least one valid SSH public key is required", 400)
    if len(keys) > SIGNUP_MAX_KEYS:
        return None, (f"at most {SIGNUP_MAX_KEYS} public keys per request", 400)
    taken = {_pubkey_id(k) for entry in (existing_users or {}).values()
             for k in normalize_pubkeys((entry or {}).get("pubkeys"))}
    taken |= {_pubkey_id(k) for r in pending for k in r.get("pubkeys", [])}
    if any(_pubkey_id(k) in taken for k in keys):
        return None, ("this public key is already registered or pending", 409)
    quota_raw = payload.get("quota_mb", payload.get("quota"))
    if quota_raw in (None, ""):
        quota = min(default_quota_mb(), SIGNUP_MAX_QUOTA_MB)
    else:
        try:
            quota = int(quota_raw)
        except (TypeError, ValueError):
            return None, ("quota_mb must be an integer", 400)
        if not (1 <= quota <= SIGNUP_MAX_QUOTA_MB):
            return None, (f"quota_mb must be between 1 and {SIGNUP_MAX_QUOTA_MB}", 400)
    return {"name": name, "pubkeys": keys, "quota_mb": quota,
            "created_at": iso_time(), "status": "pending"}, None


def create_signup_request(payload, existing_users: dict | None = None) -> tuple[int, dict]:
    if existing_users is None:
        existing_users = merged_users_config()
    pending = read_signup_requests()
    entry, err = validate_signup_request(payload, existing_users, pending)
    if err:
        return err[1], {"ok": False, "error": err[0]}
    pending.append(entry)
    write_signup_requests(pending)
    return 201, {"ok": True, "status": "pending", "user": entry["name"],
                 "message": "signup request received; an admin must approve it before you can log in"}


def get_signup_request(name: str) -> dict | None:
    name = str(name or "").strip().lower()
    for req in read_signup_requests():
        if req["name"] == name:
            return req
    return None


def remove_signup_request(name: str) -> bool:
    name = str(name or "").strip().lower()
    pending = read_signup_requests()
    kept = [r for r in pending if r["name"] != name]
    if len(kept) == len(pending):
        return False
    write_signup_requests(kept)
    return True


def quota_for_user(username: str) -> int:
    _owners = {n.strip().lower() for n in
               os.environ.get("PANEL_OWNER_USERNAMES", "").split(",") if n.strip()}
    if str(username or "").strip().lower() in _owners:
        return OWNER_QUOTA_MB
    users = read_users_file()
    entry = users.get(username) if isinstance(users, dict) else None
    if isinstance(entry, dict):
        try:
            return max(1, int(entry.get("quota_mb") or default_quota_mb()))
        except (TypeError, ValueError):
            pass
    return default_quota_mb()


# --------------------------------------------------------------------------- display / errors
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)([\"']?[A-Za-z0-9_-]*(?:token|secret|passwd|password|pwd|"
    r"api[_-]?key|auth[_-]?key|private[_-]?key|access[_-]?key|credential|"
    r"cookie|session)[A-Za-z0-9_-]*[\"']?\s*[:=]\s*)"
    r"(\"[^\"]*\"|'[^']*'|\S+)")
_SECRET_FLAG_RE = re.compile(
    r"(?i)(--?(?:token|api[_-]?key|secret|password|passwd|pwd|authkey|"
    r"auth[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"private[_-]?key|cookie|credential)\b(?:\s*[:=]\s*|\s+))"
    r"(\"[^\"]*\"|'[^']*'|\S+)")
_SECRET_WORD_RE = re.compile(
    r"(?i)\b(token|api[_-]?key|secret|password|passwd|authkey|cookie)"
    r"(\s*[:=]\s*|\s+)(\"[^\"]*\"|'[^']*'|\S+)")
_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:rnd_|tskey-(?:api|auth|client)-|sk-(?:proj-)?|ghp_|gho_|ghu_|"
    r"ghs_|ghr_|github_pat_|glpat-|xox[baprs]-|AKIA|AIza)[A-Za-z0-9_\-]{8,}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_LONG_HEX_RE = re.compile(r"(?<![A-Za-z0-9])[0-9a-fA-F]{32,}(?![A-Za-z0-9])")
_LONG_B64_RE = re.compile(
    r"(?<![A-Za-z0-9_+/=.\-])[A-Za-z0-9+/=_-]{40,}(?![A-Za-z0-9_+/=.\-])")
_URL_CRED_RE = re.compile(r"(://[^/\s:@]+:)[^@\s]+(@)")
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=\-]{4,}")
_PINGGY_TOKEN_RE = re.compile(r"\b[^\s@+]{4,}(\+tcp@(?:pro|free)\.pinggy\.io)\b")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def mask_secret_text(text, limit: int | None = None) -> str:
    """Mask secret-looking values in cmdlines / error text before display.

    Covers ``--token=x``, ``--token x``, ``API_KEY=x``, JSON-style
    ``"api_key": "x"``, ``Authorization: Bearer x``, URL credentials,
    known token prefixes, JWTs, and long hex/base64 blobs. Ordinary words,
    paths and short ids are left alone. This is display masking only --
    never a substitute for not putting secrets in argv in the first place.
    """
    s = _CONTROL_RE.sub(" ", str(text or ""))
    s = _URL_CRED_RE.sub(r"\1***\2", s)
    s = _PINGGY_TOKEN_RE.sub(r"***\1", s)
    s = _AUTH_SCHEME_RE.sub(lambda m: m.group(1) + " ***", s)
    s = _SECRET_ASSIGN_RE.sub(lambda m: m.group(1) + "***", s)
    s = _SECRET_FLAG_RE.sub(lambda m: m.group(1) + "***", s)
    def _word(m: re.Match) -> str:
        sep, val = m.group(2), m.group(3)
        # "token: x" / "token=x" / quoted values are assignments: mask.
        # Bare "token <word>" in prose ("bad token scope", "token
        # rejected") must stay readable, so only mask values that look
        # like secrets (digit/symbol/mixed-case), not plain English.
        if ":" in sep or "=" in sep or val[:1] in "\"'":
            return m.group(1) + sep + "***"
        core = val.strip(".,;:!?()[]{}")
        secretish = len(core) >= 6 and (
            any(c.isdigit() for c in core)
            or any(c in core for c in "_-.")
            or (any(c.islower() for c in core) and any(c.isupper() for c in core)))
        return m.group(1) + sep + ("***" if secretish else val)

    s = _SECRET_WORD_RE.sub(_word, s)
    s = _KNOWN_TOKEN_RE.sub("***", s)
    s = _JWT_RE.sub("***", s)
    s = _LONG_HEX_RE.sub("***", s)

    def _b64(m: re.Match) -> str:
        tok = m.group(0)
        # A long blob is only treated as a token when it mixes cases and
        # digits (or carries base64 padding/symbols); plain long words,
        # hostnames and identifiers survive.
        mixed = (any(c.isdigit() for c in tok) and any(c.islower() for c in tok)
                 and any(c.isupper() for c in tok))
        return "***" if mixed or any(c in tok for c in "+/=") else tok

    s = _LONG_B64_RE.sub(_b64, s)
    if limit is not None:
        try:
            s = s[:max(0, int(limit))]
        except (TypeError, ValueError):
            pass
    return s


def friendly_error(exc_or_text, fallback: str = "something went wrong; please try again") -> str:
    """Short, secret-free, user-facing error text (never a traceback)."""
    if isinstance(exc_or_text, PermissionError):
        return "permission denied for that action"
    if isinstance(exc_or_text, FileNotFoundError):
        return "that item was not found (it may have been removed)"
    if isinstance(exc_or_text, (TimeoutError, ConnectionError)):
        return "the service did not respond in time; please try again"
    text = mask_secret_text(str(exc_or_text or "")).strip()
    # Drop noisy exception-class prefixes ("ValueError: ...") for display.
    text = re.sub(r"^[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception):\s*", "", text)
    text = " ".join(text.split())
    if not text or text.lower() in ("none", "error"):
        return fallback
    return text[:240]


def quota_bar(percent, width: int = 20) -> str:
    """Fixed-width usage bar; percent is clamped, width is honoured."""
    try:
        width = max(1, min(60, int(width)))
    except (TypeError, ValueError):
        width = 20
    try:
        pct = float(percent)
    except (TypeError, ValueError):
        pct = 0.0
    if not math.isfinite(pct):
        pct = 0.0
    filled = max(0, min(width, round(max(0.0, min(100.0, pct)) / 100 * width)))
    return "█" * filled + "░" * (width - filled)


def plan_line(allocated: dict | None) -> str:
    """One-line allocated-plan summary for MOTD/neofetch/panel reuse."""
    a = allocated if isinstance(allocated, dict) else {}
    cores = a.get("cpu_cores") or "?"
    ram = format_bytes(a.get("ram_total_bytes") or 0)
    disk = format_bytes(a.get("disk_total_bytes") or 0)
    label = "host shared" if a.get("shared_host") else "allocated"
    name = str(a.get("plan_name") or "").strip()
    head = f"Plan: {name} · " if name else "Plan: "
    return f"{head}{cores} CPU · {ram} RAM · {disk} disk ({label})"


def termius_steps(connect: dict | None, username: str = "user") -> list[str]:
    """Clear Termius steps from a connect_info() dict (MOTD/panel reuse)."""
    term = ((connect or {}).get("termius") or {}) if isinstance(connect, dict) else {}
    user = str(term.get("username") or username or "user")
    host, port = term.get("host"), term.get("port")
    if host and isinstance(port, int) and not isinstance(port, bool) \
            and 1 <= port <= 65535:
        if str(term.get("provider") or "") == "frp":
            note = ("  Note: stable FRP relay address — fixed host/port, "
                    "save it in Termius; it does not change on reconnect.")
        elif str(term.get("provider") or "") == "pinggy" and pinggy_token():
            note = ("  Note: Pinggy token endpoint (persistent-ish); if it "
                    "ever stops, copy the current values from the panel.")
        else:
            note = ("  Note: the free relay host/port can change on "
                    "reconnect; copy the current values from the panel.")
        return [
            "Termius: New Host, then set:",
            f"  Host: {host}",
            f"  Port: {port}",
            f"  Username: {user}",
            "  Auth: SSH password or key, then Connect",
            note,
        ]
    return [
        "Termius: public endpoint starting… refresh the panel in a few "
        "seconds and copy the current Host/Port.",
        f"  Username: {user}",
        "  Auth: SSH password or key",
    ]


def health_summary(health: dict | None) -> dict:
    """Consistent health label/counts from a health dict (additive helper).

    ``ok`` in the payload wins when present; otherwise the label is derived
    from component aliveness so MOTD/panel/health never disagree."""
    h = health if isinstance(health, dict) else {}
    comps = h.get("components") if isinstance(h.get("components"), dict) else {}
    alive, down = [], []
    for name, comp in sorted(comps.items()):
        if isinstance(comp, dict) and comp.get("alive"):
            alive.append(str(name))
        elif isinstance(comp, dict) and comp.get("enabled", True):
            down.append(str(name))
    if not h:
        label, ok = "starting", False
    elif h.get("ok") is True:
        label, ok = "online", True
    elif h.get("ok") is False:
        label, ok = "degraded", False
    elif comps and not down:
        label, ok = "online", True
    elif comps:
        label, ok = "degraded", False
    else:
        label, ok = "starting", False
    return {"label": label, "ok": ok, "components_total": len(comps),
            "components_alive": alive, "components_down": down}


def status_label(value) -> str:
    """Human label for a health dict / status string / bool."""
    if isinstance(value, dict):
        return health_summary(value)["label"]
    if isinstance(value, bool):
        return "online" if value else "degraded"
    text = str(value or "").strip().lower().replace("_", " ")
    return text or "starting"


# --------------------------------------------------------------------------- usage / quota
def directory_usage(path: str) -> int:
    """Allocated disk usage of a directory tree in bytes (falls back to size)."""
    total = 0
    if not os.path.isdir(path):
        return 0
    for root, dirs, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                st = os.lstat(os.path.join(root, name))
                blocks = getattr(st, "st_blocks", 0) or 0
                total += blocks * 512 if blocks > 0 else st.st_size
            except OSError:
                pass
        for name in dirs:
            try:
                st = os.lstat(os.path.join(root, name))
                blocks = getattr(st, "st_blocks", 0) or 0
                total += blocks * 512 if blocks > 0 else 0
            except OSError:
                pass
    return total


def list_processes(proc: str = "/proc") -> list[dict]:
    """Snapshot of processes visible in a /proc-like directory (no secrets).

    Returns per-pid: pid, comm, cmdline (truncated), state, ppid, uid,
    cpu_seconds (utime+stime), rss_mb, age_seconds (or None when /proc/uptime
    is unavailable, e.g. in fake test trees).
    """
    try:
        pids = [n for n in os.listdir(proc) if n.isdigit()]
    except OSError:
        return []
    hz = 100
    try:
        hz = int(os.sysconf("SC_CLK_TCK"))
    except (AttributeError, ValueError, OSError):
        pass
    now_ticks = None
    try:
        with open(os.path.join(proc, "uptime"), "r", encoding="ascii") as fh:
            now_ticks = int(float(fh.read().split()[0]) * hz)
    except (OSError, ValueError, IndexError):
        pass
    out: list[dict] = []
    for pid in pids:
        try:
            with open(os.path.join(proc, pid, "stat"), "r", encoding="ascii", errors="replace") as fh:
                stat = fh.read()
            l, r = stat.find("("), stat.rfind(")")
            if l < 0 or r <= l:
                continue
            name = stat[l + 1:r]
            fields = stat[r + 2:].split()
            if len(fields) < 22:
                continue
            state = fields[0]
            ppid = int(fields[1])
            cpu_ticks = int(fields[11]) + int(fields[12])
            rss_pages = int(fields[21])
            starttime = int(fields[19])
            uid = None
            with open(os.path.join(proc, pid, "status"), "r", encoding="ascii", errors="replace") as fh:
                for line in fh:
                    if line.startswith("Uid:"):
                        uid = int(line.split()[1])
                        break
            try:
                with open(os.path.join(proc, pid, "cmdline"), "r", encoding="utf-8", errors="replace") as fh:
                    cmdline = " ".join(fh.read().split("\0")).strip()
            except OSError:
                cmdline = ""
            age = None
            if now_ticks is not None and now_ticks >= starttime:
                age = round((now_ticks - starttime) / hz, 1)
            out.append({
                "pid": int(pid),
                "comm": name,
                "cmdline": mask_secret_text(cmdline, limit=160) or name,
                "state": state,
                "ppid": ppid,
                "uid": uid,
                "cpu_seconds": round(cpu_ticks / hz, 2),
                "rss_mb": round(rss_pages * 4096 / 1048576, 2),
                "age_seconds": age,
            })
        except (OSError, ValueError, IndexError):
            continue
    return sorted(out, key=lambda p: p["pid"])


def proc_status_fields(proc: str, pid: int) -> dict:
    """Read Name/Uid/PPid from /proc/<pid>/status (readable for any uid)."""
    info: dict = {}
    try:
        with open(os.path.join(proc, str(pid), "status"), "r", encoding="utf-8",
                  errors="replace") as fh:
            for line in fh:
                try:
                    if line.startswith("Name:"):
                        info["comm"] = line.split(":", 1)[1].strip()
                    elif line.startswith("Uid:"):
                        parts = line.split()
                        info["ruid"] = int(parts[1])
                        info["euid"] = int(parts[2]) if len(parts) > 2 else int(parts[1])
                    elif line.startswith("PPid:"):
                        info["ppid"] = int(line.split()[1])
                except (IndexError, ValueError):
                    continue
    except OSError:
        return {}
    return info


def cleanup_session_active(uid: int, proc: str = "/proc") -> bool:
    """True if a root-anchored sshd session runs our restricted cleanup shell for uid.

    OpenSSH privsep hierarchy on Debian:
        root sshd [priv] (uid 0) -> session sshd (user@pts/N, uid=user) -> login shell
    The cleanup shell is the login process itself (gwshell.py --cleanup-session,
    execed in place), so its parent is the session sshd and its grandparent is
    the root priv sshd.  We also allow a direct root sshd parent for non-privsep
    layouts.  A normal user-spawned decoy has a shell (not sshd) as parent or
    lacks the root sshd ancestor, so it cannot suppress quota kills.
    """
    proc = proc or "/proc"
    if not os.path.isdir(proc):
        return False
    try:
        entries = os.listdir(proc)
    except OSError:
        return False
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            with open(os.path.join(proc, entry, "cmdline"), "rb") as fh:
                cmdline = fh.read()
        except OSError:
            continue
        if b"gwshell.py" not in cmdline or b"--cleanup-session" not in cmdline:
            continue
        me = proc_status_fields(proc, pid)
        if me.get("ruid") != uid and me.get("euid") != uid:
            continue
        ppid = me.get("ppid")
        if not ppid or ppid <= 1:
            continue
        parent = proc_status_fields(proc, ppid)
        if parent.get("comm") != "sshd":
            continue
        if parent.get("ruid") == 0 or parent.get("euid") == 0:
            return True
        if parent.get("ruid") == uid or parent.get("euid") == uid:
            gppid = parent.get("ppid")
            if not gppid or gppid <= 1:
                continue
            gp = proc_status_fields(proc, gppid)
            if gp.get("comm") == "sshd" and (gp.get("ruid") == 0 or gp.get("euid") == 0):
                return True
    return False


def user_process_pids(uid: int, proc: str = "/proc") -> list[int]:
    """Return pids whose real uid is uid, skipping host-injected ppid-0 processes.

    Render injects helper processes (e.g. /portdetectorv2) into the container
    namespace with ppid 0; they must not be touched by quota enforcement.
    User processes, even daemonized ones, are children of tini (ppid 1).
    """
    pids: list[int] = []
    if not os.path.isdir(proc):
        return pids
    try:
        entries = os.listdir(proc)
    except OSError:
        return pids
    mypid = os.getpid()
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid == mypid:
            continue
        try:
            with open(os.path.join(proc, entry, "status"), "r", encoding="utf-8",
                      errors="replace") as fh:
                status = fh.read()
        except OSError:
            continue
        real_uid = None
        ppid = None
        for line in status.splitlines():
            if line.startswith("Uid:"):
                try:
                    real_uid = int(line.split()[1])
                except (IndexError, ValueError):
                    real_uid = -1
            elif line.startswith("PPid:"):
                try:
                    ppid = int(line.split()[1])
                except (IndexError, ValueError):
                    ppid = None
        if real_uid == uid and ppid != 0:
            pids.append(pid)
    return pids


# Runs as root, drops to the target uid (container root lacks CAP_KILL but has
# CAP_SETUID/CAP_SETGID), and SIGKILLs the given pids as that uid.
_SIGNAL_AS_USER = r"""
import os, signal, sys
uid = int(sys.argv[1])
try:
    os.setgid(uid)
except Exception:
    pass
os.setuid(uid)
killed = 0
for arg in sys.argv[2:]:
    try:
        os.kill(int(arg), signal.SIGKILL)
        killed += 1
    except (OSError, ValueError):
        pass
print(killed)
"""


def kill_user_processes(uid: int) -> int:
    """SIGKILL all processes whose real uid is uid; returns number signalled."""
    pids = user_process_pids(uid)
    if not pids:
        return 0
    killed = 0
    denied: list[int] = []
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
            killed += 1
        except ProcessLookupError:
            continue
        except OSError:
            denied.append(pid)
    if denied and hasattr(os, "setuid"):
        # Root without CAP_KILL gets EPERM for uid-1000 targets; signal them
        # from a tiny helper that switches to the target uid first.
        try:
            res = subprocess.run(
                [sys.executable, "-c", _SIGNAL_AS_USER, str(uid)] + [str(p) for p in denied],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, timeout=8)
            out = (res.stdout or "").strip().splitlines()
            if out:
                killed += max(0, int(out[-1]))
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    return killed


# --------------------------------------------------------------------------- network / stats
def _doh_query(name: str, rtype: str, timeout: float = 0.9) -> list[str]:
    url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode(
        {"name": name, "type": rtype})
    req = urllib.request.Request(url, headers={"accept": "application/dns-json",
                                               "user-agent": "ssh-gateway/1.0"})
    out: list[str] = []
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        want = 28 if rtype == "AAAA" else 1
        for ans in data.get("Answer", []):
            if ans.get("type") != want:
                continue
            try:
                ip = str(ipaddress.ip_address(str(ans.get("data", "")).strip()))
            except ValueError:
                continue
            if ip not in out:
                out.append(ip)
    except Exception:
        return []
    return out


def _egress_ip(timeout: float = 0.9) -> tuple[str, str | None]:
    req = urllib.request.Request("https://api64.ipify.org?format=json",
                                 headers={"user-agent": "ssh-gateway/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        ip = str(ipaddress.ip_address(str(data.get("ip", "")).strip()))
        return ip, ("ipv6" if ":" in ip else "ipv4")
    except Exception:
        return "", None


def local_ipv6_addresses() -> list[str]:
    out: list[str] = []
    try:
        with open("/proc/net/if_inet6", "r", encoding="ascii") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 6:
                    continue
                addr_hex, _idx, _plen, scope, _flags, dev = parts[:6]
                if dev == "lo":
                    continue
                if int(scope, 16) != 0:  # only global scope
                    continue
                try:
                    ip = str(ipaddress.IPv6Address(int(addr_hex, 16)))
                except ValueError:
                    continue
                if ip.startswith("fe80") or ip == "::1":
                    continue
                if ip not in out:
                    out.append(ip)
    except OSError:
        pass
    return out


def collect_network_info(timeout: float = 0.9) -> dict:
    ssh_host = ssh_hostname()
    web_host = web_hostname()
    edge_v6: list[str] = []
    edge_v4: list[str] = []
    for host in dict.fromkeys((ssh_host, web_host)):
        for ip in _doh_query(host, "AAAA", timeout):
            if ip not in edge_v6:
                edge_v6.append(ip)
        for ip in _doh_query(host, "A", timeout):
            if ip not in edge_v4:
                edge_v4.append(ip)
    egress_ip, egress_family = _egress_ip(timeout)
    ident = instance_identity()
    return {
        "ssh_host": ssh_host,
        "web_host": web_host,
        "web_url": ident["web_url"],
        "is_child": ident["is_child"],
        "instance_name": ident["name"],
        "edge_ipv6": edge_v6[:4],
        "edge_ipv4": edge_v4[:4],
        "container_ipv6": local_ipv6_addresses()[:4],
        "egress_ip": egress_ip,
        "egress_family": egress_family,
        "updated_at": time.time(),
        "updated_at_iso": iso_time(),
    }


def refresh_net_cache(timeout: float = 0.9, write: bool = True) -> dict:
    net = collect_network_info(timeout)
    if write:
        try:
            os.makedirs(state_dir(), exist_ok=True)
            atomic_write_json(net_cache_file(), net, mode=0o644)
        except OSError:
            pass
    return net


def read_net_cache(max_age: float = 180.0, timeout: float = 0.8) -> dict:
    cached = read_json(net_cache_file(), None)
    if isinstance(cached, dict) and (
            cached.get("web_host") != web_hostname()
            or (not is_child_instance()
                and cached.get("ssh_host") != ssh_hostname())):
        cached = None  # identity changed (e.g. child disk with main cache)
    if isinstance(cached, dict) and cached.get("edge_ipv6") is not None:
        try:
            age = time.time() - float(cached.get("updated_at", 0))
        except (TypeError, ValueError):
            age = 999999
        if age <= max_age:
            return cached
    try:
        return refresh_net_cache(timeout=timeout, write=True)
    except Exception:
        return cached if isinstance(cached, dict) else {
            "ssh_host": ssh_hostname(), "web_host": web_hostname(),
            "edge_ipv6": [], "edge_ipv4": [], "container_ipv6": [],
            "egress_ip": "", "egress_family": None,
        }


def read_pid_fingerprint() -> str:
    try:
        with open(fingerprint_file(), "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def _meminfo() -> dict:
    info: dict = {}
    try:
        with open("/proc/meminfo", "r", encoding="ascii") as f:
            for line in f:
                if ":" not in line:
                    continue
                key, rest = line.split(":", 1)
                parts = rest.strip().split()
                if parts and parts[0].isdigit():
                    info[key] = int(parts[0]) * 1024  # kB -> bytes
    except OSError:
        pass
    return info


def _cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.lower().startswith("model name") and ":" in line:
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _uptime_seconds() -> float:
    try:
        with open("/proc/uptime", "r", encoding="ascii") as f:
            return float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return time.time() - START_TIME


def format_bytes(n) -> str:
    try:
        n = float(n)
    except (TypeError, ValueError):
        n = 0.0
    if not math.isfinite(n) or n < 0:
        n = 0.0
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(n)} B"
            return f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TB"


def format_duration(seconds) -> str:
    try:
        raw = float(seconds)
        seconds = int(max(0, raw)) if math.isfinite(raw) else 0
    except (TypeError, ValueError, OverflowError):
        seconds = 0
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h {mins}m"
    if hours:
        return f"{hours}h {mins}m"
    if mins:
        return f"{mins}m {secs}s"
    return f"{secs}s"


# ---------------------------------------------------------------------------
# Allocated specs: what THIS instance was sold, not the shared host under it.
# /proc/meminfo + os.cpu_count() describe the whole physical host (e.g. a
# 32-core / 123GB box under a 12 CPU / 96GB plan), so neofetch/Monitor/MOTD
# must prefer, in order: (1) finite cgroup limits, (2) VPS_* plan env set at
# provisioning (Render may not enforce cgroup == plan), (3) host values,
# honestly labelled "host shared".
_CGROUP_UNLIMITED = 1 << 60  # v1 sentinel is ~2^63; anything huge = no limit


def _read_text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return ""


def parse_cpu_max(text: str) -> float | None:
    """cgroup v2 cpu.max '<quota> <period>' -> cores; 'max ...' -> None."""
    parts = str(text or "").split()
    if not parts or parts[0].lower() == "max":
        return None
    try:
        quota = float(parts[0])
        period = float(parts[1]) if len(parts) > 1 else 100000.0
    except ValueError:
        return None
    if not (math.isfinite(quota) and math.isfinite(period)) \
            or quota <= 0 or period <= 0:
        return None
    cores = quota / period
    return cores if math.isfinite(cores) and cores <= 100000 else None


def parse_cpuset(text: str) -> int | None:
    """cpuset.cpus[.effective] '0-3,8' -> 5; empty/invalid -> None."""
    total = 0
    for chunk in str(text or "").strip().split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            if "-" in chunk:
                lo, hi = chunk.split("-", 1)
                lo, hi = int(lo), int(hi)
                if lo < 0 or hi < lo or hi - lo > 100000:
                    return None
                total += hi - lo + 1
            else:
                if int(chunk) < 0:
                    return None
                total += 1
            if total > 100000:
                return None
        except ValueError:
            return None
    return total or None


def parse_memory_limit(text: str) -> int | None:
    """memory.max / memory.limit_in_bytes -> bytes; max/huge -> None."""
    raw = str(text or "").strip().split()
    if not raw or raw[0].lower() == "max":
        return None
    try:
        parsed = float(raw[0])
        if not math.isfinite(parsed):
            return None
        value = int(parsed)
    except (ValueError, OverflowError):
        return None
    if value <= 0 or value >= _CGROUP_UNLIMITED:
        return None
    return value


def _cgroup_v2_dirs(root: str) -> list[str]:
    """Leaf cgroup dir (from /proc/self/cgroup) up to root, deepest first."""
    dirs = [root]
    for line in _read_text("/proc/self/cgroup").splitlines():
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[0] == "0" and parts[2].startswith("/"):
            rel = parts[2].strip("/")
            chain = []
            while rel:
                chain.append(os.path.join(root, rel))
                rel = os.path.dirname(rel)
            # Only trust the chain if it exists under this root (tests pass
            # a tmp root where /proc/self/cgroup must not leak in).
            dirs = [d for d in chain if os.path.isdir(d)] + [root]
            break
    seen, out = set(), []
    for d in dirs:
        if d not in seen:
            seen.add(d)
            out.append(d)
    return out


def _cgroup_limits(root: str) -> dict:
    """Finite cgroup cpu/memory limits + current usage (v2, then v1)."""
    cpu_cores = None
    mem_limit = mem_current = None
    for d in _cgroup_v2_dirs(root):
        quota = parse_cpu_max(_read_text(os.path.join(d, "cpu.max")))
        cpuset = parse_cpuset(
            _read_text(os.path.join(d, "cpuset.cpus.effective"))
            or _read_text(os.path.join(d, "cpuset.cpus")))
        cand = min([x for x in (quota, cpuset) if x], default=None)
        if cand and (cpu_cores is None or cand < cpu_cores):
            cpu_cores = cand
        limit = parse_memory_limit(_read_text(os.path.join(d, "memory.max")))
        if limit and (mem_limit is None or limit < mem_limit):
            mem_limit = limit
            cur = parse_memory_limit(
                _read_text(os.path.join(d, "memory.current")))
            mem_current = cur
        elif mem_current is None:
            # Usage is useful even when the limit is 'max' (env gives total).
            mem_current = parse_memory_limit(
                _read_text(os.path.join(d, "memory.current")))
    if cpu_cores is None:  # cgroup v1: <root>/cpu, <root>/cpuset
        for sub in ("cpu", "cpu,cpuacct"):
            quota = parse_memory_limit(
                _read_text(os.path.join(root, sub, "cpu.cfs_quota_us")))
            period = parse_memory_limit(
                _read_text(os.path.join(root, sub, "cpu.cfs_period_us")))
            if quota and period:
                cpu_cores = quota / period
                break
        cpuset = parse_cpuset(
            _read_text(os.path.join(root, "cpuset", "cpuset.cpus")))
        if cpuset:
            cpu_cores = min(cpu_cores, cpuset) if cpu_cores else cpuset
    if mem_limit is None:  # cgroup v1 memory controller
        mem_limit = parse_memory_limit(_read_text(
            os.path.join(root, "memory", "memory.limit_in_bytes")))
        if mem_current is None:
            mem_current = parse_memory_limit(_read_text(
                os.path.join(root, "memory", "memory.usage_in_bytes")))
    return {"cpu_cores": cpu_cores, "mem_limit": mem_limit,
            "mem_current": mem_current}


def cgroup_cpu_usage_usec(root: str | None = None) -> int | None:
    """Container CPU time consumed (v2 cpu.stat / v1 cpuacct.usage)."""
    root = root or os.environ.get("GW_CGROUP_ROOT") or "/sys/fs/cgroup"
    for d in _cgroup_v2_dirs(root):
        for line in _read_text(os.path.join(d, "cpu.stat")).splitlines():
            if line.startswith("usage_usec"):
                try:
                    return int(line.split()[1])
                except (ValueError, IndexError):
                    pass
    for sub in ("cpuacct", "cpu,cpuacct"):
        raw = _read_text(os.path.join(root, sub, "cpuacct.usage"))
        if raw.isdigit():
            return int(raw) // 1000  # ns -> usec
    return None


def _env_float(env: dict, key: str, hi: float) -> float | None:
    try:
        value = float(str(env.get(key) or "").strip())
    except (ValueError, AttributeError):
        return None
    return value if math.isfinite(value) and 0 < value <= hi else None


def _num(value: float):
    try:
        value = float(value)
    except (TypeError, ValueError):
        return 0
    if not math.isfinite(value):
        return 0
    return int(value) if value == int(value) else round(value, 2)


def _safe_nonneg_int(value) -> int:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return 0
    if not math.isfinite(parsed) or parsed <= 0:
        return 0
    return int(parsed)


def allocated_specs(env: dict | None = None,
                    cgroup_root: str | None = None,
                    host_cores: float | None = None,
                    host_mem_total: int | None = None,
                    host_mem_used: int | None = None,
                    disk_total: int | None = None,
                    disk_used: int | None = None,
                    hostname: str | None = None) -> dict:
    """Allocated CPU/RAM/disk for this instance (see precedence above).

    Every field carries its source ('cgroup' | 'env' | 'host' | 'statvfs')
    so callers can label host fallbacks 'host shared' instead of passing
    the shared box off as the customer's VPS."""
    env = os.environ if env is None else env
    if not hasattr(env, "get"):  # os.environ is a Mapping, not a dict
        env = {}
    if cgroup_root is None:
        cgroup_root = str(env.get("GW_CGROUP_ROOT") or "/sys/fs/cgroup")
    if host_cores is None:
        host_cores = os.cpu_count() or 1
    try:
        host_cores = float(host_cores)
    except (TypeError, ValueError):
        host_cores = float(os.cpu_count() or 1)
    if not math.isfinite(host_cores) or host_cores <= 0:
        host_cores = float(os.cpu_count() or 1)
    host_mem_total = _safe_nonneg_int(host_mem_total) \
        if host_mem_total is not None else None
    host_mem_used = _safe_nonneg_int(host_mem_used) \
        if host_mem_used is not None else None
    disk_total = _safe_nonneg_int(disk_total) if disk_total is not None else None
    disk_used = _safe_nonneg_int(disk_used) if disk_used is not None else None
    if host_mem_total is None or host_mem_used is None:
        mem = _meminfo()
        if host_mem_total is None:
            host_mem_total = mem.get("MemTotal", 0)
        if host_mem_used is None:
            avail = mem.get("MemAvailable", mem.get("MemFree", 0))
            host_mem_used = max(0, host_mem_total - avail)
    cg = _cgroup_limits(cgroup_root)

    plan_name = _CONTROL_RE.sub(
        " ", str(env.get("VPS_PLAN_NAME") or "")).strip()[:60]
    env_cores = _env_float(env, "VPS_CPU_CORES", 1024)
    env_ram_mb = _env_float(env, "VPS_RAM_MB", 16 * 1024 * 1024)
    env_disk_gb = _env_float(env, "VPS_DISK_GB", 1024 * 1024)

    if cg["cpu_cores"]:
        cores, cpu_source = cg["cpu_cores"], "cgroup"
    elif env_cores:
        cores, cpu_source = env_cores, "env"
    else:
        cores, cpu_source = float(host_cores), "host"

    if cg["mem_limit"]:
        ram_total, ram_source = cg["mem_limit"], "cgroup"
    elif env_ram_mb:
        ram_total, ram_source = int(env_ram_mb * 1048576), "env"
    else:
        ram_total, ram_source = int(host_mem_total or 0), "host"
    if cg["mem_current"] is not None:
        ram_used = cg["mem_current"]
    elif ram_source == "host":
        ram_used = int(host_mem_used or 0)
    else:
        ram_used = min(int(host_mem_used or 0), ram_total)
    ram_used = max(0, min(ram_used, ram_total)) if ram_total else 0

    if env_disk_gb:
        disk_total_alloc = int(env_disk_gb * 1073741824)
        disk_source = "env"
    else:
        disk_total_alloc = int(disk_total or 0)
        disk_source = "statvfs"
    disk_used_alloc = max(0, int(disk_used or 0))
    if disk_total_alloc:
        disk_used_alloc = min(disk_used_alloc, disk_total_alloc)

    raw_host = hostname if hostname is not None else socket.gethostname()
    vps_name = str(env.get("VPS_NAME") or "").strip()[:63]
    if vps_name and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", vps_name):
        display_host = vps_name
    elif plan_name or env_cores or env_ram_mb:
        slug = re.sub(r"[^a-z0-9]+", "-", plan_name.lower()).strip("-")
        display_host = slug or "vps"
    else:
        display_host = str(raw_host or "").split(".")[0] or "host"

    shared = cpu_source == "host" or ram_source == "host"
    return {
        "plan_name": plan_name or None,
        "display_host": display_host,
        "cpu_cores": _num(cores), "cpu_source": cpu_source,
        "host_cores": _num(host_cores),
        "ram_total_bytes": ram_total, "ram_used_bytes": ram_used,
        "ram_source": ram_source,
        "ram_percent": round(ram_used * 100.0 / ram_total, 1)
                       if ram_total else 0.0,
        "disk_total_bytes": disk_total_alloc,
        "disk_used_bytes": disk_used_alloc,
        "disk_source": disk_source,
        "disk_percent": round(disk_used_alloc * 100.0 / disk_total_alloc, 1)
                        if disk_total_alloc else 0.0,
        "shared_host": shared,
        "label": "host shared" if shared else "allocated",
    }


def collect_resources() -> dict:
    """Resources of THIS instance: allocated specs, not the shared host."""
    mem = _meminfo()
    host_total = mem.get("MemTotal", 0)
    host_avail = mem.get("MemAvailable",
                          mem.get("MemFree", 0) + mem.get("Cached", 0)
                          + mem.get("Buffers", 0))
    host_used = max(0, host_total - host_avail)
    load = [0.0, 0.0, 0.0]
    try:
        load = [round(x, 2) for x in os.getloadavg()]
    except (OSError, AttributeError):
        pass
    disk_total = disk_used = 0
    target = data_dir()
    try:
        du = shutil.disk_usage(target)
        disk_total, disk_used = du.total, du.used
    except OSError:
        try:
            du = shutil.disk_usage("/")
            disk_total, disk_used = du.total, du.used
        except OSError:
            pass
    alloc = allocated_specs(host_mem_total=host_total,
                            host_mem_used=host_used,
                            disk_total=disk_total, disk_used=disk_used)
    mem_total = alloc["ram_total_bytes"]
    mem_used = alloc["ram_used_bytes"]
    mem_avail = max(0, mem_total - mem_used)
    disk_total = alloc["disk_total_bytes"]
    disk_used = alloc["disk_used_bytes"]
    return {
        "hostname": alloc["display_host"],
        "kernel": platform.release(),
        "python": platform.python_version(),
        "cpu_count": alloc["cpu_cores"],
        "cpu_model": _cpu_model(),
        "cpu_source": alloc["cpu_source"],
        "plan_name": alloc["plan_name"],
        "shared_host": alloc["shared_host"],
        "specs_label": alloc["label"],
        "allocated": alloc,
        "load": load,
        "memory": {
            "total_bytes": mem_total,
            "used_bytes": mem_used,
            "available_bytes": mem_avail,
            "total_mb": round(mem_total / 1048576.0, 0),
            "used_mb": round(mem_used / 1048576.0, 0),
            "available_mb": round(mem_avail / 1048576.0, 0),
            "percent": alloc["ram_percent"],
            "source": alloc["ram_source"],
        },
        "disk": {
            "mount": target,
            "total_bytes": disk_total,
            "used_bytes": disk_used,
            "free_bytes": max(0, disk_total - disk_used),
            "total_gb": round(disk_total / 1073741824.0, 1),
            "used_gb": round(disk_used / 1073741824.0, 1),
            "free_gb": round(max(0, disk_total - disk_used) / 1073741824.0, 1),
            "percent": alloc["disk_percent"],
            "source": alloc["disk_source"],
        },
        "uptime_seconds": round(_uptime_seconds(), 1),
    }


def tsnet_address() -> dict:
    """Connect address written by the tsnet sidecar ($TSNET_DIR/fqdn.txt:
    line 1 MagicDNS name/IP, line 2 tailnet port). {} until it has joined."""
    base = os.environ.get("TSNET_DIR", "").strip() or os.path.join(data_dir(), "tsnet-gw")
    try:
        with open(os.path.join(base, "fqdn.txt"), encoding="utf-8") as f:
            lines = [ln.strip() for ln in f.read().splitlines() if ln.strip()]
    except OSError:
        return {}
    if not lines or not re.fullmatch(r"[A-Za-z0-9._-]+", lines[0]):
        return {}
    port = 2222
    if len(lines) > 1 and lines[1].isdigit() and 1 <= int(lines[1]) <= 65535:
        port = int(lines[1])
    return {"address": lines[0], "port": port}


def tailscale_auth_key() -> str:
    """One Tailscale auth key, either env name (TS_AUTH_KEY wins)."""
    return (os.environ.get("TS_AUTH_KEY", "").strip()
            or os.environ.get("TAILSCALE_AUTHKEY", "").strip())


def tailscale_hostname() -> str:
    host = os.environ.get("TAILSCALE_HOSTNAME", "").strip().lower()
    if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", host or ""):
        return host
    if is_child_instance():
        slug = re.sub(r"[^a-z0-9-]+", "-",
                      str(os.environ.get("VPS_NAME") or "vps").lower()).strip("-")
        return slug[:63] or "vps"
    return "ssh-commandor"


def tailscale_error_hint(text: str) -> str:
    """Honest, actionable hint for a tailscale up/serve/funnel failure."""
    low = str(text or "").lower()
    if any(k in low for k in ("authkey", "auth key", "unauthorized", "invalid key", "expired")):
        return ("auth key rejected/consumed/expired: create a REUSABLE auth key "
                "(Tailscale admin > Settings > Keys, Reusable + Ephemeral off, "
                "tag the node) and set TS_AUTH_KEY in Render env only")
    if "funnel" in low and any(k in low for k in ("not enabled", "denied", "permission", "attribute", "https")):
        return ("Funnel not allowed yet: enable MagicDNS + HTTPS certificates "
                "and add the funnel node attribute in the tailnet policy file")
    if "approval" in low or "pending" in low:
        return "node needs approval in the Tailscale admin console (Machines)"
    return "check TS_AUTH_KEY (reusable), MagicDNS/HTTPS, funnel policy attribute, node approval"

def tailscale_configured() -> bool:
    """Either env name counts; TS_AUTH_KEY wins (see tailscale_auth_key)."""
    return bool(tailscale_auth_key())


def tsnet_enabled() -> bool:
    """Legacy tsnet sidecar is opt-in only: running it beside tailscaled
    would join a second node with the same hostname. Set TSNET_ENABLED=1
    to re-enable it (and then tailscaled/Funnel should stay off)."""
    return os.environ.get("TSNET_ENABLED", "").strip().lower() in ("1", "true", "yes", "on")


def tailscale_up_args(auth_key: str = "") -> list:
    args = ["up", f"--hostname={tailscale_hostname()}", "--accept-dns=false"]
    if auth_key:
        args.append("--authkey=" + auth_key)
    return args


def tailscale_serve_args() -> list:
    """Tailnet-only raw TCP 2222 -> sshd (what the tsnet sidecar used to do)."""
    return ["serve", "--bg", "--yes", "--tcp=2222", "tcp://127.0.0.1:22"]


def tailscale_funnel_args() -> list:
    """Public raw-TCP Funnel on 443/8443/10000 -> sshd :22.

    Exact CLI form (Tailscale >=1.52):
      tailscale funnel --bg --yes --tcp=443 tcp://127.0.0.1:22
    NOTE: Funnel's public ingress is TLS/SNI-routed, so a plain-SSH
    client may be refused at the ingress even when this is configured;
    health reports funnel configured, not plain-SSH verified."""
    return ["funnel", "--bg", "--yes",
            f"--tcp={tailscale_funnel_port()}", "tcp://127.0.0.1:22"]


def tailscale_funnel_port() -> int:
    """Funnel only accepts 443/8443/10000; default 443 (Termius-friendly)."""
    try:
        port = int(os.environ.get("TAILSCALE_FUNNEL_PORT", "443"))
    except ValueError:
        return 443
    return port if port in (443, 8443, 10000) else 443


def tailscale_address() -> dict:
    """Node MagicDNS name written by the tailscaled bootstrap
    (state/tailscale/fqdn.txt), falling back to the legacy tsnet sidecar
    address so an existing node name keeps showing during migration."""
    path = os.path.join(state_dir(), "tailscale", "fqdn.txt")
    try:
        with open(path, encoding="utf-8") as f:
            lines = [ln.strip() for ln in f.read().splitlines() if ln.strip()]
    except OSError:
        lines = []
    if lines and re.fullmatch(r"[A-Za-z0-9._-]+", lines[0]):
        return {"address": lines[0].rstrip("."), "port": tailscale_funnel_port(),
                "tailnet_port": 2222}
    legacy = tsnet_address()
    if legacy.get("address"):
        return {"address": legacy["address"], "port": tailscale_funnel_port(),
                "tailnet_port": int(legacy.get("port") or 2222)}
    return {}


# --------------------------------------------------------------------------- FRP relay
# Stable public SSH address via the owner's own relay VPS running frps
# (see deploy/relay/): frpc in this container dials OUT to frps and asks
# for one fixed remotePort -> sshd 127.0.0.1:22, so the Termius
# host:port never changes. Preference order for the published endpoint:
#   1. FRP (fixed forever, while the relay VPS + DNS stay put)
#   2. Pinggy with PINGGY_TOKEN (persistent-ish, paid)
#   3. free Pinggy (host/port rotates on reconnect)
# FRP is opt-in: it only runs when FRP_SERVER_ADDR + FRP_TOKEN +
# FRP_REMOTE_PORT are all set and valid (frp_configured()). The token
# lives in env + the generated state/frpc.toml (0600) and is never
# logged, returned by status, or put in argv.
FRP_DEFAULT_SERVER_PORT = 7000
_FRP_ENV_NAMES = ("FRP_SERVER_ADDR", "FRP_SERVER_PORT", "FRP_TOKEN",
                  "FRP_REMOTE_PORT", "FRP_PUBLIC_HOST", "FRP_ENABLED")


def _frp_env(env: dict | None) -> dict:
    return os.environ if env is None else env


def _valid_relay_host(value) -> str:
    """Hostname or IP literal for a relay address; '' when invalid."""
    raw = str(value or "").strip().rstrip(".")
    if not raw or "://" in raw or "/" in raw or "@" in raw \
            or any(c.isspace() for c in raw):
        return ""
    try:
        return str(ipaddress.ip_address(raw.strip("[]")))
    except ValueError:
        pass
    return _clean_hostname(raw)


def _frp_port(raw, default: int | None) -> int | None:
    text = str(raw or "").strip()
    if not text:
        return default
    try:
        port = int(text)
    except ValueError:
        return None
    return port if 1 <= port <= 65535 else None


def frp_enabled(env: dict | None = None) -> bool:
    """FRP switch: on unless FRP_ENABLED=0/false/no/off. Being enabled
    is not enough to run — see frp_configured() (addr+token+remote)."""
    return str(_frp_env(env).get("FRP_ENABLED", "")).strip().lower() \
        not in ("0", "false", "no", "off")


def frp_token(env: dict | None = None) -> str:
    """The shared frps/frpc auth token. Internal use only (config file
    + log masking); never log or return this from any API/status."""
    return str(_frp_env(env).get("FRP_TOKEN", "")).strip()


def frp_config(env: dict | None = None) -> dict:
    """Validated FRP settings WITHOUT the token value (safe to log/show).

    {enabled, configured, any_set, server_addr, server_port,
     remote_port, public_host, token_present, errors[]}
    configured = enabled and every required value valid. errors name
    the offending env var, never its value."""
    env = _frp_env(env)
    errors: list[str] = []
    enabled = frp_enabled(env)
    any_set = any(str(env.get(name, "")).strip() for name in _FRP_ENV_NAMES)
    server_addr = _valid_relay_host(env.get("FRP_SERVER_ADDR"))
    if str(env.get("FRP_SERVER_ADDR", "")).strip() and not server_addr:
        errors.append("FRP_SERVER_ADDR is not a valid hostname or IP")
    server_port = _frp_port(env.get("FRP_SERVER_PORT"), FRP_DEFAULT_SERVER_PORT)
    if server_port is None:
        errors.append("FRP_SERVER_PORT must be a port number 1-65535")
        server_port = FRP_DEFAULT_SERVER_PORT
    remote_port = _frp_port(env.get("FRP_REMOTE_PORT"), None)
    if str(env.get("FRP_REMOTE_PORT", "")).strip() and remote_port is None:
        errors.append("FRP_REMOTE_PORT must be a port number 1-65535")
    token = frp_token(env)
    if token and (len(token) < 8 or any(ord(c) < 33 or ord(c) == 127
                                        for c in token)):
        errors.append("FRP_TOKEN must be at least 8 chars, no spaces")
    public_host = _valid_relay_host(env.get("FRP_PUBLIC_HOST"))
    if str(env.get("FRP_PUBLIC_HOST", "")).strip() and not public_host:
        errors.append("FRP_PUBLIC_HOST is not a valid hostname or IP")
    if not public_host:
        public_host = server_addr
    configured = bool(enabled and server_addr and remote_port
                      and token and not errors)
    return {
        "enabled": enabled,
        "configured": configured,
        "any_set": any_set,
        "server_addr": server_addr or None,
        "server_port": server_port,
        "remote_port": remote_port,
        "public_host": public_host or None,
        "token_present": bool(token),
        "errors": errors,
    }


def frp_configured(env: dict | None = None) -> bool:
    """True when frpc should run: enabled + valid addr/token/remote."""
    return frp_config(env)["configured"]


def frp_public_host(env: dict | None = None) -> str:
    """Host customers put in Termius: FRP_PUBLIC_HOST (e.g. the DNS name
    ssh.commandor.my.id pointing at the relay) or the server address."""
    return frp_config(env)["public_host"] or ""


def frpc_config_path() -> str:
    return os.path.join(state_dir(), "frpc.toml")


def _toml_string(value: str) -> str:
    # JSON string syntax is valid TOML basic-string syntax for the
    # values we emit (hostnames, IPs, tokens without control chars).
    return json.dumps(str(value), ensure_ascii=True)


def write_frp_client_config(path: str | None = None,
                            env: dict | None = None) -> str:
    """Write state/frpc.toml (0600, atomic) from the FRP env.

    Raises ValueError (env-var names only, never values) when FRP is
    not configured. The token is written only into this file; callers
    must never log the file contents."""
    cfg = frp_config(env)
    if not cfg["configured"]:
        missing = [name for name, ok in (
            ("FRP_SERVER_ADDR", cfg["server_addr"]),
            ("FRP_TOKEN", cfg["token_present"]),
            ("FRP_REMOTE_PORT", cfg["remote_port"]),
        ) if not ok]
        detail = "; ".join(cfg["errors"]
                           + ([f"missing {', '.join(missing)}"] if missing else [])
                           + ([] if cfg["enabled"] else ["FRP_ENABLED=0"]))
        raise ValueError(f"FRP relay not configured ({detail})")
    text = "\n".join([
        "# Generated by gateway.py from FRP_* env - do not edit, do not share.",
        f"serverAddr = {_toml_string(cfg['server_addr'])}",
        f"serverPort = {cfg['server_port']}",
        'auth.method = "token"',
        f"auth.token = {_toml_string(frp_token(env))}",
        # Exit on login failure so the supervisor restarts with backoff
        # instead of frpc retrying in a tight, unobserved loop.
        "loginFailExit = true",
        "",
        "[[proxies]]",
        'name = "ssh"',
        'type = "tcp"',
        'localIP = "127.0.0.1"',
        "localPort = 22",
        f"remotePort = {cfg['remote_port']}",
        "",
    ])
    path = path or frpc_config_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp." + str(os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def frp_log_event(text: str) -> str | None:
    """Classify an frpc log line: 'ready' (proxy started, publish the
    endpoint), 'login' (logged in, proxy not confirmed yet), 'error',
    or None. Only 'ready' may publish: login alone does not prove the
    fixed remote port was actually bound for us."""
    low = _ANSI_RE.sub("", str(text or "")).lower()
    if "start proxy success" in low or "proxy added" in low \
            and "success" in low:
        return "ready"
    if "login to server success" in low:
        return "login"
    if ("login to server failed" in low or "start proxy error" in low
            or "proxy error" in low or "[e]" in low):
        return "error"
    return None


def frp_status(env: dict | None = None) -> dict:
    """Token-free FRP status for /api/status relay.frp + offline status.
    `address` is set only when the FRP endpoint is the published one."""
    cfg = frp_config(env)
    pub = public_ssh_address()
    published = pub if pub.get("provider") == "frp" else {}
    return {
        "enabled": cfg["enabled"],
        "configured": cfg["configured"],
        "provider": "frp",
        "server_addr": cfg["server_addr"],
        "server_port": cfg["server_port"],
        "remote_port": cfg["remote_port"],
        "public_host": cfg["public_host"],
        "address": (f"{published['host']}:{published['port']}"
                    if published else None),
        "errors": cfg["errors"],
    }


def public_ssh_path() -> str:
    return os.path.join(state_dir(), "public_ssh.json")


def public_ssh_address() -> dict:
    """Published public raw-TCP SSH endpoint (state/public_ssh.json:
    {host, port, provider, updated_at}), provider 'frp' (stable, wins)
    or 'pinggy' (fallback). {} until a relay has published one. This is
    the plain-SSH Termius endpoint: Funnel's public side is
    TLS/SNI-routed and its ts.net name does not resolve publicly, so
    plain SSH cannot use it directly."""
    doc = read_json(public_ssh_path(), {}) or {}
    host = str(doc.get("host") or "").strip()
    try:
        port = int(doc.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    if not _valid_relay_host(host) or not (1 <= port <= 65535):
        return {}
    return {"host": host, "port": port,
            "provider": str(doc.get("provider") or "pinggy"),
            "updated_at": doc.get("updated_at")}


def write_public_ssh(host: str, port: int, provider: str = "pinggy") -> dict:
    """Atomically publish the relay endpoint connect_info() reads.

    Provider priority: a published FRP endpoint is never overwritten by
    Pinggy (the fallback must not steal the stable address); FRP may
    overwrite Pinggy. Returns the endpoint that is actually published
    after the call, so a refused Pinggy publish returns the FRP doc."""
    provider = str(provider or "pinggy").strip().lower() or "pinggy"
    doc = {"host": str(host).strip().rstrip("."), "port": int(port),
           "provider": provider, "updated_at": iso_time()}
    if not _valid_relay_host(doc["host"]) \
            or not (1 <= doc["port"] <= 65535):
        raise ValueError(f"invalid public ssh endpoint {host!r}:{port!r}")
    current = public_ssh_address()
    rank = {"railway": 4, "frp": 3, "playit": 2, "pinggy": 1}
    if rank.get(str(current.get("provider") or ""), 0) > rank.get(provider, 0):
        return current
    atomic_write_json(public_ssh_path(), doc, mode=0o644)
    return doc


def clear_public_ssh(provider: str | None = None) -> bool:
    """Drop a stale relay endpoint (relay disconnected/restarting) so
    the UI never shows a dead host:port as if it worked.

    Provider-aware: clear_public_ssh('pinggy') only removes a Pinggy
    endpoint and never the FRP one, and vice versa. provider=None
    clears whatever is published (back-compat). Returns True when a
    file was removed."""
    if provider is not None:
        current = public_ssh_address()
        want = str(provider).strip().lower()
        if not current or str(current.get("provider") or "pinggy") != want:
            return False
    try:
        os.unlink(public_ssh_path())
        return True
    except OSError:
        return False


# --------------------------------------------------------------------------- railway relay
# Outbound pool to the owner's Railway TCP relay (gwrelay.py). RELAY_ADDR
# is also the public SSH address. RELAY_TOKEN is never logged or returned.
def relay_addr(env: dict | None = None) -> dict:
    env = os.environ if env is None else env
    host, sep, port_text = str(env.get("RELAY_ADDR", "")).strip().rpartition(":")
    host = _valid_relay_host(host) if sep else ""
    port = _frp_port(port_text, None)
    if not host or not port or not (1 <= port <= 65535):
        return {}
    return {"host": host, "port": port, "provider": "railway"}


def relay_token(env: dict | None = None) -> str:
    env = os.environ if env is None else env
    return str(env.get("RELAY_TOKEN", "")).strip()


def relay_config(env: dict | None = None) -> dict:
    env = os.environ if env is None else env
    raw, addr, token = str(env.get("RELAY_ADDR", "")).strip(), relay_addr(env), relay_token(env)
    any_set = bool(raw or token)
    errors = []
    if any_set and not addr:
        errors.append("RELAY_ADDR must be host:port")
    if any_set and (not token or any(c.isspace() for c in token)):
        errors.append("RELAY_TOKEN must be set, without whitespace")
    return {"configured": bool(any_set and not errors), "any_set": any_set,
            "host": addr.get("host"), "port": addr.get("port"), "errors": errors}


def relay_configured(env: dict | None = None) -> bool:
    return relay_config(env)["configured"]


def relay_status(env: dict | None = None) -> dict:
    cfg = relay_config(env)
    pub = public_ssh_address()
    live = pub.get("provider") == "railway"
    return {"enabled": cfg["any_set"], "configured": cfg["configured"],
            "provider": "railway",
            "address": f"{pub['host']}:{pub['port']}" if live else None,
            "errors": cfg["errors"]}


# --------------------------------------------------------------------------- playit relay
# Free static address via playit.gg: agent dials out, user creates a TCP
# tunnel in playit dashboard to 127.0.0.1:22 and sets PLAYIT_ADDRESS to
# the static host:port playit assigns. Preference: FRP > playit >
# Pinggy token > free Pinggy. Secret only in env, passed to agent via
# SECRET_KEY env (never argv/logs/status).
def playit_secret(env: dict | None = None) -> str:
    env = os.environ if env is None else env
    return str(env.get("PLAYIT_SECRET_KEY", "")).strip()

def playit_enabled(env: dict | None = None) -> bool:
    env = os.environ if env is None else env
    return str(env.get("PLAYIT_ENABLED", "")).strip().lower() not in ("0", "false", "no", "off")

def playit_address(env: dict | None = None) -> dict:
    """Parse PLAYIT_ADDRESS host:port (static address from dashboard)."""
    env = os.environ if env is None else env
    raw = str(env.get("PLAYIT_ADDRESS", "")).strip()
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.strip().rstrip("/")
    if raw.startswith("[") and "]:" in raw:
        host, _, port_s = raw[1:].partition("]:")
    else:
        host, _, port_s = raw.rpartition(":")
    host = _valid_relay_host(host)
    try:
        port = int(port_s)
    except (TypeError, ValueError):
        port = 0
    if not host or not (1 <= port <= 65535):
        return {}
    return {"host": host, "port": port, "provider": "playit"}

def playit_config(env: dict | None = None) -> dict:
    env = os.environ if env is None else env
    errors = []
    addr = playit_address(env)
    if str(env.get("PLAYIT_ADDRESS", "")).strip() and not addr:
        errors.append("PLAYIT_ADDRESS must be host:port from the playit dashboard")
    secret = playit_secret(env)
    if secret and (len(secret) < 8 or any(ord(c) < 33 or ord(c) == 127 for c in secret)):
        errors.append("PLAYIT_SECRET_KEY looks invalid")
    configured = bool(playit_enabled(env) and secret and addr and not errors)
    return {"enabled": playit_enabled(env), "configured": configured,
            "secret_present": bool(secret), "address": addr or None,
            "errors": errors}

def playit_configured(env: dict | None = None) -> bool:
    return playit_config(env)["configured"]

def playit_status(env: dict | None = None) -> dict:
    cfg = playit_config(env)
    pub = public_ssh_address()
    published = pub if pub.get("provider") == "playit" else {}
    return {"enabled": cfg["enabled"], "configured": cfg["configured"],
            "provider": "playit",
            "address": (f"{published['host']}:{published['port']}" if published
                        else (f"{cfg['address']['host']}:{cfg['address']['port']}"
                              if cfg["address"] else None)),
            "errors": cfg["errors"]}

def playit_log_event(text: str) -> str | None:
    low = _ANSI_RE.sub("", str(text or "")).lower() if "_ANSI_RE" in globals() else str(text or "").lower()
    if any(k in low for k in ("tunnel running", "agent online", "connected to playit",
                              "tunnels are ready", "playit agent started", "registered")):
        return "ready"
    if any(k in low for k in ("invalid secret", "authentication failed", "failed to connect")):
        return "error"
    return None

def pinggy_enabled() -> bool:
    """Public TCP relay is on by default; PINGGY_ENABLED=0 disables it."""
    return os.environ.get("PINGGY_ENABLED", "").strip().lower() \
        not in ("0", "false", "no", "off")


def pinggy_token() -> str:
    return os.environ.get("PINGGY_TOKEN", "").strip()


def pinggy_args(token: str | None = None) -> list:
    """ssh client args for the Pinggy TCP relay -> sshd 127.0.0.1:22.

    Free:  ssh -p 443 -R0:127.0.0.1:22 tcp@free.pinggy.io
    Token: ssh -p 443 -R0:127.0.0.1:22 <token>+tcp@pro.pinggy.io
    The token rides in argv (Pinggy has no env/file form); callers must
    mask it in every log line (see gateway.mask_secret)."""
    tok = pinggy_token() if token is None else str(token).strip()
    dest = f"{tok}+tcp@pro.pinggy.io" if tok else "tcp@free.pinggy.io"
    return ["-p", "443",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ServerAliveInterval=30",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "BatchMode=yes",
            "-R0:127.0.0.1:22", dest]


_PINGGY_TCP_RE = re.compile(
    r"tcp://([A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]):(\d{1,5})\b")
_PINGGY_HOST_RE = re.compile(
    r"\b([A-Za-z0-9][A-Za-z0-9._-]*\.pinggy\.(?:link|io)):(\d{1,5})\b")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def parse_pinggy_address(text: str) -> dict | None:
    """Extract the assigned public endpoint from Pinggy ssh output.

    Handles tcp://<host>.a.free.pinggy.link:<port>, the pro variant,
    bare <host>.pinggy.link:<port>, ANSI colour codes and surrounding
    banner text. Returns {host, port, provider} or None. The relay's
    own free.pinggy.io/pro.pinggy.io ssh endpoints are never returned."""
    clean = _ANSI_RE.sub("", str(text or ""))
    for rx in (_PINGGY_TCP_RE, _PINGGY_HOST_RE):
        for m in rx.finditer(clean):
            host = m.group(1).rstrip(".").lower()
            port = int(m.group(2))
            if host in ("free.pinggy.io", "pro.pinggy.io", "a.pinggy.io"):
                continue
            if not re.fullmatch(r"[A-Za-z0-9._-]+", host) \
                    or not (1 <= port <= 65535):
                continue
            return {"host": host, "port": port, "provider": "pinggy"}
    return None


def connect_info(username: str = "user") -> dict:
    """Ordered connect instructions: Termius first via the published
    public TCP relay endpoint — FRP stable address when configured and
    logged in, else Pinggy token, else free Pinggy — a real public
    host:port, no Tailscale/cloudflared app on the client. Until a
    relay publishes, the Termius
    slot honestly says the public endpoint is starting; the ts.net
    Funnel name is NOT shown as working (it does not resolve publicly
    and Funnel ingress is TLS/SNI-routed). Then tailnet :2222 (needs
    the Tailscale app + same tailnet), cloudflared fallback last."""
    user = username or "user"
    ident = instance_identity()
    # Resolve placeholder "user" to a real SSH account on THIS instance:
    # main gateway user (e.g. xpt_t) differs from child VPS user (owner).
    ssh_users = []
    try:
        cfg = merged_users_config()
        ssh_users = [{"name": n, "password_login": bool((e or {}).get("password_login"))}
                     for n, e in sorted(cfg.items()) if valid_username(n)]
    except Exception:
        ssh_users = []
    if user == "user" and ssh_users:
        pw = [u["name"] for u in ssh_users if u["password_login"]]
        user = pw[0] if pw else ssh_users[0]["name"]
    instance_label = (f"dedicated VPS {ident['name']}" if ident["is_child"]
                      else "main gateway (not a dedicated VPS)")
    ts = tailscale_address()
    # Main keeps advertising its tailnet fallback; a child only when
    # Tailscale is actually configured on the child (a stale fqdn file
    # alone must not resurrect the main gateway's node).
    ts_ready = (not ident["is_child"]) or tailscale_configured()
    node = ts.get("address") or f"{tailscale_hostname()}.<your-tailnet>.ts.net"
    funnel_port = int(ts.get("port") or tailscale_funnel_port())
    pub = public_ssh_address()
    frp = frp_config()
    if pub:
        # Preference was decided at publish time (FRP > Pinggy token >
        # free Pinggy); here we only label honestly what is live.
        provider = str(pub.get("provider") or "pinggy")
        if provider == "railway":
            note = ("Stable Railway relay address — fixed host/port, "
                    "save it in Termius.")
        elif provider == "frp":
            note = ("Stable relay address (your FRP relay) — fixed "
                    "host/port, save it in Termius; it does not change "
                    "on reconnect.")
        elif provider == "playit":
            note = ("Static playit.gg address — save it in Termius; "
                    "it stays the same while the tunnel exists.")
        elif pinggy_token():
            note = ("Public relay endpoint (Pinggy token, "
                    "persistent-ish; re-copy from here if it stops).")
        else:
            note = ("Free relay address can change when it reconnects — "
                    "always copy the current host/port from here.")
        termius = {"host": pub["host"], "port": int(pub["port"]),
                   "username": user, "auth": "SSH password or key",
                   "via": "public-tcp-relay", "provider": provider,
                   "status": "ready", "note": note,
                   "instance_label": instance_label, "ssh_users": ssh_users}
        ssh_host = f"[{pub['host']}]" if ":" in pub["host"] else pub["host"]
        ssh_cmd = f"ssh -p {pub['port']} {user}@{ssh_host}"
    else:
        # Nothing published yet: status stays 'starting', never 'ready'
        # on config alone — FRP must log in + start its proxy first.
        if relay_configured():
            note = ("public endpoint starting… (Railway relay connecting; "
                    "refresh in a few seconds)")
        elif playit_configured():
            note = ("public endpoint starting… (playit agent connecting; "
                    "refresh in a few seconds)")
            if pinggy_enabled():
                note += " Pinggy fallback also starting."
        elif frp["configured"]:
            note = ("public endpoint starting… (FRP relay connecting to "
                    f"{frp['public_host']}:{frp['remote_port']}; refresh "
                    "in a few seconds)")
            if pinggy_enabled():
                note += " Pinggy fallback also starting."
        elif frp["any_set"] and frp["errors"]:
            note = ("FRP relay misconfigured: " + "; ".join(frp["errors"])
                    + (". Pinggy fallback starting…" if pinggy_enabled()
                       else "."))
        elif pinggy_enabled():
            note = ("public endpoint starting… (Pinggy relay connecting; "
                    "refresh in a few seconds)")
        else:
            note = ("public endpoint disabled (PINGGY_ENABLED=0, no FRP "
                    "relay configured)"
                    + ("" if ident["is_child"] else
                       "; use the tailnet or cloudflared fallback below"))
        termius = {"host": None, "port": None, "username": user,
                   "auth": "SSH password or key", "via": "starting",
                   "provider": "railway" if relay_configured() else "frp" if frp["configured"] else ("playit" if playit_configured() else "pinggy"),
                   "status": "starting", "note": note}
        ssh_cmd = ""
    # A child has no Cloudflare tunnel / tailnet of its own unless the
    # owner configured one: never advertise the main gateway's fallbacks.
    cf_ready = bool(os.environ.get("TUNNEL_TOKEN", "").strip()) \
        or not ident["is_child"]
    return {
        "termius": termius,
        "ssh": ssh_cmd,
        "funnel": f"ssh -p {funnel_port} {user}@{node}" if ts_ready else "",
        "tailscale": f"ssh -p 2222 {user}@{node}" if ts_ready else "",
        "cloudflared": ('ssh -o ProxyCommand="cloudflared access ssh --hostname %h" '
                        f"{user}@{ssh_hostname()}") if cf_ready else "",
        "node": node if ts_ready else "",
        "funnel_port": funnel_port,
        "public": pub,
        "web_host": ident["web_host"],
        "web_url": ident["web_url"],
        "instance_name": ident["name"],
        "is_child": ident["is_child"],
    }


def collect_status_offline(username: str | None = None) -> dict:
    """Build a status payload from persisted state files (used by MOTD / CLI).

    The orchestrator builds its own live payload; this reads /data/state/*.
    """
    users = merged_users_config() if os.environ.get("GATEWAY_USERS") else read_users_file()
    if not users and os.path.isfile(users_config_path()):
        users = read_users_file()
    if not isinstance(users, dict):
        users = {}
    health = read_json(health_file(), {}) or {}
    if not isinstance(health, dict):
        health = {}
    usage_doc = read_json(usage_file(), {}) or {}
    if not isinstance(usage_doc, dict):
        usage_doc = {}
    usage_map = usage_doc.get("users", {}) if isinstance(usage_doc.get("users"), dict) else {}
    net = read_net_cache()
    resources = collect_resources()
    user_stats = []
    for name, entry in sorted(users.items()):
        if not valid_username(name):
            continue
        if not isinstance(entry, dict):
            entry = {}
        home = user_home(name)
        try:
            quota_mb = max(1, int(entry.get("quota_mb") or default_quota_mb()))
        except (TypeError, ValueError):
            quota_mb = default_quota_mb()
        quota_bytes = quota_mb * 1024 * 1024
        used = None
        cached = usage_map.get(name)
        if isinstance(cached, dict) \
                and isinstance(cached.get("used_bytes"), int) \
                and not isinstance(cached.get("used_bytes"), bool) \
                and cached["used_bytes"] >= 0:
            used = cached["used_bytes"]
        if used is None:
            try:
                used = directory_usage(home)
            except OSError:
                used = 0
        pct = round(used * 100.0 / quota_bytes, 1) if quota_bytes else 0.0
        user_stats.append({
            "name": name,
            "home": home,
            "quota_mb": quota_mb,
            "quota_bytes": quota_bytes,
            "used_bytes": used,
            "percent": pct,
            "quota_bar": quota_bar(pct),
            "over_quota": used > quota_bytes,
        })
    health.setdefault("interval_sec", health_interval_sec())
    summary = health_summary(health)
    health.setdefault("label", summary["label"])
    connect = connect_info(username or "user")
    ident = instance_identity()
    pub = public_ssh_address()
    if ident["is_child"] and pub:
        ssh_host, ssh_port = pub["host"], int(pub["port"])
    else:
        ssh_host, ssh_port = ident["ssh_host"], 22
    net = dict(net) if isinstance(net, dict) else {}
    net.update({"ssh_host": ssh_host, "web_host": ident["web_host"],
                "web_url": ident["web_url"], "is_child": ident["is_child"],
                "instance_name": ident["name"]})
    return {
        "gateway": {
            "version": VERSION,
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
            "plan_name": ident["plan_name"],
            "custom_domain": ident["custom_domain"],
            "generated_at": iso_time(),
        },
        "network": net,
        "resources": resources,
        "users": user_stats,
        "relay": {"tsnet": tsnet_address(), "tailscale": tailscale_address(),
                  "frp": frp_status(), "playit": playit_status(),
                  "railway": relay_status(),
                  "public_ssh": public_ssh_address(), "connect": connect},
        "health": health,
        "health_summary": summary,
        "status_label": summary["label"],
        "plan_line": plan_line(resources.get("allocated")),
        "termius_steps": termius_steps(connect, username or "user"),
        "host_key_fingerprint": health.get("host_key_fingerprint") or read_pid_fingerprint(),
        "current_user": username,
    }
