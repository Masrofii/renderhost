#!/usr/bin/env python3
"""Dedicated-VPS provisioning on the owner's Render account.

Each buyer gets a NEW Render web service running this same repo (Docker,
branch ssh-gateway) with its own disk, SSH user and Pinggy Termius endpoint.
The Render API key lives only in this (main) panel's env: it is never logged,
returned by any API, or passed into a child service. Child services receive
only a sha512crypt password *hash* (never plaintext) via
GATEWAY_PASSWORD_HASHES_JSON, registration locked off, and the owner's
usernames locked in PANEL_OWNER_USERNAMES so a customer cannot claim owner
on their child instance.
"""
from __future__ import annotations

import json
import math
import os
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

import gwcommon as C

# Sell catalog. render_cost_usd is what the owner pays Render (approx, shown
# only in owner/admin views); price_usd is the customer sell price.
DEFAULT_CATALOG = {
    "starter":  {"label": "Starter",  "cpu": "0.5 CPU", "ram_mb": 512,
                 "price_usd": 10, "render_cost_usd": 7},
    "standard": {"label": "Standard", "cpu": "1 CPU",   "ram_mb": 2048,
                 "price_usd": 30, "render_cost_usd": 25},
    "pro":      {"label": "Pro",      "cpu": "2 CPU",   "ram_mb": 4096,
                 "price_usd": 95, "render_cost_usd": 85},
    "pro_plus": {"label": "Pro Plus", "cpu": "4 CPU",   "ram_mb": 8192,
                 "price_usd": 190, "render_cost_usd": 175},
    "2c-8g":    {"label": "Pro RAM",  "cpu": "2 CPU",   "ram_mb": 8192,
                 "price_usd": 155, "render_cost_usd": 135},
    "2c-16g":   {"label": "Max RAM",  "cpu": "2 CPU",   "ram_mb": 16384,
                 "price_usd": 230, "render_cost_usd": 200},
    "pro_max":  {"label": "Pro Max",  "cpu": "4 CPU",   "ram_mb": 16384,
                 "price_usd": 260, "render_cost_usd": 225},
    "8c-16g":   {"label": "Ultra CPU", "cpu": "8 CPU",  "ram_mb": 16384,
                 "price_usd": 350, "render_cost_usd": 300},
    "4c-32g":   {"label": "Ultra RAM", "cpu": "4 CPU",  "ram_mb": 32768,
                 "price_usd": 400, "render_cost_usd": 350},
    "pro_ultra": {"label": "Pro Ultra", "cpu": "8 CPU", "ram_mb": 32768,
                 "price_usd": 520, "render_cost_usd": 450},
    "12c-24g":  {"label": "Titan CPU", "cpu": "12 CPU", "ram_mb": 24576,
                 "price_usd": 520, "render_cost_usd": 450},
    "12c-48g":  {"label": "Titan",     "cpu": "12 CPU", "ram_mb": 49152,
                 "price_usd": 920, "render_cost_usd": 800},
    "8c-64g":   {"label": "Colossus RAM", "cpu": "8 CPU", "ram_mb": 65536,
                 "price_usd": 1150, "render_cost_usd": 1000},
    "12c-96g":  {"label": "COLOSSUS MAX", "cpu": "12 CPU", "ram_mb": 98304,
                 "price_usd": 1750, "render_cost_usd": 1500},
}
DISK_CHOICES_GB = (5, 10, 25, 50, 100, 250, 500)
DISK_COST_PER_GB_USD = 0.25  # approx Render persistent-disk pricing
RENDER_API_BASE = "https://api.render.com/v1"
# Statuses that count against the 1-dedicated-VPS-per-customer guard.
ACTIVE_STATUSES = ("pending_payment", "awaiting_setup", "provisioning",
                   "live", "suspended")


def catalog() -> dict:
    """Catalog with env overrides: VPS_CATALOG_JSON may override price_usd /
    label per plan, e.g. {"starter": {"price_usd": 8}}. Unknown plans and
    non-numeric prices are ignored; specs themselves are Render's and are
    not overridable."""
    out = {k: dict(v) for k, v in DEFAULT_CATALOG.items()}
    raw = os.environ.get("VPS_CATALOG_JSON", "").strip()
    if raw:
        try:
            overrides = json.loads(raw)
        except ValueError:
            overrides = None
        if isinstance(overrides, dict):
            for key, ov in overrides.items():
                if key not in out or not isinstance(ov, dict):
                    continue
                if "price_usd" in ov and not isinstance(ov["price_usd"], bool):
                    try:
                        price = float(ov["price_usd"])
                    except (TypeError, ValueError):
                        price = None
                    if price is not None and math.isfinite(price) \
                            and 0 <= price <= 100000:
                        price = round(price, 2)
                        out[key]["price_usd"] = \
                            int(price) if price == int(price) else price
                if isinstance(ov.get("label"), str) and ov["label"].strip():
                    label = re.sub(r"[\x00-\x1f\x7f]+", " ", ov["label"])
                    out[key]["label"] = " ".join(label.split())[:40]
    return out


def validate_catalog(cat: dict | None = None) -> list[str]:
    """Return catalog problems ([] = sellable). Pure check, no env writes."""
    cat = catalog() if cat is None else cat
    if not isinstance(cat, dict) or not cat:
        return ["catalog is empty"]
    errors = []
    for key, spec in cat.items():
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", str(key)):
            errors.append(f"{key}: invalid plan key")
            continue
        if not isinstance(spec, dict):
            errors.append(f"{key}: spec must be an object")
            continue
        if not str(spec.get("label") or "").strip():
            errors.append(f"{key}: label is required")
        cpu = str(spec.get("cpu") or "")
        m = re.match(r"\s*([0-9]+(?:\.[0-9]+)?)\s*CPU\s*$", cpu)
        if not m or not (0 < float(m.group(1)) <= 1024):
            errors.append(f"{key}: cpu must look like '2 CPU'")
        ram = spec.get("ram_mb")
        if isinstance(ram, bool) or not isinstance(ram, (int, float)) \
                or not math.isfinite(float(ram)) or not (64 <= ram <= 16 * 1024 * 1024):
            errors.append(f"{key}: ram_mb out of range")
        for field in ("price_usd", "render_cost_usd"):
            value = spec.get(field)
            if isinstance(value, bool) or not isinstance(value, (int, float)) \
                    or not math.isfinite(float(value)) \
                    or not (0 <= value <= 100000):
                errors.append(f"{key}: {field} must be a number 0..100000")
    return errors


def format_price(value, period: str = "") -> str:
    """'$10', '$10.50', '$1,750' (+ optional '/30d'); junk -> '$0'."""
    try:
        amount = float(value)
    except (TypeError, ValueError):
        amount = 0.0
    if isinstance(value, bool) or not math.isfinite(amount) or amount < 0:
        amount = 0.0
    text = f"${amount:,.0f}" if amount == int(amount) else f"${amount:,.2f}"
    return text + (f"/{period}" if period else "")


def price_label(plan: str, disk_gb=None, period: str = "30d") -> str:
    """Sell-price label for a plan (+ disk add-on when given)."""
    spec = catalog().get(str(plan or ""), {})
    total = float(spec.get("price_usd") or 0)
    if disk_gb is not None and not isinstance(disk_gb, bool):
        try:
            total += max(0, int(disk_gb)) * DISK_COST_PER_GB_USD
        except (TypeError, ValueError):
            pass
    return format_price(total, period)


STATUS_LABELS = {
    "pending_payment": "Pending payment",
    "awaiting_setup": "Awaiting setup",
    "provisioning": "Provisioning",
    "live": "Live",
    "suspended": "Suspended",
    "deleted": "Deleted",
    "failed": "Failed",
    "expired": "Expired",
}


def status_label(status) -> str:
    text = str(status or "").strip().lower()
    return STATUS_LABELS.get(text, text.replace("_", " ").title() or "Unknown")


def is_active_status(status) -> bool:
    return str(status or "").strip().lower() in ACTIVE_STATUSES


def _expiry_epoch(value) -> float | None:
    if isinstance(value, bool) or value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(float(value)) else None
    text = str(value).strip()
    try:
        return float(text)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def expiry_label(expires_at, now: float | None = None) -> str:
    """'Expires in 12d', 'Expires today', 'Expired 3d ago', or ''."""
    epoch = _expiry_epoch(expires_at)
    if epoch is None:
        return ""
    now = time.time() if now is None else float(now)
    days = math.floor((epoch - now) / 86400)
    if epoch <= now:
        ago = math.floor((now - epoch) / 86400)
        return "Expired today" if ago == 0 else f"Expired {ago}d ago"
    if days == 0:
        return "Expires today"
    return f"Expires in {days}d"


def order_status_label(order: dict | None, now: float | None = None) -> str:
    """Status + expiry in one label, e.g. 'Live · Expires in 12d'."""
    order = order if isinstance(order, dict) else {}
    label = status_label(order.get("status"))
    expiry = expiry_label(order.get("expires_at") or order.get("plan_expires"),
                          now=now)
    return f"{label} · {expiry}" if expiry else label


def public_catalog() -> dict:
    """Customer view: sell price + specs, no Render cost."""
    return {k: {**{f: v[f] for f in ("label", "cpu", "ram_mb", "price_usd")},
                "price_label": format_price(v["price_usd"], "30d")}
            for k, v in catalog().items()}


def auto_provision() -> bool:
    """Default ON (owner sells on-demand: buy = provision immediately).
    VPS_AUTO_PROVISION=0 makes buys wait as pending_payment until the owner
    approves with one tap after payment."""
    return os.environ.get("VPS_AUTO_PROVISION", "1").strip().lower() not in (
        "0", "false", "no", "off")


def render_config() -> dict:
    repo = os.environ.get("RENDER_REPO_URL", "").strip()
    if not re.fullmatch(r"https://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+", repo or ""):
        repo = "https://github.com/Masrofii/renderhost"
    branch = os.environ.get("RENDER_BRANCH", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,99}", branch or "") \
            or ".." in branch:
        branch = "ssh-gateway"
    region = os.environ.get("RENDER_REGION", "").strip().lower()
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,30}", region or ""):
        region = "frankfurt"
    return {
        "api_key": os.environ.get("RENDER_API_KEY", "").strip(),
        "owner_id": os.environ.get("RENDER_OWNER_ID", "").strip(),
        "repo": repo,
        "branch": branch,
        "region": region,
    }


def render_configured() -> bool:
    cfg = render_config()
    return bool(cfg["api_key"] and cfg["owner_id"])


def sanitize_error(text, api_key: str = "") -> str:
    """Error text safe to store/show: API key and token-looking strings out."""
    s = str(text or "")
    if api_key:
        s = s.replace(str(api_key), "***")
    s = C.mask_secret_text(s)
    s = " ".join(s.split())
    return s.strip()[:300] or "Render API error"


_RENDER_HINTS = {
    400: "Render rejected the request; check the plan/disk/repo settings",
    401: "Render API key is invalid or revoked; update RENDER_API_KEY",
    402: "Render billing/payment issue on the owner account",
    403: "Render API key lacks permission for this owner/workspace",
    404: "Render service/owner not found; check RENDER_OWNER_ID",
    409: "Render conflict (the service may already exist); refresh status",
    422: "Render rejected the service settings; check plan, region and disk",
    429: "Render rate limit hit; wait a minute and retry",
}


def friendly_render_error(status, text="", api_key: str = "") -> str:
    """Owner-friendly, secret-free Render failure (keeps the HTTP prefix)."""
    try:
        code = int(status)
    except (TypeError, ValueError):
        code = 0
    hint = _RENDER_HINTS.get(code)
    if hint is None and code >= 500:
        hint = "Render had a server error; retry in a few minutes"
    detail = sanitize_error(text, api_key)
    # The raw body may already carry our prefix; do not repeat it.
    detail = re.sub(r"^Render API HTTP \d+:\s*", "", detail)
    if detail == "Render API error":
        detail = ""
    base = f"Render API HTTP {code}" if code else "Render API error"
    parts = [base]
    if hint:
        parts.append(hint)
    if detail and detail not in (hint or ""):
        parts.append(detail[:180])
    return ": ".join(parts)[:300]


class RenderError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def _urllib_transport(method: str, url: str, headers: dict,
                      body: bytes | None, timeout: float):
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RenderError(
            "Render API unreachable (network/timeout); retry in a few minutes: "
            + sanitize_error(str(exc))) from exc


class RenderClient:
    """Minimal Render API client. transport(method,url,headers,body,timeout)
    -> (status, bytes) is injectable for tests; no real calls in tests."""

    def __init__(self, api_key: str | None = None, transport=None,
                 timeout: float = 30.0):
        self.api_key = (api_key if api_key is not None
                        else render_config()["api_key"])
        self.transport = transport or _urllib_transport
        self.timeout = timeout

    def request(self, method: str, path: str, payload: dict | None = None):
        if not self.api_key:
            raise RenderError(
                "RENDER_API_KEY is not set (dedicated VPS provisioning "
                "needs the owner's Render API key on the main panel)")
        method = str(method or "GET").upper()
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            raise RenderError(f"unsupported Render API method {method!r}")
        path = str(path or "")
        if not path.startswith("/") or "://" in path or any(
                c in path for c in "\r\n\x00"):
            raise RenderError("invalid Render API path")
        url = RENDER_API_BASE + path
        headers = {"Authorization": f"Bearer {self.api_key}",
                   "Accept": "application/json"}
        body = None
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        try:
            status, raw = self.transport(method, url, headers, body, self.timeout)
            status = int(status)
        except RenderError:
            raise
        except Exception as exc:  # transport bug / network: never leak key
            raise RenderError(
                "Render API unreachable (network/timeout); retry in a few "
                "minutes: " + sanitize_error(str(exc), self.api_key)) from exc
        text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw or "")
        if status >= 400:
            raise RenderError(
                friendly_render_error(status, text, self.api_key),
                status=status)
        if not text.strip():
            return {}
        try:
            return json.loads(text)
        except ValueError:
            return {}

    @staticmethod
    def _service_path(service_id: str, suffix: str = "") -> str:
        sid = str(service_id or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", sid):
            raise RenderError("invalid Render service id")
        return f"/services/{sid}{suffix}"

    def create_service(self, payload: dict) -> dict:
        return self.request("POST", "/services", payload)

    def get_service(self, service_id: str) -> dict:
        return self.request("GET", self._service_path(service_id))

    def list_deploys(self, service_id: str, limit: int = 1) -> list:
        try:
            limit = max(1, min(100, int(limit)))
        except (TypeError, ValueError):
            limit = 1
        out = self.request(
            "GET", self._service_path(service_id, f"/deploys?limit={limit}"))
        return out if isinstance(out, list) else []

    def suspend_service(self, service_id: str) -> dict:
        return self.request("POST", self._service_path(service_id, "/suspend"))

    def resume_service(self, service_id: str) -> dict:
        return self.request("POST", self._service_path(service_id, "/resume"))

    def delete_service(self, service_id: str) -> dict:
        return self.request("DELETE", self._service_path(service_id))

    def set_env_var(self, service_id: str, key: str, value: str) -> dict:
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", str(key or "")):
            raise RenderError("invalid env var name")
        return self.request("PUT", self._service_path(
            service_id, f"/env-vars/{key}"), {"value": str(value)})

    def trigger_deploy(self, service_id: str) -> dict:
        return self.request("POST", self._service_path(service_id, "/deploys"),
                            {"clearCache": "do_not_clear"})


def fetch_child_status(service_url: str, transport=None,
                       timeout: float = 10.0) -> dict:
    """GET {service_url}/api/status from a child instance (no auth headers,
    never the Render key). Returns {} on any failure."""
    url = str(service_url or "").rstrip("/")
    if not re.match(r"^https://[A-Za-z0-9._-]+(:\d+)?$", url):
        return {}
    transport = transport or _urllib_transport
    try:
        status, raw = transport("GET", url + "/api/status",
                                {"Accept": "application/json"}, None, timeout)
        status = int(status)
    except Exception:
        return {}
    if status != 200:
        return {}
    try:
        doc = json.loads(raw.decode("utf-8", "replace")
                         if isinstance(raw, bytes) else str(raw))
    except ValueError:
        return {}
    return doc if isinstance(doc, dict) else {}


def _valid_endpoint(host, port, provider) -> dict:
    host = str(host or "").strip().rstrip(".").lower()
    if isinstance(port, bool) or not isinstance(port, int):
        return {}
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*[a-z0-9]", host) \
            or not (1 <= port <= 65535):
        return {}
    provider = re.sub(r"[^A-Za-z0-9_-]", "", str(provider or "pinggy"))[:32]
    return {"host": host, "port": port, "provider": provider or "pinggy"}


def service_is_suspended(service: dict) -> bool:
    """Render API: suspended is "suspended"/"not_suspended" string
    (truthy either way!) or bool in older shapes. Only explicit
    suspended counts; "not_suspended" must never mark an order."""
    if not isinstance(service, dict):
        return False
    details = service.get("serviceDetails") or {}
    for value in (service.get("suspended"), details.get("suspended")
                  if isinstance(details, dict) else None):
        if value is True or (isinstance(value, str)
                             and value.strip().lower() == "suspended"):
            return True
    return False


def child_termius_endpoint(child_status: dict) -> dict:
    """Pull child's Termius endpoint (railway preferred by child
    public_ssh ranking, else frp/playit/pinggy) from /api/status."""
    if not isinstance(child_status, dict):
        return {}
    relay = child_status.get("relay") or {}
    if not isinstance(relay, dict):
        return {}
    pub = relay.get("public_ssh") or {}
    if isinstance(pub, dict):
        out = _valid_endpoint(pub.get("host"), pub.get("port"),
                              pub.get("provider") or "pinggy")
        if out:
            return out
    connect = relay.get("connect") or {}
    term = connect.get("termius") or {} if isinstance(connect, dict) else {}
    if isinstance(term, dict) and term.get("status") in (None, "ready"):
        return _valid_endpoint(term.get("host"), term.get("port"),
                               term.get("provider") or term.get("via") or "pinggy")
    return {}


def service_name(username: str, order_id: str) -> str:
    base = re.sub(r"[^a-z0-9-]+", "-", str(username or "user").lower())
    base = re.sub(r"-{2,}", "-", base).strip("-") or "user"
    suffix = re.sub(r"[^a-z0-9]", "", str(order_id or "").lower())[:6] or "order"
    # Truncate the username, never the order suffix (uniqueness).
    base = base[:48 - len("vps--") - len(suffix)].strip("-") or "user"
    return f"vps-{base}-{suffix}"


def build_create_payload(order: dict, owner_usernames: str = "",
                         panel_name: str = "") -> dict:
    """Render create-service payload for one dedicated VPS order.

    order keys: id, user (buyer), ssh_username, plan, disk_gb, pubkeys,
    password_hash (sha512crypt or ""). The API key is NOT part of the
    payload and is never sent to the child; TUNNEL_TOKEN is deliberately
    absent so cloudflared stays off on the child."""
    if not isinstance(order, dict):
        raise RenderError("invalid VPS order")
    cfg = render_config()
    ssh_user = str(order.get("ssh_username") or "").strip().lower()
    if not C.valid_username(ssh_user):
        raise RenderError("invalid SSH username for dedicated VPS")
    if str(order.get("plan") or "") not in catalog():
        raise RenderError(
            f"unknown dedicated VPS plan {order.get('plan')!r}; "
            "pick a plan from the catalog")
    try:
        disk_gb = int(order.get("disk_gb"))
    except (TypeError, ValueError):
        disk_gb = 0
    if isinstance(order.get("disk_gb"), bool) \
            or (isinstance(order.get("disk_gb"), float)
                and not order["disk_gb"].is_integer()) \
            or disk_gb not in DISK_CHOICES_GB:
        raise RenderError(
            "disk_gb must be one of "
            + ", ".join(str(d) for d in DISK_CHOICES_GB) + " GB")
    if not str(order.get("id") or "").strip():
        raise RenderError("VPS order id is required")
    password_hash = str(order.get("password_hash") or "")
    if password_hash and not C.valid_password_hash(password_hash):
        raise RenderError(
            "SSH password must be seeded as a sha512crypt hash, never plaintext")
    # Auth presence (password and/or key) is enforced by the panel buy /
    # assign flows; the payload builder stays usable for spec-only checks.
    pubkeys = C.normalize_pubkeys(order.get("pubkeys") or [])
    quota_mb = disk_gb * 1024
    gateway_users = {ssh_user: {"pubkeys": pubkeys,
                                "quota_mb": quota_mb,
                                "password_login": bool(password_hash)}}
    # Allocated specs for the child: neofetch/Monitor must show the plan
    # sold, not the shared physical host under the container. Plain spec
    # values only, never secrets. Owner-assign uses this same payload.
    spec = catalog().get(order.get("plan"), {})
    cpu_match = re.match(r"\s*([0-9]+(?:\.[0-9]+)?)", str(spec.get("cpu") or ""))
    cpu_cores = cpu_match.group(1) if cpu_match else ""
    name = service_name(order.get("user") or ssh_user, order["id"])
    env = [
        {"key": "GATEWAY_USERS", "value": json.dumps(gateway_users)},
        {"key": "PANEL_REGISTRATION", "value": "off"},
        {"key": "PINGGY_ENABLED", "value": "1"},
        # RELAY_ADDR/RELAY_TOKEN deliberately NOT copied from main:
        # each child needs its OWN Railway relay service/port, else
        # it would steal/conflict with main gateway fixed address.
        # Owner sets child's own RELAY_ADDR+RELAY_TOKEN on child
        # service in Render to get fixed address; until then Pinggy.
        {"key": "VPS_SINGLE_USER", "value": ssh_user},
        # Child identity is its OWN name, never the main panel's brand:
        # landing/MOTD/2FA issuer show the service name (plan separately
        # in VPS_PLAN_NAME). Hostname comes from Render at runtime
        # (RENDER_EXTERNAL_HOSTNAME); PUBLIC_HOSTNAME/PANEL_DOMAIN can be
        # set later if the owner attaches a custom domain.
        {"key": "PANEL_NAME", "value": name},
        {"key": "VPS_NAME", "value": name},
        {"key": "VPS_PLAN_NAME", "value": str(spec.get("label") or order.get("plan") or "")},
        {"key": "VPS_CPU_CORES", "value": cpu_cores},
        {"key": "VPS_RAM_MB", "value": str(int(spec.get("ram_mb") or 0))},
        {"key": "VPS_DISK_GB", "value": str(disk_gb)},
    ]
    if password_hash:
        env.append({"key": "GATEWAY_PASSWORD_HASHES_JSON",
                    "value": json.dumps({ssh_user: password_hash})})
    owners = ",".join(
        name for name in (n.strip().lower()
                          for n in str(owner_usernames or "").split(","))
        if C.valid_username(name))
    if owners:
        # Lock child ownership to the real owner: the customer can never
        # become owner of their child panel by registering first.
        env.append({"key": "PANEL_OWNER_USERNAMES", "value": owners})
    return {
        "type": "web_service",
        "name": name,
        "ownerId": cfg["owner_id"],
        "repo": cfg["repo"],
        "branch": cfg["branch"],
        "autoDeploy": "yes",
        "envVars": env,
        "serviceDetails": {
            "runtime": "docker",
            "plan": order["plan"],
            "region": cfg["region"],
            "healthCheckPath": "/health",
            "numInstances": 1,
            "disk": {"name": "data", "mountPath": "/data",
                     "sizeGB": disk_gb},
        },
    }
