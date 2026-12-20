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
import os
import re
import urllib.error
import urllib.request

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
                if "price_usd" in ov:
                    try:
                        price = float(ov["price_usd"])
                    except (TypeError, ValueError):
                        continue
                    if 0 <= price <= 100000:
                        out[key]["price_usd"] = int(price) if price == int(price) else price
                if isinstance(ov.get("label"), str) and ov["label"].strip():
                    out[key]["label"] = ov["label"].strip()[:40]
    return out


def public_catalog() -> dict:
    """Customer view: sell price + specs, no Render cost."""
    return {k: {f: v[f] for f in ("label", "cpu", "ram_mb", "price_usd")}
            for k, v in catalog().items()}


def auto_provision() -> bool:
    """Default ON (owner sells on-demand: buy = provision immediately).
    VPS_AUTO_PROVISION=0 makes buys wait as pending_payment until the owner
    approves with one tap after payment."""
    return os.environ.get("VPS_AUTO_PROVISION", "1").strip().lower() not in (
        "0", "false", "no", "off")


def render_config() -> dict:
    return {
        "api_key": os.environ.get("RENDER_API_KEY", "").strip(),
        "owner_id": os.environ.get("RENDER_OWNER_ID", "").strip(),
        "repo": os.environ.get("RENDER_REPO_URL", "").strip()
                or "https://github.com/Masrofii/renderhost",
        "branch": os.environ.get("RENDER_BRANCH", "").strip() or "ssh-gateway",
        "region": os.environ.get("RENDER_REGION", "").strip() or "frankfurt",
    }


def render_configured() -> bool:
    cfg = render_config()
    return bool(cfg["api_key"] and cfg["owner_id"])


def sanitize_error(text, api_key: str = "") -> str:
    """Error text safe to store/show: API key and token-looking strings out."""
    s = str(text or "")
    if api_key:
        s = s.replace(api_key, "***")
    s = re.sub(r"(?i)(bearer|token|api[_-]?key)\s*[:=]?\s*\S+", r"\1 ***", s)
    s = re.sub(r"\brnd_[A-Za-z0-9_-]+", "***", s)
    return s.strip()[:300] or "Render API error"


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
        raise RenderError(f"Render API unreachable: {exc}") from exc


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
            raise RenderError("RENDER_API_KEY is not set")
        url = RENDER_API_BASE + path
        headers = {"Authorization": f"Bearer {self.api_key}",
                   "Accept": "application/json"}
        body = None
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        status, raw = self.transport(method, url, headers, body, self.timeout)
        text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw or "")
        if status >= 400:
            raise RenderError(
                sanitize_error(f"Render API HTTP {status}: {text}", self.api_key),
                status=status)
        if not text.strip():
            return {}
        try:
            return json.loads(text)
        except ValueError:
            return {}

    def create_service(self, payload: dict) -> dict:
        return self.request("POST", "/services", payload)

    def get_service(self, service_id: str) -> dict:
        return self.request("GET", f"/services/{service_id}")

    def list_deploys(self, service_id: str, limit: int = 1) -> list:
        out = self.request("GET", f"/services/{service_id}/deploys?limit={int(limit)}")
        return out if isinstance(out, list) else []

    def suspend_service(self, service_id: str) -> dict:
        return self.request("POST", f"/services/{service_id}/suspend")

    def resume_service(self, service_id: str) -> dict:
        return self.request("POST", f"/services/{service_id}/resume")

    def delete_service(self, service_id: str) -> dict:
        return self.request("DELETE", f"/services/{service_id}")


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
    except RenderError:
        return {}
    if status != 200:
        return {}
    try:
        doc = json.loads(raw.decode("utf-8", "replace")
                         if isinstance(raw, bytes) else str(raw))
    except ValueError:
        return {}
    return doc if isinstance(doc, dict) else {}


def child_termius_endpoint(child_status: dict) -> dict:
    """Pull the child's Pinggy Termius endpoint out of its /api/status."""
    relay = (child_status or {}).get("relay") or {}
    pub = relay.get("public_ssh") or {}
    host, port = str(pub.get("host") or ""), pub.get("port")
    if host and isinstance(port, int) and 1 <= port <= 65535:
        return {"host": host, "port": port, "provider": pub.get("provider") or "pinggy"}
    connect = relay.get("connect") or {}
    term = connect.get("termius") or {}
    host, port = str(term.get("host") or ""), term.get("port")
    if host and isinstance(port, int) and 1 <= port <= 65535 \
            and term.get("status") in (None, "ready"):
        return {"host": host, "port": port, "provider": term.get("via") or "pinggy"}
    return {}


def service_name(username: str, order_id: str) -> str:
    base = re.sub(r"[^a-z0-9-]", "-", str(username or "user").lower()).strip("-")
    return f"vps-{base or 'user'}-{str(order_id)[:6]}"[:48].rstrip("-")


def build_create_payload(order: dict, owner_usernames: str = "",
                         panel_name: str = "") -> dict:
    """Render create-service payload for one dedicated VPS order.

    order keys: id, user (buyer), ssh_username, plan, disk_gb, pubkeys,
    password_hash (sha512crypt or ""). The API key is NOT part of the
    payload and is never sent to the child; TUNNEL_TOKEN is deliberately
    absent so cloudflared stays off on the child."""
    cfg = render_config()
    ssh_user = order["ssh_username"]
    quota_mb = int(order["disk_gb"]) * 1024
    gateway_users = {ssh_user: {"pubkeys": list(order.get("pubkeys") or []),
                                "quota_mb": quota_mb,
                                "password_login": bool(order.get("password_hash"))}}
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
        {"key": "VPS_SINGLE_USER", "value": ssh_user},
        {"key": "PANEL_NAME", "value": panel_name or "SSH Gateway Panel"},
        {"key": "VPS_NAME", "value": name},
        {"key": "VPS_PLAN_NAME", "value": str(spec.get("label") or order.get("plan") or "")},
        {"key": "VPS_CPU_CORES", "value": cpu_cores},
        {"key": "VPS_RAM_MB", "value": str(int(spec.get("ram_mb") or 0))},
        {"key": "VPS_DISK_GB", "value": str(int(order["disk_gb"]))},
    ]
    if order.get("password_hash"):
        env.append({"key": "GATEWAY_PASSWORD_HASHES_JSON",
                    "value": json.dumps({ssh_user: order["password_hash"]})})
    if owner_usernames:
        # Lock child ownership to the real owner: the customer can never
        # become owner of their child panel by registering first.
        env.append({"key": "PANEL_OWNER_USERNAMES", "value": owner_usernames})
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
                     "sizeGB": int(order["disk_gb"])},
        },
    }
