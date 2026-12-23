#!/usr/bin/env python3
"""Auto-provision one Railway ssh-relay service per dedicated VPS.

Main gateway only. Env (main Render service, never child):
  RAILWAY_API_TOKEN   account/workspace token (Bearer)
  RAILWAY_PROJECT_ID  project containing ssh-relay services
  RAILWAY_ENVIRONMENT_ID optional; default production/first env
  RAILWAY_RELAY_REPO  optional, default Masrofii/ssh-relay
  RAILWAY_RELAY_BRANCH optional, default main
Tokens are never logged or returned in errors/status.
"""
from __future__ import annotations
import json, os, re, urllib.error, urllib.request
import gwcommon as C

API = "https://backboard.railway.com/graphql/v2"
SETUP_NOTE = ("Fixed address setup (one time, owner): Railway -> Account "
              "Settings -> Tokens -> create token; copy project ID from "
              "Railway project Settings. In Render MAIN ssh-gateway -> "
              "Environment set RAILWAY_API_TOKEN and RAILWAY_PROJECT_ID "
              "(never chat, never on child). Then tap Refresh status; "
              "every VPS gets its own fixed Railway address automatically.")

def config(env=None):
    e = os.environ if env is None else env
    repo = str(e.get("RAILWAY_RELAY_REPO", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo or ""):
        repo = "Masrofii/ssh-relay"
    branch = str(e.get("RAILWAY_RELAY_BRANCH", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,99}", branch or "") or ".." in branch:
        branch = "main"
    return {"token": str(e.get("RAILWAY_API_TOKEN", "")).strip(),
            "project_id": str(e.get("RAILWAY_PROJECT_ID", "")).strip(),
            "environment_id": str(e.get("RAILWAY_ENVIRONMENT_ID", "")).strip(),
            "repo": repo, "branch": branch}

def configured(env=None):
    c = config(env)
    return bool(c["token"] and c["project_id"])

def sanitize(text, token=""):
    s = str(text or "")
    if token:
        s = s.replace(token, "***")
    return " ".join(C.mask_secret_text(s).split())[:300] or "Railway API error"

class RailwayError(Exception):
    pass

def _transport(method, url, headers, body, timeout):
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise RailwayError("Railway API unreachable; retry on Refresh: " + sanitize(e)) from e

class RailwayClient:
    def __init__(self, cfg=None, transport=None, timeout=30.0):
        self.cfg = cfg or config()
        self.transport = transport or _transport
        self.timeout = timeout
    def gql(self, query, variables=None):
        if not configured({**os.environ, "RAILWAY_API_TOKEN": self.cfg["token"],
                           "RAILWAY_PROJECT_ID": self.cfg["project_id"]}):
            raise RailwayError(SETUP_NOTE)
        body = json.dumps({"query": query, "variables": variables or {}}).encode()
        headers = {"Authorization": f"Bearer {self.cfg['token']}",
                   "Content-Type": "application/json", "Accept": "application/json"}
        try:
            status, raw = self.transport("POST", API, headers, body, self.timeout)
        except RailwayError:
            raise
        except Exception as e:
            raise RailwayError("Railway API unreachable; retry on Refresh: " +
                               sanitize(e, self.cfg["token"])) from e
        try:
            doc = json.loads(raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw or ""))
        except ValueError:
            doc = {}
        if int(status) >= 400 or doc.get("errors"):
            msgs = "; ".join(str(x.get("message") or "") for x in doc.get("errors") or [] if isinstance(x, dict))
            raise RailwayError(sanitize(f"Railway API HTTP {status}: {msgs}", self.cfg["token"]))
        return doc.get("data") or {}
    def _project(self):
        q = """query($id:String!){project(id:$id){id name
          environments{edges{node{id name}}}
          services{edges{node{id name}}}}}"""
        p = (self.gql(q, {"id": self.cfg["project_id"]}).get("project") or {})
        if not p.get("id"):
            raise RailwayError("Railway project not found; check RAILWAY_PROJECT_ID")
        return p
    @staticmethod
    def _nodes(conn):
        return [e["node"] for e in (conn or {}).get("edges") or []
                if isinstance(e, dict) and isinstance(e.get("node"), dict)]
    def environment_id(self, project):
        if self.cfg["environment_id"]:
            return self.cfg["environment_id"]
        envs = self._nodes(project.get("environments"))
        for e in envs:
            if str(e.get("name", "")).lower() == "production":
                return e["id"]
        if envs:
            return envs[0]["id"]
        raise RailwayError("Railway project has no environment")
    def ensure_relay(self, name, relay_token):
        """Idempotent: return {service_id, host, port, provider}."""
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,47}", str(name or "")):
            raise RailwayError("invalid relay service name")
        if not relay_token or any(c.isspace() for c in relay_token):
            raise RailwayError("invalid relay token")
        project = self._project()
        env_id = self.environment_id(project)
        svc = next((s for s in self._nodes(project.get("services"))
                    if s.get("name") == name), None)
        if svc:
            # Rotate/set token so partial previous attempt can recover.
            self.gql("mutation($input:VariableUpsertInput!){variableUpsert(input:$input)}",
                     {"input": {"projectId": self.cfg["project_id"], "environmentId": env_id,
                                "serviceId": svc["id"], "name": "RELAY_TOKEN", "value": relay_token}})
        else:
            data = self.gql(
                "mutation($input:ServiceCreateInput!){serviceCreate(input:$input){id name}}",
                {"input": {"projectId": self.cfg["project_id"], "environmentId": env_id,
                           "name": name, "branch": self.cfg["branch"],
                           "source": {"repo": self.cfg["repo"]},
                           "variables": {"RELAY_TOKEN": relay_token}}})
            svc = data.get("serviceCreate") or {}
            if not svc.get("id"):
                raise RailwayError("Railway did not return relay service id")
        # Deploy (best effort name variants handled by error -> retry refresh)
        try:
            self.gql("mutation($s:String!,$e:String!){serviceInstanceDeployV2(serviceId:$s,environmentId:$e)}",
                     {"s": svc["id"], "e": env_id})
        except RailwayError:
            pass  # serviceCreate may already deploy; proxy still creatable
        proxies = self.gql("query($s:String!,$e:String!){tcpProxies(serviceId:$s,environmentId:$e){id domain proxyPort applicationPort}}",
                           {"s": svc["id"], "e": env_id}).get("tcpProxies") or []
        proxy = next((p for p in proxies if int(p.get("applicationPort") or 7000) == 7000), None)
        if not proxy:
            proxy = self.gql("mutation($input:TCPProxyCreateInput!){tcpProxyCreate(input:$input){id domain proxyPort applicationPort}}",
                             {"input": {"serviceId": svc["id"], "environmentId": env_id,
                                        "applicationPort": 7000}}).get("tcpProxyCreate") or {}
        host, port = str(proxy.get("domain") or "").strip().lower(), proxy.get("proxyPort")
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*[a-z0-9]", host) or not isinstance(port, int):
            raise RailwayError("Railway TCP proxy did not return fixed host:port")
        return {"service_id": svc["id"], "environment_id": env_id,
                "host": host, "port": port, "provider": "railway"}
    def delete_service(self, service_id):
        if service_id:
            self.gql("mutation($id:String!){serviceDelete(id:$id)}", {"id": service_id})
