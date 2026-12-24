#!/usr/bin/env python3
"""User-space package manager for SSH users (no root, no fake sudo).

Installs into the SSH user's home (~/.local):
- pip:  python3 -m pip install --user
- npm:  npm install -g --prefix ~/.local
- apt:  apt-get download + dpkg-deb -x into ~/.local/apt-root/<pkg>,
        binaries symlinked into ~/.local/bin. Dependencies are NOT
        resolved; tools whose libraries are already in the image work,
        others fail honestly in the job log.
Jobs run as the SSH user (setuid when panel runs as root) so files are
owned correctly. Package names are strictly validated; no shell, no URLs,
no options passthrough.
"""
from __future__ import annotations

import json
import os
import pwd
import re
import secrets
import shutil
import subprocess
import threading
import time

import gwcommon as C

PREINSTALLED = ["python3", "pip3", "node", "npm", "git", "curl", "wget",
                "nano", "vim", "htop", "tmux", "screen", "zip", "unzip",
                "neofetch", "ssh", "bash"]
# Common apt tools users ask for. binary = main command name.
APT_CATALOG = [
    {"name": "tmux", "binary": "tmux", "desc": "Terminal multiplexer (already preinstalled)"},
    {"name": "screen", "binary": "screen", "desc": "Terminal multiplexer (already preinstalled)"},
    {"name": "htop", "binary": "htop", "desc": "Process viewer (already preinstalled)"},
    {"name": "jq", "binary": "jq", "desc": "JSON processor"},
    {"name": "tree", "binary": "tree", "desc": "Directory tree listing"},
    {"name": "ncdu", "binary": "ncdu", "desc": "Disk usage explorer"},
    {"name": "ripgrep", "binary": "rg", "desc": "Fast text search (rg)"},
    {"name": "fd-find", "binary": "fdfind", "desc": "Fast file finder (fdfind)"},
    {"name": "bat", "binary": "batcat", "desc": "cat with syntax highlighting (batcat)"},
    {"name": "ffmpeg", "binary": "ffmpeg", "desc": "Audio/video converter (large, deps may fail)"},
    {"name": "imagemagick", "binary": "convert", "desc": "Image tools (convert)"},
    {"name": "sqlite3", "binary": "sqlite3", "desc": "SQLite database CLI"},
    {"name": "redis-tools", "binary": "redis-cli", "desc": "Redis CLI"},
    {"name": "default-mysql-client", "binary": "mysql", "desc": "MySQL client"},
    {"name": "postgresql-client", "binary": "psql", "desc": "PostgreSQL client (psql)"},
    {"name": "dnsutils", "binary": "dig", "desc": "dig / nslookup"},
    {"name": "iputils-ping", "binary": "ping", "desc": "ping (may need caps, can fail)"},
    {"name": "net-tools", "binary": "netstat", "desc": "netstat / ifconfig"},
    {"name": "build-essential", "binary": "gcc", "desc": "gcc/make meta-package (apt extract: no deps, use pip wheels instead)"},
    {"name": "sudo", "binary": "sudo", "desc": "CANNOT grant real root here — see note in panel"},
]
APT_RE = re.compile(r"^[a-z0-9][a-z0-9+.\-]{0,63}$")
PIP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}(\[[A-Za-z0-9_,\-]+\])?$")
NPM_RE = re.compile(r"^(@[a-z0-9\-~][a-z0-9\-._~]*/)?[a-z0-9\-~][a-z0-9\-._~]{0,63}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
JOB_TIMEOUT = 300

_jobs: dict[str, dict] = {}
_jobs_lock = threading.Lock()


def validate(kind: str, name: str) -> str | None:
    name = (name or "").strip()
    if kind == "apt":
        return name if APT_RE.match(name) else None
    if kind == "pip":
        return name if PIP_RE.match(name) else None
    if kind == "npm":
        return name if NPM_RE.match(name) else None
    return None


def home_for(name: str) -> str | None:
    if not USER_RE.match(name or ""):
        return None
    home = os.path.realpath(C.user_home(name))
    root = os.path.realpath(C.users_dir())
    if not (home == root or home.startswith(root + os.sep)):
        return None
    return home


def _uid_gid(name: str):
    try:
        pw = pwd.getpwnam(name)
        return pw.pw_uid, pw.pw_gid
    except KeyError:
        return None, None


def _ensure_dirs(name: str, home: str) -> None:
    uid, gid = _uid_gid(name)
    for sub in (".local/bin", ".local/apt-root", ".local/share/gw-packages"):
        path = os.path.join(home, sub)
        os.makedirs(path, exist_ok=True)
        if uid is not None and os.geteuid() == 0:
            for p in (home, os.path.join(home, ".local"), path):
                try:
                    os.chown(p, uid, gid)
                except OSError:
                    pass


def _env(name: str, home: str) -> dict:
    return {"HOME": home, "USER": name, "LOGNAME": name,
            "PATH": os.path.join(home, ".local/bin") +
                    ":/usr/local/bin:/usr/bin:/bin",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "npm_config_cache": os.path.join(home, ".npm"),
            "DEBIAN_FRONTEND": "noninteractive", "LANG": "C.UTF-8"}


def _run(name: str, home: str, argv: list[str], log, timeout=JOB_TIMEOUT) -> int:
    uid, gid = _uid_gid(name)
    kwargs = {}
    if uid is not None and os.geteuid() == 0 and uid != 0:
        kwargs = {"user": uid, "group": gid}
    log.write("$ " + " ".join(argv) + "\n"); log.flush()
    try:
        proc = subprocess.run(argv, cwd=home, env=_env(name, home),
                              stdout=log, stderr=subprocess.STDOUT,
                              timeout=timeout, **kwargs)
        return proc.returncode
    except subprocess.TimeoutExpired:
        log.write(f"\n[timed out after {timeout}s]\n"); return 124
    except OSError as exc:
        log.write(f"\n[failed to run: {exc}]\n"); return 127


def _manifest_path(home: str) -> str:
    return os.path.join(home, ".local/share/gw-packages/apt.json")


def _load_manifest(home: str) -> dict:
    try:
        with open(_manifest_path(home)) as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_manifest(name: str, home: str, data: dict) -> None:
    path = _manifest_path(home)
    with open(path, "w") as fh:
        json.dump(data, fh, indent=1)
    uid, gid = _uid_gid(name)
    if uid is not None and os.geteuid() == 0:
        try:
            os.chown(path, uid, gid)
        except OSError:
            pass


def apt_install(name: str, home: str, pkg: str, log) -> int:
    """apt-get download (user-space apt state) + dpkg-deb extract."""
    state = os.path.join(home, ".local/share/gw-packages/apt-state")
    lists = os.path.join(state, "lists")
    cache = os.path.join(state, "cache")
    dl = os.path.join(state, "download")
    for d in (lists + "/partial", cache + "/archives/partial", dl):
        os.makedirs(d, exist_ok=True)
    uid, gid = _uid_gid(name)
    if uid is not None and os.geteuid() == 0:
        for base, dirs, files in os.walk(state):
            try:
                os.chown(base, uid, gid)
            except OSError:
                pass
    opts = ["-o", f"Dir::State::lists={lists}", "-o", f"Dir::Cache={cache}",
            "-o", "APT::Sandbox::User=root"]
    rc = _run(name, home, ["apt-get", *opts, "update"], log)
    if rc != 0:
        log.write("[apt update failed — see above]\n"); return rc
    for old in os.listdir(dl):
        if old.endswith(".deb"):
            os.unlink(os.path.join(dl, old))
    rc = _run(name, home, ["apt-get", *opts, "download", pkg], log)
    # apt-get download writes to cwd
    debs = [f for f in os.listdir(home) if f.startswith(pkg + "_")
            and f.endswith(".deb")]
    if rc != 0 or not debs:
        log.write("[download failed — package name wrong or not in Debian repos]\n")
        return rc or 1
    deb = os.path.join(home, sorted(debs)[-1])
    dest = os.path.join(home, ".local/apt-root", pkg)
    shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest, exist_ok=True)
    rc = _run(name, home, ["dpkg-deb", "-x", deb, dest], log)
    try:
        os.unlink(deb)
    except OSError:
        pass
    if rc != 0:
        return rc
    links = []
    for sub in ("usr/bin", "usr/sbin", "bin", "sbin", "usr/games"):
        src_dir = os.path.join(dest, sub)
        if not os.path.isdir(src_dir):
            continue
        for entry in sorted(os.listdir(src_dir)):
            src = os.path.join(src_dir, entry)
            if not os.path.isfile(src):
                continue
            link = os.path.join(home, ".local/bin", entry)
            try:
                if os.path.islink(link) or os.path.exists(link):
                    os.unlink(link)
                os.symlink(src, link)
                links.append(entry)
            except OSError as exc:
                log.write(f"[link {entry} failed: {exc}]\n")
    manifest = _load_manifest(home)
    manifest[pkg] = {"links": links, "installed_at": int(time.time())}
    _save_manifest(name, home, manifest)
    log.write(f"\nInstalled {pkg} user-space. Commands in ~/.local/bin: "
              f"{', '.join(links) or '(none — library/meta package)'}\n"
              "Note: apt dependencies are not auto-installed; if a command "
              "complains about a missing .so library, install that library "
              "package here too, or ask owner to preinstall it.\n")
    return 0


def apt_uninstall(name: str, home: str, pkg: str, log) -> int:
    manifest = _load_manifest(home)
    entry = manifest.pop(pkg, None)
    if entry is None:
        log.write(f"{pkg} is not installed user-space (preinstalled tools "
                  "cannot be removed from here).\n")
        return 1
    for link_name in entry.get("links", []):
        link = os.path.join(home, ".local/bin", os.path.basename(link_name))
        try:
            if os.path.islink(link):
                os.unlink(link)
        except OSError:
            pass
    shutil.rmtree(os.path.join(home, ".local/apt-root", pkg),
                  ignore_errors=True)
    _save_manifest(name, home, manifest)
    log.write(f"Removed {pkg}.\n")
    return 0


def _commands(kind: str, action: str, pkg: str):
    if kind == "pip":
        base = ["python3", "-m", "pip"]
        if action == "install":
            return [*base, "install", "--user", "--break-system-packages", pkg]
        return [*base, "uninstall", "-y", "--break-system-packages", pkg]
    if kind == "npm":
        if action == "install":
            return ["npm", "install", "-g", "--prefix", "~/.local", pkg]
        return ["npm", "uninstall", "-g", "--prefix", "~/.local", pkg]
    return None


def start_job(name: str, kind: str, action: str, pkg_raw: str) -> tuple[int, dict]:
    if kind not in ("apt", "pip", "npm") or action not in ("install", "uninstall"):
        return 400, {"ok": False, "error": "kind must be apt/pip/npm, action install/uninstall"}
    pkg = validate(kind, pkg_raw)
    if not pkg:
        return 400, {"ok": False, "error": f"invalid {kind} package name "
                     "(letters/digits/._- only, no URLs, no options)"}
    if kind == "apt" and pkg == "sudo" and action == "install":
        return 400, {"ok": False, "error": "sudo cannot grant real root in this "
                     "container (SSH users are non-root, no CAP_SYS_ADMIN). "
                     "Installing the sudo binary would not change that. Use "
                     "user-space installs here (~/.local) — that is the real "
                     "way to add tools without root."}
    home = home_for(name)
    if not home:
        return 400, {"ok": False, "error": "invalid user"}
    _ensure_dirs(name, home)
    job_id = secrets.token_hex(6)
    log_path = os.path.join(home, ".local/share/gw-packages",
                            f"job-{job_id}.log")
    job = {"id": job_id, "user": name, "kind": kind, "action": action,
           "package": pkg, "status": "running", "log_path": log_path,
           "started_at": int(time.time())}
    with _jobs_lock:
        _jobs[job_id] = job

    def work():
        rc = 1
        try:
            with open(log_path, "w") as log:
                uid, gid = _uid_gid(name)
                if uid is not None and os.geteuid() == 0:
                    try:
                        os.chown(log_path, uid, gid)
                    except OSError:
                        pass
                if kind == "apt":
                    rc = (apt_install if action == "install"
                          else apt_uninstall)(name, home, pkg, log)
                else:
                    argv = _commands(kind, action, pkg)
                    argv = [a.replace("~/.local",
                                      os.path.join(home, ".local"))
                            for a in argv]
                    rc = _run(name, home, argv, log)
        except Exception as exc:  # job must always reach a final state
            rc = 1
            try:
                with open(log_path, "a") as log:
                    log.write(f"\n[error: {exc}]\n")
            except OSError:
                pass
        with _jobs_lock:
            job["status"] = "done" if rc == 0 else "failed"
            job["returncode"] = rc
            job["finished_at"] = int(time.time())

    threading.Thread(target=work, daemon=True).start()
    return 202, {"ok": True, "job": public_job(job)}


def public_job(job: dict) -> dict:
    out = {k: job.get(k) for k in ("id", "user", "kind", "action", "package",
                                   "status", "returncode", "started_at",
                                   "finished_at")}
    try:
        with open(job["log_path"], errors="replace") as fh:
            out["log"] = fh.read()[-8000:]
    except OSError:
        out["log"] = ""
    return out


def job_status(name: str, job_id: str) -> tuple[int, dict]:
    with _jobs_lock:
        job = _jobs.get(str(job_id or ""))
    if not job or job["user"] != name:
        return 404, {"ok": False, "error": "job not found"}
    return 200, {"ok": True, "job": public_job(job)}


def _list_cmd(name: str, home: str, argv: list[str]) -> str:
    uid, gid = _uid_gid(name)
    kwargs = {}
    if uid is not None and os.geteuid() == 0 and uid != 0:
        kwargs = {"user": uid, "group": gid}
    try:
        proc = subprocess.run(argv, cwd=home, env=_env(name, home),
                              capture_output=True, text=True, timeout=30,
                              **kwargs)
        return proc.stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def overview(name: str) -> tuple[int, dict]:
    home = home_for(name)
    if not home:
        return 400, {"ok": False, "error": "invalid user"}
    _ensure_dirs(name, home)
    preinstalled = [{"name": t, "installed": bool(shutil.which(t))}
                    for t in PREINSTALLED]
    apt_installed = sorted(_load_manifest(home).keys())
    pip_installed = []
    raw = _list_cmd(name, home, ["python3", "-m", "pip", "list", "--user",
                                 "--format=json"])
    try:
        pip_installed = [{"name": p["name"], "version": p.get("version", "")}
                         for p in json.loads(raw or "[]")]
    except (ValueError, KeyError, TypeError):
        pip_installed = []
    npm_installed = []
    raw = _list_cmd(name, home, ["npm", "list", "-g", "--prefix",
                                 os.path.join(home, ".local"),
                                 "--depth=0", "--json"])
    try:
        deps = (json.loads(raw or "{}").get("dependencies") or {})
        npm_installed = [{"name": k, "version": (v or {}).get("version", "")}
                         for k, v in sorted(deps.items())]
    except (ValueError, TypeError):
        npm_installed = []
    with _jobs_lock:
        jobs = [public_job(j) for j in _jobs.values() if j["user"] == name]
    jobs.sort(key=lambda j: j.get("started_at") or 0, reverse=True)
    return 200, {"ok": True, "user": name, "home": home,
                 "preinstalled": preinstalled, "apt_catalog": APT_CATALOG,
                 "apt_installed": apt_installed,
                 "pip_installed": pip_installed,
                 "npm_installed": npm_installed,
                 "jobs": jobs[:5],
                 "sudo_note": "No real root/sudo for SSH users in this "
                 "container — that is a Render/container limit, not a panel "
                 "setting, and giving every SSH user root sudo would let any "
                 "customer take over the whole gateway. This manager "
                 "installs tools into your own ~/.local (already first in "
                 "PATH), which is how you add packages without root."}
