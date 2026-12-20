#!/usr/bin/env python3
"""Live monitor data for VPS STUDIO: /proc only, fast, no psutil.

CPU% and network rates use cached deltas between calls (first call primes
the cache and reports 0 / load-based estimate). Process cmdlines are
masked for token/key/password-looking values before leaving the server.
"""
from __future__ import annotations

import os
import platform
import pwd
import re
import shutil
import socket
import threading
import time

import gwcommon as C

_LOCK = threading.Lock()
_CACHE: dict = {"cpu": None, "net": None, "proc": {}, "ts": 0.0, "cgcpu": None}
_SECRET_RE = re.compile(
    r"(?i)(token|api[_-]?key|secret|password|passwd|authkey|bearer|cookie)"
    r"(\s*[:=]\s*|\s+)\S+")
_LONG_SECRET_RE = re.compile(r"\b(?:rnd_|tskey-|sk-|ghp_|github_pat_)[A-Za-z0-9_\-]{8,}\b")
CRITICAL_NAMES = {"tini", "sshd", "gateway.py", "tailscaled", "cloudflared",
                  "init", "systemd"}


def mask_cmdline(cmd: str) -> str:
    s = _SECRET_RE.sub(lambda m: m.group(1) + m.group(2) + "***", str(cmd or ""))
    s = _LONG_SECRET_RE.sub("***", s)
    return s[:220]


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _cpu_times() -> tuple[int, int]:
    for line in _read("/proc/stat").splitlines():
        if line.startswith("cpu "):
            parts = [int(x) for x in line.split()[1:]]
            idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
            return sum(parts), idle
    return 0, 0


def _net_totals() -> tuple[int, int]:
    rx = tx = 0
    for line in _read("/proc/net/dev").splitlines()[2:]:
        if ":" not in line:
            continue
        iface, rest = line.split(":", 1)
        if iface.strip() == "lo":
            continue
        f = rest.split()
        if len(f) >= 9:
            rx += int(f[0]); tx += int(f[8])
    return rx, tx


def parse_proc_stat(text: str) -> dict | None:
    """Parse /proc/<pid>/stat (comm may contain spaces/parens)."""
    try:
        l = text.index("("); r = text.rindex(")")
        pid = int(text[:l].strip())
        comm = text[l + 1:r]
        rest = text[r + 2:].split()
        # rest[0]=state(field3); utime field14 -> rest[11], stime rest[12],
        # num_threads field20 -> rest[17], rss field24 -> rest[21] (pages)
        return {"pid": pid, "comm": comm, "state": rest[0],
                "ppid": int(rest[1]), "utime": int(rest[11]),
                "stime": int(rest[12]), "threads": int(rest[17]),
                "rss_pages": int(rest[21])}
    except (ValueError, IndexError):
        return None


def _username(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return str(uid)


def list_processes(limit: int = 60) -> list[dict]:
    now = time.time()
    page = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
    hz = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    # Mem% against allocated RAM, not the shared host's total.
    mem_total = C.allocated_specs()["ram_total_bytes"] or 1
    with _LOCK:
        prev = dict(_CACHE["proc"]); prev_ts = _CACHE["ts"]
    dt = max(now - prev_ts, 0.001) if prev_ts else 0.0
    out, cur = [], {}
    try:
        pids = [d for d in os.listdir("/proc") if d.isdigit()]
    except OSError:
        pids = []
    for d in pids:
        pid = int(d)
        st = parse_proc_stat(_read(f"/proc/{pid}/stat"))
        if not st:
            continue
        ticks = st["utime"] + st["stime"]
        cur[pid] = ticks
        cpu = 0.0
        if dt and pid in prev:
            cpu = max(0.0, (ticks - prev[pid]) / hz / dt * 100.0)
        uid = -1
        try:
            uid = os.stat(f"/proc/{pid}").st_uid
        except OSError:
            pass
        cmd = _read(f"/proc/{pid}/cmdline").replace("\0", " ").strip() or st["comm"]
        rss = max(0, st["rss_pages"]) * page
        out.append({"pid": pid, "ppid": st["ppid"], "user": _username(uid),
                    "uid": uid, "cpu_percent": round(cpu, 1),
                    "mem_percent": round(rss * 100.0 / mem_total, 1),
                    "rss_bytes": rss, "state": st["state"],
                    "command": mask_cmdline(cmd), "name": st["comm"]})
    with _LOCK:
        _CACHE["proc"] = cur; _CACHE["ts"] = now
    out.sort(key=lambda p: (-p["cpu_percent"], -p["rss_bytes"]))
    return out[:limit]


def monitor_snapshot() -> dict:
    now = time.time()
    total, idle = _cpu_times()
    rx, tx = _net_totals()
    cg_usage = C.cgroup_cpu_usage_usec()
    with _LOCK:
        prev_cpu, prev_net = _CACHE["cpu"], _CACHE["net"]
        prev_cg = _CACHE.get("cgcpu")
        _CACHE["cpu"] = (total, idle, now)
        _CACHE["net"] = (rx, tx, now)
        _CACHE["cgcpu"] = (cg_usage, now) if cg_usage is not None else None
    res = C.collect_resources()
    alloc = res["allocated"]
    alloc_cores = float(alloc["cpu_cores"]) or 1.0
    cpu_pct = 0.0
    if (cg_usage is not None and prev_cg and prev_cg[0] is not None
            and cg_usage >= prev_cg[0] and now > prev_cg[1]):
        # Container CPU time / elapsed / allocated cores = % of the plan.
        cpu_pct = (cg_usage - prev_cg[0]) / 1e6 / (now - prev_cg[1]) \
            / alloc_cores * 100.0
    elif prev_cpu and total > prev_cpu[0]:
        # Host-wide /proc/stat scaled to allocated cores.
        dt_total = total - prev_cpu[0]
        host_pct = max(0.0, (1 - (idle - prev_cpu[1]) / dt_total) * 100)
        cpu_pct = host_pct * float(alloc["host_cores"]) / alloc_cores
    cpu_pct = max(0.0, min(100.0, cpu_pct))
    down = up = 0.0
    if prev_net and now > prev_net[2]:
        dt = now - prev_net[2]
        down = max(0.0, (rx - prev_net[0]) / dt / 1024.0)
        up = max(0.0, (tx - prev_net[1]) / dt / 1024.0)
    os_name = "Debian GNU/Linux"
    for line in _read("/etc/os-release").splitlines():
        if line.startswith("PRETTY_NAME="):
            os_name = line.split("=", 1)[1].strip().strip('"') or os_name
    load = res["load"]
    return {
        "ok": True, "ts": now, "online": True,
        "system": {"os": os_name, "kernel": platform.release(),
                   "hostname": alloc["display_host"],
                   "arch": platform.machine()},
        "plan_name": alloc["plan_name"],
        "allocated": alloc,
        "shared_host": alloc["shared_host"],
        "specs_label": alloc["label"],
        "cpu": {"model": res["cpu_model"], "cores": alloc["cpu_cores"],
                "source": alloc["cpu_source"],
                "percent": round(cpu_pct, 1), "load": load},
        "memory": res["memory"],
        "disk": res["disk"],
        "uptime_seconds": res["uptime_seconds"],
        "uptime": C.format_duration(res["uptime_seconds"]),
        "network": {"down_kbps": round(down, 1), "up_kbps": round(up, 1),
                    "rx_bytes": rx, "tx_bytes": tx},
        "processes": list_processes(),
        "connect": C.connect_info("user"),
    }


def kill_allowed(pid: int, username: str, is_owner: bool,
                 own_pids: set[int] | None = None) -> tuple[bool, str, dict | None]:
    """Safety gate for End process. Returns (allowed, reason, proc)."""
    if not isinstance(pid, int) or pid <= 1:
        return False, "critical process cannot be ended", None
    if pid == os.getpid() or pid == os.getppid():
        return False, "critical process cannot be ended", None
    st = parse_proc_stat(_read(f"/proc/{pid}/stat"))
    if not st:
        return False, "process not found", None
    cmd = _read(f"/proc/{pid}/cmdline").replace("\0", " ")
    base = os.path.basename(st["comm"])
    if base in CRITICAL_NAMES or "gateway.py" in cmd or "sshd" in base:
        return False, "critical process cannot be ended", st
    if is_owner:
        return True, "", st
    try:
        uid = os.stat(f"/proc/{pid}").st_uid
    except OSError:
        return False, "process not found", None
    if _username(uid) == username or pid in (own_pids or set()):
        return True, "", st
    return False, "you can only end your own processes", st
