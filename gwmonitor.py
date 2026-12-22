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
import socket
import threading
import time

import gwcommon as C

_LOCK = threading.Lock()
_CACHE: dict = {"cpu": None, "net": None, "proc": {}, "ts": 0.0, "cgcpu": None}
CRITICAL_NAMES = {"tini", "sshd", "gateway.py", "tailscaled", "cloudflared",
                  "init", "systemd"}
MAX_PROCESS_LIMIT = 500


def mask_cmdline(cmd: str) -> str:
    """Mask Bearer/--token=/api_key/password/secret values and long
    hex/base64 tokens (shared implementation in gwcommon)."""
    return C.mask_secret_text(cmd, limit=220)


def _counter_delta(new: int, old: int) -> tuple[int, bool]:
    """(delta, reset) for a monotonic counter.

    A decrease is a wrap only when the old value was near a 32/64-bit
    boundary; otherwise the counter reset (interface/container restart)
    and the honest delta for this sample is 0, not a huge spike."""
    try:
        new, old = int(new), int(old)
    except (TypeError, ValueError):
        return 0, True
    if new >= old:
        return new - old, False
    for bits in (32, 64):
        modulus = 1 << bits
        if old > modulus - (1 << 24) and new < (1 << 24):
            return (modulus - old) + new, False
    return 0, True


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _cpu_times() -> tuple[int, int]:
    for line in _read("/proc/stat").splitlines():
        if line.startswith("cpu "):
            try:
                parts = [int(x) for x in line.split()[1:]]
            except ValueError:
                return 0, 0
            if len(parts) < 4:
                return 0, 0
            idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
            return sum(max(0, p) for p in parts), max(0, idle)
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
            try:
                rx += max(0, int(f[0])); tx += max(0, int(f[8]))
            except ValueError:
                continue
    return rx, tx


def parse_proc_stat(text: str) -> dict | None:
    """Parse /proc/<pid>/stat (comm may contain spaces/parens)."""
    try:
        l = text.index("("); r = text.rindex(")")
        pid = int(text[:l].strip())
        comm = text[l + 1:r]
        rest = text[r + 2:].split()
        if pid <= 0 or len(rest) < 22:
            return None
        # rest[0]=state(field3); utime field14 -> rest[11], stime rest[12],
        # num_threads field20 -> rest[17], rss field24 -> rest[21] (pages)
        return {"pid": pid, "comm": comm, "state": rest[0][:1] or "?",
                "ppid": max(0, int(rest[1])),
                "utime": max(0, int(rest[11])),
                "stime": max(0, int(rest[12])),
                "threads": max(0, int(rest[17])),
                "rss_pages": int(rest[21])}
    except (ValueError, IndexError, AttributeError):
        return None


def _username(uid: int) -> str:
    if not isinstance(uid, int) or uid < 0:
        return "?"
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError, OSError):
        return str(uid)


def _sysconf(name: str, fallback: int) -> int:
    try:
        value = int(os.sysconf(name))
        return value if value > 0 else fallback
    except (AttributeError, ValueError, OSError):
        return fallback


def list_processes(limit: int = 60) -> list[dict]:
    """Top processes by CPU then RSS, pid as a stable tie-breaker.

    ``limit`` is clamped to 0..500 (invalid -> 60). Processes that exit
    mid-scan are skipped; a first/stale sample reports cpu_percent 0
    rather than inventing a rate."""
    if isinstance(limit, bool):
        limit = 60
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 60
    limit = max(0, min(MAX_PROCESS_LIMIT, limit))
    if limit == 0:
        return []
    now = time.time()
    page = _sysconf("SC_PAGE_SIZE", 4096)
    hz = _sysconf("SC_CLK_TCK", 100)
    # Mem% against allocated RAM, not the shared host's total.
    try:
        mem_total = int(C.allocated_specs().get("ram_total_bytes") or 0) or 1
    except Exception:
        mem_total = 1
    with _LOCK:
        prev = dict(_CACHE["proc"]); prev_ts = _CACHE["ts"]
    dt = (now - prev_ts) if prev_ts else 0.0
    if dt <= 0 or dt > 3600:  # first sample / clock step / stale cache
        dt = 0.0
    out, cur = [], {}
    try:
        pids = sorted(int(d) for d in os.listdir("/proc") if d.isdigit())
    except (OSError, ValueError):
        pids = []
    for pid in pids:
        try:
            st = parse_proc_stat(_read(f"/proc/{pid}/stat"))
            if not st:
                continue  # exited between listdir and read
            ticks = st["utime"] + st["stime"]
            cur[pid] = ticks
            cpu = 0.0
            if dt and pid in prev and ticks >= prev[pid]:
                # Per-core percent (may exceed 100 for multithreaded
                # processes); capped at a sane ceiling for display.
                cpu = min(10000.0, (ticks - prev[pid]) / hz / dt * 100.0)
            uid = -1
            try:
                uid = os.stat(f"/proc/{pid}").st_uid
            except OSError:
                pass  # raced exit; keep the row, user shows "?"
            cmd = _read(f"/proc/{pid}/cmdline").replace("\0", " ").strip() \
                or st["comm"]
            rss = max(0, st["rss_pages"]) * page
            out.append({"pid": pid, "ppid": st["ppid"],
                        "user": _username(uid), "uid": uid,
                        "cpu_percent": round(cpu, 1),
                        "mem_percent": round(min(100.0, rss * 100.0 / mem_total), 1),
                        "rss_bytes": rss, "state": st["state"],
                        "threads": st["threads"],
                        "command": mask_cmdline(cmd), "name": st["comm"]})
        except Exception:
            continue  # one vanishing process must not kill the snapshot
    with _LOCK:
        _CACHE["proc"] = cur; _CACHE["ts"] = now
    out.sort(key=lambda p: (-p["cpu_percent"], -p["rss_bytes"], p["pid"]))
    return out[:limit]


def _percent(used, total) -> float:
    try:
        used, total = float(used or 0), float(total or 0)
    except (TypeError, ValueError):
        return 0.0
    if total <= 0:
        return 0.0
    return round(max(0.0, min(100.0, used * 100.0 / total)), 1)


def monitor_snapshot() -> dict:
    """One Monitor sample. First call primes the delta caches and reports
    0 rates with ``first_sample: true``; counter resets report 0 for that
    interval (``counter_reset: true``) instead of a bogus spike."""
    now = time.time()
    total, idle = _cpu_times()
    rx, tx = _net_totals()
    try:
        cg_usage = C.cgroup_cpu_usage_usec()
    except Exception:
        cg_usage = None
    with _LOCK:
        prev_cpu, prev_net = _CACHE["cpu"], _CACHE["net"]
        prev_cg = _CACHE.get("cgcpu")
        _CACHE["cpu"] = (total, idle, now)
        _CACHE["net"] = (rx, tx, now)
        _CACHE["cgcpu"] = (cg_usage, now) if cg_usage is not None else None
    try:
        res = C.collect_resources()
    except Exception:
        res = {}
    alloc = res.get("allocated") if isinstance(res.get("allocated"), dict) else {}
    if not alloc:
        try:
            alloc = C.allocated_specs()
        except Exception:
            alloc = {"plan_name": None, "display_host": socket.gethostname(),
                     "cpu_cores": os.cpu_count() or 1, "cpu_source": "host",
                     "host_cores": os.cpu_count() or 1, "shared_host": True,
                     "label": "host shared", "ram_total_bytes": 0,
                     "ram_used_bytes": 0, "ram_percent": 0.0,
                     "disk_total_bytes": 0, "disk_used_bytes": 0,
                     "disk_percent": 0.0}
    try:
        alloc_cores = float(alloc.get("cpu_cores") or 0) or 1.0
    except (TypeError, ValueError):
        alloc_cores = 1.0
    cpu_pct = 0.0
    cpu_first = prev_cpu is None and prev_cg is None
    cpu_reset = False
    if (cg_usage is not None and prev_cg and prev_cg[0] is not None
            and 0 < now - prev_cg[1] <= 3600):
        delta, cpu_reset = _counter_delta(cg_usage, prev_cg[0])
        if not cpu_reset:
            # Container CPU time / elapsed / allocated cores = % of plan.
            cpu_pct = delta / 1e6 / (now - prev_cg[1]) / alloc_cores * 100.0
    elif prev_cpu and total > prev_cpu[0] and 0 < now - prev_cpu[2] <= 3600:
        # Host-wide /proc/stat scaled to allocated cores.
        dt_total, _ = _counter_delta(total, prev_cpu[0])
        dt_idle, idle_reset = _counter_delta(idle, prev_cpu[1])
        if dt_total and not idle_reset:
            host_pct = max(0.0, min(100.0, (1 - dt_idle / dt_total) * 100))
            try:
                host_cores = float(alloc.get("host_cores") or alloc_cores)
            except (TypeError, ValueError):
                host_cores = alloc_cores
            cpu_pct = host_pct * host_cores / alloc_cores
    cpu_pct = max(0.0, min(100.0, cpu_pct))
    down = up = 0.0
    net_first = prev_net is None
    net_reset = False
    if prev_net and 0 < now - prev_net[2] <= 3600:
        dt = now - prev_net[2]
        rx_delta, rx_reset = _counter_delta(rx, prev_net[0])
        tx_delta, tx_reset = _counter_delta(tx, prev_net[1])
        net_reset = rx_reset or tx_reset
        down = rx_delta / dt / 1024.0
        up = tx_delta / dt / 1024.0
    os_name = "Debian GNU/Linux"
    for line in _read("/etc/os-release").splitlines():
        if line.startswith("PRETTY_NAME="):
            os_name = line.split("=", 1)[1].strip().strip('"') or os_name
    load = res.get("load") if isinstance(res.get("load"), (list, tuple)) else []
    load = [round(float(x), 2) if isinstance(x, (int, float)) else 0.0
            for x in list(load)[:3]]
    while len(load) < 3:
        load.append(0.0)
    memory = dict(res.get("memory") or {})
    memory.setdefault("total_bytes", alloc.get("ram_total_bytes", 0))
    memory.setdefault("used_bytes", alloc.get("ram_used_bytes", 0))
    if "percent" not in memory:
        memory["percent"] = alloc.get(
            "ram_percent", _percent(memory["used_bytes"], memory["total_bytes"]))
    disk = dict(res.get("disk") or {})
    disk.setdefault("total_bytes", alloc.get("disk_total_bytes", 0))
    disk.setdefault("used_bytes", alloc.get("disk_used_bytes", 0))
    if "percent" not in disk:
        disk["percent"] = alloc.get(
            "disk_percent", _percent(disk["used_bytes"], disk["total_bytes"]))
    processes = list_processes()
    try:
        connect = C.connect_info("user")
    except Exception:
        connect = {}
    uptime_seconds = res.get("uptime_seconds") or 0
    return {
        "ok": True, "ts": now, "timestamp": C.iso_time(now),
        "sampled_at": C.iso_time(now), "online": True,
        "first_sample": bool(cpu_first or net_first),
        "system": {"os": os_name, "kernel": platform.release(),
                   "hostname": alloc.get("display_host") or socket.gethostname(),
                   "arch": platform.machine()},
        "plan_name": alloc.get("plan_name"),
        "plan_line": C.plan_line(alloc),
        "allocated": alloc,
        "shared_host": bool(alloc.get("shared_host")),
        "specs_label": alloc.get("label") or "host shared",
        "cpu": {"model": res.get("cpu_model") or "unknown",
                "cores": alloc.get("cpu_cores"),
                "source": alloc.get("cpu_source"),
                "percent": round(cpu_pct, 1), "load": load,
                "load1": load[0], "load5": load[1], "load15": load[2],
                "load_percent": _percent(load[0], alloc_cores),
                "first_sample": bool(cpu_first),
                "counter_reset": bool(cpu_reset)},
        "memory": memory,
        "memory_percent": memory["percent"],
        "disk": disk,
        "disk_percent": disk["percent"],
        "uptime_seconds": uptime_seconds,
        "uptime": C.format_duration(uptime_seconds),
        "network": {"down_kbps": round(down, 1), "up_kbps": round(up, 1),
                    "rx_bytes": rx, "tx_bytes": tx,
                    "first_sample": bool(net_first),
                    "counter_reset": bool(net_reset)},
        "processes": processes,
        "process_count": len(processes),
        "connect": connect,
    }


def kill_allowed(pid: int, username: str, is_owner: bool,
                 own_pids: set[int] | None = None) -> tuple[bool, str, dict | None]:
    """Safety gate for End process. Returns (allowed, reason, proc)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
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
