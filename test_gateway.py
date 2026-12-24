#!/usr/bin/env python3
"""Local unit tests for the SSH gateway pure helpers (run on any OS)."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import time

TMP = tempfile.mkdtemp(prefix="sshgw-test-")
os.environ["GATEWAY_DATA_DIR"] = TMP

import gwcommon as C  # noqa: E402
import gwweb  # noqa: E402

PASS = 0
FAIL = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS  {name}")
    else:
        FAIL += 1
        print(f"FAIL  {name}  {detail}")


def audit_checks() -> None:
    """Regression checks for the function audit: validation, error paths,
    stuck VPS orders, rate limits, and JS route/id wiring. Runs in its own
    data dir so it cannot disturb the checks above."""
    import re as _re

    import gwpanel as P
    import gwmonitor as M
    import gwrender as R

    saved = {k: os.environ.get(k) for k in (
        "GATEWAY_DATA_DIR", "PANEL_OWNER_USERNAMES", "PANEL_REGISTRATION",
        "VPS_AUTO_PROVISION", "RENDER_API_KEY", "RENDER_OWNER_ID")}
    os.environ["GATEWAY_DATA_DIR"] = os.path.join(TMP, "audit")
    os.environ["PANEL_OWNER_USERNAMES"] = "siteowner"
    os.environ.pop("PANEL_REGISTRATION", None)
    os.environ["VPS_AUTO_PROVISION"] = "0"
    os.environ["RENDER_API_KEY"] = "audit-test-key"
    os.environ["RENDER_OWNER_ID"] = "audit-owner"
    try:
        class _FakeRender:
            def __init__(self):
                self.resp = {}
            def create_service(self, payload):
                return self.resp
            def suspend_service(self, sid):
                return {}
            def resume_service(self, sid):
                return {}
            def delete_service(self, sid):
                return {}
        fake = _FakeRender()
        panel = P.Panel(
            ssh_upsert=lambda p: (200, {"ok": True}),
            ssh_delete=lambda n: (200, {"ok": True}),
            render_client=fake)
        panel.register({"username": "alice", "password": "hunter2pass"},
                       ip="10.0.0.1")

        # plan expiry: NaN/inf must not store invalid JSON / never expire
        check("audit: plan days/expires NaN+inf rejected",
              panel.admin_set_plan({"username": "alice", "plan": "premium",
                                    "days": float("nan")})[0] == 400
              and panel.admin_set_plan({"username": "alice", "plan": "premium",
                                        "expires": float("inf")})[0] == 400
              and panel.admin_set_plan({"username": "alice", "plan": "premium",
                                        "expires": float("nan")})[0] == 400)
        check("audit: corrupt plan_expires -> free, no crash",
              P.effective_plan({"plan": "premium",
                                "plan_expires": float("nan")}) == "free"
              and P.effective_plan({"plan": "premium",
                                    "plan_expires": "junk"}) == "free")
        panel.admin_set_plan({"username": "alice", "plan": "premium",
                              "days": 30})

        code, obj = panel.create_server(
            "alice", {"name": "bot1", "type": "bot", "template": "python"})
        bot = obj["server"]
        ws = panel.workspace(bot)
        os.makedirs(os.path.join(ws, "adir"), exist_ok=True)
        check("audit: files_write to folder / under a file -> 400, no raise",
              panel.files_write("alice", bot["id"],
                                {"path": "adir", "content": "x"})[0] == 400
              and panel.files_write("alice", bot["id"],
                                    {"path": "main.py/sub.txt",
                                     "content": "x"})[0] == 400)
        with open(os.path.join(ws, "target.txt"), "w") as fh:
            fh.write("keep")
        os.symlink("/etc/passwd", os.path.join(ws, "extlink"))
        check("audit: delete external symlink removes link only",
              panel.files_delete("alice", bot["id"],
                                 {"path": "extlink"})[0] == 200
              and not os.path.lexists(os.path.join(ws, "extlink"))
              and os.path.isfile("/etc/passwd"))
        check("audit: env newline key + >50 total + control-char command rejected",
              panel.update_settings("alice", bot["id"],
                                    {"env": {"ABC\n": "x"}})[0] == 400
              and panel.update_settings(
                  "alice", bot["id"],
                  {"env": {f"K{i}": "v" for i in range(50)}})[0] == 200
              and panel.update_settings("alice", bot["id"],
                                        {"env": {"ONE_MORE": "v"}})[0] == 400
              and panel.update_settings(
                  "alice", bot["id"],
                  {"command": "python3\nmain.py"})[0] == 400)
        before = panel._load()["servers"][bot["id"]]["command"]
        panel.update_settings("alice", bot["id"],
                              {"command": "python3 other.py",
                               "env": {"BAD-NAME": "x"}})
        check("audit: bad env does not half-apply command change",
              panel._load()["servers"][bot["id"]]["command"] == before)
        check("audit: unknown power action -> 400, bot not started",
              panel.power("alice", bot["id"], "bogus")[0] == 400
              and panel._load()["servers"][bot["id"]]["desired"] == "stopped"
              and bot["id"] not in panel.procs)
        check("audit: kill pid float/bool -> 400 (no truncation)",
              panel.kill_process("alice", {"pid": 123.9})[0] == 400
              and panel.kill_process("alice", {"pid": True})[0] == 400
              and M.list_processes(limit=True) is not None)

        code, obj = panel.create_server(
            "alice", {"name": "vps1", "type": "ssh-vps",
                      "generate_password": True})
        vps = obj["server"]
        check("audit: power on ssh-vps -> 400",
              panel.power("alice", vps["id"], "stop")[0] == 400
              and panel.power("alice", vps["id"], "restart")[0] == 400)
        check("audit: disable_password 'false' string does not disable",
              panel.update_ssh_password(
                  "alice", vps["id"], {"disable_password": "false"})[0] == 400)
        check("audit: suspend 'false' string does not suspend",
              panel.admin_suspend({"username": "alice",
                                   "suspended": "false"})[0] == 200
              and panel._load()["users"]["alice"]["suspended"] is False
              and panel.admin_suspend({"username": "alice",
                                       "suspended": "banana"})[0] == 400)

        # dedicated VPS order lifecycle: no stuck provisioning states
        panel.register({"username": "bob", "password": "hunter2pass"},
                       ip="10.0.0.2")
        check("audit: buy disk_gb 10.9 rejected, not truncated",
              panel.buy_vps("bob", {"plan": "starter", "disk_gb": 10.9,
                                    "generate_password": True})[0] == 400)
        code, obj = panel.buy_vps("bob", {"plan": "starter",
                                          "generate_password": True})
        oid = obj["order"]["id"]
        check("audit: resume pending order -> 409, still approvable",
              code == 201
              and panel.admin_vps_action(oid, "resume")[0] == 409
              and panel.admin_vps_action(oid, "suspend")[0] == 409
              and panel._load()["vps_orders"][oid]["status"]
              == "pending_payment")
        code, obj = panel.admin_vps_action(oid, "approve")  # fake returns {}
        check("audit: provision with no service id -> failed, retryable",
              code == 502 and obj["order"]["status"] == "failed")
        fake.resp = {"id": "srv-audit1",
                     "serviceDetails": {"url": "https://vps-audit.example.com"}}
        code, obj = panel.admin_vps_action(oid, "approve")
        check("audit: approve retry after failed provision works",
              code == 201 and obj["order"]["status"] == "provisioning"
              and obj["order"]["render_service_id"] == "srv-audit1")
        check("audit: delete user with live VPS order -> 409 (no orphan)",
              panel.admin_delete_user({"username": "bob",
                                       "confirm": True})[0] == 409)
        check("audit: delete VPS then delete user works",
              panel.admin_vps_action(oid, "delete",
                                     {"confirm": True})[0] == 200
              and panel.admin_delete_user({"username": "bob",
                                           "confirm": True})[0] == 200)
        panel.register({"username": "carol", "password": "hunter2pass"},
                       ip="10.0.0.3")
        check("audit: buy password + generate_password 'false' is not a clash",
              panel.buy_vps("carol", {"plan": "starter",
                                      "password": "Str0ng!Passw0rd",
                                      "generate_password": "false"})[0] == 201)

        # register failures count toward the rate limit
        for _ in range(10):
            panel.register({"username": "BAD NAME",
                            "password": "hunter2pass"}, ip="9.9.9.9")
        check("audit: register probing rate-limited after failures",
              panel.register({"username": "newbie",
                              "password": "hunter2pass"},
                             ip="9.9.9.9")[0] == 429)
        # auth_attempts cannot grow forever on rotating keys
        panel.auth_attempts.update(
            {f"login:1.1.1.1:ghost{i}": [time.time() - 1000]
             for i in range(600)})
        panel._note_attempt("login:2.2.2.2:alice")
        check("audit: stale auth_attempts keys pruned",
              len(panel.auth_attempts) < 100, str(len(panel.auth_attempts)))

        # 2FA enable guessing is capped; disable guessing is rate-limited
        panel.register({"username": "dave", "password": "hunter2pass"},
                       ip="10.0.0.4")
        _, setup = panel.twofa_setup("dave", {})
        wrong = "000000" if P.totp_code(setup["secret"]) != "000000" \
            else "111111"
        codes = [panel.twofa_enable("dave", {"code": wrong})[0]
                 for _ in range(5)]
        check("audit: 2fa enable capped at 5 wrong codes, pending cleared",
              codes[:4] == [401] * 4 and codes[4] == 429
              and panel.twofa_enable(
                  "dave", {"code": P.totp_code(setup["secret"])})[0] == 400)
        _, setup = panel.twofa_setup("dave", {})
        panel.twofa_enable("dave", {"code": P.totp_code(setup["secret"])})
        for _ in range(10):
            panel.twofa_disable("dave", {"password": "wrongpass",
                                         "code": "000000"})
        check("audit: 2fa disable rate-limited after wrong passwords",
              panel.twofa_disable("dave", {"password": "wrongpass",
                                           "code": "000000"})[0] == 429)

        # corrupt panel.json maps do not crash the panel
        os.makedirs(os.path.dirname(P.panel_path()), exist_ok=True)
        with open(P.panel_path(), "w") as fh:
            fh.write('{"users": [], "servers": "x", "sessions": 3}')
        check("audit: corrupt panel.json maps tolerated",
              P.Panel().admin_users()["users"] == [])

        # gwrender strictness
        try:
            R.build_create_payload(
                {"id": "abc123", "user": "bob", "ssh_username": "bob",
                 "plan": "starter", "disk_gb": 10.9, "pubkeys": [],
                 "password_hash": ""})
            payload_ok = False
        except R.RenderError:
            payload_ok = True
        check("audit: gwrender payload disk 10.9 rejected, bool disk no cost",
              payload_ok and R.price_label("starter", True)
              == R.price_label("starter"))


        # packages manager: validation, sudo honesty, UI, apt manifest
        import gwpackages as PKG
        check("packages: name validation",
              PKG.validate("apt", "jq") == "jq"
              and PKG.validate("apt", "../etc") is None
              and PKG.validate("apt", "-y") is None
              and PKG.validate("pip", "requests") == "requests"
              and PKG.validate("pip", "https://x/y") is None
              and PKG.validate("npm", "@scope/pkg") == "@scope/pkg"
              and PKG.validate("npm", "pkg;rm") is None)
        code, obj = PKG.start_job("bandit", "apt", "install", "sudo")
        check("packages: sudo honestly refused, no fake root",
              code == 400 and "cannot grant real root" in obj["error"])
        code, obj = PKG.start_job("bandit", "apt", "install", "jq;id")
        check("packages: injection rejected", code == 400)
        dash = P.render_dashboard()
        check("packages: UI view + nav + search",
              'id="view-packages"' in dash and 'id="nav-packages"' in dash
              and 'id="pkgSearch"' in dash and "loadPackages" in dash)
        check("packages: catalog has tmux/jq/sudo note",
              any(t["name"] == "tmux" for t in PKG.APT_CATALOG)
              and any(t["name"] == "jq" for t in PKG.APT_CATALOG))

        # JS wiring: every literal panel API URL is a real route, every
        # static element id referenced exists (gwToasts is created by gwui)
        known = ("/panel/api/register", "/panel/api/login",
                 "/panel/api/login/2fa", "/panel/api/logout",
                 "/panel/api/me", "/panel/api/monitor",
                 "/panel/api/monitor/kill", "/panel/api/servers",
                 "/panel/api/vps/buy", "/panel/api/2fa/setup",
                 "/panel/api/2fa/enable", "/panel/api/2fa/disable",
                 "/panel/api/packages", "/panel/api/packages/action",
                 "/panel/api/packages/job")
        dynamic = ("/panel/api/servers/", "/panel/api/vps/")
        pages = [P.render_dashboard(), P.render_auth_page("login"),
                 P.render_auth_page("register")]
        urls, missing_ids = set(), set()
        for page in pages:
            urls |= set(_re.findall(r"""["'](/panel/api/[^"']*)["']""", page))
            ids = set(_re.findall(r'id="([^"]+)"', page))
            refs = set(_re.findall(r'\$\("([A-Za-z0-9_-]+)"\)', page))
            missing_ids |= refs - ids - {"gwToasts"}
        check("audit: dashboard/auth JS API URLs all implemented",
              all(u in known or u.startswith(dynamic) for u in urls),
              str(sorted(urls)))
        check("audit: dashboard/auth JS element ids all present",
              not missing_ids, str(sorted(missing_ids)))
        check("audit: dashboard esc() escapes quotes for attributes",
              '&quot;' in P.DASHBOARD_JS and "&#39;" in P.DASHBOARD_JS)
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def main() -> int:
    key1 = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBmfr3m9iWCf4pyhrJXRSyxabSjBDSk24NwB+/Pst+fF "
            "termius-calm-bird")
    key2 = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK26PJQbvKUUvlWU2//NJcVxnTanOdTZASec2ouss4dd "
            "termius-calm-bird")

    # validation / keys
    check("valid username", C.valid_username("admin") and C.valid_username("user_1-x"))
    check("reject bad usernames", not C.valid_username("root")
          and not C.valid_username("Bad Name") and not C.valid_username("../x"))
    keys = C.normalize_pubkeys(key1 + "\n" + key1 + "\n" + key2 + "\nnot-a-key\ngarbage")
    check("normalize pubkeys dedup/validate", len(keys) == 2, str(keys))
    check("reject invalid base64 key", C.normalize_pubkeys("ssh-ed25519 !!!bad!!! x") == [])

    # config merge: file + env override
    os.makedirs(C.config_dir(), exist_ok=True)
    C.write_users_file({"admin": {"pubkeys": [key1], "quota_mb": 128}})
    os.environ["GATEWAY_USERS"] = json.dumps({"admin": {"quota_mb": 64}, "nobody2": {"pubkeys": [key2], "quota_mb": 10}})
    merged = C.merged_users_config()
    check("merge keeps file key when env only quota", merged["admin"]["pubkeys"] == [key1])
    check("merge applies env quota", merged["admin"]["quota_mb"] == 64)
    check("merge adds env user", merged["nobody2"]["quota_mb"] == 10 and merged["nobody2"]["pubkeys"] == [key2])
    C.write_users_file(merged)
    check("persisted users.json roundtrip", C.read_users_file()["admin"]["quota_mb"] == 64)
    check("quota_for_user", C.quota_for_user("admin") == 64)

    # formatting
    check("format_bytes", C.format_bytes(0) == "0 B" and C.format_bytes(1536) == "1.5 KB"
          and C.format_bytes(5 * 1024 ** 3) == "5.0 GB")
    check("format_duration", C.format_duration(65) == "1m 5s" and C.format_duration(90061) == "1d 1h 1m")

    # directory usage
    home = os.path.join(TMP, "users", "admin")
    os.makedirs(home, exist_ok=True)
    with open(os.path.join(home, "data.bin"), "wb") as f:
        f.write(b"x" * 4096)
    used = C.directory_usage(home)
    check("directory_usage counts bytes", used >= 4096, str(used))

    # offline status + renderers
    C.ensure_layout()
    usage = {"admin": {"used_bytes": 2048, "quota_mb": 64, "quota_bytes": 64 * 1048576,
                       "percent": 0.0, "over_quota": False, "cleanup_active": False,
                       "home": home, "updated_at": C.iso_time()}}
    C.atomic_write_json(C.usage_file(), {"updated_at": time.time(), "users": usage}, mode=0o644)
    health = {
        "ok": True, "interval_sec": 60, "checks": 3, "repairs": 1,
        "last_check": time.time(), "last_check_iso": "2026-12-18T12:00:00Z",
        "next_check_iso": "2026-12-18T12:01:00Z",
        "last_repair": {"at": "2026-12-18T11:59:00Z", "component": "cloudflared", "reason": "test"},
        "components": {"sshd": {"alive": True, "pid": 10}, "cloudflared": {"alive": True, "pid": 11, "tunnel_ready": True}},
        "host_key_fingerprint": "SHA256:testfingerprint",
    }
    C.atomic_write_json(C.health_file(), health, mode=0o644)
    net = {
        "ssh_host": "ssh.commandor.my.id", "web_host": "gateway.commandor.my.id",
        "edge_ipv6": ["2606:4700:3031::ac43:9dc4"], "edge_ipv4": ["104.21.89.96"],
        "container_ipv6": [], "egress_ip": "203.0.113.10", "egress_family": "ipv4",
        "updated_at": time.time(),
    }
    C.atomic_write_json(C.net_cache_file(), net, mode=0o644)
    status = C.collect_status_offline(username="admin")
    status["gateway"]["version"] = C.VERSION
    check("offline status has ipv6", status["network"]["edge_ipv6"][0] == "2606:4700:3031::ac43:9dc4")
    check("offline status uses cached usage", status["users"][0]["used_bytes"] == 2048)
    check("offline status health", status["health"]["repairs"] == 1)
    motd = gwweb.render_motd(status, color=False, user="admin")
    for needle in ("SSH GATEWAY", "ssh.commandor.my.id", "2606:4700:3031::ac43:9dc4",
                   "Memory", "Disk", "HEALTHY", "checks=3 repairs=1", "quota"):
        check(f"motd contains {needle!r}", needle in motd)
    color_motd = gwweb.render_motd(status, color=True, user="admin")
    check("motd color has ansi", "\033[" in color_motd)
    page = gwweb.render_html(status)
    for needle in ("COMMANDOR", "VPS STUDIO", "ssh.commandor.my.id", "2606:4700:3031::ac43:9dc4",
                   "HEALTHY", "gateway.commandor.my.id", "admin", "64 MB", "cloudflared"):
        check(f"html contains {needle!r}", needle in page)
    # HTML escaping
    bad = json.loads(json.dumps(status))
    bad["gateway"]["ssh_host"] = "<script>alert(1)</script>"
    escaped = gwweb.render_html(bad)
    check("html escapes injected host", "<script>alert(1)</script>" not in escaped
          and "&lt;script&gt;alert(1)&lt;/script&gt;" in escaped)
    # degraded status renders
    bad_health = json.loads(json.dumps(status))
    bad_health["health"]["ok"] = False
    bad_health["health"]["last_repair"] = None
    bad_health["users"][0]["over_quota"] = True
    check("html degraded renders", "DEGRADED" in gwweb.render_html(bad_health))
    check("motd degraded renders", "DEGRADED" in gwweb.render_motd(bad_health))

    # process scanning: fake /proc tree skips other uids and ppid-0 host processes
    fake_proc = os.path.join(TMP, "proc")
    def _mkpid(pid: int, uid: int, ppid: int) -> None:
        pdir = os.path.join(fake_proc, str(pid))
        os.makedirs(pdir, exist_ok=True)
        with open(os.path.join(pdir, "status"), "w", encoding="utf-8") as fh:
            fh.write(f"Name:\ttest\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    _mkpid(100, 1000, 50)
    _mkpid(101, 1000, 0)   # host-injected (e.g. /portdetectorv2)
    _mkpid(102, 0, 50)
    _mkpid(103, 1000, 1)
    os.makedirs(os.path.join(fake_proc, "self"), exist_ok=True)
    found = sorted(C.user_process_pids(1000, fake_proc))
    check("user_process_pids filters uid and ppid 0", found == [100, 103], str(found))
    check("user_process_pids missing proc dir", C.user_process_pids(1000, os.path.join(TMP, "none")) == [])

    # kill_user_processes: EPERM falls back to uid-drop helper (no CAP_KILL case)
    orig_scan = C.user_process_pids
    orig_kill = os.kill
    orig_run = C.subprocess.run
    had_setuid = hasattr(os, "setuid")
    orig_setuid = getattr(os, "setuid", None)
    had_sigkill = hasattr(C.signal, "SIGKILL")
    seen_args: list = []

    class _FakeRes:
        stdout = "1\n"

    def _fake_run(args, **kw):
        seen_args.append(list(args))
        return _FakeRes()

    def _deny_kill(pid, sig):
        raise PermissionError("no CAP_KILL")

    C.user_process_pids = lambda uid, proc="/proc": [4242]
    os.kill = _deny_kill
    C.subprocess.run = _fake_run
    if not had_setuid:
        os.setuid = lambda uid: None  # type: ignore[attr-defined]
    if not had_sigkill:
        C.signal.SIGKILL = 9  # type: ignore[attr-defined]
    try:
        nk = C.kill_user_processes(1000)
    finally:
        C.user_process_pids = orig_scan
        os.kill = orig_kill
        C.subprocess.run = orig_run
        if not had_setuid:
            delattr(os, "setuid")
        else:
            os.setuid = orig_setuid  # type: ignore[attr-defined]
        if not had_sigkill:
            delattr(C.signal, "SIGKILL")
    check("kill_user_processes falls back to helper on EPERM",
          nk == 1 and seen_args and seen_args[0][-2:] == ["1000", "4242"],
          f"n={nk} args={seen_args}")

    # cleanup_session_active: genuine privsep chain accepted, user decoy rejected
    clean_cmd = b"python3\x00/usr/local/bin/gwshell.py\x00--cleanup-session\x00"

    def _mkproc(root: str, pid: int, name: str, ruid: int, euid: int, ppid: int, cmdline: bytes = b"") -> None:
        pdir = os.path.join(root, str(pid))
        os.makedirs(pdir, exist_ok=True)
        with open(os.path.join(pdir, "status"), "w", encoding="utf-8") as fh:
            fh.write(f"Name:\t{name}\nPPid:\t{ppid}\nUid:\t{ruid}\t{euid}\t{euid}\t{euid}\n")
        if cmdline:
            with open(os.path.join(pdir, "cmdline"), "wb") as fh:
                fh.write(cmdline)

    fproc_ok = os.path.join(TMP, "proc-ok")
    _mkproc(fproc_ok, 300, "sshd", 0, 0, 1, b"sshd: /usr/sbin/sshd -D\x00")
    _mkproc(fproc_ok, 400, "sshd", 1000, 1000, 300, b"sshd: admin@pts/0\x00")
    _mkproc(fproc_ok, 500, "python3", 1000, 1000, 400, clean_cmd)
    check("cleanup_session_active accepts privsep chain",
          C.cleanup_session_active(1000, fproc_ok) is True)

    fproc_decoy = os.path.join(TMP, "proc-decoy")
    _mkproc(fproc_decoy, 300, "sshd", 0, 0, 1, b"sshd: /usr/sbin/sshd -D\x00")
    _mkproc(fproc_decoy, 400, "sshd", 1000, 1000, 300, b"sshd: admin@pts/0\x00")
    _mkproc(fproc_decoy, 401, "bash", 1000, 1000, 400, b"bash\x00")
    _mkproc(fproc_decoy, 510, "python3", 1000, 1000, 401, clean_cmd)
    check("cleanup_session_active rejects shell-spawned decoy",
          C.cleanup_session_active(1000, fproc_decoy) is False)

    fproc_other = os.path.join(TMP, "proc-other")
    _mkproc(fproc_other, 300, "sshd", 0, 0, 1, b"sshd: /usr/sbin/sshd -D\x00")
    _mkproc(fproc_other, 400, "sshd", 1000, 1000, 300, b"sshd: admin@pts/0\x00")
    _mkproc(fproc_other, 500, "python3", 1000, 1000, 400, clean_cmd)
    check("cleanup_session_active scoped to uid", C.cleanup_session_active(2000, fproc_other) is False)

    # cleanup session detection on non-Linux is False
    if not os.path.isdir("/proc"):
        check("cleanup_session_active false without /proc", C.cleanup_session_active(12345) is False)

    # admin guards (user-manager API validation, pure helpers)
    saved_env_users = os.environ.get("GATEWAY_USERS")
    os.environ["GATEWAY_USERS"] = json.dumps({"boss": {"pubkeys": [key2], "quota_mb": 32}})
    env_names = C.env_user_names()
    check("env_user_names parses GATEWAY_USERS", env_names == ["boss"], str(env_names))
    os.environ["GATEWAY_USERS"] = "{not json"
    check("env_user_names ignores invalid JSON", C.env_user_names() == [])
    os.environ["GATEWAY_USERS"] = json.dumps({"boss": {"pubkeys": [key2], "quota_mb": 32}})
    file_users = C.read_users_file()
    check("upsert: reserved username rejected",
          C.admin_upsert_error("root", [key1], 64, env_names, file_users)[1] == 400)
    check("upsert: env user rejected (409)",
          C.admin_upsert_error("boss", [key1], 64, env_names, file_users)[1] == 409)
    check("upsert: invalid keys rejected",
          C.admin_upsert_error("newbie", "!!!bad!!! x", 64, env_names, file_users)[1] == 400)
    check("upsert: quota out of range rejected",
          C.admin_upsert_error("newbie", [key1], 999999, env_names, file_users)[1] == 400
          and C.admin_upsert_error("newbie", [key1], 0, env_names, file_users) is not None)
    check("upsert: quota-only update of missing user -> 404",
          C.admin_upsert_error("ghost", None, 64, env_names, file_users)[1] == 404)
    check("upsert: new user with keys+quota accepted",
          C.admin_upsert_error("newbie", [key1], 64, env_names, file_users) is None)
    check("upsert: keys-only update of existing user accepted",
          C.admin_upsert_error("admin", [key2], None, env_names, file_users) is None)
    check("delete: env user rejected (409)",
          C.admin_delete_error("boss", env_names, file_users, 3)[1] == 409)
    check("delete: unknown file user -> 404",
          C.admin_delete_error("ghost", env_names, file_users, 3)[1] == 404)
    check("delete: last user rejected (409)",
          C.admin_delete_error("admin", env_names, {"admin": {"pubkeys": [key1]}}, 1)[1] == 409)
    check("delete: valid removal accepted",
          C.admin_delete_error("nobody2", env_names, file_users, 3) is None)
    if saved_env_users is None:
        os.environ.pop("GATEWAY_USERS", None)
    else:
        os.environ["GATEWAY_USERS"] = saved_env_users

    # admin manager page
    admin_status = json.loads(json.dumps(status))
    admin_status["relay"] = {"tailscale": {"configured": True, "alive": True,
                                           "address": "gw.example.ts.net", "funnel": True,
                                           "funnel_port": 443, "bootstrapping": False}}
    page2 = gwweb.render_admin(admin_status)
    for needle in ("SSH Gateway Manager", "GATEWAY_ADMIN_TOKEN", "gw.example.ts.net",
                   "Termius easy connect", "127.0.0.1:2222", "cloudflared access tcp"):
        check(f"admin page contains {needle!r}", needle in page2)
    evil = json.loads(json.dumps(status))
    evil["gateway"]["ssh_host"] = "x</script><script>bad</script>"
    evil_page = gwweb.render_admin(evil)
    check("admin page escapes embedded status", "</script><script>bad" not in evil_page)
    check("admin page renders without relay block",
          "SSH Gateway Manager" in gwweb.render_admin(status))

    # signup requests: validation, storage, duplicate guards, approve/reject
    import base64 as _b64
    def _mkkey(seed: bytes) -> str:
        blob = _b64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + seed * 32).decode()
        return f"ssh-ed25519 {blob} tester@host"
    skey1, skey2, skey3 = _mkkey(b"\x01"), _mkkey(b"\x02"), _mkkey(b"\x03")
    existing = {"admin": {"pubkeys": [key1], "quota_mb": 64}}
    if os.path.isfile(C.signup_requests_path()):
        os.remove(C.signup_requests_path())
    code, obj = C.create_signup_request(
        {"name": "Newbie", "pubkey": skey1, "quota_mb": 128}, existing_users=existing)
    check("signup: valid request stored pending", code == 201 and obj["ok"]
          and C.get_signup_request("newbie")["quota_mb"] == 128, f"{code} {obj}")
    check("signup: request does not create a user",
          "newbie" not in C.merged_users_config())
    check("signup: duplicate pending username -> 409",
          C.create_signup_request({"name": "newbie", "pubkey": skey2},
                                  existing_users=existing)[0] == 409)
    check("signup: duplicate pending key -> 409",
          C.create_signup_request({"name": "other", "pubkey": skey1},
                                  existing_users=existing)[0] == 409)
    check("signup: existing username -> 409",
          C.create_signup_request({"name": "admin", "pubkey": skey2},
                                  existing_users=existing)[0] == 409)
    check("signup: existing user's key -> 409",
          C.create_signup_request({"name": "other", "pubkey": key1},
                                  existing_users=existing)[0] == 409)
    check("signup: reserved/invalid username -> 400",
          C.create_signup_request({"name": "root", "pubkey": skey2},
                                  existing_users=existing)[0] == 400
          and C.create_signup_request({"name": "Bad Name", "pubkey": skey2},
                                      existing_users=existing)[0] == 400)
    check("signup: invalid/missing key -> 400",
          C.create_signup_request({"name": "other", "pubkey": "garbage"},
                                  existing_users=existing)[0] == 400
          and C.create_signup_request({"name": "other"}, existing_users=existing)[0] == 400)
    check("signup: quota above cap -> 400",
          C.create_signup_request({"name": "other", "pubkey": skey2,
                                   "quota_mb": C.SIGNUP_MAX_QUOTA_MB + 1},
                                  existing_users=existing)[0] == 400)
    check("signup: too many keys -> 400",
          C.create_signup_request({"name": "other",
                                   "pubkeys": [skey1, skey2, skey3, _mkkey(b"\x04")]},
                                  existing_users=existing)[0] == 400)
    check("signup: oversized key input -> 400",
          C.create_signup_request({"name": "other", "pubkey": "x" * 5000},
                                  existing_users=existing)[0] == 400)
    # approve/reject through the runtime decision path (upsert stubbed: no sshd/root)
    import threading as _threading
    import gateway as G
    rt = object.__new__(G.GatewayRuntime)
    rt.lock = _threading.RLock()
    rt.log = lambda msg: None
    upserts = []
    def _fake_upsert(payload):
        upserts.append(payload)
        return 200, {"ok": True, "user": payload["name"]}
    rt.admin_user_upsert = _fake_upsert
    code, obj = rt.admin_signup_decide("newbie", approve=True)
    check("signup: approve upserts user and clears request",
          code == 200 and obj["status"] == "approved"
          and upserts and upserts[0]["pubkeys"] == [skey1]
          and upserts[0]["quota_mb"] == 128
          and C.get_signup_request("newbie") is None, f"{code} {obj} {upserts}")
    check("signup: approve unknown request -> 404",
          rt.admin_signup_decide("ghost", approve=True)[0] == 404)
    C.create_signup_request({"name": "rejectme", "pubkey": skey2}, existing_users=existing)
    code, obj = rt.admin_signup_decide("rejectme", approve=False)
    check("signup: reject clears request without upsert",
          code == 200 and obj["status"] == "rejected"
          and C.get_signup_request("rejectme") is None and len(upserts) == 1)
    # failed approval keeps the request pending for retry
    C.create_signup_request({"name": "retryme", "pubkey": skey3}, existing_users=existing)
    rt.admin_user_upsert = lambda payload: (409, {"ok": False, "error": "env user"})
    code, _obj = rt.admin_signup_decide("retryme", approve=True)
    check("signup: failed approve keeps request pending",
          code == 409 and C.get_signup_request("retryme") is not None)
    C.remove_signup_request("retryme")
    # homepage + admin page expose the flow
    home = gwweb.render_html(status)
    for needle in ("Get an account", 'action="/signup"', "Termius easy connect",
                   "public endpoint starting", "ssh -p 2222", "cloudflared",
                   "neofetch", "pip install --user"):
        check(f"home contains {needle!r}", needle in home)
    # tsnet direct-connect address: fqdn.txt -> homepage command
    tsdir = os.path.join(TMP, "tsnet-gw")
    os.makedirs(tsdir, exist_ok=True)
    with open(os.path.join(tsdir, "fqdn.txt"), "w", encoding="utf-8") as f:
        f.write("ssh-commandor.tail1234.ts.net\n2222\n")
    os.environ["TSNET_DIR"] = tsdir
    check("tsnet_address reads fqdn.txt",
          C.tsnet_address() == {"address": "ssh-commandor.tail1234.ts.net", "port": 2222},
          str(C.tsnet_address()))
    ts_status = json.loads(json.dumps(status))
    ts_status["relay"] = {"tsnet": C.tsnet_address(),
                          "connect": C.connect_info("<username>")}
    home_ts = gwweb.render_html(ts_status)
    check("home: tailnet node shown, Termius not claimed as ts.net:443",
          "ssh -p 2222 &lt;username&gt;@ssh-commandor.tail1234.ts.net" in home_ts
          and "Host: ssh-commandor.tail1234.ts.net" not in home_ts
          and "public endpoint starting" in home_ts)
    with open(os.path.join(tsdir, "fqdn.txt"), "w", encoding="utf-8") as f:
        f.write("evil host; rm -rf\n")
    check("tsnet_address rejects junk", C.tsnet_address() == {})
    check("admin page has signup requests",
          "Pending signup requests" in gwweb.render_admin(status)
          and "/admin/signup-requests" in gwweb.render_admin(status))

    # ---- panel: accounts, plans, servers, files, admin ----
    import gwpanel as P
    # Pin ownership to a not-yet-registered env owner so alice/carol below
    # are normal users (otherwise alice, first registered, would bootstrap
    # as owner and bypass the free-plan limits under test).
    os.environ["PANEL_OWNER_USERNAMES"] = "siteowner"
    ssh_calls = []
    def _panel_upsert(payload):
        ssh_calls.append(payload)
        return 200, {"ok": True, "user": payload["name"]}
    def _panel_delete(name):
        ssh_calls.append({"delete": name})
        return 200, {"ok": True, "user": name, "home_kept": True}
    panel = P.Panel(ssh_upsert=_panel_upsert, ssh_delete=_panel_delete)
    code, obj, tok = panel.register({"username": "alice", "password": "hunter2pass"}, ip="1.2.3.4")
    check("panel: register + session", code == 201 and obj["ok"] and tok
          and panel.user_for_token(tok) == "alice", f"{code} {obj}")
    check("panel: duplicate register -> 409",
          panel.register({"username": "alice", "password": "hunter2pass"})[0] == 409)
    check("panel: reserved/short password rejected",
          panel.register({"username": "root", "password": "hunter2pass"})[0] == 400
          and panel.register({"username": "bob", "password": "short"})[0] == 400)
    check("panel: password hashed, session hashed",
          "hunter2pass" not in open(P.panel_path()).read()
          and tok not in open(P.panel_path()).read()
          and oct(os.stat(P.panel_path()).st_mode)[-3:] == "600")
    check("panel: wrong password -> 401",
          panel.login({"username": "alice", "password": "wrongpass"})[0] == 401)
    code, obj, tok2 = panel.login({"username": "alice", "password": "hunter2pass"})
    check("panel: login works", code == 200 and panel.user_for_token(tok2) == "alice")
    panel.logout(tok2)
    check("panel: logout revokes session", panel.user_for_token(tok2) is None)
    # bot server lifecycle
    code, obj = panel.create_server("alice", {"name": "mybot", "type": "bot", "template": "python"})
    bot = obj.get("server", {})
    check("panel: create bot server", code == 201 and bot.get("status") == "stopped"
          and os.path.isfile(os.path.join(panel.workspace(bot), "main.py")), f"{code} {obj}")
    check("panel: free plan server limit",
          panel.create_server("alice", {"name": "second", "type": "bot", "template": "bash"})[0] == 409)
    code, obj = panel.power("alice", bot["id"], "start")
    time.sleep(0.6)
    code2, log = panel.console_log("alice", bot["id"])
    check("panel: bot starts + console log", code == 200
          and obj["server"]["status"] == "running"
          and any("bot online" in ln for ln in log["lines"]), f"{obj} {log}")
    check("panel: ownership enforced",
          panel.power("mallory", bot["id"], "stop")[0] == 404
          and panel.files_list("mallory", bot["id"])[0] == 404)
    code, obj = panel.power("alice", bot["id"], "stop")
    check("panel: bot stops", code == 200 and obj["server"]["status"] == "stopped")
    # env masking + settings
    code, obj = panel.update_settings("alice", bot["id"],
                                      {"env": {"BOT_TOKEN": "supersecretvalue"}})
    check("panel: env stored but masked", code == 200
          and obj["server"]["env_keys"] == ["BOT_TOKEN"]
          and "supersecretvalue" not in json.dumps(obj))
    check("panel: bad env name rejected",
          panel.update_settings("alice", bot["id"], {"env": {"BAD-NAME": "x"}})[0] == 400)
    # files + traversal
    check("panel: file write/read",
          panel.files_write("alice", bot["id"], {"path": "notes.txt", "content": "hi"})[0] == 200
          and panel.files_read("alice", bot["id"], "notes.txt")[1]["content"] == "hi")
    check("panel: path traversal blocked",
          panel.files_read("alice", bot["id"], "../panel.json")[0] == 404
          and panel.files_write("alice", bot["id"],
                                {"path": "../../evil.txt", "content": "x"})[0] == 400
          and panel.files_delete("alice", bot["id"], {"path": "../"})[0] == 400)
    check("panel: upload size cap",
          panel.files_write("alice", bot["id"],
                            {"path": "big.bin", "content_b64": _b64.b64encode(b"x" * (P.MAX_FILE_BYTES + 1)).decode()},
                            upload=True)[0] == 413)
    # ssh-vps provisioning (needs a plan slot: upgrade first via admin)
    code, obj = panel.admin_set_plan({"username": "alice", "plan": "premium", "days": 30})
    check("panel: admin sets plan", code == 200 and obj["user"]["plan"] == "premium"
          and obj["user"]["limits"]["servers"] == 5)
    pkey = _mkkey(b"\x09")
    code, obj = panel.create_server("alice", {"name": "vps1", "type": "ssh-vps", "pubkey": pkey})
    vps = obj.get("server", {})
    check("panel: ssh-vps created via upsert with plan quota", code == 201
          and vps.get("status") == "active"
          and ssh_calls and ssh_calls[-1]["quota_mb"] == 1024
          and vps["connect"]["termius"]["status"] == "starting"
          and vps["connect"]["ssh"] == ""
          and "ssh -p 2222 alice@" in vps["connect"]["tailscale"]
          and "cloudflared" in vps["connect"]["cloudflared"], f"{code} {obj}")
    check("panel: ssh-vps invalid key rejected",
          panel.update_ssh_key("alice", vps["id"], {"pubkey": "garbage"})[0] == 400)
    # expired plan falls back to free limits without deleting servers
    panel.admin_set_plan({"username": "alice", "plan": "premium", "expires": time.time() - 10})
    pub = panel.public_user("alice")
    check("panel: expired plan -> free limits, servers kept",
          pub["plan"] == "free" and pub["servers_used"] == 2)
    check("panel: expired plan blocks new servers",
          panel.create_server("alice", {"name": "third", "type": "bot", "template": "bash"})[0] == 409)
    # suspend blocks login + sessions
    panel.admin_suspend({"username": "alice", "suspended": True})
    check("panel: suspended cannot login / session revoked",
          panel.login({"username": "alice", "password": "hunter2pass"})[0] == 403
          and panel.user_for_token(tok) is None)
    panel.admin_suspend({"username": "alice", "suspended": False})
    check("panel: unsuspend restores login",
          panel.login({"username": "alice", "password": "hunter2pass"})[0] == 200)
    # admin server stop/delete + user delete semantics
    check("panel: admin deletes bot server",
          panel.delete_server("", bot["id"], admin=True)[0] == 200
          and not os.path.isdir(panel.workspace(bot)))
    code, obj = panel.delete_server("alice", vps["id"])
    check("panel: ssh-vps delete keeps home note",
          code == 200 and "kept" in obj["note"] and {"delete": "alice"} in ssh_calls)
    # rendering
    landing = P.render_landing_section()
    for needle in ("Plans", "Free", "Starter", "Premium", "Plus", "/register", "SSH VPS"):
        check(f"panel landing contains {needle!r}", needle in landing)
    dash = P.render_dashboard()
    for needle in ("Create server", "My servers", "Console", "Files", "X-Panel-Request"):
        check(f"panel dashboard contains {needle!r}", needle in dash)
    check("panel: home page has landing + pricing",
          "Your SSH VPS + bot servers" in gwweb.render_html(status)
          and "Choose Premium" in gwweb.render_html(status))
    check("panel: admin page has panel users/servers",
          "Panel users" in gwweb.render_admin(status)
          and "/admin/panel/users" in gwweb.render_admin(status))

    # ---- panel 2FA: TOTP enrollment, login step, recovery, reset ----
    rfc_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # b"12345678901234567890"
    check("2fa: RFC6238 vector t=59",
          P.totp_code(rfc_secret, at=59, digits=8) == "94287082"
          and P.totp_code(rfc_secret, at=59) == "287082"
          and P.verify_totp(rfc_secret, "287082", at=59) == 1
          and P.verify_totp(rfc_secret, "287082", at=59, last_counter=1) is None)
    code, obj, ctok = panel.register({"username": "carol", "password": "carolpass99"})
    check("2fa: me starts disabled, no secret fields",
          code == 201 and panel.public_user("carol")["twofa_enabled"] is False)
    code, setup = panel.twofa_setup("carol", {})
    secret = setup.get("secret", "")
    check("2fa: setup returns secret + otpauth URI once",
          code == 200 and len(secret) >= 26
          and setup["otpauth_uri"].startswith("otpauth://totp/")
          and "issuer=SSH+Gateway+Panel" in setup["otpauth_uri"]
          and "qr_data_uri" in setup, f"{code} {setup}")
    check("2fa: enable rejects wrong code",
          panel.twofa_enable("carol", {"code": "000000"})[0] in (401,)
          or P.totp_code(secret) == "000000")
    enable_code = P.totp_code(secret)
    code, enabled = panel.twofa_enable("carol", {"code": enable_code})
    recovery = enabled.get("recovery_codes") or []
    check("2fa: enable with generated code + 8 recovery codes",
          code == 200 and enabled["twofa_enabled"] is True and len(recovery) == 8,
          f"{code} {enabled}")
    me_json = json.dumps(panel.list_servers("carol"))
    panel_raw = open(P.panel_path()).read()
    check("2fa: me hides secret/recovery, recovery hashed at rest",
          panel.public_user("carol")["twofa_enabled"] is True
          and secret not in me_json and recovery[0] not in me_json
          and recovery[0] not in panel_raw
          and oct(os.stat(P.panel_path()).st_mode)[-3:] == "600")
    # login is blocked at the password step: pending token, no session
    code, obj, tok = panel.login({"username": "carol", "password": "carolpass99"})
    pending = obj.get("pending_token", "")
    check("2fa: login needs code, no session issued",
          code == 200 and obj.get("need_2fa") is True and pending and tok is None
          and pending not in open(P.panel_path()).read(), f"{code} {obj}")
    check("2fa: replay of enrollment code rejected",
          panel.login_2fa({"pending_token": pending, "code": enable_code})[0] == 401)
    counter = int(time.time() // 30)
    next_code = P.hotp_code(secret, counter + 1)
    code, obj, tok = panel.login_2fa({"pending_token": pending, "code": next_code})
    check("2fa: login with authenticator code",
          code == 200 and obj["ok"] and panel.user_for_token(tok) == "carol")
    code, obj, _ = panel.login({"username": "carol", "password": "carolpass99"})
    check("2fa: code replay on next login rejected",
          panel.login_2fa({"pending_token": obj["pending_token"],
                           "code": next_code})[0] == 401)
    # recovery code works once
    code, obj, tok = panel.login_2fa({"pending_token": obj["pending_token"],
                                      "code": recovery[0]})
    check("2fa: recovery code logs in",
          code == 200 and panel.user_for_token(tok) == "carol")
    code, obj, _ = panel.login({"username": "carol", "password": "carolpass99"})
    check("2fa: recovery code cannot be reused",
          panel.login_2fa({"pending_token": obj["pending_token"],
                           "code": recovery[0]})[0] == 401)
    code, obj, tok = panel.login_2fa({"pending_token": obj["pending_token"],
                                      "code": recovery[1]})
    check("2fa: second recovery code works", code == 200)
    # pending token dies after 5 wrong codes
    valid = {P.hotp_code(secret, int(time.time() // 30) + d) for d in (-1, 0, 1, 2)}
    wrong = next(c for c in ("000000", "111111", "222222", "333333") if c not in valid)
    code, obj, _ = panel.login({"username": "carol", "password": "carolpass99"})
    pending = obj["pending_token"]
    results = [panel.login_2fa({"pending_token": pending, "code": wrong})[0]
               for _ in range(5)]
    check("2fa: pending token invalidated after 5 wrong codes",
          results[-1] == 429
          and panel.login_2fa({"pending_token": pending, "code": recovery[3]})[0] == 401,
          str(results))
    # disable requires password + code, revokes sessions
    check("2fa: disable requires password and code",
          panel.twofa_disable("carol", {"password": "wrongpass",
                                        "code": recovery[2]})[0] == 401
          and panel.twofa_disable("carol", {"password": "carolpass99",
                                            "code": wrong})[0] == 401
          and panel.public_user("carol")["twofa_enabled"] is True)
    code, obj = panel.twofa_disable("carol", {"password": "carolpass99",
                                              "code": recovery[2]})
    check("2fa: disable works, sessions revoked, password-only login back",
          code == 200 and panel.public_user("carol")["twofa_enabled"] is False
          and panel.user_for_token(tok) is None
          and panel.login({"username": "carol", "password": "carolpass99"})[0] == 200)
    # admin reset for lockouts
    code, setup = panel.twofa_setup("carol", {})
    panel.twofa_enable("carol", {"code": P.totp_code(setup["secret"])})
    code, obj, tok = panel.login({"username": "carol", "password": "carolpass99"})
    check("2fa: re-enabled login needs code again", obj.get("need_2fa") is True)
    code, obj = panel.admin_reset_2fa({"username": "carol"})
    check("2fa: admin reset clears 2FA + pending",
          code == 200 and panel.public_user("carol")["twofa_enabled"] is False
          and panel.login({"username": "carol", "password": "carolpass99"})[0] == 200
          and panel.admin_reset_2fa({"username": "ghost"})[0] == 404)
    check("2fa: login/dashboard/admin UI present",
          "twofaForm" in P.render_auth_page("login")
          and "/panel/api/login/2fa" in P.render_auth_page("login")
          and "Two-factor authentication" in P.render_dashboard()
          and "/panel/api/2fa/setup" in P.render_dashboard()
          and "reset-2fa" in gwweb.render_admin(status)
          and "Reset 2FA" in gwweb.render_admin(status))

    # ---- panel owner: env owner, unlimited, full user control ----
    check("owner: alice/carol are not owners under env pin",
          panel.public_user("alice")["is_owner"] is False
          and panel.is_owner("alice") is False)
    code, obj, otok = panel.register({"username": "siteowner", "password": "ownerpass99"})
    opub = panel.public_user("siteowner")
    check("owner: env-listed user registers as owner, unlimited plan",
          code == 201 and obj.get("is_owner") is True
          and opub["is_owner"] is True and opub["role"] == "owner"
          and opub["plan"] == "owner" and opub["plan_label"] == "Owner"
          and opub["plan_expires"] is None
          and opub["limits"]["servers"] == 9999
          and opub["limits"]["quota_mb"] == 512000
          and opub["payment_info"] == "", f"{code} {opub}")
    owner_bots = [panel.create_server("siteowner", {"name": f"obot{i}", "type": "bot",
                                                    "template": "bash"})[0]
                  for i in range(3)]
    check("owner: bypasses free-plan server limit",
          owner_bots == [201, 201, 201], str(owner_bots))
    check("owner: plan cannot be set on owner",
          panel.admin_set_plan({"username": "siteowner", "plan": "free"})[0] == 409)
    check("owner: cannot be suspended",
          panel.admin_suspend({"username": "siteowner", "suspended": True})[0] == 409
          and panel.login({"username": "siteowner", "password": "ownerpass99"})[0] == 200)
    check("owner: cannot be deleted",
          panel.admin_delete_user({"username": "siteowner", "confirm": True})[0] == 409
          and any(u["username"] == "siteowner" for u in panel.admin_users()["users"]))
    admin_list = {u["username"]: u for u in panel.admin_users()["users"]}
    check("owner: admin list shows owner + plan/2fa/servers/usage",
          admin_list["siteowner"]["is_owner"] is True
          and admin_list["siteowner"]["servers_used"] == 3
          and "twofa_enabled" in admin_list["alice"]
          and "usage_bytes" in admin_list["alice"]
          and admin_list["alice"]["is_owner"] is False)
    # owner controls a normal user: suspend, then delete with servers
    panel.register({"username": "victim", "password": "victimpass99"})
    code, obj = panel.create_server("victim", {"name": "vbot", "type": "bot",
                                               "template": "python"})
    vbot = obj["server"]
    panel.power("victim", vbot["id"], "start")
    check("owner: delete user requires confirm",
          panel.admin_delete_user({"username": "victim"})[0] == 400)
    code, obj = panel.admin_suspend({"username": "victim", "suspended": True})
    check("owner: suspends normal user (login blocked, bot stopped)",
          code == 200 and panel.login({"username": "victim",
                                        "password": "victimpass99"})[0] == 403
          and panel.public_server(vbot)["status"] == "stopped")
    panel.admin_suspend({"username": "victim", "suspended": False})
    panel.admin_set_plan({"username": "victim", "plan": "premium", "days": 30})
    panel.create_server("victim", {"name": "vvps", "type": "ssh-vps",
                                   "pubkey": _mkkey(b"\x07")})
    vws = panel.workspace(vbot)
    code, obj = panel.admin_delete_user({"username": "victim", "confirm": True})
    check("owner: deletes normal user + bot workspace, note states home kept",
          code == 200 and obj["servers_deleted"] == 2
          and {"delete": "victim"} in ssh_calls
          and "home data folder kept" in obj["note"]
          and not os.path.isdir(vws)
          and panel.login({"username": "victim", "password": "victimpass99"})[0] == 401
          and all(u["username"] != "victim" for u in panel.admin_users()["users"])
          and panel.admin_delete_user({"username": "victim", "confirm": True})[0] == 404,
          f"{code} {obj}")
    # admin HTTP auth: owner session / non-owner / token / CSRF header
    class _FakeServer:
        pass
    def _admin_auth_for(token=None, command="GET", extra=None):
        h = G.GatewayHandler.__new__(G.GatewayHandler)
        h.command = command
        h.headers = dict(extra or {})
        if token:
            h.headers["Cookie"] = f"gw_panel_session={token}"
        srv = _FakeServer()
        srv.runtime = type("RT", (), {"panel": panel})()
        h.server = srv
        return h._admin_auth()
    _saved_admin_tok = os.environ.get("GATEWAY_ADMIN_TOKEN")
    try:
        os.environ.pop("GATEWAY_ADMIN_TOKEN", None)
        check("owner auth: owner session admin GET without token",
              _admin_auth_for(otok) is None)
        check("owner auth: owner POST needs CSRF header",
              _admin_auth_for(otok, "POST") == 403
              and _admin_auth_for(otok, "POST", {"X-Panel-Request": "1"}) is None
              and _admin_auth_for(otok, "DELETE", {"X-Panel-Request": "1"}) is None)
        check("owner auth: non-owner session denied 403",
              _admin_auth_for(panel.login({"username": "alice",
                                           "password": "hunter2pass"})[2]) == 403)
        check("owner auth: no session + no token env -> 404 hidden",
              _admin_auth_for() == 404)
        os.environ["GATEWAY_ADMIN_TOKEN"] = "test-admin-token"
        check("owner auth: token still works, bad token denied",
              _admin_auth_for(extra={"X-Admin-Token": "test-admin-token"}) is None
              and _admin_auth_for(command="POST",
                                  extra={"X-Admin-Token": "test-admin-token"}) is None
              and _admin_auth_for(extra={"X-Admin-Token": "wrong"}) == 403)
    finally:
        if _saved_admin_tok is None:
            os.environ.pop("GATEWAY_ADMIN_TOKEN", None)
        else:
            os.environ["GATEWAY_ADMIN_TOKEN"] = _saved_admin_tok
    check("owner: dashboard/admin UI has Owner badge, admin link, delete user",
          "adminLink" in P.render_dashboard() and "Owner" in P.render_dashboard()
          and "deletePanelUser" in gwweb.render_admin(status)
          and "/admin/panel/users/delete" in gwweb.render_admin(status)
          and "X-Panel-Request" in gwweb.render_admin(status))
    # bootstrap: fresh panel, no env -> first user owner, second not;
    # env then wins (revokes bootstrap owner, promotes listed user)
    _saved_data_dir = os.environ["GATEWAY_DATA_DIR"]
    try:
        os.environ["GATEWAY_DATA_DIR"] = os.path.join(TMP, "ownerboot")
        os.environ.pop("PANEL_OWNER_USERNAMES", None)
        boot = P.Panel(ssh_upsert=_panel_upsert, ssh_delete=_panel_delete)
        code, obj, btok = boot.register({"username": "boss", "password": "bosspass999"})
        boot.register({"username": "minion", "password": "minionpass9"})
        check("owner bootstrap: first registered is owner, second is not",
              obj.get("is_owner") is True
              and boot.public_user("boss")["is_owner"] is True
              and boot.public_user("minion")["is_owner"] is False
              and boot.create_server("boss", {"name": "b1", "type": "bot",
                                              "template": "bash"})[0] == 201
              and boot.create_server("boss", {"name": "b2", "type": "bot",
                                              "template": "bash"})[0] == 201)
        os.environ["PANEL_OWNER_USERNAMES"] = "Minion"
        check("owner env wins: bootstrap revoked, listed user owner (case-insensitive)",
              boot.public_user("boss")["is_owner"] is False
              and boot.public_user("minion")["is_owner"] is True
              and boot.admin_suspend({"username": "boss", "suspended": True})[0] == 200
              and boot.admin_suspend({"username": "minion", "suspended": True})[0] == 409)
        os.environ.pop("PANEL_OWNER_USERNAMES", None)
        check("owner bootstrap restored when env unset",
              boot.public_user("boss")["is_owner"] is True)
        boot.shutdown()
    finally:
        os.environ["GATEWAY_DATA_DIR"] = _saved_data_dir
        os.environ["PANEL_OWNER_USERNAMES"] = "siteowner"
    panel.shutdown()

    # ---- easy Termius connect: env unification, funnel, tools ----
    _saved_ts = {k: os.environ.get(k) for k in
                 ("TS_AUTH_KEY", "TAILSCALE_AUTHKEY", "TAILSCALE_FUNNEL_PORT",
                  "TSNET_ENABLED", "TSNET_DIR")}
    try:
        os.environ.pop("TS_AUTH_KEY", None)
        os.environ["TAILSCALE_AUTHKEY"] = "legacy-key"
        check("tailscale: legacy env name accepted",
              C.tailscale_auth_key() == "legacy-key" and C.tailscale_configured()
              and G.tailscale_configured())
        os.environ["TS_AUTH_KEY"] = "new-key"
        check("tailscale: TS_AUTH_KEY wins over legacy",
              C.tailscale_auth_key() == "new-key")
        os.environ.pop("TS_AUTH_KEY"); os.environ.pop("TAILSCALE_AUTHKEY")
        check("tailscale: unconfigured without either env",
              not C.tailscale_configured() and not G.tailscale_configured())
        check("tailscale: funnel command is raw TCP 443 -> sshd",
              C.tailscale_funnel_args() == ["funnel", "--bg", "--yes",
                                            "--tcp=443", "tcp://127.0.0.1:22"],
              str(C.tailscale_funnel_args()))
        check("tailscale: serve command is tailnet TCP 2222 -> sshd",
              C.tailscale_serve_args() == ["serve", "--bg", "--yes",
                                           "--tcp=2222", "tcp://127.0.0.1:22"])
        check("tailscale: up args hostname + key",
              C.tailscale_up_args("k")[:2] == ["up", "--hostname=ssh-commandor"]
              and "--authkey=k" in C.tailscale_up_args("k"))
        os.environ["TAILSCALE_FUNNEL_PORT"] = "22"
        check("tailscale: funnel port restricted to 443/8443/10000",
              C.tailscale_funnel_port() == 443)
        os.environ["TAILSCALE_FUNNEL_PORT"] = "8443"
        check("tailscale: funnel port 8443 allowed",
              C.tailscale_funnel_port() == 8443)
        os.environ.pop("TAILSCALE_FUNNEL_PORT")
        os.environ.pop("TSNET_ENABLED", None)
        check("tsnet sidecar opt-in only", not C.tsnet_enabled())
        os.environ["TSNET_ENABLED"] = "1"
        check("tsnet sidecar opt-in works", C.tsnet_enabled())
        os.environ.pop("TSNET_ENABLED")
        # connect order: Termius 443, tailnet 2222, cloudflared last
        tsdir2 = os.path.join(TMP, "state", "tailscale")
        os.makedirs(tsdir2, exist_ok=True)
        with open(os.path.join(tsdir2, "fqdn.txt"), "w", encoding="utf-8") as f:
            f.write("ssh-commandor.tail6c5fad.ts.net\n")
        os.environ.pop("TSNET_DIR", None)
        # No public relay yet: Termius slot must NOT claim ts.net:443
        # works (it does not resolve publicly).
        C.clear_public_ssh()
        info = C.connect_info("admin")
        check("connect: no relay = honest starting, not ts.net:443",
              info["termius"]["host"] is None
              and info["termius"]["status"] == "starting"
              and "public endpoint starting" in info["termius"]["note"]
              and info["ssh"] == ""
              and info["tailscale"] == "ssh -p 2222 admin@ssh-commandor.tail6c5fad.ts.net"
              and "cloudflared" in info["cloudflared"], str(info))
        # Public Pinggy relay present: Termius host/port first.
        C.write_public_ssh("abc123.a.free.pinggy.link", 54321)
        info = C.connect_info("admin")
        check("connect: Termius relay host/port first",
              info["termius"]["host"] == "abc123.a.free.pinggy.link"
              and info["termius"]["port"] == 54321
              and info["termius"]["via"] == "public-tcp-relay"
              and info["termius"]["status"] == "ready"
              and "can change" in info["termius"]["note"]
              and info["ssh"] == "ssh -p 54321 admin@abc123.a.free.pinggy.link"
              and info["tailscale"] == "ssh -p 2222 admin@ssh-commandor.tail6c5fad.ts.net"
              and "cloudflared" in info["cloudflared"], str(info))
        motd = gwweb.render_motd(C.collect_status_offline(username="admin"),
                                 user="admin")
        check("motd: Termius relay before tailnet/cloudflared, tools listed",
              "Termius: Host abc123.a.free.pinggy.link" in motd
              and "Port 54321" in motd
              and motd.index("Port 54321") < motd.index("ssh -p 2222")
              < motd.index("Fallback:")
              and "can change" in motd
              and "neofetch" in motd and "pip install --user" in motd
              and "No apt/sudo" in motd, motd[-700:])
        C.clear_public_ssh()
        motd = gwweb.render_motd(C.collect_status_offline(username="admin"),
                                 user="admin")
        check("motd: starting state, no dead ts.net Termius host",
              "public endpoint starting" in motd
              and "Termius: Host ssh-commandor" not in motd, motd[-700:])
        dockerfile = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                       "Dockerfile"), encoding="utf-8").read()
        check("dockerfile: tailscale stage + binaries copied",
              "FROM tailscale/tailscale:latest AS tailscale" in dockerfile
              and "COPY --from=tailscale /usr/local/bin/tailscale" in dockerfile
              and "COPY --from=tailscale /usr/local/bin/tailscaled" in dockerfile)
        for tool in ("neofetch", "git", "curl", "wget", "nano", "vim-tiny",
                     "htop", "zip", "unzip", "python3-pip", "nodejs", "npm"):
            check(f"dockerfile: preinstalls {tool}",
                  ("        " + tool + " \\") in dockerfile)
        check("dockerfile: tsnet only when TSNET_ENABLED=1",
              r'\"$TSNET_ENABLED\" = 1' in dockerfile)
        shell_src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                      "gwshell.py"), encoding="utf-8").read()
        check("shell: ~/.local/bin first on PATH",
              '".local", "bin"' in shell_src and shell_src.count('env["PATH"]') == 2)
    finally:
        for k, v in _saved_ts.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v




    # ---- Pinggy public TCP relay: parser, state, args, masking, wiring ----
    _saved_pg = {k: os.environ.get(k) for k in ("PINGGY_ENABLED", "PINGGY_TOKEN")}
    try:
        os.environ.pop("PINGGY_ENABLED", None)
        os.environ.pop("PINGGY_TOKEN", None)
        check("pinggy: enabled by default, token empty",
              C.pinggy_enabled() and C.pinggy_token() == "")
        os.environ["PINGGY_ENABLED"] = "0"
        check("pinggy: PINGGY_ENABLED=0 disables", not C.pinggy_enabled())
        check("connect: disabled relay note is honest",
              "disabled" in C.connect_info("admin")["termius"]["note"])
        os.environ.pop("PINGGY_ENABLED")
        free_args = C.pinggy_args()
        check("pinggy: free args form",
              free_args[-2:] == ["-R0:127.0.0.1:22", "tcp@free.pinggy.io"]
              and free_args[:2] == ["-p", "443"]
              and "StrictHostKeyChecking=no" in free_args
              and "ServerAliveInterval=30" in free_args
              and "ExitOnForwardFailure=yes" in free_args, str(free_args))
        tok_args = C.pinggy_args("sekret-token")
        check("pinggy: token args form",
              tok_args[-1] == "sekret-token+tcp@pro.pinggy.io", str(tok_args))
        samples = [
            ("tcp://abc123.a.free.pinggy.link:54321",
             ("abc123.a.free.pinggy.link", 54321)),
            ("You are not authenticated. tcp://xyz-9.a.pinggy.link:12345 ready",
             ("xyz-9.a.pinggy.link", 12345)),
            ("\x1b[32mtcp://prohost.a.pro.pinggy.link:22022\x1b[0m",
             ("prohost.a.pro.pinggy.link", 22022)),
            ("forwarding to rnod123.a.free.pinggy.link:40001 now",
             ("rnod123.a.free.pinggy.link", 40001)),
        ]
        for text, want in samples:
            got = C.parse_pinggy_address(text)
            check(f"pinggy: parse {want[0]}:{want[1]}",
                  got == {"host": want[0], "port": want[1],
                          "provider": "pinggy"}, str(got))
        check("pinggy: parser rejects noise + relay's own endpoint",
              C.parse_pinggy_address("connecting to free.pinggy.io port 443") is None
              and C.parse_pinggy_address("tcp://free.pinggy.io:443") is None
              and C.parse_pinggy_address("") is None
              and C.parse_pinggy_address("no address here") is None)
        C.clear_public_ssh()
        check("pinggy: state cleared = no public address",
              C.public_ssh_address() == {})
        doc = C.write_public_ssh("abc123.a.free.pinggy.link", 54321)
        check("pinggy: state write/read roundtrip",
              C.public_ssh_address()["host"] == "abc123.a.free.pinggy.link"
              and C.public_ssh_address()["port"] == 54321
              and doc["provider"] == "pinggy" and bool(doc["updated_at"]))
        C.clear_public_ssh()
        check("pinggy: state clear removes endpoint",
              C.public_ssh_address() == {}
              and not os.path.exists(C.public_ssh_path()))
        import gateway as _G
        check("pinggy: token masked in logs",
              _G.mask_secret("ssh sekret-token+tcp@pro.pinggy.io x",
                             "sekret-token") == "ssh ***+tcp@pro.pinggy.io x")
        rt = _G.GatewayRuntime()
        check("pinggy: component registered in runtime/health",
              "pinggy" in rt.procs
              and rt.health["components"]["pinggy"]["provider"] == "pinggy"
              and rt.health["components"]["pinggy"]["enabled"] is True
              and rt.health["components"]["pinggy"]["address"] is None)
        lh = rt.live_health()
        check("pinggy: live_health reports relay honestly",
              lh["pinggy"] == {"alive": False, "enabled": True,
                               "address": None, "provider": "pinggy",
                               "error": None}, str(lh.get("pinggy")))
        st = rt.build_status()
        check("pinggy: status relay block present",
              st["relay"]["pinggy"]["provider"] == "pinggy"
              and st["relay"]["pinggy"]["alive"] is False
              and st["relay"]["connect"]["termius"]["status"] == "starting")
        dockerfile = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                       "Dockerfile"), encoding="utf-8").read()
        check("dockerfile: openssh-client for pinggy relay",
              "        openssh-client \\\n" in dockerfile)
        gw_src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "gateway.py"), encoding="utf-8").read()
        check("pinggy: supervisor + reader + backoff wired",
              'names.append("pinggy")' in gw_src
              and "_pinggy_reader" in gw_src
              and "parse_pinggy_address" in gw_src
              and "clear_public_ssh" in gw_src
              and "pinggy_failures" in gw_src)
    finally:
        C.clear_public_ssh()
        for k, v in _saved_pg.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    # ---- SSH password login: validation, hash store, upsert, panel, sshd ----
    check("ssh pw: weak/short/common/username rejected",
          C.validate_ssh_password("short") is not None
          and C.validate_ssh_password("alllowercase12") is not None
          and C.validate_ssh_password("Password1234") is not None
          and C.validate_ssh_password("pwuser", "pwuser") is not None
          and C.validate_ssh_password("Str0ng!Passw0rd") is None
          and C.validate_ssh_password("correct horse battery staple") is None)
    gen1, gen2 = C.generate_ssh_password(), C.generate_ssh_password()
    check("ssh pw: generated format + strong + unique",
          len(gen1) == 23 and gen1.count("-") == 3 and gen1 != gen2
          and C.validate_ssh_password(gen1) is None, gen1)
    pw_hash = C.hash_ssh_password("Str0ng!Passw0rd")
    check("ssh pw: sha512crypt hash, no plaintext",
          C.valid_password_hash(pw_hash) and pw_hash.startswith("$6$")
          and "Str0ng" not in pw_hash)
    try:
        import crypt as _crypt
        check("ssh pw: hash verifies via crypt",
              _crypt.crypt("Str0ng!Passw0rd", pw_hash) == pw_hash
              and _crypt.crypt("wrong-password", pw_hash) != pw_hash)
    except ImportError:
        pass
    C.write_password_hashes({"pwuser": pw_hash, "bad": "not-a-hash", "root": pw_hash})
    check("ssh pw: hash store 0600 + invalid filtered",
          C.read_password_hashes() == {"pwuser": pw_hash}
          and oct(os.stat(C.password_hashes_path()).st_mode)[-3:] == "600")
    C.write_password_hashes({})

    import gateway as G2
    cfg_path = G2.write_sshd_config({"pwuser": {"pubkeys": [], "quota_mb": 128,
                                               "password_login": True}})
    cfg = open(cfg_path).read()
    check("sshd: password only in Match Group, root no, limits",
          "PermitRootLogin no" in cfg and "MaxAuthTries 3" in cfg
          and "LoginGraceTime 30" in cfg and "MaxStartups 10:30:60" in cfg
          and "PerSourceMaxStartups 3" in cfg
          and "PermitEmptyPasswords no" in cfg
          and cfg.index("PasswordAuthentication no") < cfg.index("Match Group gwusers")
          < cfg.index("PasswordAuthentication yes")
          and "PubkeyAuthentication yes" in cfg, cfg)

    os.environ.pop("GATEWAY_USERS", None)
    rt2 = object.__new__(G2.GatewayRuntime)
    rt2.lock = _threading.RLock(); rt2.log = lambda msg: None
    rt2.request_repair = lambda *a: None; rt2.users = {}; rt2.usage = {}
    rt2.ssh_config_path = cfg_path
    _sync_calls = []
    _orig_sync, _orig_cfg = G2.sync_linux_users, G2.write_sshd_config
    G2.sync_linux_users = lambda users, runtime: _sync_calls.append(
        {k: dict(v) for k, v in users.items()})
    G2.write_sshd_config = lambda users: cfg_path
    try:
        code, obj = rt2.admin_user_upsert(
            {"name": "pwuser", "password": "Str0ng!Passw0rd", "quota_mb": 256})
        users_json = open(C.users_config_path()).read()
        stored_hash = C.read_password_hashes().get("pwuser", "")
        check("admin: password-only user created, hash only in 0600 store",
              code == 200 and obj["password_login"] is True
              and C.valid_password_hash(stored_hash)
              and stored_hash not in users_json and "Str0ng" not in users_json
              and '"password_login": true' in users_json
              and _sync_calls[-1]["pwuser"]["password_hash"] == stored_hash,
              f"{code} {obj}")
        listed = rt2.admin_list_users()
        check("admin: list shows bool, never hash/plaintext",
              any(u["name"] == "pwuser" and u["password_login"] for u in listed["users"])
              and stored_hash not in json.dumps(listed)
              and "Str0ng" not in json.dumps(listed))
        check("status: offline payload has no hash/plaintext",
              stored_hash not in json.dumps(C.collect_status_offline("pwuser"))
              and "Str0ng" not in json.dumps(C.collect_status_offline("pwuser")))
        check("admin: weak password + no-auth-method rejected",
              rt2.admin_user_upsert({"name": "weakpw", "password": "weak"})[0] == 400
              and rt2.admin_user_upsert({"name": "noauth", "quota_mb": 10})[0] == 400
              and rt2.admin_user_upsert({"name": "pwuser", "disable_password": True})[0] == 400)
        code, obj = rt2.admin_user_upsert({"name": "pwuser", "generate_password": True})
        check("admin: generated password shown once, hash rotated",
              code == 200 and C.validate_ssh_password(obj.get("generated_password", "")) is None
              and C.read_password_hashes()["pwuser"] != stored_hash
              and obj["generated_password"] not in open(C.users_config_path()).read()
              and obj["generated_password"] not in open(C.password_hashes_path()).read())
        code, obj = rt2.admin_user_upsert(
            {"name": "pwuser", "pubkeys": [key1], "disable_password": True})
        check("admin: disable password with key -> key-only, hash removed",
              code == 200 and obj["password_login"] is False
              and "pwuser" not in C.read_password_hashes()
              and C.merged_users_config()["pwuser"]["password_login"] is False)

        # panel: password-only VPS, change/generate/disable through real upsert
        panel2 = P.Panel(ssh_upsert=rt2.admin_user_upsert,
                         ssh_delete=rt2.admin_user_delete)
        panel2.register({"username": "pwcarol", "password": "hunter2pass"}, ip="5.6.7.8")
        check("panel: ssh-vps neither key nor password rejected",
              panel2.create_server("pwcarol", {"name": "v1", "type": "ssh-vps"})[0] == 400
              and panel2.create_server("pwcarol", {"name": "v1", "type": "ssh-vps",
                                                   "password": "weak"})[0] == 400)
        code, obj = panel2.create_server(
            "pwcarol", {"name": "v1", "type": "ssh-vps", "password": "Str0ng!Passw0rd"})
        pvps = obj.get("server", {})
        panel_json = open(P.panel_path()).read()
        check("panel: ssh-vps password-only created, secret not in panel.json",
              code == 201 and pvps.get("password_login") is True
              and pvps.get("has_pubkey") is False
              and pvps["connect"]["termius"]["auth"] == "SSH password or key"
              and "Str0ng" not in panel_json
              and C.read_password_hashes()["pwcarol"] not in panel_json
              and C.read_password_hashes()["pwcarol"] not in json.dumps(obj),
              f"{code} {obj}")
        code, obj = panel2.update_ssh_password("pwcarol", pvps["id"],
                                               {"generate_password": True})
        check("panel: generate SSH password shown once",
              code == 200 and C.validate_ssh_password(obj.get("generated_password", "")) is None
              and obj["generated_password"] not in open(P.panel_path()).read())
        check("panel: disable password without key refused",
              panel2.update_ssh_password("pwcarol", pvps["id"],
                                         {"disable_password": True})[0] == 400)
        check("panel: add key then disable password -> key-only",
              panel2.update_ssh_key("pwcarol", pvps["id"], {"pubkey": _mkkey(b"\x07")})[0] == 200
              and panel2.update_ssh_password("pwcarol", pvps["id"],
                                             {"disable_password": True})[0] == 200
              and "pwcarol" not in C.read_password_hashes())
        os.environ["GATEWAY_USERS"] = json.dumps(
            {"envboss": {"pubkeys": [_mkkey(b"\x08")], "quota_mb": 64}})
        check("admin: env user password-only set allowed, keys/quota still env",
              rt2.admin_user_upsert({"name": "envboss",
                                     "password": "Str0ng!Passw0rd"})[0] == 200
              and C.merged_users_config()["envboss"]["password_login"] is True
              and rt2.admin_user_upsert({"name": "envboss", "quota_mb": 10})[0] == 409
              and rt2.admin_user_upsert({"name": "envboss",
                                         "disable_password": True})[0] == 200)
        os.environ.pop("GATEWAY_USERS", None)
        dash2 = P.render_dashboard()
        check("panel: dashboard has SSH password controls",
              "Generate password" in dash2 and "Disable password login" in dash2
              and "cGenPw" in dash2 and "ssh-password" in dash2)
        admin_html = gwweb.render_admin(status)
        check("admin: page has SSH password controls",
              "fGenPw" in admin_html and "Disable password login" in admin_html
              and "password_login" in admin_html)
    finally:
        G2.sync_linux_users, G2.write_sshd_config = _orig_sync, _orig_cfg

    # ---- dedicated VPS provisioning (fake Render API, no real calls) ----
    import gwrender as R
    check("vps: catalog defaults + sell prices",
          R.catalog()["starter"]["price_usd"] == 10
          and R.catalog()["standard"]["ram_mb"] == 2048
          and R.catalog()["pro_plus"]["price_usd"] == 190
          and "render_cost_usd" not in R.public_catalog()["starter"])
    os.environ["VPS_CATALOG_JSON"] = json.dumps(
        {"starter": {"price_usd": 8}, "bogus": {"price_usd": 1},
         "pro": {"price_usd": "x"}})
    check("vps: catalog env price override, junk ignored",
          R.catalog()["starter"]["price_usd"] == 8
          and R.catalog()["pro"]["price_usd"] == 95
          and "bogus" not in R.catalog())
    os.environ.pop("VPS_CATALOG_JSON", None)
    check("vps: auto-provision default on, env off works",
          R.auto_provision() is True)
    os.environ["VPS_AUTO_PROVISION"] = "0"
    check("vps: VPS_AUTO_PROVISION=0", R.auto_provision() is False)
    os.environ.pop("VPS_AUTO_PROVISION", None)

    # child seed: hash env materializes once, file wins after change/disable
    seed_hash = C.hash_ssh_password("SeedPassw0rd!9")
    os.environ["GATEWAY_PASSWORD_HASHES_JSON"] = json.dumps(
        {"seeduser": seed_hash, "bad": "plaintext", "root": seed_hash})
    check("vps: env hash seed parsed, junk rejected",
          C.env_password_hashes() == {"seeduser": seed_hash})
    _hash_file = C.password_hashes_path()
    _saved_hashes = open(_hash_file).read() if os.path.isfile(_hash_file) else None
    os.remove(_hash_file)
    check("vps: seed materializes into hash store on first boot",
          C.read_password_hashes().get("seeduser") == seed_hash
          and os.path.isfile(_hash_file))
    C.write_password_hashes({})
    check("vps: disabled password not resurrected by seed",
          "seeduser" not in C.read_password_hashes())
    os.environ.pop("GATEWAY_PASSWORD_HASHES_JSON", None)
    if _saved_hashes is not None:
        with open(_hash_file, "w") as _fh:
            _fh.write(_saved_hashes)

    # registration off (child instance)
    os.environ["PANEL_REGISTRATION"] = "off"
    reg_panel = P.Panel()
    check("vps: registration off -> 403 + UI hidden",
          reg_panel.register({"username": "newkid", "password": "password99"})[0] == 403
          and "Registration disabled" in P.render_auth_page("register")
          and "authForm" not in P.render_auth_page("register")
          and "Registration disabled" in P.render_landing_section())
    os.environ.pop("PANEL_REGISTRATION", None)
    check("vps: registration back on", P.registration_enabled() is True)

    class _FakeRender:
        """Records calls; answers like the Render API. No network."""
        def __init__(self, fail_create=False):
            self.calls = []
            self.fail_create = fail_create
        def __call__(self, method, url, headers, body, timeout):
            payload = json.loads(body) if body else None
            self.calls.append({"method": method, "url": url,
                               "headers": headers, "payload": payload})
            if url.endswith("/api/status"):  # child instance status
                return 200, json.dumps({"relay": {"public_ssh": {
                    "host": "abc123.a.free.pinggy.link", "port": 45678,
                    "provider": "pinggy"}}}).encode()
            if method == "POST" and url.endswith("/v1/services"):
                if self.fail_create:
                    return 402, b'{"message":"payment required rnd_secretkey123"}'
                return 201, json.dumps({
                    "id": "srv-test123",
                    "serviceDetails": {"url": "https://vps-buyer1-abc.onrender.com"}}).encode()
            if method == "GET" and "/deploys" in url:
                return 200, json.dumps([{"deploy": {"status": "live"}}]).encode()
            if method == "GET" and "/v1/services/" in url:
                return 200, json.dumps({"id": "srv-test123", "suspended": "not_suspended",
                    "serviceDetails": {"url": "https://vps-buyer1-abc.onrender.com"}}).encode()
            return 200, b"{}"

    fake = _FakeRender()
    os.environ["RENDER_API_KEY"] = "rnd_testkey_never_log_me"
    os.environ["RENDER_OWNER_ID"] = "tea-testowner"
    os.environ.pop("VPS_AUTO_PROVISION", None)
    vps_panel = P.Panel(render_client=R.RenderClient(transport=fake),
                        child_transport=fake)
    vps_panel.register({"username": "buyer1", "password": "buyerpass99"})
    code, obj = vps_panel.buy_vps("buyer1", {
        "plan": "starter", "disk_gb": 10, "password": "Str0ng!Passw0rd"})
    order = obj.get("order", {})
    create_calls = [c for c in fake.calls if c["method"] == "POST"
                    and c["url"].endswith("/v1/services")]
    payload = create_calls[0]["payload"] if create_calls else {}
    env_map = {e["key"]: e["value"] for e in payload.get("envVars", [])}
    check("vps: buy auto-provisions dedicated Render service",
          code == 201 and order.get("status") == "provisioning"
          and order.get("render_service_id") == "srv-test123"
          and order.get("price_usd") == 10 and order.get("disk_gb") == 10,
          f"{code} {obj}")
    check("vps: payload specs (plan/disk/region/health/repo/branch)",
          payload.get("type") == "web_service"
          and payload.get("ownerId") == "tea-testowner"
          and payload.get("repo") == "https://github.com/Masrofii/renderhost"
          and payload.get("branch") == "ssh-gateway"
          and payload["serviceDetails"]["plan"] == "starter"
          and payload["serviceDetails"]["runtime"] == "docker"
          and payload["serviceDetails"]["region"] == "frankfurt"
          and payload["serviceDetails"]["healthCheckPath"] == "/health"
          and payload["serviceDetails"]["disk"] == {
              "name": "data", "mountPath": "/data", "sizeGB": 10},
          json.dumps(payload)[:400])
    gw_users = json.loads(env_map.get("GATEWAY_USERS", "{}"))
    seed = json.loads(env_map.get("GATEWAY_PASSWORD_HASHES_JSON", "{}"))
    check("vps: child env = customer only, hash only, locked down",
          list(gw_users) == ["buyer1"]
          and gw_users["buyer1"]["quota_mb"] == 10240
          and gw_users["buyer1"]["password_login"] is True
          and C.valid_password_hash(seed.get("buyer1", ""))
          and "Str0ng" not in json.dumps(payload)
          and env_map.get("PANEL_REGISTRATION") == "off"
          and env_map.get("PINGGY_ENABLED") == "1"
          and env_map.get("VPS_SINGLE_USER") == "buyer1"
          and "siteowner" in env_map.get("PANEL_OWNER_USERNAMES", ""))
    check("vps: no API key / tunnel token passed to child",
          "RENDER_API_KEY" not in env_map and "TUNNEL_TOKEN" not in env_map
          and "rnd_testkey_never_log_me" not in json.dumps(payload)
          and "rnd_testkey_never_log_me" not in json.dumps(obj)
          and "password_hash" not in json.dumps(obj)
          and seed["buyer1"] not in json.dumps(obj))
    check("vps: second buy blocked for customer (max 1)",
          vps_panel.buy_vps("buyer1", {"plan": "pro", "disk_gb": 5,
                                       "generate_password": True})[0] == 409)
    check("vps: invalid plan/disk/auth rejected",
          vps_panel.buy_vps("buyer1", {"plan": "titan", "disk_gb": 5,
                                       "generate_password": True})[0] == 400
          and vps_panel.buy_vps("buyer1", {"plan": "pro", "disk_gb": 7,
                                           "generate_password": True})[0] == 400
          and vps_panel.buy_vps("buyer1", {"plan": "pro", "disk_gb": 5})[0] == 400)
    code, obj = vps_panel.refresh_vps_order("buyer1", order["id"])
    check("vps: refresh -> live with child Termius endpoint",
          code == 200 and obj["order"]["status"] == "live"
          and obj["order"]["termius"]["host"] == "abc123.a.free.pinggy.link"
          and obj["order"]["termius"]["port"] == 45678
          and obj["order"]["termius"]["username"] == "buyer1"
          and obj["order"]["termius"]["provider"] == "pinggy"
          and "RAILWAY_API_TOKEN" in obj["order"]["relay_note"], f"{obj}")
    check("vps: Render suspended string parsing",
          R.service_is_suspended({"suspended": "not_suspended"}) is False
          and R.service_is_suspended({"suspended": "suspended"}) is True
          and R.service_is_suspended({"suspended": True}) is True
          and R.service_is_suspended({"suspended": False}) is False)
    # ---- Railway auto relay per VPS (fake GraphQL, no network) ----
    import gwrailway as RW
    class _FakeRailway:
        def __init__(self, fail=False):
            self.calls=[]; self.fail=fail; self.services=[]
        def __call__(self, method, url, headers, body, timeout):
            doc=json.loads(body); q=doc["query"]; v=doc.get("variables") or {}
            self.calls.append({"q":q,"v":v,"auth":headers.get("Authorization")})
            if self.fail:
                return 200, json.dumps({"errors":[{"message":"boom rw_secret_token"}]}).encode()
            if "project(id" in q:
                return 200, json.dumps({"data":{"project":{"id":"proj1","name":"SSH Relay Tunnel",
                    "environments":{"edges":[{"node":{"id":"env1","name":"production"}}]},
                    "services":{"edges":[{"node":x} for x in self.services]}}}}).encode()
            if "serviceCreate" in q:
                svc={"id":"rwsvc1","name":v["input"]["name"]}; self.services.append(svc)
                return 200, json.dumps({"data":{"serviceCreate":svc}}).encode()
            if "tcpProxies" in q:
                return 200, json.dumps({"data":{"tcpProxies":[]}}).encode()
            if "tcpProxyCreate" in q:
                return 200, json.dumps({"data":{"tcpProxyCreate":{"id":"px1","domain":"relay1.proxy.rlwy.net","proxyPort":19001,"applicationPort":7000}}}).encode()
            return 200, json.dumps({"data":{}}).encode()
    os.environ["RAILWAY_API_TOKEN"]="rw_secret_token"
    os.environ["RAILWAY_PROJECT_ID"]="proj1"
    fake_rw=_FakeRailway()
    rw_panel=P.Panel(render_client=R.RenderClient(transport=fake), child_transport=fake,
                     railway_client=RW.RailwayClient(transport=fake_rw))
    rw_panel.register({"username":"buyer9","password":"buyerpass99"})
    code,obj=rw_panel.buy_vps("buyer9",{"plan":"starter","disk_gb":5,"password":"Str0ng!Passw0rd"})
    check("railway: buy auto-creates fixed relay + child env, token hidden",
          code==201 and obj["order"]["termius"]["provider"]=="railway"
          and obj["order"]["termius"]["host"]=="relay1.proxy.rlwy.net"
          and obj["order"]["termius"]["port"]==19001
          and "rw_secret_token" not in json.dumps(obj)
          and "relay_token" not in json.dumps(obj)
          and any("RELAY_ADDR" in c["url"] for c in fake.calls)
          and any("RELAY_TOKEN" in c["url"] for c in fake.calls), f"{code} {obj}")
    code,obj=rw_panel.refresh_vps_order("buyer9",obj["order"]["id"])
    check("railway: refresh keeps fixed address over pinggy, idempotent",
          obj["order"]["termius"]["provider"]=="railway"
          and len([c for c in fake_rw.calls if "serviceCreate" in c["q"]])==1)
    fail_rw=P.Panel(render_client=R.RenderClient(transport=fake), child_transport=fake,
                    railway_client=RW.RailwayClient(transport=_FakeRailway(fail=True)))
    fail_rw.register({"username":"buyer10","password":"buyerpass99"})
    code,obj=fail_rw.buy_vps("buyer10",{"plan":"starter","disk_gb":5,"password":"Str0ng!Passw0rd"})
    check("railway: failure keeps order + pinggy fallback note, token sanitized",
          code==201 and "Refresh" in obj["order"]["relay_note"]
          and "rw_secret_token" not in json.dumps(obj), f"{code} {obj}")
    os.environ.pop("RAILWAY_API_TOKEN",None); os.environ.pop("RAILWAY_PROJECT_ID",None)
    # Project-token fallback: Bearer 403 with body, then Project-Access-Token OK
    class _ProjTok:
        def __init__(self): self.seen=[]
        def __call__(self, method, url, headers, body, timeout):
            self.seen.append(dict(headers))
            if "Project-Access-Token" not in headers:
                return 403, json.dumps({"errors":[{"message":"Not Authorized","extensions":{"code":"FORBIDDEN"}}]}).encode()
            return 200, json.dumps({"data":{"project":{"id":"proj1"}}}).encode()
    pt=_ProjTok()
    os.environ["RAILWAY_API_TOKEN"]="rw_secret_token"; os.environ["RAILWAY_PROJECT_ID"]="proj1"
    data=RW.RailwayClient(transport=pt).gql("query{project{id}}")
    check("railway: project token fallback header + remembered",
          data["project"]["id"]=="proj1" and "Authorization" in pt.seen[0]
          and pt.seen[1].get("Project-Access-Token")=="rw_secret_token")
    def _always403(method,url,headers,body,timeout):
        return 403, b'{"errors":[{"message":"bad token scope xyz"}]}'
    try:
        RW.RailwayClient(transport=_always403).gql("query{project{id}}")
        err403=""
    except RW.RailwayError as e:
        err403=str(e)
    check("railway: 403 surfaces GraphQL message + hint, token hidden",
          "bad token scope xyz" in err403
          and "RAILWAY_PROJECT_ID" in err403 and "rw_secret_token" not in err403, err403)
    os.environ["RAILWAY_TOKEN_TYPE"]="project"
    pt2=_ProjTok(); RW.RailwayClient(transport=pt2).gql("query{project{id}}")
    check("railway: RAILWAY_TOKEN_TYPE=project skips Bearer",
          len(pt2.seen)==1 and "Project-Access-Token" in pt2.seen[0])
    check("railway: non-urllib User-Agent (Cloudflare 1010 guard)",
          pt2.seen[0].get("User-Agent","").startswith("commandor-gateway/"))
    os.environ.pop("RAILWAY_TOKEN_TYPE",None)
    # Deleted Render service order -> deleted clean, no error spam
    class _Gone:
        def __call__(self, method, url, headers, body, timeout):
            if "/v1/services/" in url and method=="GET":
                return 404, json.dumps({"message":"not found: service: srv-gone"}).encode()
            return fake(method,url,headers,body,timeout)
    gone_panel=P.Panel(render_client=R.RenderClient(transport=_Gone()), child_transport=fake)
    gone_panel.register({"username":"buyer11","password":"buyerpass99"})
    code,obj=gone_panel.buy_vps("buyer11",{"plan":"starter","disk_gb":5,"password":"Str0ng!Passw0rd"})
    # buy provisioned via fake create; now refresh hits 404 on get_service
    code,obj=gone_panel.refresh_vps_order("buyer11",obj["order"]["id"])
    check("vps: deleted Render service order marked deleted clean",
          obj["order"]["status"]=="deleted" and not obj["order"]["error"], f"{obj}")
    os.environ.pop("RAILWAY_API_TOKEN",None); os.environ.pop("RAILWAY_PROJECT_ID",None)
    check("railway: unconfigured setup note names env vars",
          RW.configured() is False and "RAILWAY_PROJECT_ID" in RW.SETUP_NOTE)
    check("vps: other customer cannot refresh order",
          vps_panel.refresh_vps_order("alice", order["id"])[0] == 404)
    admin_orders = vps_panel.admin_vps_orders()
    check("vps: admin view shows Render cost + auto warning, customer doesn't",
          admin_orders["orders"][0]["render_cost_usd"] == 7
          and "Auto-provision is ON" in admin_orders["warning"]
          and "render_cost_usd" not in order)
    code, obj = vps_panel.admin_vps_action(order["id"], "suspend", {})
    check("vps: admin suspend calls Render + status",
          code == 200 and obj["order"]["status"] == "suspended"
          and any(c["url"].endswith("/suspend") for c in fake.calls))
    code, obj = vps_panel.admin_vps_action(order["id"], "resume", {})
    check("vps: admin resume calls Render",
          code == 200 and any(c["url"].endswith("/resume") for c in fake.calls))
    check("vps: delete needs confirm",
          vps_panel.admin_vps_action(order["id"], "delete", {})[0] == 400)
    code, obj = vps_panel.admin_vps_action(order["id"], "delete",
                                           {"confirm": True})
    check("vps: admin delete calls Render DELETE + status deleted",
          code == 200 and obj["order"]["status"] == "deleted"
          and any(c["method"] == "DELETE" for c in fake.calls))

    # pending_payment when auto off, then owner approve provisions
    os.environ["VPS_AUTO_PROVISION"] = "0"
    vps_panel.register({"username": "buyer2", "password": "buyerpass99"})
    n_create = len([c for c in fake.calls if c["method"] == "POST"
                    and c["url"].endswith("/v1/services")])
    code, obj = vps_panel.buy_vps("buyer2", {
        "plan": "standard", "disk_gb": 5, "generate_password": True})
    check("vps: auto off -> pending_payment, no Render call, pw shown once",
          code == 201 and obj["order"]["status"] == "pending_payment"
          and C.validate_ssh_password(obj.get("generated_password", "")) is None
          and obj["generated_password"] not in open(P.panel_path()).read()
          and len([c for c in fake.calls if c["method"] == "POST"
                   and c["url"].endswith("/v1/services")]) == n_create)
    code, obj = vps_panel.admin_vps_action(obj["order"]["id"], "approve", {})
    check("vps: owner approve provisions pending order",
          code == 201 and obj["order"]["status"] == "provisioning")
    os.environ.pop("VPS_AUTO_PROVISION", None)

    # awaiting_setup when Render env missing (no fake success)
    os.environ.pop("RENDER_API_KEY", None)
    os.environ.pop("RENDER_OWNER_ID", None)
    vps_panel.register({"username": "buyer3", "password": "buyerpass99"})
    code, obj = vps_panel.buy_vps("buyer3", {
        "plan": "starter", "disk_gb": 5, "generate_password": True})
    check("vps: missing Render setup -> awaiting_setup, honest error",
          code == 503 and obj["order"]["status"] == "awaiting_setup"
          and "RENDER_API_KEY" in obj["error"])

    # Render failure -> failed status, key sanitized out of error
    os.environ["RENDER_API_KEY"] = "rnd_testkey_never_log_me"
    os.environ["RENDER_OWNER_ID"] = "tea-testowner"
    fail_panel = P.Panel(
        render_client=R.RenderClient(transport=_FakeRender(fail_create=True)))
    fail_panel.register({"username": "buyer4", "password": "buyerpass99"})
    code, obj = fail_panel.buy_vps("buyer4", {
        "plan": "pro", "disk_gb": 25, "password": "Str0ng!Passw0rd"})
    check("vps: Render failure -> failed, error sanitized",
          code == 502 and obj["order"]["status"] == "failed"
          and "rnd_secretkey123" not in json.dumps(obj)
          and "rnd_testkey_never_log_me" not in json.dumps(obj), f"{obj}")
    os.environ.pop("RENDER_API_KEY", None)
    os.environ.pop("RENDER_OWNER_ID", None)

    dash3 = P.render_dashboard()
    check("vps: dashboard has Buy VPS + My dedicated VPS UI",
          "Buy dedicated VPS" in dash3 and "My dedicated VPS" in dash3
          and "vpsCards" in dash3 and "/panel/api/vps/buy" in dash3
          and "Termius easy connect" in dash3)
    admin_html3 = gwweb.render_admin(status)
    check("vps: admin UI has orders, cost warning, approve/suspend/delete",
          "Dedicated VPS orders" in admin_html3 and "vpsWarn" in admin_html3
          and "/admin/panel/vps/" in admin_html3
          and "Approve / provision" in admin_html3
          and "Render cost" in admin_html3)
    check("vps: landing shows dedicated specs, no Render cost",
          "Dedicated VPS — choose your specs" in P.render_landing_section()
          and "Pro Plus VPS" in P.render_landing_section())

    # ---- owner creates users + assigns plans / dedicated VPS ----
    code, obj = vps_panel.admin_create_user(
        {"username": "cust1", "plan": "premium", "days": 30,
         "generate_password": True}, actor="siteowner")
    gen_pw = obj.get("generated_password", "")
    cust1 = obj.get("user", {})
    check("owner create: user + premium plan + generated pw shown once",
          code == 201 and cust1.get("plan") == "premium"
          and cust1.get("limits", {}).get("servers") == 5
          and cust1.get("created_by") == "siteowner"
          and cust1.get("twofa_enabled") is False
          and cust1.get("plan_expires", 0) > time.time() + 29 * 86400
          and len(gen_pw) >= 12
          and gen_pw not in open(P.panel_path()).read(), f"{code} {obj}")
    check("owner create: created user can log in with generated pw",
          vps_panel.login({"username": "cust1", "password": gen_pw})[0] == 200)
    check("owner create: plan limits enforced for created user",
          vps_panel.create_server("cust1", {"name": "c1bot", "type": "bot",
                                            "template": "bash"})[0] == 201
          and vps_panel.create_server("cust1", {"name": "c1bot2", "type": "bot",
                                                "template": "bash"})[0] == 201)
    check("owner create: duplicate/reserved/short-pw/unknown-plan rejected",
          vps_panel.admin_create_user({"username": "cust1"},
                                      actor="siteowner")[0] == 409
          and vps_panel.admin_create_user({"username": "root"},
                                          actor="siteowner")[0] == 400
          and vps_panel.admin_create_user(
              {"username": "custx", "password": "short"},
              actor="siteowner")[0] == 400
          and vps_panel.admin_create_user(
              {"username": "custx", "plan": "titan"},
              actor="siteowner")[0] == 400)
    code, obj = vps_panel.admin_create_user(
        {"username": "cust2", "password": "cust2pass99", "plan": "free"},
        actor="siteowner")
    check("owner create: set password + free plan, login works",
          code == 201 and "generated_password" not in obj
          and obj["user"]["plan"] == "free"
          and obj["user"]["limits"]["servers"] == 1
          and vps_panel.login({"username": "cust2",
                               "password": "cust2pass99"})[0] == 200)
    code, obj = vps_panel.admin_create_user(
        {"username": "cust3", "plan": "plus", "days": 7}, via_token=True)
    check("owner create: admin token can create normal user (default generate)",
          code == 201 and obj["user"]["plan"] == "plus"
          and obj["user"]["created_by"] == "admin-token"
          and bool(obj.get("generated_password")))
    check("owner create: token cannot create owner, confirm required, env wins",
          vps_panel.admin_create_user(
              {"username": "boss2", "plan": "owner", "confirm": True},
              via_token=True)[0] == 403
          and vps_panel.admin_create_user(
              {"username": "boss2", "plan": "owner"},
              actor="siteowner")[0] == 400
          and vps_panel.admin_create_user(
              {"username": "boss2", "plan": "owner", "confirm": True},
              actor="siteowner")[0] == 409)  # PANEL_OWNER_USERNAMES=siteowner
    os.environ.pop("PANEL_OWNER_USERNAMES", None)
    try:
        code, obj = vps_panel.admin_create_user(
            {"username": "boss2", "plan": "owner", "confirm": True},
            actor="siteowner")
        check("owner create: owner session creates another owner (no env pin)",
              code == 201 and obj["user"]["is_owner"] is True
              and obj["user"]["limits"]["servers"] == 9999
              and vps_panel.login(
                  {"username": "boss2",
                   "password": obj["generated_password"]})[0] == 200,
              f"{code} {obj}")
    finally:
        os.environ["PANEL_OWNER_USERNAMES"] = "siteowner"
    # non-owner session cannot reach admin create/assign routes (403)
    _alice_tok = panel.login({"username": "alice",
                              "password": "hunter2pass"})[2]
    check("owner create: non-owner session denied admin auth 403",
          _admin_auth_for(_alice_tok, "POST", {"X-Panel-Request": "1"}) == 403
          and _admin_auth_for(otok, "POST", {"X-Panel-Request": "1"}) is None)
    # owner assigns dedicated VPS: bypasses 1-per-customer guard, comp price
    os.environ["RENDER_API_KEY"] = "rnd_testkey_never_log_me"
    os.environ["RENDER_OWNER_ID"] = "tea-testowner"
    n_create = len([c for c in fake.calls if c["method"] == "POST"
                    and c["url"].endswith("/v1/services")])
    code, obj = vps_panel.admin_assign_vps(
        {"username": "buyer2", "plan": "pro", "disk_gb": 10,
         "generate_password": True}, actor="siteowner")
    aorder = obj.get("order", {})
    check("owner assign VPS: order for target user, guard bypassed, comp",
          code == 201 and aorder.get("user") == "buyer2"
          and aorder.get("status") == "provisioning"
          and aorder.get("price_usd") == 0
          and aorder.get("assigned_by") == "siteowner"
          and "comp" in (aorder.get("note") or "")
          and aorder.get("render_cost_usd") == 85
          and bool(obj.get("generated_password"))
          and obj["generated_password"] not in open(P.panel_path()).read()
          and len([c for c in fake.calls if c["method"] == "POST"
                   and c["url"].endswith("/v1/services")]) == n_create + 1,
          f"{code} {obj}")
    code, obj = vps_panel.admin_assign_vps(
        {"username": "buyer2", "plan": "starter", "disk_gb": 5,
         "generate_password": True, "comp": False, "note": "paid cash"},
        actor="siteowner")
    check("owner assign VPS: second assign ok, catalog price when not comp",
          code == 201 and obj["order"]["price_usd"] == 10
          and obj["order"]["note"] == "paid cash")
    check("owner assign VPS: unknown user auto-created, bad spec rejected",
          vps_panel.admin_assign_vps(
              {"username": "ghost", "plan": "pro", "disk_gb": 5,
               "generate_password": True}, actor="siteowner")[0] in (201, 502)
          and vps_panel.admin_assign_vps(
              {"username": "buyer2", "plan": "titan", "disk_gb": 5,
               "generate_password": True}, actor="siteowner")[0] == 400)
    os.environ.pop("RENDER_API_KEY", None)
    os.environ.pop("RENDER_OWNER_ID", None)
    code, obj = vps_panel.admin_assign_vps(
        {"username": "cust1", "plan": "starter", "disk_gb": 5,
         "generate_password": True}, actor="siteowner")
    check("owner assign VPS: no Render setup -> awaiting_setup, pw still shown",
          code == 503 and obj["order"]["status"] == "awaiting_setup"
          and bool(obj.get("generated_password")))
    admin_html4 = gwweb.render_admin(status)
    check("owner create/assign: admin UI cards, endpoints, copy/download, Apply plan",
          "Create panel user (owner)" in admin_html4
          and "Create user + assign plan" in admin_html4
          and "/admin/panel/users/create" in admin_html4
          and "Assign dedicated VPS to a user (owner)" in admin_html4
          and "/admin/panel/vps/assign" in admin_html4
          and "Assign plan:" in admin_html4 and "Apply plan" in admin_html4
          and "Download .txt" in admin_html4
          and "showGeneratedPw" in admin_html4
          and "panelUserList" in admin_html4)


    # ---- VPS STUDIO + monitor + beast neofetch ----
    import subprocess as _sp
    import gwmonitor as MON
    snap = MON.monitor_snapshot()
    check("monitor: snapshot shape system/cpu/memory/disk/network/processes",
          snap["ok"] and snap["system"]["os"] and snap["cpu"]["cores"] >= 1
          and snap["memory"]["total_bytes"] > 0
          and snap["disk"]["total_bytes"] > 0
          and "down_kbps" in snap["network"]
          and isinstance(snap["processes"], list))
    snap2 = MON.monitor_snapshot()
    check("monitor: second snapshot cpu/network deltas sane",
          0 <= snap2["cpu"]["percent"] <= 100
          and snap2["network"]["down_kbps"] >= 0)
    check("monitor: cmdline masking secrets",
          "hunter2" not in MON.mask_cmdline("app --password hunter2 --token=abc123")
          and "rnd_secretvalue" not in MON.mask_cmdline("x rnd_secretvalue123")
          and "***" in MON.mask_cmdline("app API_KEY=zzz"))
    check("monitor: proc stat parse with spaces in comm",
          MON.parse_proc_stat("123 (my proc) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22")["pid"] == 123)
    check("monitor kill: pid1/self refused, unknown 404-ish",
          MON.kill_allowed(1, "siteowner", True)[0] is False
          and MON.kill_allowed(os.getpid(), "siteowner", True)[0] is False
          and vps_panel.kill_process("siteowner", {"pid": 1})[0] == 403
          and vps_panel.kill_process("siteowner", {"pid": 99999999})[0] == 404
          and vps_panel.kill_process("siteowner", {})[0] == 400)
    check("monitor kill: non-owner cannot kill others, owner gate passes own sleep",
          MON.kill_allowed(os.getppid(), "cust1", False)[0] is False)
    _sleep = _sp.Popen(["sleep", "30"])
    try:
        _code, _obj = vps_panel.kill_process("siteowner", {"pid": _sleep.pid})
        _sleep.wait(timeout=5)
        check("monitor kill: owner ends a real process",
              _code == 200 and _sleep.returncode is not None, f"{_code} {_obj}")
    finally:
        if _sleep.poll() is None:
            _sleep.kill()
    _msnap = vps_panel.monitor("siteowner")
    check("monitor: panel monitor includes user + connect",
          _msnap["user"]["username"] == "siteowner" and "connect" in _msnap)
    studio = P.render_dashboard()
    check("studio: shell brand/nav/views/topbar/disconnect",
          all(x in studio for x in (
              "COMMANDOR", "VPS STUDIO", "nav-terminal", "nav-files",
              "nav-hosting", "nav-monitor", "view-terminal", "view-files",
              "view-hosting", "view-monitor", "Disconnect", "Online",
              "File Explorer", "Monitor", "Processes", "End process",
              "graphCpu", "graphMem", "graphNet", "procBody",
              "/panel/api/monitor", "/panel/api/monitor/kill")))
    check("studio: existing functionality kept in views",
          all(x in studio for x in (
              "Buy dedicated VPS", "My dedicated VPS", "Create server",
              "My servers", "Two-factor authentication",
              "Download recovery codes", "termConnect", "consoleCard",
              "filesCard", "adminLink")))
    _neo = _sp.run(["python3", "gw-neofetch"], capture_output=True, text=True,
                   timeout=10, cwd=os.path.dirname(os.path.abspath(__file__)))
    check("gw-neofetch: beast prints RAM/CPU/disk instantly",
          _neo.returncode == 0 and "Memory:" in _neo.stdout
          and "CPU:" in _neo.stdout and "Disk" in _neo.stdout
          and "COMMANDOR VPS STUDIO" in _neo.stdout, _neo.stdout[:300])
    _df = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "Dockerfile")).read()
    check("dockerfile: gwmonitor + gw-neofetch installed",
          "gwmonitor.py" in _df and "COPY gw-neofetch /usr/local/bin/gw-neofetch" in _df
          and "chmod 755 /usr/local/bin/gw-neofetch" in _df)
    _gw = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "gateway.py")).read()
    check("gateway: monitor routes + neofetch alias beast",
          "/panel/api/monitor" in _gw and "/panel/api/monitor/kill" in _gw
          and "alias neofetch='gw-neofetch'" in _gw)

    # ---- unified Studio UI across all pages ----
    import gwui as UI
    _pages = {
        "landing": gwweb.render_html(status),
        "login": P.render_auth_page("login"),
        "register": P.render_auth_page("register"),
        "panel": P.render_dashboard(),
        "admin": gwweb.render_admin(status),
    }
    check("unified: one shared design system object",
          gwweb.CSS is UI.CSS and P.PANEL_CSS is UI.CSS
          and "--accent:#f6821f" in UI.CSS and "--bg:#0b0d10" in UI.CSS)
    check("unified: every page Studio brand + favicon + tokens",
          all("COMMANDOR" in h and "VPS STUDIO" in h
              and "data:image/svg+xml" in h and "--accent:#f6821f" in h
              for h in _pages.values()))
    check("unified: landing nav anchors + session-aware + footer",
          all(x in _pages["landing"] for x in (
              'href="/#plans"', 'href="/#dedicated"', 'href="/#status"',
              'href="/#connect"', 'id="plans"', 'id="dedicated"',
              'id="status"', 'id="connect"', 'id="signup"',
              'id="sessionNav"', "/panel/api/me", "data-online-pill",
              'href="/login"', 'href="/register"', 'href="/panel"',
              'href="/admin"')))
    check("unified: landing live status + catalog single source",
          "isolated account(s)" in _pages["landing"]
          and "Termius relay" in _pages["landing"]
          and "Choose Premium" in _pages["landing"]
          and "COLOSSUS MAX" in _pages["landing"])
    check("unified: auth pages nav/online/cross-links/2fa kept",
          all(x in _pages["login"] for x in (
              "topnav", "data-online-pill", "/health", "twofaForm",
              "/register", 'href="/"'))
          and all(x in _pages["register"] for x in (
              "topnav", "data-online-pill", "/login", 'href="/"')))
    check("unified: admin studio shell sections + back links",
          all(x in _pages["admin"] for x in (
              "topnav", "Admin · COMMANDOR", "Dedicated VPS orders",
              "SSH users", "Signup requests", "Logs / Diagnostics",
              'id="adminPanelUsers"', 'id="adminVpsOrders"',
              'id="adminSshUsers"', 'id="adminSignups"',
              'href="/panel"', 'href="/"', "data-online-pill",
              "Panel (Studio)")))
    check("unified: panel sidebar connected home/admin",
          'href="/admin"' in _pages["panel"] and 'href="/"' in _pages["panel"]
          and "Disconnect" in _pages["panel"])
    check("unified: dockerfile ships gwui",
          "gwui.py" in _df)

    # ---- allocated specs: plan/cgroup, never the shared host ----
    check("allocated: cpu.max / cpuset / memory.max parsing + unlimited",
          C.parse_cpu_max("50000 100000") == 0.5
          and C.parse_cpu_max("1200000 100000") == 12
          and C.parse_cpu_max("max 100000") is None
          and C.parse_cpu_max("") is None
          and C.parse_cpuset("0-3,8,10-11") == 7
          and C.parse_cpuset("") is None
          and C.parse_memory_limit(str(96 * 1024 ** 3)) == 96 * 1024 ** 3
          and C.parse_memory_limit("max") is None
          and C.parse_memory_limit("9223372036854771712") is None
          and C.parse_memory_limit("-1") is None)
    _cg = tempfile.mkdtemp(prefix="sshgw-cgroup-")
    def _cgwrite(rel, text):
        path = os.path.join(_cg, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
    _host = {"host_cores": 32, "host_mem_total": 123 * 1024 ** 3,
             "host_mem_used": 25 * 1024 ** 3,
             "disk_total": 491 * 1024 ** 3, "disk_used": 140 * 1024,
             "hostname": "srv-dcjhr4s0916s73ast45g-78fbc8c769-5wmjw"}
    _plan_env = {"VPS_PLAN_NAME": "COLOSSUS MAX", "VPS_CPU_CORES": "12",
                 "VPS_RAM_MB": "98304", "VPS_DISK_GB": "500",
                 "VPS_NAME": "vps-owner-abc123"}
    _cgwrite("cpu.max", "max 100000")
    _cgwrite("memory.max", "max")
    _cgwrite("memory.current", str(2 * 1024 ** 3))
    _a = C.allocated_specs(env=_plan_env, cgroup_root=_cg, **_host)
    check("allocated: env plan wins over shared host (12/96GB/500GB)",
          _a["cpu_cores"] == 12 and _a["cpu_source"] == "env"
          and _a["ram_total_bytes"] == 96 * 1024 ** 3
          and _a["ram_used_bytes"] == 2 * 1024 ** 3
          and _a["disk_total_bytes"] == 500 * 1024 ** 3
          and _a["plan_name"] == "COLOSSUS MAX"
          and _a["display_host"] == "vps-owner-abc123"
          and _a["shared_host"] is False and _a["label"] == "allocated",
          str(_a))
    _cgwrite("cpu.max", "200000 100000")
    _cgwrite("cpuset.cpus.effective", "0-7")
    _cgwrite("memory.max", str(4 * 1024 ** 3))
    _cgwrite("memory.current", str(1 * 1024 ** 3))
    _a = C.allocated_specs(env=_plan_env, cgroup_root=_cg, **_host)
    check("allocated: finite cgroup limit wins over env",
          _a["cpu_cores"] == 2 and _a["cpu_source"] == "cgroup"
          and _a["ram_total_bytes"] == 4 * 1024 ** 3
          and _a["ram_used_bytes"] == 1 * 1024 ** 3
          and _a["ram_percent"] == 25.0, str(_a))
    _cg2 = tempfile.mkdtemp(prefix="sshgw-cgroup-v1-")
    for _rel, _txt in (("cpu/cpu.cfs_quota_us", "50000"),
                       ("cpu/cpu.cfs_period_us", "100000"),
                       ("memory/memory.limit_in_bytes", str(512 * 1024 ** 2)),
                       ("memory/memory.usage_in_bytes", str(128 * 1024 ** 2))):
        _path = os.path.join(_cg2, _rel)
        os.makedirs(os.path.dirname(_path), exist_ok=True)
        with open(_path, "w") as fh:
            fh.write(_txt)
    _a = C.allocated_specs(env={}, cgroup_root=_cg2, **_host)
    check("allocated: cgroup v1 quota/memory fallbacks",
          _a["cpu_cores"] == 0.5 and _a["ram_total_bytes"] == 512 * 1024 ** 2
          and _a["ram_used_bytes"] == 128 * 1024 ** 2, str(_a))
    _empty_cg = tempfile.mkdtemp(prefix="sshgw-cgroup-empty-")
    _a = C.allocated_specs(env={}, cgroup_root=_empty_cg, **_host)
    check("allocated: no limit/env -> host, honestly labelled shared",
          _a["cpu_cores"] == 32 and _a["cpu_source"] == "host"
          and _a["ram_total_bytes"] == 123 * 1024 ** 3
          and _a["shared_host"] is True and _a["label"] == "host shared"
          and _a["display_host"].startswith("srv-"), str(_a))
    _creates = [c for c in fake.calls if c["method"] == "POST"
                and c["url"].endswith("/v1/services")]
    _envs = [{e["key"]: e["value"] for e in c["payload"].get("envVars", [])}
             for c in _creates]
    check("allocated: provisioning env VPS_* on buy + owner-assign payloads",
          _envs[0].get("VPS_PLAN_NAME") == "Starter"
          and _envs[0].get("VPS_CPU_CORES") == "0.5"
          and _envs[0].get("VPS_RAM_MB") == "512"
          and _envs[0].get("VPS_DISK_GB") == "10"
          and _envs[0].get("VPS_NAME", "").startswith("vps-buyer1-")
          and any(e.get("VPS_PLAN_NAME") == "Pro"
                  and e.get("VPS_CPU_CORES") == "2"
                  and e.get("VPS_RAM_MB") == "4096" for e in _envs[1:])
          and all("RENDER_API_KEY" not in e for e in _envs),
          str(_envs)[:400])
    _payload = R.build_create_payload(
        {"id": "abc123def456", "user": "owner", "ssh_username": "owner",
         "plan": "12c-96g", "disk_gb": 500, "pubkeys": [],
         "password_hash": ""})
    _penv = {e["key"]: e["value"] for e in _payload["envVars"]}
    check("allocated: COLOSSUS MAX payload env 12 CPU / 98304MB / 500GB",
          _penv.get("VPS_PLAN_NAME") == "COLOSSUS MAX"
          and _penv.get("VPS_CPU_CORES") == "12"
          and _penv.get("VPS_RAM_MB") == "98304"
          and _penv.get("VPS_DISK_GB") == "500"
          and _payload["name"] == _penv.get("VPS_NAME"), str(_penv))
    _saved_env = {k: os.environ.get(k) for k in
                  list(_plan_env) + ["GW_CGROUP_ROOT", "USER"]}
    try:
        os.environ.update(_plan_env)
        os.environ["GW_CGROUP_ROOT"] = _empty_cg
        _msnap2 = MON.monitor_snapshot()
        check("allocated: monitor totals are the plan, with plan fields",
              _msnap2["cpu"]["cores"] == 12
              and _msnap2["memory"]["total_bytes"] == 96 * 1024 ** 3
              and _msnap2["disk"]["total_bytes"] == 500 * 1024 ** 3
              and _msnap2["plan_name"] == "COLOSSUS MAX"
              and _msnap2["allocated"]["label"] == "allocated"
              and _msnap2["system"]["hostname"] == "vps-owner-abc123"
              and 0 <= _msnap2["cpu"]["percent"] <= 100
              and 0 <= _msnap2["memory"]["percent"] <= 100,
              str({k: _msnap2[k] for k in ("cpu", "memory", "disk")})[:400])
        _neo_env = dict(os.environ, USER="owner")
        _neo2 = _sp.run(["python3", "gw-neofetch"], capture_output=True,
                        text=True, timeout=10, env=_neo_env,
                        cwd=os.path.dirname(os.path.abspath(__file__)))
        check("allocated: neofetch shows plan, not shared host",
              _neo2.returncode == 0
              and "owner@vps-owner-abc123" in _neo2.stdout
              and "Plan:" in _neo2.stdout and "COLOSSUS MAX" in _neo2.stdout
              and "12 allocated cores" in _neo2.stdout
              and "96.0 GB" in _neo2.stdout
              and "500.0 GB" in _neo2.stdout
              and "host shared" not in _neo2.stdout, _neo2.stdout[:500])
        for _k in _plan_env:
            os.environ.pop(_k, None)
        _neo3 = _sp.run(["python3", "gw-neofetch"], capture_output=True,
                        text=True, timeout=10,
                        env=dict(os.environ, USER="owner"),
                        cwd=os.path.dirname(os.path.abspath(__file__)))
        check("allocated: neofetch no plan -> host labelled shared",
              _neo3.returncode == 0 and "host shared" in _neo3.stdout
              and "Plan:" not in _neo3.stdout, _neo3.stdout[:500])
    finally:
        for _k, _v in _saved_env.items():
            if _v is None:
                os.environ.pop(_k, None)
            else:
                os.environ[_k] = _v
    shutil.rmtree(_cg, ignore_errors=True)
    shutil.rmtree(_cg2, ignore_errors=True)
    shutil.rmtree(_empty_cg, ignore_errors=True)

    # ---- final polish pass: toasts, monitor, hosting, admin, backend ----
    import re as _re
    check("polish: gwui toast/copy/busy helpers + css components",
          all(x in UI.UI_JS for x in ("gwToast", "gwCopy", "gwConfirm", "gwBusy"))
          and all(x in UI.CSS for x in (".gw-toast", ".spinner", ".skeleton",
                  ".empty-state", ".badge", ".usage-bar", ".field-error"))
          and "gwToast" in UI.footer())
    _land = gwweb.render_html(status)
    _adm = gwweb.render_admin(status)
    _dash = P.render_dashboard()
    _auth = P.render_auth_page("login")
    check("polish: landing ctas/copy/inline validation, no alerts",
          all(x in _land for x in ("Create free account", "Copy Termius settings",
              "suNameErr", "suKeyErr", "suQuotaErr", "gwCopy"))
          and "alert(" not in _land and "alert(" not in _adm
          and "alert(" not in _dash and "alert(" not in _auth)
    check("polish: admin summary cards + search/filter + empty states",
          all(x in _adm for x in ("sumUsers", "sumOrders", "sumRevenue", "sumBots",
              "pSearch", "pFilter", "vpsSearch", "vpsFilter", "uSearch",
              "updateSummary", "applyTableFilter", "adminRefresh"))
          and '<form class="frm" id="fForm"' in _adm)
    check("polish: panel monitor search/sort/pause/retry + graph labels",
          all(x in _dash for x in ("procSearch", "sortProcesses", "document.hidden",
              "visibilitychange", "monError", "Retry monitor", "graphCpuMeta",
              "monAlloc")))
    check("polish: panel terminal steps/copy-all/relay refresh/console toggle",
          all(x in _dash for x in ("Copy all connection details", "Refresh relay",
              "consoleAutoScroll", "clearConsole", "Termius")))
    check("polish: hosting usage bars/expiry/timeline/buy summary/empty states",
          all(x in _dash for x in ("usageBars", "expiryText", "vpsTimeline",
              "vpsBuySummary", "Order summary", "No dedicated VPS yet",
              "No servers yet", "withBusy", "gwToast", "gwCopy", "gwBusy")))
    check("polish: auth inline validation ids",
          all(x in _auth for x in ("usernameErr", "passwordErr", "twofaErr",
              "authBtn", "twofaBtn")))
    check("polish: no duplicate ids on any page",
          all(len(_re.findall(r'\bid="([^"]+)"', h))
              == len(set(_re.findall(r'\bid="([^"]+)"', h)))
              for h in (_land, _adm, _dash, _auth,
                        P.render_auth_page("register"))))
    check("polish: monitor masking + counter reset/wrap + limits",
          "hunter2" not in MON.mask_cmdline(
              "app --password hunter2 --token=hunter2 API_KEY=hunter2 Bearer hunter2")
          and MON._counter_delta(5, 10) == (0, True)
          and MON._counter_delta(3, 2 ** 32 - 2) == (5, False)
          and len(MON.list_processes(limit=9999)) <= 500
          and MON.list_processes(limit=0) == [])
    _snap = MON.monitor_snapshot()
    check("polish: monitor snapshot additive fields",
          bool(_snap.get("timestamp"))
          and _snap["memory_percent"] == _snap["memory"]["percent"]
          and "disk_percent" in _snap and "process_count" in _snap
          and "load1" in _snap["cpu"])
    check("polish: gwcommon helpers quota/health/masking",
          C.parse_cpuset("0-999999999") is None
          and C.quota_bar(50) == "█" * 10 + "░" * 10
          and C.health_summary({"ok": True})["label"] == "online"
          and "hunter2" not in C.mask_secret_text("x --secret hunter2"))
    check("polish: gwrender catalog/prices/friendly errors/status labels",
          R.validate_catalog() == []
          and R.format_price(1750, "30d") == "$1,750/30d"
          and "rnd_x12345678" not in R.friendly_render_error(
              401, "bad rnd_x12345678", "rnd_x12345678")
          and R.order_status_label({"status": "live",
              "expires_at": 12 * 86400}, now=0) == "Live · Expires in 12d")
    try:
        R.build_create_payload({"id": "x1", "user": "buyer1",
            "ssh_username": "buyer1", "plan": "nope", "disk_gb": 5,
            "pubkeys": [], "password_hash": ""})
        _bad_plan_raises = False
    except R.RenderError:
        _bad_plan_raises = True
    check("polish: gwrender rejects unknown plan payload", _bad_plan_raises)
    _readme = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "README.md")).read()
    check("polish: README final selling/termius/owner/costs/troubleshooting",
          all(x in _readme for x in ("COMMANDOR VPS STUDIO", "PANEL_PAYMENT_INFO",
              "VPS_AUTO_PROVISION", "PINGGY_TOKEN", "Termius", "Troubleshooting")))

    # ---- child VPS identity: own name/host/specs, never main gateway ----
    _ident_main = C.instance_identity({})
    check("identity: main gateway keeps commandor domains",
          _ident_main["is_child"] is False
          and _ident_main["ssh_host"] == "ssh.commandor.my.id"
          and _ident_main["web_host"] == "gateway.commandor.my.id"
          and _ident_main["brand"] == "COMMANDOR VPS STUDIO")
    _child_env = {"VPS_SINGLE_USER": "owner", "VPS_NAME": "vps-xpt-t-4254a8",
                  "VPS_PLAN_NAME": "COLOSSUS MAX", "VPS_CPU_CORES": "12",
                  "VPS_RAM_MB": "98304", "VPS_DISK_GB": "500",
                  "PANEL_NAME": "SSH Gateway Panel",
                  "RENDER_EXTERNAL_HOSTNAME": "vps-xpt-t-4254a8.onrender.com"}
    _ident_child = C.instance_identity(_child_env)
    check("identity: child uses Render hostname + own name, not main",
          _ident_child["is_child"] is True
          and _ident_child["web_host"] == "vps-xpt-t-4254a8.onrender.com"
          and _ident_child["web_url"]
              == "https://vps-xpt-t-4254a8.onrender.com"
          and _ident_child["brand"] == "vps-xpt-t-4254a8"
          and _ident_child["panel_name"] == "vps-xpt-t-4254a8"
          and "commandor" not in str(_ident_child), str(_ident_child))
    check("identity: custom domain wins, derived onrender fallback",
          C.instance_identity(dict(_child_env,
              PUBLIC_HOSTNAME="https://vps.example.com/panel"))["web_host"]
              == "vps.example.com"
          and C.instance_identity(dict(_child_env,
              PANEL_DOMAIN="mine.example.org"))["web_host"]
              == "mine.example.org"
          and C.instance_identity({k: v for k, v in _child_env.items()
              if k != "RENDER_EXTERNAL_HOSTNAME"})["web_host"]
              == "vps-xpt-t-4254a8.onrender.com"
          and C.instance_identity(dict(_child_env,
              PANEL_NAME="Omar VPS"))["brand"] == "Omar VPS")
    _id_keys = list(_child_env) + ["GW_CGROUP_ROOT", "PUBLIC_HOSTNAME",
                                   "PANEL_DOMAIN", "TUNNEL_TOKEN",
                                   "TS_AUTH_KEY", "TAILSCALE_AUTHKEY"]
    _id_saved = {k: os.environ.get(k) for k in _id_keys}
    _net_cache_saved = C.read_json(C.net_cache_file(), None)
    try:
        os.environ.update(_child_env)
        os.environ["GW_CGROUP_ROOT"] = tempfile.mkdtemp(prefix="sshgw-id-cg-")
        for _k in ("PUBLIC_HOSTNAME", "PANEL_DOMAIN", "TUNNEL_TOKEN",
                   "TS_AUTH_KEY", "TAILSCALE_AUTHKEY"):
            os.environ.pop(_k, None)
        C.atomic_write_json(C.net_cache_file(), {
            "ssh_host": "relay.example.net",
            "web_host": "vps-xpt-t-4254a8.onrender.com",
            "edge_ipv6": [], "edge_ipv4": [], "container_ipv6": [],
            "egress_ip": "203.0.113.9", "egress_family": "ipv4",
            "updated_at": time.time()}, mode=0o644)
        C.write_public_ssh("relay.example.net", 35075)
        _child_status = C.collect_status_offline(username="owner")
        _cgw = _child_status["gateway"]
        check("identity: child status hosts = own web + Termius relay SSH",
              _cgw["is_child"] is True and _cgw["kind"] == "child"
              and _cgw["web_host"] == "vps-xpt-t-4254a8.onrender.com"
              and _cgw["ssh_host"] == "relay.example.net"
              and _cgw["ssh_port"] == 35075
              and _cgw["ssh_via"] == "termius-relay"
              and _cgw["brand"] == "vps-xpt-t-4254a8"
              and _cgw["plan_name"] == "COLOSSUS MAX"
              and "commandor" not in json.dumps(_cgw), str(_cgw))
        check("identity: child status resources allocated 12/96GB/500GB",
              _child_status["resources"]["cpu_count"] == 12
              and _child_status["resources"]["memory"]["total_mb"] == 98304.0
              and _child_status["resources"]["disk"]["total_gb"] == 500.0
              and _child_status["resources"]["hostname"]
                  == "vps-xpt-t-4254a8")
        _conn = C.connect_info("owner")
        check("identity: child connect has no main fallbacks",
              _conn["termius"]["host"] == "relay.example.net"
              and _conn["cloudflared"] == "" and _conn["tailscale"] == ""
              and "commandor" not in json.dumps(_conn), str(_conn))
        # Stale screenshot status: main hosts + shared-host resources.
        _stale = json.loads(json.dumps(_child_status))
        _stale["gateway"].update({"ssh_host": "ssh.commandor.my.id",
                                  "web_host": "gateway.commandor.my.id"})
        _stale["resources"].update({"cpu_count": 32,
                                    "hostname": "srv-dcjhr4s0916s73ast45g-x"})
        _stale["resources"]["memory"].update(
            {"total_bytes": int(123.2 * 1024 ** 3), "total_mb": 126139.0})
        _child_motd = gwweb.render_motd(_stale, color=False, user="owner")
        check("identity: MOTD own VPS + allocated, no fake host/main",
              "vps-xpt-t-4254a8" in _child_motd
              and "YOUR VPS" in _child_motd
              and "COLOSSUS MAX" in _child_motd
              and "12 vCPU (allocated)" in _child_motd
              and "96.0 GB" in _child_motd
              and "relay.example.net" in _child_motd
              and "commandor.my.id" not in _child_motd
              and "32 vCPU" not in _child_motd
              and "123.2 GB" not in _child_motd, _child_motd[:600])
        _child_page = gwweb.render_html(_stale)
        check("identity: child landing own hero, no shop/signup/main",
              "vps-xpt-t-4254a8" in _child_page
              and "Your VPS address" in _child_page
              and "COLOSSUS MAX" in _child_page
              and "commandor.my.id" not in _child_page
              and "COMMANDOR" not in _child_page
              and 'id="signupForm"' not in _child_page
              and "Dedicated VPS — choose" not in _child_page
              and "32 vCPU" not in _child_page)
        check("identity: child panel/auth/admin brand as itself",
              "vps-xpt-t-4254a8" in P.render_dashboard()
              and "COMMANDOR" not in P.render_dashboard()
              and "vps-xpt-t-4254a8" in P.render_auth_page("login")
              and "commandor.my.id" not in gwweb.render_admin(_stale)
              and P.panel_name() == "vps-xpt-t-4254a8")
        C.clear_public_ssh()
    finally:
        for _k, _v in _id_saved.items():
            if _v is None:
                os.environ.pop(_k, None)
            else:
                os.environ[_k] = _v
        if _net_cache_saved is not None:
            C.atomic_write_json(C.net_cache_file(), _net_cache_saved,
                                mode=0o644)
    _payload2 = R.build_create_payload(
        {"id": "abc123def456", "user": "owner", "ssh_username": "owner",
         "plan": "12c-96g", "disk_gb": 500, "pubkeys": [],
         "password_hash": ""}, panel_name="SSH Gateway Panel")
    _penv2 = {e["key"]: e["value"] for e in _payload2["envVars"]}
    check("identity: provisioning PANEL_NAME=service name, autoDeploy yes",
          _penv2.get("PANEL_NAME") == _payload2["name"]
          and _penv2.get("VPS_NAME") == _payload2["name"]
          and _payload2.get("autoDeploy") == "yes"
          and "PUBLIC_HOSTNAME" not in _penv2, str(_penv2))
    relay_checks()
    railway_checks()
    audit_checks()
    # connect_info resolves real SSH user + labels main vs child
    _ci = C.connect_info("user")
    check("connect: instance_label present", "instance_label" in _ci["termius"] or _ci["termius"].get("status") != "ready")
    import gwpanel as _gp
    check("panel: ensure_all_relays exists", hasattr(_gp.Panel, "ensure_all_relays"))
    check("owner max: quota caps are 512000MB (500GB)",
          C.MAX_QUOTA_MB == 512000 and C.ADMIN_MAX_QUOTA_MB == 512000
          and _gp.OWNER_PLAN["quota_mb"] == 512000)
    import gwrailway as _rw
    _h = _rw.RailwayClient({"token": "x", "project_id": "p"})._headers("bearer")
    check("railway: non-urllib User-Agent (Cloudflare 1010 fix)",
          "urllib" not in _h.get("User-Agent", "urllib").lower()
          and bool(_h.get("User-Agent")))
    check("owner max: admin upsert accepts 512000, rejects above",
          C.admin_upsert_error("someuser", None, 512000, [], {"someuser": {}}) is None
          and C.admin_upsert_error("someuser", None, 512001, [], {"someuser": {}}) is not None)
    print(f"\n{PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


def relay_checks() -> None:
    """FRP + playit stable relay: env parsing, preference, publish guard."""
    import os as _os
    saved = {k: _os.environ.get(k) for k in
             ("FRP_SERVER_ADDR","FRP_SERVER_PORT","FRP_TOKEN","FRP_REMOTE_PORT",
              "FRP_PUBLIC_HOST","FRP_ENABLED","PLAYIT_SECRET_KEY","PLAYIT_ADDRESS",
              "PLAYIT_ENABLED","PINGGY_TOKEN")}
    try:
        for k in saved: _os.environ.pop(k, None)
        C.clear_public_ssh()
        check("relay: frp unconfigured by default", not C.frp_configured())
        check("relay: playit unconfigured by default", not C.playit_configured())
        _os.environ.update({"FRP_SERVER_ADDR":"ssh.commandor.my.id","FRP_TOKEN":"test-token-123456",
                            "FRP_REMOTE_PORT":"22022","FRP_PUBLIC_HOST":"ssh.commandor.my.id"})
        cfg = C.frp_config()
        check("relay: frp configured + no token in status",
              cfg["configured"] and cfg["remote_port"] == 22022
              and "test-token" not in str(C.frp_status()))
        _os.environ["FRP_REMOTE_PORT"] = "99999"
        check("relay: frp bad remote port rejected", not C.frp_configured())
        _os.environ["FRP_REMOTE_PORT"] = "22022"
        _os.environ.update({"PLAYIT_SECRET_KEY":"playit-secret-123",
                            "PLAYIT_ADDRESS":"name.gl.at.ply.gg:12345"})
        check("relay: playit configured + address parsed",
              C.playit_configured() and C.playit_address()["port"] == 12345)
        _os.environ["PLAYIT_ADDRESS"] = "no-port-here"
        check("relay: playit bad address rejected", not C.playit_configured())
        _os.environ["PLAYIT_ADDRESS"] = "name.gl.at.ply.gg:12345"
        # Preference: pinggy publishes, playit overwrites, frp overwrites,
        # lower providers cannot steal back.
        C.write_public_ssh("free.pinggy.link", 1111, "pinggy")
        C.write_public_ssh("name.gl.at.ply.gg", 12345, "playit")
        check("relay: playit beats pinggy", C.public_ssh_address()["provider"] == "playit")
        C.write_public_ssh("free.pinggy.link", 2222, "pinggy")
        check("relay: pinggy cannot steal playit", C.public_ssh_address()["provider"] == "playit")
        C.write_public_ssh("ssh.commandor.my.id", 22022, "frp")
        C.write_public_ssh("name.gl.at.ply.gg", 12345, "playit")
        check("relay: frp beats playit", C.public_ssh_address()["provider"] == "frp")
        info = C.connect_info("alice")
        check("relay: connect_info stable frp note",
              info["termius"]["provider"] == "frp" and "Stable" in info["termius"]["note"]
              and info["ssh"] == "ssh -p 22022 alice@ssh.commandor.my.id")
        check("relay: provider-aware clear",
              C.clear_public_ssh("pinggy") is False
              and C.public_ssh_address()["provider"] == "frp"
              and C.clear_public_ssh("frp") is True)
        check("relay: frp log ready only on proxy success",
              C.frp_log_event("start proxy success") == "ready"
              and C.frp_log_event("login to server success") == "login")
        check("relay: tailscale hints actionable",
              "REUSABLE" in C.tailscale_error_hint("invalid authkey")
              and "funnel" in C.tailscale_error_hint("funnel not enabled https").lower())
        check("relay: username newline rejected", not C.valid_username("alice\n"))
    finally:
        for k, v in saved.items():
            if v is None: _os.environ.pop(k, None)
            else: _os.environ[k] = v
        C.clear_public_ssh()


def railway_checks() -> None:
    import socket, threading
    import gwrelay
    env = {"RELAY_ADDR": "maglev.proxy.rlwy.net:14800", "RELAY_TOKEN": "s3cret-token"}
    check("railway: config valid", C.relay_configured(env) and C.relay_addr(env)["port"] == 14800)
    check("railway: bad config rejected",
          not C.relay_configured({})
          and not C.relay_configured({**env, "RELAY_ADDR": "nohost"})
          and not C.relay_configured({**env, "RELAY_ADDR": "h:99999"})
          and not C.relay_configured({**env, "RELAY_TOKEN": "a b"}))
    check("railway: status hides token", "s3cret" not in repr(C.relay_status(env)))

    C.clear_public_ssh()
    C.write_public_ssh("a.example.com", 1000, "frp")
    C.write_public_ssh("maglev.proxy.rlwy.net", 14800, "railway")
    for other in ("frp", "playit", "pinggy"):
        C.write_public_ssh("b.example.com", 2000, other)
    check("railway: outranks other relays", C.public_ssh_address()["provider"] == "railway")
    C.clear_public_ssh()

    relay_srv = socket.create_server(("127.0.0.1", 0))
    sshd_srv = socket.create_server(("127.0.0.1", 0))
    relay_srv.settimeout(5)
    sshd_srv.settimeout(0.3)
    pool = gwrelay.Pool("127.0.0.1", relay_srv.getsockname()[1], "s3cret-token",
                        size=1, sshd_addr=sshd_srv.getsockname())
    pool.start()
    try:
        conn, _ = relay_srv.accept()
        conn.settimeout(5)
        line = conn.makefile("rb", buffering=0).readline()
        check("railway: AUTH line", line == b"AUTH s3cret-token\n")
        conn.sendall(b"OK\n")
        try:
            sshd_srv.accept()
            idle = False
        except socket.timeout:
            idle = True
        check("railway: idle pool never dials sshd", idle)
        conn.sendall(b"SSH-2.0-client\r\n")
        sshd_srv.settimeout(5)
        local, _ = sshd_srv.accept()
        local.settimeout(5)
        got = local.recv(100)
        local.sendall(b"SSH-2.0-server\r\n")
        check("railway: forwards both ways",
              got == b"SSH-2.0-client\r\n" and conn.recv(100) == b"SSH-2.0-server\r\n")
        refill, _ = relay_srv.accept()
        check("railway: pool refills after pairing", True)
        pool.stop.set()
        for s in (conn, local, refill):
            s.close()
    finally:
        pool.stop.set()
        relay_srv.close()
        sshd_srv.close()


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    raise SystemExit(rc)
