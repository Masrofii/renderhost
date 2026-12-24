#!/usr/bin/env python3
"""Dynamic SSH login screen (MOTD) and public web login/status page for the gateway."""
from __future__ import annotations

import argparse
import html
import json
import os
import sys
import time

import gwcommon as C
import gwpanel
import gwui

CSS = gwui.CSS  # shared COMMANDOR VPS STUDIO design system (gwui.py)


def _esc(v) -> str:
    return html.escape(str(v if v is not None else ""), quote=True)


def _meter(pct: float) -> str:
    try:
        p = max(0.0, min(100.0, float(pct)))
    except (TypeError, ValueError):
        p = 0.0
    cls = "bad" if p >= 90 else ("warn" if p >= 75 else "")
    return f'<div class="meter {cls}"><span style="width:{p:.1f}%"></span></div>'


def _component_tag(label: str, ok: bool, detail: str = "") -> str:
    cls = "ok" if ok else "bad"
    mark = "●" if ok else "○"
    extra = f" {detail}" if detail else ""
    return f'<span class="tag {cls}">{mark} {_esc(label)}{_esc(extra)}</span>'


# --------------------------------------------------------------------------- MOTD
def _identity_and_hosts(status: dict):
    """(identity, ssh_host, web_host); child ignores main-gateway hosts
    that may linger in a stale status/net cache."""
    gw = status.get("gateway", {}) or {}
    net = status.get("network", {}) or {}
    ident = C.instance_identity()
    if ident["is_child"]:
        pub = ((status.get("relay") or {}).get("public_ssh") or {})
        term = (((status.get("relay") or {}).get("connect") or {})
                .get("termius") or {})
        ssh_host = pub.get("host") or term.get("host") or ident["ssh_host"]
        return ident, str(ssh_host), ident["web_host"]
    ssh_host = gw.get("ssh_host") or net.get("ssh_host") or ident["ssh_host"]
    web_host = gw.get("web_host") or net.get("web_host") or ident["web_host"]
    return ident, str(ssh_host), str(web_host)


def _allocated_resources(status: dict) -> dict:
    """Resources with allocated specs enforced on a child, even if the
    status payload was built by old code showing the shared host."""
    res = dict(status.get("resources", {}) or {})
    if not C.is_child_instance():
        return res
    alloc = C.allocated_specs(
        disk_total=(res.get("disk") or {}).get("total_bytes"),
        disk_used=(res.get("disk") or {}).get("used_bytes"))
    if alloc["label"] != "allocated":
        return res
    mem = dict(res.get("memory") or {})
    mem.update({"total_bytes": alloc["ram_total_bytes"],
                "used_bytes": alloc["ram_used_bytes"],
                "total_mb": round(alloc["ram_total_bytes"] / 1048576.0, 0),
                "used_mb": round(alloc["ram_used_bytes"] / 1048576.0, 0),
                "percent": alloc["ram_percent"], "source": alloc["ram_source"]})
    disk = dict(res.get("disk") or {})
    disk.update({"total_bytes": alloc["disk_total_bytes"],
                 "used_bytes": alloc["disk_used_bytes"],
                 "total_gb": round(alloc["disk_total_bytes"] / 1073741824.0, 1),
                 "used_gb": round(alloc["disk_used_bytes"] / 1073741824.0, 1),
                 "percent": alloc["disk_percent"],
                 "source": alloc["disk_source"]})
    res.update({"hostname": alloc["display_host"],
                "cpu_count": alloc["cpu_cores"],
                "cpu_source": alloc["cpu_source"],
                "plan_name": alloc["plan_name"],
                "shared_host": False, "specs_label": "allocated",
                "allocated": alloc, "memory": mem, "disk": disk})
    return res


def render_motd(status: dict, color: bool = False, user: str | None = None) -> str:
    net = status.get("network", {}) or {}
    res = _allocated_resources(status)
    health = status.get("health", {}) or {}
    users = status.get("users", []) or []
    ident, ssh_host, web_host = _identity_and_hosts(status)
    child = ident["is_child"]
    cur = user or status.get("current_user")
    mem = res.get("memory", {}) or {}
    disk = res.get("disk", {}) or {}
    load = res.get("load", [0, 0, 0]) or [0, 0, 0]
    edge_v6 = ", ".join(net.get("edge_ipv6", []) or []) or "resolving..."
    edge_v4 = ", ".join(net.get("edge_ipv4", []) or []) or "resolving..."
    cont_v6 = ", ".join(net.get("container_ipv6", []) or []) or "none (IPv4-only container)"
    egress = net.get("egress_ip") or "unknown"
    egress_family = net.get("egress_family") or ("IPv6" if ":" in egress else "IPv4")
    user_entry = None
    for u in users:
        if u.get("name") == cur:
            user_entry = u
            break
    ok = bool(health.get("ok"))
    interval = health.get("interval_sec", C.health_interval_sec())
    last_repair = health.get("last_repair")
    repair_txt = "none"
    if isinstance(last_repair, dict):
        repair_txt = f"{last_repair.get('component', '?')} at {last_repair.get('at', '?')} ({last_repair.get('reason', '')})"
    last_check = health.get("last_check_iso") or health.get("last_check") or "pending"
    checks = health.get("checks", 0)
    repairs = health.get("repairs", 0)
    comps = health.get("components", {}) or {}
    sshd_ok = bool((comps.get("sshd") or {}).get("alive"))
    cf_ok = bool((comps.get("cloudflared") or {}).get("alive"))

    def paint(code: str, text: str) -> str:
        if not color:
            return text
        return f"\033[{code}m{text}\033[0m"

    line = "═" * 78
    out: list[str] = []
    out.append(paint("1;36", "╔" + line + "╗"))
    title = ("  " + ident["brand"] + "  ·  " + web_host if child
             else "  SSH GATEWAY  ·  " + ssh_host + "  ·  " + web_host)
    out.append(paint("1;36", "║") + paint("1;36", title.ljust(78)) + paint("1;36", "║"))
    out.append(paint("1;36", "╚" + line + "╝"))
    if user_entry:
        out.append(paint("1;32", f"  ● Authenticated: {user_entry['name']}  (isolated account, uid-only access)"))
    elif cur:
        out.append(paint("1;32", f"  ● Authenticated: {cur}"))
    out.append("")
    conn0 = ((status.get("relay") or {}).get("connect")
             or C.connect_info(cur or "user"))
    term0 = conn0.get("termius") or {}
    if child:
        out.append(paint("1;34", "  [ YOUR VPS ]"))
        if ident.get("plan_name"):
            out.append(f"  Plan           : {ident['plan_name']}")
        if term0.get("host") and term0.get("port"):
            out.append(f"  SSH address    : {paint('1;37', str(term0['host']))}  "
                       f"(Termius relay, port {term0['port']})")
        else:
            out.append("  SSH address    : Termius relay starting… "
                       "(current host/port in your panel)")
        out.append(f"  Web panel      : https://{web_host}/panel")
        out.append(f"  Container egress: {egress} ({egress_family})")
    else:
        out.append(paint("1;34", "  [ STATIC ADDRESS & IPv6 ]"))
        out.append(f"  SSH address    : {paint('1;37', ssh_host)}  (port 22 via Cloudflare Tunnel)")
        out.append(f"  Web login      : https://{web_host}")
        out.append(f"  Edge IPv6      : {paint('1;36', edge_v6)}")
        out.append(f"  Edge IPv4      : {edge_v4}")
        out.append(f"  Container IPv6 : {cont_v6}")
        out.append(f"  Container egress: {egress} ({egress_family})")
    out.append("")
    out.append(paint("1;34", "  [ RESOURCES ]"))
    out.append(f"  Host           : {res.get('hostname', '?')}  ·  kernel {res.get('kernel', '?')}  ·  up {C.format_duration(res.get('uptime_seconds', 0))}")
    _specs = res.get("plan_name") or res.get("specs_label") or "allocated"
    out.append(f"  Plan           : {_specs}")
    out.append(f"  CPU            : {res.get('cpu_count', '?')} vCPU ({'host shared' if res.get('cpu_source') == 'host' else 'allocated'})  ·  load {load[0]} {load[1]} {load[2]}")
    out.append(f"  Memory         : {C.format_bytes(mem.get('used_bytes', 0))} / {C.format_bytes(mem.get('total_bytes', 0))} ({mem.get('percent', 0)}%){' (host shared)' if mem.get('source') == 'host' else ''}")
    out.append(f"  Disk ({disk.get('mount', C.data_dir())})   : {C.format_bytes(disk.get('used_bytes', 0))} / {C.format_bytes(disk.get('total_bytes', 0))} ({disk.get('percent', 0)}%)")
    if user_entry:
        out.append(f"  Your folder    : {user_entry.get('home')}  ·  {C.format_bytes(user_entry.get('used_bytes', 0))} / {user_entry.get('quota_mb')} MB ({user_entry.get('percent', 0)}%)")
        if user_entry.get("over_quota"):
            out.append(paint("1;31", "  ⚠ QUOTA EXCEEDED: next interactive login opens the restricted cleanup shell."))
    else:
        out.append(f"  Accounts       : {len(users)} isolated account(s), per-user quotas enabled")
    out.append("")
    out.append(paint("1;34", "  [ HEALTH & AUTO-REPAIR ]"))
    status_txt = paint("1;32", "HEALTHY") if ok else paint("1;31", "DEGRADED")
    out.append(f"  Overall        : {status_txt}  ·  deep check every {interval}s  ·  checks={checks} repairs={repairs}")
    out.append(f"  Last check     : {last_check}  ·  next {health.get('next_check_iso') or 'pending'}")
    if child:
        out.append(f"  Components     : sshd={'up' if sshd_ok else 'down'}  quota-monitor={C.quota_interval_sec():g}s")
    else:
        out.append(f"  Components     : sshd={'up' if sshd_ok else 'down'}  cloudflared={'up' if cf_ok else 'down'}  quota-monitor={C.quota_interval_sec():g}s")
    out.append(f"  Last repair    : {repair_txt}")
    fp = status.get("host_key_fingerprint") or "(starting)"
    out.append(f"  Host key       : {fp}  (verify with: ssh-keygen -lf known_hosts / -F {ssh_host})")
    out.append("")
    conn = ((status.get("relay") or {}).get("connect")
            or C.connect_info(cur or "user"))
    term = conn.get("termius") or {}
    out.append(paint("0;36", "  Connect easy (Termius, no Tailscale/cloudflared app):"))
    if term.get("host") and term.get("port"):
        out.append(f"    Termius: Host {term.get('host')}  Port {term.get('port')}  "
                   f"Username {cur or 'user'}  Auth: SSH password or key")
        out.append(f"    {conn.get('ssh')}")
        if term.get("note"):
            out.append(f"    Note: {term.get('note')}")
    else:
        out.append(f"    Termius: {term.get('note') or 'public endpoint starting…'}")
    if conn.get('tailscale'):
        out.append(f"    On your tailnet: {conn.get('tailscale')}")
    if conn.get('cloudflared'):
        out.append(f"    Fallback: {conn.get('cloudflared')}")
    out.append("  Tools preinstalled: neofetch (gw-neofetch, instant RAM/CPU/disk) git curl wget nano vim htop tmux screen zip unzip python3 pip node npm")
    out.append("  No apt/sudo (non-root): pip install --user <pkg> · npm install -g --prefix ~/.local <pkg>")
    out.append("  Inside: `gw-status` shows this screen · `df -h /data` · `du -sh ~` · `exit` logs out")
    out.append("")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- HTML

LANDING_JS = r"""
(function(){
  var form=document.getElementById('signupForm');
  if(!form)return;
  var suDirty=false;
  var maxQuota=parseInt(form.dataset.maxQuota||'0',10)||0;
  function field(id,errId,msg){
    var el=document.getElementById(id),err=document.getElementById(errId);
    if(el){el.classList.toggle('invalid',!!msg);
      if(msg)el.setAttribute('aria-invalid','true');else el.removeAttribute('aria-invalid');}
    if(err){err.textContent=msg||'';err.classList.toggle('show',!!msg);}
    return !msg;
  }
  function validate(){
    var name=document.getElementById('suName').value.trim().toLowerCase();
    var key=document.getElementById('suKey').value.trim();
    var q=document.getElementById('suQuota').value.trim();
    var ok=true,first=null;
    if(!/^[a-z_][a-z0-9_-]{0,31}$/.test(name)){
      ok=field('suName','suNameErr','Username: start with a lowercase letter or _, then lowercase letters, digits, _ or - (max 32).')&&ok;
      first=first||'suName';
    }else field('suName','suNameErr','');
    if(/PRIVATE KEY/.test(key)){
      ok=field('suKey','suKeyErr','That looks like a PRIVATE key — never paste it. Paste the .pub line only.')&&ok;
      first=first||'suKey';
    }else if(!/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+\/=]{20,}/.test(key)){
      ok=field('suKey','suKeyErr','Paste a full public key line, e.g. ssh-ed25519 AAAA... you@host (generate: ssh-keygen -t ed25519).')&&ok;
      first=first||'suKey';
    }else field('suKey','suKeyErr','');
    if(q&&(!/^\d+$/.test(q)||+q<1||(maxQuota&&+q>maxQuota))){
      ok=field('suQuota','suQuotaErr','Quota must be a whole number of MB'+(maxQuota?' between 1 and '+maxQuota:'')+', or left empty for the default.')&&ok;
      first=first||'suQuota';
    }else field('suQuota','suQuotaErr','');
    if(first)document.getElementById(first).focus();
    return ok;
  }
  form.addEventListener('input',function(e){
    suDirty=true;
    var map={suName:['suName','suNameErr'],suKey:['suKey','suKeyErr'],suQuota:['suQuota','suQuotaErr']};
    var m=map[e.target.id];if(m)field(m[0],m[1],'');
  });
  form.addEventListener('submit',function(e){
    e.preventDefault();
    var msg=document.getElementById('suMsg'),btn=document.getElementById('suSubmit');
    if(!validate()){
      msg.className='msg err';msg.textContent='✗ Fix the highlighted fields, then send again.';
      if(window.gwToast)gwToast('Fix the highlighted signup fields','err');
      return;
    }
    var body={name:document.getElementById('suName').value.trim().toLowerCase(),
              pubkey:document.getElementById('suKey').value.trim()};
    var q=document.getElementById('suQuota').value.trim();
    if(q)body.quota_mb=parseInt(q,10);
    msg.className='msg';msg.textContent='Sending request…';
    var work=fetch('/signup',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify(body)})
      .then(function(r){return r.json().catch(function(){return{};})
        .then(function(j){return{s:r.status,j:j};});})
      .then(function(x){
        if(x.s===201&&x.j.ok){
          msg.className='msg ok';
          msg.textContent='✓ Request received for '+x.j.user+' — pending admin approval. You can log in once the admin approves it.';
          if(window.gwToast)gwToast('Signup request received for '+x.j.user+' — pending admin approval','ok');
          form.reset();suDirty=false;
        }else{
          msg.className='msg err';msg.textContent='✗ '+(x.j.error||('HTTP '+x.s));
          if(window.gwToast)gwToast(x.j.error||('Signup failed (HTTP '+x.s+')'),'err');
        }
      })
      .catch(function(){
        msg.className='msg err';msg.textContent='✗ network error, try again';
        if(window.gwToast)gwToast('Network error — signup not sent, try again','err');
      });
    if(window.gwBusy)gwBusy(btn,'Sending…',work);
  });
  setTimeout(function(){if(!suDirty)location.reload();},15000);
})();
"""

def render_html(status: dict) -> str:
    net = status.get("network", {}) or {}
    res = _allocated_resources(status)
    health = status.get("health", {}) or {}
    users = status.get("users", []) or []
    gw = status.get("gateway", {}) or {}
    ident, ssh_host, web_host = _identity_and_hosts(status)
    child = ident["is_child"]
    mem = res.get("memory", {}) or {}
    disk = res.get("disk", {}) or {}
    load = res.get("load", [0, 0, 0]) or [0, 0, 0]
    ok = bool(health.get("ok"))
    interval = health.get("interval_sec", C.health_interval_sec())
    comps = health.get("components", {}) or {}
    sshd_c = comps.get("sshd", {}) or {}
    cf_c = comps.get("cloudflared", {}) or {}
    http_ok = bool((comps.get("http") or {}).get("alive", True))
    last_repair = health.get("last_repair")
    if isinstance(last_repair, dict):
        repair_txt = f"{last_repair.get('component', '?')} · {last_repair.get('at', '?')} · {last_repair.get('reason', '')}"
    else:
        repair_txt = "no repairs needed yet"
    edge_v6 = net.get("edge_ipv6", []) or []
    edge_v4 = net.get("edge_ipv4", []) or []
    cont_v6 = net.get("container_ipv6", []) or []
    egress = net.get("egress_ip") or "unknown"
    egress_family = net.get("egress_family") or "?"
    v6_main = edge_v6[0] if edge_v6 else "resolving…"
    v6_all = "  ·  ".join(edge_v6) if edge_v6 else "DNS AAAA lookup pending"
    v4_all = "  ·  ".join(edge_v4) if edge_v4 else "DNS A lookup pending"
    cont_v6_txt = ", ".join(cont_v6) if cont_v6 else "none (IPv4-only container)"
    fp = status.get("host_key_fingerprint") or "(starting)"
    conn = ((status.get("relay") or {}).get("connect")
            or C.connect_info("<username>"))
    term = conn.get("termius") or {}
    ts_host = conn.get("node") or "ssh-commandor.<your-tailnet>.ts.net"
    if child:
        endpoint_note = ("<strong style='color:var(--txt)'>Current endpoint:</strong> "
                         "the Termius host/port above is the current free relay "
                         "address — it can rotate when the relay reconnects, so "
                         "always copy the current one from here or your panel. "
                         f"Your stable address is your web/panel address: {_esc(web_host)}.")
    else:
        endpoint_note = ("<strong style='color:var(--txt)'>Current endpoint:</strong> "
                         "the Termius host/port above is the current free relay "
                         "address — it can rotate when the relay reconnects, so "
                         "always copy the current one from here or your panel. "
                         f"The stable SSH address is {_esc(ssh_host)} via the "
                         "tailnet / cloudflared fallbacks below.")
    if term.get("host") and term.get("port"):
        termius_block = (f"Host: {_esc(term.get('host'))}\nPort: {_esc(term.get('port'))}\n"
                         "Username: &lt;username&gt;\nAuth: SSH password or key")
        termius_note = _esc(term.get("note") or "")
    else:
        termius_block = _esc(term.get("note") or "public endpoint starting…")
        termius_note = "The public Termius endpoint appears here once the relay connects."

    user_cards = []
    for u in users:
        over = bool(u.get("over_quota"))
        cls = "bad" if over else ""
        badge = '<span class="tag bad">OVER QUOTA</span>' if over else '<span class="tag ok">within quota</span>'
        used = C.format_bytes(u.get("used_bytes", 0))
        quota = f"{u.get('quota_mb', 0)} MB"
        user_cards.append(
            '<div class="user"><div class="row"><strong class="mono">' + _esc(u.get("name")) + '</strong>' + badge + '</div>'
            + '<div class="row" style="margin-top:5px;font-size:13px"><span class="mono">' + _esc(u.get("home")) + '</span>'
            + '<span class="mono">' + _esc(used) + ' / ' + _esc(quota) + ' (' + _esc(u.get("percent", 0)) + '%)</span></div>'
            + f'<div class="meter {cls}"><span style="width:{min(100.0, float(u.get("percent", 0) or 0)):.1f}%"></span></div></div>'
        )
    if not user_cards:
        user_cards.append('<div class="empty-state"><b>No SSH accounts yet</b>'
                          'Request one below, or register for the panel to launch '
                          'your first SSH VPS / bot server.</div>')

    status_pill = ('<span class="pill ok"><span class="dot"></span>HEALTHY</span>' if ok
                   else '<span class="pill bad"><span class="dot"></span>DEGRADED / STARTING</span>')
    checks = health.get("checks", 0)
    repairs = health.get("repairs", 0)
    last_check = health.get("last_check_iso") or "pending"
    next_check = health.get("next_check_iso") or "pending"


    components = (
        _component_tag("sshd", bool(sshd_c.get("alive")), f"pid {sshd_c.get('pid') or '—'}")
        + ("" if child else _component_tag(
            "cloudflared", bool(cf_c.get("alive")),
            "tunnel " + ("ready" if cf_c.get("tunnel_ready") else "connecting")))
        + _component_tag("http", http_ok)
        + _component_tag("quota monitor", True, f"{C.quota_interval_sec():g}s")
    )

    relay = status.get("relay", {}) or {}
    pub = relay.get("public_ssh", {}) or {}
    relay_txt = (f"Termius relay live · {pub.get('host')}:{pub.get('port')}"
                 if pub.get("host") else "Termius relay starting…")
    if child:
        address_card = f"""
    <div class="card">
      <h2>Your VPS address</h2>
      <div class="big" id="sshHost">{_esc(web_host)}</div>
      <button type="button" class="copy" onclick="gwCopy(document.getElementById('sshHost').innerText,'VPS address',this)">Copy VPS address</button>
      <div class="sub" style="margin-top:4px">{_esc(ident['brand'])}"""
        address_card += (f" · {_esc(ident['plan_name'])}" if ident.get("plan_name") else "")
        address_card += f""" — this is your dedicated instance, with its own panel and disk.</div>
      <span class="lbl">Web panel</span>
      <div class="addr">https://{_esc(web_host)}/panel</div>
      <span class="lbl">SSH (Termius relay)</span>
      <div class="addr">{_esc(relay_txt)}</div>
      <span class="lbl">Container egress</span>
      <div class="addr">egress {_esc(egress)} ({_esc(egress_family)})</div>
    </div>
"""
    else:
        address_card = None  # filled from the template block below
    fallback_blocks = ""
    if conn.get("tailscale"):
        fallback_blocks += f"""
      <div style="font-size:13px;color:var(--muted);line-height:1.7;margin-top:10px">
        <strong style="color:var(--txt)">2. On your tailnet:</strong>
      </div>
      <pre class="cmd" id="tsCmd">{_esc(conn.get('tailscale'))}</pre>
      <button type="button" class="copy" onclick="gwCopy(document.getElementById('tsCmd').innerText,'Tailnet command',this)">Copy tailnet command</button>"""
    if conn.get("cloudflared"):
        fallback_blocks += f"""
      <div style="font-size:13px;color:var(--muted);line-height:1.7;margin-top:10px">
        <strong style="color:var(--txt)">3. Cloudflare fallback:</strong>
        client needs <span class="mono" style="color:#a5f3fc">cloudflared</span>. Run:
      </div>
      <pre class="cmd" id="cfCmd">{_esc(conn.get('cloudflared'))}</pre>
      <button type="button" class="copy" onclick="gwCopy(document.getElementById('cfCmd').innerText,'Cloudflare command',this)">Copy fallback command</button>"""
    if address_card is None:
        address_card = f"""
    <div class="card">
      <h2>Static address &amp; IPv6 <span class="ar">· العنوان الثابت وعنوان IPv6</span></h2>
      <div class="big" id="sshHost">{_esc(ssh_host)}</div>
      <button type="button" class="copy" onclick="gwCopy(document.getElementById('sshHost').innerText,'SSH host',this)">Copy SSH host</button>
      <div class="sub" style="margin-top:4px">SSH over Cloudflare Tunnel (standard port 22 on the client; TLS 443 to Cloudflare edge)</div>
      <span class="lbl">Edge IPv6 <span class="ar">(IPv6 للطرف الثابت)</span></span>
      <div class="addr">{_esc(v6_main)}</div>
      <div class="addr" style="font-size:12px;color:var(--muted)">{_esc(v6_all)}</div>
      <span class="lbl">Edge IPv4</span>
      <div class="addr">{_esc(v4_all)}</div>
      <span class="lbl">Container IPv6 · egress</span>
      <div class="addr">{_esc(cont_v6_txt)} · egress {_esc(egress)} ({_esc(egress_family)})</div>
      <span class="lbl">Web status page</span>
      <div class="addr">https://{_esc(web_host)}</div>
    </div>
"""
    signup_card = "" if child else f"""    <section class="landing-section"><div class="card" id="signup">
      <h2>Get an account <span class="ar">· طلب حساب</span></h2>
      <div class="sub" style="line-height:1.7;margin-bottom:10px">
        Want the panel (SSH VPS + bot hosting)? <a href="/register">Register a panel account</a> instead.
        This form requests an isolated SSH account with your public key. This only sends a
        request — an admin must approve it before you can log in. This signup
        form is key-only (no root); panel SSH VPS accounts can also use a
        password. Generate a key with
        <span class="mono" style="color:#a5f3fc">ssh-keygen -t ed25519</span> and paste the
        <span class="mono">.pub</span> line below (never your private key).
      </div>
      <form id="signupForm" method="post" action="/signup" novalidate data-max-quota="{_esc(C.SIGNUP_MAX_QUOTA_MB)}">
        <label class="lbl" for="suName" style="margin-top:0">Username</label>
        <input id="suName" class="inp" name="name" pattern="[a-z_][a-z0-9_-]{{0,31}}"
               title="lowercase letters/digits/_/-" placeholder="e.g. dev_user" required
               style="margin-top:6px" autocomplete="username" aria-describedby="suNameErr">
        <div class="field-error" id="suNameErr" role="alert"></div>
        <label class="lbl" for="suKey">SSH public key</label>
        <textarea id="suKey" class="inp" name="pubkey" required maxlength="4096"
                  placeholder="ssh-ed25519 AAAA... you@host" style="margin-top:6px" aria-describedby="suKeyErr"></textarea>
        <div class="field-error" id="suKeyErr" role="alert"></div>
        <label class="lbl" for="suQuota">Quota request (MB, optional, max {_esc(C.SIGNUP_MAX_QUOTA_MB)})</label>
        <input id="suQuota" class="inp" name="quota_mb" type="number" min="1"
               max="{_esc(C.SIGNUP_MAX_QUOTA_MB)}" placeholder="default"
               style="margin-top:6px;max-width:180px" aria-describedby="suQuotaErr">
        <div class="field-error" id="suQuotaErr" role="alert"></div>
        <div style="margin-top:12px">
          <button type="submit" class="btn pr" id="suSubmit">Request account</button>
        </div>
        <div id="suMsg" class="msg" role="status"></div>
      </form>
    </div></section>

"""
    body = f"""
{gwui.topnav('home')}
<div class="wrap">
  {gwpanel.render_landing_hero()}

  <section class="landing-section" id="status">
    <header class="pagehead" style="margin-top:0">
      <div>
        <h2 style="font-size:22px;margin:0">Live status <span class="ar">· الحالة المباشرة</span></h2>
        <div class="sub">{_esc(relay_txt)} · {_esc(len(users))} isolated account(s) ·
        {_esc(web_host if child else ssh_host)} · self-repairing</div>
      </div>
      {status_pill}
    </header>
    <div class="grid2">
    {address_card}
    <div class="card" id="connect">
      <h2>SSH connection <span class="ar">· طريقة الاتصال</span></h2>
      <div style="font-size:13px;color:var(--muted);line-height:1.7">
        <strong style="color:var(--txt)">1. Termius easy connect (recommended):</strong>
        no Tailscale app, no cloudflared on your PC/phone. Add a host in Termius:
      </div>
      <pre class="cmd" id="termiusBlock">{termius_block}</pre>
      <button type="button" class="copy" onclick="gwCopy(document.getElementById('termiusBlock').innerText,'Termius settings',this)">Copy Termius settings</button>
      <div style="font-size:12px;color:var(--muted);line-height:1.6">{termius_note}</div>
      <div style="font-size:12.5px;color:var(--muted);line-height:1.7;margin-top:8px">{endpoint_note}</div>
      <pre class="cmd" id="sshcmd">{_esc(conn.get('ssh'))}</pre>
      <button type="button" class="copy" onclick="gwCopy(document.getElementById('sshcmd').innerText,'SSH command',this)">Copy command</button>
      {fallback_blocks}
      <div class="sub" style="margin-top:12px;line-height:1.7">
        Authentication: SSH password or public key (root disabled). Panel login can add 2FA.<br>
        Every account is isolated in its own home with forwarding disabled.<br>
        Tools preinstalled: neofetch (gw-neofetch), git, curl, wget, nano, vim, htop, zip, python3+pip, node+npm.
        No apt/sudo inside — use <span class="mono">pip install --user</span> / <span class="mono">npm --prefix ~/.local</span>.
      </div>
      <span class="lbl">Host key fingerprint</span>
      <div class="addr" id="hostFp" style="font-size:12px">{_esc(fp)}</div>
      <button type="button" class="copy" onclick="gwCopy(document.getElementById('hostFp').innerText,'Host key fingerprint',this)">Copy fingerprint</button>
    </div>
    </div>

    <details class="card">
      <summary>Server details — resources, accounts &amp; health</summary>
      <div class="grid2">
      <div>
        <h2 style="margin-top:14px">Resources <span class="ar">· الموارد</span></h2>
        <div class="stats">
          <div class="stat"><div class="k">CPU</div><div class="v">{_esc(res.get('cpu_count', '?'))} vCPU</div><div class="s">{_esc(res.get('plan_name') or res.get('specs_label') or 'allocated')} · load {load[0]} · {load[1]} · {load[2]}</div></div>
          <div class="stat"><div class="k">Uptime</div><div class="v">{_esc(C.format_duration(res.get('uptime_seconds', 0)))}</div><div class="s">{_esc(res.get('kernel', '?'))}</div></div>
          <div class="stat full"><div class="row"><span class="k">Memory</span><span class="mono" style="font-size:12px">{_esc(mem.get('used_mb', 0))} / {_esc(mem.get('total_mb', 0))} MB · {_esc(mem.get('percent', 0))}%</span></div>{_meter(mem.get('percent', 0))}</div>
          <div class="stat full"><div class="row"><span class="k">Disk {_esc(disk.get('mount', '/data'))}</span><span class="mono" style="font-size:12px">{_esc(disk.get('used_gb', 0))} / {_esc(disk.get('total_gb', 0))} GB · {_esc(disk.get('percent', 0))}%</span></div>{_meter(disk.get('percent', 0))}</div>
        </div>
        <div class="sub" style="margin-top:11px">{_esc(res.get('hostname', '?'))} · {_esc(res.get('cpu_model', '?'))} · Python {_esc(res.get('python', '?'))}</div>
      </div>
      <div>
        <h2 style="margin-top:14px">Isolated accounts &amp; quotas <span class="ar">· الحسابات والحصص</span></h2>
        <div class="users">{''.join(user_cards)}</div>
        <div class="sub" style="margin-top:11px;line-height:1.7">
          Per-file write limit + total-folder quota checked every {C.quota_interval_sec():g}s.
          Exceeding a quota ends the session; next login opens a restricted cleanup shell to delete files.
        </div>
      </div>
      </div>
      <h2 style="margin-top:16px">Health check &amp; auto-repair <span class="ar">· الفحص الدوري والإصلاح الذاتي</span></h2>
      <div class="tags">{components}</div>
      <div class="kv" style="margin-top:13px">
        <div class="k">Deep check interval</div><div>every {_esc(interval)} seconds (per-minute watchdog)</div>
        <div class="k">Last check</div><div class="mono">{_esc(last_check)}</div>
        <div class="k">Next check</div><div class="mono">{_esc(next_check)}</div>
        <div class="k">Checks / repairs</div><div class="mono">{_esc(checks)} checks · {_esc(repairs)} auto-repairs</div>
        <div class="k">Last repair</div><div>{_esc(repair_txt)}</div>
        <div class="k">Self-repair policy</div><div>Crashed components restarted within ~1s; hung/unready components restarted by the deep check.</div>
      </div>
    </details>
  </section>

  {gwpanel.render_landing_plans()}
  {gwpanel.render_landing_dedicated()}
  {gwpanel.render_landing_how()}
  {gwpanel.render_landing_features()}
  {signup_card}
  {gwpanel.render_landing_faq()}

  <div class="sub" style="text-align:center;margin-top:18px">
    {_esc(ident['brand'])} v{_esc(gw.get('version', C.VERSION))} · live data refreshes every 15s ·
    {_esc(gw.get('generated_at', ''))}<br>
    Open-source trust: verify the host key fingerprint on first connect.</div>
  {gwui.footer()}
</div>
<script>{LANDING_JS}</script>
"""
    return (gwui.head(ident["brand"] + " · " + str(web_host if child else ssh_host))
            + "<body>" + body + "</body></html>")


# --------------------------------------------------------------------------- admin manager
ADMIN_JS = r"""
"use strict";
var TKEY = "gwAdminToken";
function $(id){return document.getElementById(id);}
function token(){return localStorage.getItem(TKEY)||"";}
function esc(s){var d=document.createElement("span");d.textContent=(s==null?"":String(s));return d.innerHTML.replace(/"/g,"&quot;").replace(/'/g,"&#39;");}
function fmtBytes(n){n=+n||0;if(!isFinite(n))return "?";var u=["B","KB","MB","GB","TB"];var i=0;while(n>=1024&&i<u.length-1){n/=1024;i++;}return n.toFixed(n<10&&i>0?1:0)+" "+u[i];}
function fmtDur(s){s=Math.max(0,Math.floor(+s||0));var d=Math.floor(s/86400);s%=86400;var h=Math.floor(s/3600);s%=3600;var m=Math.floor(s/60);var ss=s%60;if(d)return d+"d "+h+"h "+m+"m";if(h)return h+"h "+m+"m";if(m)return m+"m "+ss+"s";return ss+"s";}
function setMsg(txt,ok){var el=$("msg");el.textContent=txt||"";el.className="msg "+(ok?"ok":"err");}
function toast(txt,ok){setMsg(txt,ok===true);
  if(window.gwToast)gwToast(txt,ok===true?"ok":(ok===false?"err":"info"));
  setTimeout(function(){if($("msg").textContent===txt)$("msg").textContent="";},8000);}
function emptyRow(cols,title,hint){return "<tr><td colspan='"+cols+"'><div class='empty-state'><b>"+esc(title)+"</b>"+esc(hint||"")+"</div></td></tr>";}
function loadingRow(cols,label){return "<tr><td colspan='"+cols+"' class='sub'><span class='spinner'></span> "+esc(label||"Loading…")+"</td></tr>";}
function confirmDlg(m){return window.gwConfirm?gwConfirm(m):confirm(m);}
function busy(btn,label,work){return window.gwBusy?gwBusy(btn,label,work):Promise.resolve(work());}
function applyTableFilter(bodyId,searchId,filterId,emptyId){
  var body=$(bodyId);if(!body)return;
  var q=searchId&&$(searchId)?($(searchId).value||"").trim().toLowerCase():"";
  var f=filterId&&$(filterId)?($(filterId).value||""):"";
  var shown=0,total=0;
  Array.prototype.forEach.call(body.querySelectorAll("tr[data-search]"),function(tr){
    total++;
    var hit=(!q||tr.dataset.search.indexOf(q)>=0)&&(!f||(tr.dataset.status||"")===f||(tr.dataset.flags||"").split(" ").indexOf(f)>=0);
    tr.style.display=hit?"":"none";if(hit)shown++;
  });
  var empty=emptyId?$(emptyId):null;
  if(empty){empty.style.display=(total&&!shown)?"block":"none";
    if(total&&!shown)empty.innerHTML="<b>No matches</b>Nothing matches the current search/filter — clear it to see all "+total+".";}
}
var LIVE_ORDER={live:1,running:1,active:1,ready:1};
function updateSummary(){
  var users=window._panelUsers,orders=window._vpsOrders,servers=window._panelServers;
  if(users){var owners=users.filter(function(u){return u.is_owner;}).length;
    var susp=users.filter(function(u){return u.suspended;}).length;
    $("sumUsers").textContent=String(users.length);
    $("sumUsersSub").textContent=owners+" owner(s) · "+susp+" suspended";}
  if(orders){var live=orders.filter(function(o){return LIVE_ORDER[o.status];});
    var rev=live.reduce(function(a,o){return a+(+o.price_usd||0);},0);
    $("sumOrders").textContent=live.length+" / "+orders.length;
    $("sumOrdersSub").textContent="live / total dedicated orders";
    $("sumRevenue").textContent="$"+(Math.round(rev*100)/100);
    $("sumRevenueSub").textContent="est. per 30 days from live orders (comp = $0)";}
  if(servers){var bots=servers.filter(function(sv){return sv.type==="bot";});
    var running=bots.filter(function(sv){return LIVE_ORDER[sv.status]||sv.status==="started";}).length;
    $("sumBots").textContent=running+" / "+bots.length;
    $("sumBotsSub").textContent="bot servers running / total · "+servers.length+" panel servers";}
}
function adminRefresh(btn){
  return busy(btn,"Refreshing…",function(){
    return refreshStatus().then(refreshAdminUsers)
      .then(function(){toast("refreshed",true);})
      .catch(function(){toast("refresh failed — check connection",false);});
  });
}
function api(path,method,body){
  var h={"Content-Type":"application/json","X-Panel-Request":"1"};
  var t=token();if(t)h["X-Admin-Token"]=t;
  var o={method:method||"GET",headers:h};
  if(body!==undefined)o.body=JSON.stringify(body);
  return fetch(path,o).then(function(r){
    return r.json().catch(function(){return null;}).then(function(j){return{status:r.status,doc:j||{}};});
  });
}
function showView(id,target){
  document.querySelectorAll(".view").forEach(function(v){v.classList.remove("on");});
  document.querySelectorAll(".nav a[data-view]").forEach(function(a){
    a.classList.toggle("on",a.dataset.view===id&&(!target||a.dataset.target===target));});
  var v=$("view-"+id);if(v)v.classList.add("on");
  if(target){var t=$(target);if(t)setTimeout(function(){t.scrollIntoView({behavior:"smooth",block:"start"});},30);}
  if(id==="logs")loadLogs();
  if(id==="users")refreshAdminUsers();
  if(id==="processes")loadProcesses();
}
function meterPct(p){var c=p>=90?"bad":(p>=75?"warn":"");return '<div class="meter '+c+'"><span style="width:'+Math.min(100,p).toFixed(1)+'%"></span></div>';}
function renderStatus(s){
  var gw=s.gateway||{},h=s.health||{},comps=h.components||{},res=s.resources||{};
  var ok=!!h.ok;
  $("pill").className="pill "+(ok?"ok":"bad");
  $("pill").innerHTML='<span class="dot"></span>'+(ok?"HEALTHY":"DEGRADED / STARTING");
  $("sidePill").textContent=ok?"HEALTHY":"DEGRADED";
  $("sidePill").className="tag "+(ok?"ok":"bad");
  $("sideUp").textContent="up "+fmtDur(res.uptime_seconds||0);
  $("stChecks").textContent=h.checks!=null?String(h.checks):"–";
  $("stRepairs").textContent=h.repairs!=null?String(h.repairs):"–";
  $("stTunnels").textContent=(comps.cloudflared&&comps.cloudflared.connections!=null)?String(comps.cloudflared.connections):"–";
  $("stUptime").textContent=fmtDur(res.uptime_seconds||0);
  var rows=[["sshd",comps.sshd],["cloudflared",comps.cloudflared],["http",comps.http]];
  var ts=comps.tailscale;
  if(ts&&ts.configured)rows.push(["tailscale relay",ts]);
  var body="";
  rows.forEach(function(r){
    var name=r[0],c=r[1]||{};
    var alive=!!c.alive;
    body+="<tr><td><span class='dotsm"+(alive?"":" bad")+"'></span>"+esc(name)+"</td><td class='mono'>"+(c.pid!=null?String(c.pid):"—")+"</td><td>"+(c.restarts!=null?String(c.restarts):"0")+"</td><td class='mono' style='font-size:12px'>"+esc(c.last_restart||"—")+"</td><td>"+('<button class="btn" onclick="doRepair(\''+name+'\')">Restart</button>')+"</td></tr>";
  });
  $("compBody").innerHTML=body;
  var mem=res.memory||{},disk=res.disk||{};
  $("resBody").innerHTML=
    "<div class='stat'><div class='k'>CPU</div><div class='v'>"+esc(res.cpu_count||"?")+" vCPU</div><div class='s'>"+esc(res.plan_name||res.specs_label||"allocated")+" · load "+((res.load||[]).join(" · "))+"</div></div>"+
    "<div class='stat'><div class='k'>Uptime</div><div class='v'>"+fmtDur(res.uptime_seconds)+"</div><div class='s'>"+esc(res.kernel||"")+"</div></div>"+
    "<div class='stat full'><div class='row'><span class='k'>Memory</span><span class='mono' style='font-size:12px'>"+fmtBytes(mem.used_bytes)+" / "+fmtBytes(mem.total_bytes)+" · "+(mem.percent||0)+"%</span></div>"+meterPct(mem.percent||0)+"</div>"+
    "<div class='stat full'><div class='row'><span class='k'>Disk "+esc(disk.mount||"/data")+"</span><span class='mono' style='font-size:12px'>"+fmtBytes(disk.used_bytes)+" / "+fmtBytes(disk.total_bytes)+" · "+(disk.percent||0)+"%</span></div>"+meterPct(disk.percent||0)+"</div>";
  var lr=h.last_repair;
  $("repBody").innerHTML=(lr&&lr.component)?("<div class='mono'>"+esc(lr.at)+" · "+esc(lr.component)+" · "+esc(lr.reason||"")+" <span class='tag'>(via "+esc(lr.via||"auto")+")</span></div>"):'<div class="sub">no repairs needed yet</div>';
  $("chkBody").innerHTML=
    "<div class='kv'>"+
    "<div class='k'>Deep check</div><div>every "+esc(h.interval_sec||60)+"s · checks "+(h.checks!=null?h.checks:0)+" · repairs "+(h.repairs!=null?h.repairs:0)+"</div>"+
    "<div class='k'>Last check</div><div class='mono'>"+esc(h.last_check_iso||"pending")+"</div>"+
    "<div class='k'>Next check</div><div class='mono'>"+esc(h.next_check_iso||"pending")+"</div>"+
    "<div class='k'>Host key</div><div class='mono' style='font-size:12px'>"+esc(s.host_key_fingerprint||"(starting)")+"</div>"+
    "<div class='k'>Quota monitor</div><div>every "+esc((h.quota||{}).interval_sec||2)+"s · over quota: "+esc(((h.quota||{}).over_quota||[]).join(", ")||"none")+"</div>"+
    "</div>";
  var net=s.network||{};
  var relay=s.relay||{}, tsr=relay.tailscale||{}, connInfo=relay.connect||{};
  var term=connInfo.termius||{}, pg=relay.pinggy||{};
  var conn="";
  conn+="<span class='lbl'>1. Termius easy connect (no Tailscale/cloudflared app)</span>"+
    (term.host?"<span class='tag ok'>public relay ready</span> ":"<span class='tag'>public endpoint starting…</span> ")+
    (pg.error?"<span class='tag bad'>"+esc(pg.error)+"</span>":"")+
    (term.host
      ? "<pre class='cmd'>Host: "+esc(term.host)+"\nPort: "+esc(term.port)+"\nUsername: &lt;username&gt;\nAuth: SSH password or key</pre>"+
        "<pre class='cmd' id='cmd1'>"+esc(connInfo.ssh||"")+"</pre>"+
        "<button type='button' class='copy' onclick=\"gwCopy(document.getElementById('cmd1').innerText,'SSH command',this)\">Copy SSH command</button>"
      : "<pre class='cmd'>"+esc(term.note||"public endpoint starting…")+"</pre>")+
    (term.note?"<div class='sub'>"+esc(term.note)+"</div>":"");
  if(connInfo.tailscale)conn+="<span class='lbl'>2. On your tailnet</span><pre class='cmd' id='cmd2'>"+esc(connInfo.tailscale)+"</pre>"+
    "<button type='button' class='copy' onclick=\"gwCopy(document.getElementById('cmd2').innerText,'Tailnet command',this)\">Copy tailnet command</button>";
  if(connInfo.cloudflared)conn+="<span class='lbl'>3. Cloudflare fallback (needs cloudflared on client)</span>"+
    "<pre class='cmd' id='cmd3'>"+esc(connInfo.cloudflared)+"</pre>"+
    "<button type='button' class='copy' onclick=\"gwCopy(document.getElementById('cmd3').innerText,'Cloudflare command',this)\">Copy fallback command</button>"+
    "<div class='sub'>or local listener: cloudflared access tcp --hostname "+esc(gw.ssh_host||"")+" --url 127.0.0.1:2222 then Termius 127.0.0.1:2222</div>";
  conn+="<span class='lbl'>SSH address</span><div class='addr'>"+esc(gw.ssh_host||"")+
    (gw.is_child?(" (Termius relay"+(gw.ssh_port?(", port "+esc(gw.ssh_port)):"")+")")
                :" (port 22 via Cloudflare Tunnel)")+"</div>";
  conn+="<span class='lbl'>Web</span><div class='addr'>https://"+esc(gw.web_host||"")+"</div>";
  conn+="<span class='lbl'>Edge IPv6 / IPv4</span><div class='addr'>"+esc((net.edge_ipv6||[]).join(", ")||"—")+" · "+esc((net.edge_ipv4||[]).join(", ")||"—")+"</div>";
  conn+="<span class='lbl'>Host key fingerprint</span><div class='addr' style='font-size:12px'>"+esc(s.host_key_fingerprint||"(starting)")+"</div>";
  $("connBody").innerHTML=conn;
}
function refreshAdminUsers(){
  loadSignupRequests();
  loadPanelAdmin();
  api("/admin/users").then(function(r){
    if(r.status===404){$("uNote").innerHTML="<div class='empty-state'><b>Admin API disabled</b>Log in as panel owner, or set GATEWAY_ADMIN_TOKEN and enter it in the sidebar.</div>";$("uBody").innerHTML="";return;}
    if(r.status===403){$("uNote").innerHTML="<div class='empty-state'><b>Forbidden</b>Log in as panel owner, or enter the correct admin token in the sidebar.</div>";$("uBody").innerHTML="";return;}
    if(r.status!==200){$("uNote").innerHTML="";return;}
    var doc=r.doc,env=new Set(doc.env_users||[]);
    var body="";
    (doc.users||[]).forEach(function(u){
      var isEnv=env.has(u.name);
      var st=u.over_quota?"<span class='tag bad'>OVER QUOTA</span>":(u.cleanup_active?"<span class='tag bad'>CLEANUP SHELL</span>":"<span class='tag ok'>within quota</span>");
      body+="<tr data-search='"+esc((u.name+" "+(isEnv?"env":"")+" "+(u.over_quota?"over quota":"within quota")).toLowerCase())+"' data-status='"+(u.over_quota?"over_quota":"active")+"'><td><b class='mono'>"+esc(u.name)+"</b> "+(isEnv?"<span class='tag'>env</span>":"")+"</td>"+
        "<td class='mono'>"+u.quota_mb+" MB</td>"+
        "<td style='min-width:140px'><span class='mono' style='font-size:12px'>"+fmtBytes(u.used_bytes)+" · "+(u.percent||0)+"%</span><div>"+meterPct(u.percent||0)+"</div></td>"+
        "<td class='mono' style='font-size:12px'>"+(u.pubkeys||[]).length+" key(s)"+(u.password_login?" + password":"")+"</td>"+
        "<td>"+st+"</td>"+
        "<td style='white-space:nowrap'>"+
          (isEnv?"<span class='sub' style='font-size:12px'>edit via Render env</span>":
            "<button class='btn' onclick='editUser(\""+esc(u.name)+"\")'>Edit</button> "+
            "<button class='btn dng' onclick='delUser(\""+esc(u.name)+"\")'>Delete</button>")+"</td></tr>";
    });
    $("uBody").innerHTML=body||emptyRow(6,"No SSH users yet","Add one with the Add user form below, or approve a signup request.");
    window._adminUsers=doc.users||[];$("uNote").innerHTML="";
    applyTableFilter("uBody","uSearch",null,"uEmpty");
  });
}
function loadSignupRequests(){
  api("/admin/signup-requests").then(function(r){
    if(r.status===404){$("sBody").innerHTML="<tr><td colspan='5' class='sub'>admin API disabled — owner login or admin token required</td></tr>";return;}
    if(r.status===403){$("sBody").innerHTML="<tr><td colspan='5' class='sub'>forbidden — owner login or admin token required</td></tr>";return;}
    if(r.status!==200)return;
    var reqs=(r.doc||{}).requests||[];
    var body="";
    reqs.forEach(function(q){
      body+="<tr data-search='"+esc(String(q.name).toLowerCase())+"'><td><b class='mono'>"+esc(q.name)+"</b></td>"+
        "<td class='mono'>"+q.quota_mb+" MB</td>"+
        "<td class='mono' style='font-size:12px'>"+(q.pubkeys||[]).length+" key(s)</td>"+
        "<td class='mono' style='font-size:12px'>"+esc(q.created_at||"—")+"</td>"+
        "<td style='white-space:nowrap'>"+
          "<button class='btn pr' onclick='decideSignup(\""+esc(q.name)+"\",true)'>Approve</button> "+
          "<button class='btn dng' onclick='decideSignup(\""+esc(q.name)+"\",false)'>Reject</button></td></tr>";
    });
    $("sBody").innerHTML=body||emptyRow(5,"No pending signup requests","Public Get-an-account requests will appear here for approval.");
    applyTableFilter("sBody","sSearch",null,"sEmpty");
  });
}
function decideSignup(name,approve){
  if(!confirmDlg((approve?"Approve":"Reject")+" signup request for '"+name+"'?"))return;
  api("/admin/signup-requests/"+(approve?"approve":"reject"),"POST",{name:name}).then(function(r){
    var d=r.doc||{};
    if(r.status===200&&d.ok){toast(name+" "+d.status+(approve?" — sshd restarting (~1s)":""),true);loadSignupRequests();refreshAdminUsers();}
    else setMsg("HTTP "+r.status+": "+(d.error||"failed"),false);
  });
}
function editUser(name){
  var u=(window._adminUsers||[]).find(function(x){return x.name===name;});
  if(!u)return;
  showView("users");
  $("fEdit").value=u.name;
  $("fName").value=u.name;$("fName").disabled=true;
  $("fKeys").value=(u.pubkeys||[]).join("\n");
  $("fPw").value="";$("fGenPw").checked=false;$("fDisablePw").checked=false;
  $("fPwNote").textContent=u.password_login
    ?"Password login ON — enter a new password to change it, or tick disable."
    :"Password login OFF (key only) — set a password to enable Termius user+pass.";
  $("fQuota").value=u.quota_mb;
  $("fTitle").textContent="Update user · "+u.name;
  $("fSubmit").textContent="Save changes";
}
function resetForm(){
  $("fEdit").value="";$("fName").disabled=false;$("fKeys").value="";$("fQuota").value="";
  $("fPw").value="";$("fGenPw").checked=false;$("fDisablePw").checked=false;$("fPwNote").textContent="";
  $("fTitle").textContent="Add user";$("fSubmit").textContent="Create user";setMsg("");
}
function submitUser(){
  if($("fSubmit").dataset.gwBusy==="1")return;
  var name=$("fName").value.trim().toLowerCase();
  var keys=$("fKeys").value.trim();
  var quota=$("fQuota").value.trim();
  var body={name:name};
  if(keys||!$("fEdit").value)body.pubkeys=keys;
  if(quota)body.quota_mb=parseInt(quota,10);
  if($("fPw").value)body.password=$("fPw").value;
  if($("fGenPw").checked)body.generate_password=true;
  if($("fDisablePw").checked)body.disable_password=true;
  if(!name){toast("enter a username first",false);$("fName").focus();return;}
  if($("fEdit").value&&!keys&&!quota&&!body.password&&!body.generate_password&&!body.disable_password){toast("nothing to update",false);return;}
  busy($("fSubmit"),$("fEdit").value?"Saving…":"Creating…",function(){
    return api("/admin/users","POST",body).then(function(r){
      var d=r.doc||{};
      if(r.status===200&&d.ok){
        toast((d.user)+" saved — sshd restarting (~1s)",true);
        var gen=d.generated_password,user=d.user;
        resetForm();
        if(gen)showGeneratedPw("fOut",user,gen,"Generated SSH password");
        refreshStatus();refreshAdminUsers();
      }else{
        toast("HTTP "+r.status+": "+(d.error||d.message||"unknown error"),false);
      }
    }).catch(function(){toast("network error — user not saved",false);});
  });
}
function delUser(name){
  if(!confirmDlg("Remove SSH user '"+name+"'?\nTheir home data folder is kept on disk."))return;
  api("/admin/users?name="+encodeURIComponent(name),"DELETE").then(function(r){
    var d=r.doc||{};
    if(r.status===200&&d.ok){toast(name+" removed — home data kept on disk",true);refreshAdminUsers();}
    else setMsg("HTTP "+r.status+": "+(d.error||"delete failed"),false);
  });
}
function doRepair(comp){
  api("/admin/repair?component="+encodeURIComponent(comp),"POST",{}).then(function(r){
    var d=r.doc||{};
    if(r.status===200&&d.ok)toast(comp+" "+(d.message||""),true);
    else setMsg(comp+": "+(d.message||"HTTP "+r.status),false);
  });
}
function loadLogs(btn){
  var f=$("logFile").value,n=$("logN").value||"300";
  $("logBox").innerHTML="<span class='spinner'></span> loading…";
  return busy(btn,"Loading…",function(){return api("/admin/logs?file="+encodeURIComponent(f)+"&n="+encodeURIComponent(n)).then(function(r){
    var d=r.doc||{};
    if(r.status===403){$("logBox").textContent="forbidden — owner login or admin token required";return;}
    if(r.status===404){$("logBox").textContent="admin API disabled — owner login or admin token required";return;}
    var lines=d.lines||[];
    $("logBox").textContent=lines.length?lines.join("\n"):"(empty "+d.file+")";
  });});
}
function loadProcesses(btn){
  if(!$("procBody").querySelector("tr[data-search]"))$("procBody").innerHTML=loadingRow(8,"Loading processes…");
  return busy(btn,"Refreshing…",function(){return api("/admin/processes").then(function(r){
    var d=r.doc||{};
    if(r.status===403){$("procBody").innerHTML="<tr><td colspan='8' class='sub'>forbidden — owner login or admin token required</td></tr>";return;}
    if(r.status===404){$("procBody").innerHTML="<tr><td colspan='8' class='sub'>admin API disabled — owner login or admin token required</td></tr>";return;}
    window._procs=d.processes||[];
    renderProcTable();
  });});
}
function renderProcTable(){
  var procs=window._procs||[];
  var f=($("procFilter").value||"").toLowerCase();
  var managedOnly=$("procManaged").checked;
  var body="";
  procs.forEach(function(p){
    if(f&&(p.cmdline||"").toLowerCase().indexOf(f)<0)return;
    if(managedOnly&&!p.managed)return;
    var mark=p.managed?"<span class='tag ok'>managed</span>":"<span class='tag'>host</span>";
    var hl=(+p.cpu_seconds)>60?" style='border-left:3px solid #f59e0b'":"";
    body+="<tr data-search='"+esc((p.cmdline||"").toLowerCase())+"'"+hl+"><td class='mono'>"+p.pid+"</td><td class='mono' style='font-size:12px'>"+(p.uid!=null?p.uid:"—")+"</td><td>"+esc(p.state)+"</td><td class='mono' style='font-size:12px'>"+p.cpu_seconds+"</td><td class='mono' style='font-size:12px'>"+p.rss_mb+"</td><td style='font-size:12px'>"+(p.age_seconds!=null?fmtDur(p.age_seconds):"—")+"</td><td class='mono' style='font-size:12px;max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap' title=''>"+esc(p.cmdline)+"</td><td style='white-space:nowrap'>"+mark+"</td></tr>";
  });
  $("procBody").innerHTML=body||emptyRow(8,"No processes match","Clear the filter, or refresh to reload the process list.");
}
function saveToken(){localStorage.setItem(TKEY,$("tokIn").value.trim());toast("token saved",true);refreshAdminUsers();}
function clearToken(){localStorage.removeItem(TKEY);$("tokIn").value="";toast("token cleared",true);refreshAdminUsers();}
function refreshStatus(){return fetch("/api/status").then(function(r){return r.json();}).then(function(s){window._status=s;renderStatus(s);});}
function loadPanelAdmin(){
  api("/admin/panel/users").then(function(r){
    if(r.status!==200){$("pBody").innerHTML=emptyRow(6,"Panel users unavailable","HTTP "+r.status+" — owner login or admin token required.");return;}
    window._panelUsers=r.doc.users||[];updateSummary();
    var body="";
    (r.doc.users||[]).forEach(function(u){
      var actions;
      if(u.is_owner){
        actions="<span class='tag ok'>Owner</span> <span class='sub'>unlimited · protected</span>"+
          (u.twofa_enabled?" <button class='btn dng' onclick='resetPanel2fa(\""+esc(u.username)+"\")'>Reset 2FA</button>":"");
      }else{
        actions="<span class='sub'>Assign plan:</span> <select class='inp' style='width:auto;display:inline-block' id='plan-"+esc(u.username)+"'>"+
        ["free","starter","premium","plus"].map(function(pl){
          return "<option value='"+pl+"'"+(u.stored_plan===pl?" selected":"")+">"+pl+"</option>";}).join("")+
        "</select> <input class='inp' style='width:70px;display:inline-block' type='number' min='1' value='30' title='days' id='days-"+esc(u.username)+"'> <span class='sub'>days</span>"+
        " <button class='btn pr' onclick='setPanelPlan(\""+esc(u.username)+"\")'>Apply plan</button> "+
        "<button class='btn "+(u.suspended?"":"dng")+"' onclick='suspendPanelUser(\""+esc(u.username)+"\","+(u.suspended?"false":"true")+")'>"+
        (u.suspended?"Unsuspend":"Suspend")+"</button> "+
        (u.twofa_enabled?"<button class='btn dng' onclick='resetPanel2fa(\""+esc(u.username)+"\")'>Reset 2FA</button> ":"")+
        "<button class='btn dng' onclick='deletePanelUser(\""+esc(u.username)+"\")'>Delete user</button>";
      }
      var flags=[u.is_owner?"owner":"",u.suspended?"suspended":"active",u.twofa_enabled?"2fa":"no2fa",String(u.stored_plan||u.plan_label||"").toLowerCase()].join(" ");
      body+="<tr data-search='"+esc((u.username+" "+(u.plan_label||"")+" "+flags).toLowerCase())+"' data-status='"+(u.suspended?"suspended":"active")+"' data-flags='"+esc(flags)+"'><td><b class='mono'>"+esc(u.username)+"</b>"+
        (u.is_owner?" <span class='tag ok'>Owner</span>":"")+
        (u.created_at?"<div class='sub'>since "+esc(String(u.created_at).slice(0,10))+"</div>":"")+"</td><td>"+esc(u.plan_label)+
        (u.plan_expires?"<div class='sub'>expires "+new Date(u.plan_expires*1000).toLocaleDateString()+"</div>":"")+"</td>"+
        "<td class='mono'>"+u.servers_used+"/"+u.limits.servers+" servers</td>"+
        "<td class='mono'>"+fmtBytes(u.usage_bytes)+" / "+u.limits.quota_mb+" MB</td>"+
        "<td>"+(u.suspended?"<span class='tag bad'>suspended</span>":"<span class='tag ok'>active</span>")+
        (u.twofa_enabled?" <span class='tag ok'>2FA</span>":" <span class='sub'>no 2FA</span>")+"</td>"+
        "<td style='white-space:nowrap'>"+actions+"</td></tr>";
    });
    $("pBody").innerHTML=body||emptyRow(6,"No panel users yet","Create one with the Create panel user form below.");
    applyTableFilter("pBody","pSearch","pFilter","pEmpty");
    var dl=$("panelUserList");
    if(dl)dl.innerHTML=(r.doc.users||[]).map(function(u){
      return "<option value='"+esc(u.username)+"'>";}).join("");
  });
  api("/admin/panel/servers").then(function(r){
    if(r.status!==200)return;
    window._panelServers=r.doc.servers||[];updateSummary();
    var body="";
    (r.doc.servers||[]).forEach(function(sv){
      body+="<tr data-search='"+esc((sv.name+" "+sv.owner+" "+sv.type+" "+sv.status).toLowerCase())+"'><td><b>"+esc(sv.name)+"</b><div class='sub mono'>"+esc(sv.owner)+"</div></td>"+
        "<td>"+esc(sv.type)+(sv.template?" · "+esc(sv.template):"")+"</td><td>"+esc(sv.status)+"</td>"+
        "<td style='white-space:nowrap'>"+(sv.type==="bot"?"<button class='btn' onclick='panelServerAction(\""+sv.id+"\",\"stop\")'>Stop</button> ":"")+
        "<button class='btn dng' onclick='panelServerAction(\""+sv.id+"\",\"delete\")'>Delete</button></td></tr>";
    });
    $("psBody").innerHTML=body||emptyRow(4,"No panel servers yet","Bot / SSH VPS servers created in the panel will appear here.");
  });
  loadVpsOrders();
}
function loadVpsOrders(){
  api("/admin/panel/vps-orders").then(function(r){
    if(r.status!==200){$("vpsBody").innerHTML=emptyRow(6,"Dedicated orders unavailable","HTTP "+r.status+" — owner login or admin token required.");return;}
    var d=r.doc||{};
    window._vpsOrders=d.orders||[];updateSummary();
    $("vpsWarn").innerHTML="<b>⚠ Cost warning:</b> "+esc(d.warning||"")+
      (d.render_configured?"":" <b>RENDER_API_KEY / RENDER_OWNER_ID not set — buys wait as awaiting_setup.</b>");
    var specSel=$("avSpec"),diskSel=$("avDisk");
    if(specSel&&d.catalog){
      var cur=specSel.value;
      specSel.innerHTML=Object.keys(d.catalog).map(function(k){
        var s=d.catalog[k];
        return "<option value='"+esc(k)+"'>"+esc(s.label)+" — "+esc(s.cpu)+" · "+
          esc(s.ram_mb)+" MB · $"+esc(s.price_usd)+"/30d</option>";}).join("");
      if(cur)specSel.value=cur;
    }
    if(diskSel&&d.disk_choices_gb){
      var curDisk=diskSel.value;
      diskSel.innerHTML=d.disk_choices_gb.map(function(g){
        return "<option value='"+g+"'>"+g+" GB disk</option>";}).join("");
      if(curDisk)diskSel.value=curDisk;
    }
    var body="";
    (d.orders||[]).forEach(function(o){
      var actions="";
      if(o.status==="pending_payment"||o.status==="awaiting_setup"||o.status==="failed")
        actions+="<button class='btn pr' onclick='vpsAction(\""+o.id+"\",\"approve\")'>Approve / provision</button> ";
      if(o.status!=="deleted"){
        actions+="<button class='btn' onclick='vpsAction(\""+o.id+"\",\"refresh\")'>Refresh</button> ";
        if(o.status==="suspended")
          actions+="<button class='btn pr' onclick='vpsAction(\""+o.id+"\",\"resume\")'>Resume</button> ";
        else if(o.render_service_id)
          actions+="<button class='btn dng' onclick='vpsAction(\""+o.id+"\",\"suspend\")'>Suspend</button> ";
        actions+="<button class='btn dng' onclick='vpsAction(\""+o.id+"\",\"delete\")'>Delete service</button>";
      }
      body+="<tr data-search='"+esc((o.user+" "+o.ssh_username+" "+(o.label||o.plan||"")+" "+o.status).toLowerCase())+"' data-status='"+esc(o.status)+"'><td><b class='mono'>"+esc(o.user)+"</b><div class='sub mono'>ssh: "+esc(o.ssh_username)+"</div></td>"+
        "<td>"+esc(o.label||o.plan)+"<div class='sub'>"+esc(o.cpu)+" · "+esc(o.ram_mb)+" MB · "+esc(o.disk_gb)+" GB</div></td>"+
        "<td>$"+esc(o.price_usd)+"<div class='sub'>Render cost ~$"+esc(o.render_cost_usd)+" + disk ~$"+esc(o.disk_cost_usd)+"</div></td>"+
        "<td>"+esc(o.status)+(o.error?"<div class='sub' style='color:var(--bad)'>"+esc(o.error)+"</div>":"")+"</td>"+
        "<td class='mono' style='font-size:12px'>"+(o.termius?esc(o.termius.host)+":"+esc(o.termius.port):"—")+
        (o.service_url?"<div><a href='"+esc(o.service_url)+"' target='_blank' rel='noopener'>instance</a></div>":"")+"</td>"+
        "<td style='white-space:nowrap'>"+actions+"</td></tr>";
    });
    $("vpsBody").innerHTML=body||emptyRow(6,"No dedicated VPS orders yet","Assign one with the form below, or orders appear here when customers buy.");
    applyTableFilter("vpsBody","vpsSearch","vpsFilter","vpsEmpty");
  });
}
function vpsAction(id,action){
  var body={};
  if(action==="delete"){
    if(!confirmDlg("Delete this dedicated VPS Render service? The customer's instance and disk are destroyed. This cannot be undone."))return;
    body.confirm=true;
  }
  if(action==="suspend"&&!confirm("Suspend this dedicated VPS?"))return;
  api("/admin/panel/vps/"+id+"/"+action,"POST",body).then(function(r){
    toast(r.doc.ok?action+" ok: "+(r.doc.order?r.doc.order.status:""):(r.doc.error||"failed"),r.doc.ok);
    loadVpsOrders();});
}
function setPanelPlan(name){
  var plan=$("plan-"+name).value;
  var days=parseInt(($("days-"+name)||{}).value||"30",10)||30;
  api("/admin/panel/users/plan","POST",{username:name,plan:plan,days:days}).then(function(r){
    toast(r.doc.ok?name+" -> "+plan+" ("+days+" days)":(r.doc.error||"failed"),r.doc.ok);loadPanelAdmin();});
}
function deletePanelUser(name){
  if(!confirmDlg("Delete panel user '"+name+"' completely?\nTheir bot servers are stopped and workspaces deleted, sessions revoked, and their SSH account removed (home data folder kept). This cannot be undone."))return;
  api("/admin/panel/users/delete","POST",{username:name,confirm:true}).then(function(r){
    toast(r.doc.ok?(r.doc.note||name+" deleted"):(r.doc.error||"failed"),r.doc.ok);loadPanelAdmin();refreshAdminUsers();});
}
function suspendPanelUser(name,suspended){
  if(!confirmDlg((suspended?"Suspend":"Unsuspend")+" panel user '"+name+"'?"))return;
  api("/admin/panel/users/suspend","POST",{username:name,suspended:suspended}).then(function(r){
    toast(r.doc.ok?name+(suspended?" suspended":" unsuspended"):(r.doc.error||"failed"),r.doc.ok);loadPanelAdmin();});
}
function resetPanel2fa(name){
  if(!confirmDlg("Reset 2FA for '"+name+"'? Their authenticator + recovery codes are cleared and sessions revoked."))return;
  api("/admin/panel/users/reset-2fa","POST",{username:name}).then(function(r){
    toast(r.doc.ok?name+" 2FA reset":(r.doc.error||"failed"),r.doc.ok);loadPanelAdmin();});
}
function showGeneratedPw(elId,username,password,label){
  var el=$(elId);if(!el)return;
  el.style.display="block";
  el.innerHTML="<b>"+esc(label)+" — save it now, shown once.</b>"+
    "<pre class='mono' style='margin:8px 0'>username: "+esc(username)+
    "\npassword: "+esc(password)+"</pre>"+
    "<button class='btn pr' onclick='copyGeneratedPw(this)'>Copy</button> "+
    "<button class='btn' onclick='downloadGeneratedPw(this)'>Download .txt</button>";
  el.dataset.username=username;el.dataset.password=password;el.dataset.label=label;
}
function copyGeneratedPw(btn){
  var el=btn.parentElement;
  var text="username: "+el.dataset.username+"\npassword: "+el.dataset.password+"\n";
  if(window.gwCopy)gwCopy(text,"Credentials",btn);
  else toast("copy unavailable — use Download",false);
}
function downloadGeneratedPw(btn){
  var el=btn.parentElement;
  var text=el.dataset.label+"\nusername: "+el.dataset.username+
    "\npassword: "+el.dataset.password+
    "\nSaved: "+new Date().toISOString()+"\nKeep this file safe.\n";
  var a=document.createElement("a");
  a.href=URL.createObjectURL(new Blob([text],{type:"text/plain"}));
  a.download="credentials-"+el.dataset.username+".txt";
  document.body.appendChild(a);a.click();a.remove();
  setTimeout(function(){URL.revokeObjectURL(a.href);},1000);
}
function createPanelUser(btn){
  var name=$("cuName").value.trim().toLowerCase();
  if(!/^[a-z_][a-z0-9_-]{0,31}$/.test(name)){toast("enter a valid username (lowercase, digits, _ or -)",false);$("cuName").focus();return;}
  if(!$("cuGenPw").checked&&$("cuPw").value.length<8){toast("panel password must be at least 8 characters, or tick Generate",false);$("cuPw").focus();return;}
  var plan=$("cuPlan").value;
  var body={username:name,plan:plan,
    days:parseInt($("cuDays").value||"30",10)||30,
    generate_password:$("cuGenPw").checked};
  if(!$("cuGenPw").checked)body.password=$("cuPw").value;
  if(plan==="owner"){
    if(!$("cuConfirmOwner").checked){
      toast("tick 'confirm owner' to create another owner",false);return;}
    if(!confirmDlg("Create '"+name+"' as OWNER with unlimited plan and full admin control?"))return;
    body.confirm=true;
  }
  busy(btn,"Creating…",function(){return api("/admin/panel/users/create","POST",body).then(function(r){
    var d=r.doc||{};
    if(d.ok){
      toast("user "+name+" created ("+plan+")",true);
      if(d.generated_password)
        showGeneratedPw("cuOut",name,d.generated_password,"Generated panel password");
      else{$("cuOut").style.display="block";
        $("cuOut").innerHTML="<b>User "+esc(name)+" created</b> with the password you set. "+
          "They log in at /login and can enable 2FA in their dashboard.";}
      $("cuPw").value="";
      loadPanelAdmin();
    }else toast(d.error||("HTTP "+r.status),false);
  }).catch(function(){toast("network error — user not created",false);});});
}
function assignVps(btn){
  var name=$("avUser").value.trim().toLowerCase();
  if(!name){toast("choose a panel user first",false);$("avUser").focus();return;}
  var body={username:name,plan:$("avSpec").value,
    disk_gb:parseInt($("avDisk").value||"5",10)||5,
    ssh_username:$("avSshUser").value.trim().toLowerCase()||name,
    pubkey:$("avKey").value.trim(),
    generate_password:$("avGenPw").checked,
    comp:$("avComp").checked,
    note:$("avNote").value.trim()};
  if(!$("avGenPw").checked&&$("avPw").value)body.password=$("avPw").value;
  if(!confirmDlg("Assign a dedicated VPS ("+$("avSpec").value+", "+body.disk_gb+
      " GB) to '"+name+"'? This creates a real paid Render service on your account."))return;
  busy(btn,"Assigning…",function(){return api("/admin/panel/vps/assign","POST",body).then(function(r){
    var d=r.doc||{};
    var o=d.order||{};
    if(d.ok||o.id){
      toast("VPS assigned to "+name+": "+(o.status||""),!!d.ok);
      if(d.generated_panel_password)toast("panel user "+name+" created — password shown below",true);
      if(d.generated_password)
        showGeneratedPw("avOut",o.ssh_username||name,d.generated_password+(d.generated_panel_password?"\nPanel login password: "+d.generated_panel_password:""),
                        "Generated SSH password for "+name+"'s dedicated VPS");
      else{$("avOut").style.display="block";
        $("avOut").innerHTML="<b>Dedicated VPS for "+esc(name)+"</b>: "+esc(o.status||"")+
          (o.error?" — "+esc(o.error):"")+
          ". Termius host/port appears in their dashboard and below after Refresh.";}
      $("avPw").value="";
      loadVpsOrders();
    }else toast(d.error||("HTTP "+r.status),false);
  }).catch(function(){toast("network error — VPS not assigned",false);});});
}
function panelServerAction(id,action){
  if(action==="delete"&&!confirm("Delete this panel server?"))return;
  api("/admin/panel/servers/"+id+"/"+action,"POST",{}).then(function(r){
    toast(r.doc.ok?action+" ok":(r.doc.error||"failed"),r.doc.ok);loadPanelAdmin();});
}
function init(){
  $("tokIn").value=token();
  document.querySelectorAll(".nav a[data-view]").forEach(function(a){a.addEventListener("click",function(e){e.preventDefault();showView(a.dataset.view,a.dataset.target);});});
  $("fCancel").addEventListener("click",resetForm);
  $("fForm").addEventListener("submit",function(e){e.preventDefault();submitUser();});
  refreshStatus().then(refreshAdminUsers).catch(function(){});
  setInterval(function(){refreshStatus().then(refreshAdminUsers).catch(function(){});},15000);
}
document.addEventListener("DOMContentLoaded",init);
"""


def render_admin(status: dict) -> str:
    """Hosted single-page admin manager for the gateway (token-gated API)."""
    gw = dict(status.get("gateway", {}) or {})
    ident, _ssh, _web = _identity_and_hosts(status)
    if ident["is_child"]:
        gw.update({"ssh_host": _ssh, "web_host": _web, "is_child": True,
                   "brand": ident["brand"], "name": ident["name"]})
        status = dict(status, gateway=gw)
    ts = status.get("relay", {}).get("tailscale", {}) or {}
    if ts.get("configured"):
        ts_note = (" · Tailscale relay ON: " + str(ts.get("address")) + " :443"
                   if ts.get("address") else " · Tailscale relay ON (bootstrapping)")
    else:
        ts_note = ""
    plan_options = "".join(
        f'<option value="{_esc(k)}"{" selected" if k == "premium" else ""}>'
        f"{_esc(v['label'])} — {v['servers']} server(s) · {v['quota_mb']} MB</option>"
        for k, v in gwpanel.PLANS.items())
    plan_options += ('<option value="owner">Owner — unlimited + full control</option>')
    relay_note = _esc(ts_note)
    try:
        initial = json.dumps(status).replace("</", "<\\/")
    except (TypeError, ValueError):
        initial = "{}"
    body = f"""
{gwui.topnav()}
<div class="wrap" style="max-width:1360px">
  <header class="pagehead">
    <div>
      <h1 style="font-size:26px">Admin · {gwui.brand_html()}</h1>
      <div class="sub">{_esc(ident['brand'] + ' manager' if ident['is_child'] else 'SSH Gateway Manager')} · {_esc(gw.get('web_host', ''))} · owner control for users, plans, dedicated VPS and diagnostics</div>
    </div>
    <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
      <span class="pill ok" id="pill"><span class="dot"></span>…</span>
      <a class="btn" href="/panel">Panel</a><a class="btn" href="/">Home</a>
      <button class="btn pr" id="adminRefresh" onclick="adminRefresh(this)">Refresh</button>
    </div>
  </header>

  <div class="layout">
    <aside class="side">
      <div class="brand">{gwui.brand_html()}</div>
      <nav class="nav" aria-label="Admin sections">
        <a href="#view-overview" data-view="overview" class="on">▣ Overview</a>
        <a href="#adminPanelUsers" data-view="users" data-target="adminPanelUsers">⛁ Panel users</a>
        <a href="#adminVpsOrders" data-view="users" data-target="adminVpsOrders">▦ Dedicated VPS orders</a>
        <a href="#adminSshUsers" data-view="users" data-target="adminSshUsers">⌁ SSH users</a>
        <a href="#adminSignups" data-view="users" data-target="adminSignups">✉ Signup requests</a>
        <a href="#view-processes" data-view="processes">⚙ Processes</a>
        <a href="#view-health" data-view="health">✚ Health &amp; Repairs</a>
        <a href="#view-logs" data-view="logs">☰ Logs / Diagnostics</a>
        <a href="#view-connection" data-view="connection">⇢ Connection Info</a>
        <a href="/panel">◈ Panel (Studio)</a>
        <a href="/">⌂ Home</a>
      </nav>
      <div class="tok">
        <span class="lbl" style="margin-top:0">Admin token</span>
        <input id="tokIn" class="inp" type="password" placeholder="GATEWAY_ADMIN_TOKEN" autocomplete="off" style="margin-top:7px">
        <div style="display:flex;gap:8px;margin-top:8px">
          <button class="btn pr" onclick="saveToken()" style="flex:1">Save</button>
          <button class="btn" onclick="clearToken()">Clear</button>
        </div>
        <div class="sub" style="font-size:11.5px;margin-top:8px;line-height:1.5">Optional if you are logged in as panel owner — owner session controls everything. Token is stored only in this browser (localStorage).</div>
      </div>
      <div style="margin-top:16px;border-top:1px solid var(--line);padding-top:12px">
        <span class="tag ok" id="sidePill">…</span>
        <div class="sub" id="sideUp" style="margin-top:7px">…</div>
      </div>
    </aside>

    <main>
      <div class="summary-grid" aria-label="Admin summary" style="margin-top:0">
        <div class="summary-card"><div class="k">Panel users</div><div class="v" id="sumUsers">–</div><div class="s" id="sumUsersSub">loading…</div></div>
        <div class="summary-card"><div class="k">Dedicated orders live / total</div><div class="v" id="sumOrders">–</div><div class="s" id="sumOrdersSub">loading…</div></div>
        <div class="summary-card"><div class="k">Est. revenue / 30 days</div><div class="v" id="sumRevenue">–</div><div class="s" id="sumRevenueSub">from live dedicated orders</div></div>
        <div class="summary-card"><div class="k">Bot servers running</div><div class="v" id="sumBots">–</div><div class="s" id="sumBotsSub">loading…</div></div>
      </div>
      <div id="msg" class="msg" role="status"></div>

      <section id="view-overview" class="view on">
        <div class="card2">
          <h2>Overview</h2>
          <div class="statgrid" style="margin-bottom:14px">
            <div class="stat"><div class="k">Health checks</div><div class="v" id="stChecks">–</div></div>
            <div class="stat"><div class="k">Auto-repairs</div><div class="v" id="stRepairs">–</div></div>
            <div class="stat"><div class="k">Tunnel connections</div><div class="v" id="stTunnels">–</div></div>
            <div class="stat"><div class="k">Uptime</div><div class="v" id="stUptime">–</div></div>
          </div>
          <table class="t"><thead><tr><th>Component</th><th>PID</th><th>Restarts</th><th>Last restart</th><th></th></tr></thead>
          <tbody id="compBody"><tr><td colspan="5" class="sub"><span class="spinner"></span> Loading components…</td></tr></tbody></table>
        </div>
        <div class="card2">
          <h2>Resources</h2>
          <div class="stats" id="resBody"><div class="skeleton" style="height:74px"></div><div class="skeleton" style="height:74px"></div></div>
        </div>
      </section>

      <section id="view-users" class="view">
        <div class="card2" id="adminPanelUsers">
          <h2>Panel users (VPS + bot hosting)</h2>
          <div class="toolbar">
            <input id="pSearch" class="inp search" type="search" placeholder="Search panel users by name or plan…" aria-label="Search panel users" oninput="applyTableFilter('pBody','pSearch','pFilter','pEmpty')">
            <select id="pFilter" class="inp" aria-label="Filter panel users" onchange="applyTableFilter('pBody','pSearch','pFilter','pEmpty')">
              <option value="">All users</option><option value="active">Active</option>
              <option value="suspended">Suspended</option><option value="owner">Owners</option>
              <option value="2fa">2FA on</option><option value="no2fa">No 2FA</option>
            </select>
          </div>
          <table class="t"><thead><tr><th>User</th><th>Plan</th><th>Servers</th><th>Storage</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody id="pBody"><tr><td colspan="6" class="sub"><span class="spinner"></span> Loading…</td></tr></tbody></table>
          <div class="empty-state" id="pEmpty" style="display:none;margin-top:10px"></div>
          <div class="sub" style="margin-top:10px">Owner (first registered user, or PANEL_OWNER_USERNAMES) has the unlimited Owner plan, full admin control from their panel login, and cannot be suspended, plan-set or deleted. Set plan activates a paid plan for the chosen days (manual payment). Suspend blocks login, stops bot servers and revokes sessions. Reset 2FA clears a locked-out user's authenticator + recovery codes and revokes sessions. Delete user stops/deletes their bot servers and workspaces, removes their SSH account (home data kept) and revokes sessions.</div>
        </div>
        <div class="card2">
          <h2>Create panel user (owner)</h2>
          <div class="sub" style="margin-bottom:10px">You create the account and assign the plan — no need for the customer to register. They log in at <span class="mono">/login</span> and can enable 2FA themselves. Creating another <b>owner</b> (unlimited + full admin control) needs your owner login (admin token cannot), the confirm tick, and — if <span class="mono">PANEL_OWNER_USERNAMES</span> is set — their name listed there.</div>
          <div class="frm">
            <div><label class="lbl" for="cuName" style="margin-top:0">Username</label><input id="cuName" class="inp" pattern="[a-z_][a-z0-9_-]{0,31}" placeholder="customer1"></div>
            <div><span class="lbl" style="margin-top:0">Panel password (min 8; or generate)</span>
            <input id="cuPw" class="inp" type="password" autocomplete="new-password" placeholder="set password">
            <label class="sub"><input type="checkbox" id="cuGenPw" checked> Generate password (shown once, copy/download)</label></div>
            <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:end">
              <div><span class="lbl" style="margin-top:0">Assign plan</span>
              <select id="cuPlan" class="inp" style="width:auto">{plan_options}</select></div>
              <div><span class="lbl" style="margin-top:0">Days</span><input id="cuDays" class="inp" type="number" min="1" max="3650" value="30" style="width:90px"></div>
              <label class="sub"><input type="checkbox" id="cuConfirmOwner"> Confirm owner creation</label>
            </div>
            <div><button type="button" class="btn pr" onclick="createPanelUser(this)">Create user + assign plan</button></div>
            <div id="cuOut" class="sub" style="display:none;border:1px solid var(--line);border-radius:11px;padding:12px"></div>
          </div>
        </div>
        <div class="card2" id="adminVpsOrders">
          <h2>Dedicated VPS orders (Render instances)</h2>
          <div class="sub" id="vpsWarn" style="margin-bottom:10px"><span class="spinner"></span> loading orders…</div>
          <div class="toolbar">
            <input id="vpsSearch" class="inp search" type="search" placeholder="Search orders by customer, SSH user or specs…" aria-label="Search dedicated VPS orders" oninput="applyTableFilter('vpsBody','vpsSearch','vpsFilter','vpsEmpty')">
            <select id="vpsFilter" class="inp" aria-label="Filter orders by status" onchange="applyTableFilter('vpsBody','vpsSearch','vpsFilter','vpsEmpty')">
              <option value="">All statuses</option><option value="live">Live</option>
              <option value="pending_payment">Pending payment</option>
              <option value="awaiting_setup">Awaiting setup</option>
              <option value="provisioning">Provisioning</option>
              <option value="suspended">Suspended</option>
              <option value="failed">Failed</option><option value="deleted">Deleted</option>
            </select>
          </div>
          <table class="t"><thead><tr><th>Customer</th><th>Specs</th><th>Price / cost</th><th>Status</th><th>Termius</th><th>Actions</th></tr></thead>
          <tbody id="vpsBody"><tr><td colspan="6" class="sub"><span class="spinner"></span> Loading…</td></tr></tbody></table>
          <div class="empty-state" id="vpsEmpty" style="display:none;margin-top:10px"></div>
          <div class="sub" style="margin-top:10px">Each order is a separate paid Render service on your account. Approve/provision creates it (when auto-provision is off or setup was missing); suspend/resume/delete act on the Render service. Delete destroys the instance + disk.</div>
        </div>
        <div class="card2">
          <h2>Assign dedicated VPS to a user (owner)</h2>
          <div class="sub" style="margin-bottom:10px">Give any panel user their own dedicated Render instance without the buy flow — bypasses the 1-per-customer limit. Comp by default (price recorded $0). This creates a real paid Render service on your account.</div>
          <div class="frm">
            <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:end">
              <div><span class="lbl" style="margin-top:0">Panel user</span>
              <input id="avUser" class="inp" list="panelUserList" placeholder="customer1" style="width:180px">
              <datalist id="panelUserList"></datalist></div>
              <div><span class="lbl" style="margin-top:0">Specs</span>
              <select id="avSpec" class="inp" style="width:auto"><option value="starter">Starter</option></select></div>
              <div><span class="lbl" style="margin-top:0">Disk</span>
              <select id="avDisk" class="inp" style="width:auto"><option value="5">5 GB disk</option></select></div>
              <div><span class="lbl" style="margin-top:0">SSH username (default = panel user)</span>
              <input id="avSshUser" class="inp" placeholder="same as panel user" style="width:180px"></div>
            </div>
            <div><span class="lbl" style="margin-top:0">SSH public key (optional if password set)</span>
            <textarea id="avKey" class="inp" placeholder="ssh-ed25519 AAAA... user@host"></textarea></div>
            <div><span class="lbl" style="margin-top:0">SSH password (min 12; or generate)</span>
            <input id="avPw" class="inp" type="password" autocomplete="new-password" placeholder="set SSH password">
            <label class="sub"><input type="checkbox" id="avGenPw" checked> Generate SSH password (shown once, copy/download)</label>
            <label class="sub" style="margin-left:14px"><input type="checkbox" id="avComp" checked> Comp (record price $0)</label></div>
            <div><span class="lbl" style="margin-top:0">Note (optional)</span>
            <input id="avNote" class="inp" placeholder="e.g. paid cash / friend"></div>
            <div><button type="button" class="btn pr" onclick="assignVps(this)">Assign dedicated VPS</button></div>
            <div id="avOut" class="sub" style="display:none;border:1px solid var(--line);border-radius:11px;padding:12px"></div>
          </div>
        </div>
        <div class="card2">
          <h2>Panel servers</h2>
          <table class="t"><thead><tr><th>Server</th><th>Type</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody id="psBody"><tr><td colspan="4" class="sub"><span class="spinner"></span> Loading…</td></tr></tbody></table>
        </div>

        <div class="card2" id="adminSshUsers">
          <h2>SSH users</h2>
          <div class="toolbar"><input id="uSearch" class="inp search" type="search" placeholder="Search SSH users…" aria-label="Search SSH users" oninput="applyTableFilter('uBody','uSearch',null,'uEmpty')"></div>
          <div id="uNote"></div>
          <table class="t"><thead><tr><th>User</th><th>Quota</th><th>Used</th><th>Auth</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody id="uBody"><tr><td colspan="6" class="sub"><span class="spinner"></span> Loading…</td></tr></tbody></table>
          <div class="empty-state" id="uEmpty" style="display:none;margin-top:10px"></div>
          <div class="sub" style="margin-top:10px">Delete keeps the user's data folder. Users from the GATEWAY_USERS env are managed in the Render dashboard, not here.</div>
        </div>
        <div class="card2">
          <h2 id="fTitle">Add user</h2>
          <form class="frm" id="fForm" novalidate>
            <input type="hidden" id="fEdit">
            <div><label class="lbl" for="fName" style="margin-top:0">Username</label><input id="fName" class="inp" pattern="[a-z_][a-z0-9_-]{0,31}" title="lowercase letters/digits/_/-" required></div>
            <div><span class="lbl" style="margin-top:0">SSH public keys (one per line)</span><textarea id="fKeys" class="inp" placeholder="ssh-ed25519 AAAA... user@host"></textarea></div>
            <div><span class="lbl" style="margin-top:0">SSH password (min 12 chars; key and/or password required)</span>
            <input id="fPw" class="inp" type="password" autocomplete="new-password" placeholder="set / change SSH password">
            <div class="sub" id="fPwNote" style="margin-top:6px"></div>
            <label class="sub"><input type="checkbox" id="fGenPw"> Generate password (shown once)</label>
            <label class="sub" style="margin-left:14px"><input type="checkbox" id="fDisablePw"> Disable password login (key only)</label></div>
            <div style="max-width:180px"><span class="lbl" style="margin-top:0">Quota (MB)</span><input id="fQuota" class="inp" type="number" min="1" max="512000" placeholder="default"></div>
            <div style="display:flex;gap:10px">
              <button type="submit" class="btn pr" id="fSubmit">Create user</button>
              <button type="button" class="btn" id="fCancel">Reset</button>
            </div>
            <div id="fOut" class="sub" style="display:none;border:1px solid var(--line);border-radius:11px;padding:12px"></div>
          </form>
        </div>
        <div class="card2" id="adminSignups">
          <h2>Pending signup requests</h2>
          <div class="toolbar"><input id="sSearch" class="inp search" type="search" placeholder="Search signup requests…" aria-label="Search signup requests" oninput="applyTableFilter('sBody','sSearch',null,'sEmpty')"></div>
          <table class="t"><thead><tr><th>User</th><th>Quota</th><th>Keys</th><th>Requested</th><th>Actions</th></tr></thead>
          <tbody id="sBody"><tr><td colspan="5" class="sub"><span class="spinner"></span> Loading…</td></tr></tbody></table>
          <div class="empty-state" id="sEmpty" style="display:none;margin-top:10px"></div>
          <div class="sub" style="margin-top:10px">Public “Get an account” requests land here. Approve creates the isolated account with the requested key/quota; reject discards the request.</div>
        </div>
      </section>
      <section id="view-processes" class="view">
        <div class="card2">
          <h2>Processes</h2>
          <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px">
            <button class="btn pr" onclick="loadProcesses(this)">Refresh</button>
            <input id="procFilter" class="inp" style="width:220px" placeholder="filter command…" oninput="renderProcTable()">
            <label class="sub" style="font-size:12.5px"><input type="checkbox" id="procManaged" onchange="renderProcTable()"> managed only</label>
          </div>
          <table class="t"><thead><tr><th>PID</th><th>User</th><th>State</th><th>CPU s</th><th>Mem MB</th><th>Age</th><th>Command</th><th></th></tr></thead>
          <tbody id="procBody"><tr><td colspan="8" class="sub"><span class="spinner"></span> Loading…</td></tr></tbody></table>
          <div class="sub" style="margin-top:10px">Rows marked <span class="tag ok">managed</span> are gateway components — restart them from the Overview components table.</div>
        </div>
      </section>

      <section id="view-health" class="view">
        <div class="card2">
          <h2>Repairs &amp; deep checks</h2>
          <span class="lbl">Last repair</span><div id="repBody" class="sub"></div>
          <div style="margin-top:14px" id="chkBody"></div>
          <div class="sub" style="margin-top:12px">Restart actions live on the Overview components table. Repairs are recorded in gateway.log.</div>
        </div>
      </section>

      <section id="view-logs" class="view">
        <div class="card2">
          <h2>Logs</h2>
          <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
            <select id="logFile" class="inp" style="width:auto">
              <option value="gateway.log">gateway.log</option>
              <option value="sshd.log">sshd.log</option>
              <option value="cloudflared.log">cloudflared.log</option>
              <option value="tailscale.log">tailscale.log</option>
            </select>
            <input id="logN" class="inp" type="number" min="10" max="2000" value="300" style="width:100px" title="line count">
            <button class="btn pr" onclick="loadLogs(this)">Load</button>
            <button class="btn" onclick="setTimeout(loadLogs,2000)">Refresh in 2s</button>
          </div>
          <div class="logbox" id="logBox" style="margin-top:12px"><span class="spinner"></span> loading…</div>
        </div>
      </section>

      <section id="view-connection" class="view">
        <div class="card2">
          <h2>Connection info</h2>
          <div id="connBody"></div>
        </div>
      </section>
    </main>
  </div>

  <div class="sub" style="text-align:center;margin-top:18px">
    {_esc(ident['brand'])} Admin · v{_esc(gw.get('version', C.VERSION))}{relay_note}<br>
    Host key: verify before first connect — trust on first use is your responsibility.</div>
  {gwui.footer()}
</div>
<script>window.GW_INITIAL = {initial};</script>
<script>{ADMIN_JS}</script>
"""
    return (gwui.head("Admin · " + gwui.brand())
            + "<body>" + body + "</body></html>")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="SSH Gateway MOTD / web renderer")
    parser.add_argument("--motd", action="store_true", help="print the SSH login screen")
    parser.add_argument("--color", action="store_true", help="force ANSI colors")
    parser.add_argument("--user", default=None)
    args = parser.parse_args(argv)
    if args.motd:
        status = C.collect_status_offline(username=args.user)
        use_color = args.color or (sys.stdout.isatty() and not os.environ.get("NO_COLOR"))
        sys.stdout.write(render_motd(status, color=use_color, user=args.user))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
