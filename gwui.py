#!/usr/bin/env python3
"""Shared COMMANDOR VPS STUDIO design system for every web page.

One token set + component CSS reused by landing (/), login, register,
panel (/panel Studio shell) and admin (/admin), so the whole project is
one connected site instead of separately-styled pages. No external
assets: system fonts, inline SVG favicon.
"""
from __future__ import annotations

import html

import gwcommon as _C

BRAND = "COMMANDOR VPS STUDIO"  # main gateway brand; child uses its own


def brand() -> str:
    """This instance's brand: main studio, or the child VPS's own name."""
    try:
        return _C.instance_identity()["brand"]
    except Exception:
        return BRAND


def brand_html() -> str:
    b = brand()
    if b == BRAND:
        return 'COMMANDOR <span>VPS STUDIO</span>'
    return _esc(b) + ' <span>VPS</span>'


FAVICON = (
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E"
    "%3Crect width='64' height='64' rx='14' fill='%23090b0a'/%3E"
    "%3Cpath d='M18 20l14 12-14 12' fill='none' stroke='%2310b981' stroke-width='7' "
    "stroke-linecap='round' stroke-linejoin='round'/%3E"
    "%3Crect x='36' y='42' width='14' height='6' rx='3' fill='%2322c55e'/%3E%3C/svg%3E")

CSS = """
:root{--bg:#090b0a;--panel:#111614;--panel2:#161c19;--inset:#0d110f;--line:#1f2e28;
--txt:#f8fafc;--muted:#94a39b;--accent:#10b981;--accent2:#22c55e;--cyan:#4cd7f6;
--ok:#22c55e;--warn:#fbbf24;--bad:#f87171;--radius:14px;
--font:Inter,'Segoe UI',Tahoma,system-ui,-apple-system,sans-serif;
--mono:'JetBrains Mono',Consolas,'Cascadia Mono',ui-monospace,monospace}
*{box-sizing:border-box}html{scroll-behavior:smooth}html,body{margin:0;padding:0}
body{font-family:var(--font);background:
radial-gradient(1000px 520px at 88% -10%,rgba(16,185,129,.13),transparent 60%),
radial-gradient(800px 460px at -10% 18%,rgba(76,215,246,.07),transparent 60%),var(--bg);
color:var(--txt);min-height:100vh}
a{color:var(--accent)}a:hover{color:var(--accent2)}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.wrap{max-width:1180px;margin:0 auto;padding:0 18px 44px}
.mono{font-family:var(--mono)}code,pre{font-family:var(--mono)}
h1{font-size:30px;margin:0 0 8px;letter-spacing:-.02em}h2{font-size:18px;margin:0 0 10px}
.sub{color:var(--muted);line-height:1.7;font-size:14px}
.ar{color:var(--muted);font-size:12px;font-weight:400;letter-spacing:0}
.lbl{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.8px;margin-top:12px;display:block}
label{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.8px;display:block;margin-top:12px}
/* top navigation (landing / auth / admin) */
.topnav{position:sticky;top:0;z-index:50;background:rgba(9,11,10,.88);backdrop-filter:blur(10px);
border-bottom:1px solid var(--line)}
.topnav-in{max-width:1180px;margin:0 auto;padding:12px 18px;display:flex;align-items:center;gap:18px;flex-wrap:wrap}
.brandmark{display:flex;align-items:center;gap:11px;text-decoration:none;color:var(--txt);font-weight:800;letter-spacing:.4px}
.brandmark .logo{width:38px;height:38px;border-radius:11px;background:var(--inset);border:1px solid var(--line);
display:grid;place-items:center;color:var(--accent);font-family:var(--mono);font-weight:800;font-size:16px;
box-shadow:0 0 16px rgba(16,185,129,.22)}
.brandmark span{color:var(--accent)}
.topnav nav{display:flex;gap:4px;flex-wrap:wrap;margin-left:auto;align-items:center}
.topnav nav a{color:var(--txt);text-decoration:none;font-size:14px;padding:8px 12px;border-radius:9px;border:1px solid transparent}
.topnav nav a:hover{background:var(--panel2);border-color:var(--line)}
.topnav nav a.cta{background:var(--accent);color:#04120c;font-weight:700}
.topnav nav a.cta:hover{background:var(--accent2)}
/* pills / tags */
.pill,.online{display:inline-flex;align-items:center;gap:8px;padding:7px 14px;border-radius:999px;
font-weight:700;font-size:13px;border:1px solid rgba(34,197,94,.4);background:rgba(34,197,94,.08);color:#86efac}
.pill .dot,.online i{width:9px;height:9px;border-radius:50%;background:var(--ok);box-shadow:0 0 10px rgba(34,197,94,.9)}
.pill.bad{border-color:rgba(248,113,113,.5);color:#fecaca;background:rgba(248,113,113,.08)}
.pill.bad .dot{background:var(--bad);box-shadow:0 0 10px var(--bad)}
.pill.ok{border-color:rgba(34,197,94,.4);color:#bbf7d0}
.tag{display:inline-block;font-size:12px;padding:4px 9px;border-radius:99px;border:1px solid var(--line);
background:var(--panel2);color:var(--muted)}
.tag.ok{color:#bbf7d0;border-color:rgba(34,197,94,.35)}
.tag.bad{color:#fecaca;border-color:rgba(248,113,113,.45)}
.tags{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}
.dotsm{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--ok);
box-shadow:0 0 10px var(--ok);margin-right:7px}
.dotsm.bad{background:var(--bad);box-shadow:0 0 10px var(--bad)}
/* cards / layout */
.card,.card2{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);
padding:18px 20px;margin-top:16px;box-shadow:0 10px 30px rgba(0,0,0,.25)}
.card h2,.card2 h2{font-size:13px;text-transform:uppercase;letter-spacing:1.1px;color:var(--muted);margin:0 0 12px}
.card h2.plain,.card2 h2.plain{font-size:18px;text-transform:none;letter-spacing:0;color:var(--txt)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px}
.grid2{display:grid;grid-template-columns:1.15fr .85fr;gap:16px}
@media(max-width:840px){.grid2{grid-template-columns:1fr}}
.price{font-size:30px;font-weight:800}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;justify-content:space-between}
.full{grid-column:1/-1}
.hero{padding:34px 26px;margin-top:22px}
.hero h1{font-size:38px;line-height:1.12}
.hero h1 span{color:var(--accent)}
@media(max-width:640px){.hero h1{font-size:28px}.topnav nav{margin-left:0}}
/* buttons / inputs */
.btn{display:inline-block;background:var(--panel2);color:var(--txt);border:1px solid var(--line);
border-radius:10px;padding:9px 15px;cursor:pointer;font-size:14px;text-decoration:none;font-family:var(--font)}
.btn:hover{border-color:var(--accent)}
.btn.pr{background:var(--accent);color:#04120c;font-weight:700;border:0;box-shadow:0 0 14px rgba(16,185,129,.22)}
.btn.pr:hover{background:var(--accent2)}
.btn.danger,.btn.dng{border-color:rgba(248,113,113,.5);color:#fecaca;background:rgba(248,113,113,.06)}
.btn:disabled{opacity:.45;cursor:not-allowed}
.copy{background:var(--panel2);color:var(--txt);border:1px solid var(--line);border-radius:9px;
padding:7px 11px;cursor:pointer;font-size:12px;margin-top:10px}
.copy:hover{border-color:var(--accent)}
.inp{width:100%;background:var(--inset);color:var(--txt);border:1px solid var(--line);
border-radius:10px;padding:10px 12px;margin-top:6px;font-size:14px;font-family:var(--font)}
.inp:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px rgba(16,185,129,.18)}
textarea.inp{font-family:var(--mono);min-height:90px;resize:vertical}
select.inp{width:auto}
.frm{display:grid;gap:10px;max-width:640px}
.msg{margin-top:12px;font-size:14px;line-height:1.6;white-space:pre-wrap;word-break:break-word}
.msg.ok{color:#bbf7d0}.msg.err{color:#fecaca}
pre{background:var(--inset);border:1px solid var(--line);border-radius:11px;padding:12px;
overflow:auto;font-size:12.5px;color:#a7f3d0;max-height:320px;line-height:1.6}
pre.cmd{margin:8px 0 0}
.logbox{background:#070a09;border:1px solid var(--line);border-radius:11px;padding:12px;
font-family:var(--mono);font-size:12px;line-height:1.55;max-height:430px;overflow:auto;
white-space:pre-wrap;color:#a9bdb2}
/* landing status bits */
header.pagehead{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:14px;margin:22px 0 4px}
.big{font-family:var(--mono);font-size:20px;font-weight:700;color:#6ee7b7;word-break:break-all}
.addr{font-family:var(--mono);font-size:14px;color:#c9d8cf;word-break:break-all;line-height:1.75}
.stats{display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin-top:4px}
.stat{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:11px 12px}
.stat .k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.8px}
.stat .v{font-size:17px;font-weight:700;margin-top:4px}
.stat .s{color:var(--muted);font-size:12px;margin-top:2px}
.meter,.membar{height:7px;background:var(--inset);border-radius:99px;overflow:hidden;margin-top:8px;border:1px solid var(--line)}
.meter span,.membar i{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,var(--accent),var(--accent2))}
.meter.warn span{background:linear-gradient(90deg,#fbbf24,#f59e0b)}
.meter.bad span{background:linear-gradient(90deg,#f87171,#ef4444)}
.users{margin-top:6px}
.user{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:11px 13px;margin-top:9px}
.kv{display:grid;grid-template-columns:165px 1fr;gap:5px 10px;font-size:13.5px;line-height:1.6}
.kv .k{color:var(--muted)}
@media(max-width:560px){.kv{grid-template-columns:1fr}}
.foot{color:var(--muted);font-size:12.5px;text-align:center;margin-top:26px;line-height:1.9;
border-top:1px solid var(--line);padding-top:18px}
.foot a{color:var(--muted);text-decoration:none;margin:0 8px}
.foot a:hover{color:var(--accent)}
/* tables */
table.t,table.proc{width:100%;border-collapse:collapse;font-size:13.5px}
table.t th,table.proc th{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.8px;
text-align:left;padding:8px 10px;border-bottom:1px solid var(--line)}
table.t td,table.proc td{padding:10px;border-bottom:1px solid rgba(31,46,40,.55);vertical-align:middle}
table.proc td{font-family:var(--mono);vertical-align:top}
table.proc tr{cursor:pointer}table.proc tr.sel td{background:rgba(16,185,129,.09)}
.procwrap{overflow:auto;max-height:520px}
/* studio shell (panel + admin) */
.studio{display:flex;min-height:100vh}
.sidebar{width:230px;flex:0 0 230px;background:#0d100f;border-right:1px solid var(--line);
padding:20px 14px;display:flex;flex-direction:column;position:sticky;top:0;height:100vh;box-sizing:border-box;overflow:auto}
.brand{font-weight:800;letter-spacing:.4px;font-size:17px;line-height:1.35;margin:2px 8px 22px}
.brand span{color:var(--accent)}
.navbtn{display:flex;align-items:center;gap:10px;width:100%;text-align:left;background:transparent;
border:1px solid transparent;color:var(--txt);padding:11px 12px;border-radius:10px;cursor:pointer;
font-size:15px;margin-bottom:4px;font-family:var(--font);text-decoration:none;box-sizing:border-box}
.navbtn:hover{background:var(--panel2)}
.navbtn.active{background:var(--panel2);border-color:var(--line);color:#fff}
.navbtn .dot{width:8px;height:8px;border-radius:99px;background:#334155;flex:0 0 8px}
.navbtn.active .dot{background:var(--accent);box-shadow:0 0 10px rgba(16,185,129,.8)}
.sidefoot{margin-top:auto;border-top:1px solid var(--line);padding-top:14px}
.sideuser{font-family:var(--mono);font-size:12.5px;color:var(--muted);margin:0 8px 10px;word-break:break-all}
.disconnect{width:100%;background:rgba(248,113,113,.08);border:1px solid rgba(248,113,113,.35);
color:#fca5a5;padding:10px;border-radius:10px;cursor:pointer;font-weight:700;font-family:var(--font)}
.main{flex:1;min-width:0;padding:22px 26px 44px;max-width:1440px;margin:0 auto;width:100%;box-sizing:border-box}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:14px;margin-bottom:6px;flex-wrap:wrap}
.topbar h1{font-size:26px;margin:0}
.view{display:none}.view.active,.view.on{display:block}
/* monitor */
.statgrid{display:grid;grid-template-columns:repeat(5,1fr);gap:14px;margin-top:16px}
.graphgrid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-top:14px}
.statcard,.graphcard{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);
padding:16px 18px;min-width:0}
.statlabel{font-size:12.5px;color:var(--muted);margin-bottom:7px}
.statvalue{font-size:17px;font-weight:800;line-height:1.45;word-break:break-word}
.statsub{font-size:13px;color:var(--muted);margin-top:3px}
.graphcard canvas{width:100%;height:74px;display:block;margin-top:10px}
.bigmetric{font-size:21px;font-weight:800}
@media(max-width:1100px){.statgrid{grid-template-columns:repeat(2,1fr)}.graphgrid{grid-template-columns:1fr}}
@media(max-width:760px){.studio{flex-direction:column}.sidebar{width:100%;flex:none;height:auto;
position:static;flex-direction:row;flex-wrap:wrap;align-items:center}.brand{width:100%}
.navbtn{width:auto}.sidefoot{margin:0 0 0 auto;border:0;padding:0}.sideuser{display:none}
.main{padding:16px 14px 36px}.statgrid{grid-template-columns:1fr}}
/* legacy admin layout aliases (same studio tokens) */
.layout{display:grid;grid-template-columns:240px 1fr;gap:16px}
.side{background:#0d100f;border:1px solid var(--line);border-radius:var(--radius);
padding:16px 14px;align-self:start;position:sticky;top:16px}
.nav{display:flex;flex-direction:column;gap:4px}
.nav a{display:flex;gap:10px;align-items:center;padding:9px 12px;border-radius:10px;color:var(--txt);
text-decoration:none;font-size:14px;cursor:pointer;border:1px solid transparent}
.nav a:hover{background:var(--panel2)}
.nav a.on{background:rgba(16,185,129,.10);border-color:rgba(16,185,129,.35)}
.side .tok{margin-top:16px;border-top:1px solid var(--line);padding-top:12px}
@media(max-width:900px){.layout{grid-template-columns:1fr}.side{position:static}}

/* ---- toasts / feedback / loading / empty states (shared) ---- */
#gwToasts{position:fixed;right:16px;bottom:16px;z-index:9999;display:flex;flex-direction:column;gap:8px;max-width:min(380px,calc(100vw - 32px))}
.gw-toast{background:var(--panel2);border:1px solid var(--line);border-left:4px solid var(--accent);color:var(--txt);
border-radius:11px;padding:11px 14px;font-size:13.5px;line-height:1.5;box-shadow:0 14px 36px rgba(0,0,0,.45);
opacity:0;transform:translateY(8px);transition:opacity .18s,transform .18s;word-break:break-word;cursor:pointer}
.gw-toast.show{opacity:1;transform:none}
.gw-toast.ok{border-left-color:var(--ok)}.gw-toast.err,.gw-toast.error{border-left-color:var(--bad)}
.gw-toast.warn{border-left-color:var(--warn)}.gw-toast.info{border-left-color:var(--cyan)}
.spinner,.gw-spinner{display:inline-block;width:14px;height:14px;flex:0 0 14px;border-radius:50%;
border:2px solid rgba(148,163,155,.35);border-top-color:var(--accent);animation:gwspin .7s linear infinite;vertical-align:-2px}
@keyframes gwspin{to{transform:rotate(360deg)}}
.skeleton,.gw-skeleton{border-radius:10px;min-height:16px;color:transparent!important;
background:linear-gradient(100deg,var(--panel2) 40%,#1d2822 50%,var(--panel2) 60%);background-size:200% 100%;animation:gwsk 1.2s infinite}
@keyframes gwsk{to{background-position:-200% 0}}
.empty-state,.gw-empty{border:1px dashed var(--line);border-radius:12px;padding:22px 16px;text-align:center;color:var(--muted);line-height:1.7}
.empty-state b,.gw-empty b{color:var(--txt);display:block;font-size:15px;margin-bottom:2px}
.badge{display:inline-flex;align-items:center;gap:6px;font-size:11.5px;font-weight:700;padding:3px 9px;border-radius:99px;
border:1px solid var(--line);background:var(--panel2);color:var(--muted);white-space:nowrap}
.badge.ok,.badge.success{color:#bbf7d0;border-color:rgba(34,197,94,.4);background:rgba(34,197,94,.08)}
.badge.bad,.badge.error,.badge.danger{color:#fecaca;border-color:rgba(248,113,113,.45);background:rgba(248,113,113,.08)}
.badge.warn,.badge.warning{color:#fde68a;border-color:rgba(251,191,36,.45);background:rgba(251,191,36,.08)}
.badge.info{color:#a5f3fc;border-color:rgba(76,215,246,.4);background:rgba(76,215,246,.07)}
.badge.owner{color:#04120c;background:var(--accent);border-color:var(--accent)}
.tag.warn{color:#fde68a;border-color:rgba(251,191,36,.45)}
.tag.info{color:#a5f3fc;border-color:rgba(76,215,246,.4)}
.usage,.usage-bar{height:8px;background:var(--inset);border:1px solid var(--line);border-radius:99px;overflow:hidden;margin-top:6px}
.usage>span,.usage-bar>span,.usage>i,.usage-bar>i{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,var(--accent),var(--accent2));transition:width .3s}
.usage.warn>span,.usage-bar.warn>span{background:linear-gradient(90deg,#fbbf24,#f59e0b)}
.usage.bad>span,.usage-bar.bad>span{background:linear-gradient(90deg,#f87171,#ef4444)}
.btn[disabled],.btn.disabled{opacity:.45;cursor:not-allowed;pointer-events:none}
.btn.loading,.btn.busy,.btn.gw-busy{opacity:.75;cursor:wait;pointer-events:none}
.btn .spinner{margin-right:7px}
.copy.copied,.btn.copied{border-color:var(--ok);color:#bbf7d0}
.field-error{color:#fecaca;font-size:12.5px;line-height:1.5;margin-top:5px;display:none}
.field-error.show{display:block}
.inp.invalid,.inp[aria-invalid="true"]{border-color:var(--bad);box-shadow:0 0 0 3px rgba(248,113,113,.15)}
.toolbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:0 0 12px}
.toolbar .inp{margin-top:0;width:auto}
.toolbar .search{flex:1 1 220px;max-width:380px}
.summary-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;margin-top:16px}
.summary-card{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:16px 18px;min-width:0}
.summary-card .k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.8px}
.summary-card .v{font-size:26px;font-weight:800;margin-top:5px;line-height:1.15}
.summary-card .s{color:var(--muted);font-size:12.5px;margin-top:3px;line-height:1.5}
.cta-row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:14px}
.landing-section{margin-top:26px}.landing-section>h2{font-size:22px;margin:0 0 6px}
.landing-section>.sub{margin-bottom:14px;max-width:820px}
.steps{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px}
.step{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:18px 20px}
.step .n{display:grid;place-items:center;width:30px;height:30px;border-radius:50%;background:var(--accent);
color:#04120c;font-weight:800;margin-bottom:10px}.step h3{margin:0 0 6px;font-size:16px}
details.card>summary,details.faq>summary{cursor:pointer;font-weight:700;color:var(--txt)}
details.faq{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);
padding:14px 18px;margin-top:10px}details.faq .sub{margin-top:8px}
.table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
[id]{scroll-margin-top:84px}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:6px}
@media(max-width:640px){.wrap{padding:0 12px 36px}.card,.card2{padding:15px 14px}.hero{padding:24px 16px}
.topnav-in{padding:10px 12px;gap:8px}.topnav nav a{padding:7px 9px;font-size:13px}
#gwToasts{left:12px;right:12px;bottom:12px;max-width:none}.cta-row .btn{flex:1 1 auto;text-align:center}
.stats{grid-template-columns:1fr}.toolbar .search{max-width:none}table.t,table.proc{font-size:12.5px;display:block;overflow-x:auto;-webkit-overflow-scrolling:touch}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}.gw-toast,.usage>span{transition:none}
.spinner,.gw-spinner,.skeleton,.gw-skeleton{animation-duration:2.4s}}
"""


# Shared JS helpers other pages can include as <script>{gwui.UI_JS}</script>.
# footer() already includes it, so landing/login/register/panel/admin all get
# gwToast / gwCopy / gwConfirm / gwBusy without extra wiring. Idempotent.
UI_JS = r"""
(function(){
  if(window.__gwUi)return;window.__gwUi=true;
  function toastBox(){
    var b=document.getElementById('gwToasts');
    if(!b){b=document.createElement('div');b.id='gwToasts';
      b.setAttribute('aria-live','polite');b.setAttribute('aria-atomic','false');
      document.body.appendChild(b);}
    return b;
  }
  window.gwToast=function(msg,type){
    if(msg==null||msg==='')return;
    var kind=(type===true)?'ok':(type===false?'err':String(type||'info'));
    if(kind==='success')kind='ok';if(kind==='error')kind='err';
    try{
      var t=document.createElement('div');
      t.className='gw-toast '+kind;t.setAttribute('role',kind==='err'?'alert':'status');
      t.textContent=String(msg);t.title='Dismiss';
      t.addEventListener('click',function(){t.remove();});
      toastBox().appendChild(t);
      requestAnimationFrame(function(){t.classList.add('show');});
      setTimeout(function(){t.classList.remove('show');
        setTimeout(function(){t.remove();},220);},kind==='err'?7000:4500);
    }catch(e){/* toast is feedback only; never break the action */}
  };
  function fallbackCopy(text){
    var ta=document.createElement('textarea');ta.value=String(text);
    ta.setAttribute('readonly','');ta.style.position='fixed';ta.style.opacity='0';
    document.body.appendChild(ta);ta.select();ta.setSelectionRange(0,ta.value.length);
    var ok=false;try{ok=document.execCommand('copy');}catch(e){ok=false;}
    ta.remove();return ok;
  }
  // gwCopy(text,label[,btn]) -> Promise<boolean>; label names what was copied.
  window.gwCopy=function(text,label,btn){
    if(label&&typeof label==='object'&&label.nodeType){btn=label;label='';}
    var name=label?String(label):'Copied';
    function done(ok){
      if(btn){var old=btn.dataset.gwLabel||btn.textContent;
        btn.dataset.gwLabel=old;btn.classList.toggle('copied',ok);
        btn.textContent=ok?'Copied ✓':'Copy failed';
        setTimeout(function(){btn.textContent=old;btn.classList.remove('copied');},1600);}
      window.gwToast(ok?(name==='Copied'?'Copied ✓':name+' copied ✓')
        :'Copy failed — select the text and copy manually',ok?'ok':'err');
      return ok;
    }
    if(navigator.clipboard&&navigator.clipboard.writeText){
      return navigator.clipboard.writeText(String(text))
        .then(function(){return done(true);})
        .catch(function(){return done(fallbackCopy(text));});
    }
    return Promise.resolve(done(fallbackCopy(text)));
  };
  // Native confirm wrapper: synchronous boolean, safe for destructive actions.
  window.gwConfirm=function(msg){return window.confirm(String(msg));};
  // gwBusy(btn,promise) | gwBusy(btn,fn) | gwBusy(btn,'Saving…',promiseOrFn)
  // Disables + spinner, restores after settle, and a second call while busy
  // returns the in-flight promise instead of submitting twice.
  window.gwBusy=function(btn,a,b){
    var label=null,work=a;
    if(typeof a==='string'){label=a;work=b;}
    if(!btn){return Promise.resolve(typeof work==='function'?work():work);}
    if(btn.dataset.gwBusy==='1'&&btn._gwPromise)return btn._gwPromise;
    var old=btn.innerHTML,wasDisabled=!!btn.disabled;
    btn.dataset.gwBusy='1';btn.disabled=true;
    btn.classList.add('busy','loading','gw-busy');
    btn.setAttribute('aria-busy','true');
    btn.innerHTML='<span class="spinner" aria-hidden="true"></span>'+
      String(label||btn.textContent.trim()||'Working…')
        .replace(/[<>&"]/g,'');
    var p;
    try{p=Promise.resolve(typeof work==='function'?work():work);}
    catch(e){p=Promise.reject(e);}
    btn._gwPromise=p.then(function(v){restore();return v;},
      function(e){restore();throw e;});
    function restore(){
      btn.dataset.gwBusy='';btn.disabled=wasDisabled;
      btn.classList.remove('busy','loading','gw-busy');
      btn.removeAttribute('aria-busy');btn.innerHTML=old;btn._gwPromise=null;
    }
    return btn._gwPromise;
  };
})();
""".strip()


def ui_script() -> str:
    """<script> tag with UI_JS, for pages that do not use footer()."""
    return f"<script>{UI_JS}</script>"



def _esc(v) -> str:
    return html.escape(str(v if v is not None else ""), quote=True)


def head(title: str) -> str:
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{_esc(title)}</title>"
            f"<link rel=\"icon\" href=\"{FAVICON}\">"
            f"<style>{CSS}</style></head>")


# Session-aware nav + live Online pill, shared by landing/auth/admin.
# Logged out: Login / Register. Logged in: Panel (+ Admin for owner).
SESSION_NAV_JS = r"""
(function(){
  function setPill(ok,label){
    document.querySelectorAll('[data-online-pill]').forEach(function(p){
      p.className='pill '+(ok?'ok':'bad');
      p.innerHTML='<span class="dot"></span>'+label;
    });
  }
  fetch('/health').then(function(r){return r.json().catch(function(){return{};})
    .then(function(j){setPill(!!(r.ok&&j.ok),(r.ok&&j.ok)?'Online':'Degraded');});})
    .catch(function(){setPill(false,'Offline');});
  fetch('/panel/api/me',{headers:{'X-Panel-Request':'1'}})
    .then(function(r){return r.json().catch(function(){return{};})
      .then(function(j){return{s:r.status,j:j};});})
    .then(function(x){
      var slot=document.getElementById('sessionNav');
      if(!slot)return;
      if(x.s===200&&x.j&&x.j.user){
        var u=x.j.user;
        slot.innerHTML='<a href="/panel">Panel</a>'+
          (u.is_owner?'<a href="/admin">Admin</a>':'')+
          '<a class="cta" href="/panel">'+
          String(u.username||'account').replace(/[<>&"]/g,'')+'</a>';
      }
    }).catch(function(){});
})();
"""


def topnav(active: str = "") -> str:
    def cls(name):
        return ' class="cta"' if name == active else ""
    ident = _C.instance_identity()
    shop_links = "" if ident["is_child"] else (
        '<a href="/#plans">Plans</a><a href="/#dedicated">Dedicated VPS</a>')
    register_link = "" if ident["is_child"] else (
        '<a class="cta" href="/register">Register</a>')
    return f"""
<header class="topnav"><div class="topnav-in">
  <a class="brandmark" href="/" aria-label="{_esc(brand())} home">
    <span class="logo" aria-hidden="true">&gt;_</span>
    <span style="color:var(--txt)">{brand_html()}</span></a>
  <nav aria-label="Main">
    <a href="/"{cls('home')}>Home</a>
    {shop_links}
    <a href="/#status">Status</a>
    <a href="/#connect">Connect</a>
    <a href="/#faq">FAQ</a>
    <span id="sessionNav" style="display:contents">
      <a href="/login">Login</a>
      {register_link}
    </span>
    <span class="pill" data-online-pill role="status"><span class="dot"></span>Checking…</span>
  </nav>
</div></header>"""


def footer() -> str:
    ident = _C.instance_identity()
    if ident["is_child"]:
        tagline = f"dedicated VPS · {_esc(ident['web_host'])}"
        links = ('<a href="/">Home</a><a href="/#status">Status</a>'
                 '<a href="/#connect">Connect</a><a href="/#how">How it works</a>'
                 '<a href="/#faq">FAQ</a><a href="/login">Login</a>'
                 '<a href="/panel">Panel</a><a href="/admin">Admin</a>')
    else:
        tagline = "SSH VPS + bot hosting, one connected project"
        links = ('<a href="/">Home</a><a href="/#plans">Plans</a>'
                 '<a href="/#dedicated">Dedicated VPS</a>'
                 '<a href="/#status">Status</a><a href="/#connect">Connect</a>'
                 '<a href="/#how">How it works</a><a href="/#faq">FAQ</a>'
                 '<a href="/#signup">Request account</a>'
                 '<a href="/login">Login</a><a href="/register">Register</a>'
                 '<a href="/panel">Panel</a><a href="/admin">Admin</a>')
    return f"""
<footer class="foot">
  <div><strong style="color:var(--txt)">{brand_html()}</strong>
  · {tagline}</div>
  <nav aria-label="Footer">
    {links}
  </nav>
</footer>
<script>{UI_JS}</script>
<script>{SESSION_NAV_JS}</script>"""
