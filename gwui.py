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
    "%3Crect width='64' height='64' rx='14' fill='%230b0d10'/%3E"
    "%3Cpath d='M18 20l14 12-14 12' fill='none' stroke='%23f6821f' stroke-width='7' "
    "stroke-linecap='round' stroke-linejoin='round'/%3E"
    "%3Crect x='36' y='42' width='14' height='6' rx='3' fill='%23fb923c'/%3E%3C/svg%3E")

CSS = """
:root{color-scheme:dark;--bg:#0b0d10;--panel:#121418;--panel2:#181b20;--inset:#0f1115;
--sidebar:#0f1115;--topbar:#121418;--line:#292d34;--line2:#3a3f48;
--txt:#f4f4f5;--muted:#9ca3af;--faint:#6b7280;--accent:#f6821f;--accent2:#fb923c;
--brand700:#bc5308;--brand800:#9a450c;--accent-soft:#2a190a;--cyan:#38bdf8;
--ok:#34d399;--warn:#fbbf24;--bad:#fb7185;--radius:12px;--radius-sm:8px;
--shadow-xs:0 1px 2px 0 rgb(0 0 0/.25);--shadow-card:0 1px 2px 0 rgb(0 0 0/.25),0 1px 3px 0 rgb(0 0 0/.2);
--shadow-pop:0 12px 32px -8px rgb(0 0 0/.55),0 2px 8px -2px rgb(0 0 0/.35);
--font:'Inter Variable',Inter,system-ui,-apple-system,'Segoe UI',sans-serif;
--display:Ubuntu,'Inter Variable',Inter,system-ui,sans-serif;
--mono:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
*{box-sizing:border-box}html{scroll-behavior:smooth;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
html,body{margin:0;padding:0}
body{font-family:var(--font);background:var(--bg);color:var(--txt);min-height:100vh;
font-size:13px;line-height:1.55;font-feature-settings:'cv02','cv03','cv04','cv11'}
::selection{background:rgb(246 130 31/.28)}
*{scrollbar-width:thin;scrollbar-color:var(--line2) transparent}
::-webkit-scrollbar{width:8px;height:8px}::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:var(--line2);border-radius:99px;border:2px solid transparent;background-clip:content-box}
a{color:var(--accent2);text-decoration:none}a:hover{color:#fdba74;text-decoration:underline;text-underline-offset:4px}
:focus-visible{outline:2px solid var(--accent2);outline-offset:2px;border-radius:6px}
.wrap{max-width:1440px;margin:0 auto;padding:20px 32px 80px;width:100%}
@media(max-width:760px){.wrap{padding:16px 16px 64px}}
.mono{font-family:var(--mono)}code,pre{font-family:var(--mono)}
h1,h2,h3,h4{font-family:var(--display);letter-spacing:-.015em;color:var(--txt)}
h1{font-size:28px;line-height:1.15;font-weight:700;margin:0 0 6px}
h2{font-size:15px;font-weight:700;margin:0 0 8px}h3{font-size:13px;margin:0 0 6px}
.sub{color:var(--muted);line-height:1.6;font-size:13px}
.ar{color:var(--muted);font-size:11px;font-weight:400;letter-spacing:0}
.lbl,label{display:block;font-size:11px;font-weight:600;color:var(--muted);
text-transform:uppercase;letter-spacing:.06em;margin:14px 0 6px}
.eyebrow{display:inline-flex;align-items:center;gap:6px;font-size:11px;font-weight:600;
text-transform:uppercase;letter-spacing:.14em;color:var(--muted)}
/* ---- topbar (landing / auth / admin): Dev Pack 60px header ---- */
.topnav{position:sticky;top:0;z-index:50;height:60px;background:rgb(18 20 24/.95);
backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
.topnav-in{max-width:1440px;height:60px;margin:0 auto;padding:0 20px;display:flex;
align-items:center;gap:8px}
.brandmark{display:flex;align-items:center;gap:10px;text-decoration:none;color:var(--txt)}
.brandmark:hover{text-decoration:none}
.brandmark .logo{width:32px;height:32px;flex:0 0 32px;border-radius:8px;background:var(--accent-soft);
border:1px solid #7c3a0d;display:grid;place-items:center;color:var(--accent2);
font-family:var(--mono);font-weight:700;font-size:13px}
.brandmark>span:last-child{font-family:var(--display);font-size:14px;font-weight:700;
line-height:16px;letter-spacing:-.01em;white-space:nowrap}
.brandmark span span{color:var(--accent2)}
.topnav nav{display:flex;gap:2px;align-items:center;margin-left:auto;overflow-x:auto;scrollbar-width:none}
.topnav nav::-webkit-scrollbar{display:none}
.topnav nav a{color:var(--muted);text-decoration:none;font-size:13px;font-weight:500;
padding:7px 10px;border-radius:8px;white-space:nowrap;transition:background .15s,color .15s}
.topnav nav a:hover{background:var(--panel2);color:var(--txt);text-decoration:none}
.topnav nav a.cta{background:var(--brand700);color:#fff;font-weight:600;
border:1px solid rgb(154 69 12/.4);box-shadow:var(--shadow-xs);padding:7px 14px}
.topnav nav a.cta:hover{background:var(--brand800);color:#fff}
/* ---- badges / pills: Dev Pack .badge (6px radius, bordered tint) ---- */
.pill,.online{display:inline-flex;align-items:center;gap:6px;height:28px;padding:0 8px;
border-radius:6px;font-weight:600;font-size:11px;white-space:nowrap;
border:1px solid rgb(6 95 70/.6);background:rgb(2 44 34/.4);color:#34d399}
.pill .dot,.online i{width:6px;height:6px;border-radius:50%;background:#10b981;flex:0 0 6px}
.pill.bad{border-color:rgb(136 19 55/.6);background:rgb(76 5 25/.4);color:#fb7185}
.pill.bad .dot{background:#f43f5e}
.tag{display:inline-flex;align-items:center;gap:4px;font-size:11px;font-weight:600;line-height:16px;
padding:2px 8px;border-radius:6px;border:1px solid var(--line);background:var(--panel2);color:#d1d5db}
.tag.ok{color:#34d399;border-color:rgb(6 95 70/.6);background:rgb(2 44 34/.4)}
.tag.bad{color:#fb7185;border-color:rgb(136 19 55/.6);background:rgb(76 5 25/.4)}
.tag.warn{color:#fbbf24;border-color:rgb(146 64 14/.6);background:rgb(69 26 3/.4)}
.tag.info{color:#38bdf8;border-color:rgb(7 89 133/.6);background:rgb(8 47 73/.4)}
.tags{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
.dotsm{display:inline-block;width:6px;height:6px;border-radius:50%;background:#10b981;margin-right:6px;vertical-align:1px}
.dotsm.bad{background:#f43f5e}
/* ---- cards: Dev Pack .card / .card-hover ---- */
.card,.card2{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);
padding:16px;margin-top:16px;box-shadow:var(--shadow-xs);transition:border-color .15s,box-shadow .15s}
.card:hover,.card2:hover{border-color:var(--line2);box-shadow:var(--shadow-card)}
.card h2,.card2 h2{font-family:var(--display);font-size:15px;font-weight:700;
text-transform:none;letter-spacing:-.01em;color:var(--txt);margin:0 0 4px}
.card h2.plain,.card2 h2.plain{font-size:15px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px}
.grid2{display:grid;grid-template-columns:1.15fr .85fr;gap:16px}
@media(max-width:900px){.grid2{grid-template-columns:1fr}}
.price{font-family:var(--display);font-size:28px;font-weight:700;line-height:1;letter-spacing:-.02em}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;justify-content:space-between}
.full{grid-column:1/-1}
/* hero = Dev Pack dashboard home header block */
.hero{padding:28px 16px 8px;margin-top:8px;text-align:center;background:transparent;border:0;box-shadow:none}
.hero:hover{border-color:transparent;box-shadow:none}
.hero h1{font-size:40px;line-height:1.1;max-width:760px;margin:10px auto 10px}
.hero h1 span{color:var(--accent2)}
.hero .sub{max-width:640px;margin:0 auto}
.hero .cta-row{justify-content:center}
@media(max-width:640px){.hero h1{font-size:30px}}
/* ---- buttons: Dev Pack .btn / .btn-primary / .btn-secondary / .btn-danger ---- */
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;
background:var(--panel);color:#e5e7eb;border:1px solid var(--line);border-radius:var(--radius-sm);
padding:8px 14px;min-height:36px;cursor:pointer;font-size:13px;font-weight:600;line-height:20px;
text-decoration:none;font-family:var(--font);box-shadow:var(--shadow-xs);white-space:nowrap;
transition:background .15s,border-color .15s,color .15s;user-select:none}
.btn:hover{background:var(--panel2);border-color:var(--line2);color:#fff;text-decoration:none}
.btn:active{transform:scale(.99)}
.btn.pr{background:var(--brand700);color:#fff;border-color:rgb(154 69 12/.4)}
.btn.pr:hover{background:var(--brand800);color:#fff}
.btn.danger,.btn.dng{background:#e11d48;border-color:transparent;color:#fff}
.btn.danger:hover,.btn.dng:hover{background:#f43f5e;color:#fff}
.btn.ghost{background:transparent;border-color:transparent;box-shadow:none;color:var(--muted)}
.btn.ghost:hover{background:var(--panel2);color:var(--txt)}
.btn:disabled{opacity:.5;cursor:not-allowed}
.copy{display:inline-flex;align-items:center;gap:6px;background:var(--panel);color:#e5e7eb;
border:1px solid var(--line);border-radius:var(--radius-sm);padding:6px 10px;min-height:32px;
cursor:pointer;font-size:11px;font-weight:600;font-family:var(--font);box-shadow:var(--shadow-xs);
transition:background .15s,border-color .15s}
.copy:hover{background:var(--panel2);border-color:var(--line2)}
/* ---- inputs: Dev Pack .input / .select / .label ---- */
.inp{width:100%;background:rgb(11 13 16/.6);color:#f3f4f6;border:1px solid var(--line);
border-radius:var(--radius-sm);padding:10px 14px;font-size:13px;line-height:20px;
font-family:var(--font);transition:border-color .15s,box-shadow .15s}
.inp::placeholder{color:#6b7280}
.inp:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 2px rgb(246 130 31/.15)}
textarea.inp{font-family:var(--mono);font-size:12px;min-height:96px;resize:vertical}
select.inp{width:auto;appearance:none;padding-right:36px;background-repeat:no-repeat;
background-position:right 10px center;background-size:20px;
background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 20 20' fill='none' stroke='%239ca3af' stroke-width='1.7'%3E%3Cpath d='m6 8 4 4 4-4'/%3E%3C/svg%3E")}
.frm{display:grid;gap:4px;max-width:560px}
.msg{margin-top:12px;font-size:13px;line-height:1.6;white-space:pre-wrap;word-break:break-word}
.msg.ok{color:#34d399}.msg.err{color:#fb7185}
pre{background:rgb(11 13 16/.6);border:1px solid var(--line);border-radius:var(--radius-sm);
padding:12px 14px;overflow:auto;font-size:12px;color:#d1d5db;max-height:320px;line-height:1.6}
pre.cmd{margin:8px 0 0}
.logbox{background:#07090c;border:1px solid var(--line);border-radius:var(--radius-sm);padding:12px 14px;
font-family:var(--mono);font-size:12px;line-height:1.6;max-height:430px;overflow:auto;
white-space:pre-wrap;color:#c9d1d9}
/* ---- landing status / stat tiles: Dev Pack stat card ---- */
header.pagehead{display:flex;flex-wrap:wrap;align-items:flex-start;justify-content:space-between;gap:16px;margin:8px 0 4px}
header.pagehead h1{font-size:28px}
.big{font-family:var(--mono);font-size:15px;font-weight:600;color:#34d399;word-break:break-all}
.addr{font-family:var(--mono);font-size:12px;color:#d1d5db;word-break:break-all;line-height:1.8}
.stats{display:grid;grid-template-columns:repeat(2,1fr);gap:12px;margin-top:12px}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);
padding:16px;box-shadow:var(--shadow-xs);transition:border-color .15s,box-shadow .15s;min-width:0}
.stat:hover{border-color:var(--line2);box-shadow:var(--shadow-card)}
.stat .k{color:var(--muted);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.1em}
.stat .v{font-family:var(--display);font-size:24px;font-weight:700;line-height:1.1;margin-top:8px;letter-spacing:-.01em}
.stat .s{color:var(--faint);font-size:10px;margin-top:4px}
.meter,.membar{height:6px;background:var(--panel2);border-radius:99px;overflow:hidden;margin-top:10px}
.meter span,.membar i{display:block;height:100%;border-radius:99px;background:var(--accent)}
.meter.warn span{background:#f59e0b}.meter.bad span{background:#f43f5e}
.users{margin-top:4px}
.user{display:flex;align-items:center;gap:12px;background:transparent;border:0;
border-bottom:1px solid rgb(41 45 52/.7);border-radius:0;padding:12px 4px;margin-top:0}
.user:last-child{border-bottom:0}
.kv{display:grid;grid-template-columns:180px 1fr;gap:6px 12px;font-size:13px;line-height:1.6}
.kv .k{color:var(--muted)}
@media(max-width:560px){.kv{grid-template-columns:1fr}}
.foot{color:var(--faint);font-size:11px;text-align:center;margin-top:40px;line-height:2;
border-top:1px solid var(--line);padding-top:20px}
.foot a{color:var(--muted);text-decoration:none;margin:0 8px;font-weight:500}
.foot a:hover{color:var(--accent2)}
/* ---- tables: Dev Pack .data-table ---- */
table.t,table.proc{width:100%;border-collapse:collapse;font-size:13px;text-align:left}
table.t th,table.proc th{color:var(--muted);font-size:11px;font-weight:600;
text-transform:uppercase;letter-spacing:.05em;text-align:left;padding:10px 16px;
background:rgb(24 27 32/.6);border-bottom:1px solid var(--line);white-space:nowrap}
table.t td,table.proc td{padding:12px 16px;border-bottom:1px solid rgb(41 45 52/.7);vertical-align:middle}
table.t tbody tr:hover,table.proc tbody tr:hover{background:rgb(24 27 32/.5)}
table.proc td{font-family:var(--mono);font-size:12px;vertical-align:top}
table.proc tr{cursor:pointer}table.proc tr.sel td{background:rgb(67 29 4/.35)}
.procwrap{overflow:auto;max-height:520px;border:1px solid var(--line);border-radius:var(--radius)}
.table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;border:1px solid var(--line);border-radius:var(--radius)}
/* ---- studio shell: Dev Pack dashboard layout (268px sidebar, 60px topbar) ---- */
.studio{display:flex;min-height:100vh;background:var(--bg)}
.sidebar{width:268px;flex:0 0 268px;background:var(--panel);border-right:1px solid var(--line);
display:flex;flex-direction:column;position:sticky;top:0;height:100vh;box-sizing:border-box;overflow:hidden}
.brand{display:flex;align-items:center;gap:10px;height:60px;flex:0 0 60px;padding:0 16px;
border-bottom:1px solid var(--line);font-family:var(--display);font-weight:700;
font-size:14px;line-height:16px;letter-spacing:-.01em;margin:0}
.brand::before{content:">_";width:32px;height:32px;flex:0 0 32px;border-radius:8px;
background:var(--accent-soft);border:1px solid #7c3a0d;display:grid;place-items:center;
color:var(--accent2);font-family:var(--mono);font-size:13px}
.brand span{color:var(--accent2)}
.sidebar nav,.sidebar .navscroll{flex:1;overflow-y:auto;overflow-x:hidden;padding:12px 10px}
.navbtn{position:relative;display:flex;align-items:center;gap:10px;width:100%;min-height:36px;
text-align:left;background:transparent;border:0;color:var(--muted);padding:7px 10px;
border-radius:var(--radius-sm);cursor:pointer;font-size:13px;font-weight:500;margin-bottom:2px;
font-family:var(--font);text-decoration:none;box-sizing:border-box;transition:background .15s,color .15s}
.navbtn:hover{background:rgb(24 27 32/.6);color:#f3f4f6;text-decoration:none}
.navbtn.active{background:var(--panel2);color:#fff;font-weight:600}
.navbtn.active::before{content:"";position:absolute;left:0;top:6px;bottom:6px;width:3px;
border-radius:99px;background:var(--accent)}
.navbtn .dot{width:18px;height:18px;flex:0 0 18px;border-radius:6px;background:var(--panel2);
border:1px solid var(--line);display:grid;place-items:center}
.navbtn.active .dot{color:var(--accent2);border-color:#7c3a0d;background:var(--accent-soft)}
.sidebar>.navbtn{margin:2px 10px;width:calc(100% - 20px)}
.sidebar>.navbtn:first-of-type{margin-top:12px}
.main>.sub,.main>.usagebars,.main>.msg{max-width:1440px;margin-left:auto;margin-right:auto;padding-left:32px;padding-right:32px;width:100%;box-sizing:border-box}
.main>#who{padding-top:20px;font-size:13px}
.sidefoot{margin-top:auto;border-top:1px solid var(--line);padding:10px;flex-shrink:0}
.sideuser{font-size:12px;font-weight:600;color:var(--txt);margin:2px 8px 8px;word-break:break-all}
.sideuser::before{content:"";display:inline-block;width:6px;height:6px;border-radius:50%;
background:#10b981;margin-right:7px;vertical-align:2px}
.disconnect{width:100%;display:inline-flex;align-items:center;justify-content:center;gap:8px;
background:transparent;border:1px solid transparent;color:var(--muted);padding:8px 14px;min-height:36px;
border-radius:var(--radius-sm);cursor:pointer;font-weight:600;font-size:13px;font-family:var(--font);
transition:background .15s,color .15s}
.disconnect:hover{background:rgb(76 5 25/.4);color:#fb7185}
.main{flex:1;min-width:0;width:100%;box-sizing:border-box}
.topbar{display:flex;align-items:center;gap:8px;height:60px;padding:0 20px;flex-wrap:nowrap;
background:rgb(18 20 24/.95);backdrop-filter:blur(8px);border-bottom:1px solid var(--line);
position:sticky;top:0;z-index:40}
.topbar h1{font-size:13px;font-family:var(--font);font-weight:600;margin:0;letter-spacing:0;white-space:nowrap}
.topbar h1::before{content:"Account home  /  ";color:var(--muted);font-weight:500}
.view{display:none;padding:20px 32px 80px;max-width:1440px;margin:0 auto;width:100%;box-sizing:border-box}
.view.active,.view.on{display:block;animation:gwfade .16s ease-out}
@keyframes gwfade{from{opacity:0}to{opacity:1}}
/* monitor stat + graph cards */
.statgrid{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-top:16px}
.graphgrid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-top:12px}
.statcard,.graphcard{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);
padding:16px;box-shadow:var(--shadow-xs);transition:border-color .15s,box-shadow .15s;min-width:0}
.statcard:hover,.graphcard:hover{border-color:var(--line2);box-shadow:var(--shadow-card)}
.statlabel{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.1em;color:var(--muted);margin-bottom:8px}
.statvalue{font-family:var(--display);font-size:20px;font-weight:700;line-height:1.25;word-break:break-word;letter-spacing:-.01em}
.statsub{font-size:11px;color:var(--faint);margin-top:4px}
.graphcard canvas{width:100%;height:74px;display:block;margin-top:10px}
.bigmetric{font-family:var(--display);font-size:28px;font-weight:700;line-height:1;letter-spacing:-.02em}
@media(max-width:1100px){.statgrid{grid-template-columns:repeat(2,1fr)}.graphgrid{grid-template-columns:1fr}}
@media(max-width:900px){.studio{flex-direction:column}.sidebar{width:100%;flex:none;height:auto;
position:static}.brand{height:56px;flex-basis:56px}.sidebar nav,.sidebar .navscroll{
display:flex;flex-wrap:wrap;gap:2px;padding:8px}.navbtn{width:auto}.navbtn.active::before{display:none}
.sidefoot{border-top:1px solid var(--line)}.view{padding:16px 16px 64px}.statgrid{grid-template-columns:1fr}}
/* legacy admin layout aliases (same Dev Pack shell) */
.layout{display:grid;grid-template-columns:268px 1fr;gap:0;align-items:start}
.side{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);
padding:10px;align-self:start;position:sticky;top:76px;box-shadow:var(--shadow-xs)}
.nav{display:flex;flex-direction:column;gap:2px}
.nav a{position:relative;display:flex;gap:10px;align-items:center;min-height:36px;padding:7px 10px;
border-radius:var(--radius-sm);color:var(--muted);text-decoration:none;font-size:13px;font-weight:500;
cursor:pointer;transition:background .15s,color .15s}
.nav a:hover{background:rgb(24 27 32/.6);color:#f3f4f6;text-decoration:none}
.nav a.on{background:var(--panel2);color:#fff;font-weight:600}
.nav a.on::before{content:"";position:absolute;left:0;top:6px;bottom:6px;width:3px;border-radius:99px;background:var(--accent)}
.side .tok{margin-top:12px;border-top:1px solid var(--line);padding-top:12px}
@media(max-width:900px){.layout{grid-template-columns:1fr}.side{position:static}}
/* ---- toasts / feedback / loading / empty states (Dev Pack menu/toast) ---- */
#gwToasts{position:fixed;right:16px;bottom:16px;z-index:9999;display:flex;flex-direction:column;gap:8px;max-width:min(380px,calc(100vw - 32px))}
.gw-toast{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--accent);color:var(--txt);
border-radius:var(--radius);padding:12px 14px;font-size:13px;line-height:1.55;box-shadow:var(--shadow-pop);
opacity:0;transform:translateY(6px);transition:opacity .18s,transform .18s;word-break:break-word;cursor:pointer}
.gw-toast.show{opacity:1;transform:none}
.gw-toast.ok{border-left-color:#10b981}.gw-toast.err,.gw-toast.error{border-left-color:#f43f5e}
.gw-toast.warn{border-left-color:#f59e0b}.gw-toast.info{border-left-color:#38bdf8}
.spinner,.gw-spinner{display:inline-block;width:14px;height:14px;flex:0 0 14px;border-radius:50%;
border:2px solid rgb(156 163 175/.35);border-top-color:var(--accent);animation:gwspin .7s linear infinite;vertical-align:-2px}
@keyframes gwspin{to{transform:rotate(360deg)}}
.skeleton,.gw-skeleton{border-radius:var(--radius-sm);min-height:16px;color:transparent!important;
background:rgb(41 45 52/.7);animation:gwpulse 1.6s ease-in-out infinite}
@keyframes gwpulse{0%,100%{opacity:1}50%{opacity:.45}}
.empty-state,.gw-empty{display:flex;flex-direction:column;align-items:center;justify-content:center;
text-align:center;padding:40px 20px;color:var(--muted);line-height:1.6}
.empty-state b,.gw-empty b{color:#e5e7eb;display:block;font-size:12px;font-weight:600;margin-bottom:4px}
.badge{display:inline-flex;align-items:center;gap:4px;font-size:11px;font-weight:600;line-height:16px;
padding:2px 8px;border-radius:6px;border:1px solid var(--line);background:var(--panel2);color:#d1d5db;white-space:nowrap}
.badge.ok,.badge.success{color:#34d399;border-color:rgb(6 95 70/.6);background:rgb(2 44 34/.4)}
.badge.bad,.badge.error,.badge.danger{color:#fb7185;border-color:rgb(136 19 55/.6);background:rgb(76 5 25/.4)}
.badge.warn,.badge.warning{color:#fbbf24;border-color:rgb(146 64 14/.6);background:rgb(69 26 3/.4)}
.badge.info{color:#38bdf8;border-color:rgb(7 89 133/.6);background:rgb(8 47 73/.4)}
.badge.owner{color:#fdba74;background:rgb(67 29 4/.6);border-color:rgb(124 58 13/.6)}
.usage,.usage-bar{height:6px;background:var(--panel2);border-radius:99px;overflow:hidden;margin-top:8px}
.usage>span,.usage-bar>span,.usage>i,.usage-bar>i{display:block;height:100%;border-radius:99px;background:var(--accent);transition:width .3s}
.usage.warn>span,.usage-bar.warn>span{background:#f59e0b}
.usage.bad>span,.usage-bar.bad>span{background:#f43f5e}
.btn[disabled],.btn.disabled{opacity:.5;cursor:not-allowed;pointer-events:none}
.btn.loading,.btn.busy,.btn.gw-busy{opacity:.75;cursor:wait;pointer-events:none}
.btn .spinner{margin-right:2px}
.copy.copied,.btn.copied{border-color:rgb(6 95 70/.6);color:#34d399}
.field-error{color:#fb7185;font-size:11px;line-height:1.5;margin-top:5px;display:none}
.field-error.show{display:block}
.inp.invalid,.inp[aria-invalid="true"]{border-color:#f43f5e;box-shadow:0 0 0 2px rgb(244 63 94/.15)}
.toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:0 0 12px}
.toolbar .inp{width:auto}.toolbar .search{flex:1 1 220px;max-width:380px}
.summary-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-top:16px}
.summary-card{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);
padding:16px;box-shadow:var(--shadow-xs);transition:border-color .15s,box-shadow .15s;min-width:0}
.summary-card:hover{border-color:var(--line2);box-shadow:var(--shadow-card)}
.summary-card .k{color:var(--muted);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.1em}
.summary-card .v{font-family:var(--display);font-size:28px;font-weight:700;line-height:1;margin-top:8px;letter-spacing:-.02em}
.summary-card .s{color:var(--faint);font-size:11px;margin-top:6px;line-height:1.5}
.cta-row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:16px}
.landing-section{margin-top:32px}
.landing-section>h2{font-size:20px;margin:0 0 6px}
.landing-section>.sub{margin-bottom:16px;max-width:820px}
.steps{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px}
.step{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);
padding:16px;box-shadow:var(--shadow-xs);transition:border-color .15s,box-shadow .15s}
.step:hover{border-color:var(--line2);box-shadow:var(--shadow-card)}
.step .n{display:grid;place-items:center;width:32px;height:32px;border-radius:8px;
background:var(--accent-soft);border:1px solid #7c3a0d;color:var(--accent2);
font-weight:700;font-size:13px;margin-bottom:12px}
.step h3{font-family:var(--display);margin:0 0 6px;font-size:15px}
details.card>summary,details.faq>summary{cursor:pointer;font-weight:600;color:var(--txt);font-size:13px}
details.faq{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);
padding:14px 16px;margin-top:10px;box-shadow:var(--shadow-xs)}
details.faq .sub{margin-top:8px}
.kbd{display:inline-flex;align-items:center;justify-content:center;min-width:22px;height:22px;padding:0 6px;
border-radius:6px;border:1px solid var(--line2);background:var(--panel2);font-size:10px;font-weight:600;color:var(--muted);box-shadow:var(--shadow-xs)}
.callout{border-radius:var(--radius);border:1px solid rgb(124 58 13/.6);background:rgb(67 29 4/.25);padding:16px}
.divider{border-top:1px solid var(--line)}
[id]{scroll-margin-top:76px}
@media(max-width:640px){.card,.card2{padding:14px}.hero{padding:20px 4px 4px}
.topnav-in{padding:0 12px}.brandmark>span:last-child{display:none}
#gwToasts{left:12px;right:12px;bottom:12px;max-width:none}
.stats{grid-template-columns:1fr}.toolbar .search{max-width:none}
table.t,table.proc{display:block;overflow-x:auto;-webkit-overflow-scrolling:touch}
.topbar{padding:0 12px}.topbar h1::before{content:""}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}
*,*::before,*::after{animation-duration:.001ms!important;transition-duration:.001ms!important}}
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
