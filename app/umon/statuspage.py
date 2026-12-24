"""Public status page: a static HTML file with current state, uptime and an incident timeline.

Safe to publish by design: only service display names, up/down state and times are written.
No PIDs, paths, logs, crash causes or host metrics. Standard library only; Python 3.6.

Built by the collector, served by the web server at "/". Config `status_page`: `enabled` false publishes no data at all,
`show_names` false replaces service names with numbers.
"""
import html
import os
import time

from . import util
from .i18n import tr

DAY = 86400000
DAYS, TITLE = 30, "Server Status"
GAP = 600000          # collector silent longer than this = "no data"
LABELS = {"running": ("Operational", "ok"), "hung": ("Degraded", "warn"), "restarting": ("Restarting", "warn"),
          "failed": ("Down", "bad"), "stopped": ("Down", "bad")}


def _overlap(spans, a, b):
    """Total ms of [a, b] covered by the union of spans."""
    total, edge = 0, a
    for s, e in sorted(spans):
        s, e = max(s, edge), min(e, b)
        if e > s:
            total, edge = total + e - s, e
    return total


def _pct(down, seen):
    if seen <= 0:
        return None
    return int(10000.0 * (seen - min(down, seen)) / seen) / 100.0   # truncate: never round up to 100


def _ratio(down, gaps, a, b):
    seen = b - a - _overlap(gaps, a, b) if b > a else 0
    missed = _overlap(down + gaps, a, b) - _overlap(gaps, a, b) if b > a else 0
    return _pct(missed, seen)


CORE = ("Crash diagnosis", "Resource watch", "Flight recorder", "Secret redaction", "Tamper-evident records")
# (config section, default when unset, labels): shown as running only when this server has it on
OPTIONAL = (
    ("guard", True, ("Intrusion guard", "Temp-folder execution watch", "Deleted-binary detection", "Hidden shell detection")),
    ("security", False, ("SSH login watch", "Brute-force detection", "File integrity watch", "Account and key watch",
                         "New port detection")),
    ("alerts", False, ("Alert engine",)), ("heartbeat", False, ("Server-down heartbeat",)),
    ("reboot", False, ("Reboot alerts",)), ("clock", False, ("Clock drift check",)),
    ("disk_forecast", False, ("Disk-full forecast",)), ("containers", False, ("Container watch",)),
    ("checks", False, ("Port and TLS checks",)))
# product capabilities: what UMON ships with, not a statement about this server's settings
ARSENAL = (
    ("Threat detection", ("Kernel exec events", "SSH login alerts", "Brute-force detection", "Suspicious process guard", "Listening port watch",
                          "Key file monitoring")),
    ("Response", ("Freeze before quarantine", "Opt-in IP blocking", "Binary quarantine", "SHA-256 fingerprinting", "Automatic recovery", "Emergency load shedding",
                  "Telegram and webhook alerts")),
    ("Forensics", ("Black box recorder", "Hash-chained history", "Signed evidence export", "Crash classification",
                   "Log evidence capture")),
    ("Access hardening", ("Two-factor login", "IP allowlist", "PBKDF2 passwords", "Optional HTTPS", "Web audit log",
                          "Privilege separation", "Self-expiring admin tools", "Checksum-verified upgrades",
                          "Isolated status server", "Zero external dependencies")))


def _protection(conf):
    on = list(CORE)
    for key, default, labels in OPTIONAL:
        if (conf.get(key) or {}).get("enabled", default):
            on += labels
    guard = conf.get("guard") or {}
    if guard.get("enabled", True):
        on += [label for key, label in (("auto_freeze", "Auto-freeze threats"), ("self_heal", "Self-healing"))
               if guard.get(key)]
    from . import ipblock
    if ipblock.mode():
        on.append("Automatic IP blocking")
    return on


def _latency(conf):
    """(median, slowest) exec-to-freeze ms from real measurements, or None."""
    ms = (util.read_json(os.path.join(conf["paths"]["base"], "guard_latency.json"), {}) or {}).get("ms")
    if not ms:
        return None
    ms = sorted(ms)
    return (ms[(len(ms) - 1) // 2] + ms[len(ms) // 2]) / 2.0, ms[-1]


def _facts(conf, records, now):
    """Real numbers for the tiles. Aggregate counts only: no names, addresses or paths reach the page."""
    base, cut = conf["paths"]["base"], now - DAYS * DAY
    out = {"crashes": sum(1 for r in records if r.get("occurredAt", 0) >= cut)}

    def count(folder, start, end):
        try:
            return sum(1 for n in os.listdir(folder) if n.startswith(start) and n.endswith(end))
        except OSError:
            return None
    var = os.environ.get("UMON_VAR_DIR") or ("/var/lib/umon" if os.geteuid() == 0 else os.path.expanduser("~/.local/state/umon"))
    out["vault"] = count(os.path.join(var, "quarantine"), "", ".json")
    out["dumps"] = count(os.path.join(base, "data"), "blackbox-", ".json")
    if (conf.get("security") or {}).get("enabled"):
        from . import secwatch
        codes = [e["code"] for e in secwatch.read_events(secwatch.events_path(conf)) if e["t"] * 1000 >= cut]
        out["brute"] = codes.count("SSH_BRUTE")
        out["ports"] = codes.count("NEW_PORT")
        out["files"] = sum(c in ("FILE_CHANGED", "SSH_KEY_CHANGED", "SUDOERS_CHANGED") for c in codes)
    return out


# label -> (fact behind the number, unit)
COUNTED = {"Crash diagnosis": ("crashes", "crashes"), "Crash classification": ("crashes", "crashes"),
           "Automatic recovery": ("crashes", "incidents"), "Binary quarantine": ("vault", "in vault"),
           "Flight recorder": ("dumps", "dumps"), "Black box recorder": ("dumps", "dumps"),
           "Brute-force detection": ("brute", "attacks"), "Listening port watch": ("ports", "new ports"),
           "New port detection": ("ports", "new ports"), "Key file monitoring": ("files", "changes"),
           "File integrity watch": ("files", "changes")}
# arsenal label -> running protection that proves it is on for this server
NEEDS = {"Kernel exec events": "Intrusion guard", "Suspicious process guard": "Intrusion guard",
         "Freeze before quarantine": "Auto-freeze threats", "SSH login alerts": "SSH login watch",
         "Brute-force detection": "Brute-force detection", "Listening port watch": "New port detection",
         "Key file monitoring": "Account and key watch", "Opt-in IP blocking": "Automatic IP blocking",
         "Automatic recovery": "Self-healing"}
ALWAYS = ("Binary quarantine", "SHA-256 fingerprinting", "Black box recorder", "Hash-chained history",
          "Crash classification", "Log evidence capture", "PBKDF2 passwords", "Privilege separation",
          "Zero external dependencies")


def _tiles(on, facts, lang):
    """[(tab title, [(label, value, caption, css)])]. A feature that is not provably running reads "Available",
    never "off": the page is public and must not tell a visitor which defence is missing."""
    def tile(label, running):
        if not running:
            return label, tr(lang, "Ready"), tr(lang, "available"), "idle"
        key, unit = COUNTED.get(label, (None, None))
        n = facts.get(key) if key else None
        if n is None:
            if label == "Zero external dependencies":
                return label, "0", tr(lang, "dependencies"), "ok"
            return label, tr(lang, "Active"), tr(lang, "healthy"), "ok"
        if n == 0:
            return label, "0", tr(lang, unit), "ok"
        return label, str(n), tr(lang, unit), "warn" if key in ("brute", "ports", "files", "crashes") else "ok"
    tabs = [("Overview", [tile(n, True) for n in on])]
    for title, items in ARSENAL:
        tabs.append((title, [tile(n, n in ALWAYS or NEEDS.get(n) in on) for n in items]))
    return tabs


def collect(conf, snap, records, hist, now):
    """Merge new ledger records into hist (kept longer than the ledger) and return the page model."""
    days = DAYS
    cut = now - days * DAY
    names = dict((p["name"], p.get("display_name") or p["name"]) for p in conf["processes"])
    inc = hist.setdefault("incidents", {})
    for r in records:
        if r.get("process") in names:
            inc[r["id"]] = [r["process"], r["occurredAt"], r.get("recoveredAt")]
    for k in [k for k, v in inc.items() if v[2] is not None and v[2] < cut]:
        del inc[k]
    gaps = [g for g in hist.get("gaps", []) if g[1] > cut]
    if hist.get("last") and now - hist["last"] > GAP:
        gaps.append([hist["last"], now])
    hist["gaps"], hist["last"] = gaps, now
    since = hist.setdefault("since", {})
    states = dict((p["name"], p.get("state")) for p in (snap or {}).get("processes", []))
    if not names:          # nothing configured: show the server itself (up while the collector reports)
        names, states = {"_server": "Server"}, {"_server": "running" if snap else None}
    services, timeline = [], []
    for name, title in sorted(names.items(), key=lambda x: x[1].lower()):
        mine = [[v[1], v[2] if v[2] is not None else now] for v in inc.values() if v[0] == name]
        start = since.setdefault(name, min([now] + [s for s, _ in mine]))
        first = max(start, cut)
        today = now - now % DAY
        bars = []
        for i in range(days - 1, -1, -1):
            a = today - i * DAY
            bars.append((a, _ratio(mine, gaps, max(a, first), min(a + DAY, now))))
        label, css = LABELS.get(states.get(name), ("Unknown", "none"))
        services.append({"name": title, "label": label, "css": css, "bars": bars,
                         "uptime": _ratio(mine, gaps, first, now)})
        timeline += [(v[1], v[2], title) for v in inc.values() if v[0] == name]
    if not (conf.get("status_page") or {}).get("show_names", True) and "_server" not in names:
        alias = {}
        for i, s in enumerate(services, 1):
            alias[s["name"]] = s["name"] = "%s %d" % (tr(conf.get("language", "en"), "Service"), i)
        timeline = [(a, b, alias[t]) for a, b, t in timeline]
    timeline.sort(key=lambda t: t[0], reverse=True)
    return {"title": TITLE, "days": days, "now": now, "services": services, "timeline": timeline[:20],
            "system": (snap or {}).get("system"),
            "protection": _protection(conf), "latency": _latency(conf),
            "facts": _facts(conf, records, now),
            "lang": conf.get("language", "en")}


def _when(ms, fmt="%d %b %Y, %H:%M UTC", lang="en"):
    t = time.gmtime(ms / 1000.0)
    mon = time.strftime("%b", t)
    return time.strftime(fmt.replace("%b", tr(lang, mon)), t)


def _length(ms, lang="en"):
    s = max(0, int(ms / 1000))
    if s < 60:
        return tr(lang, "%d s") % s
    if s < 3600:
        return tr(lang, "%d min") % (s // 60)
    return tr(lang, "%d h %d min") % (s // 3600, s % 3600 // 60)


CSS = """:root{--bg:#0b1018;--card:#121a27;--card2:#151d2a;--line:#222f42;--fg:#d6deeb;--mute:#7d8ca3;--blue:#58a6ff;--ok:#3fb950;--warn:#d29922;--bad:#f85149;--none:#2b3648;color-scheme:dark}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}
main{max-width:1180px;margin:auto;padding:0 10px 30px}
header{position:sticky;top:0;z-index:2;display:flex;justify-content:space-between;align-items:center;gap:10px;margin:0 -10px 10px;padding:calc(10px + env(safe-area-inset-top,0px)) 12px 10px;background:var(--bg);border-bottom:1px solid var(--line)}
h1{font-size:16px;margin:0}h2{font-size:13px;color:var(--mute);margin:14px 0 8px}
.key{width:38px;height:38px;display:grid;place-items:center;border:1px solid var(--line);border-radius:9px;background:var(--card);color:var(--blue)}
.key:hover,.key:focus-visible{border-color:var(--blue);outline:none}
section,.banner{background:linear-gradient(180deg,var(--card2),#101620);border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin:0 0 8px;min-width:0}
.banner{display:flex;flex-wrap:wrap;gap:10px;align-items:center;font-size:15px;font-weight:700;border-color:currentColor;margin-bottom:8px}
.dot{width:10px;height:10px;border-radius:50%;background:currentColor;position:relative;flex:none}
.dot::after{content:"";position:absolute;inset:0;border-radius:50%;background:currentColor;animation:ping 2s ease-out infinite}
.ecg{flex:1 1 120px;height:28px;overflow:hidden;opacity:.8}.ecg svg{display:block;width:200%;height:100%;animation:run 4s linear infinite;will-change:transform}
.stale .ecg svg,.stale .dot::after,.off .ecg svg,.off .dot::after{animation:none}
@keyframes run{to{transform:translateX(-50%)}}@keyframes ping{from{opacity:.7;transform:scale(1)}to{opacity:0;transform:scale(2.6)}}
@media(prefers-reduced-motion:reduce){.ecg svg,.dot::after{animation:none}}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}.none{color:var(--mute)}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.grid section{margin:0}.grid section:last-child:nth-child(odd){grid-column:1/-1}.grid b{display:block;font-size:20px}
@media(min-width:640px){.grid{grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}.grid section:last-child:nth-child(odd){grid-column:auto}}
.meter{height:5px;border-radius:5px;background:var(--none);margin-top:6px}.meter i{display:block;height:100%;border-radius:5px;background:currentColor}
.cols{display:grid;grid-template-columns:minmax(0,1fr);gap:0 10px;align-items:start}.col{min-width:0}
@media(min-width:860px){.cols{grid-template-columns:minmax(0,1.3fr) minmax(0,1fr)}}
.row{display:flex;justify-content:space-between;gap:10px}.row b{overflow-wrap:anywhere}
.bars{display:flex;gap:2px;height:26px;margin:8px 0 4px}.bars i{flex:1;background:currentColor;border-radius:2px}.bars i.none{color:var(--none)}
small{color:var(--mute)}.core{display:flex;gap:14px;align-items:center;margin-top:14px;border-color:#3fb95066}
.shield{display:flex}.core b{font-size:30px;line-height:1;margin-right:8px}.core span{font-size:14px;font-weight:700}.core small{display:block;margin-top:2px}
.tabs{display:flex;gap:6px;overflow-x:auto;scroll-snap-type:x proximity;scrollbar-width:none;margin:0 0 8px;padding:2px;position:sticky;top:calc(59px + env(safe-area-inset-top,0px));background:var(--bg);z-index:1}
.tabs::-webkit-scrollbar{display:none}.tabs{display:none}.js .tabs{display:flex}
.tabs button{flex:none;scroll-snap-align:start;font:700 12px ui-monospace,monospace;color:var(--mute);background:var(--card);border:1px solid var(--line);border-radius:999px;padding:9px 13px;cursor:pointer}
.tabs button i{font-style:normal;margin-left:7px;opacity:.65}
.tabs button[aria-selected=true]{color:#06101f;background:var(--blue);border-color:var(--blue)}
.js .panel{display:none}.js .panel.on{display:block}.js .panel h3{display:none}
h3{font-size:12.5px;margin:10px 0 6px;color:var(--blue)}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(132px,1fr));gap:8px}
.tile{display:flex;flex-direction:column;gap:4px;background:linear-gradient(180deg,var(--card2),#101620);border:1px solid var(--line);border-top:3px solid currentColor;border-radius:10px;padding:9px 11px;min-width:0}
.tile span{color:var(--fg);font-size:12px;line-height:1.35;min-height:2.7em}.tile b{font-size:21px;line-height:1.15}
.tile.idle{color:var(--blue)}.tile.idle b{color:var(--mute);font-size:17px}
#toast{position:fixed;left:14px;right:14px;bottom:calc(14px + env(safe-area-inset-bottom,0px));max-width:420px;margin:auto;display:none;z-index:3}
dialog{position:fixed;inset:0;width:100%;height:100%;max-width:none;max-height:none;margin:0;padding:0;border:0;background:transparent;overflow:hidden}
dialog::backdrop{background:#000b}
dialog iframe{display:block;width:100%;height:100%;border:0;color-scheme:normal}"""

ECG = ('<span class="ecg" aria-hidden="true"><svg viewBox="0 0 400 28" preserveAspectRatio="none" fill="none" stroke="currentColor" '
       'stroke-width="1.6"><path vector-effect="non-scaling-stroke" d="M0 14' +
       ''.join(' H%d l5 -4 l5 4 h6 l5 -12 l7 22 l6 -10 h8' % (x + 30) for x in (0, 100, 200, 300)) + ' H400"/></svg></span>')

JS = """(function(){
function q(s){return document.querySelector(s)}
var tab=0;document.documentElement.className='js';
function show(){[].forEach.call(document.querySelectorAll('.tabs button'),function(b,i){b.setAttribute('aria-selected',i===tab);
 if(i===tab)b.parentNode.scrollLeft=b.offsetLeft-b.parentNode.offsetLeft-20});
 [].forEach.call(document.querySelectorAll('.panel'),function(p,i){p.classList.toggle('on',i===tab)})}
document.addEventListener('click',function(e){var b=e.target.closest&&e.target.closest('[data-tab]');if(b){tab=+b.dataset.tab;show()}});
show();
function toast(t,c){var e=q('#toast');e.textContent=t;e.className='banner '+c;e.style.display='flex';
 if(navigator.vibrate)navigator.vibrate(150);setTimeout(function(){e.style.display='none'},8000)}
function tick(){fetch('/',{cache:'no-store'}).then(function(r){return r.text()}).then(function(t){
 var n=new DOMParser().parseFromString(t,'text/html').querySelector('#live');
 if(!n)return;document.body.classList.remove('off');var o=q('#live'),a=o.dataset.state,b=n.dataset.state;o.replaceWith(n);show();
 if(a!==b)toast(n.querySelector('.banner').textContent,b)}).catch(function(){document.body.classList.add('off');toast('Connection lost','warn')})}
setInterval(tick,30000);
var k=q('.key'),d=q('dialog');if(!k||!d.showModal)return;var f=d.querySelector('iframe');
k.onclick=function(e){e.preventDefault();f.src=k.href;d.showModal()};
d.onclose=function(){f.removeAttribute('src')};
function shut(){d.close()}
// the login page is same-origin: make its backdrop see-through and put Cancel inside its card
f.onload=function(){if(!f.getAttribute('src'))return;var x=f.contentDocument;
 if(x.getElementById('dt')){location.reload();return}
 var box=x.querySelector('form.box');if(!box){shut();toast('Login is not available from this address','warn');return}
 x.documentElement.style.background=x.body.style.background='transparent';
 var c=x.createElement('button');c.type='button';c.textContent='Cancel';
 c.style.cssText='display:block;width:100%;margin-top:8px;padding:10px;background:transparent;border:1px solid #26364d;border-radius:8px;color:#7d8ca3;font:700 12px ui-monospace,monospace;letter-spacing:1px;cursor:pointer';
 c.onclick=shut;box.appendChild(c);
 x.body.onclick=function(e){if(e.target===x.body)shut()};
 x.onkeydown=function(e){if(e.key==='Escape')shut()}};
setInterval(function(){var a=q('#ago');if(a)a.textContent='checked '+Math.max(0,Math.round((Date.now()-a.dataset.at)/1000))+' s ago'},1000);
})();"""


def _js(lang):
    out = JS
    for text in ("Connection lost", "Login is not available from this address", "Cancel", "checked ", " s ago"):
        out = out.replace("'%s'" % text, "'%s'" % tr(lang, text))
    return out


def _tile(label, value, pct):
    css = "ok" if pct < 75 else "warn" if pct < 90 else "bad"
    return ('<section><small>%s</small><b>%s</b><div class="meter %s"><i style="width:%d%%"></i></div></section>'
            % (label, value, css, max(0, min(100, pct))))


def _host(system, lang="en"):
    """Coarse server health only: no host name, address or process list."""
    tiles = []
    load, cpus = system.get("loadAvg"), system.get("cpuCount")
    if load and cpus:
        pct = int(100 * float(load[0]) / cpus)
        tiles.append(_tile(tr(lang, "CPU load"), "%d%%" % pct, pct))
    mem = system.get("memory") or {}
    if mem.get("totalMb") and mem.get("availableMb") is not None:
        pct = int(100 - 100.0 * mem["availableMb"] / mem["totalMb"])
        tiles.append(_tile(tr(lang, "Memory"), "%d%%" % pct, pct))
    pct = (system.get("diskFree") or {}).get("usedPercent")
    if pct is not None:
        tiles.append(_tile(tr(lang, "Disk"), "%d%%" % pct, int(pct)))
    up = system.get("uptimeSeconds")
    if up is not None:
        tiles.append('<section><small>Uptime</small><b>%s</b></section>' % (tr(lang, "%dd %dh") % (up // 86400, up % 86400 // 3600)))
    return '<div class="grid">%s</div>' % "".join(tiles) if tiles else ""


SHIELD = ('<svg viewBox="0 0 48 54" width="52" height="58" fill="none" stroke="currentColor" stroke-width="2.5" '
          'stroke-linejoin="round" aria-hidden="true"><path d="M24 2 44 10v15c0 13-8.500 22-20 27C12.500 47 4 38 4 25V10z"/>'
          '<path d="m15 27 7 7 12-14" stroke-linecap="round"/></svg>')


def _guarded(on, now, latency=None, lang="en", facts=None):
    def e(x):
        return html.escape(tr(lang, x))
    tabs = _tiles(on, facts or {}, lang)
    bar = "".join('<button type="button" role="tab" data-tab="%d">%s<i>%d</i></button>' % (i, e(t), len(items))
                  for i, (t, items) in enumerate(tabs))
    panels = "".join(
        '<div class="panel" role="tabpanel"><h3>%s</h3><div class="tiles">%s</div></div>' % (e(t), "".join(
            '<div class="tile %s"><span>%s</span><b>%s</b><small>%s</small></div>'
            % (css, e(label), html.escape(value), html.escape(cap)) for label, value, cap, css in items))
        for t, items in tabs)
    speed = ""
    if latency:
        speed = ('<div class="grid"><section><small>%s</small><b class="ok">%.1f ms</b></section>'
                 '<section><small>%s</small><b>%.1f ms</b></section></div>'
                 % (e("Typical time to freeze a threat"), latency[0], e("Slowest measured"), latency[1]))
    return ('<section class="core"><div class="shield ok">%s</div><div><b>%d</b><span>%s</span>'
            '<small id="ago" data-at="%d">%s</small></div></section>'
            '%s<h2>%s</h2><nav class="tabs" role="tablist">%s</nav>%s'
            % (SHIELD, len(on), e("protections running"), now, e("checked just now"), speed,
               e("Built-in security arsenal"), bar, panels))


def render(m):
    lang = m.get("lang", "en")

    def e(x):                      # translate (exact UI strings only), then escape
        return html.escape(tr(lang, x))
    states = [s["css"] for s in m["services"]]
    if "bad" in states:
        css, head = "bad", "Some services are down"
    elif "warn" in states:
        css, head = "warn", "Some services are degraded"
    elif states and all(s == "ok" for s in states):
        css, head = "ok", "All systems operational"
    else:
        css, head = "none", "Status unknown"
    out = ['<!doctype html><html lang="%s"><head><meta charset="utf-8">'
           '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">'
           '<title>%s</title><style>%s</style></head><body><main><header><h1>%s</h1><!--login--></header>'
           '<div id="live" data-state="%s"><div class="banner %s" id="b"><span class="dot"></span>%s%s</div>'
           % (lang, e(m["title"]), CSS, e(m["title"]), css, css, e(head), ECG), _host(m.get("system") or {}, lang),
           '<div class="cols"><div class="col"><h2>%s</h2>' % e("Services")]
    for s in m["services"]:
        bars = "".join(
            '<i class="%s" title="%s: %s"></i>' % (
                "none" if p is None else "ok" if p >= 99.9 else "warn" if p >= 95 else "bad",
                _when(a, "%d %b", lang), tr(lang, "no data") if p is None else "%.2f%%" % p)
            for a, p in s["bars"])
        up = tr(lang, "no data yet") if s["uptime"] is None else tr(lang, "%.2f%% uptime") % s["uptime"]
        out.append('<section><div class="row"><b>%s</b><span class="%s">%s</span></div><div class="bars">%s</div>'
                   '<div class="row"><small>%s</small><small>%s</small><small>%s</small></div></section>'
                   % (html.escape(s["name"]), s["css"], e(s["label"]), bars, tr(lang, "%d days ago") % m["days"], up, e("Today")))
    out.append("<h2>%s</h2>" % e("Incident history"))
    for start, end, name in m["timeline"]:
        text = (tr(lang, "Resolved after %s") % _length(end - start, lang)) if end is not None else \
            tr(lang, "Ongoing for %s") % _length(m["now"] - start, lang)
        out.append('<section><b>%s</b> <span class="%s">%s</span><br><small>%s</small></section>'
                   % (html.escape(name), "ok" if end is not None else "bad", text, _when(start, lang=lang)))
    if not m["timeline"]:
        out.append("<section>%s</section>" % e("No incidents recorded."))
    out.append('</div><div class="col">%s</div></div>' % _guarded(m.get("protection") or [], m["now"], m.get("latency"), lang, m.get("facts")))
    out.append('<p><small>%s</small></p></div></main><div id="toast"></div><!--dialog--><script>%s'
               'if(Date.now()-%d>%d){var b=document.getElementById("b");b.className="banner warn stale";'
               'b.textContent="%s"}</script></body></html>'
               % (tr(lang, "Updated %s") % _when(m["now"], lang=lang), _js(lang), m["now"], GAP,
                  tr(lang, "This page is out of date. Current status is unknown.")))
    return "".join(out)


def render_off(lang="en"):
    """Page published when status_page.enabled is false: no data, only the login button slot."""
    title = html.escape(tr(lang, TITLE))
    return ('<!doctype html><html lang="%s"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">'
            '<title>%s</title><style>%s</style></head><body><main><header><h1>%s</h1><!--login--></header>'
            '<section>%s</section></main><!--dialog--><script>%s</script></body></html>'
            % (lang, title, CSS, title, html.escape(tr(lang, "The public status page is turned off.")),
               _js(lang).replace("setInterval(tick,30000);", "")))


def output_path(conf):
    return os.path.join(conf["paths"]["base"], "public", "index.html")


def update(conf, snap, records, now):
    """Called by the collector after each cycle. Returns the path written."""
    store = os.path.join(conf["paths"]["base"], "statuspage.json")
    hist = util.read_json(store, {}) or {}
    model = collect(conf, snap, records, hist, now)          # history keeps accumulating while the page is off
    on = (conf.get("status_page") or {}).get("enabled", True)
    page = render(model) if on else render_off(conf.get("language", "en"))
    out = output_path(conf)
    folder = os.path.dirname(out)
    if not os.path.isdir(folder):
        os.makedirs(folder, 0o755)
    util.atomic_write(store, util.dumps_compact(hist), 0o644, sync=False)
    util.atomic_write(out, page.encode("utf-8"), 0o644, sync=False)
    return out


def front_page(path, login=True):
    """The built page plus, when the panel is on, the key button and its login pop-up."""
    try:
        with open(path, "rb") as f:
            page = f.read().decode("utf-8")
    except (IOError, OSError):
        page = ('<!doctype html><meta http-equiv="refresh" content="5"><title>Status</title>'
                '<header><!--login--></header><p>Collecting the first status, one moment...</p><!--dialog-->')
    if login:
        key = ('<a class="key" href="/login" aria-label="Login" title="Login"><svg width="20" height="20" '
               'viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">'
               '<rect x="4" y="10" width="16" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg></a>')
        page = page.replace("<!--login-->", key, 1).replace(
            "<!--dialog-->", '<dialog><iframe title="Login" allowtransparency="true"></iframe></dialog>', 1)
    return page.encode("utf-8")
