"""Printable 30-day report (/report, login required). Server-rendered; "Save as PDF" is the browser's print.
The window is the last 30 days, not a calendar month: that is as far back as uptime and trend data go."""
import html
import os
import time

from . import history, statuspage, trends, util
from .i18n import phrase

MAX_ROWS = 100

PAGE = """<!doctype html><html lang="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title><style>
body{font:13px/1.45 system-ui,sans-serif;color:#111;background:#fff;max-width:800px;margin:auto;padding:16px}
h1{font-size:20px;margin:0}h2{font-size:14px;margin:18px 0 6px}p{margin:2px 0;color:#555}
table{width:100%%;border-collapse:collapse}th,td{text-align:left;padding:4px 6px;border-bottom:1px solid #ccc;vertical-align:top}
tr{break-inside:avoid}nav{margin-bottom:12px}a,button{font:inherit;color:#0550ae}
@media print{nav{display:none}body{padding:0}@page{margin:14mm}}
</style></head><body><nav><a href="/">&larr; Dashboard</a> <button onclick="window.print()">%s</button></nav>
%s</body></html>"""


def _table(head, rows):
    cells = lambda row, tag: "".join("<%s>%s</%s>" % (tag, html.escape(str(c)), tag) for c in row)
    return "<table><tr>%s</tr>%s</table>" % (cells(head, "th"), "".join("<tr>%s</tr>" % cells(r, "td") for r in rows))


def render(conf, now=None):
    now = int(time.time() * 1000 if now is None else now)
    lang = conf.get("language", "en")
    t = lambda en, idn: idn if lang == "id" else en
    cut = now - statuspage.DAYS * statuspage.DAY
    base = conf["paths"]["base"]
    hist = util.read_json(os.path.join(base, "statuspage.json"), {}) or {}
    ledger = conf["paths"]["ledger"]
    records = [r for r in history.load_ledger(ledger) if r["occurredAt"] >= cut]
    unread = False          # a missing ledger means no incidents; an unreadable one must not look like that
    try:
        with open(ledger, "rb"):
            pass
    except FileNotFoundError:
        pass
    except OSError:
        unread = True
        records = [{"process": v[0], "occurredAt": v[1], "recovered": v[2] is not None,
                    "downtimeSeconds": None if v[2] is None else (v[2] - v[1]) // 1000}
                   for v in hist.get("incidents", {}).values() if v[1] >= cut]

    names = dict((p["name"], p.get("display_name") or p["name"]) for p in conf.get("processes") or [])
    if not names:
        names = {"_server": "Server"}
    gaps = [g for g in hist.get("gaps", []) if g[1] > cut]
    services = []
    for name, title in sorted(names.items(), key=lambda x: x[1].lower()):
        down = [[v[1], v[2] if v[2] is not None else now] for v in hist.get("incidents", {}).values() if v[0] == name]
        since = hist.get("since", {}).get(name)
        first = max(since, cut) if since else now
        pct = statuspage._ratio(down, gaps, first, now)
        services.append((title, t("no data", "belum ada data") if pct is None else "%.2f%%" % pct,
                         sum(1 for r in records if r.get("process") == name),
                         statuspage._length(statuspage._overlap(down, first, now), lang)))

    body = "<h1>%s</h1><p>%s &middot; %s &ndash; %s</p>" % (
        t("Monthly report", "Laporan bulanan"), html.escape(str(conf.get("node_name") or os.uname().nodename)),
        statuspage._when(cut, "%d %b %Y", lang), statuspage._when(now, "%d %b %Y, %H:%M UTC", lang))
    body += "<h2>%s</h2>" % t("Uptime per service", "Uptime per layanan")
    body += _table((t("Service", "Layanan"), "Uptime", t("Incidents", "Insiden"), t("Downtime", "Waktu mati")), services)

    points = trends.read(os.path.join(base, trends.NAME), "30d", now / 1000.0)
    body += "<h2>%s</h2>" % t("Resource use", "Pemakaian sumber daya")
    rows = []
    # columns in a point: 0 time, then trends.FIELDS
    for label, avg, peak in (("CPU", 1, 2), ("RAM", 3, 4), ("Disk", 5, 5)):
        a = [p[avg] for p in points if p[avg] is not None]
        b = [p[peak] for p in points if p[peak] is not None]
        if a and b:
            rows.append((label, "%.1f%%" % (sum(a) / len(a)), "%.1f%%" % max(b)))
    body += _table((t("Resource", "Sumber daya"), t("Average", "Rata-rata"), t("Peak", "Puncak")), rows) if rows else (
        "<p>%s</p>" % t('No trend data. Set "trends": {"enabled": true} in the config and restart umon.',
                        'Belum ada data tren. Set "trends": {"enabled": true} di config lalu restart umon.'))

    body += "<h2>%s</h2>" % t("Incidents", "Daftar insiden")
    records.sort(key=lambda r: r["occurredAt"], reverse=True)
    if unread:
        body += "<p><b>%s</b></p>" % t("The incident ledger cannot be read by the web panel, so causes are missing and this list may be incomplete.",
                                       "Ledger insiden tidak bisa dibaca panel web, jadi penyebab tidak ada dan daftar ini mungkin tidak lengkap.")
    rows = []
    for r in records[:MAX_ROWS]:
        secs = r.get("downtimeSeconds")
        rows.append((statuspage._when(r["occurredAt"], "%d %b, %H:%M", lang), names.get(r.get("process"), r.get("process") or "-"),
                     phrase(lang, r.get("message") or r.get("kind") or "-"),
                     statuspage._length(secs * 1000, lang) if secs is not None
                     else t("recovered", "pulih") if r.get("recovered") else t("not recovered", "belum pulih")))
    body += _table((t("Time (UTC)", "Waktu (UTC)"), t("Service", "Layanan"), t("Cause", "Penyebab"), t("Down for", "Lama mati")),
                   rows) if rows else "" if unread else "<p>%s</p>" % t("No incidents recorded.", "Tidak ada insiden tercatat.")
    if len(records) > MAX_ROWS:
        body += "<p>%s</p>" % (t("%d older incidents not shown.", "%d insiden lebih lama tidak ditampilkan.") % (len(records) - MAX_ROWS))
    title = "UMON · " + t("Monthly report", "Laporan bulanan")
    return PAGE % ("id" if lang == "id" else "en", title, t("Print / Save as PDF", "Cetak / Simpan PDF"), body)
