# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Devise Futures, Lda.
# Author: José Miranda
"""Generate out/report.html: a self-contained report (no dependencies, no network) of the CRL <-> OCSP check.

Called by the CLI with the list of per-CA results. SVG charts with tooltips, collapsible sections
(<details>), sortable/filterable tables and CSV export. Colours: validated categorical palette
(blue/orange) and the "critical" status red for serious cases (always with icon and text); light and dark mode.

Source strings are English; Portuguese is provided by ``pt_report.PT`` (see ``i18n``).
The CLI must use the same English labels as keys of ``hist`` (``HIST_BINS``) and ``tbuckets`` (``BUCKETS``).
"""
from __future__ import annotations

import datetime as dt
import html
import math
import re
from pathlib import Path

from .i18n import _, get_lang, loc, nf

E = html.escape
HIST_BINS = ["OCSP earlier", "0 s", "1 s", "2 s", "3–10 s", "11–60 s", "1–10 min", "10–60 min", "over 1 h"]
LATE_BUCKETS = [(0, "24 h–7 days"), (0, "7–30 days"), (0, "30 days–1 year"), (0, "over 1 year")]  # labels only; keys of r["late_buckets"]
BUCKETS = ["up to 2 s", "3–10 s", "11–60 s", "1–10 min", "10–60 min", "over 1 h"]

CSS = """
:root{color-scheme:light;--bg:#fafafa;--surface:#fff;--ink:#191919;--ink2:#666;--grid:#e6e6e6;--line:#d0d0d0;
--s1:#257de0;--s2:#f47230;--s3:#6a4ce2;--crit:#dc3c3d;--ok:#006c10;--warn:#8a5a00;--seq:#84b9f3;--chip:#f0f0f0}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){color-scheme:dark;--bg:#121212;--surface:#191919;
--ink:#efefef;--ink2:#9c9c9c;--grid:#2c2c2c;--line:#3a3a3a;--s1:#338ced;--s2:#e76624;--s3:#9887ef;--crit:#eb6263;--ok:#0aac23;
--warn:#fbb315;--seq:#1b64be;--chip:#262626}}
:root[data-theme=dark]{color-scheme:dark;--bg:#121212;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;--grid:#2c2c2c;
--line:#3a3a3a;--s1:#338ced;--s2:#e76624;--s3:#9887ef;--crit:#eb6263;--ok:#0aac23;--warn:#fbb315;--seq:#1b64be;--chip:#262626}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 -apple-system,BlinkMacSystemFont,
"Segoe UI",Roboto,sans-serif}main{max-width:1120px;margin:0 auto;padding:24px 20px 80px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:20px;margin:36px 0 10px;padding-top:8px;border-top:1px solid var(--line)}
h3{font-size:16px;margin:22px 0 8px}p,li{max-width:80ch}.muted{color:var(--ink2)}.small{font-size:13px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:10px 0}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px}
.kpi b{display:block;font-size:26px;line-height:1.2}.kpi span{color:var(--ink2);font-size:13px}
.badge{display:inline-block;border-radius:999px;padding:1px 10px;font-size:12px;font-weight:600;background:var(--chip)}
.b-crit{color:var(--crit);border:1px solid var(--crit)}.b-warn{color:var(--warn);border:1px solid var(--warn)}
.b-ok{color:var(--ok);border:1px solid var(--ok)}.b-fact{background:var(--chip)}.b-int{color:var(--warn);border:1px solid var(--warn)}
.b-tbc{color:var(--s2);border:1px solid var(--s2)}
table{border-collapse:collapse;width:100%;font-size:13px}td,th{white-space:nowrap}th,td{padding:5px 8px;border-bottom:1px solid var(--grid);text-align:left;
vertical-align:top}th{position:sticky;top:0;background:var(--surface);cursor:pointer;white-space:nowrap}
th.num,td.num{text-align:right;font-variant-numeric:tabular-nums}td.mono,.mono{font-family:ui-monospace,Menlo,monospace;font-size:12px}
.tw{max-height:420px;overflow:auto;border:1px solid var(--line);border-radius:8px}
details{margin:8px 0}summary{cursor:pointer;font-weight:600;padding:4px 0}details>.in{padding:6px 0 4px 2px}
.tools{display:flex;gap:8px;margin:6px 0;flex-wrap:wrap}.tools input{padding:5px 8px;border:1px solid var(--line);
border-radius:6px;background:var(--surface);color:var(--ink);min-width:240px}.tools button{padding:5px 10px;border:1px solid var(--line);
border-radius:6px;background:var(--surface);color:var(--ink);cursor:pointer}
svg{max-width:100%;height:auto;display:block}svg text{fill:var(--ink2);font-size:12px}svg .t1{fill:var(--ink)}
svg .grid{stroke:var(--grid);stroke-width:1}svg .axis{stroke:var(--line);stroke-width:1}
.pt{cursor:default}#tip{position:fixed;pointer-events:none;z-index:9;background:var(--surface);color:var(--ink);
border:1px solid var(--line);border-radius:6px;padding:6px 9px;font-size:12px;box-shadow:0 2px 8px #0003;display:none;max-width:320px}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:13px;margin:4px 0}.legend i{display:inline-block;width:11px;height:11px;
border-radius:3px;margin-right:5px;vertical-align:-1px}
.warnbox{border-left:4px solid var(--crit);padding-left:12px}
code{background:var(--chip);padding:1px 5px;border-radius:4px;font-size:12px}
@media print{details{display:block}details>summary{display:none}details>.in{display:block}.tools{display:none}}
"""

JS = """
const tip=document.getElementById('tip');
document.addEventListener('mouseover',e=>{const t=e.target.closest('[data-tip]');if(!t){tip.style.display='none';return}
tip.textContent=t.getAttribute('data-tip');tip.style.display='block'});
document.addEventListener('mousemove',e=>{if(tip.style.display==='block'){tip.style.left=Math.min(e.clientX+14,innerWidth-340)+'px';
tip.style.top=(e.clientY+14)+'px'}});
function cellVal(td){const v=td.getAttribute('data-v')??td.textContent.trim();const n=parseFloat(v);return (!isNaN(n)&&/^[-+]?[0-9.]+$/.test(v))?n:v}
document.querySelectorAll('table.sort').forEach(tb=>{
 tb.querySelectorAll('th').forEach((th,i)=>th.addEventListener('click',()=>{
  const body=tb.tBodies[0],rows=[...body.rows],dir=th.dataset.dir==='asc'?-1:1;th.dataset.dir=dir===1?'asc':'desc';
  rows.sort((a,b)=>{const x=cellVal(a.cells[i]),y=cellVal(b.cells[i]);return (x>y?1:x<y?-1:0)*dir});rows.forEach(r=>body.appendChild(r))}))});
document.querySelectorAll('input[data-for]').forEach(inp=>inp.addEventListener('input',()=>{
 const q=inp.value.toLowerCase();document.querySelectorAll('#'+inp.dataset.for+' tbody tr').forEach(r=>{
  r.style.display=r.textContent.toLowerCase().includes(q)?'':'none'})}));
document.querySelectorAll('button[data-csv]').forEach(b=>b.addEventListener('click',()=>{
 const t=document.getElementById(b.dataset.csv);const rows=[...t.rows].filter(r=>r.style.display!=='none');
 const csv=rows.map(r=>[...r.cells].map(c=>'"'+c.textContent.trim().replace(/"/g,'""')+'"').join(',')).join('\\n');
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));a.download=b.dataset.csv+'.csv';a.click()}));
"""



# ------------------------------------------------------------------ charts (SVG)
def _nice_max(v: float) -> float:
    return _axis(v)[0]


def _axis(vmax: float) -> tuple[float, list[float]]:
    """Axis top and ticks with a round step (1, 2, 2.5 or 5 x 10^k), at most 5 intervals."""
    if vmax <= 0:
        return 1.0, [0, 1.0]
    p = 10 ** math.floor(math.log10(vmax / 5))
    step = next(m * p for m in (1, 2, 2.5, 5, 10) if vmax / (m * p) <= 5.0001)
    n = math.ceil(vmax / step - 1e-9)
    return step * n, [step * k for k in range(n + 1)]


def svg_hbars(items: list[tuple[str, float, str, str]], width: int = 720) -> str:
    """items: (label, value, css colour, tooltip). Horizontal bars with the value at the end."""
    if not items:
        return ""
    lab_w, bar_h, gap = 190, 22, 6
    h = len(items) * (bar_h + gap) + 10
    vmax = max(v for _l, v, _c, _t in items) or 1
    plot = width - lab_w - 70
    out = [f'<svg viewBox="0 0 {width} {h}" role="img">']
    for i, (lab, v, col, tp) in enumerate(items):
        y = 4 + i * (bar_h + gap)
        w = max(2, plot * v / vmax) if v else 0
        out.append(f'<text x="{lab_w - 8}" y="{y + 15}" text-anchor="end" class="t1">{E(lab)}</text>')
        if v:
            out.append(f'<rect class="pt" x="{lab_w}" y="{y}" width="{w:.1f}" height="{bar_h}" rx="3" fill="{col}" '
                       f'data-tip="{E(tp)}"/>')
        out.append(f'<text x="{lab_w + w + 6}" y="{y + 15}">{nf(v)}</text>')
    out.append("</svg>")
    return "".join(out)


def svg_vbars(labels: list[str], values: list[float], color: str, *, log: bool = False, fmt: str = "{:,.0f}",
              height: int = 230, width: int = 760, tips: list[str] | None = None) -> str:
    n = len(labels)
    if not n:
        return ""
    ml, mb, mt = 66, 46, 16
    pw, ph = width - ml - 12, height - mb - mt
    vmax = max(values) or 1
    if log:
        top = math.ceil(math.log10(1 + vmax))
        scale = lambda v: ph * math.log10(1 + v) / max(1, top)
        ticks = [(10 ** k, f"{nf(10 ** k)}") for k in range(0, top + 1)]
    else:
        top, tv_ = _axis(vmax)
        scale = lambda v: ph * v / top
        ticks = [(t, loc(fmt.format(t))) for t in tv_]
    out = [f'<svg viewBox="0 0 {width} {height}" role="img">']
    for tv, tl in ticks:
        y = mt + ph - scale(tv)
        out.append(f'<line class="grid" x1="{ml}" x2="{width - 8}" y1="{y:.1f}" y2="{y:.1f}"/>'
                   f'<text x="{ml - 6}" y="{y + 4:.1f}" text-anchor="end">{tl}</text>')
    out.append(f'<line class="axis" x1="{ml}" x2="{width - 8}" y1="{mt + ph}" y2="{mt + ph}"/>')
    slot = pw / n
    bw = min(46, slot * 0.7)
    lstep = max(1, math.ceil(n / 12))
    for i, (lab, v) in enumerate(zip(labels, values)):
        x = ml + i * slot + (slot - bw) / 2
        h = scale(v)
        y = mt + ph - h
        tp = (tips[i] if tips else f"{lab}: {loc(fmt.format(v))}")
        out.append(f'<rect class="pt" x="{x:.1f}" y="{y:.1f}" width="{bw:.1f}" height="{max(h, 0):.1f}" rx="3" '
                   f'fill="{color}" data-tip="{E(tp)}"/>')
        if v and n <= 14:  # value labels only when there is room
            out.append(f'<text x="{x + bw / 2:.1f}" y="{y - 4:.1f}" text-anchor="middle" class="t1">{loc(fmt.format(v))}</text>')
        if i % lstep == 0:  # thin out the category labels so that they stay readable
            rot = n / lstep > 9
            lx, ly = x + bw / 2, mt + ph + 16
            out.append(f'<text x="{lx:.1f}" y="{ly}" text-anchor="{"end" if rot else "middle"}" '
                       + (f'transform="rotate(-40 {lx:.1f} {ly})"' if rot else "") + f'>{E(lab)}</text>')
    out.append("</svg>")
    return "".join(out)


def _parse_t(s: str) -> dt.datetime:
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")


def svg_timeline(points: list[dict], width: int = 900) -> str:
    """Timeline: each point is a discrepancy. Lanes: good / >10 min / 1–10 min / 11–60 s."""
    if not points:
        return ""
    lanes = [(_("good in OCSP"), "good"), (_("over 10 min"), "l3"), ("1–10 min", "l2"), ("11–60 s", "l1")]
    ml, mt, lane_h = 130, 14, 34
    h = mt + lane_h * len(lanes) + 38
    ts = [_parse_t(p["t"]) for p in points]
    t0, t1 = min(ts), max(ts)
    span = max((t1 - t0).total_seconds(), 1)
    pw = width - ml - 20
    out = [f'<svg viewBox="0 0 {width} {h}" role="img">']
    for i, (lab, _k) in enumerate(lanes):
        y = mt + i * lane_h + lane_h / 2
        out.append(f'<line class="grid" x1="{ml}" x2="{width - 10}" y1="{y}" y2="{y}"/>'
                   f'<text x="{ml - 8}" y="{y + 4}" text-anchor="end" class="t1">{lab}</text>')
    # axis: months
    months_total = (t1.year - t0.year) * 12 + t1.month - t0.month + 1
    step = next((k for k in (1, 2, 3, 6, 12, 24, 36, 60) if months_total / k <= 9), 120)  # at most ~9 ticks
    m = dt.datetime(t0.year, t0.month, 1)
    while m <= t1 + dt.timedelta(days=31):
        x = ml + pw * (m - t0).total_seconds() / span
        if ml <= x <= ml + pw and (m.year * 12 + m.month - 1) % step == 0:
            out.append(f'<line class="grid" x1="{x:.1f}" x2="{x:.1f}" y1="{mt}" y2="{mt + lane_h * len(lanes)}"/>'
                       f'<text x="{x:.1f}" y="{mt + lane_h * len(lanes) + 16}" text-anchor="middle">'
                       f'{m:%Y}{"" if step >= 12 else m.strftime("-%m")}</text>')
        m = dt.datetime(m.year + (m.month == 12), m.month % 12 + 1, 1)
    for p, t in zip(points, ts):
        li = [k for _l, k in lanes].index(p["lane"])
        x = ml + pw * (t - t0).total_seconds() / span
        y = mt + li * lane_h + lane_h / 2
        tip = p["tip"]
        if p["lane"] == "good":  # red diamond (shape + colour)
            out.append(f'<g class="pt" data-tip="{E(tip)}"><circle cx="{x:.1f}" cy="{y}" r="11" fill="transparent"/>'
                       f'<path d="M{x:.1f} {y - 6}l6 6-6 6-6-6z" fill="var(--crit)" stroke="var(--surface)" stroke-width="2"/></g>')
        else:
            # many overlapping points: small and translucent, so that density stays visible
            out.append(f'<g class="pt" data-tip="{E(tip)}"><circle cx="{x:.1f}" cy="{y}" r="7" fill="transparent"/>'
                       f'<circle cx="{x:.1f}" cy="{y}" r="3" fill="var(--s3)" fill-opacity="0.3"/></g>')
    out.append("</svg>")
    return "".join(out)


# ------------------------------------------------------------------ tables
MAX_TIMELINE = 3000  # max date-difference points drawn in the timeline
MAX_LIST = 2000      # max rows in the date-difference table (the full list is in discrepancies.csv)


def table(tid: str, headers: list[tuple[str, bool]], rows: list[list], search: bool = True, csv: bool = True) -> str:
    """headers: (text, numeric). rows: cells (str or (str, data-v))."""
    th = "".join(f'<th class="{"num" if num else ""}">{E(h)}</th>' for h, num in headers)
    body = []
    for r in rows:
        tds = []
        for (h, num), c in zip(headers, r):
            v, dv = (c if isinstance(c, tuple) else (c, None))
            cls = ("num " if num else "") + ("mono" if str(v).startswith("`") else "")
            txt = E(str(v).strip("`"))
            tds.append(f'<td class="{cls.strip()}"' + (f' data-v="{E(str(dv))}"' if dv is not None else "") + f">{txt}</td>")
        body.append("<tr>" + "".join(tds) + "</tr>")
    tools = ""
    if search or csv:
        tools = '<div class="tools">' + (f'<input data-for="{tid}" placeholder="{E(_("Filter…"))}" aria-label="{E(_("Filter table"))}">' if search else "") \
            + (f'<button data-csv="{tid}">{E(_("Export CSV"))}</button>' if csv else "") + "</div>"
    return f'{tools}<div class="tw"><table class="sort" id="{tid}"><thead><tr>{th}</tr></thead><tbody>{"".join(body)}</tbody></table></div>'


def data_table(tid: str, headers, rows) -> str:
    return f'<details><summary>{_("View chart data")}</summary><div class="in">{table(tid, headers, rows, False, True)}</div></details>'


def badge(kind: str) -> str:
    """Evidence badge: fact / interpretation / tbc (to be confirmed)."""
    cls, label = {"fact": ("b-fact", _("Fact")), "int": ("b-int", _("Interpretation")),
                  "tbc": ("b-tbc", _("To be confirmed"))}[kind]
    return f'<span class="badge {cls}">{label}</span>'


def b(text: str) -> str:
    return f"<b>{text}</b>"


# ------------------------------------------------------------------ report
def ca_status(r: dict) -> tuple[str, str]:
    if r.get("fatal"):
        return "b-crit", _("⚠ Error")
    c = r["counts"]
    grave = sum(v for k, v in c.items() if k not in ("ok", "revocation_time_mismatch", "revocation_reason_mismatch", "ocsp_revocation_over_24h")) \
        + (r.get("future") or 0)
    if grave:
        return "b-crit", _("⚠ Serious")
    if c.get("ocsp_revocation_over_24h"):
        return "b-crit", _("⚠ Lack of compliance")
    if any(k != "ok" for k in c):
        return "b-warn", _("△ Differences")
    return "b-ok", "✓ OK"


def case_box(x: dict, ref: str) -> str:
    """Plain-facts explanation of the single largest date difference of a CA."""
    d = int(x["time_diff_s"])
    days = abs(d) // 86400
    items = [
        _("CRL: revoked on {t}, reason {r}.", t=x["crl_revocation_time"], r=x["crl_reason"]),
        _("OCSP: status {s}, revocation date {t}, reason {r}.", s=x["ocsp_status"], t=x["ocsp_revocation_time"], r=x["ocsp_reason"]),
        (_("The OCSP date is {d} days (about {y} years) after the CRL date.", d=nf(days), y=nf(days / 365.25, 1)) if d > 0 else
         _("The OCSP date is {d} days (about {y} years) before the CRL date.", d=nf(days), y=nf(days / 365.25, 1)))
        + (" " + _("This OCSP date is also after the date of this report ({ref}).", ref=ref[:10])
           if ref and x["ocsp_revocation_time"] > ref else ""),
        _("Both sources report this serial as revoked; they differ in the revocation date and reason.")
        if "revocation_reason_mismatch" in x["problems"] else
        _("Both sources report this serial as revoked; they differ in the revocation date."),
    ]
    return (f'<div class="card"><b>{_("Largest date difference — serial {serial}", serial=E(x["serial_hex"]))}</b>'
            f'<ul>{"".join(f"<li>{E(i)}</li>" for i in items)}</ul></div>')


def section_ca(r: dict, tol: float, idx: int, ref: str = "") -> str:
    name = r["name"]
    cls, lab = ca_status(r)
    parts = [f'<h2 id="ca-{E(name)}">{E(name)} <span class="badge {cls}">{lab}</span></h2>']
    if r.get("fatal"):
        return parts[0] + f'<div class="card warnbox">{_("Error: {msg}", msg=E(r["fatal"]))}</div>'
    c = r["counts"]
    bad_rows = r["rows"]
    n_good = sum(1 for x in bad_rows if "ocsp_good" in x["problems"])
    n_time = c.get("revocation_time_mismatch", 0)
    parts.append('<div class="kpis">'
                 f'<div class="card kpi"><b>{nf(r["checked"])}</b><span>{_("serials tested (of {total} in the CRL)", total=f"{nf(r['total'])}")}</span></div>'
                 f'<div class="card kpi"><b>{nf(c.get("ok", 0))}</b><span>{_("OK ({pct}%)", pct=nf(100 * c.get('ok', 0) / max(1, r['checked']), 2))}</span></div>'
                 f'<div class="card kpi"><b style="color:var(--crit)">⚠ {nf(n_good)}</b><span>{_("revoked in the CRL but “good” in OCSP")}</span></div>'
                 f'<div class="card kpi"><b style="color:var(--crit)">⚠ {nf(r.get("future", 0))}</b><span>{_("OCSP revocation date in the future")}</span></div>'
                 f'<div class="card kpi"><b style="color:var(--crit)">{nf(r.get("late", 0))}</b><span>{_("difference &gt; 24 h (lack of compliance)")}</span></div>'
                 f'<div class="card kpi"><b style="color:var(--crit)">⚠ {nf(r.get("sig", 0))}</b><span>{_("OCSP signature / responder not valid")}</span></div>'
                 f'<div class="card kpi"><b style="color:var(--s3)">{nf(n_time)}</b><span>{_("date differences &gt; {tol:g} s", tol=tol)}</span></div></div>')
    if r.get("late"):
        parts.append(f'<div class="card warnbox">{badge("fact")} '
                     + _("Lack of compliance: {n} serials have in OCSP a revocation time that differs by more than 24 hours from the CRL date (largest: {d} days). See “Lack of compliance” at the start of the report.", n=nf(r["late"]), d=nf(r["late_max_s"] // 86400))
                     + "</div>")

    if r.get("future"):
        parts.append(f'<div class="card warnbox">{badge("fact")} '
                     + _("⚠ Serious error: {n} serials have status “revoked” in OCSP but a revocation date after the date of the OCSP response (latest: {mx}). See “Serious error” in the findings at the start of the report.", n=nf(r["future"]), mx=r["future_max"])
                     + "</div>")

    if r.get("future"):
        for key, head in (("future_by_ocsp_year", _("Future revocation dates in OCSP, by year of the OCSP date")),
                          ("future_by_crl_year", _("Serials with a future revocation date in OCSP, by year of the CRL revocation date"))):
            yrs = sorted(r[key])
            parts.append(f"<h3>{head}</h3>" + svg_vbars(yrs, [r[key][y] for y in yrs], "var(--crit)", height=190,
                         tips=[_("{y}: {n} serials", y=y, n=nf(r[key][y])) for y in yrs]))
    # chart: histogram of the differences (all revoked), log scale
    hist = r["hist"]
    vals = [hist.get(k, 0) for k in HIST_BINS]
    labels = [_(k) for k in HIST_BINS]
    parts.append(f"<h3>{_('Revocation date difference (OCSP − CRL), all revoked serials')}</h3>"
                 f'<p class="muted small">{_("Logarithmic scale: most coincide (0 s); the bars on the right are the differences to investigate.")}</p>')
    parts.append(svg_vbars(labels, vals, "var(--s1)", log=True, height=240))
    parts.append(data_table(f"h{idx}", [(_("Difference"), False), (_("Serials"), True)], [[lb, (nf(v), v)] for lb, v in zip(labels, vals)]))

    # by month
    months = sorted(r["monthly"])
    if months:
        gran = "month" if len(months) <= 12 else "quarter" if len(months) <= 36 else "year"
        per: dict[str, list[int]] = {}
        for mth in months:
            key = (mth if gran == "month" else f"{mth[:4]}-Q{(int(mth[5:7]) - 1) // 3 + 1}" if gran == "quarter" else mth[:4])
            acc = per.setdefault(key, [0, 0])
            acc[0] += r["monthly"][mth][0]
            acc[1] += r["monthly"][mth][1]
        plabels = sorted(per)
        tot = [per[k][0] for k in plabels]
        pct = [100 * per[k][1] / per[k][0] for k in plabels]
        head = {"month": _("By month of revocation"), "quarter": _("By quarter of revocation"), "year": _("By year of revocation")}[gran]
        parts.append(f"<h3>{head}</h3><p class=\"muted small\">{_('Serials revoked in each period (CRL revocation date).')}</p>")
        parts.append(svg_vbars(plabels, tot, "var(--s1)", height=210))
        parts.append(f"<p class=\"muted small\">{_('Percentage of the serials revoked in each period that have at least one discrepancy (date, reason or status). 100% means that all serials revoked in that period have a discrepancy.')}</p>")
        parts.append(svg_vbars(plabels, pct, "var(--s3)", fmt="{:.1f}%", height=210,
                               tips=[_("{m}: {bad} of {tot} with discrepancy ({p}%)", m=k, bad=per[k][1], tot=per[k][0], p=nf(p, 1))
                                     for k, p in zip(plabels, pct)]))
        parts.append(data_table(f"m{idx}", [(_("Period"), False), (_("Revoked"), True), (_("With discrepancy"), True), ("%", True)],
                                [[k, (nf(per[k][0]), per[k][0]), (nf(per[k][1]), per[k][1]), (nf(p, 2), p)] for k, p in zip(plabels, pct)]))

    # timeline
    good_rows = [x for x in bad_rows if "ocsp_good" in x["problems"]]
    diff_rows = [x for x in bad_rows if "ocsp_good" not in x["problems"]
                 and x["time_diff_s"] != "" and abs(int(x["time_diff_s"])) > 10]
    n_diff_all = len(diff_rows)
    if n_diff_all > MAX_TIMELINE:  # keep the report light: uniform sample over time
        diff_rows.sort(key=lambda x: x["crl_revocation_time"])
        diff_rows = diff_rows[::-(-n_diff_all // MAX_TIMELINE)]
    pts = []
    for x in good_rows:
        pts.append({"t": x["crl_revocation_time"], "lane": "good",
                    "tip": _("{serial} · revoked {t} · OCSP: good", serial=x["serial_hex"], t=x["crl_revocation_time"])})
    for x in diff_rows:
        d = abs(int(x["time_diff_s"]))
        lane = "l3" if d > 600 else "l2" if d > 60 else "l1"
        pts.append({"t": x["crl_revocation_time"], "lane": lane,
                    "tip": _("{serial} · CRL {crl} · OCSP {ocsp} · {d:+d} s", serial=x["serial_hex"], crl=x["crl_revocation_time"],
                             ocsp=x["ocsp_revocation_time"], d=int(x["time_diff_s"]))})
    if pts:
        parts.append(f"<h3>{_('Timeline of the most relevant cases')}</h3>"
                     f'<p class="muted small">{_("Each point is a serial, at its CRL revocation date. Red diamond = “good” in OCSP; violet circle = date difference above 10 s. Clusters indicate days with problems.")}</p>')
        parts.append(f'<div class="legend"><span><i style="background:var(--crit);transform:rotate(45deg)"></i>{_("⚠ good in OCSP")}</span>'
                     f'<span><i style="background:var(--s3);border-radius:50%"></i>{_("date difference &gt; 10 s")}</span></div>')
        parts.append(svg_timeline(pts))
        if len(diff_rows) < n_diff_all:
            parts.append('<p class="muted small">' + _("The timeline shows a uniform sample of {k} of {n} date-difference cases "
                         "(all “good” cases are shown); the table below counts all of them.", k=len(diff_rows), n=n_diff_all) + "</p>")
        # per-day aggregates (all cases, not only the sampled ones)
        byday: dict[str, list[int]] = {}
        for x in good_rows:
            byday.setdefault(x["crl_revocation_time"][:10], [0, 0])[0] += 1
        for x in bad_rows:
            if "ocsp_good" not in x["problems"] and x["time_diff_s"] != "" and abs(int(x["time_diff_s"])) > 10:
                byday.setdefault(x["crl_revocation_time"][:10], [0, 0])[1] += 1
        days = sorted(byday, key=lambda k: -(byday[k][0] * 100 + byday[k][1]))[:15]
        parts.append(f'<details><summary>{_("Days with most cases (top {n})", n=len(days))}</summary><div class="in">'
                     + table(f"d{idx}", [(_("Day"), False), ("good", True), (_("Date diff. > 10 s"), True)],
                             [[d, (nf(byday[d][0]), byday[d][0]), (nf(byday[d][1]), byday[d][1])] for d in days], False, False) + "</div></details>")

    # serials by kind of problem (a serial may appear in more than one list)
    def plist(tid: str, rows_: list[dict], head: str, note: str, nonote: str = "") -> None:
        if not rows_:
            return
        parts.append(f'<h3>{head}</h3><div class="card warnbox">{badge("fact")} {note}'
                     + (f'<br>{badge("tbc")} {nonote}' if nonote else "") + "</div>")
        top = sorted(rows_, key=lambda x: x["crl_revocation_time"])[:MAX_LIST]
        title = (_("Full list ({n} serials, sortable)", n=nf(len(rows_))) if len(top) == len(rows_) else
                 _("First {k} of {n} serials, sortable (full list in discrepancies.csv)", k=nf(len(top)), n=nf(len(rows_))))
        parts.append(f'<details open><summary>{title}</summary><div class="in">'
                     + table(tid, [(_("Serial (hex)"), False), (_("Problem"), False), (_("Revoked in CRL"), False), (_("Reason"), False),
                                   ("OCSP", False), (_("Detail"), False)],
                             [[f"`{x['serial_hex']}", x["problems"], x["crl_revocation_time"], x["crl_reason"], x["ocsp_status"], x["detail"]] for x in top])
                     + "</div></details>")

    has = lambda x, k: k in x["problems"].split(";")
    st_rows = [x for x in bad_rows if has(x, "ocsp_good") or has(x, "ocsp_unknown")]
    plist(f"g{idx}", st_rows, _("⚠ Revoked in the CRL but not as “revoked” in OCSP ({n})", n=nf(len(st_rows))),
          _("These serials are listed in the CRL as revoked and the OCSP responder does not return them as revoked."),
          _("The cause is not determined by this tool (it only compares CRL and OCSP data); only the issuing entity can explain it."))
    sg_rows = [x for x in bad_rows if has(x, "ocsp_signature_invalid")]
    plist(f"s{idx}", sg_rows, _("⚠ OCSP responses whose signature or responder certificate does not validate ({n})", n=nf(len(sg_rows))),
          _("For these serials OCSP answers, and the status, date and reason of the answer are compared with the CRL like the others; but the answer itself could not be validated (see the reason in the Detail column and the explanation at the start of the report)."))
    er_rows = [x for x in bad_rows if has(x, "ocsp_error")]
    plist(f"e{idx}", er_rows, _("⚠ Not checked: connection or responder errors ({n})", n=nf(len(er_rows))),
          _("These serials were not checked because the OCSP request failed. Run crl-ocsp-check again with --resume to retry them."))

    # date differences
    tdiffs = [x for x in bad_rows if x["time_diff_s"] != "" and "revocation_time_mismatch" in x["problems"]]
    if tdiffs:
        parts.append(f"<h3>{_('Revocation date differences above {tol:g} s ({n})', tol=tol, n=nf(len(tdiffs)))}</h3>"
                     f'<div class="card">{badge("fact")} '
                     + _("A positive sign = OCSP reports a later date than the CRL. Largest difference: {tmax:+d} s.", tmax=r["tmax"])
                     + f"<br>{badge('tbc')} "
                     + _("The cause of the differences is not determined by this tool; only the issuing entity can explain it.") + "</div>")
        parts.append(table(f"b{idx}", [(_("Bucket"), False), (_("Serials"), True)], [[_(k), (nf(r['tbuckets'][k]), r['tbuckets'][k])] for k in BUCKETS if k in r["tbuckets"]],
                           False, False))
        top = sorted(tdiffs, key=lambda x: -abs(int(x["time_diff_s"])))[:MAX_LIST]
        parts.append(case_box(top[0], ref))
        title = (_("Full list ({n} serials, sortable)", n=len(tdiffs)) if len(top) == len(tdiffs) else
                 _("Largest {k} of {n} serials, sortable (full list in discrepancies.csv)", k=len(top), n=len(tdiffs)))
        parts.append(f'<details><summary>{title}</summary><div class="in">'
                     + table(f"t{idx}", [(_("Serial (hex)"), False), (_("Date in CRL"), False), (_("Date in OCSP"), False), (_("Difference (s)"), True)],
                             [[f"`{x['serial_hex']}", x["crl_revocation_time"], x["ocsp_revocation_time"], (f"{int(x['time_diff_s']):+d}", x["time_diff_s"])]
                              for x in top]) + "</div></details>")

    # technical information
    info = "".join(f"<li>{E(i)}</li>" for i in r["info"]) + "".join(f"<li><b>{_('Warning:')}</b> {E(w)}</li>" for w in r["warnings"])
    parts.append(f'<details><summary>{_("Technical details of {name}", name=E(name))}</summary><div class="in"><ul>'
                 f'<li>{_("OCSP responder:")} <code>{E(str(r["ocsp_url"]))}</code></li>{info}</ul></div></details>')
    return "".join(parts)


def _crls_used(r: dict) -> str:
    """Summarise the CRL info lines ("CRL <src>: <text> · thisUpdate <ts>") produced by the CLI."""
    out = []
    for i in r["info"]:
        m = re.match(r"CRL .*?: (.*?) · thisUpdate (\S{16})", i)
        if m:
            out.append(f"{re.sub(r'^\d+', lambda d: nf(int(d.group())), m.group(1))} ({m.group(2)})")
    return "; ".join(out)


def _year_table(tid: str, results: list[dict], key: str, first: str) -> str:
    aff = results  # every CA, including those with no cases
    years = sorted({y for r in aff for y in r[key]})
    rows = []
    for y in years:
        vals = [r[key].get(y, 0) for r in aff]
        rows.append([y] + [(nf(v), v) for v in vals] + [(nf(sum(vals)), sum(vals))])
    tot = [sum(r[key].values()) for r in aff]
    rows.append([_("Total")] + [(nf(v), v) for v in tot] + [(nf(sum(tot)), sum(tot))])
    return table(tid, [(first, False)] + [(r["name"], True) for r in aff] + [(_("Total"), True)], rows, False, True)


def _pct(a: int, b: int) -> tuple[str, float]:
    v = 100 * a / max(1, b)
    return nf(v, 1) + "%", v


def _src(items: list[str]) -> str:
    return '<p class="muted small">' + _("Sources:") + " " + "; ".join(_(i) for i in items) + "</p>"


def section_findings(results: list[dict]) -> str:
    """Start-of-report section: the three kinds of finding, why each matters (with its normative grounds) and the tables."""
    st = [r for r in results if r["counts"].get("ocsp_good", 0) + r["counts"].get("ocsp_unknown", 0)]
    fu = [r for r in results if r.get("future")]
    la = [r for r in results if r.get("late")]
    sg = [r for r in results if r.get("sig")]
    if not (st or fu or la or sg):
        return ""
    li = lambda kind, head, text: f"<li>{badge(kind)} <b>{head}</b> {text}</li>"
    h = [f'<h2 id="findings">{_("Findings and their grounds")}</h2>',
         f'<div class="card">{_("This report classifies the discrepancies between the CRL and OCSP in four kinds. Three are serious errors; one is a lack of compliance.")}'
         f"<ol><li>{_('<b>Serious error</b>: different status in the CRL and in OCSP.')}</li>"
         f"<li>{_('<b>Serious error</b>: revocation published in OCSP with a date in the future.')}</li>"
         f"<li>{_('<b>Lack of compliance</b>: difference of more than 24 hours between the date published in the CRL and the revocation time in OCSP.')}</li>"
         f"<li>{_('<b>Serious error</b>: OCSP response whose signature or responder certificate does not validate.')}</li></ol></div>"]

    # 1. status difference
    if st:
        n = sum(r["counts"].get("ocsp_good", 0) + r["counts"].get("ocsp_unknown", 0) for r in st)
        h.append(f'<h3 id="f-status">{_("1. Serious error: different status in the CRL and in OCSP")}</h3>'
                 f'<div class="card warnbox">{badge("fact")} '
                 + _("{n} serials are listed as revoked in the CRL but OCSP does not answer “revoked” (answers “good” or “unknown”).", n=nf(n)) + "</div>"
                 f'<details open><summary>{_("Why this is a serious error")}</summary><div class="in"><ul>'
                 + li("fact", _("What the CRL says."), _("RFC 5280, 6.3.3: a serial listed in the CRL is processed as revoked (status set to the revocation reason). RFC 6960, 2.2: the “revoked” response indicates that the certificate has been revoked, either permanently or on hold."))
                 + li("fact", _("The two services must give the same answer."), _("EN 319 411-1, CSS-6.3.10-08: any update to the revocation status must be available for all methods (CRL and OCSP); CSS-6.3.10-09: the information provided by all services must be consistent over time, allowing only for delays in updating each method (the example given is OCSP updated before the next CRL); REV-6.2.4-03C: the 24 hour maximum applies to both methods."))
                 + li("fact", _("Effect of a revocation."), _("EN 319 411-2 (V2.6.1), mapping table of Regulation (EU) No 910/2014: a revoked qualified certificate loses its validity from the moment of its revocation and the revocation becomes effective immediately upon its publication. EN 319 411-1, REV-6.3.9-04: once definitively revoked (not suspended) a certificate must not be reinstated."))
                 + li("int", _("Why it is serious."), _("A relying party that checks only OCSP receives “good” (or “unknown”) for a certificate that the CA has already published as revoked, and may accept it, and signatures or seals made with it, as valid. The purpose of revocation is defeated for that relying party, and for these serials the two services of the same CA contradict each other, which is not a difference of delay. If the CRL entry is a suspension (certificateHold), “good” after a reinstatement may be legitimate; the reason is shown in the detail of each serial."))
                 + "</ul>" + _src(["RFC 5280, 6.3.3", "RFC 6960, 2.2", "EN 319 411-1 V1.5.1, CSS-6.3.10-08/-09, REV-6.2.4-03C, REV-6.3.9-04", "EN 319 411-2 V2.6.1, mapping table of Regulation (EU) No 910/2014"])
                 + "</div></details>")
        rows = []
        for r in results:
            g, u = r["counts"].get("ocsp_good", 0), r["counts"].get("ocsp_unknown", 0)
            rows.append([r["name"], (nf(r["checked"]), r["checked"]), (nf(g), g), (nf(u), u), (nf(g + u), g + u), _pct(g + u, r["checked"])])
        h.append(f"<h4>{_('By CA')}</h4>" + table("st-ca", [("CA", False), (_("Tested"), True), ("good", True), ("unknown", True), (_("Total"), True), ("%", True)], rows, False, True))
        h.append(f"<h4>{_('By year of the CRL revocation date')}</h4>" + _year_table("st-y", results, "status_by_crl_year", _("Year")))

    # 2. future dates
    if fu:
        n_fut = sum(r["future"] for r in fu)
        n_rev = sum(r["ocsp_revoked"] for r in fu)
        mx = max(r["future_max"] for r in fu)
        h.append(f'<h3 id="f-future">{_("2. Serious error: revocation published in OCSP with a date in the future")}</h3>'
                 f'<div class="card warnbox">{badge("fact")} '
                 + _("{n} serials ({pct}% of the serials that OCSP reports as revoked, in {k} affected CA(s)) have status “revoked” and a revocation date (revocationTime) after the date of the OCSP response. The latest date is {mx}.",
                     n=nf(n_fut), pct=nf(100 * n_fut / max(1, n_rev), 1), k=len(fu), mx=E(mx)) + "</div>"
                 f'<details open><summary>{_("Why this is a serious error, and what the standards say about this date")}</summary><div class="in"><ul>'
                 + li("fact", _("What the date is."), _("RFC 6960, 2.4: revocationTime is “the time at which the certificate was revoked or placed on hold”. RFC 5280, 5.1.2.6 and 5.3.2: in the CRL, the revocation date is the date on which the revocation occurred, that is, the date at which the CA processed the revocation. Both describe something that has already happened: a revocation cannot have occurred in the future."))
                 + li("fact", _("The only origin the standards give for a future date."), _("ETSI EN 319 411-1 (V1.5.1), REV-6.2.4-05A: if a revocation is requested for a future date (for example, the subject's planned cessation from his/her duties), the scheduled date may be considered as the time at which the request was received. This concerns when the request counts as received."))
                 + li("fact", _("Why it does not explain these cases."), _("These serials are already listed in the CRL as revoked, with a date in the past, and OCSP already answers “revoked” (not “good”). A scheduled revocation, treated as received only on the scheduled date, would not yet be published as revoked, in the CRL or in OCSP, before that date."))
                 + li("int", _("Why it is serious."), _("OCSP states that the certificate was revoked at a moment that has not yet occurred. Taken literally, the certificate was not yet revoked at the response date, which contradicts the status “revoked” in the same response and the CRL, and the date from which the certificate loses its validity (EN 319 411-2, mapping table of Regulation (EU) No 910/2014) becomes undefined."))
                 + li("int", _("Consequence for relying parties."), _("A validator that takes the revocation time from OCSP may treat the certificate as still valid until that date, or accept signatures and seals created until then. How each validator behaves depends on its software."))
                 + li("int", _("Where the OCSP date comes from."), _("This tool does not determine it. The expectation is that the OCSP revocation time is the moment at which the revocation was entered in the OCSP service, close to the date in the CRL (REV-6.2.4-03A and -03C: at most 24 hours). A date in the future corresponds to neither. Only the issuing entity can explain the origin of the OCSP value."))
                 + "</ul>" + _src(["RFC 6960, 2.2 and 2.4", "RFC 5280, 5.1.2.6 and 5.3.2", "EN 319 411-1 V1.5.1, REV-6.2.4-03A, -03C, -05A", "EN 319 411-2 V2.6.1, mapping table of Regulation (EU) No 910/2014"])
                 + "</div></details>")
        rows = []
        for r in results:
            rows.append([r["name"], (nf(r["ocsp_revoked"]), r["ocsp_revoked"]), (nf(r["future"]), r["future"]), _pct(r["future"], r["ocsp_revoked"]), r["future_max"]])
        tot = sum(r["ocsp_revoked"] for r in results)
        rows.append([_("All CAs"), (nf(tot), tot), (nf(n_fut), n_fut), _pct(n_fut, tot), mx])
        h.append(f"<h4>{_('By CA')}</h4>" + table("fut-ca", [("CA", False), (_("Revoked in OCSP"), True), (_("With a future date"), True),
                                                           ("%", True), (_("Latest date"), False)], rows, False, True))
        h.append(f"<h4>{_('By year of the OCSP revocation date')}</h4>" + _year_table("fut-oy", results, "future_by_ocsp_year", _("Year")))
        h.append(f"<h4>{_('By year of the CRL revocation date')}</h4>" + _year_table("fut-cy", results, "future_by_crl_year", _("Year")))

    # 3. lack of compliance: > 24 h
    if la:
        n_late = sum(r["late"] for r in la)
        n_rev = sum(r["ocsp_revoked"] for r in la)
        h.append(f'<h3 id="f-late">{_("3. Lack of compliance: difference of more than 24 hours between the CRL date and the OCSP revocation time")}</h3>'
                 f'<div class="card warnbox">{badge("fact")} '
                 + _("{n} serials ({pct}% of the serials that OCSP reports as revoked, in {k} affected CA(s)) have, in OCSP, a revocation time that differs by more than 24 hours from the date published in the CRL. Largest difference: {d} days.",
                     n=nf(n_late), pct=nf(100 * n_late / max(1, n_rev), 1), k=len(la), d=nf(max(r["late_max_s"] for r in la) // 86400)) + "</div>"
                 f'<details open><summary>{_("Why this is a lack of compliance")}</summary><div class="in"><ul>'
                 + li("fact", _("Requirement."), _("EN 319 411-1 (V1.5.1), REV-6.2.4-03A: the maximum delay between the receipt of a revocation request and the actual change of the status information being available to all relying parties shall be at most 24 hours. REV-6.2.4-03C: if the TSP supports both CRL and on-line status service, the 24 hour maximum applies to both methods. EN 319 411-2 (V2.6.1) requires these clauses (REV-6.2.4-01)."))
                 + li("int", _("How the tool applies it."), _("The date in the CRL is taken as the moment the revocation was published in the CRL, and the revocation time in OCSP as the moment it was published in OCSP. If they differ by more than 24 hours, one of the two services was updated more than 24 hours after the other, so the 24 hours of REV-6.2.4-03C were not respected in at least one of them. The difference is counted in both directions (OCSP later or earlier than the CRL)."))
                 + li("int", _("Note."), _("The standard counts the 24 hours from the receipt of the revocation request, which this tool does not have; the objective difference between the two sources is therefore the indicator used. Where the CPS documents delays and their origin (CSS-6.3.10-09A), the issuing entity can refer to it."))
                 + "</ul>" + _src(["EN 319 411-1 V1.5.1, REV-6.2.4-03A, -03C, CSS-6.3.10-09 and -09A", "EN 319 411-2 V2.6.1, REV-6.2.4-01"])
                 + "</div></details>")
        rows = []
        for r in results:
            rows.append([r["name"], (nf(r["ocsp_revoked"]), r["ocsp_revoked"]), (nf(r["late"]), r["late"]), _pct(r["late"], r["ocsp_revoked"]),
                         (nf(r["late_before"]), r["late_before"]), (nf(r["late_future"]), r["late_future"]), (nf(r["late_max_s"] // 86400), r["late_max_s"] // 86400)])
        tot = sum(r["ocsp_revoked"] for r in results)
        rows.append([_("All CAs"), (nf(tot), tot), (nf(n_late), n_late), _pct(n_late, tot), (nf(sum(r["late_before"] for r in la)), sum(r["late_before"] for r in la)),
                     (nf(sum(r["late_future"] for r in la)), sum(r["late_future"] for r in la)), (nf(max(r["late_max_s"] for r in la) // 86400), max(r["late_max_s"] for r in la) // 86400)])
        h.append(f"<h4>{_('By CA')}</h4>" + table("late-ca", [("CA", False), (_("Revoked in OCSP"), True), (_("Over 24 h"), True), ("%", True), (_("OCSP earlier than CRL"), True),
                                                              (_("Of which future date"), True), (_("Largest difference (days)"), True)], rows, False, True))
        brow = [[_(label)] + [(nf(r["late_buckets"].get(label, 0)), r["late_buckets"].get(label, 0)) for r in results] for _lim, label in LATE_BUCKETS]
        h.append(f"<h4>{_('By size of the difference')}</h4>" + table("late-b", [(_("Difference"), False)] + [(r["name"], True) for r in results], brow, False, True))
        h.append(f"<h4>{_('By year of the CRL revocation date')}</h4>" + _year_table("late-y", results, "late_by_crl_year", _("Year")))

    # 4. OCSP response not verifiable
    if sg:
        n_sig = sum(r["sig"] for r in sg)
        h.append(f'<h3 id="f-sig">{_("4. Serious error: OCSP response whose signature or responder certificate does not validate")}</h3>'
                 f'<div class="card warnbox">{badge("fact")} '
                 + _("{n} OCSP responses ({k} CA(s)) could not be validated: the signer is not the CA and its certificate is not issued directly by the CA that issued the certificate being checked.", n=nf(n_sig), k=len(sg)) + "</div>"
                 f'<details open><summary>{_("Why this is a serious error")}</summary><div class="in"><ul>'
                 + li("fact", _("Requirement."), _("RFC 6960, 4.2.2.2: an OCSP response must be signed by the CA that issued the certificate, or by a responder that this same CA has authorised. The authorisation is a certificate, issued directly by that CA, for signing OCSP responses. EN 319 411-1, OVR-6.6.3-01: the OCSP must follow RFC 6960."))
                 + li("int", _("In plain words."), _("An OCSP response is a signed answer to the question “is this certificate revoked?”. To trust it, whoever receives it must be able to check who signed it and that the CA concerned authorised that signer. Here the signer's authorisation was issued by a different CA, so that check cannot be completed. It is like a letter signed by someone whose authority was granted by another organisation."))
                 + li("int", _("Why it is serious."), _("Software that carries out this check refuses the answer, or treats the certificate status as unknown, even if the answer is correct. Software that skips the check accepts the answer without proof of who sent it. In both cases the people who rely on the certificate do not get the reliable revocation information that the standard expects (EN 319 411-1, CSS-6.3.10)."))
                 + li("int", _("What it does not mean."), _("It does not say that the status, date or reason in these responses are wrong: they are compared with the CRL separately, and may be identical. The problem is that the answer cannot be proved to come from an authorised source."))
                 + li("tbc", _("Cause."), _("This tool does not determine it. Only the issuing entity can explain why the responder's certificate was not issued by the CA concerned."))
                 + "</ul>" + _src(["RFC 6960, 4.2.2.2", "EN 319 411-1 V1.5.1, OVR-6.6.3-01"]) + "</div></details>")
        rows = [[r["name"], (nf(r["checked"]), r["checked"]), (nf(r["sig"]), r["sig"]), _pct(r["sig"], r["checked"])] for r in results]
        h.append(f"<h4>{_('By CA')}</h4>" + table("sig-ca", [("CA", False), (_("Tested"), True), (_("Invalid signature"), True), ("%", True)], rows, False, True))
        rr = [[r["name"], E(why), (nf(n), n)] for r in sg for why, n in sorted(r["sig_reasons"].items(), key=lambda kv: -kv[1])]
        h.append(f"<h4>{_('Reason reported by the tool')}</h4>" + table("sig-why", [("CA", False), (_("Reason"), False), (_("Serials"), True)], rr, False, True))
        h.append(f"<h4>{_('By year of the CRL revocation date')}</h4>" + _year_table("sig-y", results, "sig_by_crl_year", _("Year")))
    return "".join(h)


def write(results: list[dict], out_dir: Path, meta: dict) -> Path:
    tol = meta["tolerance"]
    tot_checked = sum(r["checked"] for r in results)
    tot_ok = sum(r["counts"].get("ok", 0) for r in results)
    tot_good = sum(1 for r in results for x in r["rows"] if "ocsp_good" in x["problems"])
    tot_time = sum(r["counts"].get("revocation_time_mismatch", 0) for r in results)
    tot_future = sum(r.get("future", 0) for r in results)
    tot_late = sum(r.get("late", 0) for r in results)
    tot_sig = sum(r.get("sig", 0) for r in results)
    lang = "pt-PT" if get_lang() == "pt" else "en"
    title = _("CRL ↔ OCSP check")

    h = [f'<!DOCTYPE html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
         f"<title>{title}</title><style>{CSS}</style></head><body><main>",
         f"<h1>{title}</h1>",
         f'<p class="muted">{_("Generated on {started} · {program} · tolerance on revocation date: {tol:g} s", started=E(meta["started"]), program=E(meta["program"]), tol=tol)}'
         + (f" · <b>{_('report regenerated from saved results (no new OCSP requests)')}</b>" if meta.get("report_only") else "") + "</p>"]

    # 0. framing: how much was tested
    h.append(f"<h2>{_('Test framing')}</h2>")
    ncfg = meta.get("cas_configured") or len(results)
    full = all(not r.get("partial") and r["checked"] >= r["total"] for r in results)
    with_ts = all(r.get("ts_n", 0) >= r["checked"] for r in results)  # only if every record has a timestamp
    ts0 = min((r["ts_min"] for r in results if r.get("ts_min")), default="") if with_ts else ""
    ts1 = max((r["ts_max"] for r in results if r.get("ts_max")), default="") if with_ts else ""
    h.append('<div class="card"><ul style="margin:0;padding-left:18px">'
             f"<li>{b(_('CAs tested:'))} " + _("{n} of {ncfg} in the configuration ({names}).", n=len(results), ncfg=ncfg, names=", ".join(E(r["name"]) for r in results)) + "</li>"
             f"<li>{b(_('Coverage:'))} "
             + _("{checked} of {total} revoked serials in the CRLs ({pct}%) — ", checked=f"{nf(tot_checked)}", total=f"{nf(sum(r['total'] for r in results))}",
                 pct=nf(100 * tot_checked / max(1, sum(r['total'] for r in results)), 1))
             + (_("<b>complete</b> test of the base CRLs used") if full else _("<b>partial test (sample)</b>")) + ".</li>"
             + (f"<li>{b(_('Execution period:'))} " + _("{a} to {b} (UTC).", a=E(ts0), b=E(ts1)) + "</li>" if ts0 else "")
             + f"<li>{b(_('Report generated on:'))} {E(meta['started'])}"
             + (" " + _("from already saved results (no new OCSP requests).") if meta.get("report_only") else ".") + "</li>"
             f"<li>{b(_('Not covered:'))} "
             + _("revocations after the issue of the CRLs listed below; certificates revoked only in OCSP (absent from the CRL); CAs not listed.")
             + "</li></ul></div>")
    rows0 = []
    for r in results:
        rows0.append([r["name"], (nf(r['total']), r['total']), (nf(r['checked']), r['checked']),
                      nf(100 * r['checked'] / max(1, r['total']), 1) + "%", _crls_used(r) or "—"])
    h.append(table("enq", [("CA", False), (_("In the CRL"), True), (_("Tested"), True), (_("Coverage"), True), (_("CRLs used (no. of serials; issued)"), False)],
                   rows0, False, False))
    h.append(section_findings(results))

    # 1. executive summary
    h.append(f"<h2>{_('Summary')}</h2>")
    h.append('<div class="kpis">'
             f'<div class="card kpi"><b>{nf(tot_checked)}</b><span>{_("serials tested in {n} CA(s)", n=len(results))}</span></div>'
             f'<div class="card kpi"><b>{nf(100 * tot_ok / max(1, tot_checked), 2)}%</b><span>{_("OK ({n})", n=f"{nf(tot_ok)}")}</span></div>'
             f'<div class="card kpi"><b style="color:var(--crit)">⚠ {nf(tot_good)}</b><span>{_("revoked in the CRL but “good” in OCSP")}</span></div>'
             f'<div class="card kpi"><b style="color:var(--crit)">⚠ {nf(tot_future)}</b><span>{_("OCSP revocation date in the future")}</span></div>'
             f'<div class="card kpi"><b style="color:var(--crit)">{nf(tot_late)}</b><span>{_("difference &gt; 24 h (lack of compliance)")}</span></div>'
             f'<div class="card kpi"><b style="color:var(--crit)">⚠ {nf(tot_sig)}</b><span>{_("OCSP signature / responder not valid")}</span></div>'
             f'<div class="card kpi"><b style="color:var(--s3)">{nf(tot_time)}</b><span>{_("date differences &gt; {tol:g} s", tol=tol)}</span></div></div>')
    err_ca = [(r["name"], r["counts"].get("ocsp_error", 0), r.get("untested", 0)) for r in results if r["counts"].get("ocsp_error", 0) + r.get("untested", 0)]
    if err_ca:
        h.append('<div class="card warnbox"><b>' + _("⚠ Not checked: {n} serials without a valid OCSP result ({cas}).", n=nf(sum(e + u for _n, e, u in err_ca)),
                 cas=", ".join(f"{E(n)}: " + _("{e} connection errors, {u} not yet tested", e=nf(e), u=nf(u)) for n, e, u in err_ca)) + "</b><br>"
                 + _("Serials not yet tested were added to the CRL after the last test (or the run was interrupted). Run crl-ocsp-check again with --resume (same command, same --out-dir): only these serials are queried and the report is regenerated with everything.") + "</div>")
    if tot_good or tot_future or tot_late or tot_sig:
        h.append(f'<div class="card warnbox">' + _("See “Findings and their grounds” at the start of the report: serious errors (different status in CRL and OCSP; revocation with a date in the future; invalid OCSP signature) and lack of compliance (difference over 24 hours).") + "</div>")
    if tot_good:
        h.append(f'<div class="card warnbox"><b>{_("⚠ Serious finding.")}</b> '
                 + _("{n} serial(s) revoked in the CRL are reported as “good” by OCSP. See each CA's section.", n=tot_good) + "</div>")
    rows = []
    for r in results:
        cls, lab = ca_status(r)
        g = sum(1 for x in r["rows"] if "ocsp_good" in x["problems"])
        rows.append([f"{r['name']}", (nf(r['total']), r['total']), (nf(r['checked']), r['checked']),
                     (nf(r['counts'].get('ok', 0)), r['counts'].get('ok', 0)), (nf(g), g),
                     (nf(r.get('future', 0)), r.get('future', 0)), (nf(r.get('late', 0)), r.get('late', 0)),
                     (nf(r.get('sig', 0)), r.get('sig', 0)),
                     (nf(r['counts'].get('revocation_time_mismatch', 0)), r['counts'].get('revocation_time_mismatch', 0)), lab])
    h.append(table("res", [("CA", False), (_("In the CRL"), True), (_("Tested"), True), ("OK", True), (_("good in OCSP"), True),
                           (_("Future date"), True), (_("Over 24 h"), True), (_("Invalid signature"), True), (_("Date diff."), True), (_("Status"), False)], rows, False, True))
    if len(results) > 1:
        items = []
        for r in results:
            g = sum(1 for x in r["rows"] if "ocsp_good" in x["problems"])
            nt = r["counts"].get("revocation_time_mismatch", 0)
            items += [(_("{name} · date diff.", name=r["name"]), nt, "var(--s3)", _("{name}: {n} date differences", name=r["name"], n=nt)),
                      (_("{name} · ⚠ good", name=r["name"]), g, "var(--crit)", _("{name}: {n} good in OCSP", name=r["name"], n=g)),
                      (_("{name} · future date", name=r["name"]), r.get("future", 0), "var(--crit)", _("{name}: {n} with a future date", name=r["name"], n=r.get("future", 0))),
                      (_("{name} · over 24 h", name=r["name"]), r.get("late", 0), "var(--crit)", _("{name}: {n} over 24 h", name=r["name"], n=r.get("late", 0))),
                      (_("{name} · invalid signature", name=r["name"]), r.get("sig", 0), "var(--crit)", _("{name}: {n} with invalid OCSP signature", name=r["name"], n=r.get("sig", 0)))]
        h.append(f"<h3>{_('Discrepancies by CA')}</h3>" + svg_hbars(items))

    # 2. scope and method
    h.append(f"<h2>{_('Scope and method')}</h2><details open><summary>{_('What was checked')}</summary><div class=\"in\"><ul>"
             f"<li>{badge('fact')} "
             + _("For each revoked serial in the base CRLs of each CA (partitions combined), the OCSP responder was asked for the certificate status (request by hash, RFC 6960). Expected: <code>revoked</code>, with the same date (tolerance {tol:g} s) and the same reason.", tol=tol)
             + "</li><li>"
             + _("The signature of the CRLs and of the OCSP responses was validated with the CA certificate; the validity periods (<code>nextUpdate</code>) and the <code>CertID</code> were also checked.")
             + f"</li><li>{b(_('Limits:'))} "
             + _("only serials present in the base CRLs used are tested; revocations after those CRLs were issued, and the reverse direction (revoked in OCSP and absent from the CRL), are not covered. Delta CRLs are only used if configured.")
             + "</li></ul></div></details>")
    h.append(f"<details><summary>{_('How to reproduce')}</summary><div class=\"in\">" + _("The code is published in the repository <a href=\"https://github.com/devisefutures/crl-ocsp-check\">https://github.com/devisefutures/crl-ocsp-check</a>.") + "</div></details>")

    # 3. per CA
    for i, r in enumerate(results):
        h.append(section_ca(r, tol, i, meta["started"]))

    h.append('<p class="muted small" style="margin-top:40px">'
             + _("Tool <code>crl-ocsp-check</code>. Interpretations marked “To be confirmed” are hypotheses, not conclusions.") + "</p>")
    h.append(f'</main><div id="tip" role="tooltip"></div><script>{JS}</script></body></html>')
    p = out_dir / "report.html"
    p.write_text("".join(h), encoding="utf-8")
    return p
