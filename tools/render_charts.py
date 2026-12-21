#!/usr/bin/env python3
"""
Renders the Splunk dashboard for GitHub: every chart as an SVG in docs/charts/, and the
detection-status and incident-summary tables as Markdown inside README.md.

GitHub cannot run Splunk, so the numbers come from the Python reference implementation of the
detections (tools/reference_detections.py), run on the same sample data. They match what the
dashboard shows in Splunk Enterprise 9.4.

Usage:  python tools/render_charts.py           (write charts and update README)
        python tools/render_charts.py --check   (fail if the README tables are out of date)
"""
import re
import sys
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.dates as mdates  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import FuncFormatter  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reference_detections as ref  # noqa: E402
from build_app import load_detections  # noqa: E402

ROOT = ref.ROOT
OUT = ROOT / "docs" / "charts"
README = ROOT / "README.md"
START, END = "<!-- DASHBOARD:START -->", "<!-- DASHBOARD:END -->"

# Validated default palette (light surface): categorical slots in fixed order, status colours, chrome.
S1, S2, S3, S4, S5 = "#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac"
CRITICAL, SERIOUS, WARNING = "#dc3c3d", "#f18a59", "#fbb315"
INK, INK2, GRID, AXIS, SURFACE = "#191919", "#666666", "#e7e7e7", "#c2c2c2", "#ffffff"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 10, "text.color": INK,
    "axes.edgecolor": AXIS, "axes.labelcolor": INK2, "axes.titlesize": 12, "axes.titleweight": "bold",
    "axes.titlelocation": "left", "axes.titlepad": 12, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
    "xtick.color": INK2, "ytick.color": INK2, "legend.frameon": False, "legend.fontsize": 9,
    "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "svg.hashsalt": "kerame", "svg.fonttype": "path",
})
SPAN = (ref.ts("2026-12-07T00:00:00Z"), ref.ts("2026-12-14T00:00:00Z"))


def save(fig, name, subtitle=None):
    if subtitle:
        fig.text(0.01, 0.005, subtitle, fontsize=8.5, color=INK2, ha="left", va="bottom")
    fig.tight_layout(rect=(0, 0.04 if subtitle else 0, 1, 1))
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / f"{name}.svg", format="svg", metadata={"Date": None})
    plt.close(fig)


def hourly(rows, key=None, start=SPAN[0], end=SPAN[1]):
    hours = []
    h = start
    while h < end:
        hours.append(h)
        h += timedelta(hours=1)
    counts = defaultdict(Counter)
    for r in rows:
        t = ref.ts(r["timestamp"]).replace(minute=0, second=0)
        counts[key(r) if key else "all"][t] += 1
    return hours, counts


def day_axis(ax):
    ax.xaxis.set_major_locator(mdates.DayLocator())
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%a %d %b"))
    ax.set_xlim(*SPAN)
    ax.grid(axis="x", visible=False)


# ---------------------------------------------------------------- charts
def kpis(d, fired):
    txn = d["txn"]
    rate = sum(r["response_code"] == "00" for r in txn) / len(txn) * 100
    terms = len({h["terminal_id"] for h in ref.pay002(d)})
    tiles = [("Authorisations", f"{len(txn):,}", None, "7 days, 60 terminals + web shop"),
             ("Approval rate", f"{rate:.1f}%", WARNING, "below the 95% target: card testing"),
             ("Detections fired", f"{fired} / 12", CRITICAL, "every one on an injected attack"),
             ("Terminals on a rogue host", str(terms), CRITICAL, "T-ATH-009-02 -> 203.0.113.88")]
    fig, axes = plt.subplots(1, 4, figsize=(12, 2.1))
    for ax, (label, value, colour, note) in zip(axes, tiles):
        ax.axis("off")
        ax.add_patch(plt.Rectangle((0, 0), 1, 1, transform=ax.transAxes, facecolor="#f9f9f9",
                                   edgecolor=GRID, linewidth=1))
        if colour:
            ax.add_patch(plt.Rectangle((0, 0), 0.025, 1, transform=ax.transAxes, facecolor=colour, linewidth=0))
        ax.text(0.08, 0.78, label, transform=ax.transAxes, fontsize=10, color=INK2)
        ax.text(0.08, 0.38, value, transform=ax.transAxes, fontsize=26, fontweight="bold", color=INK)
        ax.text(0.08, 0.12, note, transform=ax.transAxes, fontsize=8.5, color=INK2)
    save(fig, "01_kpis")


def auth_per_hour(d):
    hours, c = hourly(d["txn"], lambda r: "approved" if r["response_code"] == "00" else "declined")
    fig, ax = plt.subplots(figsize=(12, 3.6))
    ap = [c["approved"][h] for h in hours]
    de = [c["declined"][h] for h in hours]
    ax.stackplot(hours, ap, de, colors=[S1, S2], labels=["approved", "declined"], step="post",
                 edgecolor=SURFACE, linewidth=0.6)
    peak = max(range(len(hours)), key=lambda i: de[i])
    ax.annotate(f"card testing: {de[peak]} declines in one hour", xy=(hours[peak], ap[peak] + de[peak]),
                xytext=(hours[peak] + timedelta(hours=8), ap[peak] + de[peak] - 30), fontsize=9, color=INK,
                arrowprops={"arrowstyle": "-", "color": INK2, "lw": 0.8})
    day_axis(ax)
    ax.set_ylabel("authorisations per hour")
    ax.set_ylim(0, (max(a + b for a, b in zip(ap, de))) * 1.12)
    ax.set_title("Authorisations per hour, approved vs declined")
    ax.legend(loc="upper right", ncol=2)
    save(fig, "02_authorisations_per_hour", "Stores trade 08:00-21:00 Athens time; the web shop runs longer. Times in UTC.")


def decline_by_merchant(d):
    agg = defaultdict(lambda: [0, 0])
    for r in d["txn"]:
        agg[r["merchant_id"]][0] += r["response_code"] != "00"
        agg[r["merchant_id"]][1] += 1
    rates = sorted(((m, a / b * 100) for m, (a, b) in agg.items()), key=lambda x: x[1], reverse=True)[:8][::-1]
    fig, ax = plt.subplots(figsize=(6, 3.6))
    colours = [S2 if m == "ECOM-0042" else S1 for m, _ in rates]
    ax.barh([m for m, _ in rates], [v for _, v in rates], color=colours, height=0.6)
    for i, (_, v) in enumerate(rates):
        ax.text(v + 0.3, i, f"{v:.1f}%", va="center", fontsize=9, color=INK)
    ax.set_xlabel("declined (%)")
    ax.grid(axis="y", visible=False)
    ax.set_title("Decline rate by merchant (top 8)")
    save(fig, "03_decline_rate_by_merchant", "ECOM-0042 is the web shop hit by card testing.")


CODES = {"00": "00 approved", "05": "05 do not honor", "14": "14 invalid card", "51": "51 insufficient funds",
         "54": "54 expired card"}


def card_testing_burst(d):
    s, e = ref.ts("2026-12-08T03:00:00Z"), ref.ts("2026-12-08T03:45:00Z")
    rows = [r for r in d["txn"] if r["channel"] == "ecom" and s <= ref.ts(r["timestamp"]) < e]
    minutes = [s + timedelta(minutes=i) for i in range(45)]
    c = defaultdict(Counter)
    for r in rows:
        c[CODES.get(r["response_code"], r["response_code"])][ref.ts(r["timestamp"]).replace(second=0)] += 1
    fig, ax = plt.subplots(figsize=(7.4, 3.6))
    bottom = [0] * len(minutes)
    for label, colour in zip(CODES.values(), [S1, S2, S3, S4, S5]):
        vals = [c[label][m] for m in minutes]
        ax.bar(minutes, vals, bottom=bottom, width=timedelta(seconds=50), color=colour, label=label,
               edgecolor=SURFACE, linewidth=0.6)
        bottom = [b + v for b, v in zip(bottom, vals)]
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
    ax.grid(axis="x", visible=False)
    ax.set_ylabel("authorisations per minute")
    ax.set_title("Card-testing burst, 8 Dec, by response code")
    ax.set_xlim(minutes[8], minutes[42])
    ax.legend(loc="upper left", bbox_to_anchor=(1.01, 1), fontsize=8)
    save(fig, "04_card_testing_burst", "420 attempts from 203.0.113.45 in 28 minutes; 46 approved. UTC.")


def decline_reasons(d):
    agg = {"card-testing bot": Counter(), "other customers": Counter()}
    for r in d["txn"]:
        if r["channel"] == "ecom" and r["response_code"] != "00":
            agg["card-testing bot" if r.get("client_ip") == "203.0.113.45" else "other customers"][r["response_code"]] += 1
    codes = ["05", "14", "51", "54"]
    fig, ax = plt.subplots(figsize=(6, 3.6))
    y = range(len(codes))
    for i, (src, colour) in enumerate([("other customers", S1), ("card-testing bot", S2)]):
        tot = sum(agg[src].values())
        vals = [agg[src][c] / tot * 100 for c in codes]
        ax.barh([v + (i - 0.5) * 0.36 for v in y], vals, height=0.34, color=colour,
                label=f"{src} ({tot} declines)")
        for yy, v in zip(y, vals):
            ax.text(v + 0.8, yy + (i - 0.5) * 0.36, f"{v:.0f}%", va="center", fontsize=8.5, color=INK)
    ax.set_yticks(list(y), [CODES[c] for c in codes])
    ax.set_ylim(len(codes) - 0.5, -1.4)
    ax.set_xlabel("share of the source's declines (%)")
    ax.grid(axis="y", visible=False)
    ax.set_title("E-commerce decline reasons")
    ax.set_xlim(0, 48)
    ax.legend(loc="lower right", fontsize=8)
    save(fig, "05_decline_reasons", "The bot fails on invalid and expired cards; real customers on insufficient funds.")


def findings_by_severity(rows):
    order = [("critical", CRITICAL), ("high", SERIOUS), ("medium", WARNING)]
    n = Counter(r["severity"] for r in rows if r["findings"])
    fig, ax = plt.subplots(figsize=(6, 3.2))
    ax.barh([s for s, _ in order][::-1], [n[s] for s, _ in order][::-1], color=[c for _, c in order][::-1], height=0.55)
    for i, (s, _) in enumerate(order[::-1]):
        ax.text(n[s] + 0.1, i, f"{n[s]} detection" + ("s" if n[s] != 1 else ""), va="center", fontsize=9, color=INK)
    ax.set_xlim(0, max(n.values()) + 2)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:.0f}"))
    ax.grid(axis="y", visible=False)
    ax.set_title("Detections fired, by severity")
    save(fig, "06_findings_by_severity")


TACTICS = ["Fraud (no ATT&CK tactic)", "Initial Access", "Execution", "Persistence", "Credential Access",
           "Collection", "Command and Control", "Exfiltration", "Impact"]


def findings_by_tactic(rows):
    n = Counter(r["tactic"] for r in rows if r["findings"])
    tactics = [t for t in TACTICS if n[t]][::-1]
    fig, ax = plt.subplots(figsize=(6, 3.2))
    ax.barh(tactics, [n[t] for t in tactics], color=S1, height=0.55)
    for i, t in enumerate(tactics):
        ax.text(n[t] + 0.05, i, str(n[t]), va="center", fontsize=9, color=INK)
    ax.set_xlim(0, max(n.values()) + 0.6)
    ax.set_xticks(range(0, max(n.values()) + 1))
    ax.grid(axis="y", visible=False)
    ax.set_title("Detections fired, by ATT&CK tactic")
    save(fig, "07_findings_by_tactic", "Tactics in kill-chain order, top to bottom.")


def tms_logins(d):
    logins = [r for r in d["tms"] if r.get("event") == "login"]
    hours, c = hourly(logins, lambda r: r["result"])
    fig, ax = plt.subplots(figsize=(6, 3.4))
    ok = [c["success"][h] for h in hours]
    bad = [c["failure"][h] for h in hours]
    w = timedelta(minutes=50)
    ax.bar(hours, ok, width=w, color=S1, label="success")
    ax.bar(hours, bad, bottom=ok, width=w, color=S2, label="failure")
    peak = max(range(len(hours)), key=lambda i: bad[i])
    attack = sum(1 for r in logins if r["src_ip"] == "203.0.113.77" and r["result"] == "failure")
    ax.annotate(f"{attack} failures from 203.0.113.77,\nthen a success (10 Dec 01:52-02:04)", xy=(hours[peak], bad[peak] + ok[peak]),
                xytext=(hours[peak] + timedelta(hours=14), bad[peak] + ok[peak] - 8), fontsize=9,
                arrowprops={"arrowstyle": "-", "color": INK2, "lw": 0.8})
    day_axis(ax)
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%d"))
    ax.set_xlabel("December (UTC)")
    ax.set_ylabel("logins per hour")
    ax.set_title("TMS admin logins by result")
    ax.legend(loc="upper left")
    save(fig, "08_tms_logins")


def pos_memory_access(d):
    rows = [r for r in d["win"] if r["EventCode"] == 10 and r["TargetImage"].lower().endswith("pos.exe")]
    hours, c = hourly(rows, lambda r: re.sub(r"^.*\\", "", r["SourceImage"]))
    fig, ax = plt.subplots(figsize=(6, 3.4))
    w = timedelta(minutes=50)
    a = [c["egscan.exe"][h] for h in hours]
    b = [c["svchostw.exe"][h] for h in hours]
    ax.bar(hours, a, width=w, color=S1, label="egscan.exe (EndpointGuard, allow-listed)")
    ax.bar(hours, b, bottom=a, width=w, color=S2, label="svchostw.exe (RAM scraper)")
    day_axis(ax)
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%d"))
    ax.set_xlabel("December (UTC)")
    ax.set_ylabel("Sysmon 10 events per hour")
    ax.set_title("Processes opening pos.exe")
    ax.legend(loc="upper left", fontsize=8)
    save(fig, "09_pos_memory_access", "Scanner: once a day on each of 24 hosts. Scraper: every 5 minutes on one host, all night.")


def dns_label_length(d):
    agg = defaultdict(lambda: defaultdict(list))
    for r in d["dns"]:
        t = ref.ts(r["timestamp"]).replace(minute=0, second=0)
        who = "POS-ATH-017" if r["src_host"] == "POS-ATH-017" else "other 23 POS hosts"
        agg[who][t].append(len(r["query"].split(".")[0]))
    fig, ax = plt.subplots(figsize=(6, 3.4))
    for who, colour, marker in [("other 23 POS hosts", S1, "o"), ("POS-ATH-017", S2, "s")]:
        pts = sorted((t, sum(v) / len(v)) for t, v in agg[who].items())
        ax.plot([p[0] for p in pts], [p[1] for p in pts], color=colour, lw=0, marker=marker, ms=7, label=who,
                markeredgecolor=SURFACE, markeredgewidth=1)
    day_axis(ax)
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%d"))
    ax.set_xlabel("December (UTC)")
    ax.set_ylabel("average first-label length (chars)")
    ax.set_title("DNS: first-label length per hour")
    ax.legend(loc="upper left", fontsize=8)
    ax.set_ylim(0, 62)
    save(fig, "10_dns_label_length", "One point per hour with DNS traffic. Normal names: 3-14 characters; exfiltration labels: 48-62.")


def cde_egress(d):
    agg = defaultdict(Counter)
    for r in d["fw"]:
        if ref.in_net(r["src"], "10.20.0.0/16"):
            p = ref.EGRESS_ALLOW.get((r["dst"], r["dport"]))
            dest = f"{p} ({r['dst']}:{r['dport']})" if p else f"{r['dst']}:{r['dport']}  NOT APPROVED"
            agg[dest][r["action"]] += 1
    dests = sorted(agg, key=lambda k: ("NOT" in k, -sum(agg[k].values())))[::-1]
    fig, ax = plt.subplots(figsize=(12, 3.4))
    allowed = [agg[k]["allowed"] for k in dests]
    blocked = [agg[k]["blocked"] for k in dests]
    ax.barh(dests, allowed, color=S1, height=0.55, label="allowed")
    ax.barh(dests, blocked, left=allowed, color=S3, height=0.55, label="blocked")
    for i, k in enumerate(dests):
        tot = allowed[i] + blocked[i]
        txt = f"{allowed[i]:,} allowed" + (f", {blocked[i]} blocked" if blocked[i] else "")
        ax.text(tot * 1.15, i, txt, va="center", fontsize=9, color=CRITICAL if "NOT" in k and allowed[i] else INK)
    ax.set_xscale("log")
    ax.set_xlim(0.8, 30000)
    ax.grid(axis="y", visible=False)
    ax.set_xlabel("connections from the CDE (log scale)")
    ax.set_title("Outbound connections from the cardholder data environment, by destination")
    ax.legend(loc="lower right")
    save(fig, "11_cde_egress", "Every allowed connection to an address outside the allow-list went through rule VENDOR-RDP-TEMP.")


# ---------------------------------------------------------------- tables
def detection_rows(d):
    meta = {m["id"]: m for m in load_detections()}
    rows = []
    for i, fn in ref.DETECTIONS.items():
        hits = fn(d)
        m = meta[i]
        rows.append({"id": i, "title": m["title"], "severity": m["severity"], "tactic": m["mitre_tactic"],
                     "mitre": m["mitre_attack"].split(" ")[0], "pci": m["pci_dss_v4"], "file": m["file"], "findings": len(hits), "hits": hits})
    return rows


def esc(s):
    return str(s).replace("|", "\\|")


def tables(rows):
    status = ["| ID | Detection | Severity | Tactic | Status | Findings |", "|---|---|---|---|---|---|"]
    for r in rows:
        st = "**FIRED**" if r["findings"] else "clear"
        status.append(f"| [{r['id']}](detections/{r['file']}) | {r['title']} | {r['severity']} | {r['tactic']} | {st} | {r['findings']} |")
    first = {}
    for r in rows:
        h = sorted(r["hits"], key=lambda x: x["t"])
        if not h:
            continue
        i = r["id"]
        if i == "PAY-001":
            a, dec = sum(x["attempts"] for x in h), sum(x["declines"] for x in h)
            ev = f"{a} authorisations, {dec / a * 100:.1f}% declined, {a - dec} approved"
        elif i == "PAY-012":
            ev = "allowed connections to " + ", ".join(f"{x['dst']} ({x['connections']})" for x in h) + " via rule VENDOR-RDP-TEMP"
        elif i in ("PAY-008", "PAY-010"):
            ev = h[0]["evidence"].split(": ", 1)[0] + ": " + " + ".join(x["evidence"].split(": ", 1)[1] for x in h)
        else:
            ev = h[0]["evidence"]
        first[i] = (h[0]["t"], i, r["severity"], h[0]["entity"], ev)
    summary = ["| Time (UTC) | ID | Severity | Entity | Evidence |", "|---|---|---|---|---|"]
    for t, i, sev, ent, ev in sorted(first.values()):
        summary.append(f"| {t:%d %b %H:%M:%S} | {i} | {sev} | `{esc(ent)}` | {esc(ev)} |")
    return "\n".join(status), "\n".join(summary)


def readme_block(rows):
    status, summary = tables(rows)
    c = "docs/charts"
    return f"""{START}
<!-- Generated by tools/render_charts.py from the sample data - do not edit by hand. -->

The same panels as the Splunk dashboard, rendered for GitHub from the sample data with the Python reference
implementation of the detections ([`tools/reference_detections.py`](tools/reference_detections.py)). The numbers
match what Splunk Enterprise 9.4 shows.

![Key figures: 18,925 authorisations, 93.7% approval rate, 12 of 12 detections fired, 1 terminal on a rogue host]({c}/01_kpis.svg)

### Detection status (PCI DSS 10.4.1 daily review)

{status}

### Incident summary: the attack timeline rebuilt from the detections

{summary}

### Findings

<p>
<img src="{c}/06_findings_by_severity.svg" width="49%" alt="Detections fired by severity: 5 critical, 6 high, 1 medium">
<img src="{c}/07_findings_by_tactic.svg" width="49%" alt="Detections fired by ATT&amp;CK tactic in kill-chain order">
</p>

### Payments and fraud

![Authorisations per hour, approved vs declined, with the card-testing spike on 8 December]({c}/02_authorisations_per_hour.svg)

<p>
<img src="{c}/03_decline_rate_by_merchant.svg" width="49%" alt="Decline rate by merchant: the web shop ECOM-0042 far above every store">
<img src="{c}/04_card_testing_burst.svg" width="49%" alt="Card-testing burst on 8 December, authorisations per minute by response code">
</p>
<p>
<img src="{c}/05_decline_reasons.svg" width="49%" alt="E-commerce decline reasons: the bot fails on invalid and expired cards, customers on insufficient funds">
<img src="{c}/08_tms_logins.svg" width="49%" alt="TMS admin logins per hour: 57 failures from 203.0.113.77 on 10 December">
</p>

### Cardholder data environment

<p>
<img src="{c}/09_pos_memory_access.svg" width="49%" alt="Processes opening pos.exe: the scanner once a day, the RAM scraper every 5 minutes">
<img src="{c}/10_dns_label_length.svg" width="49%" alt="DNS first-label length: POS-ATH-017 jumps to over 50 characters during exfiltration">
</p>

![Outbound connections from the CDE by destination: two addresses outside the allow-list were allowed]({c}/11_cde_egress.svg)
{END}"""


def main():
    d = ref.load()
    rows = detection_rows(d)
    block = readme_block(rows)
    text = README.read_text(encoding="utf-8")
    if START in text:
        new = re.sub(re.escape(START) + ".*?" + re.escape(END), lambda _: block, text, flags=re.S)
    else:
        new = text.replace("## What is inside", "## Dashboard\n\n" + block + "\n\n## What is inside", 1)
    if "--check" in sys.argv:
        if new != text:
            raise SystemExit("README dashboard section is out of date, run python tools/render_charts.py")
        print("README dashboard section up to date")
        return
    fired = sum(1 for r in rows if r["findings"])
    kpis(d, fired)
    auth_per_hour(d)
    decline_by_merchant(d)
    card_testing_burst(d)
    decline_reasons(d)
    findings_by_severity(rows)
    findings_by_tactic(rows)
    tms_logins(d)
    pos_memory_access(d)
    dns_label_length(d)
    cde_egress(d)
    README.write_text(new, encoding="utf-8")
    print(f"{len(list(OUT.glob('*.svg')))} charts in {OUT.relative_to(ROOT)}, README dashboard section updated")


if __name__ == "__main__":
    main()
