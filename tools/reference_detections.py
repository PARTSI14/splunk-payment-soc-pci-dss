"""
Python reference implementation of every SPL detection and hunt.

Splunk cannot run in CI or on GitHub, so the same logic (same fields, thresholds and lookups)
lives here once and is used by:
  * tests/test_detections.py   - checks each detection fires on its attack and nowhere else
  * tools/render_charts.py     - draws the dashboard charts and tables shown on GitHub

If you change a threshold in detections/*.spl, change it here too.
Each function returns the rows the SPL would return, plus three summary keys:
  t (datetime of the first evidence), entity, evidence.
"""
import csv
import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "sample_data"
LOOKUPS = ROOT / "splunk_app" / "payment_soc" / "lookups"


# ------------------------------------------------------------------ loading
def ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")


def jsonl(name, data=DATA):
    with open(data / name, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def kv(name, data=DATA):
    rows = []
    pat = re.compile(r'(\w+)=("[^"]*"|\S+)')
    with open(data / name, encoding="utf-8") as f:
        for line in f:
            t, rest = line.rstrip("\n").split(" ", 1)
            row = {k: v.strip('"') for k, v in pat.findall(rest)}
            row["timestamp"] = t
            rows.append(row)
    return rows


def lookup(name):
    with open(LOOKUPS / name, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load(data=DATA):
    return {"txn": jsonl("pos_transactions.json", data), "win": jsonl("windows.json", data),
            "dns": jsonl("dns.json", data), "tms": kv("tms.log", data), "fw": kv("firewall.log", data)}


APPROVED_HOSTS = {r["host_endpoint"] for r in lookup("approved_payment_hosts.csv")}
EGRESS_ALLOW = {(r["dst"], r["dport"]): r["purpose"] for r in lookup("cde_egress_allowlist.csv")}
ENC = re.compile(r"(?i)\s-e[a-z]*\s+[A-Za-z0-9+/=]{20,}")
STAGING = re.compile(r"(?i)^C:.(ProgramData|Windows.Temp|Users.Public|Users.[^.]+.AppData.Local.Temp).+[.](exe|dll|ps1|bat|dat)$")


def in_net(ip, net):
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(net)
    except ValueError:
        return False


# ------------------------------------------------------------------ detections
def pay001(d):
    buckets = defaultdict(list)
    for r in d["txn"]:
        if r["channel"] != "ecom":
            continue
        t = ts(r["timestamp"])
        b = t.replace(minute=(t.minute // 30) * 30, second=0)
        buckets[(b, r["merchant_id"], r.get("client_ip"), r.get("device_id"))].append(r)
    out = []
    for (b, m, ip, dev), rows in sorted(buckets.items()):
        a = len(rows)
        dec = sum(r["response_code"] != "00" for r in rows)
        avg = sum(r["amount"] for r in rows) / a
        if a >= 50 and dec / a * 100 >= 50 and avg < 5:
            out.append({"t": b, "merchant_id": m, "client_ip": ip, "device_id": dev, "attempts": a, "declines": dec,
                        "entity": f"{ip} / {dev}",
                        "evidence": f"{a} authorisations, {dec / a * 100:.1f}% declined, {a - dec} approved"})
    return out


def pay002(d):
    agg = defaultdict(list)
    for r in d["txn"]:
        if r["channel"] == "pos" and r["host_endpoint"] not in APPROVED_HOSTS:
            agg[(r["store_id"], r["terminal_id"], r["host_endpoint"])].append(r)
    return [{"t": ts(rows[0]["timestamp"]), "terminal_id": term, "txns": len(rows),
             "amount_eur": round(sum(r["amount"] for r in rows), 2), "entity": term,
             "evidence": f"{len(rows)} transactions (EUR {sum(r['amount'] for r in rows):,.2f}) routed to {host}"}
            for (store, term, host), rows in agg.items()]


def pay003(d):
    agg = defaultdict(lambda: {"f": 0, "s": 0, "first": None, "succ": None})
    for r in (x for x in d["tms"] if x.get("event") == "login"):
        a = agg[(r["user"], r["src_ip"])]
        t = ts(r["timestamp"])
        a["first"] = min(a["first"] or t, t)
        if r["result"] == "failure":
            a["f"] += 1
        else:
            a["s"] += 1
            a["succ"] = max(a["succ"] or t, t)
    return [{"t": a["first"], "user": u, "src_ip": ip, "failures": a["f"], "successes": a["s"],
             "entity": f"{u} from {ip}",
             "evidence": f"{a['f']} failed TMS logins, then success at {a['succ']:%H:%M:%S}"}
            for (u, ip), a in agg.items() if a["f"] >= 10 and a["s"] >= 1 and a["succ"] > a["first"]]


def pay004(d):
    out = []
    for r in d["tms"]:
        if r.get("event") == "login" and r.get("result") == "success":
            internal = in_net(r["src_ip"], "10.10.0.0/16")
            if not internal or r.get("mfa") == "not_enrolled":
                t = ts(r["timestamp"])
                off = "yes" if t.hour < 6 or t.hour >= 19 else "no"
                out.append({"t": t, "user": r["user"], "src_ip": r["src_ip"], "entity": f"{r['user']} from {r['src_ip']}",
                            "evidence": f"internal={'yes' if internal else 'no'}, mfa={r.get('mfa')}, off_hours={off}"})
    return out


def pay005(d):
    out = []
    for r in d["tms"]:
        if r.get("event") == "config_change" and r.get("parameter") == "host_endpoint":
            out.append({"t": ts(r["timestamp"]), "terminal_id": r["terminal_id"], "new_value": r["new_value"],
                        "critical": r["new_value"] not in APPROVED_HOSTS or r.get("change_ticket") == "none",
                        "entity": f"{r['user']} from {r['src_ip']}",
                        "evidence": f"{r['terminal_id']} host_endpoint {r['old_value']} -> {r['new_value']} "
                                    f"(ticket: {r.get('change_ticket')})"})
    return out


def pay006(d):
    agg = defaultdict(lambda: {"f": 0, "s": 0, "first": None})
    for r in d["win"]:
        if r["EventCode"] in (4624, 4625) and r.get("LogonType") == 10:
            ip = r["IpAddress"]
            if not any(in_net(ip, n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
                a = agg[(r["Computer"], ip, r["TargetUserName"])]
                a["s" if r["EventCode"] == 4624 else "f"] += 1
                t = ts(r["timestamp"])
                a["first"] = min(a["first"] or t, t)
    return [{"t": a["first"], "Computer": c, "IpAddress": ip, "TargetUserName": u, "failed": a["f"], "succeeded": a["s"],
             "entity": c, "evidence": f"RDP as {u} from {ip}: {a['f']} failed, {a['s']} succeeded"}
            for (c, ip, u), a in agg.items() if a["s"] > 0]


def pay007(d):
    return [{"t": ts(r["timestamp"]), "Computer": r["Computer"], "entity": r["Computer"],
             "evidence": f"by {r['User']}: {r['CommandLine'][:48]}..."}
            for r in d["win"] if r["EventCode"] == 1 and r["Image"].lower().endswith("powershell.exe")
            and ENC.search(r["CommandLine"])]


def pay008(d):
    out = []
    for r in d["win"]:
        if r["EventCode"] in (7045, 4698):
            path = r.get("ImagePath") or r.get("TaskContent", "")
            if not re.search(r"(?i)Program Files.EndpointGuard.", path):
                art = r.get("ServiceName") or r.get("TaskName")
                out.append({"t": ts(r["timestamp"]), "Computer": r["Computer"], "artifact": art, "entity": r["Computer"],
                            "evidence": f"persistence: {art}"})
    return out


def pay009(d):
    agg = defaultdict(list)
    for r in d["win"]:
        if (r["EventCode"] == 10 and r["TargetImage"].lower().endswith("pos.exe")
                and not re.search(r"(?i)Program Files.EndpointGuard.egscan.exe$", r["SourceImage"])):
            agg[(r["Computer"], r["SourceImage"])].append(r)
    return [{"t": ts(rows[0]["timestamp"]), "Computer": c, "SourceImage": s, "accesses": len(rows), "entity": c,
             "evidence": f"{s} read pos.exe memory {len(rows)} times ({rows[0]['GrantedAccess']})"}
            for (c, s), rows in agg.items()]


def pay010(d):
    agg = defaultdict(list)
    for r in d["win"]:
        if r["EventCode"] == 11 and STAGING.search(r["TargetFilename"]):
            agg[(r["Computer"], r["Image"], r["TargetFilename"])].append(r)
    return [{"t": ts(rows[0]["timestamp"]), "Computer": c, "TargetFilename": f, "count": len(rows), "entity": c,
             "evidence": f"written: {f}"} for (c, i, f), rows in agg.items()]


def pay011(d):
    agg = defaultdict(lambda: {"q": set(), "len": [], "first": None})
    for r in d["dns"]:
        labels = r["query"].split(".")
        a = agg[(r["src_host"], ".".join(labels[-2:]))]
        a["q"].add(r["query"])
        a["len"].append(len(labels[0]))
        t = ts(r["timestamp"])
        a["first"] = min(a["first"] or t, t)
    out = []
    for (h, parent), a in agg.items():
        avg = sum(a["len"]) / len(a["len"])
        if len(a["q"]) >= 50 and avg >= 30:
            out.append({"t": a["first"], "src_host": h, "parent": parent, "unique_queries": len(a["q"]), "entity": h,
                        "evidence": f"{len(a['q'])} DNS queries to {parent} (about {round(len(a['q']) * avg / 2)} bytes)"})
    return out


def pay012(d):
    agg = defaultdict(lambda: {"rules": set(), "n": 0, "first": None})
    for r in d["fw"]:
        if r["action"] == "allowed" and in_net(r["src"], "10.20.0.0/16") and (r["dst"], r["dport"]) not in EGRESS_ALLOW:
            a = agg[(r["src"], r["dst"])]
            a["rules"].add(r["rule"])
            a["n"] += 1
            t = ts(r["timestamp"])
            a["first"] = min(a["first"] or t, t)
    return [{"t": a["first"], "src": s, "dst": dst, "rules": a["rules"], "connections": a["n"], "entity": s,
             "evidence": f"{a['n']} allowed connections to {dst} via rule {', '.join(sorted(a['rules']))}"}
            for (s, dst), a in agg.items()]


DETECTIONS = {f"PAY-{i:03d}": f for i, f in enumerate(
    [pay001, pay002, pay003, pay004, pay005, pay006, pay007, pay008, pay009, pay010, pay011, pay012], start=1)}


# ------------------------------------------------------------------ hunts
def hunt001(data=DATA):
    ip_re = re.compile(r"203\.0\.113\.\d{1,3}")
    sources = {"pos_transactions.json": "kerame:pos:txn", "windows.json": "kerame:windows",
               "dns.json": "kerame:dns", "tms.log": "kerame:tms", "firewall.log": "kerame:fw"}
    count, seen_in = defaultdict(int), defaultdict(set)
    for name, st in sources.items():
        with open(data / name, encoding="utf-8") as f:
            for raw in f:
                for ip in set(ip_re.findall(raw)):
                    count[ip] += 1
                    seen_in[ip].add(st)
    return dict(count), seen_in
