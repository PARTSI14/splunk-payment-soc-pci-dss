"""
Logic tests for the SPL detections.

Splunk cannot run in GitHub Actions, so each detection's logic is re-implemented here in
plain Python (same fields, same thresholds, same allow-lists) and run against the synthetic
data. Every test checks two things:

  1. the detection fires on the injected attack, with the right entity, and
  2. it stays quiet on the baseline and on the "false-positive traps" in the data.

If you change a threshold in detections/*.spl, change it here too.
"""
import csv
import ipaddress
import json
import re
import subprocess
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "sample_data"
LOOKUPS = ROOT / "splunk_app" / "payment_soc" / "lookups"


# ------------------------------------------------------------------ loading
def ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")


def jsonl(name):
    with open(DATA / name, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def kv(name):
    rows = []
    pat = re.compile(r'(\w+)=("[^"]*"|\S+)')
    with open(DATA / name, encoding="utf-8") as f:
        for line in f:
            t, rest = line.rstrip("\n").split(" ", 1)
            row = {k: v.strip('"') for k, v in pat.findall(rest)}
            row["timestamp"] = t
            rows.append(row)
    return rows


def lookup(name):
    with open(LOOKUPS / name, encoding="utf-8") as f:
        return list(csv.DictReader(f))


@pytest.fixture(scope="session", autouse=True)
def regenerate():
    """Always test freshly generated data, and prove the generator is deterministic."""
    before = {p.name: p.read_bytes() for p in DATA.glob("*") if p.is_file()}
    subprocess.run([sys.executable, str(ROOT / "generator" / "generate_data.py"), "--out", str(DATA)],
                   check=True, capture_output=True)
    after = {p.name: p.read_bytes() for p in DATA.glob("*") if p.is_file()}
    if before:
        assert before == after, "generator output changed - commit the regenerated sample_data"


@pytest.fixture(scope="session")
def txn(regenerate):
    return jsonl("pos_transactions.json")


@pytest.fixture(scope="session")
def win(regenerate):
    return jsonl("windows.json")


@pytest.fixture(scope="session")
def dns(regenerate):
    return jsonl("dns.json")


@pytest.fixture(scope="session")
def tms(regenerate):
    return kv("tms.log")


@pytest.fixture(scope="session")
def fw(regenerate):
    return kv("firewall.log")


APPROVED_HOSTS = {r["host_endpoint"] for r in lookup("approved_payment_hosts.csv")}
EGRESS_ALLOW = {(r["dst"], r["dport"]) for r in lookup("cde_egress_allowlist.csv")}


def in_net(ip, net):
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(net)
    except ValueError:
        return False


# ------------------------------------------------------------------ PAY-001
def pay001(txn):
    buckets = defaultdict(list)
    for r in txn:
        if r["channel"] != "ecom":
            continue
        t = ts(r["timestamp"])
        b = t.replace(minute=(t.minute // 30) * 30, second=0)
        buckets[(b, r["merchant_id"], r.get("client_ip"), r.get("device_id"))].append(r)
    hits = []
    for key, rows in buckets.items():
        attempts = len(rows)
        declines = sum(r["response_code"] != "00" for r in rows)
        avg_amount = sum(r["amount"] for r in rows) / attempts
        if attempts >= 50 and declines / attempts * 100 >= 50 and avg_amount < 5:
            hits.append(key)
    return hits


def test_pay001_card_testing(txn):
    hits = pay001(txn)
    assert hits, "card testing burst not detected"
    assert {h[2] for h in hits} == {"203.0.113.45"}
    assert {h[3] for h in hits} == {"fp-9a1c44e0"}


# ------------------------------------------------------------------ PAY-002
def test_pay002_unapproved_payment_host(txn):
    terms = {r["terminal_id"] for r in txn if r["channel"] == "pos" and r["host_endpoint"] not in APPROVED_HOSTS}
    assert terms == {"T-ATH-009-02"}


# ------------------------------------------------------------------ PAY-003
def test_pay003_tms_bruteforce(tms):
    agg = defaultdict(lambda: {"f": 0, "s": 0, "first": None, "succ": None})
    for r in (x for x in tms if x.get("event") == "login"):
        a = agg[(r["user"], r["src_ip"])]
        t = ts(r["timestamp"])
        a["first"] = min(a["first"] or t, t)
        if r["result"] == "failure":
            a["f"] += 1
        else:
            a["s"] += 1
            a["succ"] = max(a["succ"] or t, t)
    hits = [k for k, a in agg.items() if a["f"] >= 10 and a["s"] >= 1 and a["succ"] > a["first"]]
    assert hits == [("admin", "203.0.113.77")]


# ------------------------------------------------------------------ PAY-004
def test_pay004_tms_risky_login(tms):
    hits = [r for r in tms if r.get("event") == "login" and r.get("result") == "success"
            and (not in_net(r["src_ip"], "10.10.0.0/16") or r.get("mfa") == "not_enrolled")]
    assert [(r["user"], r["src_ip"]) for r in hits] == [("admin", "203.0.113.77")]


# ------------------------------------------------------------------ PAY-005
def test_pay005_payment_host_changed(tms):
    changes = [r for r in tms if r.get("event") == "config_change" and r.get("parameter") == "host_endpoint"]
    assert len(changes) == 1
    c = changes[0]
    assert c["new_value"] not in APPROVED_HOSTS and c["terminal_id"] == "T-ATH-009-02"
    # FP trap: the three legitimate config changes are not host_endpoint changes
    assert sum(r.get("event") == "config_change" for r in tms) == 4


# ------------------------------------------------------------------ PAY-006
def test_pay006_external_rdp(win):
    agg = defaultdict(lambda: [0, 0])
    for r in win:
        if r["EventCode"] in (4624, 4625) and r.get("LogonType") == 10:
            ip = r["IpAddress"]
            if not any(in_net(ip, n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
                agg[(r["Computer"], ip, r["TargetUserName"])][r["EventCode"] == 4624] += 1
    hits = {k: v for k, v in agg.items() if v[1] > 0}
    assert list(hits) == [("POS-ATH-017", "203.0.113.66", "support")]
    assert hits[("POS-ATH-017", "203.0.113.66", "support")][0] == 9


# ------------------------------------------------------------------ PAY-007
ENC = re.compile(r"(?i)\s-e[a-z]*\s+[A-Za-z0-9+/=]{20,}")


def test_pay007_encoded_powershell(win):
    hits = [r for r in win if r["EventCode"] == 1 and r["Image"].lower().endswith("powershell.exe")
            and ENC.search(r["CommandLine"])]
    assert {r["Computer"] for r in hits} == {"POS-ATH-017"}
    # FP trap: 168 benign "-ExecutionPolicy Bypass -File" runs must not match
    benign = [r for r in win if r["EventCode"] == 1 and "inventory.ps1" in r.get("CommandLine", "")]
    assert len(benign) == 24 * 7 and not any(ENC.search(r["CommandLine"]) for r in benign)


# ------------------------------------------------------------------ PAY-008
def test_pay008_persistence(win):
    hits = []
    for r in win:
        if r["EventCode"] in (7045, 4698):
            path = r.get("ImagePath") or r.get("TaskContent", "")
            if not re.search(r"(?i)Program Files.EndpointGuard.", path):
                hits.append((r["Computer"], r.get("ServiceName") or r.get("TaskName")))
    assert sorted(hits) == [("POS-ATH-017", "WinDefendSvcUpdate"),
                            ("POS-ATH-017", "\\Microsoft\\Windows\\Sync\\TelemetrySync")]


# ------------------------------------------------------------------ PAY-009
def test_pay009_pos_memory_access(win):
    hits = {(r["Computer"], r["SourceImage"]) for r in win
            if r["EventCode"] == 10 and r["TargetImage"].lower().endswith("pos.exe")
            and not re.search(r"(?i)Program Files.EndpointGuard.egscan.exe$", r["SourceImage"])}
    assert hits == {("POS-ATH-017", "C:\\ProgramData\\Microsoft\\Crypto\\svchostw.exe")}


# ------------------------------------------------------------------ PAY-010
STAGING = re.compile(r"(?i)^C:.(ProgramData|Windows.Temp|Users.Public|Users.[^.]+.AppData.Local.Temp).+[.](exe|dll|ps1|bat|dat)$")


def test_pay010_staging_drop(win):
    files = {r["TargetFilename"] for r in win if r["EventCode"] == 11 and STAGING.search(r["TargetFilename"])}
    assert files == {"C:\\ProgramData\\Microsoft\\Crypto\\svchostw.exe",
                     "C:\\ProgramData\\Microsoft\\Crypto\\tmp\\mem.dat"}


# ------------------------------------------------------------------ PAY-011
def test_pay011_dns_tunnelling(dns):
    agg = defaultdict(lambda: {"q": set(), "len": []})
    for r in dns:
        labels = r["query"].split(".")
        parent = ".".join(labels[-2:])
        a = agg[(r["src_host"], parent)]
        a["q"].add(r["query"])
        a["len"].append(len(labels[0]))
    hits = [k for k, a in agg.items() if len(a["q"]) >= 50 and sum(a["len"]) / len(a["len"]) >= 30]
    assert hits == [("POS-ATH-017", "cdn-sync-telemetry.example")]


# ------------------------------------------------------------------ PAY-012
def test_pay012_cde_egress(fw):
    hits = defaultdict(set)
    for r in fw:
        if r["action"] == "allowed" and in_net(r["src"], "10.20.0.0/16") and (r["dst"], r["dport"]) not in EGRESS_ALLOW:
            hits[(r["src"], r["dst"])].add(r["rule"])
    assert dict(hits) == {("10.20.17.17", "203.0.113.66"): {"VENDOR-RDP-TEMP"},
                          ("10.20.17.17", "203.0.113.53"): {"VENDOR-RDP-TEMP"}}


# ------------------------------------------------------------------ hygiene
def test_no_real_card_data(txn):
    """PCI DSS 3.3/3.4: sample data must never contain anything that looks like a full PAN."""
    pan = re.compile(r"\b\d{13,19}\b")
    with open(DATA / "pos_transactions.json", encoding="utf-8") as f:
        assert not pan.search(f.read())


def test_every_detection_has_a_test():
    ids = {p.name[:7] for p in (ROOT / "detections").glob("PAY-*.spl")}
    tested = {n[5:11].upper().replace("PAY", "PAY-") for n in globals() if n.startswith("test_pay")}
    assert ids == tested, f"missing tests for {ids - tested}"


def test_generated_files_up_to_date():
    subprocess.run([sys.executable, str(ROOT / "tools" / "build_app.py"), "--check"], check=True)


# ------------------------------------------------------------------ HUNT-001
def test_hunt001_attacker_infrastructure_pivot(regenerate):
    """Same logic as the SPL: regex every 203.0.113.x in the raw event, dedup per event, count per IP.
    The expected numbers were also confirmed in Splunk 9.4 on the sample data."""
    ip_re = re.compile(r"203\.0\.113\.\d{1,3}")
    sources = {"pos_transactions.json": "korvelo:pos:txn", "windows.json": "korvelo:windows",
               "dns.json": "korvelo:dns", "tms.log": "korvelo:tms", "firewall.log": "korvelo:fw"}
    count, seen_in = defaultdict(int), defaultdict(set)
    for name, st in sources.items():
        with open(DATA / name, encoding="utf-8") as f:
            for raw in f:
                for ip in set(ip_re.findall(raw)):
                    count[ip] += 1
                    seen_in[ip].add(st)
    assert dict(count) == {"203.0.113.45": 420, "203.0.113.53": 150, "203.0.113.66": 15,
                           "203.0.113.77": 60, "203.0.113.88": 172}
    assert seen_in["203.0.113.66"] == {"korvelo:fw", "korvelo:windows"}
    assert seen_in["203.0.113.88"] == {"korvelo:pos:txn", "korvelo:tms"}


def test_hunt001_blind_spot_encoded_powershell(win):
    """The base64 command line hides the C2 address; only the decoded 4104 script block shows it."""
    enc = [r for r in win if r["EventCode"] == 1 and "-enc" in r.get("CommandLine", "")]
    assert len(enc) == 1 and "203.0.113" not in enc[0]["CommandLine"]
    assert any("203.0.113.66" in r.get("ScriptBlockText", "") for r in win if r["EventCode"] == 4104)
