"""
Logic tests for the SPL detections and hunts.

The Python reference implementation lives in tools/reference_detections.py (same fields,
thresholds and lookups as the SPL). Every test checks two things:

  1. the detection fires on the injected attack, with the right entity, and
  2. it stays quiet on the baseline and on the "false-positive traps" in the data.

The expected numbers were also confirmed by running every detection in Splunk Enterprise 9.4.
"""
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import reference_detections as ref  # noqa: E402

DATA = ref.DATA


@pytest.fixture(scope="session")
def d():
    """Always test freshly generated data, and prove the generator is deterministic."""
    before = {p.name: p.read_bytes() for p in DATA.glob("*") if p.is_file()}
    subprocess.run([sys.executable, str(ROOT / "generator" / "generate_data.py"), "--out", str(DATA)],
                   check=True, capture_output=True)
    after = {p.name: p.read_bytes() for p in DATA.glob("*") if p.is_file()}
    if before:
        assert before == after, "generator output changed - commit the regenerated sample_data"
    return ref.load()


def test_pay001_card_testing(d):
    hits = ref.pay001(d)
    assert len(hits) == 2
    assert {h["client_ip"] for h in hits} == {"203.0.113.45"}
    assert {h["device_id"] for h in hits} == {"fp-9a1c44e0"}
    assert sum(h["attempts"] for h in hits) == 420 and sum(h["declines"] for h in hits) == 374


def test_pay002_unapproved_payment_host(d):
    hits = ref.pay002(d)
    assert [(h["terminal_id"], h["txns"], h["amount_eur"]) for h in hits] == [("T-ATH-009-02", 171, 4658.21)]


def test_pay003_tms_bruteforce(d):
    hits = ref.pay003(d)
    assert [(h["user"], h["src_ip"], h["failures"]) for h in hits] == [("admin", "203.0.113.77", 57)]


def test_pay004_tms_risky_login(d):
    assert [(h["user"], h["src_ip"]) for h in ref.pay004(d)] == [("admin", "203.0.113.77")]


def test_pay005_payment_host_changed(d):
    hits = ref.pay005(d)
    assert len(hits) == 1 and hits[0]["critical"] and hits[0]["terminal_id"] == "T-ATH-009-02"
    # FP trap: the three legitimate config changes are not host_endpoint changes
    assert sum(r.get("event") == "config_change" for r in d["tms"]) == 4


def test_pay006_external_rdp(d):
    hits = ref.pay006(d)
    assert [(h["Computer"], h["IpAddress"], h["TargetUserName"], h["failed"], h["succeeded"]) for h in hits] == \
        [("POS-ATH-017", "203.0.113.66", "support", 9, 1)]


def test_pay007_encoded_powershell(d):
    assert {h["Computer"] for h in ref.pay007(d)} == {"POS-ATH-017"}
    # FP trap: 168 benign "-ExecutionPolicy Bypass -File" runs must not match
    benign = [r for r in d["win"] if r["EventCode"] == 1 and "inventory.ps1" in r.get("CommandLine", "")]
    assert len(benign) == 24 * 7 and not any(ref.ENC.search(r["CommandLine"]) for r in benign)


def test_pay008_persistence(d):
    assert sorted((h["Computer"], h["artifact"]) for h in ref.pay008(d)) == [
        ("POS-ATH-017", "WinDefendSvcUpdate"), ("POS-ATH-017", "\\Microsoft\\Windows\\Sync\\TelemetrySync")]


def test_pay009_pos_memory_access(d):
    assert [(h["Computer"], h["SourceImage"], h["accesses"]) for h in ref.pay009(d)] == [
        ("POS-ATH-017", "C:\\ProgramData\\Microsoft\\Crypto\\svchostw.exe", 117)]


def test_pay010_staging_drop(d):
    assert {h["TargetFilename"] for h in ref.pay010(d)} == {
        "C:\\ProgramData\\Microsoft\\Crypto\\svchostw.exe", "C:\\ProgramData\\Microsoft\\Crypto\\tmp\\mem.dat"}


def test_pay011_dns_tunnelling(d):
    assert [(h["src_host"], h["parent"], h["unique_queries"]) for h in ref.pay011(d)] == [
        ("POS-ATH-017", "cdn-sync-telemetry.example", 150)]


def test_pay012_cde_egress(d):
    assert {(h["src"], h["dst"]): h["rules"] for h in ref.pay012(d)} == {
        ("10.20.17.17", "203.0.113.66"): {"VENDOR-RDP-TEMP"},
        ("10.20.17.17", "203.0.113.53"): {"VENDOR-RDP-TEMP"}}


def test_hunt001_attacker_infrastructure_pivot(d):
    count, seen_in = ref.hunt001()
    assert count == {"203.0.113.45": 420, "203.0.113.53": 150, "203.0.113.66": 15,
                     "203.0.113.77": 60, "203.0.113.88": 172}
    assert seen_in["203.0.113.66"] == {"kerame:fw", "kerame:windows"}
    assert seen_in["203.0.113.88"] == {"kerame:pos:txn", "kerame:tms"}


def test_hunt001_blind_spot_encoded_powershell(d):
    """The base64 command line hides the C2 address; only the decoded 4104 script block shows it."""
    enc = [r for r in d["win"] if r["EventCode"] == 1 and "-enc" in r.get("CommandLine", "")]
    assert len(enc) == 1 and "203.0.113" not in enc[0]["CommandLine"]
    assert any("203.0.113.66" in r.get("ScriptBlockText", "") for r in d["win"] if r["EventCode"] == 4104)


def test_no_real_card_data(d):
    """PCI DSS 3.3/3.4: sample data must never contain anything that looks like a full PAN."""
    with open(DATA / "pos_transactions.json", encoding="utf-8") as f:
        assert not re.search(r"\b\d{13,19}\b", f.read())


def test_every_detection_has_a_test():
    ids = {p.name[:7] for p in (ROOT / "detections").glob("PAY-*.spl")}
    tested = {n[5:11].upper().replace("PAY", "PAY-") for n in globals() if n.startswith("test_pay")}
    assert ids == tested == set(ref.DETECTIONS), f"missing tests for {ids - tested}"


def test_generated_files_up_to_date():
    subprocess.run([sys.executable, str(ROOT / "tools" / "build_app.py"), "--check"], check=True)
