# splunk-payment-soc-pci-dss

**A Splunk SOC for a retail payment network: 12 SPL detections for card testing, payment-terminal tampering and POS RAM-scraping malware, mapped to PCI DSS v4.0 and MITRE ATT&CK, with a dashboard, an incident report and CI tests.**

![detections](https://img.shields.io/badge/SPL%20detections-12-22d3ee) ![hunts](https://img.shields.io/badge/hunting%20queries-1-a78bfa) ![tests](https://img.shields.io/badge/logic%20tests-17-22c55e) ![pci](https://img.shields.io/badge/PCI%20DSS-v4.0-1f3a5f) ![data](https://img.shields.io/badge/data-100%25%20synthetic-94a3b8)

I have spent 25+ years in payment and POS operations, watching attacks on card payments from the operations side.
This project looks at the same attacks from the SOC side. It covers things a generic SIEM lab usually leaves out:
authorisation response codes, terminal management systems, payment-host routing and the PCI DSS requirements that apply to them.

![Payment SOC dashboard in Splunk 9.4: 18,925 authorisations, all 12 detections fired, approval vs decline timeline, decline rate by merchant, card testing and terminal-tampering findings](docs/screenshots/dashboard.png)

<sub>The dashboard running in Splunk Enterprise 9.4 (Docker) on the sample data. All 12 detections fire on the injected attacks and on nothing else.</sub>

## What is inside

| | |
|---|---|
| [`generator/`](generator/generate_data.py) | Python generator for one week of logs from a fictional chain, *Aegean Retail*: 12 stores, 60 terminals, 24 POS workstations, 1 web shop. About 26,000 events across 5 sources, reproducible from a seed |
| [`detections/`](detections/) | 12 SPL detections. Each has severity, ATT&CK, PCI DSS v4.0, false positives and response steps in its header |
| [`hunts/`](hunts/) | Hunting queries for the investigation after a detection fires, with expected results and known blind spots |
| [`splunk_app/payment_soc/`](splunk_app/payment_soc/) | Ready-to-install Splunk app: index, sourcetypes, lookups (allow-lists), saved searches and a SOC dashboard with 23 panels: KPIs, detection status, an incident summary that rebuilds the attack timeline from all 12 detections, findings by severity and ATT&CK tactic, the card-testing burst minute by minute, POS memory access and CDE egress |
| [`reports/`](reports/IR-2026-014_aegean_retail_pos_compromise.md) | Incident report IR-2026-014, written as an L2 escalation: timeline, root cause, analysis, detection and response metrics (dwell time, avoidable exposure), IOCs, containment, notifications, lessons learned |
| [`reports/REMEDIATION_PLAN.md`](reports/REMEDIATION_PLAN.md) | 30 remediation actions in 4 priorities (24 h to 90 days), each with an owner, a PCI DSS v4.0 requirement, the root cause it closes and a search that proves it works |
| [`docs/DETECTIONS.md`](docs/DETECTIONS.md) | Detection catalogue with the full SPL |
| [`layers/`](layers/payment_soc_attack_layer.json) | ATT&CK Navigator layer |
| [`tests/`](tests/test_detections.py) | Logic tests for every detection and hunt, run in GitHub Actions on every commit |

## The attacks in the data

```mermaid
flowchart LR
    subgraph S1["Scenario 1 - 8 Dec"]
      A1[Bot 203.0.113.45] -->|420 x €0.50-1.99<br/>89% declined| W[ECOM-0042 web shop]
    end
    subgraph S2["Scenario 2 - 10 Dec"]
      A2[203.0.113.77] -->|57 failed logins,<br/>then success, no MFA| TMS[Terminal Management System]
      TMS -->|host_endpoint changed| T[Terminal T-ATH-009-02]
      T -->|171 txns, €4,658| R[Rogue relay 203.0.113.88]
    end
    subgraph S3["Scenario 3 - 11-12 Dec"]
      A3[203.0.113.66] -->|RDP via forgotten<br/>vendor rule| P[POS-ATH-017]
      P -->|encoded PowerShell,<br/>service + task| M[svchostw.exe]
      M -->|reads pos.exe memory<br/>every 5 min| M
      M -->|150 DNS TXT queries| X[cdn-sync-telemetry.example]
    end
```

The baseline also has **false-positive traps**: a signed security-agent update that installs a service on every POS host, an
anti-virus scanner that reads POS memory, a daily PowerShell inventory script with `-ExecutionPolicy Bypass`, and legitimate
terminal config changes with change tickets. The tests check that none of them fire.

## Detections

| ID | Detection | Sev. | ATT&CK | PCI DSS v4.0 |
|---|---|---|---|---|
| PAY-001 | Card testing on e-commerce merchant | high | fraud | 6.4.2, 10.4.1, 12.10.1 |
| PAY-002 | Transactions routed to a non-approved payment host | critical | T1565.002 | 1.2.5, 11.5.2, 12.10.1 |
| PAY-003 | TMS brute force followed by a successful login | critical | T1110.001 | 8.3.4, 10.2.1.4, 10.4.1 |
| PAY-004 | TMS login from outside the management network or without MFA | high | T1078 | 8.4.2, 1.4.1, 10.2.1 |
| PAY-005 | Payment-host endpoint of a terminal changed | critical | T1565.002 | 11.5.2, 6.5.1, 10.2.2 |
| PAY-006 | Remote interactive logon to a CDE host from an external IP | high | T1133 | 1.3.1, 8.4.3, 12.8 |
| PAY-007 | Encoded PowerShell on a CDE host | high | T1059.001 | 5.2, 10.2.1, 11.5.1 |
| PAY-008 | New service or scheduled task on a CDE host (not allow-listed) | high | T1543.003 | 11.5.2, 5.2, 10.2.1 |
| PAY-009 | Unexpected process reading POS application memory | critical | T1005 | 5.2, 5.3.1, 11.5.1 |
| PAY-010 | Executable or dump file written to a staging folder on a CDE host | medium | T1105 | 5.2, 11.5.2 |
| PAY-011 | DNS tunnelling from a CDE host | critical | T1048.003 | 1.4.4, 10.4.1, 12.10.1 |
| PAY-012 | Allowed CDE egress to a non-approved destination | high | T1041 | 1.3.2, 1.4.2, 1.2.7 |

Example: PAY-009, the RAM-scraper detection.

```text
index=payment_soc sourcetype="aegean:windows" EventCode=10 TargetImage="*pos.exe"
| where NOT match(SourceImage, "(?i)Program Files.EndpointGuard.egscan.exe$")
| stats count AS accesses values(GrantedAccess) AS granted_access min(_time) AS first_seen max(_time) AS last_seen
        BY Computer SourceImage TargetImage
```

## Threat hunting

Detections say *something happened*. Hunts answer *what else did they touch?*

**[HUNT-001: Attacker infrastructure pivot](hunts/HUNT-001_attacker_infrastructure_pivot.spl).** It starts from one attacker IP and finds every address
in the same network across all five log sources, without knowing the field names in each source:

```text
index=payment_soc "203.0.113.*"
| rex max_match=0 "(?<attacker_ip>203\.0\.113\.\d{1,3})"
| eval attacker_ip=mvdedup(attacker_ip)
| mvexpand attacker_ip
| stats count min(_time) AS first max(_time) AS last values(sourcetype) AS sources BY attacker_ip
```

| attacker_ip | count | sources | role |
|---|---|---|---|
| 203.0.113.45 | 420 | pos:txn | card-testing bot |
| 203.0.113.53 | 150 | fw | DNS exfiltration server |
| 203.0.113.66 | 15 | fw, windows | RDP and payload server |
| 203.0.113.77 | 60 | tms | TMS brute force |
| 203.0.113.88 | 172 | pos:txn, tms | rogue payment relay |

**Blind spot:** `203.0.113.66` also sits inside the base64 PowerShell command line, and a text search cannot see it there.
It only shows up in the decoded PowerShell 4104 script block. That is why PAY-007 exists, and why script-block logging matters.

## Run it

**With Docker** (Splunk Free, about 3 minutes on first start):

```bash
git clone https://github.com/PARTSI14/splunk-payment-soc-pci-dss.git
cd splunk-payment-soc-pci-dss
cp .env.example .env          # set your own Splunk admin password
docker compose up -d
```

Open http://localhost:8000, log in as `admin`, and open the **Payment SOC (PCI DSS)** app. The dashboard opens on the week of data
(7–13 Dec 2026). The saved searches run over *All time*.

**Check that it works.** In *Search & Reporting* run `index=payment_soc | stats count BY sourcetype`. You should get
aegean:pos:txn 18,925 · aegean:fw 4,714 · aegean:windows 1,695 · aegean:dns 822 · aegean:tms 107.
Then open each detection under *Settings → Searches, reports, and alerts* (filter on `PAY-`) and click *Run*:

| Detection | Expected rows | What you should see |
|---|---|---|
| PAY-001 | 2 | `203.0.113.45`, device `fp-9a1c44e0`, two 30-minute buckets on 8 Dec |
| PAY-002 | 1 | `T-ATH-009-02` routed to `203.0.113.88:8443`, 171 transactions |
| PAY-003 | 1 | `admin` from `203.0.113.77`, 57 failures then success |
| PAY-004 | 1 | same login: external IP, `mfa=not_enrolled`, off-hours |
| PAY-005 | 1 | `host_endpoint` change with `change_ticket=none`, severity critical |
| PAY-006 | 1 | `POS-ATH-017` from `203.0.113.66`, 9 failed, 1 succeeded |
| PAY-007 | 1 | `powershell.exe -nop -w hidden -enc ...` on `POS-ATH-017` |
| PAY-008 | 2 | service `WinDefendSvcUpdate` and task `TelemetrySync` |
| PAY-009 | 1 | `svchostw.exe` opening `pos.exe` 117 times with `0x1010` |
| PAY-010 | 2 | `svchostw.exe` and `mem.dat` in `C:\ProgramData\Microsoft\Crypto` |
| PAY-011 | 1 | 150 unique queries to `cdn-sync-telemetry.example` |
| PAY-012 | 2 | `10.20.17.17` to `203.0.113.66` and `203.0.113.53`, rule `VENDOR-RDP-TEMP` |

**Without Docker:** copy `splunk_app/payment_soc` into `$SPLUNK_HOME/etc/apps/`, restart Splunk, then upload the five files
in `sample_data/` with *Settings → Add Data → Upload*. Use index `payment_soc` and these sourcetypes:

| File | Sourcetype |
|---|---|
| pos_transactions.json | `aegean:pos:txn` |
| windows.json | `aegean:windows` |
| dns.json | `aegean:dns` |
| tms.log | `aegean:tms` |
| firewall.log | `aegean:fw` |

**Tests only** (no Splunk needed):

```bash
pip install -r requirements-dev.txt
python generator/generate_data.py      # regenerate the data (same seed, same output)
python tools/build_app.py --check      # saved searches, dashboard, layer and catalogue in sync with detections/
python -m pytest -v
```

## How it is built

- **One source of truth.** Each detection lives in one `.spl` file with a metadata header. `tools/build_app.py` generates
  `savedsearches.conf`, the dashboard, the ATT&CK layer and the catalogue from those files. CI fails if they are out of date.
- **Tested twice.** Every detection and hunt was run in Splunk Enterprise 9.4 and returns the expected rows in the table above. Splunk cannot run in GitHub Actions, so `tests/test_detections.py` also re-implements each detection in Python,
  with the same fields, thresholds and lookups. It checks that each one fires on its attack and stays quiet on the baseline.
  It also checks that the generator is deterministic and that the data has nothing that looks like a real card number.
- **Allow-lists as lookups.** Approved payment hosts and CDE egress destinations are CSV lookups, so tuning does not mean editing SPL.
- **No real data.** Cards are a random BIN plus a token. IPs come from RFC 1918 and RFC 5737 documentation ranges. Domains use `.example`.

## Scope and honesty

This is a lab project on synthetic data, not production work. The thresholds are tuned to this dataset. In a real estate
they would start from a baseline of the merchant's own traffic. My production experience is in payment operations and PCI DSS.
My SIEM and detection skills come from labs (BTL1, HTB CDSA, CySA+) and projects like this one.

## License

MIT for code and detections. See [LICENSE](LICENSE).
