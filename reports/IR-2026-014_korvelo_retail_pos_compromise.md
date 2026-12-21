# Incident Report IR-2026-014: POS compromise and terminal tampering at Korvelo Retail

| | |
|---|---|
| **Classification** | Confirmed card-data compromise (PCI DSS 12.10) |
| **Severity** | Critical |
| **Status** | Contained, eradication in progress. Remediation tracked in [REMEDIATION_PLAN.md](REMEDIATION_PLAN.md) |
| **Analyst** | Stelios Partsinevelos, SOC L2 |
| **Data** | Synthetic lab data, `index=payment_soc`, 7–13 Dec 2026 (UTC) |
| **Detections that fired** | All 12 (PAY-001 to PAY-012), plus hunt HUNT-001. Each one verified in Splunk Enterprise 9.4 |
| **Version** | 1.1 (21 Dec 2026): exfiltration scope corrected, root cause, response metrics and remediation plan added |

> This report describes a fictional company and a simulated attack. It is written the way a real
> L2 escalation would be, so that the reasoning and the SPL can be checked against the data in this repository.

## 1. Executive summary

Between 10 and 12 December 2026 an external actor took over the Terminal Management System (TMS) admin account
and re-pointed one payment terminal to a relay under its control. A day later, the same infrastructure
(203.0.113.0/24) logged in to a POS workstation over RDP through a vendor firewall rule that had been left open,
installed a RAM scraper and sent the collected data out through DNS queries.

Separately, on 8 December, a card-testing bot ran 420 low-value authorisations against the e-commerce merchant
`ECOM-0042`. We found no link between the two.

**Impact (estimated):**

- **171 transactions (€4,658.21, 167 cards)** from terminal `T-ATH-009-02` went through the rogue relay `203.0.113.88:8443` between 10 Dec 07:03 and 13 Dec 18:44.
- **32 transactions (€761.85, 32 cards)** at store `ATH-009` were processed on `POS-ATH-017` while the RAM scraper was running (12 Dec 06:00–07:48). They were staged in `mem.dat`.
- **About 4 KB** of data left in 150 DNS TXT queries to `cdn-sync-telemetry.example` (12 Dec 03:00–03:17). The store was closed and **no card was processed on the host before that run**, so it most likely carried host reconnaissance or a test of the channel, not card data (see 4. Analysis).
- **46 cards** were approved during the card-testing run and should be treated as confirmed valid by the fraudster.
- **237 unique cards in total** (167 + 32 + 46, minus 8 cards that were both relayed and scraped at store `ATH-009`).

## 2. Timeline (UTC)

| Time | Event | Source | Detection |
|---|---|---|---|
| 08 Dec 03:10:02 | First of 420 e-commerce authorisations from `203.0.113.45`, device `fp-9a1c44e0`, avg €1.23, 89% declined | korvelo:pos:txn | PAY-001 |
| 08 Dec 03:38:13 | Card-testing run ends. 46 approvals, 420 different BINs | korvelo:pos:txn | PAY-001 |
| 10 Dec 01:52:09 | First of 57 failed logins for `admin` on the TMS portal from `203.0.113.77` | korvelo:tms | PAY-003 |
| 10 Dec 02:04:19 | Successful login for `admin` from `203.0.113.77`, **MFA not enrolled** | korvelo:tms | PAY-003, PAY-004 |
| 10 Dec 02:06:59 | `host_endpoint` of `T-ATH-009-02` changed from `10.50.1.10:8443` to `203.0.113.88:8443`, no change ticket | korvelo:tms | PAY-005 |
| 10 Dec 02:07:34 | Config pushed to the terminal | korvelo:tms | |
| 10 Dec 07:03:06 | First transaction routed through the rogue relay. Approvals look normal | korvelo:pos:txn | PAY-002 |
| 11 Dec 22:03:08 | 9 failed RDP logons for `support` on `POS-ATH-017` from `203.0.113.66` | korvelo:windows (4625) | PAY-006 |
| 11 Dec 22:05:36 | Successful RDP logon (type 10). Firewall rule `VENDOR-RDP-TEMP` allows it | korvelo:windows (4624), korvelo:fw | PAY-006 |
| 11 Dec 22:14:03 | `powershell.exe -nop -w hidden -enc ...` (decodes to a download cradle for `http://203.0.113.66/u.ps1`) | Sysmon 1, PowerShell 4104 | PAY-007 |
| 11 Dec 22:14:07 | PowerShell connects to `203.0.113.66:80` | Sysmon 3, korvelo:fw | PAY-012 |
| 11 Dec 22:14:10 | `C:\ProgramData\Microsoft\Crypto\svchostw.exe` written | Sysmon 11 | PAY-010 |
| 11 Dec 22:14:15 | Service `WinDefendSvcUpdate` installed, pointing at the dropped binary | System 7045 | PAY-008 |
| 11 Dec 22:14:20 | Scheduled task `\Microsoft\Windows\Sync\TelemetrySync` created | Security 4698 | PAY-008 |
| 11 Dec 22:15:03 | `svchostw.exe` opens `pos.exe` with access `0x1010`, and again every 5 minutes (117 times) | Sysmon 10 | PAY-009 |
| 11 Dec 22:30 → | `mem.dat` written in `C:\ProgramData\Microsoft\Crypto\tmp\` every 30 minutes | Sysmon 11 | PAY-010 |
| 12 Dec 03:00:04 | 150 DNS TXT queries with 48–62 character hex labels to `*.t.cdn-sync-telemetry.example`, sent by `svchostw.exe` | korvelo:dns, Sysmon 22 | PAY-011 |
| 12 Dec 07:55:03 | Last memory access seen | Sysmon 10 | PAY-009 |

## 3. Root cause

The two intrusions had different entry points, but the same underlying problem: **controls existed on paper and were not enforced.**

| # | Root cause | Enabled | PCI DSS v4.0 |
|---|---|---|---|
| RC1 | TMS admin portal reachable from the internet, `admin` account with no MFA and no lockout | TMS takeover after 57 guesses (PAY-003, PAY-004) | 1.4.1, 8.3.4, 8.4.2 |
| RC2 | TMS accepts `host_endpoint` changes with no change ticket and no approval | Terminal re-pointed to a rogue relay in under 3 minutes (PAY-005) | 6.5.1, 11.5.2 |
| RC3 | Temporary firewall rule `VENDOR-RDP-TEMP` never removed: inbound RDP to the CDE, outbound HTTP and DNS to the internet | RDP into the POS host, payload download, DNS exfiltration (PAY-006, PAY-012) | 1.2.7, 1.3.1, 1.3.2 |
| RC4 | Shared vendor account `support` with a weak password on POS hosts | Password guessed in 9 attempts (PAY-006) | 8.2.2, 8.3.6, 8.6 |
| RC5 | No application allow-listing on POS hosts | Unknown binary ran from `C:\ProgramData` as a service (PAY-008, PAY-010) | 5.2, 11.5.2 |
| RC6 | Detections ran as a daily review, not as real-time alerts, and the first escalation was not pivoted across all log sources | The relay kept running for 34 hours after the POS host was isolated (see 5) | 10.4.1, 12.10.1 |
| RC7 | E-commerce checkout had no bot protection or velocity limits | 420 card-testing attempts in 28 minutes (PAY-001) | 6.4.2 |

## 4. Analysis

**How the detections link up.** PAY-003, PAY-004 and PAY-005 on their own would already justify an
escalation. Together with PAY-002 they show the whole chain: account takeover, then tampering, then card traffic going
through the attacker for more than three days. The approvals looked normal, so a check on decline rates alone would have missed it.

**Why the two intrusions are attributed to one actor (medium confidence).** Both use the same /24 (`203.0.113.77`,
`.88`, `.66`, `.53`). Both target store `ATH-009`. Both happen at night, local time. They use different
initial access (TMS brute force, RDP) and different tooling. That fits one actor with access to more than one entry point,
but it could also be two actors renting the same hosting provider.

**Why the card testing is treated as separate (medium confidence).** It comes from a different host (`.45`), it targets only
the e-commerce channel, and it happened two days before the TMS takeover. No cards from the test run appear in store transactions.

**Did the 32 scraped cards leave the network? Probably not yet (medium confidence).** Exfiltration ran once, at 03:00–03:17,
when the store was closed: there are 0 transactions at `ATH-009` between 19:00 on 11 Dec and 03:18 on 12 Dec. The 32 cards were captured
from 06:00 onwards and written to `mem.dat` (last write 07:30). No DNS exfiltration was seen after 03:17. The data was most likely still on
the disk when the host was isolated, waiting for the next nightly run. This lowers the impact, but it does not change the response. The
32 cards are still treated as compromised, because the memory image may show other channels, and `mem.dat` must be kept as evidence.

**False positives ruled out.** The data has benign look-alikes that the detections correctly ignore:
the EndpointGuard update service installed on all 24 POS hosts on 9 Dec (PAY-008 allow-list), the EndpointGuard scanner
reading `pos.exe` memory with `0x1000` (PAY-009 allow-list), the daily `-ExecutionPolicy Bypass -File inventory.ps1` run
(not encoded, so PAY-007 ignores it), and three config changes with change tickets by `it.ops` in working hours (not `host_endpoint`, so PAY-005 ignores them).

**Corroboration.** Each key finding is backed by at least two independent sources: the encoded PowerShell (Sysmon 1)
by the decoded script block (4104); the C2 download (Sysmon 3) by the firewall; the DNS exfiltration (DNS sensor) by the firewall,
where 4.1 KB of payload equals 20.8 KB on the wire once protocol overhead is added; the rogue relay (TMS change) by the routing field in
every transaction. HUNT-001 pivots on `203.0.113.0/24` across all sources and finds the same five addresses.

## 5. Detection and response metrics

| Intrusion | Started | First detectable | Contained | Dwell time | Avoidable exposure |
|---|---|---|---|---|---|
| Card testing | 08 Dec 03:10 | 08 Dec 03:30 (PAY-001, first 30-min bucket) | 08 Dec (block IP and device) | ~1 hour | 46 cards confirmed valid |
| TMS takeover and relay | 10 Dec 01:52 | 10 Dec 02:04 (PAY-003/004), 02:07 (PAY-005) | 13 Dec ~19:00 (terminal pulled) | **~3.7 days** | 171 transactions, €4,658.21 |
| POS RAM scraper | 11 Dec 22:03 | 11 Dec 22:05 (PAY-006) | 12 Dec ~08:00 (host isolated) | ~10 hours | 32 cards scraped, not yet exfiltrated |

**The most expensive gap is the time between the two containments.** When `POS-ATH-017` was isolated on the morning of 12 Dec, the
attacker's network (`203.0.113.0/24`) was already known. Running HUNT-001 at that moment would have found the TMS change and the relay.
Instead the relay ran for another 34 hours: **78 more transactions (€1,977.72, 78 cards)**. That is 46% of the relay's transactions (42% of the amount), and it
was avoidable. A pivot on every new attacker IP across all sources is now a mandatory step in the L2 playbook (remediation R-21).

If PAY-005 had been a real-time alert, the relay would have been stopped before the store opened on 10 Dec and **none** of the 171
transactions would have gone through it.

## 6. Indicators of compromise

| Type | Value | Context |
|---|---|---|
| IPv4 | 203.0.113.45 | Card-testing bot |
| IPv4 | 203.0.113.77 | TMS brute force and admin session |
| IPv4:port | 203.0.113.88:8443 | Rogue payment relay |
| IPv4 | 203.0.113.66 | RDP source, payload server |
| IPv4 | 203.0.113.53 | DNS server used for exfiltration |
| Domain | cdn-sync-telemetry.example | DNS exfiltration parent domain |
| File | C:\ProgramData\Microsoft\Crypto\svchostw.exe | RAM scraper |
| File | C:\ProgramData\Microsoft\Crypto\tmp\mem.dat | Scraped data staging file |
| Service | WinDefendSvcUpdate | Persistence |
| Task | \Microsoft\Windows\Sync\TelemetrySync | Persistence |
| Device | fp-9a1c44e0 | Card-testing browser fingerprint |

## 7. Containment, eradication, recovery

**Done (containment):**
1. 12 Dec ~08:00: isolated `POS-ATH-017` from the network. Kept the memory image, the disk and `mem.dat` for forensics.
2. 13 Dec ~19:00: took `T-ATH-009-02` out of service and pushed the approved `host_endpoint` back through the TMS.
3. Disabled the TMS `admin` account. Restricted the TMS portal to `10.10.0.0/16`.
4. Removed firewall rule `VENDOR-RDP-TEMP`. Blocked 203.0.113.0/24 and `cdn-sync-telemetry.example`.
5. Blocked `203.0.113.45` and `fp-9a1c44e0` on the e-commerce payment page. Turned on 3-D Secure challenge for low-value transactions.

**Eradication, recovery and hardening:** 30 actions with owners, deadlines and a verification search for each are in
**[REMEDIATION_PLAN.md](REMEDIATION_PLAN.md)**. The ones due within 24 hours are: rebuild `POS-ATH-017` from a known-good image, sweep the
other 23 POS hosts for the IOCs, reset every TMS and vendor credential, and confirm the `host_endpoint` of all 60 terminals.

## 8. Notifications

- **Acquirer and card brands:** within 24 hours of confirmation, with the list of 237 unique `pan_token` values affected. The tokens map to PANs only inside the tokenisation vault.
- **PCI Forensic Investigator (PFI):** required for a confirmed card-data compromise.
- **Data protection authority (GDPR Art. 33):** within 72 hours if cardholder personal data is assessed as at risk.

## 9. Lessons learned

| Gap | PCI DSS v4.0 | Fix |
|---|---|---|
| TMS admin portal reachable from the internet, no MFA, no lockout | 8.3.4, 8.4.2, 1.4.1 | Management network only, MFA, lockout |
| Temporary vendor firewall rule never removed, allowed CDE → internet | 1.2.7, 1.3.2 | Expiry date on every temporary rule, review every 6 months |
| Terminal config changes not tied to change tickets | 6.5.1, 11.5.2 | TMS rejects changes without a ticket ID. PAY-005 as a real-time alert |
| DNS from CDE hosts resolved external names | 1.4.4 | CDE resolver only forwards internal and allow-listed zones |
| E-commerce page had no bot protection | 6.4.2 | WAF bot rules, velocity limits per device and IP |
| Detections reviewed once a day, no pivot after the first escalation | 10.4.1, 12.10.1 | Critical detections as real-time alerts, HUNT-001 mandatory in the L2 playbook |
