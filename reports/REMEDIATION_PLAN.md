# Remediation plan for IR-2026-014: KERAME Retail POS compromise and terminal tampering

| | |
|---|---|
| **Incident** | [IR-2026-014](IR-2026-014_kerame_retail_pos_compromise.md) |
| **Prepared by** | Stelios Partsinevelos (simulated role: SOC L2) |
| **Date** | 21 Dec 2026 |
| **Scope** | 30 actions across identity, network, endpoint, payment terminals, e-commerce, detection and process |
| **Framework** | PCI DSS v4.0.1. Each action is mapped to the requirement it restores and to the root cause (RC1–RC7) it closes |

> Synthetic logs, fictional company, simulated incident. *KERAME Retail* is named after my village, Kerame. The plan is written as it would be handed to an IT security manager and a QSA.

## How to read this plan

- **Priority:** **P0** within 24 hours · **P1** within 7 days · **P2** within 30 days · **P3** within 90 days
- **Verify:** how the SOC proves the fix works. Where possible this is a search in `index=payment_soc` that must return **0 rows**
  (or the detection that must stay quiet). An action is closed only when its verification passes, not when the owner says it is done.
- **Owners** are roles, not names: SOC, IT Ops, Network, IAM, POS team, E-commerce, Fraud, Security management.

## Summary

| Priority | Actions | Theme |
|---|---|---|
| P0 | R-01 to R-08 | Finish eradication, remove attacker access, confirm no other terminal or host is affected |
| P1 | R-09 to R-17 | Close the root causes: TMS access, vendor access, firewall, terminal change control |
| P2 | R-18 to R-25 | Make the detections real-time, add the missing ones, fix the playbook |
| P3 | R-26 to R-30 | Governance: reviews, testing, training, and proof for the QSA |

## P0: within 24 hours

| ID | Action | Owner | PCI DSS v4.0.1 | Closes | Verify |
|---|---|---|---|---|---|
| R-01 | Rebuild `POS-ATH-017` from a known-good gold image. Do not clean it in place: the attacker had SYSTEM rights. Keep the memory image, the disk and `mem.dat` for the PFI | POS team | 12.10.1 | — | Host back online with a new image hash. PAY-007 to PAY-011 stay at 0 for that host |
| R-02 | Sweep the other 23 POS hosts for every IOC in section 6 of the report: `svchostw.exe`, service `WinDefendSvcUpdate`, task `TelemetrySync`, `mem.dat`, connections to `203.0.113.0/24` | SOC | 11.5.1, 12.10.1 | — | HUNT-001 and PAY-008/009/010 return only `POS-ATH-017` |
| R-03 | Confirm the `host_endpoint` of **all 60 terminals** against `approved_payment_hosts`, not just `T-ATH-009-02`. Export from the TMS, diff against the lookup | POS team, SOC | 11.5.2 | RC2 | PAY-002 returns 0 rows for transactions after the fix time |
| R-04 | Reset the passwords of every TMS account and of the vendor `support` account on all POS hosts. Revoke all open TMS sessions | IAM | 8.3.5, 8.6.3 | RC1, RC4 | PAY-004 returns 0 rows after the reset |
| R-05 | Keep `203.0.113.0/24` and `cdn-sync-telemetry.example` blocked at the firewall and on the resolver. Add all IOCs to the EDR block list | Network, SOC | 1.3.2 | RC3 | PAY-012 returns 0 rows; `index=payment_soc "203.0.113.*"` returns only blocked traffic |
| R-06 | Confirm that `VENDOR-RDP-TEMP` is removed from the running config **and** from the saved config and templates, so a reboot or restore cannot bring it back | Network | 1.2.7 | RC3 | Config diff attached to the change. PAY-006 returns 0 rows |
| R-07 | Send the 237 affected `pan_token` values to the acquirer and the fraud team for monitoring and re-issue. Engage a PCI Forensic Investigator (PFI) | Fraud, Security management | 12.10.1 | — | Acquirer acknowledgement and PFI engagement letter on file |
| R-08 | Review every TMS change since 1 Dec against change tickets. Any change without a ticket is rolled back and investigated | POS team, SOC | 10.2.2, 6.5.1 | RC2 | Every `event=config_change` in `kerame:tms` has a ticket that exists in the change system |

## P1: within 7 days

| ID | Action | Owner | PCI DSS v4.0.1 | Closes | Verify |
|---|---|---|---|---|---|
| R-09 | Make the TMS admin portal reachable **only** from the management network `10.10.0.0/16` (or through the jump host). No internet exposure | Network | 1.3.1, 1.4.1 | RC1 | External scan of the TMS shows no open port. PAY-004 `internal=no` never fires |
| R-10 | Enforce MFA for every TMS account. Remove or rename the generic `admin` account. Each admin uses a named account | IAM | 8.4.2, 8.2.2 | RC1 | `kerame:tms event=login result=success mfa!=push_approved user!=svc.*` returns 0 rows |
| R-11 | Lock a TMS account after **10** failed logins for at least 30 minutes, or until an admin unlocks it | IAM, POS team | 8.3.4 | RC1 | Test: 11 wrong passwords lock the account. PAY-003 can no longer show `failures>10` followed by success |
| R-12 | TMS change control: `host_endpoint` and other payment parameters cannot be changed without a ticket ID and a second approver (four-eyes) | POS team | 6.5.1, 6.5.2 | RC2 | Test change without a ticket is rejected. PAY-005 shows only changes with tickets |
| R-13 | Remove the shared `support` account. Vendor access goes through a privileged access management (PAM) tool: named accounts, MFA, time-limited, session recording | IAM | 8.2.2, 8.4.3, 8.6.1 | RC4 | No logons by `support` in `kerame:windows`. All vendor sessions start from the jump host |
| R-14 | Every temporary firewall rule gets an owner, a ticket and an **expiry date**. Rules without an expiry date are rejected | Network | 1.2.7, 1.2.2 | RC3 | Firewall rule report: 0 temporary rules without expiry |
| R-15 | CDE egress is default-deny. Allowed: payment switch, TMS, WSUS, internal resolver. Everything else is blocked and logged | Network | 1.3.2, 1.4.2 | RC3 | PAY-012 returns 0 rows for 7 days in a row |
| R-16 | CDE hosts may use **only** the internal resolver. Block outbound UDP/TCP 53 to any other address. The resolver forwards only internal and allow-listed zones | Network | 1.3.2 | RC3 | `kerame:fw dport=53 action=allowed` from `10.20.0.0/16` to anything other than the resolver returns 0 rows |
| R-17 | E-commerce: bot protection on the checkout (WAF bot rules, CAPTCHA after repeated declines), velocity limits per device and IP, 3-D Secure for low-value first purchases | E-commerce, Fraud | 6.4.2 | RC7 | Replaying the PAY-001 pattern in test is blocked after the first few attempts |

## P2: within 30 days

| ID | Action | Owner | PCI DSS v4.0.1 | Closes | Verify |
|---|---|---|---|---|---|
| R-18 | Application allow-listing on POS hosts (e.g. WDAC/AppLocker): only signed binaries from `C:\KeramePOS`, `C:\Program Files` and Windows paths may run | POS team | 5.2, 11.5.2 | RC5 | Test: running an unsigned `.exe` from `C:\ProgramData` is blocked and logged |
| R-19 | Turn the critical detections into **real-time alerts** with paging: PAY-002, PAY-003, PAY-005, PAY-009, PAY-011. Schedule every 5 minutes over a rolling 15-minute window | SOC | 10.4.1, 10.4.1.1 | RC6 | `enableSched=1` in `savedsearches.conf`. Test events raise an alert within 10 minutes |
| R-20 | Schedule the high and medium detections hourly, with a ticket created automatically in the SOC queue | SOC | 10.4.1 | RC6 | Ticket appears for a test event |
| R-21 | **L2 playbook change:** after any detection on an external IP, run HUNT-001 on that IP's network across all sources **before** closing the escalation | SOC | 12.10.1 | RC6 | Playbook updated. The next 5 escalations show the HUNT-001 result in the ticket |
| R-22 | New detection: log source health. Alert when any of the 5 sourcetypes sends nothing for 60 minutes during store hours | SOC | 10.7.2 | — | Stopping a test input raises the alert |
| R-23 | New detection: daily integrity check of every terminal's config against a signed baseline (not just changes seen in the TMS log) | SOC, POS team | 11.5.2 | RC2 | A config changed outside the TMS shows up the next day |
| R-24 | New detection: logon to a CDE host by an account that has not logged on there in the last 30 days (first-seen account) | SOC | 10.2.1, 8.2.6 | RC4 | Test logon by a new account raises an alert |
| R-25 | Make sure Sysmon (events 1, 3, 10, 11, 22) and PowerShell script-block logging (4104) are on for **all** CDE hosts. Without 4104 the encoded PowerShell could not have been decoded | POS team, SOC | 10.2.1, 10.2.2 | — | `stats dc(Computer) BY EventCode` shows 24 hosts for each event code |

## P3: within 90 days

| ID | Action | Owner | PCI DSS v4.0.1 | Closes | Verify |
|---|---|---|---|---|---|
| R-26 | Firewall and router rule review every 6 months, with sign-off. The first review starts with every rule that touches the CDE | Network, Security management | 1.2.7 | RC3 | Signed review report on file |
| R-27 | Targeted risk analysis for the TMS as a critical system: who can change what, from where, and how it is monitored | Security management | 12.3.1 | RC1, RC2 | Risk analysis document approved |
| R-28 | Purple-team exercise: replay the three attack scenarios of IR-2026-014 against production controls. Each must be blocked, or detected within the time set in R-19 | SOC | 11.4, 12.10.2 | All | Exercise report: all scenarios blocked or detected in time |
| R-29 | Incident response tabletop with POS, network, fraud and management, based on this incident. Update the IR plan with the lessons learned | Security management | 12.10.2, 12.10.6 | RC6 | Tabletop minutes and updated IR plan |
| R-30 | Security awareness for store and IT staff: vendor remote-access requests, out-of-hours activity on POS hosts, how to report it | Security management | 12.6.1, 12.6.3 | RC4 | Training completion over 95% |

## Coverage by root cause

| Root cause | Actions |
|---|---|
| RC1 TMS exposed, no MFA, no lockout | R-04, R-09, R-10, R-11, R-27 |
| RC2 Terminal changes without change control | R-03, R-08, R-12, R-23, R-27 |
| RC3 Forgotten temporary firewall rule, open CDE egress | R-05, R-06, R-14, R-15, R-16, R-26 |
| RC4 Shared, weak vendor account | R-04, R-13, R-24, R-30 |
| RC5 No application allow-listing | R-18 |
| RC6 Daily review instead of alerts, no pivot | R-19, R-20, R-21, R-29 |
| RC7 No bot protection on checkout | R-17 |

Every root cause has at least one preventive action (it stops the attack) **and** one detective action (it tells the SOC if
prevention fails). RC5 and RC7 have only one preventive action each, but they are covered by existing detections: PAY-008, PAY-009
and PAY-010 for RC5, and PAY-001 for RC7.

## Closure criteria

The incident is closed when:

1. All P0 and P1 actions are verified (not just reported done).
2. All 12 detections and HUNT-001 return no new findings for **14 days** in a row, apart from test events.
3. The PFI report is received and its findings are added to this plan.
4. The acquirer confirms that the card re-issue for the 237 affected tokens is complete.
