# False-positive review (2026-12-12)

Question: which alerts does an analyst see when nobody is attacking the lab, and which of them
would reach the SOAR pipeline (level ≥ 10, one Shuffle run each)?

Method: [scripts/wazuh-fp-review.py](../scripts/wazuh-fp-review.py) aggregates every alert of the
last 7 days on the indexer by rule and agent, after removing rule-test injections, anything that
mentions an attacker address (KALI01, the 192.0.2.0/24 test range) and the planned attack/test
windows listed in the script. 2,623 alerts at level ≥ 7 remained.

## Findings and actions

| Rule (level) | Count | Source | Verdict | Action |
|---|---|---|---|---|
| 23505 / 23506 / 23504 (10 / 13 / 7) | 1,659 in one minute | Vulnerability detector, first scan of DC01 (one alert per CVE) | True findings, wrong channel | SOAR workflow skips group `vulnerability-detector`: without it one scan means ~1,250 Shuffle runs. Findings stay in the dashboard / vulnerability inventory |
| 92151 (12) | 121 | `wsmprovhost.exe` loads System.Management.Automation in every PowerShell Remoting session (admin WinRM to DC01/WS01) | Benign | Tuned to **100521** L8. Host events of a WinRM session carry no source address (Sysmon 7; 4624 NTLM with `IpAddress = -`), so the source is checked on the network: new **100511** (below) |
| 92201 / 92205 (9), 92213 (15) | 68 | `__PSScriptPolicyTest_<8>.<3>.ps1` written to a temp folder by every PowerShell start (AppLocker/WDAC policy test); mostly the agent's 32-bit PowerShell as SYSTEM | Benign | Tuned to **100522** L3 for that exact name in a temp folder only |
| 92058 (12) | 9 | `sdbinst.exe -m -bg` started hourly by svchost on WS01 (scheduled shim database update) | Benign | Tuned to **100523** L3 for that parent and command line only; `sdbinst` installing a custom `.sdb` still raises 92058 |
| 87702 (10), 100311 (8) | 1 + 10 | Firewall drops of Wazuh agent packets (ACK/PSH to SIEM01:1514) after a VM suspend/resume: the firewall no longer has the TCP state, the agent reconnects | Benign | **100312** L3; as the final rule these drops no longer count toward 87702 |
| 80710 (10) | 4 | auditd ANOM_PROMISCUOUS for Docker `veth*` interfaces on WEB01 at each container start | Benign | Tuned to **100530** L3 for Docker interfaces only |
| 19007 / 19004 (7) | 728 | SCA (CIS benchmark) results on the first scans | Expected | None: configuration assessment, below the SOAR threshold |
| 92213 (15) | 62 (2026-12-12) | `Install-Module` over WinRM extracting module files into the admin's temp folder (Atomic Red Team setup) | True positive (software installed from the Internet) | None |

New detection that came out of the review:

| Rule | Detection | Why |
|---|---|---|
| Suricata sid 1000511 → Wazuh **100511** (12) | WinRM (5985/5986) connection attempt into CORP from outside the SOC management zone | With 92151 tuned for `wsmprovhost`, the source of a WinRM session must come from the network. Live: a WinRM attempt from KALI01 raised 100511; admin sessions from the SOC zone raise nothing. The DC01 host firewall (GPO) already drops WinRM from other zones; the rule still shows who tried |

## Verification

- Injection tests for every Windows tuning rule, positive and negative ([tests/wazuh/ad-attacks.json](../tests/wazuh/ad-attacks.json)); syslog/auditd rules (100312, 100530) with `wazuh-logtest` on real log lines, including a DMZ → SOC:22 probe that must stay 100311 L8.
- Live: admin WinRM session to DC01 → 100521 L8 only; WinRM attempt from KALI01 → 100511 L12.
- After tuning, the only level ≥ 10 alerts outside attack windows would be the vulnerability findings (kept out of SOAR by the workflow).

## Follow-up 2026-12-13 (post-tuning re-run)

`wazuh-fp-review.py --since 1d` after the tuning deploy: 22 alerts at level ≥ 7 outside attack
windows, no new false positive. All were expected — SCA/CIS benchmark summaries (19004/19005/19014),
the tuned WinRM session rule 100521, a `netstat` port-change on the manager (533), and a pfSense
multiple-block summary (87702). None reaches SOAR except the vulnerability findings already excluded.

One level-12 entry was **100525** at 01:11 UTC: Defender detected `HackTool:PowerShell/Lsassdump.A`
on WS01 — Defender catching the live LSASS-dump test from CHG-20261213-01. This is the rule firing on
a genuine detection (not an injected event) and surfacing the threat name, severity and action in the
description, which stock 62123 leaves blank.

## Limits

- 7 days of a lab that is often suspended is not a normal business week; the review should be repeated with `wazuh-fp-review.py` after longer uptime.
- Tuning by file name (`__PSScriptPolicyTest_…`) can be imitated by an attacker; the pattern is strict (random 8.3 name, `.ps1`, temp folder only).
