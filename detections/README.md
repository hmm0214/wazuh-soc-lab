# Detections

Custom detections written to close the gaps found in the [Phase 4 attack matrix](../reports/attack-matrix.md): the techniques that left the right log but raised no alert.

Each detection has three forms:

| Form | Where | Used for |
|---|---|---|
| Wazuh rule (deployed) | [configs/wazuh/manager/rules/soclab-ad-attacks.xml](../configs/wazuh/manager/rules/soclab-ad-attacks.xml) (100510: [soclab-suricata.xml](../configs/wazuh/manager/rules/soclab-suricata.xml)) | Alerting in this lab |
| Suricata rule (network) | [configs/opnsense/suricata/soclab-local.rules](../configs/opnsense/suricata/soclab-local.rules) | Techniques with no host log (100510); no Sigma form, Sigma has no network-signature rules |
| Sigma rule (portable) | [sigma/](sigma/) | Same logic for any SIEM; checked with `sigma check` |
| Splunk query (generated) | [splunk/](splunk/) | `sigma convert -t splunk -p splunk_windows` (plus `-p sysmon` for process creation). Needs the Splunk Add-on for Microsoft Windows field names (`EventCode`, `Image`, `CommandLine`, `TargetUserName`); on BOTSv3 without the add-on they return 0 until the fields are extracted ([H4](../reports/hunts/H4-splunk-botsv3.md#4-the-labs-spl-on-real-data)). Check each query with `| stats count` over a known event before enabling it |

Tests: [tests/wazuh/ad-attacks.json](../tests/wazuh/ad-attacks.json) holds one Windows event sequence per case, positive and negative (65 cases); [tests/wazuh/linux.json](../tests/wazuh/linux.json) holds raw Linux log lines (12 cases) and [tests/wazuh/cloud.json](../tests/wazuh/cloud.json) CloudTrail records as the Wazuh AWS module sends them (12 cases); [tests/wazuh/firewall.json](../tests/wazuh/firewall.json) holds FW01 `filterlog` lines (4 cases, lab zone addresses because the rules match on them). [scripts/wazuh-ruletest.py](../scripts/wazuh-ruletest.py) injects them into the manager's analysis queue exactly as the Windows agent sends them, then reads the alerts they raised. `wazuh-logtest` cannot be used for Windows events: their decoder is built into `wazuh-analysisd` and only runs for messages from the event channel queue. Test events carry the computer name `RULETEST-*` and documentation IPs (192.0.2.0/24).

Status: 93/93 cases pass on SIEM01 (Wazuh 4.14.8). Real events: 100500–100504 on the live Phase 4 re-run (2026-12-10, [attack matrix](../reports/attack-matrix.md#phase-5-verification-2026-12-10)); 100505–100510 on 2026-12-12 (decoy account, Kerberos user enumeration through Suricata, planned service and group-change tests, see the [decoy follow-up](../reports/attack-matrix.md#decoy-account-follow-up-2026-12-12)); 100533, 100535 and 100536 on the memory forensics re-run (2026-12-14 UTC, [CHG-20261215-04](../ops/changes/CHG-20261215-04.md)); 100531 on 2026-12-15 ([memory forensics exercise](../reports/forensics/WS01-memory-2026-12-15.md)); 100560–100565 in a planned test on WEB01 (2026-12-15, [CHG-20261215-07](../ops/changes/CHG-20261215-07.md)); the full AD attack chain again in the capstone, DCSync 100502 at L14 ([IR-20261215-01](../reports/incidents/IR-20261215-01.md)); 100570–100574 on CloudTrail records from a real AWS account (2026-12-15, [CHG-20261215-09](../ops/changes/CHG-20261215-09.md)). Not yet seen live, covered by tests only: 100529 (stock 92057 matches the same Sysmon event first), 100532 (NGEN has not run again), 100534, 100537 (matches 78 of 80 past 61618 alerts in the retro-hunt; the next WS01 boot is its first live run), 100538, 100539, 100575 and 100576.

## Summary

| Wazuh ID | Level | Detection | ATT&CK | Log source | Closes matrix row |
|---|---|---|---|---|---|
| 100500 | 12 | TGT issued without pre-authentication | T1558.004 AS-REP roasting | DC Security 4768 | 3 |
| 100501 | 12 | RC4 service ticket for a user service account | T1558.003 Kerberoasting | DC Security 4769 | 6 |
| 100502 | 14 | Replication rights used by a non-DC account | T1003.006 DCSync | DC Security 4662 | 8 |
| 100503 | 13 | Successful logon from an address that just produced many failures | T1110.003, T1078.002 | Security 4625 → 4624 | 4 (correlation gap) |
| 100504 | 13 | Service created with a command-line payload | T1569.002, T1021.002 | System 7045 | 9, 10 |
| 100505 | 12 | `cmd.exe` started by `services.exe` | T1569.002 | Sysmon 1 | 10 |
| 100506 | 12 | Member added to a privileged group | T1098 | Security 4728 / 4732 / 4756 | 9 (backdoor admin) |
| 100507 | 13 | Kerberos TGT activity for the decoy account | T1558.004, T1110 | DC Security 4768 / 4771 | decoy (rows 3, 4) |
| 100508 | 13 | Service ticket for the decoy account's SPN | T1558.003 | DC Security 4769 | decoy (row 6) |
| 100509 | 12 | Decoy account object read over LDAP | T1087.002, T1069.002 | DC Security 4662 (SACL on the decoy) | 5 |
| 100510 | 12 | Kerberos user enumeration (Suricata sid 1000510) | T1087.002, T1589.002 | FW01 Suricata EVE (KRB-ERROR 6) | 2 |
| 100511 | 12 | WinRM attempt into CORP from outside the SOC zone (Suricata sid 1000511) | T1021.006 | FW01 Suricata EVE | source of WinRM sessions (host logs have none) |
| 100524 | 10 | Scheduled task created that runs a shell or script host | T1053.005 | Sysmon 1 | Atomic Red Team T1053.005-2 gap |
| 100525 | 12 | Defender detection with the threat name/severity/action in the description | T1204 | Defender 1116 (child of 62123) | Atomic Red Team blocked tests |
| 100526 | 13 | LSASS dump via `rundll32 comsvcs.dll, MiniDump` | T1003.001, T1218.011 | Sysmon 1 | Atomic Red Team T1003.001-2 (Defender-off fallback) |
| 100527 | 12 | rundll32 running script code through `mshtml,RunHTMLApplication` | T1218.011, T1059.005 | Sysmon 1 | Atomic Red Team T1218.011-2 (Defender-off fallback) |
| 100528 | 13 | lsass opened with a PROCESS_VM_READ mask by rundll32 or a shell/script host | T1003.001 | Sysmon 10 | complements stock 92900 |
| 100529 | 10 | Encoded PowerShell command (`-e`/`-ec`/`-EncodedCommand`) | T1059.001, T1027 | Sysmon 1 | hunt H2 gap |
| 100531 | 10 | Encoded PowerShell command, same logic on Security 4688 | T1059.001, T1027 | Security 4688 | hunt H2 gap (hosts without Sysmon) |
| 100533 | 10 | PowerShell script block opens a network listener (`TcpListener`, `HttpListener`) | T1059.001, T1571 | PowerShell/Operational 4104 | memory forensics gap |
| 100534 | 12 | PowerShell script block with a TCP reverse shell pattern (TcpClient stream + `iex`/cmd) | T1059.001, T1095 | PowerShell/Operational 4104 | memory forensics gap |
| 100536 | 10 | Script host (PowerShell, cmd, WSH, mshta, rundll32) listening on a TCP port | T1571, T1059 | agent command `soclab listening ports` (WS01) | memory forensics gap |
| 100535 | 7 | Set of listening TCP ports changed (`check_diff`) | T1571 | agent command `soclab listening ports` (WS01) | Windows counterpart of stock 533 |
| 100538 | 12 | UAC bypass staged: `ms-settings` / `Folder` `shell\open\command` handler written by a binary other than cmd/PowerShell | T1548.002 | Sysmon 13 | hunt H4 (BOTSv3) gap |
| 100539 | 12 | WMI provider host (`WmiPrvSE.exe`) starts cmd, PowerShell or another script host | T1047 | Sysmon 1 | hunt H4 (BOTSv3) gap |
| 100560 | 12 | Account created with UID 0 (second root account) | T1136.001, T1098 | Linux syslog (useradd) | hunt H4 (BOTSv3) gap |
| 100561 | 12 | List of UID 0 accounts changed (`usermod -o -u 0`, manual `/etc/passwd` edit) | T1098 | agent command `soclab uid0 accounts` (Linux) | hunt H4 (BOTSv3) gap |
| 100562 | 12 | Web service account (www-data, Juice Shop container user) executes a shell or network tool | T1059.004, T1505.003 | auditd execve (WEB01) | hunt H4 (BOTSv3) gap |
| 100563 | 12 | Shell history deleted, renamed or truncated | T1070.003 | auditd key `history_tamper` (WEB01) | hunt H4 (BOTSv3) gap |
| 100564 / 100565 | 7 / 12 | Listening TCP ports changed on a Linux host / owned by a shell or scripting tool (bind shell) | T1571, T1059.004 | agent command `soclab linux listening ports` | hunt H4 (BOTSv3) gap |
| 100570 – 100576 | 10–12 | AWS CloudTrail: logging stopped or deleted, admin policy attached, access key or console password created, S3 bucket made public or its public access block removed, root login, login without MFA (`soclab-cloud.xml`) | T1562.008, T1098, T1530, T1078.004 | CloudTrail via Wazuh aws-s3 | Fired on a real AWS account (100570–100574); 100575–100576 tests only |
| 100540 | 10 | UNION-based SQL injection in the URL (stock tops out at L6 on a 200) | T1190 | WEB01 nginx access.log | Juice Shop UNION SQLi |
| 100541 | 12 | UNION SQL injection reading a credential table (data exfiltration) | T1190, T1555 | WEB01 nginx access.log | Juice Shop credential dump |
| 100550 | 12 | Log loss: agent disconnected 15 min, not in planned maintenance (`soclab-ops.xml`) | T1562.001 | Wazuh monitord (504) | Operations: agent offline |
| 100551 | 12 | Agent stopped outside planned maintenance (reboot or service stopped) | T1562.001 | Wazuh monitord (506) | Operations: agent offline |
| 100552 | 3 | Agent offline during planned maintenance (list from `ops/assets.yaml`) | - | Wazuh monitord (504/506) | Operations: suppression |
| 100520 | 3 | Tuning: Edge update recreating its desktop shortcut (from 92207 L12) | — | Sysmon 11 | false positive in row 10 |

## Rules

### 100500 · AS-REP roasting
- **Logic:** 4768 with `PreAuthType = 0`. Normal accounts always pre-authenticate; 0 means the account has "Do not require Kerberos preauthentication" set and someone requested a TGT without proving the password.
- **Test:** `scripts/attack-scenarios/02-asrep-roast.sh` (impacket `GetNPUsers`).
- **Known false positives:** legacy systems that need pre-authentication off. The flag itself is the problem: fix the account, or exclude it by name with a recorded reason.
- **Response:** identify the source IP and account; remove the flag; reset the account password (assume the hash will be cracked); look for later logons by that account.

### 100501 · Kerberoasting
- **Logic:** 4769 with `TicketEncryptionType` 0x17/0x18 (RC4) where the service is not a machine account (`$`) and not `krbtgt`. In this domain normal tickets are AES (0x12); attack tools ask for RC4 because it cracks much faster.
- **Why Phase 4 saw nothing at all:** stock rule 92651 (level 0) takes every 4769/4624 with an IPv4 source before 60106 can alert. A child of 60106 alone never runs, so 100501 hangs off both 60106 and 92651. The first test run caught this.
- **Test:** `05-kerberoast.sh` (impacket `GetUserSPNs -request`).
- **Known false positives:** old clients or services limited to RC4. Find them once and fix or exclude by service name.
- **Response:** reset the service account password (long, random) or move it to a gMSA; check which user requested the ticket and from where.

### 100502 · DCSync
- **Logic:** 4662 whose `Properties` contain a replication right GUID (`1131f6aa…` Get-Changes, `1131f6ad…` Get-Changes-All, `89e95b76…` Get-Changes-In-Filtered-Set) and whose subject is not a machine account. Domain controllers replicate with their own `DC$` account; a user account doing it is pulling password hashes.
- **Requires:** "Audit Directory Service Access" (success) on domain controllers, already in the `SOC - Audit Policy` GPO.
- **Test:** `07-dcsync.sh` (impacket `secretsdump -just-dc-user krbtgt`).
- **Known false positives:** directory sync service accounts (for example Entra Connect `MSOL_*`). None in this lab.
- **Response:** treat as domain compromise: disable the account, reset `krbtgt` twice, review who holds replication rights.

### 100503 · Password spraying that succeeded
- **Logic:** a logon success (`authentication_success` group: 4624, 92651/92652) from an IP that triggered stock rule 60204 "Multiple Windows Logon Failures" within the last 10 minutes, matched on `win.eventdata.ipAddress`. 60204 fires hundreds of times during a spray; this is the alert that says an account fell.
- **Test:** `03-password-spray.sh` (NetExec over SMB, 59 users × 8 passwords).
- **Known false positives:** a user who mistypes a password 8+ times and then logs in from the same machine. The level stays high because the follow-up check is quick.
- **Response:** disable or reset the account that succeeded, block the source, review what that account did after the logon.

### 100504 · Remote execution through a service
- **Logic:** child of stock 61138 (7045, level 5) when the service binary is a command line: `%COMSPEC%`, `cmd /Q /c`, or output redirected to `\\127.0.0.1\`. impacket smbexec and NetExec `--exec-method smbexec` produce exactly this.
- **Test:** `08-persistence.sh`, `09-lateral-ws01.sh`.
- **Known false positives:** none expected; deployment tools install services that point to an executable.
- **Response:** find the logon (4624) that preceded the service creation, the account and source IP; isolate the host if the account is privileged.

### 100505 · cmd.exe started by services.exe
- **Logic:** Sysmon event 1 with `ParentImage` ending in `\services.exe` and `Image` ending in `\cmd.exe`. The endpoint view of the same technique, useful when the System log is lost or late (as happened in Phase 4).
- **Test:** `09-lateral-ws01.sh`; live 2026-12-12 with a service whose binary is `%COMSPEC% /Q /c …` on DC01 (also raised 100504).
- **Known false positives:** services configured to run a batch file. Exclude by command line if one appears.

### 100506 · Member added to a privileged group
- **Logic:** additions only (4728 / 4732 / 4756) to Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Backup Operators, DnsAdmins or Group Policy Creator Owners. Child of the generic membership rules (60141, 60144, 60151, level 5) **and** of the SID-based stock rules (60154 Administrators, 60159 Domain Admins, 60166, 60167, 60168, 60173, 60174, 60176): on real events those match first and only say "group changed", for adds and removals alike.
- **Test:** `08-persistence.sh` tries to add a backdoor account to Domain Admins. Live 2026-12-12: a disabled test account added to and removed from Domain Admins. The first version did not fire: stock 60159 matched the real 4728 first, and the injected test event had no `TargetSid`, so the harness never showed it. Test events now carry `TargetSid`, plus a removal case that must not alert.
- **Known false positives:** planned admin changes. Check against the change record (`ops/changes/`).

### 100507 / 100508 / 100509 · Decoy account
- **Setup:** [configs/dc01/decoy-account.ps1](../configs/dc01/decoy-account.ps1) creates `svc_sqlreport` with an SPN, "do not require pre-authentication", an audit SACL (Everyone, Read Property, Success) and a random 64-character password that is not stored. Nothing uses the account, so it needs no tuning.
- **Logic:** 100507: 4768/4771 for the decoy (child of 100500 too, so the decoy alert wins over the generic AS-REP one). 100508: 4769 with the decoy as service, any encryption type (child of 100501 too). 100509: 4662 whose object is the decoy's objectGUID, by an account that is not a machine account.
- **Test:** 6 injection cases (3 positive, 3 negative). Live 2026-12-12: scenarios 04 (netexec LDAP queries + BloodHound) and 05 (Kerberoasting) from KALI01 raised 100509 ×17, 100507, 100508 ×2.
- **Known false positives:** an administrator opening the decoy object (seen when the script reads it back). Close as benign against the admin's ticket.
- **Response:** the account that read or requested tickets for the decoy is compromised or misused: find its logons (4624, source IP), reset its password, look for the next step (spraying, roasting cracked offline, lateral movement).

### 100510 · Kerberos user enumeration
- **Logic:** the DC writes no Security event for an AS-REQ naming an unknown user, so the detection sits on the network. Suricata sid 1000510 on FW01 ([soclab-local.rules](../configs/opnsense/suricata/soclab-local.rules)): KRB-ERROR 6 (`KDC_ERR_C_PRINCIPAL_UNKNOWN`) from port 88, 5 to the same client within 60 s, one alert per client per minute. Wazuh 100510 raises the Suricata alert (classtype `attempted-recon`, severity 2 → 100301 L7) to level 12. Deployed with `scripts/opnsense-local-rules.py` (needs SSH on FW01, CHG-20261212-03).
- **Test:** `10-kerberos-userenum.sh` (nmap `krb5-enum-users` + `GetNPUsers -usersfile`, 12 names, 4 real). Live 2026-12-12: 4 users found by the attacker, Suricata sid 1000510 and Wazuh 100510 L12 in the same second.
- **Known false positives:** a misconfigured service or script retrying a deleted account. Check the client: a server with one repeated name is a stale credential, a client with many different names is enumeration.
- **Blind spot:** only traffic crossing FW01 (ATTACK/DMZ → CORP). A CORP host querying DC01 directly is not inspected.
- **Response:** the client IP is doing reconnaissance without credentials: check what it did next (AS-REP roasting 100500/100507, spraying 60204/100503), block or isolate it.

### 100511 · WinRM into CORP from outside the management zone
- **Logic:** Suricata sid 1000511 on FW01: TCP SYN to 10.10.10.0/24 ports 5985/5986 from any address outside 10.10.30.0/24, one alert per source/destination per 10 minutes. Matches the attempt, so it fires while the DC01 host firewall (GPO "SOC - WinRM from SOC zone") drops it, and keeps working if that rule is ever widened.
- **Why:** the host events of a WinRM session carry no source address (Sysmon 7 in `wsmprovhost`; 4624 over NTLM has `IpAddress = -`), so 92151 for `wsmprovhost` was tuned to 100521 and the source question moved to the network.
- **Test:** `11-winrm-from-attack.sh` (netexec winrm from KALI01) → 100511 L12; admin sessions from the SOC zone → no alert.
- **Blind spot:** WinRM between CORP hosts does not cross FW01.

### 100524 · Scheduled task that runs a shell or script host
- **Logic:** Sysmon 1 for `schtasks.exe` with `/create` and a `/tr` action that is cmd, PowerShell, pwsh, wscript, cscript, mshta, rundll32, regsvr32, certutil or bitsadmin. Child of 61603 and of 92032/92052 (cmd-related rules that can claim the event). Sigma: [schtasks-shell-action.yml](sigma/schtasks-shell-action.yml).
- **Test:** 2 injection cases; Atomic Red Team T1053.005-2 on WS01 ([report](../reports/atomic-red-team-ws01.md)) raised only 92154 L4 before, 100524 L10 after.
- **Known false positives:** installers that register a maintenance task running a script.

### 100529 / 100531 · Encoded PowerShell command
- **Logic:** `powershell.exe` or `pwsh.exe` with `-e`, `-ec` or any `-en…` prefix of `-EncodedCommand` (also `/` form) followed by a Base64 run of 20+ characters. 100529 on Sysmon 1 (children of 61603/92032/92052), 100531 on Security 4688 (child of 67027). Sigma: [powershell-encoded-command.yml](sigma/powershell-encoded-command.yml).
- **Why:** hunt H2 ([report](../reports/hunts/H2-credential-access-lolbins.md)) found `powershell -NoProfile -EncodedCommand` on WS01 (2026-12-07) that raised only 67027 L3.
- **Test:** 4 injection cases (2 per source, including a short-argument negative); over the 14-day alerts index the pattern matches only that one event.
- **Known false positives:** management agents and installers that pass scripts as Base64.

### 100533 / 100534 · PowerShell script block opens a socket
- **Logic:** 4104 `ScriptBlockText`. 100533: `Net.Sockets.TcpListener`, `Net.HttpListener` or `[...TcpListener]::Create`. 100534: `Net.Sockets.TcpClient` and `.GetStream()` and `iex`/`Invoke-Expression`/`cmd` in the same block (listed first, so a block with both patterns is reported as the reverse shell). Stock 91802 has about 35 keyword children (91816 `$PID`/`$env:`, 91837 `IEX`, 91826 `Copy-Item` ...) and the first one that matches claims the event, so both rules hang off 91802 and every one of those children. Sigma: [powershell-script-network-listener.yml](sigma/powershell-script-network-listener.yml), [powershell-script-tcp-reverse-shell.yml](sigma/powershell-script-tcp-reverse-shell.yml).
- **Why:** the WS01 memory forensics exercise ([report](../reports/forensics/WS01-memory-2026-12-15.md)) found a decoded implant opening a `TcpListener`; Script Block Logging recorded it and nothing alerted.
- **Test:** 4 injection cases: the implant's decoded text (100533), a one-line reverse shell that also carries `$env:COMPUTERNAME` and `iex` (100534, would otherwise be claimed by 91816/91837), and a `TcpClient` port probe that must raise neither.
- **Retro-hunt:** 1 match in 14 days (the exercise launcher script, claimed at the time by 91826 L4); no other past script block opens a socket.
- **Known false positives:** admin or test scripts that serve HTTP (`HttpListener`). 100534 has no expected benign source.

### 100535 / 100536 · Listening ports on Windows endpoints
- **Logic:** the agent group `windows-ws` runs `Get-NetTCPConnection -State Listen` every 5 minutes (`full_command`, alias `soclab listening ports`) and prints `LISTEN <process> <address>:<port>`; ports 49152 and above are left out unless a script host owns them (RPC dynamic ports change at every boot). 100535: the output differs from the previous run (`check_diff`, child of stock 530). 100536, child of 100535: the changed output has a line owned by powershell, pwsh, cmd, wscript, cscript, mshta, rundll32 or regsvr32. One alert when such a listener appears, one 100535 when it goes away. The agent needs `logcollector.remote_commands=1` ([configs/ws01/endpoint-hardening.ps1](../configs/ws01/endpoint-hardening.ps1)).
- **Why:** Sysmon 3 records outbound connections only; the memory forensics implant listened on 4444 with no alert.
- **Test:** live, 2026-12-14 UTC. A first version had 100536 as a sibling with `ignore`: it fired on the forensics re-run (22:13:06, 10 s after the listener opened), but 100535 then never saw that output, so the port closing went unseen. With 100536 as a child: a PowerShell listener on 127.0.0.1:4445 raised 100536 at 22:22:47 (previous output without 4445) and, when it exited, 100535 at 22:32:52. No injection case: the rules predate raw-log support in the harness (the Linux pair 100564/100565 has cases).
- **Known false positives:** admin tools that open a listener from PowerShell (for example a temporary HTTP server). 100535 fires on any install that adds a service port.
- **Cost:** each run is a 32-bit `powershell.exe` (child of `wazuh-agent.exe`) plus `conhost.exe`, about 2 level-3 process-creation alerts (67027) per run, ~580 a day on WS01.

### 100538 / 100539 · UAC bypass staging and WMI execution (hunt H4 backlog)
- **Logic:** 100538, child of stock 92304 (Sysmon 13): the written key ends in `ms-settings\shell\open\command` or `Folder\shell\open\command`. Stock 92305/92306 already raise level 12 when cmd or PowerShell writes the key or is the payload; 100538 covers every other writer (`reg.exe`, a dropped binary, a script interpreter). The launch through `fodhelper.exe` / `ComputerDefaults.exe` is stock 92046/92055 (level 12). 100539, child of stock 92069 (level 0, parent `WmiPrvSE.exe`) and 92070 (level 6, PowerShell): the child's `OriginalFileName` is cmd, PowerShell, pwsh, rundll32, mshta, wscript, cscript or regsvr32. Sigma: [uac-bypass-shell-open-command.yml](sigma/uac-bypass-shell-open-command.yml), [wmi-provider-host-spawns-shell.yml](sigma/wmi-provider-host-spawns-shell.yml).
- **Why:** both techniques appear in the Splunk BOTSv3 dataset ([H4](../reports/hunts/H4-splunk-botsv3.md#5-against-the-labs-coverage)); in the lab they stayed at level 6 or below, under the SOAR threshold.
- **Test:** 7 injection cases (reg.exe staging → 100538, PowerShell staging → stock 92306, unrelated `txtfile` handler → none, fodhelper → PowerShell → stock 92046, WMI → PowerShell and WMI → cmd → 100539, WMI → notepad → none).
- **Retro-hunt:** 30 days, 0 matches for either rule: no past alert has a `WmiPrvSE.exe` parent or an `ms-settings` / `Folder` handler key.
- **Known false positives:** management software that runs scripts through WMI (SCCM, monitoring agents); none in the lab.

### 100560 – 100565 · Linux: second root account, web shell, history tampering, bind shell (hunt H4 backlog)
- **Logic:**
  - 100560: child of stock 5902 (`useradd` "new user"), the message has `UID=0,`.
  - 100561: the agent group `linux` runs `awk -F: '$3 == 0 {print $1}' /etc/passwd` every 5 minutes (alias `soclab uid0 accounts`); any change of the output (`check_diff`) is level 12. Covers `usermod -o -u 0` and a hand-edited `/etc/passwd`, which 5902 never sees.
  - 100562: auditd execve (key `process_creation`, already in the WEB01 ruleset) with `euid` 33 (www-data, nginx) or 65532 (the Juice Shop container user as seen from the host) and an executable that is a shell, netcat (including `nc.openbsd`), socat, telnet, curl, wget, Python, Perl, PHP, Ruby or busybox. Baseline 2026-12-15: in 15 hours of audit log neither account executed anything but `/nodejs/bin/node`.
  - 100563: new auditd rules (key `history_tamper`, [configs/web01/audit.rules](../configs/web01/audit.rules)) on `/root/.bash_history` and `/home/labadmin/.bash_history`: unlink, rename and truncate, and open with `O_TRUNC` (`-F a2&0x200`). The append bash does at logout does not match.
  - 100564 / 100565: the agent group `linux` runs `ss -Htlnp` every 5 minutes (alias `soclab linux listening ports`), printed as `LISTEN <address:port> <process>` without PIDs so a restart does not change it. 100564 (level 7) on any change; 100565, its child, when a changed output has a port owned by a shell, netcat, socat or a script interpreter.
  - The commands need `logcollector.remote_commands=1` on the agent ([configs/web01/setup.sh](../configs/web01/setup.sh)).
- **Sigma:** [linux-useradd-uid-zero.yml](sigma/linux-useradd-uid-zero.yml), [linux-web-account-shell.yml](sigma/linux-web-account-shell.yml), [linux-shell-history-deleted.yml](sigma/linux-shell-history-deleted.yml). The two command-output rules have no Sigma form: they compare an agent command with its previous run.
- **Test:** 11 raw-log cases in [tests/wazuh/linux.json](../tests/wazuh/linux.json) (syslog lines, auditd records, command output pairs for `check_diff`), plus a live test on WEB01 (CHG-20261215-07).
- **Known false positives:** web applications that shell out by design (adjust the account list); a package that adds a listening service raises 100564 (level 7) only.

### 100570 – 100576 · AWS CloudTrail (Phase 7)
- **Logic:** children of stock 80200 (any AWS event) and 80202 (event name in `etc/lists/amazon/aws-eventnames`), because several names used here (`DeleteTrail`, `PutPublicAccessBlock`, `DeleteDetector`) are not in that list. 100570 logging changed (`StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, GuardDuty `DeleteDetector`/`UpdateDetector`, `DeleteFlowLogs`); 100571 `AdministratorAccess`, `IAMFullAccess` or `PowerUserAccess` attached to a user, group or role; 100572 `CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile`; 100573 bucket policy with `Principal: "*"` or an ACL grant to `AllUsers`/`AuthenticatedUsers`; 100574 public access block deleted; 100575 root console login (child of 80253); 100576 IAM user console login with `MFAUsed: No`.
- **Status:** 12 cases on CloudTrail records in the format of the Wazuh AWS module pass, including negatives (read-only policy, bucket policy for the CloudTrail service, login with MFA). Live run on a real AWS account (2026-12-15, [CHG-20261215-09](../ops/changes/CHG-20261215-09.md)): [scripts/setup-aws-lab.py](../scripts/setup-aws-lab.py) built the trail, bucket and `aws-s3` wodle, ran the exercise and removed everything afterwards. 100570, 100571, 100572, 100573 and 100574 fired on real CloudTrail records; 100575 and 100576 (console logins) were not exercised.
- **Pipeline findings:** (1) IAM and other global-service events are written under the `us-east-1` prefix of the trail bucket, so a wodle limited to the lab's region never read them; the wodle now lists the lab region and `us-east-1`. (2) 100572 fired in `wazuh-analysisd` but its alerts never reached the indexer: the stock template maps `data.aws.responseElements` and `data.aws.requestParameters` as `keyword`, and records that carry an object there (`CreateAccessKey`, `CreateUser`, some bucket policies) were rejected with `mapper_parsing_exception`. The index template [configs/wazuh/indexer/aws-nested-fields-template.json](../configs/wazuh/indexer/aws-nested-fields-template.json) maps those fields as `flat_object`; it applies from the next daily index.

### Tuning from the false-positive review (2026-12-12)
[Report](../reports/false-positive-review-2026-12-12.md), tool: `scripts/wazuh-fp-review.py`.

| Rule | Level | Tuned from | Only when |
|---|---|---|---|
| 100521 | 8 | 92151 L12 | `wsmprovhost.exe` (PowerShell Remoting session host) |
| 100522 | 3 | 92201 / 92205 L9, 92213 L15 | `__PSScriptPolicyTest_<8>.<3>.ps1` in a temp folder |
| 100523 | 3 | 92058 L12 | `sdbinst.exe -m -bg` started by svchost |
| 100312 | 3 | 87701 / 100311 | firewall drop of agent traffic to SIEM01:1514 (stale TCP state after suspend); no longer counted by 87702 |
| 100313 | 3 | 87701 | DMZ host traffic to its own Docker bridge (172.17.0.0/16) blocked at FW01: WEB01 docker0 loses its address after resume and container traffic goes to the gateway; raised 87702 L10 four times (IRIS #104); no longer counted by 87702 |
| 100530 | 3 | 80710 L10 | Docker interfaces (`veth*`, `docker0`, `br-*`) entering promiscuous mode |
| 100532 | 3 | 92151 L12 | `mscorsvw.exe` (.NET native image generation) in the .NET framework folder, run as SYSTEM; 154 alerts in 14 days (2026-12-15) |
| 100537 | 3 | 61618 L12 | System32 `svchost.exe -k <group>` under a service account, logged at boot before the Sysmon driver (all-zero parent GUID, no parent image); 78 of 80 alerts in 14 days, the other 2 were the masquerading binary in `C:\ProgramData` (2026-12-15) |

### 100520 · Tuning: Edge shortcut
- **Logic:** child of 92207 (executable dropped in `Users\Public`, level 12) only when the file is `Users\Public\Desktop\Microsoft Edge.lnk` and the writer is an Edge binary. Kept at level 3 so it stays searchable; any other file or writer still raises 92207.

## Retro-hunt step

Every new rule is run over the retention window before it is committed: `python scripts/wazuh-retrohunt.py RULE_ID [...] [--since 14d]`. The script reads the rule's `<field>`/`<match>`/`<regex>` conditions from the rule files, applies them to every alert in the index that carries those fields, and lists the past matches with the rule that claimed each one at the time. A past match is either a missed incident to investigate or a false positive to tune before deployment. Limit: the index holds alerts only, so an event that matched no rule at level 3 or more cannot be retro-hunted.

| Rule | Past matches (14 days, 2026-12-15) | Claimed at the time by |
|---|---|---|
| 100529 | 1 (WS01, memory forensics exercise) | 92057 L12 |
| 100531 | 2 (WS01: hunt H2 event 2026-12-07, memory forensics exercise) | 67027 L3, 100531 |
| 100533 | 1 (WS01, exercise launcher script) | 91826 L4 |
| 100534 | 0 | — |

## Not covered yet

| Matrix row | Why |
|---|---|
| — | Every Phase 4 row now has an alert. Remaining limits: the LDAP enumeration alert depends on the attacker reading the decoy object; user enumeration is seen only when it crosses FW01. |
