# H2: Credential access and living-off-the-land binaries

| | |
|---|---|
| Date | 2026-12-15 |
| Scope | DC01, WS01; Wazuh alerts 2026-12-06 → 2026-12-15 (full retention) |
| ATT&CK | T1558.003 Kerberoasting, T1558.004 AS-REP roasting, T1003.006 DCSync, T1003.001 LSASS memory, T1087.002 Domain account discovery, T1218 System binary proxy execution, T1059.001 PowerShell, T1027 Obfuscation |
| Result | No unknown credential access. Every Kerberos, directory and LSASS artefact traces to a recorded exercise. One gap: an encoded PowerShell command raised only a level 3 alert; new rules 100529/100531 |

## Hypothesis
An attacker with a domain foothold tried to collect credentials (roastable tickets, directory replication, LSASS memory) or ran code through built-in binaries to avoid dropping tools. If so, DC Security (4768/4769/4662), Sysmon 1/10, Security 4688 and Defender 1116 recorded it, and stacking the process command lines shows the rare ones.

## Data
`wazuh-alerts-*` on SIEM01, Windows agents only, test injections (`RULETEST-*`) excluded. Process creation in the index: 3,871 events (Sysmon 1 and Security 4688), 1,067 distinct command lines.

## Queries
```
# Kerberos service tickets with RC4 (0x17): Kerberoasting
wazuh-query.py --q 'data.win.system.eventID:4769 AND data.win.eventdata.ticketEncryptionType:0x17' \
  --agg data.win.eventdata.serviceName --agg data.win.eventdata.targetUserName
# TGTs issued without pre-authentication: AS-REP roasting
wazuh-query.py --q 'data.win.system.eventID:4768 AND data.win.eventdata.preAuthType:0' --agg data.win.eventdata.targetUserName
# directory object access (replication rights, decoy SACL)
wazuh-query.py --q 'data.win.system.eventID:4662' --agg data.win.eventdata.subjectUserName --agg rule.id
# LSASS handle opens (Sysmon 10)
wazuh-query.py --q 'data.win.system.eventID:10 AND data.win.eventdata.targetImage:*lsass.exe' --agg agent.name --agg data.win.eventdata.sourceImage
# Defender detections
wazuh-query.py --q 'data.win.system.eventID:1116' --agg agent.name --agg "data.win.eventdata.threat Name"
# least-frequency stacking of process command lines (count ascending)
wazuh-query.py --q 'data.win.system.eventID:(1 OR 4688)' --agg data.win.eventdata.commandLine
```

## Results

### Kerberos
| Finding | Count | Account(s) | Requested by | Rule at the time |
|---|---|---|---|---|
| RC4 service tickets (4769, 0x17) | 3 + 2 | svc_sql, svc_sqlreport (decoy) | temp.contractor | Kerberoasting rule; decoy SPN → 100508 L13 |
| TGT without pre-authentication (4768) | 2 + 1 | svc_backup, svc_sqlreport | — | AS-REP roasting rule |

All match the Phase 4/5 attack exercises. No other account requested RC4 tickets.

### Directory access (4662)
- temp.contractor ×17 on the decoy object → 100509 L12 (LDAP enumeration exercise).
- it.helpdesk ×6 with replication rights → 100502 DCSync.

### LSASS
- Sysmon 10 on lsass from a real host: 0 in the window.
- comsvcs `MiniDump` on WS01, 2026-12-11 21:22:35: only 4688 L3 at the time; covered since by 100526 (L13).

### Defender (1116), 11 detections
- DC01: `VirTool:Win32/SuspRemoteCmdCommand.I` ×6 (smbexec, see H1).
- WS01: `Lsassdump.A`, `Commandrob.A!ml`, `Powessere.G`, `RundllLolBin.AF`, EICAR: Atomic Red Team runs.

### Command-line stacking
The rare end of the stack held only known activity: smbexec command lines, Atomic Red Team items, the comsvcs dump, `mshtml,RunHTMLApplication` (covered since by 100527) and an `XmlDocument` download-cradle test. One entry had no detection:

| Time (UTC) | Host | Command | Rule at the time |
|---|---|---|---|
| 12-07 09:42:03 | WS01 | `powershell -NoProfile -EncodedCommand <Base64>` → `Write-Output 'soclab phase2 encoded test'; whoami /priv` | **67027 L3** only |

The decoded content is the Phase 2 telemetry test, so the event is benign. The gap is real: any encoded command, malicious or not, produced nothing above level 3.

## Conclusion
No credential access outside the recorded exercises. Kerberos, DCSync, decoy and LSASS detections fired as designed. Two LOLBin techniques that were under-alerted when they first ran (comsvcs, mshtml) already have rules. Encoded PowerShell had none.

## Detection / visibility follow-up
- **New:** 100529 (Sysmon 1) and 100531 (Security 4688), level 10, encoded PowerShell command; Sigma [powershell-encoded-command.yml](../../detections/sigma/powershell-encoded-command.yml) and generated Splunk query. 4 test cases; 48/48 pass. Over the 14-day index the pattern matches only the event above.
- **Limit:** the index holds alerts only. A process event that matched no rule at level 3 or more could not be stacked here. Host-side collection with Velociraptor (H3) covers that.
