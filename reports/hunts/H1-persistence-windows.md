# H1: Persistence on Windows hosts

| | |
|---|---|
| Date | 2026-12-15 |
| Scope | DC01, WS01; Wazuh alerts 2026-12-06 → 2026-12-15 (full retention) |
| ATT&CK | T1543.003 Windows service, T1053.005 Scheduled task, T1547.001 Run keys, T1136 Create account, T1098 Account manipulation |
| Result | No unknown persistence. 13 malicious artefacts found, all traced to recorded exercises. 4 of them were under-alerted when they happened |

## Hypothesis
An attacker with admin rights on a Windows host left a way back in: a new service, a scheduled task, a Run key, or a new or newly privileged account. If so, the System, Security, TaskScheduler and Sysmon channels recorded it.

## Data
`wazuh-alerts-*` on SIEM01. Coverage by event (14 days, Windows only, test injections excluded): System 7045 ×12, Security 4698 ×8, TaskScheduler 106/141 ×17, Sysmon 13 ×46, Security 4720 ×4, 4728 ×3, 4732 ×2.

## Queries
```
# services installed, grouped by host, name, binary
wazuh-query.py --q 'data.win.system.eventID:7045' --agg agent.name --agg data.win.eventdata.serviceName --agg data.win.eventdata.imagePath
# scheduled tasks
wazuh-query.py --q 'data.win.system.eventID:4698 OR data.win.system.eventID:106' --agg agent.name --agg data.win.eventdata.taskName
# registry autostart writes (Sysmon 13)
wazuh-query.py --q 'data.win.system.eventID:13' --agg agent.name --agg data.win.eventdata.targetObject
# accounts created / added to groups
wazuh-query.py --q 'data.win.system.eventID:(4720 OR 4726 OR 4728 OR 4732 OR 4756) AND NOT data.win.system.computer:RULETEST*' \
  --agg data.win.system.eventID --agg data.win.eventdata.targetUserName --agg data.win.eventdata.memberName
```
Then one timeline query (sorted by time, with rule id and level) over the suspicious hits.

## Results

### Services (7045)
Stacking by image path separates two populations at once:
- **Benign:** Defender platform updates (`MpDefenderCoreService.exe`, `KslD.sys`, `WdAiNisDrv.sys`).
- **Malicious pattern:** random 10-letter names with `%COMSPEC% /Q /c echo <command> ^> \\%COMPUTERNAME%\C$\<random> 2^>^&1 > %TEMP%\<random>.bat & ...`. This is the impacket **smbexec** artefact: every command runs as a temporary service that writes its output to the admin share.

| Time (UTC) | Host | Service | Command inside | Rule at the time |
|---|---|---|---|---|
| 12-07 21:35:27–21:35:52 | DC01 | MXIQLxRSez, GehTtMIEDH, jxAFbDcXJL | `whoami`, `net user svc_update ... /add /domain`, `net group "Domain Admins" svc_update /add` | **61138 L5** only |
| 12-07 22:06:22 | WS01 | CMUtwsloji | `whoami /user & hostname` | **61138 L5** only |
| 12-09 21:40–21:42 | DC01 | dTCHuMOGxQ, AhcXVyrdav, GfgmCbjcdo, BDzCwSfUbg | same commands + `net user svc_update /delete` | 100504 L13 |
| 12-11 19:47:30 | DC01 | SocTestSvc | `echo soclab-100505-test` | 100504 L13 |

### Scheduled tasks
- `\spawn` on WS01, 12-11 21:20 and 21:26 (`schtasks /create /tn spawn /tr cmd.exe`): 4698 → 60228 L4; second run also **100524 L10**.
- Others are Windows built-ins (Defender scan, Defrag, UpdateOrchestrator, PushToInstall, Group Policy).

### Registry autostart
- Run key written with `reg.exe` on WS01, 12-11 21:21:36 → 92302 L6.
- All 46 Sysmon 13 alerts in `...\Services\...` are Defender, Edge elevation service and Windows Firewall rule updates: benign.

### Accounts
| Time (UTC) | Host | Account | Event | Rule |
|---|---|---|---|---|
| 12-11 19:36 | DC01 | svc_sqlreport | 4720 created | 60109 L8 |
| 12-11 19:39–19:42 | DC01 | test.privcheck | 4720, 4728 → Domain Admins (×2) | 60159 L12, 100506 L12 |
| 12-11 21:22 | WS01 | T1136.001_Admin | 4720, 4732 → Administrators | 60109 L8, 100506 L12 |

## Conclusion
Every malicious artefact maps to a recorded exercise: [attack matrix](../attack-matrix.md) rows 9–10 (smbexec on DC01 and WS01, 12-07), the Phase 5 re-runs (12-09, 12-11), the decoy account `svc_sqlreport`, the privileged-group test account, and the [Atomic Red Team run](../atomic-red-team-ws01.md) (`\spawn`, Run key, `T1136.001_Admin`). Nothing unexplained.

**Retro-hunt finding.** The four smbexec services of 2026-12-07 ran with only a level 5 alert ("New Windows Service Created"). They are exactly what rule 100504 (level 13, added in Phase 5) now matches. In production this is the reason to re-run new detections over past data: a compromise that predates the rule is still in the logs.

## Follow-up
| Item | Type | Status |
|---|---|---|
| Re-run every new rule's pattern over the retention window when the rule is added (retro-hunt step in the detection workflow) | Process | Done: `scripts/wazuh-retrohunt.py`, step in [detections/README.md](../../detections/README.md#retro-hunt-step) |
| Alerts-only index: a Run key written by a process other than `reg.exe`, or a task created through the COM API, leaves no searchable alert. Check host state directly | Visibility | Done in [H3](H3-persistence-endpoints-velociraptor.md): nothing unknown |
| Confirm on the hosts that none of the artefacts above still exists (services removed, `\spawn` deleted, test accounts deleted) | Verification | Done in [H3](H3-persistence-endpoints-velociraptor.md): all removed |
