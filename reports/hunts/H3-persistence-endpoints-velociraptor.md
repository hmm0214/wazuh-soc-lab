# H3: Persistence on the endpoints themselves (Velociraptor)

| | |
|---|---|
| Date | 2026-12-15, collections 02:45 → 03:25 (+07) |
| Scope | DC01, WS01, WEB01: host state collected with Velociraptor v0.77.4 ([CHG-20261215-03](../../ops/changes/CHG-20261215-03.md)) |
| ATT&CK | T1543.003 / T1543.002 Service and systemd unit, T1053.005 / T1053.003 Scheduled task and cron, T1547.001 Run keys and Startup folder, T1546.003 WMI subscription, T1098.004 SSH authorized keys, T1136 / T1098 accounts |
| Result | No unknown persistence on any host. Every H1 artefact has been removed. One trace the alert index could not hold: the LastWrite time of a Run key shows the Atomic Red Team cleanup. Two operational findings: clients stall after a VM resume, and Docker on SOAR01 leaks un-NATed packets |

## Hypothesis
H1 answered "what did the rules see". An attacker can leave persistence that raises no alert at level 3 or more, so it never reaches the alerts-only index: a Run key written by a process other than `reg.exe`, a task created through the COM API, a WMI event subscription, a key in the hive of a user who is logged off, a cron line or systemd unit on Linux, an SSH key. If any exists, it is on disk and in the registry now. If the H1 artefacts were not cleaned up, they are still there too.

## Data
Velociraptor artifacts, collected per host with `scripts/velociraptor-collect.py`. Results are kept outside the repository, in `~/soclab-backups/velociraptor/collections/<host>/`.

| Host | Artifacts | Rows |
|---|---|---|
| DC01 | `Windows.System.Services`, `Windows.System.TaskScheduler`, `Windows.Sys.StartupItems`, `Windows.Persistence.PermanentWMIEvents`, `Windows.Sys.Users`, `Windows.Registry.NTUser` (Run / RunOnce / Policies\Explorer\Run), `Windows.System.PowerShell` (AD accounts created since 12-06, members of the privileged groups) | 211 services, 155 tasks, 2 startup items, 1 WMI consumer, 58 accounts, 7 group memberships |
| WS01 | same set; the PowerShell check lists local users and the local Administrators group | 254 services, 255 tasks, 4 startup items, 7 user-hive Run values, 1 WMI consumer |
| WEB01 | `Linux.Sys.Crontab`, `Linux.Search.FileFinder` on `/etc/systemd/system/**/*.{service,timer,socket,path}`, `Linux.Ssh.AuthorizedKeys`, `Linux.Sys.Users` | 8 cron lines, 11 cron scripts, 108 unit files, 0 keys, 36 users |

## Method
`scripts/velociraptor-persistence-review.py` separates the stock state from what was added:
- **Services:** anything created after the OS install day, except stock service hosts. Also any service that runs a shell, script host, echo or redirect, or whose binary is outside the Windows, Program Files and Defender folders.
- **Tasks:** anything outside `\Microsoft\`, and any task (stock path or not) that runs a shell or a binary in a user-writable folder.
- **Startup items:** every entry, plus the user hives read from `NTUSER.DAT`. `Windows.Sys.StartupItems` sees only the hives that are loaded, so users who are logged off are invisible to it.
- **Linux:** unit files under `/etc/systemd/system` newer than the image day; every cron line, key and login shell.

Each check was tested against a known positive before an empty result was accepted. The user-hive check returned the OneDrive Run values on WS01, and the `Run` keys themselves on DC01.

## Results

### H1 artefacts: current state
| H1 artefact | Host | Now |
|---|---|---|
| smbexec services ×8 (12-07, 12-09) | DC01, WS01 | Absent. smbexec deletes each service after the command |
| `SocTestSvc` (12-11) | DC01 | Absent |
| `\spawn` scheduled task (Atomic Red Team) | WS01 | Absent |
| Run key written by `reg.exe` (Atomic Red Team, 12-11 21:21:36) | WS01 | Value absent. The `Run` key in the hive of SOCLAB\Administrator was last written at **12-11 21:21:42**, 6 s later: the cleanup that deleted the value. Only `OneDriveSetup` remains |
| `T1136.001_Admin` local administrator | WS01 | Absent. Local accounts: Administrator (disabled), DefaultAccount, Guest, WDAGUtilityAccount (disabled), labadmin |
| `test.privcheck` in Domain Admins | DC01 | Absent |
| `svc_update` (attempted 12-07, blocked by Defender) | DC01 | Never created; confirmed absent |
| `svc_sqlreport` | DC01 | Present by design (decoy account, created 12-12) |

### DC01
- **Services added after install:** Sysmon64, WazuhSvc, VMTools, Defender platform services (WdNisSvc, MDCoreSvc, WinDefend), MicrosoftEdgeElevationService, Velociraptor. All known; none runs a shell.
- **Tasks:** 3 outside `\Microsoft\`: Edge update ×2 and `CreateExplorerShellUnelevatedTask`. Stock tasks: none runs a shell or anything from a user folder.
- **Startup:** HKLM Run has SecurityHealth and VMware User Process. The Administrator hive Run key is empty (LastWrite 12-06, install). No WMI consumer besides the stock `SCM Event Log Consumer`.
- **Accounts:** 57 accounts were created on the domain build day (12-07, `ad-populate.ps1`), plus `svc_sqlreport` on 12-12. Domain Admins: Administrator and `it.helpdesk`. `it.helpdesk` is the planted over-privileged account (`ad-populate.ps1`, weakness list), not a change since. Enterprise and Schema Admins: Administrator only.

### WS01
- **Services added after install:** VMware Tools, Defender, Sysmon64, WazuhSvc, Edge update and elevation services, Velociraptor. All known.
- **Tasks:** 11 outside `\Microsoft\`: OneDrive per-user tasks (×6), SoftLanding (×3, Windows tips), Edge update (×2). The OneDrive ones are flagged because they run from AppData, which is normal for per-user OneDrive.
- **Startup:**
  - HKLM Run: SecurityHealth and VMware User Process.
  - Service hives: OneDriveSetup.
  - User hives: OneDrive for khanh.ngo and labadmin, two OneDrive RunOnce clean-up commands (`cmd /q /c del ...OneDrive...`), and OneDriveSetup for Administrator.
  - No WMI consumer added.
- **Local Administrators:** Administrator, labadmin, and SID `...-512` (Domain Admins, unresolved while DC01 was suspended).

### WEB01
- **cron:** the 8 stock lines of `/etc/crontab` and `/etc/cron.d` only; no user crontabs.
- **systemd:** 25 unit files newer than the image day. All match the documented build or changes: grub and thermald (OS install), auditd, nginx, docker and containerd, ssh, wazuh-agent (setup 12-07), `web-watchdog` (CHG-20261215-02), `velociraptor-client` (CHG-20261215-03).
- **SSH:** no `authorized_keys` file for any user. Only root and labadmin have a login shell.

## Side findings during the hunt
| Finding | Evidence | Disposition |
|---|---|---|
| **Windows Update rebooted WS01 twice** right after resume (1074 by `MoUsoCoreWorker.exe` 20:00:27 UTC, by `TrustedInstaller.exe` 20:09:59). The first collection on WS01 stalled across the reboots | 61618 ×32 L12 (svchost started by services.exe at boot; Sysmon had no parent GUID), 92206 ×10 L10 (`spoolsv.exe` re-staging the XPS driver `MXDWDRV.DLL`), 61643 (Sysmon queue overflow, 4,092 registry events dropped) | IRIS #52, #53, #55, #60 closed as false positives. Collections re-run per artifact after the reboots |
| **Clients stall after a VM resume.** WEB01 kept its pre-suspend TCP connection to SOAR01:8000; FW01 had expired the state and dropped the packets | 100311 ×15: WEB01 → 10.10.30.20:8000 blocked 20:20–20:25 UTC. Restarting `velociraptor-client` fixed it at once; DC01 showed the same effect on an outbound HTTP connection (IRIS #51) | Follow-up below. `velociraptor-collect.py` now prints this hint when a flow returns no rows |
| **Docker on SOAR01 leaks un-NATed packets.** Source 172.19.0.0/16 (`docker_gwbridge`, Shuffle swarm workers) to 34.54.88.138:443 seen on FW01 | 87702 ×3 on 12-14 UTC only. Typical of packets that conntrack marks INVALID (late connection teardown) and that skip MASQUERADE | IRIS #59, #61 closed as false positives. Follow-up below |

## Conclusion
No persistence beyond the documented build, tooling and exercises on DC01, WS01 or WEB01. All exercise artefacts found in H1 are gone from the hosts. The host view added what the alert index cannot hold: the Run key timestamp that dates the Atomic Red Team cleanup, the complete set of scheduled tasks, user hives, WMI subscriptions and Linux units, and certainty that the test accounts are deleted rather than merely unseen.

## Follow-up
| Item | Type | Status |
|---|---|---|
| Keep these collections as the baseline; diff the next collection against them instead of reviewing the full lists again | Process | Done: `velociraptor-persistence-baseline.py` + `velociraptor-baseline-diff.py`. 2026-12-15 re-collection: DC01 0 differences, WEB01 1 (`web-watchdog.service` loaded, unit file unchanged), WS01 see [CHG-20261215-04](../../ops/changes/CHG-20261215-04.md) |
| Restart the Velociraptor client after a VM resume: VMware Tools resume script (`resume-vm-default` on Windows, `resume-vm-default.d` on Linux), or check `last seen` before collecting | Visibility | Done: `setup-velociraptor.py resume-hook`; WEB01 client back 2 s after a resume |
| SOAR01: drop conntrack INVALID packets in `DOCKER-USER` so Docker swarm traffic never leaves un-NATed | Network hygiene | Done: `soclab-docker-user.service` ([CHG-20261215-04](../../ops/changes/CHG-20261215-04.md)) |
| WS01 restarts for updates as soon as it resumes: set active hours or a maintenance window so updates do not reboot it in the middle of an investigation | Ops | Done: updates download only (`AUOptions=3`), installed in a maintenance window |
| Always pair `Windows.Sys.StartupItems` with `Windows.Registry.NTUser`; give `Windows.System.PowerShell` a short `--timeout` (its shell never exits on its own) | Method | Applied in the scripts |
