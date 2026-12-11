# Atomic Red Team on WS01 (2026-12-12)

Six endpoint techniques from [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
(Invoke-AtomicRedTeam 2.3.0) on WS01 (Windows 11, Defender on, Sysmon, Wazuh agent), each run
and cleaned up by [scripts/attack-scenarios/12-atomic-ws01.ps1](../scripts/attack-scenarios/12-atomic-ws01.ps1).
Only the YAML of these techniques was downloaded to `C:\AtomicRedTeam\atomics`, not the whole repository.

| Test | What it does | Defender | Wazuh (before) | After |
|---|---|---|---|---|
| T1053.005-2 Scheduled task Local | `schtasks /create /tr cmd.exe` | allowed | **gap**: only 92154 L4 (taskschd.dll loaded) | new **100524** L10, live alert on the re-run |
| T1547.001-1 Reg Key Run | HKCU `Run` value via `reg add` | allowed | 92302 L6 (run key changed with reg.exe) + registry FIM | unchanged (visible, medium) |
| T1136.001-8 New local admin | `net user /add` + `net localgroup administrators /add` | allowed | 92040 L12 (user creation), 60154 L12, **100506** L12 (added to Administrators), 60109/60111 | unchanged |
| T1003.001-2 LSASS dump with comsvcs.dll | `rundll32 comsvcs.dll, MiniDump` | **blocked** (Trojan:Win32/RundllLolBin.AF) | 62123 L12 (Defender detection) | unchanged |
| T1218.011-2 rundll32 VBScript | `rundll32 vbscript:"\..\mshtml,RunHTMLApplication ..."` | **blocked** (Trojan:Win32/Powessere.G) | 62123 L12 | unchanged |
| T1059.001-7 PowerShell XML download + IEX | `XmlDocument.Load(<url>)` then `IEX` | **blocked** (Trojan:Win32/Commandrob.A!ml) | 62123 L12 | unchanged |

Result: 5 of 6 alerted at level ≥ 6 (4 at level 12); the scheduled task was a gap and is now
covered (Sigma: [detections/sigma/schtasks-shell-action.yml](../detections/sigma/schtasks-shell-action.yml)).
All three Defender blocks reached the SIEM, which confirms the agent fix of
[case-study-agent-log-loss.md](case-study-agent-log-loss.md) on WS01.

Cleanup check after the run: no `spawn` task, no `Atomic Red Team` run value, no `T1136.001_Admin`
user, no LSASS dump file.

Notes:
- Defender detects the three blocked tests by their command lines, before the process starts
  (Invoke-AtomicTest reports "Access is denied"). With Defender off they would need their own
  rules (LSASS access by rundll32, rundll32 with `vbscript:`); not tested here.
- 62123's description has an empty threat name; the name is in the event data.
