# Attack matrix — Phase 4 (attack → log → alert)

Each row is one technique run for real in the lab. Columns: what was run, which logs it left, and whether Wazuh raised an alert. **Gap** = the log exists but no rule fires → work for Phase 5.

Attacker: KALI01 `10.10.40.10` (ATTACK zone, "assume breach": ATTACK → CORP is open on purpose). Target domain `soclab.internal`, DC01 `10.10.10.10`. Scripts: [`scripts/attack-scenarios/`](../scripts/attack-scenarios/).

| # | Date (UTC) | Technique | ATT&CK | Command (short) | Logs produced | Wazuh alert? | Result / notes |
|---|---|---|---|---|---|---|---|
| 1 | 2026-12-07 21:09 | Network service discovery of CORP | T1046 | `nmap -sn 10.10.10.0/24`; `nmap -sS -sV -p <AD ports> 10.10.10.10`; `--script smb2-security-mode,smb-os-discovery` | Suricata (EVE), OPNsense filterlog, DC01 Security 4625/4776 (anonymous SMB tries) | ✅ network: `ET SCAN ... Nmap`, `GPL DNS named version attempt` (100301 L7), 87702 L10 (many blocks from one source). ✅ DC01: 60122 ×3 (L5) | Found DC01 with DNS, Kerberos, LDAP, SMB (signing required), RDP. WinRM 5985 filtered (GPO: SOC only). **Noise:** our own WinRM admin sessions trigger 92151 L12 and 92201 L9 on DC01 — must be tuned in Phase 5 |
| 2 | 2026-12-07 21:10 | User validation via Kerberos | T1589.002 | `impacket-GetNPUsers -usersfile users.txt -no-pass` (59 OSINT names) | DC01: 4768 only for the roastable account (pre-auth failures not logged as 4771) | ❌ **Gap** | KDC answers differ for unknown users (`C_PRINCIPAL_UNKNOWN`) vs real users (`PREAUTH_REQUIRED`) → attacker learns which names exist with no credentials |
| 3 | 2026-12-07 21:10 | AS-REP roasting `svc_backup` | T1558.004 | same command, `-format hashcat` → hash; offline: hashcat (no OpenCL in VM) → **john** `--format=krb5asrep` rockyou, then `--rules=best64` 5 min | DC01 Security **4768** `TargetUserName=svc_backup`, **`PreAuthType=0`**, `TicketEncryptionType=0x17` (RC4), `IpAddress=10.10.40.10` | ❌ **Gap** — the 4768 is in the log, no rule fires | Hash obtained, **not cracked** (password not in rockyou or rockyou+best64). Misconfiguration is still a finding: the hash can be cracked later with more time/GPU |
| 4 | 2026-12-07 21:18 | Password spraying over SMB | T1110.003 | `netexec smb 10.10.10.10 -u users.txt -p spray.txt --continue-on-success` (59 users × 8 common passwords, 8 s) | DC01: **4625 ×468**, 4776 ×471, then 4624 (NTLM) for the hit | ✅ **60204 L10 ×58**, 60122 ×410, then 92652 L6 "Successful Remote Logon … NTLM" for `temp.contractor` | **Hit: `temp.contractor` / `Welcome1!`** = the "initial password" written in its Description, never changed. The 3 users sharing a seasonal password were not in the 8 guesses. Domain has **`LockoutThreshold = 0`** (never locks): a finding by itself. **Gap:** no rule links "many users failed from one IP" → "one user succeeded from that IP" (= spray that worked). ~950 alerts in 3 min: alert fatigue |
| 5 | 2026-12-07 21:20 | AD enumeration with a low-priv user + BloodHound | T1087.002, T1069.002, T1552, T1482 | `netexec ldap ... --users / --groups "Domain Admins" / --kerberoasting / --asreproast`; `bloodhound-python -c All` | DC01: 4624 (NTLM) ×5, 4799 ×4, a few 4768/4769; **LDAP queries are not logged** by default (event 1644 needs a diagnostics registry key) | ⚠️ partial: only 92652 L6 (NTLM logon). Suricata 100300 L10 `ET EXPLOIT Possible GoldenPac Priv Esc in-use` on port 88 = **false positive** (old MS14-068 rule matching normal impacket Kerberos) | In 12 s a normal user saw all 5 planted weaknesses: password in Description, `it.helpdesk` in Domain Admins, `svc_sql` has an SPN, `svc_backup` without pre-auth; full BloodHound zip (14 OUs, 4 GPOs). **Gap:** directory recon is invisible |
| 6 | 2026-12-07 21:20 | Kerberoasting `svc_sql` | T1558.003 | `impacket-GetUserSPNs soclab.internal/temp.contractor:... -request`; john `--format=krb5tgs` rockyou → nothing, **rockyou + best64 → cracked in 31 s** | DC01 Security **4769** `TargetUserName=temp.contractor`, `ServiceName=svc_sql`, **`TicketEncryptionType=0x17`** (RC4; normal tickets here are 0x12 AES), `IpAddress=10.10.40.10` | ❌ **Gap** — 4769 present, no rule | **Cracked** (`Pa******`, "Password + digits + symbol" pattern). Attacker now owns the SQL service account |
| 7 | 2026-12-07 21:22 | Online password guessing of the Domain Admin `it.helpdesk` | T1110.001 | `netexec smb -u it.helpdesk -p <list>`: 60 name-based guesses + rockyou filtered to AD complexity (3,000 then 17,000 more), plus reuse of the cracked `svc_sql` password | DC01: ~20,000 × 4625 / 4776 for one account from one IP | ✅ 60204 L10 (multiple logon failures). ⚠️ **Side effect: agent queue full/flooded** — 202 L7 (90%), **203 L9 "events may be lost"**, **204 L12 "flooded"** from 21:23:48 to 21:27:31 | **Not found** in ~20,000 guesses: a less common admin password resists online guessing even with no lockout. The flood is itself a technique: noise can hide the real attack (DCSync ran at 21:27:31) |
| 8 | 2026-12-07 21:27 | DCSync | T1003.006 | **Assumed breach**: `it.helpdesk` password placed on Kali by the operator (as if phished). `impacket-secretsdump -just-dc-user krbtgt / Administrator` | DC01 Security **4662** ×6 by `it.helpdesk` with properties `{1131f6aa-…}` DS-Replication-Get-Changes and `{1131f6ad-…}` **Get-Changes-All** (Directory Service Access audit is on; 4662 is not filtered by the agent) | ❌ **Gap** — no rule | **krbtgt and Administrator NT hashes obtained** (= whole domain compromised, golden ticket possible). A user account (not a DC machine account) asking for replication is the signature to detect |
| 9 | 2026-12-07 21:29–21:34 | Remote execution on DC01 + backdoor Domain Admin `svc_update` | T1047 → T1021.002 + T1569.002, T1136.002, T1098 | `impacket-wmiexec` (hung: DC01 firewall does not open WMI dynamic RPC to ATTACK) → `netexec smb --exec-method smbexec -x "net user svc_update ... /add /domain"` and `net group "Domain Admins" svc_update /add` | DC01: System **7045** ×3 (services with random names running `%COMSPEC% /Q /c echo ...`), Defender **1116/1117** `VirTool:Win32/SuspRemoteCmdCommand.I` (blocked), Security 5140 (C$ access) in the thousands | ⚠️ **61138 L5** "New Windows Service Created" arrived **late** (1 after 3 min, all 6 after ~6 min); ❌ **Defender 1116/1117 never reached Wazuh** (the Defender channel *is* collected → events were **dropped**); ~1,000 × 67017 (share accessed). Agent again **204 L12 flooded**; a leftover hung `wmiexec` kept the flood going. Final agent state after the run: `msg_count=187941`, `msg_sent=93012` → **~95,000 events dropped** | **Blocked by Defender**: `svc_update` was **not** created. Two defences worked (host firewall, Defender), but the SIEM **missed the most important events** because the agent buffer (500 EPS, queue 5000) overflowed. Ops fix needed: bigger buffer/EPS, keep high-value channels (Defender, System 7045) from being drowned |
| 10 | 2026-12-07 22:06 | Lateral movement KALI01 → WS01 with the Domain Admin | T1021.002 + T1569.002, T1047, T1053.005 | `netexec smb 10.10.10.21 -u it.helpdesk --exec-method {wmiexec,atexec,smbexec,mmcexec} -x "whoami /user & hostname"` | WS01: 4624/4672 (NTLM, it.helpdesk), System **7045** `CMUtwsloji` → Security **4688** `cmd.exe` ← **`services.exe`** with `echo ... ^> \WS01\C$\...`; `mmc.exe -Embedding` ← svchost (DCOM MMC20 activation) | ⚠️ **61138 L5** "New Windows Service Created" **5 s after** (buffer fix works) — but only L5; 92652 L6 NTLM remote logon ×9. False positive in the same window: **92207 L12** "Executable dropped in Users\Public" = Edge update creating `Microsoft Edge.lnk` | **smbexec worked** (command ran as SYSTEM; only output retrieval failed). wmiexec/mmcexec: DCOM dynamic ports blocked by WS01 firewall (but `mmc.exe -Embedding` still started). atexec: `SCHED_E_MALFORMEDXML` on Win11 26100. Defender did not react to a harmless `whoami` |

## Summary so far (steps 1–10)

| | Count | Rows |
|---|---|---|
| Techniques run | 10 | 1–10 |
| Alerted well (L10+ or clear L5–L7) | 3 | 1 (recon), 4 (spraying), 7 (guessing) |
| Partial / noisy / false positive | 3 | 5 (enumeration), 9 (remote exec on DC01), 10 (lateral to WS01: L5 only) |
| **Gaps** (log exists, no alert) | 4 | 2, 3 (AS-REP), 6 (Kerberoasting), 8 (DCSync) |

**Phase 5 backlog from this run:**
1. 4768 with `PreAuthType=0` → AS-REP roasting (T1558.004).
2. 4769 with `TicketEncryptionType=0x17` for a user service account → Kerberoasting (T1558.003).
3. 4662 with replication GUIDs `1131f6aa`/`1131f6ad` by a non-DC account → DCSync (T1003.006).
4. Correlation: many 4625 for different users from one IP, then 4624 from the same IP → spraying that succeeded.
5. Defender 1116/1117 and 7045 with `%COMSPEC%` / random service names must be high-severity and must not be lost.
6. **Agent buffer:** ✅ fixed 2026-12-08 — Windows agent capped at ~50 EPS whatever `events_per_second` says; `client_buffer disabled=yes` → ~280 EPS, no drops (`configs/wazuh/shared/windows/agent.conf`). Still alert on 203/204 as an incident (possible log-flood evasion).
7. Tune noise from our own admin activity (92151, 92201 from WinRM sessions) and the Suricata GoldenPac false positive on port 88.
8. Domain hardening findings for the report: `LockoutThreshold = 0`, password in Description, DA with guessable-pattern password policy, SPN account with weak password, account without pre-auth.
9. `cmd.exe` child of `services.exe` writing to `\host\C$\` (smbexec/PsExec pattern) → high severity; raise 61138 when the service binary is `%COMSPEC%` / random name.
10. Edge update false positive for 92207 (`Microsoft Edge.lnk` in `Users\Public\Desktop`).
11. EICAR over HTTP was not seen by Suricata (no generic ET Open signature): add a custom content rule or file extraction + hash lookup. Rule 62123 description shows an empty threat name (`threat Name` field has a space): child rule with `threat Name` + `path`.

## Phase 5 verification (2026-12-10)

The custom rules ([detections/](../detections/)) were deployed and the attack chain was re-run from KALI01 against DC01. Alerts observed on live attack traffic:

| Rule | Technique | Phase 4 | Phase 5 re-run | Evidence |
|---|---|---|---|---|
| 100500 | AS-REP roasting | gap | ✅ L12, 1 alert | 4768 `svc_backup`, `PreAuthType=0`, from 10.10.40.10 |
| 100501 | Kerberoasting | gap | ✅ L12, 1 alert | 4769 `svc_sql`, RC4, by `temp.contractor` |
| 100502 | DCSync | gap | ✅ L14, 6 alerts | 4662 replication by `it.helpdesk` (non-DC) |
| 100503 | Spraying that succeeded | gap (correlation) | ✅ L13 | 4624 `temp.contractor` from an IP that just failed many times |
| 100504 | Service command payload (smbexec) | L5 only | ✅ L13, 4 alerts | 7045 services with `%COMSPEC%` payloads |
| 100505 | cmd.exe ← services.exe | — | injection only → ✅ live 2026-12-12 | Defender blocked execution on DC01 in Phase 4; verified with a service whose binary is `%COMSPEC% /Q /c …` (the smbexec artifact) |
| 100506 | Member added to privileged group | — | injection only → ✅ live 2026-12-12 | Defender blocked the backdoor in Phase 4; verified with a disabled test account added to and removed from Domain Admins (first version was shadowed by stock 60159, fixed) |

Two findings carried over from Phase 4 are now also confirmed fixed under a real attack:
- **Defender 1116 reached the SIEM (62123 L12).** In Phase 4 these were among the ~95,000 dropped events; after the agent-buffer fix they arrive.
- **No agent flood.** No 203/204 "events may be lost" during the whole re-run.

Tuning note: 100503 fired 26 times, because every successful logon from the attacker IP within the 10-minute window matches (the later Kerberos/DCSync steps all authenticate from the same address). Worth collapsing to one alert per source IP per window in a later pass.

## Decoy account follow-up (2026-12-12)

Rows 2 and 5 had no default log. A decoy service account (`svc_sqlreport`: SPN, no pre-authentication, read-audit SACL, random 64-character password nobody holds) turns "an attacker picks a target" into events that are never legitimate. Scenarios 04 and 05 re-run from KALI01:

| Rule | Technique | Before | Result | Evidence |
|---|---|---|---|---|
| 100509 | AD enumeration / BloodHound (row 5) | partial (NTLM logon only) | ✅ L12, 17 alerts | 4662 on the decoy's objectGUID by `temp.contractor` |
| 100507 | AS-REP roasting of the decoy | — | ✅ L13 | 4768 `svc_sqlreport` from 10.10.40.10 |
| 100508 | Kerberoasting of the decoy | — | ✅ L13, 2 alerts | 4769 `ServiceName=svc_sqlreport` |
| 100510 | User enumeration via Kerberos (row 2) | gap | ✅ L12 (network) | The DC writes **no event** for unknown names or pre-auth-required users. Suricata sid 1000510 on FW01 (KRB-ERROR 6, 5 per client in 60 s) → Wazuh 100510; scenario 10 (12 names, 4 real) raised it in the same second (CHG-20261212-03) |

All 53 alerts at level ≥ 10 from this run were then sent to Shuffle through the Wazuh integration (SOAR01 was off during the attacks, see [soar/](../soar/)): **10 DFIR-IRIS cases**, one per incident.

## Endpoint tests and WinRM follow-up (2026-12-12)

| Test | Before | Result | Evidence |
|---|---|---|---|
| Atomic Red Team, 6 techniques on WS01 ([report](atomic-red-team-ws01.md)) | — | 5 alerted (4 at L12, 3 of them Defender blocks), scheduled task was a gap → **100524** L10 | Live re-run of T1053.005-2 |
| WinRM from KALI01 to DC01 (`11-winrm-from-attack.sh`) | host events only, no source address; 92151 fired for every admin session too | ✅ **100511** L12 (Suricata sid 1000511); admin sessions → 100521 L8 | DC01 host firewall drops WinRM from ATTACK; the attempt is still reported |
