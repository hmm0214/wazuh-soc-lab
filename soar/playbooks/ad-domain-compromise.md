# Playbook — Active Directory domain compromise (credential chain → DCSync)

**Trigger:** any one of the high-severity Phase 5 AD rules, and especially **100502**
(DCSync — directory replication from a non-DC account, level 14). The chain usually
shows several of: **100500** AS-REP roasting, **100501** Kerberoasting, **100503**
password spraying that succeeded, **100507/100508/100509** decoy account activity,
**100504** service execution on the DC, **100511** WinRM from outside the SOC zone.

**MITRE:** T1558.004, T1558.003, T1110.003, T1003.006 (DCSync), T1021.002, T1078.002.

**Reference incident:** [IR-20261215-01](../../reports/incidents/IR-20261215-01.md).

## Severity

Treat **100502 (DCSync) as Critical**. A successful DCSync means the `krbtgt` and account
hashes may be in the attacker's hands; the domain cannot be trusted until `krbtgt` is reset.

## Automated steps (Shuffle workflow)

1. Receive the alert; extract `rule.id`, `agent.name`, actor (`subjectUserName` /
   `targetUserName`), source IP (`ipAddress` / `srcip`), `timestamp`.
2. Enrich an external source IP with AbuseIPDB; a file hash with VirusTotal. A lab-internal
   source (10.10.0.0/16) is noted, not WAN-blocked.
3. Create / update one DFIR-IRIS case per (rule, host, actor/source) while open; fold repeats in.
4. Page the on-call for any case at priority High.

## Analyst (human) steps

1. **Confirm the chain.** Pull every `soclab`-group alert for the window and build the
   timeline (`scripts/wazuh-alerts.py --since <N> --min-level 10`). Identify the source host,
   the accounts used, and whether DCSync (100502) fired.
2. **Scope the credential exposure.**
   - DCSync → assume `krbtgt`, `Administrator` and any replicated account hashes are exposed.
   - Spraying/roasting → the specific accounts that succeeded or whose tickets were captured.
   - Check Domain Admins membership and recently created accounts (a backdoor attempt):
     `netexec ldap <DC> -u <admin> -p <pw> --query "(cn=Domain Admins)" member`, or Velociraptor
     `Windows.AD.Users` on the DC.
3. **Host triage on the DC (Velociraptor).** Collect `Windows.System.Services` (transient
   smbexec services have random 10-char names), `Windows.EventLogs.*` for 4662/4720/4728/7045,
   and `Windows.Sysmon.*`. Confirm whether command execution succeeded or was blocked by Defender
   (rule 100525).

## Containment

1. **Block the source** at FW01: add a `block` rule on the attacker's interface for its IP,
   ahead of any allow rule, then apply. Example (OPNsense MVC API):
   `firewall/filter/add_rule` with `action=block, interface=<opt>, source_net=<ip>` then
   `firewall/filter/apply`. Back up the config first (`opnsense-config.py download`).
2. **Disable** the compromised interactive accounts if abuse is confirmed.

## Eradication (order matters)

1. Reset the passwords of every exposed account (`it.helpdesk`, and any sprayed/roasted
   account such as `temp.contractor`, `svc_sql`). For service accounts, coordinate the change
   with the service owner.
2. **Reset `krbtgt` twice.** Reset once, wait for replication (a single DC: wait at least 10 h,
   the maximum ticket lifetime, so existing tickets expire rather than breaking abruptly — or
   accept a brief Kerberos interruption in a lab), then reset again. Use a reviewed tool such as
   the Microsoft `Reset-KrbtgtKeyInteractive.ps1`. One reset is not enough: the account keeps the
   previous key, so a golden ticket forged from the dumped hash still works until the second reset.
3. Remove any backdoor account or group membership the attacker added.

## Recovery

1. Restore the DC from a known-good snapshot if host integrity is in doubt (lab:
   CHG-20261215-03 snapshot).
2. Clear maintenance and confirm the agent is reporting; watch for repeat activity from the
   same source or accounts.
3. Close the IRIS cases with the incident reference and the root cause.

## Lab notes

- In the reference incident the backdoor (`smbexec` → `net user /add`) was blocked by Defender
  on the DC, and lateral movement to WS01 was blocked by the firewall (SMB filtered from the
  ATTACK zone) — defence in depth stopped post-exploitation even though the domain was
  compromised by DCSync.
- The planted weak accounts are intentional and kept for future exercises; the `krbtgt`
  double-reset and account resets above are the real-world actions and are not run against the
  live lab domain each exercise.
