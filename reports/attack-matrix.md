# Attack matrix — Phase 4 (attack → log → alert)

Each row is one technique run for real in the lab. Columns: what was run, which logs it left, and whether Wazuh raised an alert. **Gap** = the log exists but no rule fires → work for Phase 5.

Attacker: KALI01 `10.10.40.10` (ATTACK zone, "assume breach": ATTACK → CORP is open on purpose). Target domain `soclab.internal`, DC01 `10.10.10.10`. Scripts: [`scripts/attack-scenarios/`](../scripts/attack-scenarios/).

| # | Date (UTC) | Technique | ATT&CK | Command (short) | Logs produced | Wazuh alert? | Result / notes |
|---|---|---|---|---|---|---|---|
| 1 | 2026-12-07 21:09 | Network service discovery of CORP | T1046 | `nmap -sn 10.10.10.0/24`; `nmap -sS -sV -p <AD ports> 10.10.10.10`; `--script smb2-security-mode,smb-os-discovery` | Suricata (EVE), OPNsense filterlog, DC01 Security 4625/4776 (anonymous SMB tries) | ✅ network: `ET SCAN ... Nmap`, `GPL DNS named version attempt` (100301 L7), 87702 L10 (many blocks from one source). ✅ DC01: 60122 ×3 (L5) | Found DC01 with DNS, Kerberos, LDAP, SMB (signing required), RDP. WinRM 5985 filtered (GPO: SOC only). **Noise:** our own WinRM admin sessions trigger 92151 L12 and 92201 L9 on DC01 — must be tuned in Phase 5 |
| 2 | 2026-12-07 21:10 | User validation via Kerberos | T1589.002 | `impacket-GetNPUsers -usersfile users.txt -no-pass` (59 OSINT names) | DC01: 4768 only for the roastable account (pre-auth failures not logged as 4771) | ❌ **Gap** | KDC answers differ for unknown users (`C_PRINCIPAL_UNKNOWN`) vs real users (`PREAUTH_REQUIRED`) → attacker learns which names exist with no credentials |
| 3 | 2026-12-07 21:10 | AS-REP roasting `svc_backup` | T1558.004 | same command, `-format hashcat` → hash; offline: hashcat (no OpenCL in VM) → **john** `--format=krb5asrep` rockyou, then `--rules=best64` 5 min | DC01 Security **4768** `TargetUserName=svc_backup`, **`PreAuthType=0`**, `TicketEncryptionType=0x17` (RC4), `IpAddress=10.10.40.10` | ❌ **Gap** — the 4768 is in the log, no rule fires | Hash obtained, **not cracked** (password not in rockyou or rockyou+best64). Misconfiguration is still a finding: the hash can be cracked later with more time/GPU |
