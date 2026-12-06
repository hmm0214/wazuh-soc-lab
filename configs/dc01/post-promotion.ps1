# DC01 post-promotion tasks (run as SOCLAB\Administrator after the DC reboot).
$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory, DnsServer, GroupPolicy

Write-Output '== Time: PDC emulator syncs from public NTP (Kerberos needs < 5 min skew)'
w32tm /config /manualpeerlist:"0.pool.ntp.org 1.pool.ntp.org time.cloudflare.com" /syncfromflags:manual /reliable:yes /update | Out-String
Restart-Service w32time
w32tm /resync /force | Out-String
Start-Sleep 5
"time now: $(Get-Date)"

Write-Output '== DNS forwarders'
Set-DnsServerForwarder -IPAddress 1.1.1.1, 8.8.8.8
(Get-DnsServerForwarder).IPAddress | ForEach-Object { "forwarder $_" }
"resolve: " + ((Resolve-DnsName www.microsoft.com -Type A -ErrorAction SilentlyContinue | Select-Object -First 1).Name)

Write-Output '== Populate AD'
# ad-populate.ps1 is copied into the same run folder as this script
& .\ad-populate.ps1 -CredsFile C:\soclab-run\lab-credentials.csv 6>&1

Write-Output '== GPO skeleton for Phase 2'
$corp = "OU=Corp,$((Get-ADDomain).DistinguishedName)"
if (-not (Get-GPO -Name 'SOC - Audit Policy' -ErrorAction SilentlyContinue)) {
    New-GPO -Name 'SOC - Audit Policy' -Comment 'Advanced audit policy, PowerShell logging, Sysmon (Phase 2)' |
        New-GPLink -Target $corp | Out-Null
}
(Get-GPInheritance -Target $corp).GpoLinks | Select-Object DisplayName, Enabled | Format-Table | Out-String
