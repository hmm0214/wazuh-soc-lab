# GPO "SOC - Remote Management", linked to OU=Corp.
# Turns on WinRM (PowerShell remoting) on every Corp machine and allows it only
# from the SOC zone (10.10.30.0/24) and the local subnet. Run on DC01.
# This is how the SOC laptop/jump host manages and investigates endpoints.
$ErrorActionPreference = 'Stop'
Import-Module GroupPolicy
$name = 'SOC - Remote Management'
$ou   = "OU=Corp,$((Get-ADDomain).DistinguishedName)"
$gpo  = Get-GPO -Name $name -ErrorAction SilentlyContinue
if (-not $gpo) { $gpo = New-GPO -Name $name -Comment 'WinRM for SOC management, from 10.10.30.0/24 only' }

# WinRM service: start automatically, listener on all addresses
Set-GPRegistryValue -Name $name -Key 'HKLM\SYSTEM\CurrentControlSet\Services\WinRM' -ValueName Start -Type DWord -Value 2 | Out-Null
$svc = 'HKLM\Software\Policies\Microsoft\Windows\WinRM\Service'
Set-GPRegistryValue -Name $name -Key $svc -ValueName AllowAutoConfig -Type DWord -Value 1 | Out-Null
Set-GPRegistryValue -Name $name -Key $svc -ValueName IPv4Filter -Type String -Value '*' | Out-Null
Set-GPRegistryValue -Name $name -Key $svc -ValueName IPv6Filter -Type String -Value '*' | Out-Null

# Firewall: allow TCP 5985 in, only from SOC zone + local subnet
$rule = 'v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=5985|RA4=10.10.30.0/255.255.255.0|RA4=LocalSubnet|Name=SOC - WinRM from SOC zone|'
Set-GPRegistryValue -Name $name -Key 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules' -ValueName 'SOC-WinRM-In' -Type String -Value $rule | Out-Null

if ($name -notin (Get-GPInheritance -Target $ou).GpoLinks.DisplayName) {
    New-GPLink -Name $name -Target $ou -LinkEnabled Yes | Out-Null
}
Get-GPInheritance -Target $ou | Select-Object -ExpandProperty GpoLinks | Format-Table DisplayName, Enabled, Order
