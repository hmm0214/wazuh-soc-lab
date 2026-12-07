# GPO "SOC - Audit Policy": what Windows writes to the Security / PowerShell logs.
# Linked to OU=Corp AND OU=Domain Controllers (DC01 is not in Corp). Run on DC01.
# Idempotent: safe to run again after editing the lists below.
#
#  1. Advanced Audit Policy (audit.csv in SYSVOL)      -> 4624/4625/4768/4769/4688/4720/4728...
#  2. "Force subcategory settings" (ignore legacy audit categories)
#  3. Process creation events include the command line (4688)
#  4. PowerShell Script Block Logging (4104) + Module Logging (4103)
#  5. Bigger Security log (512 MB) so events are not overwritten before Wazuh reads them
$ErrorActionPreference = 'Stop'
Import-Module GroupPolicy, ActiveDirectory
$name = 'SOC - Audit Policy'
$dom  = Get-ADDomain
$gpo  = Get-GPO -Name $name -ErrorAction SilentlyContinue
if (-not $gpo) { $gpo = New-GPO -Name $name }

# --- 2-5: registry-based settings (Set-GPRegistryValue bumps the GPO version itself)
$reg = @(
  @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'SCENoApplyLegacyAuditPolicy', 'DWord', 1),
  @('HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit', 'ProcessCreationIncludeCmdLine_Enabled', 'DWord', 1),
  @('HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'EnableScriptBlockLogging', 'DWord', 1),
  @('HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging', 'EnableModuleLogging', 'DWord', 1),
  @('HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames', '*', 'String', '*'),
  @('HKLM\Software\Policies\Microsoft\Windows\EventLog\Security', 'MaxSize', 'DWord', 524288)
)
foreach ($r in $reg) {
  Set-GPRegistryValue -Name $name -Key $r[0] -ValueName $r[1] -Type $r[2] -Value $r[3] | Out-Null
}

# --- 1: Advanced Audit Policy. 1 = Success, 2 = Failure, 3 = both.
$audit = [ordered]@{
  'Credential Validation'              = 3   # 4776 NTLM auth (password spraying)
  'Kerberos Authentication Service'    = 3   # 4768 TGT, 4771 pre-auth failed (AS-REP roasting)
  'Kerberos Service Ticket Operations' = 3   # 4769 TGS (Kerberoasting)
  'User Account Management'            = 3   # 4720 create, 4722-4726, 4738
  'Security Group Management'          = 1   # 4728/4732/4756 member added to group
  'Computer Account Management'        = 1   # 4741/4742
  'Process Creation'                   = 1   # 4688 (+ command line)
  'Directory Service Access'           = 3   # 4662 (DCSync needs this)
  'Directory Service Changes'          = 1   # 5136 object modified
  'Logon'                              = 3   # 4624/4625
  'Logoff'                             = 1   # 4634/4647
  'Account Lockout'                    = 2   # 4625 status 0xC0000234
  'Special Logon'                      = 1   # 4672 admin logon
  'Other Logon/Logoff Events'          = 3   # 4778/4779 RDP reconnect, 4800 lock
  'File Share'                         = 3   # 5140 share accessed (lateral movement)
  'Other Object Access Events'         = 3   # 4698-4702 scheduled tasks
  'Audit Policy Change'                = 3   # 4719 audit policy changed (defense evasion)
  'Authentication Policy Change'       = 1   # 4706/4713/4716
  'Security State Change'              = 1   # 4608/4616 time change
  'Security System Extension'          = 3   # 4697 service installed
  'System Integrity'                   = 3   # 4612/4615/4618
}
$label = @{ 1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure' }

# subcategory name -> GUID, straight from this machine
$guid = @{}
auditpol /list /subcategory:* /v | ForEach-Object {
  if ($_ -match '^\s+(.+?)\s+(\{[0-9A-Fa-f-]{36}\})\s*$') { $guid[$Matches[1].Trim()] = $Matches[2] }
}
$lines = @('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value')
foreach ($k in $audit.Keys) {
  if (-not $guid.ContainsKey($k)) { throw "auditpol has no subcategory '$k'" }
  $lines += ",System,Audit $k,$($guid[$k]),$($label[$audit[$k]]),,$($audit[$k])"
}
$gpoPath = "\\$($dom.DNSRoot)\SYSVOL\$($dom.DNSRoot)\Policies\{$($gpo.Id)}"
$auditDir = "$gpoPath\Machine\Microsoft\Windows NT\Audit"
New-Item -ItemType Directory -Force $auditDir | Out-Null
$csv = ($lines -join "`r`n") + "`r`n"
$old = if (Test-Path "$auditDir\audit.csv") { Get-Content "$auditDir\audit.csv" -Raw } else { '' }

if ($old -ne $csv) {
  [IO.File]::WriteAllText("$auditDir\audit.csv", $csv, [Text.Encoding]::Unicode)
  # register the Audit Policy client-side extension, keep the list sorted
  $de  = Get-ADObject -Identity $gpo.Path -Properties gPCMachineExtensionNames, versionNumber
  $cse = '[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]'
  $ext = [regex]::Matches([string]$de.gPCMachineExtensionNames, '\[[^\]]+\]') | ForEach-Object Value
  if ($ext -notcontains $cse) { $ext = @($ext) + $cse }
  $ext = ($ext | Sort-Object) -join ''
  # bump the computer version (low 16 bits) in AD and GPT.INI so clients re-apply
  $ver = [int]$de.versionNumber + 1
  Set-ADObject -Identity $gpo.Path -Replace @{ gPCMachineExtensionNames = $ext; versionNumber = $ver }
  $ini = "$gpoPath\GPT.INI"
  (Get-Content $ini) -replace '^Version=\d+', "Version=$ver" | Set-Content $ini -Encoding ASCII
  "audit.csv written ($($audit.Count) subcategories), version $ver"
} else { 'audit.csv unchanged' }

# --- links: Corp (servers + workstations) and Domain Controllers, highest precedence
foreach ($ou in "OU=Corp,$($dom.DistinguishedName)", $dom.DomainControllersContainer) {
  if ($name -notin (Get-GPInheritance -Target $ou).GpoLinks.DisplayName) {
    New-GPLink -Name $name -Target $ou -LinkEnabled Yes | Out-Null
  }
  Set-GPLink -Name $name -Target $ou -Order 1 | Out-Null
  "$ou : " + (((Get-GPInheritance -Target $ou).GpoLinks | Sort-Object Order | ForEach-Object DisplayName) -join ' > ')
}
