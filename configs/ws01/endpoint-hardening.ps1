# WS01 settings from the Phase 8 follow-ups (hunt H3, memory forensics). Run as local admin:
#   python scripts/labguest.py ws01 -f configs/ws01/endpoint-hardening.ps1     (DC01 down)
#   python scripts/labps.py ws01 -f configs/ws01/endpoint-hardening.ps1        (DC01 up)
# 1. Windows Update downloads but does not install or reboot by itself. WS01 rebooted twice
#    right after a resume and broke a collection in the middle of hunt H3. Updates are installed
#    in a planned maintenance window (scripts/wazuh-maintenance.py set ws01 ...).
# 2. The Wazuh agent may run commands from the centralized config (listening ports, rule 100535/100536).
$ErrorActionPreference = 'Stop'
$au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
New-Item -Path $au -Force | Out-Null
Set-ItemProperty $au -Name NoAutoUpdate -Value 0 -Type DWord
Set-ItemProperty $au -Name AUOptions -Value 3 -Type DWord                     # download, notify to install
Set-ItemProperty $au -Name NoAutoRebootWithLoggedOnUsers -Value 1 -Type DWord
Get-ItemProperty $au | Select-Object NoAutoUpdate, AUOptions, NoAutoRebootWithLoggedOnUsers | Format-List

$lio = 'C:\Program Files (x86)\ossec-agent\local_internal_options.conf'
if (-not (Select-String -Path $lio -Pattern '^logcollector\.remote_commands=1' -Quiet)) {
  Add-Content -Path $lio -Value "`r`n# centralized config may run commands (listening ports)`r`nlogcollector.remote_commands=1" -Encoding ASCII
  Restart-Service WazuhSvc
}
Select-String -Path $lio -Pattern 'remote_commands' | ForEach-Object { $_.Line }
(Get-Service WazuhSvc).Status
