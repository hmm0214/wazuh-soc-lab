# Configures VMnet10-13 for the SOC lab (Windows supports only VMnet0-19). Runs elevated.
$ErrorActionPreference = 'Continue'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $dir 'setup-vmnets.log'
$v   = 'C:\Program Files\VMware\VMware Workstation\vnetlib.exe'

function Run([string[]]$cmdArgs) {
    $out = & $v -- @cmdArgs 2>&1 | Out-String
    "[$LASTEXITCODE] vnetlib -- $($cmdArgs -join ' ')  $out".Trim() | Add-Content $log
}

"=== $(Get-Date)" | Set-Content $log

# The open Virtual Network Editor would overwrite our changes when closed
Get-Process vmnetcfg -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 1

Run @('export', (Join-Path $dir 'vmnet-backup-before.txt'))

foreach ($pair in @(@(10,10), @(11,20), @(12,30), @(13,40))) {
    $n = $pair[0]; $octet = $pair[1]
    $net = "vmnet$n"
    Run @('add', 'vnet', $net)
    Run @('set', 'vnet', $net, 'addr', "10.10.$octet.0")
    Run @('set', 'vnet', $net, 'mask', '255.255.255.0')
}

# Only the SOC network gets a host adapter, so Windows can reach OPNsense/Wazuh
Run @('add', 'adapter', 'vmnet12')
Run @('set', 'adapter', 'vmnet12', 'addr', '10.10.30.1')
Run @('set', 'adapter', 'vmnet12', 'mask', '255.255.255.0')
Run @('update', 'adapter', 'vmnet12')

Run @('export', (Join-Path $dir 'vmnet-after.txt'))
"=== done" | Add-Content $log
