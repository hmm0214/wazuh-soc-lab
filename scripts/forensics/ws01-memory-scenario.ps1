# Benign intrusion simulation on WS01 for the memory forensics exercise (Phase 8).
# No payload, no outbound traffic, nothing persists across a reboot. Everything stops by itself
# after 2 hours; scripts/forensics/ws01-memory-cleanup.ps1 removes it earlier.
#
# Artefacts left in memory, as an intruder's would be:
#   1. "implant": hidden PowerShell started with -EncodedCommand, listening on TCP 4444,
#      holding a marker string (SOCLAB-MEMFOR-20261215-IMPLANT) in its heap
#   2. masquerading process: a copy of PING.EXE named svchost.exe in C:\ProgramData, started by
#      the implant (wrong path, wrong parent for svchost)
#   3. discovery commands (whoami /all, net user, ipconfig /all) written to C:\ProgramData\recon.txt
$ErrorActionPreference = 'Stop'
$marker = 'SOCLAB-MEMFOR-20261215'
$log = 'C:\ProgramData\soclab-memfor.log'
"start $(Get-Date -Format o)" | Out-File $log

Copy-Item C:\Windows\System32\PING.EXE C:\ProgramData\svchost.exe -Force

$implant = @"
`$m = '$marker-IMPLANT'
`$l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, 4444)
`$l.Start()
Start-Process -WindowStyle Hidden C:\ProgramData\svchost.exe -ArgumentList '-n 7200 127.0.0.1'
cmd.exe /c "whoami /all & net user & ipconfig /all" | Out-File C:\ProgramData\recon.txt
Start-Sleep -Seconds 7200
`$l.Stop()
"@
$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($implant))
$p = Start-Process powershell.exe -WindowStyle Hidden -PassThru `
    -ArgumentList "-NoProfile -WindowStyle Hidden -EncodedCommand $b64"
"implant pid $($p.Id) $(Get-Date -Format o)" | Out-File $log -Append
