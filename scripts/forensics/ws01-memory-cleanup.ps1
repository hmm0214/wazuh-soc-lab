# Remove what ws01-memory-scenario.ps1 left on WS01.
Get-CimInstance Win32_Process | Where-Object {
    $_.ExecutablePath -eq 'C:\ProgramData\svchost.exe' -or
    ($_.Name -eq 'powershell.exe' -and $_.CommandLine -match '-EncodedCommand')
} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; "stopped $($_.ProcessId) $($_.Name)" }
Start-Sleep 2
Remove-Item C:\ProgramData\svchost.exe, C:\ProgramData\recon.txt, C:\ProgramData\soclab-memfor.log -Force -ErrorAction SilentlyContinue
"left: " + ((Test-Path C:\ProgramData\svchost.exe) -or (Test-Path C:\ProgramData\recon.txt))
"port 4444 listening: " + [bool](Get-NetTCPConnection -LocalPort 4444 -State Listen -ErrorAction SilentlyContinue)
