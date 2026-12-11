# Atomic Red Team on WS01: six endpoint techniques, each run then cleaned up.
# Run from the laptop: python scripts/labps.py ws01 -f scripts/attack-scenarios/12-atomic-ws01.ps1
# Needs: Invoke-AtomicRedTeam + powershell-yaml modules (PSGallery) and the technique YAMLs in
# C:\AtomicRedTeam\atomics\<T>\<T>.yaml (only these techniques are downloaded, not the whole repo).
# Defender stays on: a blocked test is a result too.
Set-ExecutionPolicy -Scope Process Bypass -Force
Import-Module invoke-atomicredteam
$atomics = 'C:\AtomicRedTeam\atomics'
$tests = @(
    @('T1053.005', 2),   # schtasks /create, local scheduled task
    @('T1547.001', 1),   # HKCU Run key
    @('T1136.001', 8),   # local user added to Administrators
    @('T1003.001', 2),   # LSASS dump with comsvcs.dll MiniDump
    @('T1218.011', 2),   # rundll32 running VBScript through mshtml
    @('T1059.001', 7)    # PowerShell loads XML from the Internet and runs its command (IEX)
)
foreach ($t in $tests) {
    $id = '{0}-{1}' -f $t[0], $t[1]
    "== $id start $((Get-Date).ToUniversalTime().ToString('HH:mm:ss'))Z"
    try {
        Invoke-AtomicTest $t[0] -TestNumbers $t[1] -PathToAtomicsFolder $atomics -TimeoutSeconds 60 *>&1 |
            ForEach-Object { "   $_" } | Select-Object -Last 4
    } catch { "   error: $($_.Exception.Message)" }
    Start-Sleep -Seconds 5
    Invoke-AtomicTest $t[0] -TestNumbers $t[1] -PathToAtomicsFolder $atomics -Cleanup *>&1 | Out-Null
    "== $id done"
    Start-Sleep -Seconds 20
}
Get-Process calc*, CalculatorApp -ErrorAction SilentlyContinue | Stop-Process -Force
# leftovers check
"tasks:  " + ((schtasks /query /tn spawn 2>$null) -ne $null)
"runkey: " + ((Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue).'Atomic Red Team' -ne $null)
"user:   " + ((Get-LocalUser -Name 'T1136.001_Admin' -ErrorAction SilentlyContinue) -ne $null)
"dump:   " + (Test-Path "$env:TEMP\lsass-comsvcs.dmp")
