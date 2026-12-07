# Install or update Sysmon on this Windows host with the lab config.
# Expects the config at C:\soclab\sysmonconfig.xml (copied there by labps.py --put).
# Downloads Sysmon from Sysinternals (the host needs Internet through FW01).
# Re-running it only reloads the config.
$ErrorActionPreference = 'Stop'
$cfg = 'C:\soclab\sysmonconfig.xml'
if (-not (Test-Path $cfg)) { throw "missing $cfg" }

$svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
if ($svc) {
    cmd /c "`"$env:windir\Sysmon64.exe`" -c $cfg > C:\soclab\sysmon.log 2>&1"
} else {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $zip = 'C:\soclab\Sysmon.zip'
    Invoke-WebRequest -UseBasicParsing -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip
    Expand-Archive $zip -DestinationPath C:\soclab\sysmon -Force
    $sig = Get-AuthenticodeSignature C:\soclab\sysmon\Sysmon64.exe
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft') { throw "bad signature: $($sig.Status)" }
    # Sysmon prints its banner on stderr: run it through cmd so PowerShell does not treat that as an error
    cmd /c "C:\soclab\sysmon\Sysmon64.exe -accepteula -i $cfg > C:\soclab\sysmon.log 2>&1"
}

if ($LASTEXITCODE -ne 0) { Get-Content C:\soclab\sysmon.log -Encoding Unicode; throw "Sysmon exit code $LASTEXITCODE" }

# 256 MB event log so Wazuh never misses events between reads
wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:268435456
$v = (Get-Item "$env:windir\Sysmon64.exe").VersionInfo.FileVersion
"$env:COMPUTERNAME Sysmon $v, service: $((Get-Service Sysmon64).Status), events: $((Get-WinEvent -ListLog Microsoft-Windows-Sysmon/Operational).RecordCount)"
