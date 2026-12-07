# Install the Wazuh agent on this Windows host and enroll it with SIEM01.
# The caller defines before this script (scripts/deploy-wazuh-agent.py does it):
#   $WazuhGroups   e.g. 'windows,windows-dc'
#   $WazuhRegPass  enrollment password (WAZUH_AGENT_REG_PASSWORD in .env, never committed)
# Re-running on a host that already has the agent only restarts it.
$ErrorActionPreference = 'Stop'
$Manager = '10.10.30.10'
$Version = '4.14.8-1'          # must not be newer than the manager (4.14.8)

if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
    New-Item -ItemType Directory -Force C:\soclab | Out-Null
    $msi = "C:\soclab\wazuh-agent-$Version.msi"
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version.msi" -OutFile $msi
    $sig = Get-AuthenticodeSignature $msi
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Wazuh') { throw "bad MSI signature: $($sig.Status) $($sig.SignerCertificate.Subject)" }
    $msiArgs = @('/i', $msi, '/qn', '/l*v', 'C:\soclab\wazuh-agent-install.log',
              "WAZUH_MANAGER=$Manager", "WAZUH_REGISTRATION_SERVER=$Manager",
              "WAZUH_REGISTRATION_PASSWORD=$WazuhRegPass", "WAZUH_AGENT_GROUP=$WazuhGroups",
              "WAZUH_AGENT_NAME=$env:COMPUTERNAME")
    $p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "msiexec exit code $($p.ExitCode), see C:\soclab\wazuh-agent-install.log" }
    Remove-Item C:\soclab\wazuh-agent-install.log -ErrorAction SilentlyContinue   # the log holds the password
}
Restart-Service WazuhSvc
Start-Sleep 15
$log = 'C:\Program Files (x86)\ossec-agent\ossec.log'
"$env:COMPUTERNAME agent: $((Get-Service WazuhSvc).Status)"
Select-String -Path $log -Pattern 'Connected to the server|Valid key received|ERROR' | Select-Object -Last 3 | ForEach-Object Line
