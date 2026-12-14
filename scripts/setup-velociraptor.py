"""Velociraptor (DFIR / endpoint hunting): server on SOAR01, clients on DC01, WS01, WEB01.

usage: python setup-velociraptor.py server            install or update the server on SOAR01
       python setup-velociraptor.py client HOST       install the client (dc01 | ws01 | web01)
       python setup-velociraptor.py client ws01 --guest   same, through VMware Tools (DC01 not running)
       python setup-velociraptor.py resume-hook HOST [--guest]   restart the client after a VM resume
       python setup-velociraptor.py status            service state and enrolled clients
       python setup-velociraptor.py query "VQL" | -f FILE.vql   run VQL on the server (API identity), JSONL out

Server: frontend 10.10.30.20:8000 (clients), GUI https://10.10.30.20:8889 (SOC zone only),
API 127.0.0.1:8001. Data in /var/lib/velociraptor, systemd unit configs/soar01/velociraptor/.
Release files are fetched on the target and checked against the SHA256 pinned below.
The GUI admin password goes to .env (VELOCIRAPTOR_ADMIN_USER/PASSWORD). The client config
(CA + enrollment nonce) is kept outside the repo in ~/soclab-backups/velociraptor/.
"""
import json
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, run  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UNIT = os.path.join(REPO, "configs", "soar01", "velociraptor", "velociraptor.service")
RESUME = os.path.join(REPO, "configs", "velociraptor-resume")
CLIENT_CFG = os.path.expanduser("~/soclab-backups/velociraptor/client.config.yaml")
VER = "v0.77.4"
URL = f"https://github.com/Velocidex/velociraptor/releases/download/{VER}/velociraptor-{VER}"
SHA = {"linux": "890c1b8458276909cfbbfb2edad2e0b9c31672b95532e41516c39d2537925157",
       "windows": "e90820fc0a129bb76e9990560d8620d4a3b7759a902e473c9887e8bcbe128512"}
SERVER = "10.10.30.20"
MERGE = {
    "Client": {"server_urls": [f"https://{SERVER}:8000/"], "use_self_signed_ssl": True},
    "Frontend": {"hostname": SERVER, "bind_address": "0.0.0.0", "bind_port": 8000},
    "GUI": {"bind_address": "0.0.0.0", "bind_port": 8889,
            "public_url": f"https://{SERVER}:8889/app/index.html"},
    "API": {"bind_address": "127.0.0.1", "bind_port": 8001},
    "Datastore": {"implementation": "FileBaseDataStore", "location": "/var/lib/velociraptor",
                  "filestore_directory": "/var/lib/velociraptor"},
    "Logging": {"output_directory": "/var/log/velociraptor", "separate_logs_per_component": True},
}

FETCH_LINUX = f"""
set -e
cd /tmp
curl -fsSL -o vr.gz {URL}-linux-amd64.gz
echo '{SHA["linux"]}  vr.gz' | sha256sum -c -
gunzip -f vr.gz
install -m 755 vr /usr/local/bin/velociraptor
rm -f vr
/usr/local/bin/velociraptor version | grep -m1 version
"""


def env_set(key: str, value: str) -> None:
    path = os.path.join(REPO, ".env")
    lines = open(path, encoding="utf-8").read().splitlines()
    lines = [ln for ln in lines if not ln.startswith(key + "=")] + [f"{key}={value}"]
    open(path, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")


def env_get(key: str) -> str | None:
    for ln in open(os.path.join(REPO, ".env"), encoding="utf-8"):
        if ln.startswith(key + "="):
            return ln.strip().split("=", 1)[1]
    return None


def server() -> int:
    c, pw = connect("soar01")
    sftp = c.open_sftp()
    with sftp.open("/tmp/velociraptor.service", "wb") as f:
        f.write(open(UNIT, "rb").read().replace(b"\r\n", b"\n"))
    password = env_get("VELOCIRAPTOR_ADMIN_PASSWORD") or secrets.token_urlsafe(18)
    merge = json.dumps(MERGE)
    script = FETCH_LINUX + f"""
id velociraptor >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -d /var/lib/velociraptor velociraptor
install -d -o velociraptor -g velociraptor -m 750 /var/lib/velociraptor /var/log/velociraptor
install -d -m 750 -g velociraptor /etc/velociraptor
if [ ! -s /etc/velociraptor/server.config.yaml ]; then
  /usr/local/bin/velociraptor config generate --merge '{merge}' > /etc/velociraptor/server.config.yaml
  echo "server config generated"
fi
chown root:velociraptor /etc/velociraptor/server.config.yaml
chmod 640 /etc/velociraptor/server.config.yaml
install -m 644 /tmp/velociraptor.service /etc/systemd/system/ && rm -f /tmp/velociraptor.service
cd /var/lib/velociraptor
sudo -u velociraptor /usr/local/bin/velociraptor --config /etc/velociraptor/server.config.yaml \\
  user add admin "$(cat)" --role administrator >/dev/null && echo "admin user set"
# API identity for scripted hunts on SOAR01 (velociraptor --api_config ... query). It needs the
# "api" role as well as "administrator", or every query is refused with "requires ANY_QUERY".
if [ ! -s /etc/velociraptor/api.config.yaml ]; then
  sudo -u velociraptor /usr/local/bin/velociraptor --config /etc/velociraptor/server.config.yaml \\
    config api_client --name soclab-api --role administrator,api /tmp/api.yaml >/dev/null
  install -m 640 -o root -g velociraptor /tmp/api.yaml /etc/velociraptor/api.config.yaml
  rm -f /tmp/api.yaml
fi
/usr/local/bin/velociraptor --config /etc/velociraptor/server.config.yaml config client \\
  > /etc/velociraptor/client.config.yaml
chmod 640 /etc/velociraptor/client.config.yaml
systemctl daemon-reload
systemctl enable velociraptor >/dev/null 2>&1
systemctl restart velociraptor
for i in $(seq 30); do [ "$(ss -ltn | grep -cE ':(8000|8001|8889) ')" = 3 ] && break; sleep 2; done
systemctl is-active velociraptor
ss -ltn | grep -E ':(8000|8001|8889) '
"""
    # The admin password is read by "$(cat)" from stdin, never placed in the script text.
    rc = run(c, pw, "sudo bash -c " + shquote(script), password.encode() + b"\n")
    if rc:
        return rc
    env_set("VELOCIRAPTOR_ADMIN_USER", "admin")
    env_set("VELOCIRAPTOR_ADMIN_PASSWORD", password)
    os.makedirs(os.path.dirname(CLIENT_CFG), exist_ok=True)
    i, o, _ = c.exec_command("sudo -k -S -p '' cat /etc/velociraptor/client.config.yaml")
    i.write(pw + "\n")
    i.flush()
    data = o.read()
    if b"server_urls" not in data:
        print("could not read client config")
        return 1
    open(CLIENT_CFG, "wb").write(data)
    print("client config saved outside the repo:", CLIENT_CFG)
    return 0


def shquote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def client_linux(host: str) -> int:
    c, pw = connect(host)
    sftp = c.open_sftp()
    sftp.put(CLIENT_CFG, "/tmp/vr-client.yaml")
    sftp.close()
    script = FETCH_LINUX + """
install -d -m 700 /etc/velociraptor
install -m 600 /tmp/vr-client.yaml /etc/velociraptor/client.config.yaml && rm -f /tmp/vr-client.yaml
cat > /etc/systemd/system/velociraptor-client.service <<'UNIT'
[Unit]
Description=Velociraptor client
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/velociraptor --config /etc/velociraptor/client.config.yaml client -v
Restart=always
RestartSec=30
MemoryMax=256M

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now velociraptor-client >/dev/null 2>&1
systemctl restart velociraptor-client
sleep 5
systemctl is-active velociraptor-client
"""
    return run(c, pw, "sudo bash -s", script.encode())


WIN_PS = """
$ErrorActionPreference = 'Stop'
$dir = 'C:\\Program Files\\Velociraptor'
New-Item -ItemType Directory -Force $dir | Out-Null
$gz = 'C:\\Windows\\Temp\\vr.exe.gz'
if (-not (Test-Path $gz)) {{
  [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
  Invoke-WebRequest -UseBasicParsing -Uri '{url}-windows-amd64.exe.gz' -OutFile $gz
}}
$h = (Get-FileHash $gz -Algorithm SHA256).Hash.ToLower()
if ($h -ne '{sha}') {{ throw "SHA256 mismatch: $h" }}
$in = [IO.File]::OpenRead($gz)
$z = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)
$exe = Join-Path $dir 'velociraptor.exe'
if (Get-Service Velociraptor -ErrorAction SilentlyContinue) {{ Stop-Service Velociraptor }}
$out = [IO.File]::Create($exe); $z.CopyTo($out); $out.Close(); $z.Close(); $in.Close()
Remove-Item $gz
Move-Item -Force 'C:\\Windows\\Temp\\vr-client.yaml' (Join-Path $dir 'client.config.yaml')
icacls (Join-Path $dir 'client.config.yaml') /inheritance:r /grant:r 'SYSTEM:F' 'Administrators:F' | Out-Null
& $exe --config (Join-Path $dir 'client.config.yaml') service install 2>&1 | Select-Object -Last 2
Start-Sleep 5
Get-Service Velociraptor | Select-Object Name, Status, StartType | Format-Table -AutoSize
"""
VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"
VMX = {"ws01": os.path.expanduser(r"~\Documents\Virtual Machines\WS01\WS01.vmx")}


def client_windows(host: str, guest: bool = False) -> int:
    ps = WIN_PS.format(url=URL, sha=SHA["windows"])
    if guest:
        return client_windows_guest(host, ps)
    from labps import client as winrm
    w = winrm(host)
    w.copy(CLIENT_CFG, r"C:\Windows\Temp\vr-client.yaml")
    out, streams, had_errors = w.execute_ps(ps)
    print(out)
    for e in streams.error:
        print("ERR", e)
    return 1 if had_errors else 0


def client_windows_guest(host: str, ps: str) -> int:
    """Install through VMware Tools guest operations with the WS01 local admin.
    For when DC01 is suspended: WinRM with a domain account needs the DC, and WinRM with a
    local account is refused (UAC remote restrictions)."""
    import hashlib
    import tempfile
    import urllib.request
    # The guest may have no DNS while DC01 is down: fetch the release here, the script checks the hash
    gz = os.path.join(tempfile.mkdtemp(), "vr.exe.gz")
    urllib.request.urlretrieve(URL + "-windows-amd64.exe.gz", gz)
    if hashlib.sha256(open(gz, "rb").read()).hexdigest() != SHA["windows"]:
        print("SHA256 mismatch on the downloaded release")
        return 1
    return run_guest_ps(host, ps, [(gz, r"C:\Windows\Temp\vr.exe.gz"),
                                   (CLIENT_CFG, r"C:\Windows\Temp\vr-client.yaml")], "Running")


def run_guest_ps(host: str, ps: str, files: list, ok_marker: str) -> int:
    """Copy files, run a PowerShell script through VMware Tools guest operations (WS01 local
    admin), print the tail of its output. Success when ok_marker appears in the output."""
    import subprocess
    import tempfile
    auth = ["-T", "ws", "-gu", env_get("WS01_LOCAL_ADMIN_USER"), "-gp", env_get("WS01_LOCAL_ADMIN_PASSWORD")]
    vmx = VMX[host]
    tmp = tempfile.mkdtemp()
    script = os.path.join(tmp, "soclab-guest.ps1")
    open(script, "w", encoding="utf-8-sig").write(ps)
    steps = [["copyFileFromHostToGuest", vmx, src, dst] for src, dst in files]
    steps += [["copyFileFromHostToGuest", vmx, script, r"C:\Windows\Temp\soclab-guest.ps1"],
              ["runProgramInGuest", vmx, r"C:\Windows\System32\cmd.exe",
               r"/c C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass"
               r" -File C:\Windows\Temp\soclab-guest.ps1 > C:\Windows\Temp\soclab-guest.log 2>&1"],
              ["copyFileFromGuestToHost", vmx, r"C:\Windows\Temp\soclab-guest.log", os.path.join(tmp, "log.txt")],
              ["deleteFileInGuest", vmx, r"C:\Windows\Temp\soclab-guest.ps1"],
              ["deleteFileInGuest", vmx, r"C:\Windows\Temp\soclab-guest.log"]]
    for step in steps:
        r = subprocess.run([VMRUN, *auth, *step], capture_output=True, text=True, timeout=900)
        if r.returncode:
            print(step[0], "failed:", (r.stdout + r.stderr).strip())
            if step[0] != "runProgramInGuest":
                return 1
    log = open(os.path.join(tmp, "log.txt"), encoding="utf-8", errors="replace").read()
    print("\n".join(log.splitlines()[-12:]))
    return 0 if ok_marker in log else 1


# After a VM suspend/resume the client keeps its old TCP connection to SOAR01:8000, FW01 has
# expired the state and drops it (100311): the client stalls until restarted (hunt H3).
# VMware Tools runs a resume script; these hooks restart the client from it.
WIN_RESUME_PS = r"""
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force 'C:\ProgramData\soclab' | Out-Null
Move-Item -Force 'C:\Windows\Temp\soclab-resume.cmd' 'C:\ProgramData\soclab\soclab-resume.cmd'
$conf = 'C:\ProgramData\VMware\VMware Tools\tools.conf'
$line = 'resume-script=C:\ProgramData\soclab\soclab-resume.cmd'
$text = if (Test-Path $conf) { [IO.File]::ReadAllText($conf) } else { '' }
if ($text -match '(?m)^\s*resume-script\s*=.*$') { $text = [regex]::Replace($text, '(?m)^\s*resume-script\s*=.*$', $line) }
elseif ($text -match '(?m)^\[powerops\]') { $text = [regex]::Replace($text, '(?m)^\[powerops\]\s*$', "[powerops]`r`n$line") }
else { $text = $text.TrimEnd() + "`r`n`r`n[powerops]`r`n$line`r`n" }
[IO.File]::WriteAllText($conf, $text)
Select-String -Path $conf -Pattern 'powerops|resume-script' | ForEach-Object { $_.Line }
Test-Path 'C:\ProgramData\soclab\soclab-resume.cmd'
"""


def resume_hook(host: str, guest: bool = False) -> int:
    if host == "web01":
        c, pw = connect(host)
        sftp = c.open_sftp()
        data = open(os.path.join(RESUME, "50-velociraptor-client"), "rb").read().replace(b"\r\n", b"\n")
        with sftp.open("/tmp/50-velociraptor-client", "wb") as f:
            f.write(data)
        sftp.close()
        return run(c, pw, "sudo bash -c 'install -D -m 755 /tmp/50-velociraptor-client "
                          "/etc/vmware-tools/scripts/resume-vm-default.d/50-velociraptor-client && "
                          "rm -f /tmp/50-velociraptor-client && ls -l /etc/vmware-tools/scripts/resume-vm-default.d/'")
    cmd_file = os.path.join(RESUME, "soclab-resume.cmd")
    if guest:
        return run_guest_ps(host, WIN_RESUME_PS, [(cmd_file, r"C:\Windows\Temp\soclab-resume.cmd")], "True")
    from labps import client as winrm
    w = winrm(host)
    w.copy(cmd_file, r"C:\Windows\Temp\soclab-resume.cmd")
    out, streams, had_errors = w.execute_ps(WIN_RESUME_PS)
    print(out)
    for e in streams.error:
        print("ERR", e)
    return 1 if had_errors else 0


def status() -> int:
    """Server service state over SSH, then enrolled clients from the GUI API."""
    import time
    import requests
    import urllib3
    urllib3.disable_warnings()
    c, pw = connect("soar01")
    rc = run(c, pw, "systemctl is-active velociraptor")
    r = requests.get(f"https://{SERVER}:8889/api/v1/SearchClients?query=all&limit=100", verify=False,
                     auth=(env_get("VELOCIRAPTOR_ADMIN_USER"), env_get("VELOCIRAPTOR_ADMIN_PASSWORD")))
    r.raise_for_status()
    now = time.time()
    for cl in sorted(r.json().get("items", []), key=lambda x: x["os_info"].get("hostname", "")):
        age = now - int(cl.get("last_seen_at", 0)) / 1e6
        seen = f"{age:.0f}s ago" if age < 600 else time.strftime("%Y-%m-%d %H:%M", time.localtime(now - age))
        print(f"{cl['client_id']}  {cl['os_info'].get('hostname', '?'):8} "
              f"{cl['os_info'].get('system', '?'):8} last seen {seen}")
    return rc


def query(vql: str) -> int:
    """Run VQL on SOAR01 with the API identity. The text goes over SFTP, not on a command line."""
    c, pw = connect("soar01")
    sftp = c.open_sftp()
    with sftp.open("/tmp/soclab-query.vql", "w") as f:
        f.write(vql)
    sftp.close()
    return run(c, pw, "sudo bash -c " + shquote(
        "cd /tmp && /usr/local/bin/velociraptor --api_config /etc/velociraptor/api.config.yaml "
        "query --format jsonl \"$(cat /tmp/soclab-query.vql)\"; rc=$?; rm -f /tmp/soclab-query.vql; exit $rc"))


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "server":
        return server()
    if cmd == "client" and len(sys.argv) > 2:
        host = sys.argv[2].lower()
        return client_linux(host) if host == "web01" else client_windows(host, "--guest" in sys.argv)
    if cmd == "resume-hook" and len(sys.argv) > 2:
        return resume_hook(sys.argv[2].lower(), "--guest" in sys.argv)
    if cmd == "status":
        return status()
    if cmd == "query" and len(sys.argv) > 2:
        vql = open(sys.argv[3], encoding="utf-8").read() if sys.argv[2] == "-f" else sys.argv[2]
        return query(vql)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
