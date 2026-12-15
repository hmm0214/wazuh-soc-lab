"""Splunk + BOTSv3 on KALI01 (CHG-20261215-05).

usage: python setup-splunk-bots.py setup        install Docker, dataset and container (runs in background on KALI01)
       python setup-splunk-bots.py status       tail of the setup log, container health
       python setup-splunk-bots.py search "SPL" [--max N] [--csv] [--full]   run a search over the REST API (on KALI01)
       python setup-splunk-bots.py stop|start   stop the container and Docker / start them (KALI01 at 4 GB first)
The admin password is SPLUNK_BOTS_PASSWORD in ../.env (created on first setup). Splunk listens on
127.0.0.1 of KALI01 only; for the web UI: ssh -L 8000:127.0.0.1:8000 kali@10.10.40.10
"""
import json
import os
import secrets
import shlex
import string
import sys

sys.stdout.reconfigure(encoding="utf-8")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labssh  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "configs", "kali01", "splunk-bots.sh")
LOG = "/var/log/splunk-bots-setup.log"


def password() -> str:
    e = labssh.env()
    if e.get("SPLUNK_BOTS_PASSWORD"):
        return e["SPLUNK_BOTS_PASSWORD"]
    pw = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20))
    with open(os.path.join(REPO, ".env"), "a", encoding="utf-8") as f:
        f.write(f"\n# Splunk BOTS on KALI01 (CHG-20261215-05)\nSPLUNK_BOTS_PASSWORD={pw}\n")
    return pw


def sh(c, pw_sudo, cmd, quiet=False):
    stdin, stdout, stderr = c.exec_command(f"sudo -S -p '' bash -c {shlex.quote(cmd)}", timeout=900)
    stdin.write(pw_sudo + "\n")
    stdin.flush()
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    if not quiet and err.strip():
        sys.stderr.write(err)
    return out


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    act = sys.argv[1]
    c, sudo_pw = labssh.connect("kali01")
    if act == "setup":
        pw = password()
        sftp = c.open_sftp()
        sftp.put(SCRIPT, "/tmp/splunk-bots.sh")
        with sftp.open("/tmp/.sbpw", "w") as f:
            f.write(pw)
        sftp.chmod("/tmp/.sbpw", 0o600)
        sftp.close()
        sh(c, sudo_pw, "install -m 600 /tmp/.sbpw /root/.splunk-bots-pw && rm -f /tmp/.sbpw && "
                       "install -m 700 /tmp/splunk-bots.sh /root/splunk-bots.sh && rm -f /tmp/splunk-bots.sh && "
                       f"nohup /root/splunk-bots.sh >{LOG} 2>&1 </dev/null & echo started")
        print("setup started; follow with: python scripts/setup-splunk-bots.py status")
    elif act == "status":
        print(sh(c, sudo_pw, f"tail -n 15 {LOG}; docker ps -a --filter name=splunk-bots "
                             "--format '{{.Names}} {{.Status}}' 2>/dev/null; free -m | sed -n 2p; df -h /opt | tail -1"))
    elif act == "start":
        # Splunk needs KALI01 at 4 GB RAM (memsize 4096); Docker is disabled between sessions
        print(sh(c, sudo_pw, "systemctl start docker && docker start splunk-bots"))
    elif act == "stop":
        print(sh(c, sudo_pw, "docker stop splunk-bots; systemctl disable --now docker.service docker.socket"))
    elif act == "search":
        spl = sys.argv[2]
        mx = sys.argv[sys.argv.index("--max") + 1] if "--max" in sys.argv else "100"
        q = spl if spl.lstrip().startswith("|") else "search " + spl
        cmd = ("curl -sk -u admin:\"$(cat /root/.splunk-bots-pw)\" https://127.0.0.1:8089/services/search/jobs/export "
               f"--data-urlencode search={shlex.quote(q)} -d output_mode=json -d count={mx} -d exec_mode=oneshot")
        out = sh(c, sudo_pw, cmd)
        rows = []
        for line in out.splitlines():
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if d.get("result"):
                rows.append(d["result"])
            for m in d.get("messages", []) or []:
                if m.get("type") in ("ERROR", "FATAL"):
                    print("ERROR:", m.get("text"))
        if not rows:
            print("(no results)")
        keys = []
        for r in rows:
            for k in r:
                if k not in keys and (not k.startswith("_") or k in ("_time", "_raw")):
                    keys.append(k)
        if "--csv" in sys.argv or len(keys) <= 8:
            print(" | ".join(keys))
            for r in rows:
                print(" | ".join(str(r.get(k, ""))[:None if "--full" in sys.argv else 200].replace("\n", " ") for k in keys))
        else:
            for r in rows:
                print(json.dumps(r, ensure_ascii=False)[:600])
        print(f"-- {len(rows)} rows")
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
