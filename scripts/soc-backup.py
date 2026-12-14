"""Back up the SOC platform configuration to the laptop (OPS O6).

usage: python soc-backup.py [--keep 10] [--scheduled]
       python soc-backup.py verify [DIR]       check a backup (default: newest) without restoring

Writes ~/soclab-backups/YYYY-MM-DD_HHMM/ (outside the repo: the files hold password hashes,
agent keys and case data) with a manifest.json (sha256, size, what was skipped and why):
  fw01/config.xml               FW01 full configuration (web GUI backup page)
  siem01/wazuh-etc.tar.gz       /var/ossec/etc (ossec.conf, rules, decoders, lists, shared
                                agent.conf, client.keys, authd.pass) + /var/ossec/api/configuration
  siem01/ism-policy.json        index retention policy
  soar01/iris-db.dump           DFIR-IRIS PostgreSQL (pg_dump custom format: cases, notes, IOCs)
  soar01/shuffle-workflows.json Shuffle workflows (API export)
A host that is not running is skipped and recorded in the manifest; the health check reads the
age of the newest backup. Keeps the newest --keep backups.

--scheduled (Task Scheduler, daily, pythonw): nothing to do while no lab VM runs; output goes
to ~/soclab-ops-logs/backup.log. A run where every source is down leaves no folder behind.

verify: sha256 against the manifest, config.xml parses as XML with <opnsense>, the tar lists
ossec.conf and the rules, the IRIS dump starts with the PGDMP header, the workflows parse as JSON.
The restore drill itself is in ops/changes (CHG-20261214-03).
"""
import datetime as dt
import glob
import hashlib
import importlib.util
import io
import json
import os
import shlex
import shutil
import socket
import sys
import tarfile
import xml.etree.ElementTree as ET

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(os.path.expanduser("~"), "soclab-backups")


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def up(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=3):
            return True
    except OSError:
        return False


def sudo_bytes(client, password, cmd) -> bytes:
    """Run cmd as root over an open paramiko client, return raw stdout (binary safe)."""
    i, o, e = client.exec_command(f"sudo -S -p '' bash -c {shlex.quote(cmd)}")
    i.write(password + "\n")
    i.flush()
    i.channel.shutdown_write()
    data = o.read()
    if o.channel.recv_exit_status() != 0:
        raise RuntimeError(e.read().decode(errors="replace")[:300])
    return data


def backup_fw01(out):
    opn = _load("opn", "opnsense-config.py")
    s = opn.session()
    page = s.get(f"{opn.BASE}/diag_backup.php").text
    r = s.post(f"{opn.BASE}/diag_backup.php", data={"download": "Download configuration", **opn.csrf(page)})
    if not r.content.lstrip().startswith(b"<?xml"):
        raise RuntimeError("download failed: " + r.text[:200])
    return {"fw01/config.xml": r.content}


def backup_siem01(out):
    wps = _load("wps", "wazuh-push-groups.py")
    b = wps.Box()
    pw = b.e["WAZUH_OS_PASSWORD"]
    tar = sudo_bytes(b.c, pw, "tar czf - -C / var/ossec/etc var/ossec/api/configuration")
    auth = shlex.quote(b.e["WAZUH_DASHBOARD_USER"] + ":" + b.e["WAZUH_DASHBOARD_PASSWORD"])
    _, o, _ = b.c.exec_command(f"curl -sk -u {auth} https://localhost:9200/_plugins/_ism/policies/soclab-retention")
    policy = o.read()
    json.loads(policy)
    return {"siem01/wazuh-etc.tar.gz": tar, "siem01/ism-policy.json": policy}


def backup_soar01(out):
    labssh = _load("labssh", "labssh.py")
    c, pw = labssh.connect("soar01")
    names = sudo_bytes(c, pw, "docker ps --format '{{.Names}}'").decode().split()
    db = next((n for n in names if "iris" in n.lower() and "db" in n.lower()), None)
    if not db:
        raise RuntimeError("IRIS database container not running: " + " ".join(names))
    dump = sudo_bytes(c, pw, f"docker exec {db} sh -c 'pg_dump -U \"$POSTGRES_USER\" -Fc iris_db'")
    c.close()
    e = labssh.env()
    s = requests.post("http://10.10.30.20:5001/api/v1/login", timeout=20,
                      json={"username": e["SHUFFLE_ADMIN_USER"], "password": e["SHUFFLE_ADMIN_PASSWORD"]})
    tok = next(x["value"] for x in s.json().get("cookies", []) if x.get("key") == "session_token")
    wf = requests.get("http://10.10.30.20:5001/api/v1/workflows", timeout=30,
                      headers={"Authorization": "Bearer " + tok})
    wf.raise_for_status()
    return {"soar01/iris-db.dump": dump, "soar01/shuffle-workflows.json": wf.content}


LOG_DIR = os.path.join(os.path.expanduser("~"), "soclab-ops-logs")   # scheduled runs, outside the repo
LAB_VMS = ("FW01-OPNsense", "SIEM01-Wazuh", "DC01", "WS01", "WEB01", "SOAR01")
VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"


def lab_running():
    """True when at least one lab VM runs (vmrun list). Lab off = nothing to monitor."""
    import subprocess
    try:
        out = subprocess.run([VMRUN, "list"], capture_output=True, text=True, timeout=30,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
    except (OSError, subprocess.SubprocessError):
        return True     # cannot tell: check anyway
    return any(f"\\{v}\\" in out or f"/{v}/" in out for v in LAB_VMS)


def scheduled_output(name):
    """pythonw has no console: send stdout/stderr to a log file."""
    os.makedirs(LOG_DIR, exist_ok=True)
    if sys.stdout is None or sys.stderr is None:
        sys.stdout = sys.stderr = open(os.path.join(LOG_DIR, name), "a", encoding="utf-8", buffering=1)


SOURCES = [("FW01", "10.10.30.254", 443, backup_fw01),
           ("SIEM01", "10.10.30.10", 22, backup_siem01),
           ("SOAR01", "10.10.30.20", 22, backup_soar01)]


def run_backup(keep):
    now = dt.datetime.now(dt.timezone(dt.timedelta(hours=7)))
    out = os.path.join(ROOT, now.strftime("%Y-%m-%d_%H%M"))
    os.makedirs(out, exist_ok=True)
    manifest = {"created": now.isoformat(timespec="seconds"), "files": {}, "skipped": {}}
    for host, ip, port, fn in SOURCES:
        if not up(ip, port):
            manifest["skipped"][host] = "not running"
            print(f"{host}: skipped (not running)")
            continue
        try:
            files = fn(out)
        except Exception as ex:      # noqa: BLE001 - one failed source must not stop the others
            manifest["skipped"][host] = f"error: {ex}"
            print(f"{host}: ERROR {ex}")
            continue
        for rel, data in files.items():
            path = os.path.join(out, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, "wb").write(data)
            manifest["files"][rel] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
            print(f"{host}: {rel} {len(data) / 1024:.0f} KiB")
    if not manifest["files"]:
        shutil.rmtree(out)
        print("nothing backed up:", manifest["skipped"])
        return None
    json.dump(manifest, open(os.path.join(out, "manifest.json"), "w"), indent=1)
    dirs = sorted(d for d in glob.glob(os.path.join(ROOT, "*_*")) if os.path.isdir(d))
    for old in dirs[:-keep]:
        shutil.rmtree(old)
        print("removed old backup", os.path.basename(old))
    print("backup:", out)
    return out


def verify(d):
    m = json.load(open(os.path.join(d, "manifest.json")))
    ok = True

    def check(cond, msg):
        nonlocal ok
        ok &= bool(cond)
        print(("OK   " if cond else "FAIL ") + msg)

    for rel, info in m["files"].items():
        data = open(os.path.join(d, rel), "rb").read()
        check(hashlib.sha256(data).hexdigest() == info["sha256"], f"{rel} sha256")
        if rel.endswith("config.xml"):
            check(ET.fromstring(data).tag == "opnsense", f"{rel} is an OPNsense config")
        elif rel.endswith(".tar.gz"):
            names = tarfile.open(fileobj=io.BytesIO(data)).getnames()
            check("var/ossec/etc/ossec.conf" in names and any(n.startswith("var/ossec/etc/rules/soclab-") for n in names),
                  f"{rel} has ossec.conf and soclab rules ({len(names)} entries)")
        elif rel.endswith(".dump"):
            check(data[:5] == b"PGDMP", f"{rel} is a pg_dump archive")
        elif rel.endswith(".json"):
            json.loads(data)
            check(True, f"{rel} parses as JSON")
    for host, why in m["skipped"].items():
        print(f"SKIP {host}: {why}")
    return ok


def main():
    args = sys.argv[1:]
    if "--scheduled" in args:
        scheduled_output("backup.log")
        print(dt.datetime.now().isoformat(timespec="seconds"), "scheduled backup")
        if not lab_running():
            print("no lab VM running, skipped")
            return 0
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if args and args[0] == "verify":
        d = args[1] if len(args) > 1 else max(glob.glob(os.path.join(ROOT, "*_*")))
        print("verify", d)
        return 0 if verify(d) else 1
    keep = int(args[args.index("--keep") + 1]) if "--keep" in args else 10
    out = run_backup(keep)
    return 0 if out is None or verify(out) else 1


if __name__ == "__main__":
    sys.exit(main())
