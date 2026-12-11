"""Run a command on a lab Linux host over SSH, with credentials from ../.env.

usage: python labssh.py HOST "command"          HOST = web01 | siem01 | kali01 | soar01 | fw01
       python labssh.py HOST -f script.sh       (runs the script with sudo bash)
       python labssh.py HOST --put LOCAL REMOTE
Commands starting with 'sudo ' get the password on stdin (sudo -S), only if sudo needs one.
"""
import io
import os
import sys

import paramiko

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOSTS = {"web01": ("10.10.20.10", "WEB01_USER", "WEB01_PASSWORD"),
         "siem01": ("10.10.30.10", "WAZUH_OS_USER", "WAZUH_OS_PASSWORD"),
         "kali01": ("10.10.40.10", "KALI01_USER", "KALI01_PASSWORD"),
         "soar01": ("10.10.30.20", "SOAR01_USER", "SOAR01_PASSWORD"),
         # FW01 (OPNsense): SSH listens on LAN/SOC only, root with key only (scripts/opnsense-ssh.py)
         "fw01": ("10.10.30.254", None, "OPNSENSE_ROOT_PASSWORD")}
KEYS = {"fw01": os.path.expanduser("~/.ssh/soclab_fw01_ed25519")}


def env() -> dict:
    out = {}
    for line in open(os.path.join(REPO, ".env"), encoding="utf-8"):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            out[k] = v
    return out


def connect(host: str):
    ip, uk, pk = HOSTS[host]
    e = env()
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    if host in KEYS:
        c.connect(ip, username=e[uk] if uk else "root", key_filename=KEYS[host], timeout=15,
                  allow_agent=False, look_for_keys=False)
    else:
        c.connect(ip, username=e[uk] if uk else "root", password=e[pk], timeout=15,
                  allow_agent=False, look_for_keys=False)
    return c, e[pk]


def run(c, pw: str, cmd: str, stdin_extra: bytes = b"") -> int:
    sudo = cmd.startswith("sudo ")
    if sudo:
        # Send the password only if sudo will actually read it. With NOPASSWD (SIEM01) or a
        # cached ticket, sudo ignores stdin and the next program (e.g. "bash -s") would
        # read the password as input, and even echo it in an error message.
        _, o0, _ = c.exec_command("sudo -n true")
        sudo = o0.channel.recv_exit_status() != 0
        cmd = ("sudo -k -S -p '' " if sudo else "sudo ") + cmd[5:]
    i, o, e = c.exec_command(cmd)
    if sudo:
        i.write(pw + "\n")
    if stdin_extra:
        i.write(stdin_extra)
    i.flush()
    i.channel.shutdown_write()
    for line in iter(o.readline, ""):
        sys.stdout.write(line)
    sys.stderr.write(e.read().decode(errors="replace"))
    return o.channel.recv_exit_status()


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    host, args = sys.argv[1], sys.argv[2:]
    c, pw = connect(host)
    if args[0] == "--put":
        s = c.open_sftp()
        s.put(args[1], args[2])
        s.close()
        print("copied", args[1], "->", args[2])
        return 0
    if args[0] == "-f":
        body = open(args[1], "rb").read().replace(b"\r\n", b"\n")
        return run(c, pw, "sudo bash -s", body)
    return run(c, pw, " ".join(args))


if __name__ == "__main__":
    sys.exit(main())
