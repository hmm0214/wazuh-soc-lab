"""Run a shell command on SIEM01 (Wazuh) over SSH, with credentials from ../.env.

usage: python wazuh-ssh.py "command"      (runs with sudo -S if it starts with 'sudo ')
"""
import os
import sys

import paramiko

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOST = "10.10.30.10"


def env() -> dict:
    out = {}
    for line in open(os.path.join(REPO, ".env"), encoding="utf-8"):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            out[k] = v
    return out


def main(cmd: str) -> int:
    e = env()
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, username=e["WAZUH_OS_USER"], password=e["WAZUH_OS_PASSWORD"], timeout=15)
    if cmd.startswith("sudo "):
        cmd = "sudo -S -p '' " + cmd[5:]
    stdin, stdout, stderr = c.exec_command(cmd, get_pty=False)
    if cmd.startswith("sudo -S"):
        stdin.write(e["WAZUH_OS_PASSWORD"] + "\n")
        stdin.flush()
    out, err = stdout.read().decode(errors="replace"), stderr.read().decode(errors="replace")
    rc = stdout.channel.recv_exit_status()
    sys.stdout.write(out)
    sys.stderr.write(err)
    c.close()
    return rc


if __name__ == "__main__":
    sys.exit(main(" ".join(sys.argv[1:])))
