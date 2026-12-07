"""Push lab Wazuh agent groups and the agent registration password to SIEM01.

usage: python wazuh-push-groups.py
- creates each group in configs/wazuh/shared/<group>/ and uploads its agent.conf
- turns on password-protected agent enrollment (authd) with WAZUH_AGENT_REG_PASSWORD from ../.env
- checks the config and restarts wazuh-manager only when something changed
"""
import io
import os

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


class Box:
    def __init__(self):
        self.e = env()
        self.c = paramiko.SSHClient()
        self.c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.c.connect(HOST, username=self.e["WAZUH_OS_USER"], password=self.e["WAZUH_OS_PASSWORD"], timeout=15)

    def sudo(self, cmd: str) -> str:
        i, o, err = self.c.exec_command(f"sudo -S -p '' bash -c {cmd!r}")
        i.write(self.e["WAZUH_OS_PASSWORD"] + "\n")
        i.flush()
        out = o.read().decode(errors="replace")
        if o.channel.recv_exit_status() != 0:
            raise SystemExit(f"FAILED: {cmd}\n{out}{err.read().decode(errors='replace')}")
        return out

    def put(self, data: bytes, dst: str, mode: str = "660") -> bool:
        """Upload if different. Returns True when the file changed."""
        tmp = "/tmp/soclab-upload"
        sftp = self.c.open_sftp()
        sftp.putfo(io.BytesIO(data), tmp)
        sftp.close()
        changed = self.sudo(f"cmp -s {tmp} '{dst}' && echo same || echo diff").strip() == "diff"
        if changed:
            self.sudo(f"install -o wazuh -g wazuh -m {mode} {tmp} '{dst}'")
        self.sudo(f"rm -f {tmp}")
        return changed


def main() -> None:
    b = Box()
    changed = False
    shared = os.path.join(REPO, "configs", "wazuh", "shared")
    existing = b.sudo("/var/ossec/bin/agent_groups -l")
    for group in sorted(os.listdir(shared)):
        if f"  {group} (" not in existing:
            b.sudo(f"/var/ossec/bin/agent_groups -a -g {group} -q")
            print("created group", group)
        data = open(os.path.join(shared, group, "agent.conf"), "rb").read().replace(b"\r\n", b"\n")
        if b.put(data, f"/var/ossec/etc/shared/{group}/agent.conf"):
            print("updated", group, "agent.conf")
            changed = True
    b.sudo("/var/ossec/bin/verify-agent-conf")

    # password-protected enrollment
    pw = (b.e["WAZUH_AGENT_REG_PASSWORD"] + "\n").encode()
    if b.put(pw, "/var/ossec/etc/authd.pass", mode="640"):
        b.sudo("chown root:wazuh /var/ossec/etc/authd.pass")
        print("updated authd.pass")
        changed = True
    if "<use_password>no</use_password>" in b.sudo("cat /var/ossec/etc/ossec.conf"):
        b.sudo("sed -i 's|<use_password>no</use_password>|<use_password>yes</use_password>|' /var/ossec/etc/ossec.conf")
        print("enabled use_password")
        changed = True

    if changed:
        b.sudo("/var/ossec/bin/wazuh-control restart >/dev/null")
        print("wazuh-manager restarted")
    print(b.sudo("/var/ossec/bin/agent_groups -l"))


if __name__ == "__main__":
    main()
