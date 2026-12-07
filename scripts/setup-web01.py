"""Upload WEB01 config files and run configs/web01/setup.sh on WEB01 over SSH.

usage: python setup-web01.py
The Wazuh enrollment password (WAZUH_AGENT_REG_PASSWORD in ../.env) is passed on
stdin inside the SSH session, never written to disk on WEB01.
"""
import os
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, env, run  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ["nginx-juiceshop.conf", "audit.rules"]


def main() -> int:
    c, pw = connect("web01")
    run(c, pw, "mkdir -p /tmp/soclab")
    s = c.open_sftp()
    for f in FILES:
        s.put(os.path.join(REPO, "configs", "web01", f), f"/tmp/soclab/{f}")
    s.close()
    body = open(os.path.join(REPO, "configs", "web01", "setup.sh"), "rb").read().replace(b"\r\n", b"\n")
    reg = env()["WAZUH_AGENT_REG_PASSWORD"]
    script = f"export WAZUH_REG_PASS={shlex.quote(reg)}\n".encode() + body
    return run(c, pw, "sudo bash -s", script)


if __name__ == "__main__":
    sys.exit(main())
