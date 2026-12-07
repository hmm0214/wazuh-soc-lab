"""Deploy the Wazuh agent to lab Windows hosts over WinRM.

usage: python deploy-wazuh-agent.py dc01 ws01
Groups per host are below; the enrollment password comes from ../.env
(WAZUH_AGENT_REG_PASSWORD) and is only sent inside the encrypted WinRM session.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labps import client, env  # noqa: E402

GROUPS = {"dc01": "windows,windows-dc", "ws01": "windows,windows-ws"}
SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "install-wazuh-agent.ps1")


def main() -> int:
    pw = env()["WAZUH_AGENT_REG_PASSWORD"].replace("'", "''")
    body = open(SCRIPT, encoding="utf-8-sig").read()
    rc = 0
    for host in sys.argv[1:]:
        code = f"$WazuhGroups = '{GROUPS[host]}'\n$WazuhRegPass = '{pw}'\n" + body
        out, streams, had_errors = client(host).execute_ps(code)
        print(out)
        for e in streams.error:
            print(f"ERROR ({host}):", e, file=sys.stderr)
        rc |= had_errors
    return int(rc)


if __name__ == "__main__":
    sys.exit(main())
