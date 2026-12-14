"""Install the DOCKER-USER INVALID-drop rules on SOAR01 (configs/soar01/docker-user/).

usage: python setup-soar01-docker-user.py            (install or update, enable, apply)
       python setup-soar01-docker-user.py status     (rules with packet counters)

The unit is WantedBy and PartOf docker.service, so the rules come back after every Docker start
or reboot. Rollback: systemctl disable --now soclab-docker-user, then
iptables -D DOCKER-USER -i <if> -m conntrack --ctstate INVALID -j DROP for each interface.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, run  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(REPO, "configs", "soar01", "docker-user")
STATUS = "sudo bash -c 'systemctl is-active soclab-docker-user; iptables -L DOCKER-USER -v -n'"


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    c, pw = connect("soar01")
    if len(sys.argv) > 1 and sys.argv[1] == "status":
        return run(c, pw, STATUS)
    sftp = c.open_sftp()
    run(c, pw, "mkdir -p /tmp/soclab-docker-user")
    for name in os.listdir(SRC):
        data = open(os.path.join(SRC, name), "rb").read().replace(b"\r\n", b"\n")
        with sftp.open(f"/tmp/soclab-docker-user/{name}", "wb") as f:
            f.write(data)
    sftp.close()
    rc = run(c, pw, "sudo bash -c '"
             "install -m 755 /tmp/soclab-docker-user/soclab-docker-user.sh /usr/local/sbin/ && "
             "install -m 644 /tmp/soclab-docker-user/soclab-docker-user.service /etc/systemd/system/ && "
             "rm -rf /tmp/soclab-docker-user && systemctl daemon-reload && "
             "systemctl enable soclab-docker-user.service && systemctl restart soclab-docker-user.service'")
    if rc:
        return rc
    return run(c, pw, STATUS)


if __name__ == "__main__":
    sys.exit(main())
