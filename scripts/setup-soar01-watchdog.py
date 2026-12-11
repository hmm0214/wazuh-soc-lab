"""Install the SOAR01 watchdog (configs/soar01/watchdog/) and enable its timer.

usage: python setup-soar01-watchdog.py            (install or update, enable, run once)
       python setup-soar01-watchdog.py status     (timer state and the last watchdog log lines)

The watchdog repairs the Docker networking fault SOAR01 shows after every suspend/resume
(Shuffle/IRIS reset all connections while containers are "Up"). See soar-watchdog.sh.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, run  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(REPO, "configs", "soar01", "watchdog")
STATUS = ("sudo bash -c 'systemctl list-timers soar-watchdog.timer --no-pager; "
          "journalctl -t soar-watchdog -n 15 --no-pager -o short-iso'")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    c, pw = connect("soar01")
    if len(sys.argv) > 1 and sys.argv[1] == "status":
        return run(c, pw, STATUS)
    sftp = c.open_sftp()
    run(c, pw, "mkdir -p /tmp/soar-watchdog")
    for name in os.listdir(SRC):
        data = open(os.path.join(SRC, name), "rb").read().replace(b"\r\n", b"\n")
        with sftp.open(f"/tmp/soar-watchdog/{name}", "wb") as f:
            f.write(data)
    sftp.close()
    rc = run(c, pw, "sudo bash -c '"
             "install -m 755 /tmp/soar-watchdog/soar-watchdog.sh /usr/local/sbin/ && "
             "install -m 644 /tmp/soar-watchdog/soar-watchdog.service /tmp/soar-watchdog/soar-watchdog.timer /etc/systemd/system/ && "
             "rm -rf /tmp/soar-watchdog && systemctl daemon-reload && "
             "systemctl enable --now soar-watchdog.timer && systemctl start soar-watchdog.service'")
    if rc:
        return rc
    return run(c, pw, STATUS)


if __name__ == "__main__":
    sys.exit(main())
