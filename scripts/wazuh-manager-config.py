"""Push lab-specific Wazuh manager config to SIEM01 and restart the manager if needed.

usage: python wazuh-manager-config.py

- configs/wazuh/manager/decoders/*.xml -> /var/ossec/etc/decoders/
- configs/wazuh/manager/rules/*.xml    -> /var/ossec/etc/rules/
- configs/wazuh/manager/remote-syslog.xml is inserted into ossec.conf once
  (after the first </remote>), with a backup ossec.conf.bak-phase3.
The config is checked with `wazuh-analysisd -t` before
the restart. Safe to re-run.
"""
import glob
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, run  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MGR = os.path.join(REPO, "configs", "wazuh", "manager")

SCRIPT = r"""
set -e
F=/var/ossec/etc/ossec.conf
for f in /tmp/soclab-mgr/decoders/*.xml; do [ -e "$f" ] && install -o wazuh -g wazuh -m 660 "$f" /var/ossec/etc/decoders/; done
for f in /tmp/soclab-mgr/rules/*.xml;    do [ -e "$f" ] && install -o wazuh -g wazuh -m 660 "$f" /var/ossec/etc/rules/; done
if ! grep -q '<connection>syslog</connection>' $F; then
  cp -a $F $F.bak-phase3
  python3 - <<'PY'
f = '/var/ossec/etc/ossec.conf'
t = open(f).read()
snip = open('/tmp/soclab-mgr/remote-syslog.xml').read()
i = t.index('</remote>') + len('</remote>')
open(f, 'w').write(t[:i] + '\n\n' + snip.rstrip('\n') + t[i:])
PY
  echo "remote syslog block added"
fi
/var/ossec/bin/wazuh-analysisd -t && echo "config test OK"
systemctl restart wazuh-manager
sleep 5
systemctl is-active wazuh-manager
rm -rf /tmp/soclab-mgr
"""


def main() -> int:
    c, pw = connect("siem01")
    run(c, pw, "mkdir -p /tmp/soclab-mgr/decoders /tmp/soclab-mgr/rules")
    s = c.open_sftp()
    files = [os.path.join(MGR, "remote-syslog.xml")]
    files += glob.glob(os.path.join(MGR, "decoders", "*.xml")) + glob.glob(os.path.join(MGR, "rules", "*.xml"))
    for path in files:
        rel = os.path.relpath(path, MGR).replace(os.sep, "/")
        data = open(path, "rb").read().replace(b"\r\n", b"\n")
        with s.open(f"/tmp/soclab-mgr/{rel}", "wb") as fh:
            fh.write(data)
        print("upload", rel)
    s.close()
    return run(c, pw, "sudo bash -s", SCRIPT.encode())


if __name__ == "__main__":
    sys.exit(main())
