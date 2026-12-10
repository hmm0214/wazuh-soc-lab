"""Install the Wazuh -> Shuffle integration on SIEM01.

usage: python setup-soar01-integration.py

Takes configs/wazuh/manager/integration-shuffle.xml, fills in SHUFFLE_WEBHOOK_URL from ../.env
(written by setup-soar01-workflow.py), and puts the <integration> block into ossec.conf:
replaces an existing shuffle block, otherwise inserts it before the last </ossec_config>.
Keeps ossec.conf.bak-phase6 (first run only), checks the config with wazuh-analysisd -t,
then restarts wazuh-manager. Safe to re-run.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, env, run  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SCRIPT = r"""
set -e
F=/var/ossec/etc/ossec.conf
test -x /var/ossec/integrations/shuffle || { echo "missing /var/ossec/integrations/shuffle"; exit 1; }
[ -f $F.bak-phase6 ] || cp -a $F $F.bak-phase6
python3 - <<'PY'
import re
f = '/var/ossec/etc/ossec.conf'
t = open(f).read()
block = open('/tmp/soclab-integration-shuffle.xml').read().strip()
pat = re.compile(r'[ \t]*<integration>\s*<name>shuffle</name>.*?</integration>', re.S)
if pat.search(t):
    t = pat.sub(lambda m: block, t, count=1); print("shuffle integration replaced")
else:
    i = t.rindex('</ossec_config>')
    t = t[:i] + block + '\n' + t[i:]; print("shuffle integration added")
open(f, 'w').write(t)
PY
chown root:wazuh $F; chmod 660 $F
if ! /var/ossec/bin/wazuh-analysisd -t; then
  cp -a $F $F.rejected-phase6; cp -a $F.bak-phase6 $F
  echo "config test FAILED: ossec.conf restored from backup, manager not restarted"; exit 1
fi
echo "config test OK"
systemctl restart wazuh-manager
sleep 8
systemctl is-active wazuh-manager
grep -E "integratord|shuffle" /var/ossec/logs/ossec.log | tail -3
rm -f /tmp/soclab-integration-shuffle.xml
"""


def main() -> int:
    url = env().get("SHUFFLE_WEBHOOK_URL")
    if not url:
        sys.exit("SHUFFLE_WEBHOOK_URL missing in .env: run setup-soar01-workflow.py first")
    xml = open(os.path.join(REPO, "configs", "wazuh", "manager", "integration-shuffle.xml"), encoding="utf-8").read()
    xml = re.sub(r"<!--.*?-->", "", xml, flags=re.S)   # the header comment also says "<integration>"
    block = re.search(r"<integration>.*?</integration>", xml, re.S).group(0)
    block = re.sub(r"<hook_url>.*?</hook_url>", f"<hook_url>{url}</hook_url>", block)
    block = "\n  <!-- Phase 6 SOAR: alerts level >= 10 to Shuffle (SOAR01) -->\n  " + block.replace("\n", "\n  ") + "\n"
    c, pw = connect("siem01")
    s = c.open_sftp()
    with s.open("/tmp/soclab-integration-shuffle.xml", "wb") as fh:
        fh.write(block.encode())
    s.close()
    return run(c, pw, "sudo bash -s", SCRIPT.encode())


if __name__ == "__main__":
    sys.exit(main())
