"""Deploy the lab's own Suricata rules to FW01 and reload Suricata.

usage: python opnsense-local-rules.py           (upload, install, reload, show the loaded rules)
       python opnsense-local-rules.py status    (show what is loaded, no change)

configs/opnsense/suricata/soclab-local.rules -> /usr/local/etc/suricata/rules/soclab-local.rules.
OPNsense installs every *.rules file of that directory (installRules.py), and the rule updater
only deletes files of rulesets listed in its configuration, so a local file survives rule
updates. Needs SSH on FW01 (scripts/opnsense-ssh.py enable).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, run  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOCAL = os.path.join(REPO, "configs", "opnsense", "suricata", "soclab-local.rules")
REMOTE = "/usr/local/etc/suricata/rules/soclab-local.rules"
CHECK = ("grep -c '^alert' /usr/local/etc/suricata/opnsense.rules/soclab-local.rules; "
         "grep -n soclab-local /usr/local/etc/suricata/installed_rules.yaml; "
         "configctl ids status")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    c, pw = connect("fw01")
    if len(sys.argv) > 1 and sys.argv[1] == "status":
        return run(c, pw, CHECK)
    sftp = c.open_sftp()
    sftp.put(LOCAL, REMOTE)
    sftp.chmod(REMOTE, 0o640)
    sftp.close()
    print("copied", REMOTE)
    # install = rebuild opnsense.rules/ and installed_rules.yaml; reload = suricata reloads rules
    rc = run(c, pw, "configctl ids install rules && configctl ids reload")
    if rc:
        return rc
    return run(c, pw, "sleep 15; " + CHECK + "")


if __name__ == "__main__":
    sys.exit(main())
