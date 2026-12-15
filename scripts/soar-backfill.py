"""Send Wazuh alerts raised while SOAR01 was down to Shuffle, through Wazuh's own integration.

usage: python soar-backfill.py --since 2026-12-11T19:30 [--until 2026-12-11T20:00] [--agent DC01]
                               [--min-level 10] [--dry-run]

When SOAR01 is offline, wazuh-integratord still calls the shuffle integration for every alert at
or above the configured level, the POST fails, and the alert never becomes a case. This script
reads those alerts back from /var/ossec/logs/alerts/alerts.json on SIEM01 (time window in UTC,
same level threshold as the integration) and runs /var/ossec/integrations/shuffle for each one,
exactly as integratord does: same script, same message format, same webhook. The workflow
de-duplicates, so a repeated alert folds into the open case. --dry-run only lists the alerts.
The webhook URL comes from SHUFFLE_WEBHOOK_URL in ../.env.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, env, run  # noqa: E402

REMOTE = r'''
import json, os, subprocess, sys, time
since, until, agent, min_level, hook, dry = sys.argv[1:7]
picked = []
with open("/var/ossec/logs/alerts/alerts.json", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        try:
            a = json.loads(line)
        except ValueError:
            continue
        ts = a.get("timestamp", "")[:19]
        if not (since <= ts <= until):
            continue
        if int(a.get("rule", {}).get("level", 0)) < int(min_level):
            continue
        if agent and a.get("agent", {}).get("name") != agent:
            continue
        if a.get("agent", {}).get("name", "").startswith("RULETEST") or a.get("location", "").startswith("RULETEST"):
            continue
        picked.append(a)
for i, a in enumerate(picked):
    r = a["rule"]
    print("%s %-8s %6s L%-2s %s" % (a["timestamp"][:19], a.get("agent", {}).get("name", ""), r["id"], r["level"], r.get("description", "")[:80]))
    if dry == "1":
        continue
    path = "/tmp/soar-backfill-%d.alert" % i
    with open(path, "w") as f:
        json.dump(a, f)
    rc = subprocess.call(["/var/ossec/integrations/shuffle", path, "", hook])
    os.remove(path)
    if rc != 0:
        print("  integration exit code", rc)
    time.sleep(2)  # one Shuffle execution at a time is enough for the lab worker
print("%d alert(s) %s" % (len(picked), "listed" if dry == "1" else "sent"))
'''


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--since", required=True, help="UTC, e.g. 2026-12-11T19:30")
    p.add_argument("--until", default="9999")
    p.add_argument("--agent", default="")
    p.add_argument("--min-level", default="10")
    p.add_argument("--dry-run", action="store_true")
    a = p.parse_args()
    hook = env().get("SHUFFLE_WEBHOOK_URL")
    if not hook:
        sys.exit("SHUFFLE_WEBHOOK_URL missing in .env (run setup-soar01-workflow.py first)")
    c, pw = connect("siem01")
    s = c.open_sftp()
    with s.open("/tmp/soar-backfill.py", "wb") as fh:
        fh.write(REMOTE.encode())
    args = [a.since, a.until, a.agent, a.min_level, hook, "1" if a.dry_run else "0"]
    rc = run(c, pw, "sudo python3 /tmp/soar-backfill.py " + " ".join("'%s'" % x for x in args))
    run(c, pw, "rm -f /tmp/soar-backfill.py")
    return rc


if __name__ == "__main__":
    sys.exit(main())
