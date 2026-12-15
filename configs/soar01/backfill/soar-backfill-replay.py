#!/usr/bin/env python3
"""Replay Wazuh alerts from a time window into Shuffle (runs on SIEM01, as root).

usage: soar-backfill-replay.py <since> <until> [min_level]
       since/until are UTC, format YYYY-MM-DDTHH:MM:SS (the alerts.json timestamp prefix).

Reads /var/ossec/logs/alerts/alerts.json, picks alerts in [since, until] at or above min_level
(default 7, matching the integration), and runs /var/ossec/integrations/shuffle for each, exactly
as wazuh-integratord does. The Shuffle webhook is read from /var/ossec/etc/shuffle_hook (root 0600);
it is never passed on the command line. RULETEST agents are skipped. The workflow de-duplicates, so
an alert that did reach SOAR folds into its open case.

This is the unattended counterpart of scripts/soar-backfill.py: the SOAR01 watchdog calls it over
SSH (forced command, see soar-backfill-forced.sh) after it repairs the Docker networking, to cover
the ~2-3 minutes of alerts lost while Shuffle was resetting connections.
"""
import json
import os
import re
import subprocess
import sys
import time

ALERTS = "/var/ossec/logs/alerts/alerts.json"
HOOK_FILE = "/var/ossec/etc/shuffle_hook"
TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$")
MAX_SEND = 200  # never fan out more than this many executions in one backfill


def main() -> int:
    if len(sys.argv) < 3 or not TS.match(sys.argv[1]) or not TS.match(sys.argv[2]):
        sys.exit("usage: soar-backfill-replay.py <since-utc> <until-utc> [min_level]")
    since, until = sys.argv[1], sys.argv[2]
    min_level = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3].isdigit() else 7
    try:
        hook = open(HOOK_FILE, encoding="utf-8").read().strip()
    except OSError:
        sys.exit(f"hook file {HOOK_FILE} missing or unreadable")
    if not hook:
        sys.exit("hook file is empty")

    picked = []
    with open(ALERTS, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                a = json.loads(line)
            except ValueError:
                continue
            ts = a.get("timestamp", "")[:19]
            if not (since <= ts <= until):
                continue
            if int(a.get("rule", {}).get("level", 0)) < min_level:
                continue
            if a.get("agent", {}).get("name", "").startswith("RULETEST") or a.get("location", "").startswith("RULETEST"):
                continue
            picked.append(a)

    print(f"backfill {since}..{until} level>={min_level}: {len(picked)} alert(s)")
    if len(picked) > MAX_SEND:
        sys.exit(f"refusing to replay {len(picked)} alerts (limit {MAX_SEND}); narrow the window")
    for i, a in enumerate(picked):
        r = a["rule"]
        print("  %s %-10s %6s L%-2s %s" % (
            a["timestamp"][:19], a.get("agent", {}).get("name", ""),
            r["id"], r["level"], r.get("description", "")[:70]))
        path = f"/tmp/soar-backfill-replay-{i}.alert"
        with open(path, "w") as f:
            json.dump(a, f)
        rc = subprocess.call(["/var/ossec/integrations/shuffle", path, "", hook])
        os.remove(path)
        if rc != 0:
            print("    integration exit code", rc)
        time.sleep(2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
