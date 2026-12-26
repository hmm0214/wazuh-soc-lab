#!/usr/bin/env python3
"""Replay Wazuh alerts from a time window into Shuffle (runs on SIEM01, as root).

usage: soar-backfill-replay.py <since> <until> [min_level] [--limit N] [--agent NAME] [--dry-run]
       since/until are UTC, format YYYY-MM-DDTHH:MM:SS (the alerts.json timestamp prefix).

Picks the alerts in [since, until] at or above min_level (default 10, the level of the
shuffle integration in ossec.conf) and
runs /var/ossec/integrations/shuffle for each, exactly as wazuh-integratord does. The Shuffle
webhook is read from /var/ossec/etc/shuffle_hook (root 0600); it is never passed on the command
line. RULETEST agents are skipped. The workflow de-duplicates, so an alert that did reach SOAR
folds into its open case.

Alerts are read from the daily files under /var/ossec/logs/alerts/YYYY/Mon/ (plain or .gz), not only
from alerts.json, so a window that crosses midnight is complete. A file is chosen by its
modification time, not its name: after a suspend one file can hold several days.

One run sends at most --limit alerts (default 40, 0 = no limit), oldest first, and never splits a
second. The last output line is machine readable:
    RESULT sent=40 failed=0 remaining=565 next=2026-12-15T12:01:07
"next" is where the following run must start; it is "-" when the window is finished. The SOAR01
watchdog stores it and continues on its next check.

This is the unattended counterpart of scripts/soar-backfill.py: the watchdog calls it over SSH
(forced command, see soar-backfill-forced.sh) after it repairs the Docker networking.
"""
import argparse
import calendar
import glob
import gzip
import json
import os
import re
import subprocess
import sys
import time

ALERT_DIR = "/var/ossec/logs/alerts"
HOOK_FILE = "/var/ossec/etc/shuffle_hook"
INTEGRATION = "/var/ossec/integrations/shuffle"
TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$")
BATCH = 40          # about 4 minutes per run, well inside the watchdog's service timeout
STOP_AFTER = 3      # this many failures in a row means SOAR is down again, not one bad alert
RETRY_AFTER = 5     # seconds before the one retry of a failed alert
PAUSE = 5           # seconds between alerts: Shuffle on SOAR01 completes only about 5 a minute
                    # meanwhile, and new alerts wait in the same queue


def alert_files(since: str) -> list:
    """Files that can hold alerts from `since` on, each one once (alerts.json is a hard link)."""
    start = calendar.timegm(time.strptime(since, "%Y-%m-%dT%H:%M:%S"))
    paths = (glob.glob(f"{ALERT_DIR}/*/*/ossec-alerts-*.json")
             + glob.glob(f"{ALERT_DIR}/*/*/ossec-alerts-*.json.gz") + [f"{ALERT_DIR}/alerts.json"])
    out, seen = [], set()
    for p in paths:
        try:
            st = os.stat(p)
        except FileNotFoundError:
            continue
        if p.endswith(".gz") and os.path.exists(p[:-3]):
            continue  # being compressed right now: the plain file is still complete
        if st.st_mtime < start or (st.st_dev, st.st_ino) in seen:
            continue
        seen.add((st.st_dev, st.st_ino))
        out.append(p)
    return out


def pick(since: str, until: str, min_level: int, agent: str) -> list:
    picked = []
    for path in alert_files(since):
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not since <= line[14:33] <= until and '"timestamp":"' == line[1:14]:
                    continue  # cheap reject: every alert line starts with its timestamp
                try:
                    a = json.loads(line)
                except ValueError:
                    continue
                name = a.get("agent", {}).get("name", "")
                if (since <= a.get("timestamp", "")[:19] <= until
                        and int(a.get("rule", {}).get("level", 0)) >= min_level
                        and (not agent or name == agent)
                        and not name.startswith("RULETEST")
                        and not a.get("location", "").startswith("RULETEST")):
                    picked.append(a)
    picked.sort(key=lambda a: a["timestamp"])
    return picked


def second(a: dict) -> str:
    return a["timestamp"][:19]


def cut(picked: list, limit: int) -> int:
    """How many alerts to send now: at most `limit`, without splitting a second."""
    if not limit or len(picked) <= limit:
        return len(picked)
    n = limit
    while n and second(picked[n - 1]) == second(picked[limit]):
        n -= 1
    if n == 0:  # one second holds more than a whole batch: send all of it, or it never ends
        n = limit
        while n < len(picked) and second(picked[n]) == second(picked[0]):
            n += 1
    return n


def delivered(rc: int, out: str) -> bool:
    """The integration ignores the HTTP status and exits 0 even when Shuffle's nginx answers 502
    because the backend is still starting. In debug mode it prints the response object."""
    if rc:
        return False
    codes = re.findall(r"(?m)^# Response received: .*<Response \[(\d{3})\]>", out)
    return not codes or codes[-1].startswith("2")  # no response line: rule on its skip list


def send(a: dict, i: int, hook: str) -> int:
    path = f"/tmp/soar-backfill-replay-{os.getpid()}-{i}.alert"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(a, f)
    try:
        r = subprocess.run([INTEGRATION, path, "", hook, "debug"], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
        return 0 if delivered(r.returncode, r.stdout) else 1
    finally:
        os.remove(path)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("since")
    p.add_argument("until")
    p.add_argument("min_level", nargs="?", type=int, default=10)
    p.add_argument("--limit", type=int, default=BATCH)
    p.add_argument("--agent", default="")
    p.add_argument("--dry-run", action="store_true")
    o = p.parse_args()
    if not TS.match(o.since) or not TS.match(o.until):
        p.error("since and until must be UTC, YYYY-MM-DDTHH:MM:SS")
    hook = ""
    if not o.dry_run:
        try:
            with open(HOOK_FILE, encoding="utf-8") as fh:
                hook = fh.read().strip()
        except OSError:
            sys.exit(f"hook file {HOOK_FILE} missing or unreadable")
        if not hook:
            sys.exit("hook file is empty")

    picked = pick(o.since, o.until, o.min_level, o.agent)
    n = cut(picked, o.limit)
    print(f"backfill {o.since}..{o.until} level>={o.min_level}: {len(picked)} alert(s), this run {n}")
    failed = streak = 0
    for i, a in enumerate(picked[:n]):
        r = a["rule"]
        print("  %s %-10s %6s L%-2s %s" % (second(a), a.get("agent", {}).get("name", ""),
                                           r["id"], r["level"], r.get("description", "")[:70]), flush=True)
        if o.dry_run:
            continue
        rc = send(a, i, hook)
        if rc:  # Shuffle can time out once under load; the workflow folds a double send
            time.sleep(RETRY_AFTER)
            rc = send(a, i, hook)
        failed, streak = (failed + 1, streak + 1) if rc else (failed, 0)
        if rc:
            print("    not delivered")
        if streak == STOP_AFTER:
            first = i - STOP_AFTER + 1
            print(f"RESULT sent={i + 1 - failed} failed={failed} remaining={len(picked) - first} "
                  f"next={second(picked[first])}")
            return 0
        time.sleep(PAUSE)
    nxt = second(picked[n]) if n < len(picked) else "-"
    print(f"RESULT sent={0 if o.dry_run else n - failed} failed={failed} remaining={len(picked) - n} next={nxt}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
