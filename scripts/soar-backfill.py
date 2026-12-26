"""Send Wazuh alerts raised while SOAR01 was down to Shuffle, through Wazuh's own integration.

usage: python soar-backfill.py --since 2026-12-11T19:30 [--until 2026-12-11T20:00] [--agent DC01]
                               [--min-level 10] [--dry-run]

When SOAR01 is offline, wazuh-integratord still calls the shuffle integration for every alert at
or above the configured level, the POST fails, and the alert never becomes a case. This script runs
/usr/local/sbin/soar-backfill-replay.py on SIEM01 (installed by setup-soar-backfill.py), the same
code the SOAR01 watchdog uses, without its batch limit. The workflow de-duplicates, so a repeated
alert folds into the open case. --dry-run only lists the alerts. The webhook URL stays on SIEM01.
"""
import argparse
import os
import shlex
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, run  # noqa: E402

REPLAY = "/usr/local/sbin/soar-backfill-replay.py"


def utc(value: str) -> str:
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M"):
        try:
            return datetime.strptime(value, fmt).strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            pass
    raise argparse.ArgumentTypeError("expected UTC time like 2026-12-11T19:30")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--since", required=True, type=utc, help="UTC, e.g. 2026-12-11T19:30")
    p.add_argument("--until", type=utc, default=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
                   help="UTC, default now")
    p.add_argument("--agent", default="")
    p.add_argument("--min-level", type=int, default=10)
    p.add_argument("--dry-run", action="store_true")
    a = p.parse_args()
    args = [REPLAY, a.since, a.until, str(a.min_level), "--limit", "0"]
    if a.agent:
        args += ["--agent", a.agent]
    if a.dry_run:
        args.append("--dry-run")
    c, pw = connect("siem01")
    return run(c, pw, "sudo " + shlex.join(args))


if __name__ == "__main__":
    sys.exit(main())
