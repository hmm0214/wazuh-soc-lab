"""Offline tests for configs/soar01/backfill/soar-backfill-replay.py.

usage: python tests/soar/test_backfill_replay.py
"""
import contextlib
import gzip
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import time
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
spec = importlib.util.spec_from_file_location(
    "replay", os.path.join(REPO, "configs", "soar01", "backfill", "soar-backfill-replay.py"))
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)


def alert(ts, n, level=10, agent="DC01"):
    return {"timestamp": ts + ".000+0000", "rule": {"level": level, "id": "100500", "description": "t"},
            "agent": {"name": agent}, "id": str(n)}


class Replay(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        replay.ALERT_DIR = self.tmp.name
        replay.HOOK_FILE = os.path.join(self.tmp.name, "hook")
        with open(replay.HOOK_FILE, "w") as f:
            f.write("https://hook.invalid")
        replay.PAUSE = replay.RETRY_AFTER = 0
        self.sent, self.broken, self.flaky = [], set(), set()

        def send(a, i, hook):
            if a["id"] in self.broken:
                return 1
            if a["id"] in self.flaky:
                self.flaky.remove(a["id"])
                return 1
            self.sent.append(a["id"])
            return 0
        replay.send = send

    def write(self, name, alerts, mtime, gz=False):
        d = os.path.join(self.tmp.name, "2026", "Dec")
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, name)
        with (gzip.open if gz else open)(path, "wt", encoding="utf-8") as f:
            f.writelines(json.dumps(a, separators=(",", ":")) + "\n" for a in alerts)
        t = replay.calendar.timegm(time.strptime(mtime, "%Y-%m-%dT%H:%M:%S"))
        os.utime(path, (t, t))
        return path

    def run_once(self, since, until, *extra):
        out = io.StringIO()
        sys.argv = ["replay", since, until, *extra]
        with contextlib.redirect_stdout(out):
            self.assertEqual(replay.main(), 0)
        last = out.getvalue().splitlines()[-1]
        return dict(re.findall(r"(\w+)=(\S+)", last))

    def drain(self, since, until):
        runs = 0
        while since != "-":
            since = self.run_once(since, until)["next"]
            runs += 1
            self.assertLess(runs, 50, "does not finish")
        return runs

    def test_large_window_sent_once_each(self):
        a = [alert(f"2026-12-15T12:{i // 180:02d}:{i // 3 % 60:02d}", i) for i in range(604)]
        self.write("ossec-alerts-15.json", a, "2026-12-15T23:00:00")
        self.assertGreater(self.drain("2026-12-15T11:00:00", "2026-12-15T18:00:00"), 10)
        self.assertEqual(self.sent, [str(i) for i in range(604)])

    def test_one_second_larger_than_a_batch(self):
        self.write("ossec-alerts-15.json", [alert("2026-12-15T12:00:00", i) for i in range(150)]
                   + [alert("2026-12-15T12:00:01", 150)], "2026-12-15T23:00:00")
        self.assertEqual(self.drain("2026-12-15T11:00:00", "2026-12-15T18:00:00"), 2)
        self.assertEqual(len(self.sent), 151)

    def test_midnight_gz_and_hard_link(self):
        self.write("ossec-alerts-14.json.gz", [alert("2026-12-14T23:59:50", 1)], "2026-12-15T00:00:05", gz=True)
        today = self.write("ossec-alerts-15.json", [alert("2026-12-15T00:00:10", 2)], "2026-12-15T00:01:00")
        os.link(today, os.path.join(self.tmp.name, "alerts.json"))
        self.drain("2026-12-14T23:59:00", "2026-12-15T00:01:00")
        self.assertEqual(self.sent, ["1", "2"])

    def test_filters(self):
        self.write("ossec-alerts-15.json", [
            alert("2026-12-15T12:00:00", 1, level=9), alert("2026-12-15T12:00:01", 2, agent="RULETEST-1"),
            alert("2026-12-15T12:00:02", 3), alert("2026-12-15T13:00:00", 4)], "2026-12-15T23:00:00")
        self.run_once("2026-12-15T12:00:00", "2026-12-15T12:30:00")
        self.assertEqual(self.sent, ["3"])

    def test_outage_during_replay_keeps_the_rest(self):
        self.write("ossec-alerts-15.json", [alert(f"2026-12-15T12:00:{i:02d}", i) for i in range(10)],
                   "2026-12-15T23:00:00")
        self.broken = {str(i) for i in range(4, 10)}
        r = self.run_once("2026-12-15T12:00:00", "2026-12-15T12:30:00")
        self.assertEqual((r["next"], r["sent"], r["remaining"]), ("2026-12-15T12:00:04", "4", "6"))

    def test_one_bad_alert_does_not_block(self):
        self.write("ossec-alerts-15.json", [alert(f"2026-12-15T12:00:{i:02d}", i) for i in range(5)],
                   "2026-12-15T23:00:00")
        self.broken = {"2"}
        r = self.run_once("2026-12-15T12:00:00", "2026-12-15T12:30:00")
        self.assertEqual((r["next"], r["failed"]), ("-", "1"))
        self.assertEqual(self.sent, ["0", "1", "3", "4"])

    def test_failed_once_is_retried(self):
        self.write("ossec-alerts-15.json", [alert(f"2026-12-15T12:00:{i:02d}", i) for i in range(3)],
                   "2026-12-15T23:00:00")
        self.flaky = {"1"}
        r = self.run_once("2026-12-15T12:00:00", "2026-12-15T12:30:00")
        self.assertEqual((r["failed"], self.sent), ("0", ["0", "1", "2"]))

    def test_http_error_is_not_delivered(self):
        line = "# Response received: <bound method Response.json of <Response [%d]>>\n"
        self.assertTrue(replay.delivered(0, line % 200))
        self.assertFalse(replay.delivered(0, line % 502))
        self.assertFalse(replay.delivered(1, ""))
        self.assertTrue(replay.delivered(0, "# Skipped rule\n"))

    def test_dry_run_sends_nothing(self):
        self.write("ossec-alerts-15.json", [alert("2026-12-15T12:00:00", 1)], "2026-12-15T23:00:00")
        self.run_once("2026-12-15T12:00:00", "2026-12-15T12:30:00", "--dry-run")
        self.assertEqual(self.sent, [])


if __name__ == "__main__":
    unittest.main()
