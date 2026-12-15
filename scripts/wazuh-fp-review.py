"""False-positive review: which rules alert when nobody is attacking the lab.

usage: python wazuh-fp-review.py [--since 7d] [--min-level 7] [--attacker 10.10.40.10] [--top 40]

Aggregates alerts on the indexer (all of them, not a sample) by rule and agent, leaving out
  - rule-test injections (computer RULETEST-*),
  - anything that mentions an attacker address (KALI01, and the 192.0.2.0/24 test range),
  - the attack windows listed in ATTACK_WINDOWS (planned tests on the hosts themselves).
What remains is the noise an analyst would see on a normal day: each line is a tuning candidate
or a known benign source. Prints rule, level, count, agents, first/last seen, description.
"""
import argparse
import json
import os
import shlex
import sys
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("wps", os.path.join(HERE, "wazuh-push-groups.py"))
wps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wps)

# Planned attack runs (UTC) whose alerts do not carry the attacker address (host-side tests,
# DCSync replays from a compromised account...). From reports/attack-matrix.md and ops/changes/.
ATTACK_WINDOWS = [
    ("2026-12-07T09:40:00", "2026-12-07T09:43:00"),   # Phase 2 telemetry test: logon failures on WS01
    ("2026-12-07T20:30:00", "2026-12-07T22:30:00"),   # Phase 4 chain
    ("2026-12-08T08:10:00", "2026-12-08T08:20:00"),   # Phase 3 tests: EICAR, DMZ probing, SSH scan
    ("2026-12-09T21:30:00", "2026-12-09T21:50:00"),   # Phase 5 re-run (DCSync, service payload)
    ("2026-12-10T17:30:00", "2026-12-10T17:35:00"),   # SOAR test: SSH failures into SIEM01
    ("2026-12-11T19:20:00", "2026-12-11T20:30:00"),   # decoy, 100504-100506 planned tests, scenario 10
    ("2026-12-11T21:04:00", "2026-12-11T21:10:00"),   # scenario 11
]


def query(a) -> dict:
    must_not = [{"wildcard": {"data.win.system.computer": "RULETEST-*"}},
                {"wildcard": {"agent.name": "RULETEST-*"}},
                {"wildcard": {"location": "RULETEST-*"}}]
    for ip in a.attacker:
        must_not.append({"multi_match": {"query": ip, "type": "phrase", "lenient": True,
                                         "fields": ["data.srcip", "data.src_ip", "data.dest_ip",
                                                    "data.win.eventdata.ipAddress", "full_log"]}})
    must_not.append({"prefix": {"data.win.eventdata.ipAddress": "::ffff:192.0.2."}})
    for lo, hi in ATTACK_WINDOWS:
        must_not.append({"range": {"timestamp": {"gte": lo, "lte": hi}}})
    return {
        "size": 0,
        "query": {"bool": {"must": [{"range": {"timestamp": {"gte": f"now-{a.since}"}}},
                                    {"range": {"rule.level": {"gte": a.min_level}}}],
                           "must_not": must_not}},
        "aggs": {"rules": {"terms": {"field": "rule.id", "size": a.top},
                           "aggs": {"agents": {"terms": {"field": "agent.name", "size": 5}},
                                    "level": {"max": {"field": "rule.level"}},
                                    "first": {"min": {"field": "timestamp"}},
                                    "last": {"max": {"field": "timestamp"}},
                                    "desc": {"top_hits": {"size": 1, "_source": ["rule.description"]}}}}},
    }


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser()
    p.add_argument("--since", default="7d")
    p.add_argument("--min-level", type=int, default=7)
    p.add_argument("--attacker", action="append", default=None)
    p.add_argument("--top", type=int, default=40)
    a = p.parse_args()
    a.attacker = a.attacker or ["10.10.40.10"]
    b = wps.Box()
    user, pw = b.e["WAZUH_DASHBOARD_USER"], b.e["WAZUH_DASHBOARD_PASSWORD"]
    body = json.dumps(query(a))
    cmd = (f"curl -sk -u {shlex.quote(user + ':' + pw)} -H 'Content-Type: application/json' "
           f"https://localhost:9200/wazuh-alerts-*/_search -d {shlex.quote(body)}")
    _, o, _ = b.c.exec_command(cmd)
    res = json.loads(o.read().decode())
    if "error" in res:
        raise SystemExit(json.dumps(res["error"], indent=1)[:800])
    total = res["hits"]["total"]["value"]
    print(f"{total} alerts at level >= {a.min_level} in the last {a.since}, outside attacks and rule tests\n")
    print(f"{'rule':>6} {'lvl':>3} {'count':>6}  {'first (UTC)':16}  {'last (UTC)':16}  agents / description")
    for r in res["aggregations"]["rules"]["buckets"]:
        agents = ",".join(f"{x['key']}:{x['doc_count']}" for x in r["agents"]["buckets"])
        desc = r["desc"]["hits"]["hits"][0]["_source"]["rule"]["description"]
        print(f"{r['key']:>6} {int(r['level']['value']):>3} {r['doc_count']:>6}  "
              f"{r['first']['value_as_string'][:16]}  {r['last']['value_as_string'][:16]}  {agents}\n"
              f"{'':37}{desc[:120]}")


if __name__ == "__main__":
    main()
