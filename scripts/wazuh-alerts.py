"""Search Wazuh alerts from the laptop (indexer API on SIEM01 via SSH; 9200 is not exposed).

usage: python wazuh-alerts.py [--since 15m] [--agent WS01] [--rule 60122] [--min-level 3]
                              [--text "word"] [--cmd "*EncodedCommand*"] [--field data.win.eventdata.image=*notepad*]
                              [--size 20] [--json]
--cmd / --field use case-insensitive wildcards on one field (good for paths and command lines).
Prints one line per alert: time, agent, rule id, level, description, key event fields.
Uses WAZUH_DASHBOARD_USER/PASSWORD from ../.env (the indexer admin account).
"""
import argparse
import json
import os
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("wps", os.path.join(os.path.dirname(os.path.abspath(__file__)), "wazuh-push-groups.py"))
wps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wps)


def build_query(a) -> dict:
    must = [{"range": {"timestamp": {"gte": f"now-{a.since}"}}},
            {"range": {"rule.level": {"gte": a.min_level}}}]
    if a.agent:
        must.append({"match": {"agent.name": a.agent}})
    if a.rule:
        must.append({"terms": {"rule.id": a.rule.split(",")}})
    if a.cmd:
        a.field = (a.field or []) + [f"data.win.eventdata.commandLine={a.cmd}"]
    for f in a.field or []:
        k, v = f.split("=", 1)
        must.append({"wildcard": {k: {"value": v, "case_insensitive": True}}})
    if a.text:
        must.append({"simple_query_string": {"query": a.text, "default_operator": "and"}})
    return {"size": a.size, "sort": [{"timestamp": "desc"}], "query": {"bool": {"must": must}}}


def short(src: dict) -> str:
    w = src.get("data", {}).get("win", {})
    sysd, ev = w.get("system", {}), w.get("eventdata", {})
    bits = []
    if sysd.get("eventID"):
        bits.append(f"EID {sysd['eventID']}")
    for k in ("targetUserName", "ipAddress", "image", "commandLine", "parentImage", "serviceName", "queryName"):
        if ev.get(k):
            v = ev[k] if len(ev[k]) < 90 else ev[k][:87] + "..."
            bits.append(f"{k}={v}")
    d = src.get("data", {})
    for k in ("srcip", "srcuser", "dstuser", "id", "url"):
        if d.get(k) and isinstance(d[k], str):
            v = d[k] if len(d[k]) < 110 else d[k][:107] + "..."
            bits.append(f"{k}={v}")
    r = src.get("rule", {})
    return (f"{src.get('timestamp', '')[:19]}  {src.get('agent', {}).get('name', ''):<12} "
            f"{r.get('id', ''):>6} L{r.get('level', '')}  {r.get('description', '')}\n      " + "  ".join(bits))


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--since", default="15m")
    p.add_argument("--agent")
    p.add_argument("--rule")
    p.add_argument("--min-level", type=int, default=0)
    p.add_argument("--text")
    p.add_argument("--cmd")
    p.add_argument("--field", action="append")
    p.add_argument("--json", action="store_true", help="print the full first alert")
    p.add_argument("--size", type=int, default=20)
    p.add_argument("--summary", action="store_true",
                   help="count alerts per agent + rule instead of listing them (fetches up to 1000)")
    p.add_argument("--skip-rule", action="append", default=[],
                   help="rule id to leave out of the summary, e.g. our own SSH logins (repeatable)")
    a = p.parse_args()
    if a.summary:
        a.size = max(a.size, 1000)
    b = wps.Box()
    user, pw = b.e["WAZUH_DASHBOARD_USER"], b.e["WAZUH_DASHBOARD_PASSWORD"]
    body = json.dumps(build_query(a))
    cmd = (f"curl -sk -u {shlex.quote(user + ':' + pw)} -H 'Content-Type: application/json' "
           f"https://localhost:9200/wazuh-alerts-*/_search -d {shlex.quote(body)}")
    i, o, e = b.c.exec_command(cmd)
    res = json.loads(o.read().decode())
    if "error" in res:
        raise SystemExit(json.dumps(res["error"], indent=1)[:800])
    hits = res["hits"]["hits"]
    print(f"{res['hits']['total']['value']} alerts (showing {len(hits)})")
    if a.summary:
        from collections import Counter
        cnt = Counter()
        for h in hits:
            s = h["_source"]
            r = s.get("rule", {})
            if r.get("id") in a.skip_rule:
                continue
            cnt[(s.get("agent", {}).get("name", "?"), r.get("id"), r.get("level"), r.get("description", ""))] += 1
        for (agent, rid, lvl, desc), n in sorted(cnt.items(), key=lambda kv: (-(kv[0][2] or 0), kv[0][0])):
            print(f"{n:5}x  {agent:13} {rid:>6} L{lvl:<3} {desc[:110]}")
        return
    for h in hits:
        print(short(h["_source"]))
    if a.json and hits:
        print(json.dumps(hits[0]["_source"], indent=1)[:4000])


if __name__ == "__main__":
    main()
