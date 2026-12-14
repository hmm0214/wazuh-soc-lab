"""Run a raw OpenSearch query against the Wazuh alerts index on SIEM01 (threat hunting, Phase 8).

usage: python wazuh-query.py QUERY.json          (file)
       python wazuh-query.py - < QUERY.json      (stdin)
       python wazuh-query.py --agg FIELD [--q 'lucene query'] [--since 30d] [--size 50]
Prints the JSON response (hits and aggregations). The body goes to SIEM01 over SFTP, never on a
command line. Index: wazuh-alerts-* (alerts only: logall is off, so only events that matched a
rule at level >= 3 are searchable; see reports/hunts/README.md).
"""
import argparse
import importlib.util
import json
import os
import shlex
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("wps", os.path.join(HERE, "wazuh-push-groups.py"))
wps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wps)


def search(body: dict, box=None) -> dict:
    b = box or wps.Box()
    path = f"/tmp/soclab-q-{uuid.uuid4().hex}.json"
    s = b.c.open_sftp()
    with s.open(path, "w") as f:
        f.write(json.dumps(body))
    s.close()
    user, pw = b.e["WAZUH_DASHBOARD_USER"], b.e["WAZUH_DASHBOARD_PASSWORD"]
    cmd = (f"curl -sk -u {shlex.quote(user + ':' + pw)} -H 'Content-Type: application/json' "
           f"https://localhost:9200/wazuh-alerts-*/_search --data-binary @{path}; rm -f {path}")
    _, o, _ = b.c.exec_command(cmd)
    res = json.loads(o.read().decode())
    if "error" in res:
        raise SystemExit(json.dumps(res["error"], indent=1)[:1500])
    return res


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser()
    p.add_argument("file", nargs="?")
    p.add_argument("--agg", action="append", help="terms aggregation on FIELD (repeatable, nested in order)")
    p.add_argument("--q", default="*", help="Lucene query string")
    p.add_argument("--since", default="30d")
    p.add_argument("--size", type=int, default=50)
    a = p.parse_args()
    if a.file:
        body = json.load(sys.stdin if a.file == "-" else open(a.file, encoding="utf-8"))
    else:
        body = {"size": 0, "track_total_hits": True,
                "query": {"bool": {"must": [{"query_string": {"query": a.q}},
                                            {"range": {"timestamp": {"gte": f"now-{a.since}"}}}]}}}
        aggs, cur = {}, None
        for f in a.agg or []:
            node = {"terms": {"field": f, "size": a.size}}
            if cur is None:
                aggs["a"] = node
            else:
                cur["aggs"] = {"a": node}
            cur = node
        if aggs:
            body["aggs"] = aggs
    res = search(body)
    print(json.dumps({"total": res["hits"]["total"], "hits": [h["_source"] for h in res["hits"]["hits"]],
                      "aggregations": res.get("aggregations")}, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
