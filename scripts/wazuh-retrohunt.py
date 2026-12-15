"""Retro-hunt: run a new custom rule's field patterns over the alerts already in the index.

usage: python wazuh-retrohunt.py RULE_ID [RULE_ID ...] [--since 14d] [--q 'lucene prefilter'] [--show 5]

Reads each rule from configs/wazuh/manager/rules/*.xml, takes its <field> conditions
(pcre2 or plain regex) and its <match>/<regex> if any, and tests them against every alert in
wazuh-alerts-* that has those fields. Reports how many past events the rule would have matched,
which rule claimed each of them at the time, on which agents, and when. Events injected by the
rule test harness (computer or location RULETEST-*) are skipped.

Limit: the index holds alerts only (logall off). An event that matched no rule at level >= 3
cannot be retro-hunted here; say so in the result.
"""
import argparse
import collections
import glob
import html
import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RULES = os.path.join(HERE, "..", "configs", "wazuh", "manager", "rules", "*.xml")
_spec = importlib.util.spec_from_file_location("wq", os.path.join(HERE, "wazuh-query.py"))
wq = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wq)


class Rule:
    """The parts of a Wazuh rule this script needs. Rule files are not strict XML (Wazuh accepts
    raw '&' and '<' in comments and patterns), so the block is read with regular expressions."""

    def __init__(self, rid: str, block: str):
        self.id = rid
        self.level = re.search(r'level="(\d+)"', block).group(1)
        d = re.search(r"<description>(.*?)</description>", block, re.S)
        self.description = html.unescape(d.group(1)) if d else ""
        self.fields = [(m.group(1), html.unescape(m.group(3)), "negate=\"yes\"" in m.group(2))
                       for m in re.finditer(r'<field name="([^"]+)"([^>]*)>(.*?)</field>', block, re.S)]
        self.match = [html.unescape(m) for m in re.findall(r"<match>(.*?)</match>", block, re.S)]
        self.regex = [html.unescape(m) for m in re.findall(r"<regex>(.*?)</regex>", block, re.S)]


def load_rule(rule_id: str):
    for path in glob.glob(RULES):
        text = re.sub(r"<!--.*?-->", "", open(path, encoding="utf-8").read(), flags=re.S)
        m = re.search(r'<rule id="%s"[^>]*>.*?</rule>' % re.escape(rule_id), text, re.S)
        if m:
            return Rule(rule_id, m.group(0)), os.path.basename(path)
    raise SystemExit(f"rule {rule_id} not found in {RULES}")


def conditions(rule):
    conds = [("data." + name, re.compile(rx), neg) for name, rx, neg in rule.fields]
    conds += [("full_log", re.compile(re.escape(m)), False) for m in rule.match]
    conds += [("full_log", re.compile(r), False) for r in rule.regex]
    if not conds:
        raise SystemExit(f"rule {rule.id} has no field/match condition to retro-hunt")
    return conds


def get(src: dict, dotted: str):
    cur = src
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur if isinstance(cur, str) else (None if cur is None else str(cur))


def fetch(fields, since, prefilter):
    must = [{"range": {"timestamp": {"gte": f"now-{since}"}}}] + [{"exists": {"field": f}} for f in fields]
    if prefilter:
        must.append({"query_string": {"query": prefilter}})
    body = {"size": 1000, "sort": [{"timestamp": "asc"}, {"_id": "asc"}],
            "query": {"bool": {"must": must,
                               "must_not": [{"prefix": {"data.win.system.computer": "RULETEST"}},
                                            {"prefix": {"location": "RULETEST"}}]}}}
    box = wq.wps.Box()
    while True:
        res = wq.search(body, box)
        hits = res["hits"]["hits"]
        for h in hits:
            yield h["_source"]
        if len(hits) < body["size"]:
            return
        body["search_after"] = hits[-1]["sort"]


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser()
    p.add_argument("rule_ids", nargs="+")
    p.add_argument("--since", default="14d")
    p.add_argument("--q", default="", help="extra Lucene prefilter")
    p.add_argument("--show", type=int, default=5, help="sample matches to print per rule")
    a = p.parse_args()
    for rid in a.rule_ids:
        rule, fname = load_rule(rid)
        conds = conditions(rule)
        fields = sorted({c[0] for c in conds if c[0] != "full_log"})
        scanned, hits = 0, []
        for src in fetch(fields, a.since, a.q):
            scanned += 1
            ok = True
            for field, rx, neg in conds:
                val = get(src, field) or ""
                if bool(rx.search(val)) == neg:
                    ok = False
                    break
            if ok:
                hits.append(src)
        print(f"== {rid} ({fname}) level {rule.level}: {rule.description}")
        print(f"   scanned {scanned} alerts with {', '.join(fields) or 'full_log'} over {a.since}; would match {len(hits)}")
        if hits:
            by_rule = collections.Counter(f"{h['rule']['id']} L{h['rule']['level']}" for h in hits)
            by_agent = collections.Counter(h.get("agent", {}).get("name", "?") for h in hits)
            print(f"   claimed at the time by: {dict(by_rule)}")
            print(f"   agents: {dict(by_agent)}; first {hits[0]['timestamp']}, last {hits[-1]['timestamp']}")
            for h in hits[: a.show]:
                print(f"   - {h['timestamp']} {h.get('agent', {}).get('name')} rule {h['rule']['id']}: "
                      f"{h['rule']['description'][:110]}")


if __name__ == "__main__":
    main()
