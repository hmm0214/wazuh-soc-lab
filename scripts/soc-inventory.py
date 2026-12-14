"""Asset, agent and log source inventory for the SOCLAB customer (OPS O1).

usage: python soc-inventory.py [--stdout] [--out PATH]

Compares ops/assets.yaml (what the contract says is monitored) with what the SOC actually sees:
  agents      every agent registered on the manager: id, status, version, OS, groups, last keep-alive;
              an agent that is not in assets.yaml, or an asset whose agent is missing, is flagged
  log sources every expected source of every asset with the time of its last alert (14 days) and the
              number of alerts in 7 days; sources that raised no alert at all are flagged
  volume      alerts per agent in 7 days, by level band (L3-6, L7-9, L10+)
  scope       assets out of scope (assets.yaml `out_of_scope`) and agents nobody listed
Hosts are probed like the health check, so an asset that is off is reported as such, not as missing.

Writes ops/reports/inventory-YYYY-MM-DD.md. Reuses the SIEM helpers of soc-healthcheck.py.
Limit: the alerts index only holds events that matched a rule (logall is off), so "last seen" is the
last alert of a source, not its last event.
"""
import argparse
import datetime as dt
import importlib.util
import os
import re
import sys

import yaml

sys.stdout.reconfigure(encoding="utf-8")
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
spec = importlib.util.spec_from_file_location("hc", os.path.join(HERE, "soc-healthcheck.py"))
hc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hc)


def agents_detail(siem):
    _, out = siem.sh("/var/ossec/bin/agent_control -l")
    res = {}
    for m in re.finditer(r"ID: (\d+), Name: ([^,]+), IP: [^,]+, ([^\n]+)", out):
        aid, name, status = m.group(1), m.group(2).strip(), m.group(3).strip()
        if aid == "000":
            continue
        _, info = siem.sh(f"/var/ossec/bin/agent_control -i {aid}; /var/ossec/bin/agent_groups -s -i {aid}")
        f = lambda rx: (re.search(rx, info).group(1).strip() if re.search(rx, info) else "?")  # noqa: E731
        ka = f(r"Last keep alive:\s+(\d+)")
        res[name] = {"id": aid, "status": status, "version": f(r"Client version:\s+Wazuh (\S+)"),
                     "os": f(r"Operating system:\s+([^\n|]+)"), "groups": f(r"belongs to groups: ([^\n]+?)\.?$"),
                     "keepalive": (dt.datetime.fromtimestamp(int(ka), dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                                   if ka.isdigit() else "?")}
    return res


def last_seen(siem):
    q = {"size": 0, "query": {"range": {"timestamp": {"gte": "now-14d"}}},
         "aggs": {"a": {"terms": {"field": "agent.name", "size": 50},
                        "aggs": {"ch": {"terms": {"field": "data.win.system.channel", "size": 50},
                                        "aggs": {"l": {"max": {"field": "timestamp"}},
                                                 "w": {"filter": {"range": {"timestamp": {"gte": "now-7d"}}}}}},
                                 "loc": {"terms": {"field": "location", "size": 100},
                                         "aggs": {"l": {"max": {"field": "timestamp"}},
                                                  "w": {"filter": {"range": {"timestamp": {"gte": "now-7d"}}}}}},
                                 "grp": {"terms": {"field": "rule.groups", "size": 100},
                                         "aggs": {"l": {"max": {"field": "timestamp"}},
                                                  "w": {"filter": {"range": {"timestamp": {"gte": "now-7d"}}}}}}}}}}
    res = siem.es("wazuh-alerts-*/_search", q)
    out = {}
    for b in res["aggregations"]["a"]["buckets"]:
        for kind in ("ch", "loc", "grp"):
            for x in b[kind]["buckets"]:
                out[(b["key"], kind, x["key"])] = (x["l"]["value_as_string"], x["w"]["doc_count"])
    return out


def volume(siem):
    q = {"size": 0, "query": {"range": {"timestamp": {"gte": "now-7d"}}},
         "aggs": {"a": {"terms": {"field": "agent.name", "size": 50},
                        "aggs": {"lv": {"range": {"field": "rule.level",
                                                  "ranges": [{"from": 3, "to": 7}, {"from": 7, "to": 10},
                                                             {"from": 10}]}}}}}}
    res = siem.es("wazuh-alerts-*/_search", q)
    return {b["key"]: (b["doc_count"], [r["doc_count"] for r in b["lv"]["buckets"]])
            for b in res["aggregations"]["a"]["buckets"]}


def source_key(asset, src):
    agent = src.get("agent", asset.get("wazuh_agent"))
    if "wazuh_match" in src and src["wazuh_match"].startswith("rule.groups:"):
        return (agent or "wazuh-server", "grp", src["wazuh_match"].split(":", 1)[1])
    if "wazuh_match" in src and src["wazuh_match"] == "decoder.name:pf":
        return ("wazuh-server", "grp", "firewall")  # pf decoder; lab rules 100310-100312 group firewall
    if "location" in src:
        return (agent, "loc", src["location"])
    if src["source"].startswith("/") or src["source"] == "journald":
        return (agent, "loc", src["source"])
    return (agent, "ch", src["source"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stdout", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    inv = yaml.safe_load(open(os.path.join(REPO, "ops", "assets.yaml"), encoding="utf-8"))
    assets = inv["assets"]
    now = dt.datetime.now(dt.timezone.utc)
    now_local = dt.datetime.now()

    probe_rep = hc.Report()
    up = hc.check_hosts(probe_rep, assets)
    siem = hc.Siem()
    agents = agents_detail(siem)
    seen = last_seen(siem)
    vol = volume(siem)

    L = [f"# Inventory — {now_local:%Y-%m-%d}", "",
         f"Khách hàng: {inv.get('customer', 'SOCLAB')}. Sinh bởi `scripts/soc-inventory.py` lúc "
         f"{now_local:%Y-%m-%d %H:%M} (+07). Nguồn: `ops/assets.yaml`, Wazuh manager, indexer (alert 14 ngày).", ""]
    flags = []

    L += ["## 1. Tài sản trong phạm vi", "",
          "| Tài sản | IP | Vùng | Mức quan trọng | Thu log | Máy | Bảo trì |", "|---|---|---|---|---|---|---|"]
    for x in assets:
        ip = ", ".join(x["ip"]) if isinstance(x["ip"], list) else x["ip"]
        st = "chạy" if up.get(x["name"]) else ("tắt" if x["name"] in up else "không probe")
        m = x.get("maintenance")
        L.append(f"| {x['name']} | {ip} | {x.get('zone', '')} | {x.get('criticality', '')} | "
                 f"{x.get('collection', '')} | {st} | {m.get('reason', '') if m else ''} |")
        if not up.get(x["name"]) and x["name"] in up and not m:
            flags.append(f"{x['name']} tắt nhưng không có `maintenance`")
    L.append("")

    L += ["## 2. Agent trên manager", "",
          "| Agent | ID | Trạng thái | Phiên bản | OS | Nhóm | Keep-alive cuối | Trong inventory |",
          "|---|---|---|---|---|---|---|---|"]
    listed = {x.get("wazuh_agent") for x in assets if x.get("wazuh_agent")}
    for name, ag in sorted(agents.items(), key=lambda kv: kv[1]["id"]):
        ok = name in listed
        if not ok:
            flags.append(f"agent {name} ({ag['id']}) không có trong assets.yaml")
        L.append(f"| {name} | {ag['id']} | {ag['status']} | {ag['version']} | {ag['os']} | {ag['groups']} | "
                 f"{ag['keepalive']} | {'có' if ok else '**không**'} |")
    for name in sorted(listed - set(agents)):
        flags.append(f"tài sản khai báo agent {name} nhưng manager không có")
    L.append("")

    L += ["## 3. Nguồn log dự kiến", "",
          "| Tài sản | Nguồn | Alert cuối | Alert 7 ngày | Ngưỡng im lặng | Ghi chú |", "|---|---|---|---|---|---|"]
    for x in assets:
        for src in x.get("expected_logs", []):
            k = source_key(x, src)
            last, n7 = seen.get(k, (None, 0))
            lim = src.get("max_silence_min")
            note = ""
            if last:
                last_s = f"{last[:16].replace('T', ' ')} UTC ({hc.human_min(hc.ago(last, now))} trước)"
            else:
                last_s = "không có (14 ngày)"
                note = "chỉ sinh alert khi có sự kiện" if lim is None else "**chưa thấy**"
                if lim is not None:
                    flags.append(f"{x['name']} · {src['source']}: không có alert trong 14 ngày")
            L.append(f"| {x['name']} | {src['source']} | {last_s} | {n7} | "
                     f"{str(lim) + ' phút' if lim else '—'} | {note} |")
    L.append("")

    L += ["## 4. Khối lượng alert 7 ngày theo agent", "",
          "| Agent | Tổng | L3–6 | L7–9 | L10+ |", "|---|---|---|---|---|"]
    for name, (tot, bands) in sorted(vol.items(), key=lambda kv: -kv[1][0]):
        L.append(f"| {name} | {tot} | {bands[0]} | {bands[1]} | {bands[2]} |")
    L.append("")

    L += ["## 5. Ngoài phạm vi", "", "| Tài sản | IP | Vùng | Lý do |", "|---|---|---|---|"]
    for o in inv.get("out_of_scope", []):
        L.append(f"| {o['name']} | {o.get('ip', '')} | {o.get('zone', '')} | {o.get('reason', '')} |")
    L.append("")

    L += ["## 6. Cần xử lý", ""]
    L += [f"- {f}" for f in flags] or ["- Không có: inventory khớp với manager và mọi nguồn có ngưỡng đều đã thấy alert."]
    L.append("")
    text = "\n".join(L)
    if a.stdout:
        print(text)
        return 0
    path = a.out or os.path.join(REPO, "ops", "reports", f"inventory-{now_local:%Y-%m-%d}.md")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print(f"wrote {os.path.relpath(path, REPO)}; {len(flags)} item(s) to handle")
    return 1 if flags else 0


if __name__ == "__main__":
    sys.exit(main())
