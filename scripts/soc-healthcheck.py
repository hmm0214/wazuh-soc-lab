"""SOC health check for the SOCLAB customer (OPS O2).

usage: python soc-healthcheck.py [--stdout] [--out PATH] [--notify] [--quiet] [--scheduled]

Runs from the laptop (SOC zone), reads ops/assets.yaml and checks the live lab:
  hosts       TCP probe of each asset; a host that does not answer is red unless the asset
              carries a `maintenance` entry (planned suspend, RAM rotation) -> yellow
  coverage    computers in AD (DC01) that are not in assets.yaml
  agents      Wazuh agent status and version against the manager
  log sources last alert of each expected source (`max_silence_min`), only for hosts that are up
  agent buffer alerts in the last 24 h: 203/204 (events dropped) red, 202 alone (90 % full) yellow
  manager     Wazuh daemons, analysisd events_dropped, remoted discarded messages
  indexer     cluster health, unassigned shards, heap, disk use and days left before the
              85 % low watermark at the current daily growth
  ISM         retention policy attached to today's alerts index, oldest index age
  drift       rules, decoders and agent.conf on SIEM01 against the copies in git
  FW01        pf enabled, Suricata running, age of the ruleset, syslog session to SIEM01
  certificates days left on the HTTPS certificates (dashboard, FW01, IRIS)
  time        clock offset of each host against the laptop; chrony state on SIEM01
  backup      newest soc-backup.py run in the backup folder (OPS O6)

Writes ops/reports/healthcheck-YYYY-MM-DD.md (local date) with the template of
ops/templates/healthcheck-report.md and the changes since the previous report.
Exit code: 0 all green, 1 warnings only, 2 at least one red item.

--notify posts to the chat webhook (CHAT_WEBHOOK_URL in .env, the channel SOAR uses) when a red
item appears and when it clears. The red items of the last run are kept in
~/.soclab-healthcheck-state.json (outside the repo), so a scheduled run every few minutes pages
once per problem, not once per run. This covers what the SIEM cannot see by itself: a log source
that goes silent while its agent is still connected (agent offline is rule 100550, O3).

--scheduled (Windows Task Scheduler, every 15 minutes, pythonw; pushes a heartbeat to Uptime Kuma,
UPTIME_KUMA_PUSH_HEALTHCHECK in .env): does nothing while no lab VM
runs; otherwise behaves like --notify --quiet, writes the report to ~/soclab-ops-logs/ instead of
the repo and logs one line per run to ~/soclab-ops-logs/healthcheck.log. A lab VM that is running
but does not answer (SIEM01 hung) is still red.

Limit: log freshness is read from the alerts index (logall is off on SIEM01), so a source is
"seen" when one of its events raised an alert. Security and Sysmon on the Windows hosts alert
every few minutes; quieter sources have max_silence_min: null and are not timed.
"""
import argparse
import datetime as dt
import glob
import hashlib
import importlib.util
import json
import os
import re
import shlex
import socket
import ssl
import sys
import time

import requests
import yaml
from cryptography import x509

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


wps = _load("wps", "wazuh-push-groups.py")      # Box: SSH + sudo on SIEM01
labssh = _load("labssh", "labssh.py")           # SSH to fw01 / web01 / soar01
labps = _load("labps", "labps.py")              # WinRM to dc01 / ws01

G, Y, R = "🟢", "🟡", "🔴"
RANK = {G: 0, Y: 1, R: 2}
BACKUP_DIR = os.path.join(os.path.expanduser("~"), "soclab-backups")   # OPS O6, outside the repo
MANAGER_DAEMONS = ["wazuh-analysisd", "wazuh-remoted", "wazuh-logcollector", "wazuh-modulesd",
                   "wazuh-monitord", "wazuh-syscheckd", "wazuh-execd", "wazuh-db", "wazuh-authd",
                   "wazuh-integratord", "wazuh-apid"]
STOCK_FILES = {"local_rules.xml", "local_decoder.xml"}     # shipped with the OVA, not managed in git
CERTS = [("SIEM01", "Dashboard Wazuh", "10.10.30.10", 443),
         ("FW01", "Web GUI FW01", "10.10.30.254", 443),
         ("SOAR01", "DFIR-IRIS", "10.10.30.20", 443)]
SKEW_WARN, SKEW_CRIT = 10, 120      # seconds; Kerberos tolerates 300 s, timelines need far less
PROTECTED = (".opendistro-ism-config", ".opendistro-job-scheduler-lock")
LOG_DIR = os.path.join(os.path.expanduser("~"), "soclab-ops-logs")   # scheduled runs, outside the repo
LAB_VMS = ("FW01-OPNsense", "SIEM01-Wazuh", "DC01", "WS01", "WEB01", "SOAR01")
VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"


def lab_running():
    """True when at least one lab VM runs (vmrun list). Lab off = nothing to monitor."""
    import subprocess
    try:
        out = subprocess.run([VMRUN, "list"], capture_output=True, text=True, timeout=30,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
    except (OSError, subprocess.SubprocessError):
        return True     # cannot tell: check anyway
    return any(f"\\{v}\\" in out or f"/{v}/" in out for v in LAB_VMS)


def scheduled_output(name):
    """pythonw has no console: send stdout/stderr to a log file."""
    os.makedirs(LOG_DIR, exist_ok=True)
    if sys.stdout is None or sys.stderr is None:
        sys.stdout = sys.stderr = open(os.path.join(LOG_DIR, name), "a", encoding="utf-8", buffering=1)
STATE = os.path.join(os.path.expanduser("~"), ".soclab-healthcheck-state.json")
WATERMARK = 0.85                    # indexer low disk watermark


class Report:
    def __init__(self):
        self.rows = []

    def add(self, group, item, status, detail, action=""):
        self.rows.append((group, item, status, detail, action))

    def worst(self):
        return max((RANK[r[2]] for r in self.rows), default=0)


# ---------- remote helpers ----------

class Siem:
    def __init__(self):
        self.b = wps.Box()
        self.auth = self.b.e["WAZUH_DASHBOARD_USER"] + ":" + self.b.e["WAZUH_DASHBOARD_PASSWORD"]

    def sh(self, cmd):
        """Run as root, return (exit code, stdout). Does not raise."""
        i, o, _ = self.b.c.exec_command(f"sudo -S -p '' bash -c {shlex.quote(cmd)}")
        i.write(self.b.e["WAZUH_OS_PASSWORD"] + "\n")
        i.flush()
        out = o.read().decode(errors="replace")
        return o.channel.recv_exit_status(), out

    def es(self, path, body=None):
        cmd = (f"curl -sk -u {shlex.quote(self.auth)} -H 'Content-Type: application/json' "
               f"{shlex.quote('https://localhost:9200/' + path)}")
        if body is not None:
            cmd += " -d " + shlex.quote(json.dumps(body))
        _, o, _ = self.b.c.exec_command(cmd)
        raw = o.read().decode(errors="replace")
        try:
            return json.loads(raw)
        except ValueError:
            return raw


def tcp_open(ip, port, timeout=3):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def measure(fn):
    """Run fn() -> remote epoch seconds; return offset against the laptop clock (midpoint)."""
    t0 = time.time()
    remote = float(fn())
    t1 = time.time()
    return remote - (t0 + t1) / 2


def ssh_cmd(host, cmd):
    c, _ = labssh.connect(host)
    try:
        _, o, _ = c.exec_command(cmd, timeout=30)
        return o.read().decode(errors="replace")
    finally:
        c.close()


def ps_cmd(host, code):
    out, _, _ = labps.client(host).execute_ps(code)
    return out


def ago(ts_iso, now):
    t = dt.datetime.fromisoformat(ts_iso.replace("Z", "+00:00"))
    return (now - t).total_seconds() / 60


def human_min(m):
    m = max(m, 0)       # an alert indexed a moment after the query started
    if m < 90:
        return f"{m:.0f} phút"
    if m < 48 * 60:
        return f"{m / 60:.1f} giờ"
    return f"{m / 1440:.1f} ngày"


# ---------- checks ----------

def check_hosts(rep, assets):
    up = {}
    for a in assets:
        probes = a.get("probe", [])
        if not probes:
            continue
        open_ = [p for p in probes if tcp_open(p.split(":")[0], int(p.split(":")[1]))]
        up[a["name"]] = bool(open_)
        maint = a.get("maintenance")
        ref = f" ({maint['change']})" if maint and maint.get("change") else ""
        if open_:
            st, detail, act = G, "phản hồi: " + ", ".join(open_), ""
            if maint:
                st, act = Y, "Máy đã chạy lại: gỡ `maintenance` trong assets.yaml"
                detail += f"; vẫn đánh dấu bảo trì{ref}"
        elif maint:
            st, detail = Y, f"không phản hồi; đang bảo trì: {maint.get('reason', '')}{ref}"
            act = "Không mở sự cố; bật lại theo kế hoạch"
        else:
            st, detail = R, "không phản hồi " + ", ".join(probes) + "; không có bảo trì"
            act = "Kiểm tra máy; nếu tắt có kế hoạch thì ghi `maintenance` + CHG"
        rep.add("Máy", a["name"], st, detail, act)
    return up


def check_coverage(rep, assets, up):
    if not up.get("DC01"):
        rep.add("Coverage", "Máy trong AD", Y, "DC01 không chạy, bỏ qua", "Chạy lại khi DC01 bật")
        return
    names = {a["name"].upper() for a in assets} | {o["name"].upper() for o in OUT_OF_SCOPE}
    out = ps_cmd("dc01", "Get-ADComputer -Filter * | Select-Object -ExpandProperty Name")
    ad = sorted({line.strip().upper() for line in out.splitlines() if line.strip()})
    missing = [n for n in ad if n not in names]
    if missing:
        rep.add("Coverage", "Máy trong AD", R, f"{len(ad)} máy; không có trong inventory: {', '.join(missing)}",
                "Đưa vào assets.yaml + cài agent (O8), hoặc ghi lý do ngoài phạm vi")
    else:
        rep.add("Coverage", "Máy trong AD", G, f"{len(ad)} máy, đều có trong inventory: {', '.join(ad)}")


def parse_agents(siem):
    _, out = siem.sh("/var/ossec/bin/agent_control -l")
    agents = {}
    for m in re.finditer(r"ID: (\d+), Name: ([^,]+), IP: [^,]+, ([^\n]+)", out):
        if m.group(1) == "000":
            continue
        _, info = siem.sh(f"/var/ossec/bin/agent_control -i {m.group(1)}")
        ver = re.search(r"Client version:\s+Wazuh (v[\d.]+)", info)
        agents[m.group(2).strip()] = {"id": m.group(1), "status": m.group(3).strip(),
                                      "version": ver.group(1) if ver else "?"}
    return agents


def check_agents(rep, siem, assets, up, mgr_ver):
    agents = parse_agents(siem)
    for a in assets:
        name = a.get("wazuh_agent")
        if not name:
            continue
        ag = agents.get(name)
        if not ag:
            rep.add("Agent", name, R, "không đăng ký trên manager", "Cài/đăng ký agent (O8)")
            continue
        detail = f"{ag['id']} {ag['status']}, {ag['version']}"
        if ag["status"].startswith("Active"):
            st, act = G, ""
            if ag["version"] != mgr_ver:
                st, act = Y, f"Nâng agent lên {mgr_ver}"
                detail += f" (manager {mgr_ver})"
        elif ag["status"].startswith("Never"):
            st, act = R, "Agent chưa từng kết nối: kiểm cấu hình/mật khẩu đăng ký"
        elif up.get(a["name"]):
            st, act = R, "Máy chạy nhưng agent mất kết nối = mất log: kiểm dịch vụ agent, mạng 1514"
        elif a.get("maintenance"):
            st, act = Y, "Máy đang bảo trì"
        else:
            st, act = R, "Máy và agent đều tắt, không có bảo trì"
        rep.add("Agent", name, st, detail, act)
    known = {a.get("wazuh_agent") for a in assets}
    for name, ag in agents.items():
        if name not in known:
            rep.add("Agent", name, Y, f"{ag['id']} {ag['status']}: không có trong inventory",
                    "Thêm vào assets.yaml hoặc gỡ agent")
    return agents


def check_log_sources(rep, siem, assets, up, agents, now):
    q = {"size": 0, "query": {"range": {"timestamp": {"gte": "now-14d"}}},
         "aggs": {"a": {"terms": {"field": "agent.name", "size": 50},
                        "aggs": {"ch": {"terms": {"field": "data.win.system.channel", "size": 50},
                                        "aggs": {"l": {"max": {"field": "timestamp"}}}},
                                 "loc": {"terms": {"field": "location", "size": 100},
                                         "aggs": {"l": {"max": {"field": "timestamp"}}}}}}}}
    res = siem.es("wazuh-alerts-*/_search", q)
    last = {}
    for b in res["aggregations"]["a"]["buckets"]:
        for kind in ("ch", "loc"):
            for x in b[kind]["buckets"]:
                last[(b["key"], kind, x["key"])] = x["l"]["value_as_string"]
    for a in assets:
        for src in a.get("expected_logs", []):
            limit = src.get("max_silence_min")
            if limit is None:
                continue
            agent = src.get("agent", a.get("wazuh_agent"))
            if "location" in src:
                key = (agent, "loc", src["location"])
            elif src["source"].startswith("/") or src["source"] == "journald":
                key = (agent, "loc", src["source"])
            else:
                key = (agent, "ch", src["source"])
            item = f"{a['name']} · {src['source']}"
            agent_ok = agent == "wazuh-server" or agents.get(agent, {}).get("status", "").startswith("Active")
            if not up.get(a["name"]) or not agent_ok:
                why = "máy không chạy" if not up.get(a["name"]) else "agent mất kết nối (xem mục Agent)"
                rep.add("Nguồn log", item, Y if a.get("maintenance") or up.get(a["name"]) is False else R,
                        f"không đo: {why}", "")
                continue
            seen = last.get(key)
            if not seen:
                rep.add("Nguồn log", item, R, "không có alert nào trong 14 ngày",
                        "Kiểm kênh log trên máy và cấu hình localfile/syslog")
                continue
            m = ago(seen, now)
            st = G if m <= limit else R
            rep.add("Nguồn log", item, st, f"lần cuối {human_min(m)} trước (ngưỡng {limit} phút)",
                    "" if st == G else "Nguồn im lặng = nghi mất log: kiểm dịch vụ (Sysmon/Event Log), mở OPS-INC")


def check_buffer(rep, siem):
    q = {"size": 0, "query": {"bool": {"must": [{"range": {"timestamp": {"gte": "now-24h"}}},
                                                {"terms": {"rule.id": ["202", "203", "204"]}}]}},
         "aggs": {"a": {"terms": {"field": "agent.name", "size": 20},
                        "aggs": {"r": {"terms": {"field": "rule.id"}}}}}}
    res = siem.es("wazuh-alerts-*/_search", q)
    hits, dropped = [], False
    for b in res["aggregations"]["a"]["buckets"]:
        hits.append(b["key"] + ": " + ", ".join(f"{r['key']}×{r['doc_count']}" for r in b["r"]["buckets"]))
        dropped |= any(r["key"] in ("203", "204") for r in b["r"]["buckets"])
    if dropped:
        # 203 = queue full, 204 = flooded: events were dropped on the agent.
        rep.add("Agent", "Buffer agent (202/203/204, 24 h)", R, "; ".join(hits),
                "Agent đã rơi sự kiện: xem OPS-INC-20261208-02, kiểm EPS/client_buffer")
    elif hits:
        # 202 alone = queue reached 90 %, no events dropped (usually a backlog after resume).
        rep.add("Agent", "Buffer agent (202/203/204, 24 h)", Y, "; ".join(hits),
                "Hàng đợi chạm 90 %, chưa rơi sự kiện: đối chiếu thời điểm (resume, cập nhật gói); lặp lại thì kiểm EPS")
    else:
        rep.add("Agent", "Buffer agent (202/203/204, 24 h)", G, "không có cảnh báo đầy hàng đợi")


def check_manager(rep, siem):
    _, out = siem.sh("/var/ossec/bin/wazuh-control status")
    down = [d for d in MANAGER_DAEMONS if f"{d} is running" not in out]
    rep.add("Manager", "Dịch vụ Wazuh", R if down else G,
            ("không chạy: " + ", ".join(down)) if down else f"{len(MANAGER_DAEMONS)} dịch vụ cần thiết đang chạy",
            "Xem /var/ossec/logs/ossec.log, khởi động lại theo CHG" if down else "")
    _, a = siem.sh("cat /var/ossec/var/run/wazuh-analysisd.state /var/ossec/var/run/wazuh-remoted.state")
    val = lambda k: int(float(re.search(rf"^{k}='([\d.]+)'", a, re.M).group(1)))
    dropped, received, discarded = val("events_dropped"), val("events_received"), val("discarded_count")
    usage = float(re.search(r"^event_queue_usage='([\d.]+)'", a, re.M).group(1))
    st = R if dropped or discarded else (Y if usage > 0.7 else G)
    rep.add("Manager", "events_dropped / discarded", st,
            f"analysisd nhận {received}, rơi {dropped}; remoted bỏ {discarded}; hàng đợi {usage:.0%} "
            "(đếm từ lần khởi động manager gần nhất)",
            "" if st == G else "Manager quá tải: giảm EPS hoặc tăng queue, ghi OPS-INC")
    _, v = siem.sh("/var/ossec/bin/wazuh-control info -v")
    return v.strip()


def check_indexer(rep, siem):
    h = siem.es("_cluster/health")
    st = {"green": G, "yellow": Y, "red": R}.get(h.get("status"), R)
    detail = f"{h.get('status')}, {h.get('active_shards')} shard, {h.get('unassigned_shards')} chưa gán"
    act = ""
    if h.get("unassigned_shards"):
        shards = siem.es("_cat/shards?h=index,prirep,state&format=json")
        un = sorted({s["index"] + ("(replica)" if s["prirep"] == "r" else "(primary)")
                     for s in shards if s["state"] == "UNASSIGNED"})
        detail += ": " + ", ".join(un)
        if not all(u.endswith("(replica)") for u in un):
            st, act = R, "Shard primary chưa gán: dữ liệu không đọc/ghi được, xử lý ngay"
        elif all(u.startswith(PROTECTED) for u in un):
            act = ("Replica của index hệ thống được bảo vệ, không mất dữ liệu; đổi về 0 cần chứng chỉ "
                   "admin indexer (CHG-20261214-01)")
        else:
            act = "Cluster 1 node: replica không gán được → scripts/wazuh-ism.py đặt 0 replica"
    rep.add("Indexer", "Cluster health", st, detail, act)

    nodes = siem.es("_nodes/stats/jvm,fs")
    node = next(iter(nodes["nodes"].values()))
    heap = node["jvm"]["mem"]["heap_used_percent"]
    rep.add("Indexer", "Heap JVM", Y if heap > 85 else G, f"{heap}% đã dùng",
            "Heap cao kéo dài: tăng -Xmx hoặc giảm shard" if heap > 85 else "")

    fs = node["fs"]["total"]
    total, free = fs["total_in_bytes"], fs["available_in_bytes"]
    used = total - free
    idx = siem.es("_cat/indices/wazuh-alerts-*?h=index,store.size&bytes=b&format=json")
    sizes = sorted((i["index"], int(i["store.size"] or 0)) for i in idx)
    recent = [s for _, s in sizes[-7:]]
    daily = sum(recent) / len(recent) if recent else 0
    room = WATERMARK * total - used
    if daily:
        days = room / daily
        dst = R if days < 7 else Y if days < 30 else G
        ddetail = f"đĩa dùng {used / total:.0%} ({used / 2**30:.1f}/{total / 2**30:.0f} GiB); alert ~{daily / 2**20:.0f} MiB/ngày (trung bình {len(recent)} index gần nhất) → ~{days:.0f} ngày tới ngưỡng {WATERMARK:.0%}"
    else:
        dst, ddetail = G, f"đĩa dùng {used / total:.0%}"
    rep.add("Indexer", "Đĩa và dự báo đầy", dst, ddetail,
            "" if dst == G else "Giảm thời gian giữ (ISM) hoặc mở rộng đĩa")
    return sizes


def check_ism(rep, siem, sizes, now):
    today = "wazuh-alerts-4.x-" + now.strftime("%Y.%m.%d")
    ex = siem.es(f"_plugins/_ism/explain/{today}")
    pol = ex.get(today, {}).get("index.plugins.index_state_management.policy_id") or ex.get(today, {}).get("policy_id")
    if pol:
        rep.add("ISM", "Chính sách giữ log", G, f"{today} gắn policy {pol}")
    else:
        rep.add("ISM", "Chính sách giữ log", R, f"{today} không có policy ISM",
                "Gắn soclab-retention (scripts/wazuh-ism.py), kiểm ism_template")
    if sizes:
        oldest = sizes[0][0].rsplit("-", 1)[-1]
        age = (now.date() - dt.datetime.strptime(oldest, "%Y.%m.%d").date()).days
        rep.add("ISM", "Index cũ nhất", Y if age > 15 else G, f"{sizes[0][0]} ({age} ngày)",
                "ISM không xoá index quá 14 ngày: xem _plugins/_ism/explain" if age > 15 else "")


def file_hashes(paths):
    out = {}
    for p in paths:
        data = open(p, "rb").read().replace(b"\r", b"")
        out[p] = hashlib.sha256(data).hexdigest()
    return out


def check_drift(rep, siem):
    mgr = os.path.join(REPO, "configs", "wazuh", "manager")
    want = {}
    for p in glob.glob(os.path.join(mgr, "rules", "*.xml")):
        want["/var/ossec/etc/rules/" + os.path.basename(p)] = p
    for p in glob.glob(os.path.join(mgr, "decoders", "*.xml")):
        want["/var/ossec/etc/decoders/" + os.path.basename(p)] = p
    for p in glob.glob(os.path.join(REPO, "configs", "wazuh", "shared", "*", "agent.conf")):
        want[f"/var/ossec/etc/shared/{os.path.basename(os.path.dirname(p))}/agent.conf"] = p
    local = file_hashes(want.values())
    _, out = siem.sh("for f in /var/ossec/etc/rules/*.xml /var/ossec/etc/decoders/*.xml "
                     "/var/ossec/etc/shared/*/agent.conf; do printf '%s ' \"$f\"; "
                     "tr -d '\\r' < \"$f\" | sha256sum | cut -d' ' -f1; done")
    remote = dict(line.split(" ", 1) for line in out.strip().splitlines() if " " in line)
    remote = {k: v.strip() for k, v in remote.items()}
    diff = [k for k, p in want.items() if remote.get(k) != local[p]]
    extra = [k for k in remote if k not in want and os.path.basename(k) not in STOCK_FILES
             and not k.startswith("/var/ossec/etc/shared/default/")]
    if diff or extra:
        rep.add("Drift", "Rule, decoder, agent.conf so với git", Y,
                ("khác git: " + ", ".join(sorted(diff)) if diff else "")
                + ("; chỉ có trên SIEM01: " + ", ".join(sorted(extra)) if extra else ""),
                "Có thay đổi ngoài git: đưa vào git + CHG, hoặc cài lại từ git")
    else:
        rep.add("Drift", "Rule, decoder, agent.conf so với git", G, f"{len(want)} file khớp git")


def check_fw01(rep, siem, up, now):
    if not up.get("FW01"):
        return
    out = ssh_cmd("fw01", "sh -c 'pfctl -s info 2>/dev/null | head -1; echo ---; pgrep -f bin/suricata; "
                          "echo ---; stat -f %m /usr/local/etc/suricata/opnsense.rules/*.rules | sort -n | tail -1'")
    pf, sur, mtime = (x.strip() for x in out.split("---"))
    rep.add("FW01", "Packet filter", G if "Enabled" in pf else R, pf.split("  ")[0] or "không đọc được",
            "" if "Enabled" in pf else "pf tắt: firewall không lọc, xử lý ngay")
    rep.add("FW01", "Suricata", G if sur else R, f"PID {sur}" if sur else "không chạy",
            "" if sur else "Bật lại Services > Intrusion Detection, kiểm log")
    if mtime:
        # rule files are stamped with FW01's own clock; compare against it, not the laptop
        fw_now = float(ssh_cmd("fw01", "date -u +%s"))
        age = (fw_now - float(mtime)) / 86400
        rep.add("FW01", "Ruleset Suricata (ET)", Y if age > 14 else G, f"cập nhật {age:.0f} ngày trước",
                "Chạy cập nhật ruleset (Download & Update)" if age > 14 else "")
    _, ss = siem.sh("ss -Htn state established '( sport = :514 )' | grep -c 10.10.30.254 || true")
    n = int(ss.strip() or 0)
    # Packets on the wire, not alert age: FW01 sends syslog continuously, but most lines
    # (pass, single blocks) raise no alert, so a quiet network looks like a silent source.
    _, pk = siem.sh("timeout 30 tcpdump -nn -i any -c 5 'tcp port 514 and src host 10.10.30.254 "
                    "and tcp[tcpflags] & tcp-push != 0' 2>/dev/null | wc -l")
    p = int(pk.strip() or 0)
    st = G if n and p else R
    rep.add("FW01", "Syslog TCP 514 tới SIEM01", st, f"{n} phiên đang mở, {p} gói dữ liệu trong 30 s",
            "" if st == G else "FW01 không gửi syslog: kiểm System > Settings > Logging > Remote, mở OPS-INC")


def check_certs(rep, up):
    now = dt.datetime.now(dt.timezone.utc)
    for host, label, ip, port in CERTS:
        if not up.get(host):
            continue
        try:
            pem = ssl.get_server_certificate((ip, port), timeout=5)
        except OSError as e:
            rep.add("Chứng chỉ", label, R, f"không lấy được: {e}", "Kiểm dịch vụ HTTPS")
            continue
        cert = x509.load_pem_x509_certificate(pem.encode())
        days = (cert.not_valid_after_utc - now).days
        st = R if days < 7 else Y if days < 30 else G
        rep.add("Chứng chỉ", label, st, f"hết hạn {cert.not_valid_after_utc:%Y-%m-%d} (còn {days} ngày)",
                "" if st == G else "Gia hạn chứng chỉ, ghi CHG")


def check_time(rep, siem, up):
    probes = [("SIEM01", lambda: siem.sh("date -u +%s.%N")[1]),
              ("FW01", lambda: ssh_cmd("fw01", "date -u +%s")),
              ("DC01", lambda: ps_cmd("dc01", "[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()/1000")),
              ("WS01", lambda: ps_cmd("ws01", "[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()/1000")),
              ("WEB01", lambda: ssh_cmd("web01", "date -u +%s.%N")),
              ("SOAR01", lambda: ssh_cmd("soar01", "date -u +%s.%N"))]
    for host, fn in probes:
        if not up.get(host):
            continue
        try:
            off = measure(fn)
        except Exception as e:      # noqa: BLE001 - one unreachable host must not stop the report
            rep.add("Thời gian", host, Y, f"không đo được: {type(e).__name__}", "Kiểm truy cập quản trị")
            continue
        a = abs(off)
        st = R if a > SKEW_CRIT else Y if a > SKEW_WARN else G
        txt = f"{off:+.1f} s" if a < 3600 else f"{off / 3600:+.1f} giờ"
        fix = {"FW01": "FW01 giữ giờ lúc suspend, ntpd có thể mất hơn 1 giờ mới chỉnh: "
                       "`labssh.py fw01 \"pluginctl -s ntpd restart\"` (ops/sop/time-skew.md)",
               "DC01": "`w32tm /resync /force` trên DC01, xem ops/sop/time-skew.md"}.get(
            host, "Đồng bộ giờ (NTP), xem ops/sop/time-skew.md")
        rep.add("Thời gian", host, st, f"lệch {txt} so với laptop",
                "" if st == G else fix + "; log của máy này mang giờ sai trong khoảng lệch")
    _, tc = siem.sh("timedatectl show -p NTPSynchronized --value; chronyc -n sources | grep -c '^\\^\\*' || true")
    synced, sel = (tc.split() + ["", "0"])[:2]
    if synced != "yes" or sel == "0":
        rep.add("Thời gian", "SIEM01 chrony", Y, f"NTPSynchronized={synced}, nguồn được chọn: {sel}",
                "chrony không có nguồn hợp lệ: kiểm NTP ra Internet hoặc dùng FW01 làm nguồn")


def check_backup(rep, now):
    # only the runs of soc-backup.py (YYYY-MM-DD_HHMM); other folders there are manual copies
    files = [p for p in glob.glob(os.path.join(BACKUP_DIR, "20[0-9][0-9]-[0-9][0-9]-[0-9][0-9]_[0-9]*", "**", "*"),
                                  recursive=True)
             if os.path.isfile(p) and os.path.basename(p) != "manifest.json"]
    if not files:
        rep.add("Backup", "Lần gần nhất", R, "không có backup trong ~/soclab-backups",
                "Làm O6: backup FW01, Wazuh, IRIS, Shuffle và thử khôi phục")
        return
    newest = max(files, key=os.path.getmtime)
    age = (now.timestamp() - os.path.getmtime(newest)) / 86400
    st = R if age > 14 else Y if age > 7 else G
    rep.add("Backup", "Lần gần nhất", st, f"{age:.1f} ngày trước ({os.path.relpath(newest, BACKUP_DIR)})",
            "" if st == G else "Chạy backup (O6)")


# ---------- report ----------

def previous_statuses(path):
    prev = sorted(p for p in glob.glob(os.path.join(os.path.dirname(path), "healthcheck-*.md"))
                  if os.path.abspath(p) != os.path.abspath(path))
    if not prev:
        return None, {}
    out = {}
    for line in open(prev[-1], encoding="utf-8"):
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 4 and cells[2] in RANK:
            out[(cells[0], cells[1])] = cells[2]
    return os.path.basename(prev[-1]), out


def render(rep, now_local, running, path):
    count = {s: sum(1 for r in rep.rows if r[2] == s) for s in (G, Y, R)}
    urgent = [f"{r[0]} · {r[1]}: {r[4]}" for r in rep.rows if r[2] == R and r[4]]
    due = {R: now_local.strftime("%Y-%m-%d"), Y: (now_local + dt.timedelta(days=7)).strftime("%Y-%m-%d"), G: ""}
    lines = [f"# Health check — {now_local:%Y-%m-%d}", "",
             f"Phạm vi: khách hàng SOCLAB. Người thực hiện: SOC Ops (`scripts/soc-healthcheck.py`). "
             f"Thời điểm: {now_local:%Y-%m-%d %H:%M} (+07). Máy đang chạy lúc kiểm tra: {', '.join(running) or 'không'}.",
             "", "## Tóm tắt",
             f"{G} {count[G]} · {Y} {count[Y]} · {R} {count[R]}.", ""]
    if urgent:
        lines += ["Việc cần làm ngay:"] + [f"- {u}" for u in urgent] + [""]
    lines += ["| Nhóm | Hạng mục | Trạng thái | Chi tiết | Hành động khắc phục | Người | Hạn |",
              "|---|---|---|---|---|---|---|"]
    for g, item, st, detail, act in rep.rows:
        esc = lambda s: s.replace("|", "\\|")
        lines.append(f"| {g} | {esc(item)} | {st} | {esc(detail)} | {esc(act)} | "
                     f"{'SOC Ops' if act else ''} | {due[st] if act else ''} |")
    prev_name, prev = previous_statuses(path)
    lines += ["", "## Thay đổi từ lần trước"]
    if not prev_name:
        lines.append("Lần kiểm tra đầu tiên.")
    else:
        changed = [f"- {g} · {i}: {prev[(g, i)]} → {st}" for g, i, st, _, _ in rep.rows
                   if (g, i) in prev and prev[(g, i)] != st]
        new = [f"- {g} · {i}: mới ({st})" for g, i, st, _, _ in rep.rows if (g, i) not in prev]
        lines.append(f"So với {prev_name}:")
        lines += changed + new or ["- Không đổi."]
    lines += ["", "## Giới hạn",
              "Độ tươi của nguồn log đo bằng alert trong index (SIEM01 tắt logall): nguồn chỉ được tính "
              "là còn gửi khi có sự kiện sinh alert. Nguồn có `max_silence_min: null` không đo."]
    return "\n".join(lines) + "\n"


OUT_OF_SCOPE = []


def notify(rep, now_local, path):
    """Chat message for red items that are new since the last run, and for those that cleared."""
    reds = {f"{g} · {i}": f"{d} → {a}" if a else d for g, i, st, d, a in rep.rows if st == R}
    try:
        before = json.load(open(STATE, encoding="utf-8"))
    except (OSError, ValueError):
        before = {}
    new = {k: v for k, v in reds.items() if k not in before}
    gone = [k for k in before if k not in reds]
    json.dump(reds, open(STATE, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    if not new and not gone:
        return "no change"
    lines = [f"[Health check SOCLAB {now_local:%Y-%m-%d %H:%M}] {len(reds)} mục đỏ"]
    lines += [f"🔴 MỚI {k}: {v}"[:300] for k, v in new.items()]
    lines += [f"✅ HẾT {k}" for k in gone]
    lines.append(f"Báo cáo: ops/reports/{os.path.basename(path)}")
    url = wps.env().get("CHAT_WEBHOOK_URL", "")
    if not url.startswith("https://"):
        return "no CHAT_WEBHOOK_URL"
    msg = "\n".join(lines)[:1900]
    r = requests.post(url, json={"content": msg, "text": msg}, timeout=15)
    return f"sent ({len(new)} new, {len(gone)} cleared)" if r.ok else f"error {r.status_code}"


def heartbeat(rep) -> str:
    """Push to Uptime Kuma (O4): a scheduled run that stops pushing = the health check is dead."""
    url = wps.env().get("UPTIME_KUMA_PUSH_HEALTHCHECK", "")
    if not url:
        return "no UPTIME_KUMA_PUSH_HEALTHCHECK"
    n = {s: sum(1 for r in rep.rows if r[2] == s) for s in (G, Y, R)}
    try:
        r = requests.get(url, params={"status": "up", "msg": f"green {n[G]} yellow {n[Y]} red {n[R]}",
                                      "ping": ""}, timeout=10)
        return "sent" if r.ok and r.json().get("ok") else f"error {r.status_code}"
    except requests.RequestException as ex:   # SOAR01 suspended
        return f"not reachable ({type(ex).__name__})"


def main():
    if "--scheduled" in sys.argv:
        scheduled_output("healthcheck.log")
        if not lab_running():
            return 0
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser()
    p.add_argument("--stdout", action="store_true", help="print the report, do not write a file")
    p.add_argument("--out")
    p.add_argument("--notify", action="store_true", help="chat message for new / cleared red items")
    p.add_argument("--quiet", action="store_true", help="print one summary line (scheduled runs)")
    p.add_argument("--scheduled", action="store_true", help="Task Scheduler mode, see the docstring")
    a = p.parse_args()
    if a.scheduled:
        a.notify = a.quiet = True
    inv = yaml.safe_load(open(os.path.join(REPO, "ops", "assets.yaml"), encoding="utf-8"))
    assets = inv["assets"]
    OUT_OF_SCOPE.extend(inv.get("out_of_scope", []))
    now = dt.datetime.now(dt.timezone.utc)
    now_local = now.astimezone(dt.timezone(dt.timedelta(hours=7)))
    base = LOG_DIR if a.scheduled else os.path.join(REPO, "ops", "reports")
    path = a.out or os.path.join(base, f"healthcheck-{now_local:%Y-%m-%d}.md")

    rep = Report()
    up = check_hosts(rep, assets)
    if not up.get("SIEM01"):
        rep.add("Manager", "SIEM01", R, "SIEM01 không chạy: không kiểm được agent, log, indexer",
                "Bật SIEM01")
    else:
        siem = Siem()
        mgr_ver = check_manager(rep, siem)
        agents = check_agents(rep, siem, assets, up, mgr_ver)
        check_buffer(rep, siem)
        check_log_sources(rep, siem, assets, up, agents, now)
        sizes = check_indexer(rep, siem)
        check_ism(rep, siem, sizes, now)
        check_drift(rep, siem)
        check_fw01(rep, siem, up, now)
        check_time(rep, siem, up)
    check_coverage(rep, assets, up)
    check_certs(rep, up)
    check_backup(rep, now)

    order = ["Máy", "Coverage", "Agent", "Nguồn log", "Manager", "Indexer", "ISM", "Drift", "FW01",
             "Chứng chỉ", "Thời gian", "Backup"]
    rep.rows.sort(key=lambda r: order.index(r[0]) if r[0] in order else len(order))
    running = [n for n, v in up.items() if v]
    text = render(rep, now_local, running, path)
    if a.stdout:
        print(text)
    else:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "w", encoding="utf-8", newline="\n").write(text)
        if a.quiet:
            print(f"{now_local:%Y-%m-%d %H:%M} " + " ".join(
                f"{s}{sum(1 for r in rep.rows if r[2] == s)}" for s in (G, Y, R)))
        else:
            print(f"wrote {os.path.relpath(path, REPO)}")
            print(text.split("\n## Thay đổi")[0].split("| Nhóm")[0])
    if a.notify:
        print("notify:", notify(rep, now_local, path))
    if a.scheduled:
        print("heartbeat:", heartbeat(rep))
    # Task Scheduler shows any non-zero code as a failed run: there, 0 means "ran to the end"
    # and the colours live in the report and the chat message.
    return 0 if a.scheduled else rep.worst()


if __name__ == "__main__":
    sys.exit(main())
