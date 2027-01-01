"""Monthly operations report for the SOCLAB customer (OPS O10).

usage: python soc-monthly-report.py [--month YYYY-MM] [--stdout]

Builds ops/reports/monthly-YYYY-MM.md (template ops/templates/monthly-report.md) from records
that already exist, so every number can be traced back:
  scope        ops/assets.yaml (assets, agents, expected log sources)
  incidents    ops/incidents/OPS-INC-*.md (severity, MTTD/MTTR, log lost, status)
  changes      ops/changes/README.md (rows dated in the month, status, rollbacks)
  detection    SIEM01 daily alert archives: alerts by level, top rules at level >= 10, alerts per day
               (rule-test injections RULETEST-* left out)
  cases        DFIR-IRIS API on SOAR01, when it is running
  health       ops/reports/healthcheck-*.md of the month
  capacity     index size per day, disk, from the indexer
  open items   changes of the month not yet Verified/Closed -> section 7
  availability Uptime Kuma on SOAR01 (O4, setup-uptime-kuma.py): checks passed per monitor,
               when SOAR01 is running
A month in progress is labelled as such.
"""
import argparse
import datetime as dt
import glob
import importlib.util
import json
import os
import re
import shlex
import socket
import sys

import requests
import urllib3
import yaml

urllib3.disable_warnings()
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
TZ = dt.timezone(dt.timedelta(hours=7))


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def up(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=3):
            return True
    except OSError:
        return False


def md_table_fields(path):
    """Key/value table at the top of an ops record (| key | value |)."""
    out = {}
    for line in open(path, encoding="utf-8"):
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 2 and cells[0] and not set(cells[0]) <= set("-"):
            out[cells[0]] = cells[1]
    return out


def incidents(month):
    rows = []
    for p in sorted(glob.glob(os.path.join(REPO, "ops", "incidents", f"OPS-INC-{month.replace('-', '')}*.md"))):
        f = md_table_fields(p)
        title = open(p, encoding="utf-8").readline().split("—", 1)[-1].strip()
        sev = re.search(r"SEV\d", f.get("Mức độ", ""))
        mttd, _, mttr = f.get("MTTD / MTTR", "").partition("/")
        if not mttd:
            mttd, mttr = f.get("MTTD", ""), f.get("MTTR", "")
        rows.append({"id": os.path.basename(p)[:-3], "title": title, "sev": sev.group(0) if sev else "?",
                     "mttd": mttd.strip(), "mttr": mttr.strip(),
                     "lost": f.get("Khoảng log bị mất", "")[:90], "status": f.get("Trạng thái", "")})
    return rows


def changes(month):
    rows = []
    for line in open(os.path.join(REPO, "ops", "changes", "README.md"), encoding="utf-8"):
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 6 and cells[1].startswith(month):
            rows.append({"id": re.sub(r"\[([^]]+)\].*", r"\1", cells[0]), "title": cells[2],
                         "status": cells[4], "result": cells[5]})
    return rows


class Siem:
    def __init__(self):
        wps = _load("wps", "wazuh-push-groups.py")
        self.b = wps.Box()
        self.auth = self.b.e["WAZUH_DASHBOARD_USER"] + ":" + self.b.e["WAZUH_DASHBOARD_PASSWORD"]

    def es(self, path, body=None):
        cmd = (f"curl -sk -u {shlex.quote(self.auth)} -H 'Content-Type: application/json' "
               + shlex.quote("https://localhost:9200/" + path))
        if body is not None:
            cmd += " -d " + shlex.quote(json.dumps(body))
        _, o, _ = self.b.c.exec_command(cmd)
        return json.loads(o.read().decode(errors="replace"))


# Runs on SIEM01. The indexer keeps 14 days, so a month can only be counted from the daily
# archives. One archive can hold several days (the VM is suspended between sessions), so the
# neighbouring months are read too and every alert is placed by its own timestamp.
ARCHIVE_COUNT = r"""
import collections, datetime as dt, glob, gzip, json, sys
start, end = (dt.datetime.fromisoformat(a) for a in sys.argv[1:3])
days, levels, rules = collections.Counter(), collections.Counter(), {}
files = []
for m in (start - dt.timedelta(days=1), start + dt.timedelta(days=1), end + dt.timedelta(days=1)):
    d = m.strftime("/var/ossec/logs/alerts/%Y/%b/")
    plain = set(glob.glob(d + "ossec-alerts-*.json"))
    files += [f for f in plain | set(glob.glob(d + "ossec-alerts-*.json.gz")) if f[:-3] not in plain]
bad = 0
for f in sorted(set(files)):
    with (gzip.open if f.endswith(".gz") else open)(f, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                a = json.loads(line)
                t = dt.datetime.strptime(a["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")
            except (ValueError, KeyError):
                bad += 1
                continue
            if not start <= t < end:
                continue
            win = ((a.get("data") or {}).get("win") or {})
            names = (((win.get("system") or {}).get("computer")), (a.get("agent") or {}).get("name"), a.get("location"))
            if any(str(n or "").startswith("RULETEST-") for n in names):
                continue
            lv, rid = a["rule"]["level"], a["rule"]["id"]
            days[t.astimezone(start.tzinfo).date().isoformat()] += 1
            levels["0-6" if lv < 7 else "7-9" if lv < 10 else "10-11" if lv < 12 else "12-15"] += 1
            if lv >= 10:
                r = rules.setdefault(rid, [lv, 0, a["rule"].get("description", "")])
                r[0], r[1] = max(r[0], lv), r[1] + 1
top = sorted(([k] + v for k, v in rules.items()), key=lambda r: -r[2])[:12]
print(json.dumps({"days": days, "levels": levels, "top": top, "bad": bad}))
"""


def detection(siem, start, end):
    cmd = f"sudo -n python3 - {start.isoformat()} {end.isoformat()}"
    i, o, err = siem.b.c.exec_command(cmd)
    i.write(ARCHIVE_COUNT)
    i.channel.shutdown_write()
    out = o.read().decode(errors="replace")
    if not out.strip():
        raise RuntimeError("archive count failed: " + err.read().decode(errors="replace")[-300:])
    r = json.loads(out)
    if r["bad"]:
        print(f"{r['bad']} unreadable archive lines skipped", file=sys.stderr)
    days = list(r["days"].values())
    return {"total": sum(days),
            "levels": {k: r["levels"].get(k, 0) for k in ("0-6", "7-9", "10-11", "12-15")},
            "active_days": len(days), "per_day": sum(days) / len(days) if days else 0,
            "max_day": max(days) if days else 0, "top": [tuple(x) for x in r["top"]]}


def capacity(siem):
    idx = siem.es("_cat/indices/wazuh-alerts-*?h=index,store.size&bytes=b&format=json")
    sizes = sorted((i["index"], int(i["store.size"] or 0)) for i in idx)
    node = next(iter(siem.es("_nodes/stats/fs")["nodes"].values()))["fs"]["total"]
    total, free = node["total_in_bytes"], node["available_in_bytes"]
    recent = [s for _, s in sizes[-7:]]
    daily = sum(recent) / len(recent) if recent else 0
    return {"indices": len(sizes), "store": sum(s for _, s in sizes), "daily": daily,
            "used_pct": (total - free) / total, "total": total,
            "days_left": (0.85 * total - (total - free)) / daily if daily else None}


def cases(start, end):
    if not up("10.10.30.20", 443):
        return None
    e = _load("labssh", "labssh.py").env()
    s = requests.Session()
    s.verify = False
    r = s.post("https://10.10.30.20/api/v2/auth/login", timeout=20,
               json={"username": "administrator", "password": e["IRIS_ADMIN_PASSWORD"]})
    tok = r.json()["tokens"]
    tok = tok.get("access_token") or next(iter(tok.values()))
    s.headers["Authorization"] = "Bearer " + tok
    data = s.get("https://10.10.30.20/api/v2/cases", params={"per_page": 500}, timeout=30).json().get("data", [])
    month = [c for c in data if start.date().isoformat() <= (c.get("open_date") or "")[:10] < end.date().isoformat()]
    high = sum(1 for c in month if "[High]" in (c.get("case_name") or ""))
    closed = sum(1 for c in month if c.get("close_date"))
    return {"opened": len(month), "high": high, "closed": closed}


def health_reports(month):
    out = []
    for p in sorted(glob.glob(os.path.join(REPO, "ops", "reports", f"healthcheck-{month}-*.md"))):
        summary = next((l.strip() for l in open(p, encoding="utf-8") if l.startswith("🟢")), "")
        out.append((os.path.basename(p), summary))
    return out


# Runs on SOAR01 against the Kuma database (read-only). Kuma's own 24 h / 30 day figures are not
# used: they end when the report runs, not when the month ends, and the first beat after a
# suspended VM carries the whole gap as its duration. Counting checks avoids both.
KUMA_COUNT = r"""
import json, sqlite3, subprocess, sys
src = subprocess.check_output(["docker", "volume", "inspect", "uptime-kuma_kuma-data", "-f", "{{.Mountpoint}}"])
db = sqlite3.connect("file:" + src.decode().strip() + "/kuma.db?mode=ro", uri=True)
q = ("select m.name, sum(h.status = 1), sum(h.status = 0), sum(h.status = 2) from heartbeat h "
     "join monitor m on m.id = h.monitor_id where h.time >= ? and h.time < ? and h.status in (0, 1, 2) "
     "group by m.name order by m.name")
print(json.dumps(db.execute(q, sys.argv[1:3]).fetchall()))
"""


def availability(start, end):
    """Checks per monitor in the month [(name, up, down, pending)], or None when Kuma is not reachable."""
    if not up("10.10.30.20", 3005):
        return None
    utc = [t.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S") for t in (start, end)]
    c, pw = _load("labssh", "labssh.py").connect("soar01")
    i, o, err = c.exec_command(f"sudo -k -S -p '' python3 - '{utc[0]}' '{utc[1]}'")
    i.write(pw + "\n" + KUMA_COUNT)
    i.channel.shutdown_write()
    out = o.read().decode(errors="replace")
    if not out.strip():
        print("Kuma count failed:", err.read().decode(errors="replace")[-300:], file=sys.stderr)
        return None
    return json.loads(out)


def gib(b):
    return f"{b / 2**30:.1f} GiB" if b >= 2**30 else f"{b / 2**20:.0f} MiB"


def render(month, now, inv, inc, chg, det, cap, cs, hc, av=None):
    assets = inv["assets"]
    agents = [a for a in assets if a.get("wazuh_agent")]
    syslog = [a for a in assets if "syslog" in (a.get("collection") or "")]
    sources = sum(len(a.get("expected_logs", [])) for a in assets)
    timed = sum(1 for a in assets for s in a.get("expected_logs", []) if s.get("max_silence_min"))
    first, last = f"{month}-01", (now if now.strftime("%Y-%m") == month else None)
    partial = f" (tháng đang chạy, số liệu tới {now:%Y-%m-%d %H:%M})" if last else ""
    rollback = [c for c in chg if "rollback" in (c["status"] + " " + c["result"]).lower()]
    open_chg = [c for c in chg if not re.match(r"(Verified|Closed)", c["status"])]
    sev1 = [i for i in inc if i["sev"] == "SEV1"]

    L = [f"# Báo cáo vận hành tháng {month} — khách hàng SOCLAB", "",
         f"Sinh bằng `scripts/soc-monthly-report.py` lúc {now:%Y-%m-%d %H:%M} (+07){partial}. "
         "Mỗi con số lấy từ bản ghi trong `ops/` hoặc từ SIEM01 (số alert: file lưu theo ngày; dung lượng: indexer).", "",
         "## 1. Tóm tắt cho quản lý"]
    L.append(f"- Giám sát {len(assets)} tài sản ({len(agents)} có agent Wazuh, {len(syslog)} gửi syslog); "
             f"{len(inv.get('out_of_scope', []))} tài sản ngoài phạm vi.")
    if det:
        L.append(f"- {det['total']:,} alert trong {det['active_days']} ngày có dữ liệu; "
                 f"{det['levels'].get('12-15', 0):,} alert mức 12–15, {det['levels'].get('10-11', 0):,} mức 10–11.")
    if cs:
        L.append(f"- {cs['opened']} case được mở trên DFIR-IRIS trong tháng ({cs['high']} High): {cs['closed']} đã đóng, {cs['opened'] - cs['closed']} còn mở.")
    L.append(f"- {len(inc)} sự cố vận hành ({len(sev1)} SEV1), tất cả "
             f"{'đã đóng' if all(i['status'].startswith('Closed') for i in inc) else 'chưa đóng hết'}.")
    L.append(f"- {len(chg)} thay đổi có bản ghi, {len(rollback)} rollback; {len(open_chg)} chưa kiểm chứng xong (mục 7).")
    if cap:
        L.append(f"- Dung lượng: đĩa SIEM01 dùng {cap['used_pct']:.0%}, alert tăng ~{gib(cap['daily'])}/ngày, "
                 + ("còn hơn một năm" if cap["days_left"] > 365 else f"còn ~{cap['days_left']:.0f} ngày") + " tới ngưỡng 85 % (đo lúc sinh báo cáo)." if cap["days_left"] else "")

    L += ["", "## 2. Phạm vi giám sát", "| Chỉ số | Tháng này |", "|---|---|",
          f"| Tài sản trong phạm vi / có agent hoặc syslog | {len(assets)} / {len(agents) + len(syslog)} |",
          f"| Nguồn log dự kiến / có ngưỡng im lặng (đo được) | {sources} / {timed} |",
          f"| Ngoài phạm vi | {', '.join(o['name'] for o in inv.get('out_of_scope', []))} |"]

    L += ["", "## 3. Tính sẵn sàng"]
    if av is None:
        L.append("Uptime Kuma (SOAR01) không chạy lúc sinh báo cáo: chưa có số uptime.")
    else:
        L += ["Uptime Kuma trên SOAR01, kiểm mỗi 60 s, đo từ 2026-12-15 (CHG-20261215-01). Tỉ lệ = số lần kiểm đạt trên "
              "tổng số lần kiểm trong tháng, chỉ gồm lúc SOAR01 chạy; monitor của máy trong bảo trì có kế hoạch được tạm "
              "dừng. Lần thử lại là lần kiểm lỗi chưa đủ số lần để báo DOWN.",
              "", "| Dịch vụ | Lần kiểm | Đạt | DOWN | Thử lại | Tỉ lệ đạt |", "|---|---|---|---|---|---|"]
        L += [f"| {n} | {u + d + w:,} | {u:,} | {d} | {w} | {u / (u + d + w):.2%} |" for n, u, d, w in av]
    L += ["", "Lab bật VM theo nhu cầu do giới hạn RAM; các khoảng tắt có kế hoạch được ghi bằng "
          "`maintenance` trong `assets.yaml` (CHG-20261214-01).", "", "Health check trong tháng:"]
    L += [f"- {n}: {s}" for n, s in hc] or ["- (không có)"]

    L += ["", "## 4. Sự cố vận hành", "| ID | Mức | Tiêu đề | MTTD | MTTR | Log mất | Trạng thái |",
          "|---|---|---|---|---|---|---|"]
    L += [f"| {i['id']} | {i['sev']} | {i['title'][:70]} | {i['mttd']} | {i['mttr']} | {i['lost']} | {i['status'][:20]} |"
          for i in inc] or ["| — | | | | | | |"]

    L += ["", "## 5. Thay đổi", "| ID | Tiêu đề | Trạng thái | Kết quả |", "|---|---|---|---|"]
    L += [f"| {c['id']} | {c['title'][:110]} | {c['status']} | {c['result'][:90]} |" for c in chg]
    L.append(f"\nTổng: {len(chg)} change, {len(rollback)} có rollback (toàn phần hoặc một bước): "
             + (", ".join(c["id"] for c in rollback) or "không") + ".")

    L += ["", "## 6. Phát hiện và dung lượng"]
    if det:
        L += ["| Mức | Số alert |", "|---|---|"] + [f"| {k} | {v:,} |" for k, v in det["levels"].items()]
        L += ["", f"Trung bình {det['per_day']:,.0f} alert/ngày có dữ liệu, cao nhất {det['max_day']:,} (ngày tấn công thử).",
              "", "Rule mức ≥ 10 nhiều nhất:", "| Rule | Mức | Số | Mô tả |", "|---|---|---|---|"]
        L += [f"| {r} | {lv} | {n:,} | {d[:90]} |" for r, lv, n, d in det["top"]]
    if cap:
        L += ["", f"Index alert lúc sinh báo cáo (giữ 14 ngày): {cap['indices']}, tổng {gib(cap['store'])}; trung bình 7 ngày gần nhất "
                  f"{gib(cap['daily'])}/ngày; đĩa {cap['used_pct']:.0%} của {gib(cap['total'])}."]
    if cs is None:
        L.append("\nCase IRIS: SOAR01 không chạy lúc sinh báo cáo, chưa đếm.")
    else:
        L.append(f"\nCase IRIS được mở trong tháng: {cs['opened']} ({cs['high']} High); đã đóng {cs['closed']}, còn mở {cs['opened'] - cs['closed']}.")

    L += ["", "## 7. Kết quả, blocker, PIC, bước tiếp theo",
          "| Việc | Kết quả | Blocker | PIC | Bước tiếp theo |", "|---|---|---|---|---|"]
    L += [f"| {c['id']}: {c['title'][:70]} | {c['status']} | {c['result'][:80]} | SOC Ops | Hoàn tất kiểm chứng, đóng CHG |"
          for c in open_chg] or ["| — | Mọi change đã kiểm chứng | | | |"]
    return "\n".join(x for x in L if x is not None) + "\n"


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser()
    p.add_argument("--month", default=dt.datetime.now(TZ).strftime("%Y-%m"))
    p.add_argument("--stdout", action="store_true")
    a = p.parse_args()
    now = dt.datetime.now(TZ)
    y, m = map(int, a.month.split("-"))
    start = dt.datetime(y, m, 1, tzinfo=TZ)
    end = dt.datetime(y + (m == 12), m % 12 + 1, 1, tzinfo=TZ)
    inv = yaml.safe_load(open(os.path.join(REPO, "ops", "assets.yaml"), encoding="utf-8"))
    det = cap = None
    if up("10.10.30.10", 22):
        siem = Siem()
        det, cap = detection(siem, start, end), capacity(siem)
    text = render(a.month, now, inv, incidents(a.month), changes(a.month), det, cap,
                  cases(start, end), health_reports(a.month), availability(start, end))
    if a.stdout:
        print(text)
    else:
        path = os.path.join(REPO, "ops", "reports", f"monthly-{a.month}.md")
        open(path, "w", encoding="utf-8", newline="\n").write(text)
        print("wrote", os.path.relpath(path, REPO))


if __name__ == "__main__":
    main()
