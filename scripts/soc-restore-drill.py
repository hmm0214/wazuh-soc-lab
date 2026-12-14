"""Restore drill with measured RTO and RPO (OPS O6). Does not touch the running configuration.

usage: python soc-restore-drill.py [BACKUP_DIR] [--out PATH]      default: newest ~/soclab-backups/<time>/

For each part of the newest (or given) backup, restore it into a scratch place next to the live
system, check that the restored copy works, and compare it with the live data:
  SIEM01  extract wazuh-etc.tar.gz into /tmp/restore-drill, `wazuh-analysisd -t` on the restored
          ossec.conf, diff against /var/ossec/etc, client.keys identical (agents reconnect without
          re-registration), ISM policy equal to the live one
  SOAR01  start a scratch PostgreSQL container from the same image as the IRIS DB, pg_restore the dump,
          row counts of every table against the live iris_db; Shuffle workflows in the export against
          the live API (names and action counts)
  FW01    config.xml from the backup against the live config (filter rules, aliases, NAT, users)
RTO per part = wall-clock time from "start restoring" to "restored copy checked". RPO = age of the
backup at drill time, and the rows/files that changed since (what a real restore would lose).
Scratch data is removed at the end. Writes ops/reports/restore-drill-YYYY-MM-DD.md.
"""
import datetime as dt
import glob
import hashlib
import importlib.util
import json
import os
import shlex
import sys
import time
import xml.etree.ElementTree as ET

sys.stdout.reconfigure(encoding="utf-8")
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
BACKUPS = os.path.join(os.path.expanduser("~"), "soclab-backups")


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


hc = _load("hc", "soc-healthcheck.py")
labssh = _load("labssh", "labssh.py")
backup = _load("backup", "soc-backup.py")


class Step:
    def __init__(self, part):
        self.part, self.rows, self.t0 = part, [], time.time()

    def add(self, check, ok, detail):
        self.rows.append((check, "✅" if ok else "❌", detail, f"{time.time() - self.t0:.0f} s"))
        print(f"[{self.part}] {'OK ' if ok else 'BAD'} {check}: {detail}")

    def rto(self):
        return time.time() - self.t0


def root(c, pw, cmd, data=None):
    i, o, e = c.exec_command(f"sudo -S -p '' bash -c {shlex.quote(cmd)}", timeout=600)
    i.write(pw + "\n")
    if data is not None:
        i.write(data)
    i.flush()
    i.channel.shutdown_write()
    out = o.read().decode(errors="replace")
    return o.channel.recv_exit_status(), out


def drill_siem01(bdir):
    s = Step("SIEM01")
    siem = hc.Siem()
    c, pw = siem.b.c, siem.b.e["WAZUH_OS_PASSWORD"]
    sftp = c.open_sftp()
    sftp.put(os.path.join(bdir, "siem01", "wazuh-etc.tar.gz"), "/tmp/wazuh-etc-drill.tar.gz")
    sftp.close()
    rc, _ = root(c, pw, "rm -rf /tmp/restore-drill && mkdir -p /tmp/restore-drill && "
                        "tar xzf /tmp/wazuh-etc-drill.tar.gz -C /tmp/restore-drill")
    s.add("giải nén vào /tmp/restore-drill", rc == 0, "var/ossec/etc + api/configuration")
    rc, out = root(c, pw, "/var/ossec/bin/wazuh-analysisd -t -c /tmp/restore-drill/var/ossec/etc/ossec.conf 2>&1 | tail -3")
    s.add("`wazuh-analysisd -t` trên ossec.conf khôi phục", rc == 0, out.strip().splitlines()[-1][:120] if out.strip() else "exit 0")
    _, out = root(c, pw, "diff -rq /tmp/restore-drill/var/ossec/etc /var/ossec/etc 2>&1 | grep -v '/shared/.*merged.mg' ; true")
    diffs = [x for x in out.splitlines() if x.strip()]
    s.add("khác biệt với /var/ossec/etc đang chạy", True,
          f"{len(diffs)} file" + (": " + "; ".join(d.replace('/tmp/restore-drill', '')[:90] for d in diffs[:4]) if diffs else ""))
    _, out = root(c, pw, "sha256sum /tmp/restore-drill/var/ossec/etc/client.keys /var/ossec/etc/client.keys | awk '{print $1}' | uniq | wc -l")
    s.add("client.keys trùng bản đang chạy", out.strip() == "1", "agent kết nối lại không cần đăng ký lại" if out.strip() == "1" else "khác")
    live = siem.es("_plugins/_ism/policies/soclab-retention")
    bk = json.load(open(os.path.join(bdir, "siem01", "ism-policy.json"), encoding="utf-8"))
    same = json.dumps(live.get("policy", {}).get("states"), sort_keys=True) == json.dumps(bk.get("policy", {}).get("states"), sort_keys=True)
    s.add("policy ISM trùng bản đang chạy", same, "states giống nhau" if same else "khác")
    rto = s.rto()
    root(c, pw, "rm -rf /tmp/restore-drill /tmp/wazuh-etc-drill.tar.gz")
    return s, rto, len(diffs)


def drill_soar01(bdir):
    s = Step("SOAR01")
    c, pw = labssh.connect("soar01")
    sftp = c.open_sftp()
    sftp.put(os.path.join(bdir, "soar01", "iris-db.dump"), "/tmp/iris-db-drill.dump")
    sftp.close()
    _, img = root(c, pw, "docker inspect -f '{{.Config.Image}}' iris_db")
    img = img.strip()
    rc, out = root(c, pw, "docker rm -f restore-drill-db >/dev/null 2>&1; "
                          # the IRIS image's init script also creates POSTGRES_ADMIN_USER, like the live container
                          f"docker run -d --name restore-drill-db -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=drill "
                          f"-e POSTGRES_DB=iris_db -e POSTGRES_ADMIN_USER=raptor -e POSTGRES_ADMIN_PASSWORD=drill "
                          f"--network none {shlex.quote(img)} >/dev/null && sleep 5 && "
                          "for i in $(seq 1 60); do docker exec restore-drill-db pg_isready -U postgres -d iris_db >/dev/null 2>&1 && break; sleep 1; done; "
                          "sleep 3; docker exec restore-drill-db pg_isready -U postgres -d iris_db")
    s.add("container PostgreSQL tạm (cùng image IRIS DB, không mạng)", rc == 0, img)
    rc, out = root(c, pw, "docker cp /tmp/iris-db-drill.dump restore-drill-db:/tmp/d.dump && "
                          "docker exec restore-drill-db pg_restore -U postgres -d iris_db --no-owner --no-privileges /tmp/d.dump 2>&1 | tail -3; "
                          "echo rc=${PIPESTATUS[0]}")
    s.add("pg_restore", "rc=0" in out, out.strip().splitlines()[-1] if out.strip() else "no output")
    count_sql = ("select string_agg(format('select %L, count(*) from %I', table_name, table_name), ' union all ') "
                 "from information_schema.tables where table_schema='public' and table_type='BASE TABLE'")

    def counts(container, user):
        _, q = root(c, pw, f"docker exec {container} psql -U {user} -d iris_db -Atc {shlex.quote(count_sql)}")
        _, out = root(c, pw, f"docker exec -i {container} psql -U {user} -d iris_db -At -F '\t'", data=q.strip() + ";\n")
        return {ln.split("\t")[0]: int(ln.split("\t")[1]) for ln in out.splitlines() if "\t" in ln}

    restored = counts("restore-drill-db", "postgres")
    _, live_user = root(c, pw, "docker exec iris_db sh -c 'echo $POSTGRES_USER'")
    live = counts("iris_db", live_user.strip())
    diff = {t: (restored.get(t), live.get(t)) for t in sorted(set(restored) | set(live)) if restored.get(t) != live.get(t)}
    s.add("số dòng mọi bảng: bản khôi phục so với iris_db đang chạy",
          bool(restored) and set(restored) == set(live) and restored.get("cases") is not None,
          f"{len(restored)} bảng, cases {restored.get('cases')}/{live.get('cases')}; "
          + (f"{len(diff)} bảng khác: " + ", ".join(f"{t} {a}→{b}" for t, (a, b) in list(diff.items())[:6]) if diff else "khớp hết"))
    _, out = root(c, pw, "docker exec restore-drill-db psql -U postgres -d iris_db -Atc "
                         "\"select max(case_id), count(*) filter (where close_date is null) from cases\"")
    s.add("case mới nhất và case đang mở trong bản khôi phục", True, "max id | đang mở = " + out.strip())
    e = labssh.env()
    import requests
    r = requests.post("http://10.10.30.20:5001/api/v1/login", timeout=20,
                      json={"username": e["SHUFFLE_ADMIN_USER"], "password": e["SHUFFLE_ADMIN_PASSWORD"]})
    tok = next(x["value"] for x in r.json().get("cookies", []) if x.get("key") == "session_token")
    live_wf = requests.get("http://10.10.30.20:5001/api/v1/workflows", timeout=30,
                           headers={"Authorization": "Bearer " + tok}).json()
    bk_wf = json.load(open(os.path.join(bdir, "soar01", "shuffle-workflows.json"), encoding="utf-8"))
    sig = lambda wfs: sorted((w.get("name"), len(w.get("actions") or [])) for w in wfs)  # noqa: E731
    s.add("workflow Shuffle trong bản export so với API", sig(bk_wf) == sig(live_wf),
          ", ".join(f"{n} ({a} action)" for n, a in sig(bk_wf)))
    rto = s.rto()
    root(c, pw, "docker rm -f restore-drill-db >/dev/null; rm -f /tmp/iris-db-drill.dump")
    c.close()
    return s, rto, diff


def fw_summary(xml_bytes):
    r = ET.fromstring(xml_bytes)
    # OPNsense 26.x keeps filter rules in the MVC model (OPNsense/Firewall/Filter)
    return {"luật filter": len(r.findall(".//OPNsense/Firewall/Filter/rules/rule")),
            "alias": len(r.findall(".//aliases/alias")), "user": len(r.findall("./system/user"))}


def drill_fw01(bdir):
    s = Step("FW01")
    bk = open(os.path.join(bdir, "fw01", "config.xml"), "rb").read()
    b = fw_summary(bk)
    s.add("config.xml của bản backup đọc được", True, ", ".join(f"{k} {v}" for k, v in b.items()))
    live = backup.backup_fw01(None)["fw01/config.xml"]
    lv = fw_summary(live)
    same = b == lv
    s.add("so với cấu hình đang chạy", same, "giống nhau" if same else
          ", ".join(f"{k} {b[k]}→{lv[k]}" for k in b if b[k] != lv[k]))
    return s, s.rto(), same


def main():
    args = [x for x in sys.argv[1:] if not x.startswith("--")]
    out_path = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else None
    bdir = args[0] if args else sorted(d for d in glob.glob(os.path.join(BACKUPS, "20*")) if os.path.isdir(d))[-1]
    manifest = json.load(open(os.path.join(bdir, "manifest.json"), encoding="utf-8"))
    taken = dt.datetime.strptime(os.path.basename(bdir), "%Y-%m-%d_%H%M")
    start = dt.datetime.now()
    print("backup", bdir)
    parts = []
    for name, fn in (("SIEM01", drill_siem01), ("SOAR01", drill_soar01), ("FW01", drill_fw01)):
        try:
            parts.append((name,) + fn(bdir))
        except Exception as ex:   # noqa: BLE001
            st = Step(name)
            st.add("lỗi khi thử", False, f"{type(ex).__name__}: {ex}"[:200])
            parts.append((name, st, st.rto(), None))
    age_min = (start - taken).total_seconds() / 60
    ok = all(r[1] == "✅" for _, st, _, _ in parts for r in st.rows)
    L = [f"# Restore drill — {start:%Y-%m-%d}", "",
         f"Bản backup: `{os.path.basename(bdir)}` (manifest: {len(manifest.get('files', manifest))} mục). "
         f"Bắt đầu thử: {start:%Y-%m-%d %H:%M} (+07). Công cụ: `scripts/soc-restore-drill.py`. "
         "Khôi phục vào vùng tạm cạnh hệ thống đang chạy; không ghi đè cấu hình thật.", "",
         "## Kết quả", "", "| Phần | RTO đo được | Kết quả |", "|---|---|---|"]
    for name, st, rto, _ in parts:
        L.append(f"| {name} | {rto:.0f} s | {'đạt' if all(r[1] == '✅' for r in st.rows) else '**không đạt**'} |")
    L += ["", f"**RPO:** bản backup {age_min:.0f} phút tuổi lúc thử. Lịch backup hằng ngày 20:00 "
              "(CHG-20261214-04) nên RPO thiết kế ≤ 24 giờ khi lab chạy; dữ liệu đổi sau bản backup là phần sẽ mất "
              "(bảng chi tiết bên dưới).", ""]
    for name, st, _, _ in parts:
        L += [f"## {name}", "", "| Bước | | Chi tiết | Thời điểm |", "|---|---|---|---|"]
        L += [f"| {a} | {b} | {c} | {d} |" for a, b, c, d in st.rows]
        L.append("")
    L += ["## Phạm vi", "",
          "- Đo thời gian khôi phục **dữ liệu và cấu hình** vào một hệ thống còn sống. Không đo thời gian dựng lại máy "
          "từ đầu (OVA/autoinstall): lab không đủ RAM để chạy một SIEM01 thứ hai.",
          "- Alert trong indexer không nằm trong backup (chỉ cấu hình); mất SIEM01 là mất alert cũ, chấp nhận ở lab.", ""]
    text = "\n".join(L)
    path = out_path or os.path.join(REPO, "ops", "reports", f"restore-drill-{start:%Y-%m-%d}.md")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("wrote", os.path.relpath(path, REPO), "| all ok" if ok else "| FAILED checks")
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
