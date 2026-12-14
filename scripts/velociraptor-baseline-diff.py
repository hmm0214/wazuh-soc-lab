"""Diff two Velociraptor persistence collections (baseline vs. new) instead of reviewing full lists.

usage: python velociraptor-baseline-diff.py BASE_DIR NEW_DIR [HOST ...]

Each DIR holds <HOST>/<artifact>.jsonl as written by velociraptor-collect.py. Rows are matched on
a stable identity per artifact (service name, task path, registry value path, cron line, unit
path, ...) and compared only on the fields that define the persistence (command, path, account,
start mode, value data, file hash). Run state, PIDs, timestamps of the last run and other
fields that change on their own are ignored. Prints added / removed / changed entries per host
and artifact, then a one-line total. Exit code 1 when anything differs, 0 when identical.

Typical use: keep the hunt H3 collection as the baseline, collect again with
  velociraptor-collect.py HOST ... --out ~/soclab-backups/velociraptor/collections-YYYYMMDD
and diff the two folders. Review only what this prints; promote the new folder to baseline when
every difference is explained.
"""
import json
import os
import re
import sys

# artifact -> (identity fields, compared fields). Missing artifacts on either side are reported.
SPEC = {
    "Windows.System.Services": (["Name"], ["PathName", "AbsoluteExePath", "StartMode", "UserAccount",
                                           "ServiceDll", "FailureCommand"]),
    "Windows.System.TaskScheduler__Analysis": (["OSPath"], ["Command", "Arguments", "UserId", "RunLevel",
                                                           "LogonType", "ComHandler"]),
    "Windows.Sys.StartupItems": (["OSPath", "Name"], ["Details", "Enabled"]),
    "Windows.Registry.NTUser": (["OSPath"], ["Data"]),
    "Windows.Persistence.PermanentWMIEvents": (["Namespace", "ConsumerDetails", "FilterDetails"], []),
    # by SID: with the DC unreachable, domain accounts are listed by SID instead of name
    "Windows.Sys.Users": (["UUID"], []),
    # stdout arrives in chunks: compared line by line (see ps_lines)
    "Windows.System.PowerShell": (["Line"], []),
    "Linux.Search.FileFinder": (["OSPath"], ["Size", "MTime", "Hash"]),
    "Linux.Sys.Crontab__CronTabs": (["User", "Minute", "Hour", "DayOfMonth", "Month", "DayOfWeek",
                                     "Command", "Path"], []),
    "Linux.Sys.Crontab__CronScripts": (["OSPath"], ["Content"]),
    "Linux.Sys.Services": (["Unit"], ["Load", "Description"]),
    "Linux.Sys.Users": (["User"], ["Uid", "Shell", "Homedir"]),
}
SKIP = {"Linux.Sys.Crontab__Uploaded"}  # upload bookkeeping, content is in CronScripts
# Linux.Sys.Services lists loaded units only, so per-login instances come and go with SSH sessions.
# The unit files themselves are compared through Linux.Search.FileFinder.
IGNORE = {"Linux.Sys.Services": re.compile(r"^(user|user-runtime-dir)@\d+\.service$|^session-\d+\.scope$"),
          # stock folder settings file in every Startup folder (also skipped by the review script)
          "Windows.Sys.StartupItems": re.compile(r"(?i)\\desktop\.ini \| desktop\.ini$")}


def norm(v):
    return json.dumps(v, sort_keys=True, ensure_ascii=False) if isinstance(v, (dict, list)) else ("" if v is None else str(v))


def ps_lines(rows: list[dict]) -> list[dict]:
    """Data lines printed by the H3 PowerShell checks (MEMBER,/NEWUSER,/LOCAL,), one row each.
    LOCAL lines keep name and enabled flag only: the last logon time changes on its own."""
    out = []
    for r in rows:
        for line in (r.get("Stdout") or "").splitlines():
            line = line.strip()
            if line.startswith("LOCAL,"):
                line = ",".join(line.split(",")[:3])
            if line.startswith(("MEMBER,", "NEWUSER,", "LOCAL,")):
                out.append({"Line": line})
    return out


def load(path: str, ident: list[str]) -> dict:
    rows = [json.loads(ln) for ln in open(path, encoding="utf-8") if ln.strip()]
    if os.path.basename(path).startswith("Windows.System.PowerShell"):
        rows = ps_lines(rows)
    return {" | ".join(norm(r.get(k)) for k in ident): r for r in rows}


def short(v, n=140) -> str:
    s = norm(v).replace("\r", " ").replace("\n", " ")
    return s if len(s) <= n else s[:n] + "..."


def diff_host(base: str, new: str, host: str) -> int:
    count = 0
    names = sorted({f[:-6] for d in (base, new) if os.path.isdir(d) for f in os.listdir(d) if f.endswith(".jsonl")})
    for art in names:
        if art in SKIP:
            continue
        b, n = os.path.join(base, art + ".jsonl"), os.path.join(new, art + ".jsonl")
        if not (os.path.exists(b) and os.path.exists(n)):
            print(f"  {art}: only in {'baseline' if os.path.exists(b) else 'new'} collection")
            count += 1
            continue
        ident, fields = SPEC.get(art, (None, []))
        if ident is None:
            print(f"  {art}: no diff spec, skipped")
            continue
        old, cur = load(b, ident), load(n, ident)
        if art in IGNORE:
            old = {k: v for k, v in old.items() if not IGNORE[art].search(k)}
            cur = {k: v for k, v in cur.items() if not IGNORE[art].search(k)}
        added = sorted(cur.keys() - old.keys())
        removed = sorted(old.keys() - cur.keys())
        changed = [(k, f, old[k].get(f), cur[k].get(f)) for k in sorted(old.keys() & cur.keys())
                   for f in fields if norm(old[k].get(f)) != norm(cur[k].get(f))]
        print(f"  {art}: {len(old)} -> {len(cur)} rows, +{len(added)} -{len(removed)} ~{len(changed)}")
        for k in added:
            print(f"    + {short(k)}  {short({f: cur[k].get(f) for f in fields})}")
        for k in removed:
            print(f"    - {short(k)}")
        for k, f, o, c in changed:
            print(f"    ~ {short(k, 90)} {f}: {short(o, 70)} -> {short(c, 70)}")
        count += len(added) + len(removed) + len(changed)
    return count


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    base, new = (os.path.expanduser(p) for p in sys.argv[1:3])
    hosts = sys.argv[3:] or sorted(h for h in os.listdir(new) if os.path.isdir(os.path.join(new, h)))
    total = 0
    for h in hosts:
        bh = next((os.path.join(base, d) for d in os.listdir(base) if d.lower() == h.lower()), os.path.join(base, h))
        nh = next((os.path.join(new, d) for d in os.listdir(new) if d.lower() == h.lower()), os.path.join(new, h))
        print(f"== {h}")
        total += diff_host(bh, nh, h)
    print(f"total differences: {total}")
    sys.exit(1 if total else 0)


if __name__ == "__main__":
    main()
