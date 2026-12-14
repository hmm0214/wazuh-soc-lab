"""Review persistence collected by velociraptor-collect.py and print what needs a look.

usage: python velociraptor-persistence-review.py HOST [HOST ...] [--dir DIR]

Reads <dir>/<HOST>/*.jsonl (default dir ~/soclab-backups/velociraptor/collections) and flags:
  services   created after the OS install day, or whose command line runs a shell, script host or
             echo/redirect, or whose binary is outside Windows / Program Files / ProgramData\\Microsoft
  tasks      outside \\Microsoft\\, or whose action is a shell / script host / LOLBin
  startup    every Run key and Startup folder entry except desktop.ini
  wmi        permanent event consumers other than the stock "SCM Event Log Consumer"
  linux      every cron line, systemd unit files under /etc newer than the OS image day
             (Linux.Search.FileFinder on /etc/systemd/system), authorized_keys, users with a login shell
Each section also prints its total so a clean result is visible as clean.
"""
import json
import os
import re
import sys

SHELL = re.compile(r"(?i)(\bcmd(\.exe)?\s*/[ckq]|%comspec%|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|"
                   r"certutil|bitsadmin|\becho\b.*>|\\temp\\|\\users\\public\\|appdata)")
# a stock \Microsoft\ task is only interesting if it runs a shell or touches a user-writable path
SHELL_STRICT = re.compile(r"(?i)(\bcmd(\.exe)?\s*/[ckq]|%comspec%|powershell|pwsh|mshta|\\temp\\|\\users\\public\\|appdata)")
SAFE_DIR = re.compile(r"(?i)^\"?(c:\\windows\\|c:\\program files( \(x86\))?\\|c:\\programdata\\microsoft\\|"
                      r"%systemroot%\\|%windir%\\|\\systemroot\\|system32\\|\\\?\?\\c:\\windows\\)")


def rows(folder: str, name: str) -> list[dict]:
    path = os.path.join(folder, name + ".jsonl")
    if not os.path.exists(path):
        return []
    return [json.loads(ln) for ln in open(path, encoding="utf-8") if ln.strip()]


def windows(folder: str) -> None:
    svc = rows(folder, "Windows.System.Services")
    if svc:
        install_day = min(s["Created"][:10] for s in svc if s.get("Created"))
        # Created after the install day alone is noisy (feature updates re-register stock services):
        # skip stock service hosts, keep everything else that is new (third-party installs show up)
        stock_host = re.compile(r"(?i)^\"?c:\\windows\\(system32|servicing)\\(svchost|lsass|dllhost|trustedinstaller|"
                                r"[a-z0-9]+(svc|service|srv))\.exe")
        flagged = [s for s in svc if ((s.get("Created") or "")[:10] > install_day
                                      and not stock_host.match(s.get("PathName") or ""))
                   or SHELL.search(s.get("PathName") or "")
                   or (s.get("PathName") and not SAFE_DIR.match(s["PathName"]))]
        print(f"services: {len(svc)} total, OS install day {install_day}, {len(flagged)} flagged")
        for s in sorted(flagged, key=lambda s: s.get("Created") or ""):
            print(f"  {(s.get('Created') or '?')[:19]}  {s['Name']:<28} {s.get('StartMode', ''):<8} "
                  f"{s.get('UserAccount') or '':<22} {(s.get('PathName') or '')[:110]}")
    tasks = rows(folder, "Windows.System.TaskScheduler__Analysis")
    if tasks:
        def stock(t):
            return t["TaskName"].lstrip("\\").lower().startswith("microsoft\\")
        flagged = [t for t in tasks if (not stock(t) and SHELL.search(f"{t.get('Command')} {t.get('Arguments')}"))
                   or (not stock(t) and not re.search(r"(?i)\\(microsoftedgeupdate|explorer|onedrivestandaloneupdater|"
                                                      r"onedrivelauncher)\.exe$", t.get("Command") or "")
                       and not t["TaskName"].lstrip("\\").startswith("SoftLanding\\"))
                   or SHELL_STRICT.search(f"{t.get('Command') or ''} {t.get('Arguments') or ''}")]
        print(f"tasks: {len(tasks)} total, {sum(1 for t in tasks if not stock(t))} outside \\Microsoft\\")
        print(f"  {len(flagged)} flagged (non-stock and not Edge update / Explorer, or running a shell)")
        for t in flagged:
            print(f"  {(t.get('Mtime') or '?')[:19]}  {t['TaskName']:<55} {t.get('UserId') or '':<22} "
                  f"{(t.get('Command') or t.get('ComHandler') or '')} {(t.get('Arguments') or '')[:80]}")
    start = [s for s in rows(folder, "Windows.Sys.StartupItems") if s.get("Name") != "desktop.ini"]
    print(f"startup items (Run keys, Startup folders): {len(start)}")
    for s in start:
        print(f"  {s['Name']:<28} {s.get('Enabled', ''):<9} {s['OSPath'][:70]}  {(s.get('Details') or '')[:80]}")
    wmi = rows(folder, "Windows.Persistence.PermanentWMIEvents")
    odd = [w for w in wmi if (w.get("ConsumerDetails") or {}).get("Name") != "SCM Event Log Consumer"]
    print(f"WMI permanent consumers: {len(wmi)} total, {len(odd)} not stock")
    for w in odd:
        print("  ", json.dumps(w.get("ConsumerDetails"), ensure_ascii=False)[:300])
    users = rows(folder, "Windows.Sys.Users")
    if users:
        print(f"local accounts (SAM): {len(users)}: " + ", ".join(u.get("Name", "?") for u in users))
    ps = "".join(r.get("Stdout") or "" for r in rows(folder, "Windows.System.PowerShell"))
    lines = [ln.strip() for ln in ps.splitlines() if ln.strip().startswith(("NEWUSER,", "MEMBER,", "LOCAL,"))]
    new = [ln.split(",") for ln in lines if ln.startswith("NEWUSER,")]
    if new:
        days = {}
        for n in new:
            days.setdefault(n[3][:10], []).append(n[1])
        first = min(days)
        print(f"domain accounts created since the window start: {len(new)}; on {first} (domain build): "
              f"{len(days[first])}")
        for d in sorted(days):
            if d != first:
                print(f"  {d}: " + ", ".join(days[d]))
    for ln in lines:
        if not ln.startswith("NEWUSER,"):
            print("  " + ln)


def linux(folder: str) -> None:
    cron = rows(folder, "Linux.Sys.Crontab__CronTabs")
    print(f"cron entries: {len(cron)}")
    for c in cron:
        print(f"  {c.get('_Source') or c.get('FullPath') or ''}  {c.get('User') or ''}  "
              f"{c.get('Minute', '')} {c.get('Hour', '')} {c.get('DayOfMonth', '')} {c.get('Month', '')} "
              f"{c.get('DayOfWeek', '')}  {(c.get('Command') or '')[:110]}")
    units = rows(folder, "Linux.Search.FileFinder")  # /etc/systemd/system/**/*.{service,timer,socket,path}
    if units:
        days = {}
        for u in units:
            days[(u.get("MTime") or "")[:10]] = days.get((u.get("MTime") or "")[:10], 0) + 1
        image_day = max(days, key=days.get)  # the OS image writes most links on one day
        new = sorted((u for u in units if (u.get("MTime") or "")[:10] > image_day), key=lambda u: u["MTime"])
        print(f"systemd unit files under /etc/systemd/system: {len(units)}, {len(new)} newer than the image day {image_day}")
        for u in new:
            print(f"  {u['MTime'][:19]}  {u['OSPath']}")
    keys = rows(folder, "Linux.Ssh.AuthorizedKeys")
    print(f"authorized_keys entries: {len(keys)}")
    for k in keys:
        print(f"  {k.get('OSPath') or k.get('FullPath') or ''}  {(k.get('KeyType') or '')}  {(k.get('Comment') or '')}")
    users = rows(folder, "Linux.Sys.Users")
    shells = [u for u in users if not re.search(r"(nologin|false|sync|halt|shutdown)$", u.get("Shell") or "")]
    print(f"users: {len(users)} total, {len(shells)} with a login shell: "
          + ", ".join(f"{u.get('User')}({u.get('Uid')})" for u in shells))


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:]
    base = os.path.expanduser("~/soclab-backups/velociraptor/collections")
    if "--dir" in args:
        i = args.index("--dir")
        base = args[i + 1]
        del args[i:i + 2]
    for host in args:
        folder = os.path.join(base, host)
        print(f"===== {host} =====")
        if any(n.startswith("Linux.") for n in os.listdir(folder)):
            linux(folder)
        else:
            windows(folder)
    return 0


if __name__ == "__main__":
    sys.exit(main())
