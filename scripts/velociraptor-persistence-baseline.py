"""Collect the persistence set of hunt H3 from one endpoint and diff it against the baseline.

usage: python velociraptor-persistence-baseline.py HOST [--out DIR] [--base DIR] [--no-diff]

HOST: DC01 | WS01 | WEB01. Runs the same collections as H3 (velociraptor-collect.py), into
--out (default ~/soclab-backups/velociraptor/collections-YYYYMMDD), then
velociraptor-baseline-diff.py against --base (default ~/soclab-backups/velociraptor/collections,
the H3 baseline). Exit code of the diff: 0 identical, 1 differences to review.
"""
import argparse
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
COLLECT = os.path.join(HERE, "velociraptor-collect.py")
DIFF = os.path.join(HERE, "velociraptor-baseline-diff.py")
BASE = os.path.expanduser("~/soclab-backups/velociraptor/collections")

NTUSER = ["Windows.Registry.NTUser", "--timeout", "180",
          "--param", r"KeyGlob=Software\Microsoft\Windows\CurrentVersion\{Run,RunOnce,Policies\Explorer\Run}\*"]
WIN_CORE = ["Windows.Sys.StartupItems", "Windows.System.TaskScheduler", "Windows.System.Services",
            "Windows.Persistence.PermanentWMIEvents", "Windows.Sys.Users"]
# Windows.System.PowerShell never exits on its own: short timeout, results arrive before it
DC_PS = ("$d=[datetime]'2026-12-06'; Get-ADUser -Filter {whenCreated -ge $d} -Properties whenCreated,adminCount | "
         "ForEach-Object { 'NEWUSER,' + $_.SamAccountName + ',' + $_.Enabled + ',' + $_.whenCreated.ToString('s') + "
         "',' + $_.adminCount }; foreach ($g in 'Domain Admins','Enterprise Admins','Schema Admins','Administrators',"
         "'Remote Management Users') { Get-ADGroupMember $g | ForEach-Object { 'MEMBER,' + $g + ',' + "
         "$_.SamAccountName + ',' + $_.objectClass } }")
WS_PS = ("foreach ($m in ([ADSI]'WinNT://./Administrators').psbase.Invoke('Members')) { 'MEMBER,Administrators,' + "
         "$m.GetType().InvokeMember('AdsPath','GetProperty',$null,$m,$null) }; "
         "Get-LocalUser | ForEach-Object { 'LOCAL,' + $_.Name + ',' + $_.Enabled }; 'DONE'")
PLAN = {
    "dc01": [WIN_CORE + ["--timeout", "240"], NTUSER,
             ["Windows.System.PowerShell", "--timeout", "60", "--param", "Command=" + DC_PS]],
    "ws01": [WIN_CORE + ["--timeout", "240"], NTUSER,
             ["Windows.System.PowerShell", "--timeout", "60", "--param", "Command=" + WS_PS]],
    "web01": [["Linux.Sys.Crontab", "Linux.Sys.Services", "Linux.Ssh.AuthorizedKeys", "Linux.Sys.Users",
               "--timeout", "240"],
              ["Linux.Search.FileFinder", "--timeout", "120",
               "--param", "SearchFilesGlob=/etc/systemd/system/**/*.{service,timer,socket,path}",
               "--param", "Calculate_Hash=Y"]],
}
HOSTNAME = {"dc01": "DC01", "ws01": "WS01", "web01": "web01"}  # as the clients report themselves


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("host")
    p.add_argument("--out", default=os.path.expanduser("~/soclab-backups/velociraptor/collections-"
                                                       + time.strftime("%Y%m%d")))
    p.add_argument("--base", default=BASE)
    p.add_argument("--no-diff", action="store_true")
    a = p.parse_args()
    host = a.host.lower()
    if host not in PLAN:
        raise SystemExit(f"unknown host {a.host}; one of {', '.join(PLAN)}")
    for step in PLAN[host]:
        r = subprocess.run([sys.executable, COLLECT, HOSTNAME[host], *step, "--out", a.out])
        if r.returncode:
            # no rows: normal when nothing matches (DC01 has no user-hive Run values); a stalled
            # client also returns no rows, velociraptor-collect.py prints the hint in that case
            print(f"collection {step[0]}: no rows")
    if a.no_diff:
        return 0
    return subprocess.run([sys.executable, DIFF, a.base, a.out, HOSTNAME[host]]).returncode


if __name__ == "__main__":
    sys.exit(main())
