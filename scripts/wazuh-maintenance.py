"""Planned maintenance: one record for the health check and for the SIEM (OPS O3).

usage: python wazuh-maintenance.py                      sync assets.yaml -> SIEM01, print the list
       python wazuh-maintenance.py set HOST "reason" [--change CHG-...]
       python wazuh-maintenance.py clear HOST

`set`/`clear` edit the `maintenance:` line of HOST in ops/assets.yaml (comments are kept), then
sync. Sync writes /var/ossec/etc/lists/soclab-maintenance with the Wazuh agent name of every
asset in maintenance (keys "NAME" and "NAME->any", the two forms that appear in agent
disconnected / stopped messages), makes sure ossec.conf loads the list, checks the config with
wazuh-analysisd -t and restarts the manager only when the list changed (CDB lists are read at
start). Rules: configs/wazuh/manager/rules/soclab-ops.xml (100550-100552).

Then pauses/resumes the host's Uptime Kuma monitors on SOAR01 (setup-uptime-kuma.py sync).

Mark a host before suspending it, clear it after resume; otherwise its agent going offline
raises 100550 (level 12, SOAR case High + chat).
"""
import datetime as dt
import importlib.util
import io
import os
import re
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
ASSETS = os.path.join(REPO, "ops", "assets.yaml")
LIST = "/var/ossec/etc/lists/soclab-maintenance"
CONF_LINE = "<list>etc/lists/soclab-maintenance</list>"

_spec = importlib.util.spec_from_file_location("wps", os.path.join(HERE, "wazuh-push-groups.py"))
wps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wps)


def edit_assets(host: str, value):
    """Replace, add or remove the `maintenance:` line inside the block of asset `host`."""
    lines = open(ASSETS, encoding="utf-8").read().split("\n")
    start = next((i for i, l in enumerate(lines) if re.fullmatch(rf"  - name: {re.escape(host)}\s*", l)), None)
    if start is None:
        raise SystemExit(f"{host} is not an asset in ops/assets.yaml")
    end = next((i for i in range(start + 1, len(lines)) if not lines[i].startswith("    ")), len(lines))
    cur = next((i for i in range(start, end) if lines[i].startswith("    maintenance:")), None)
    new = f"    maintenance: {value}" if value else None
    if cur is not None:
        if new:
            lines[cur] = new
        else:
            del lines[cur]
    elif new:
        anchor = next((i for i in range(start, end) if lines[i].startswith("    probe:")), start)
        lines.insert(anchor + 1, new)
    open(ASSETS, "w", encoding="utf-8", newline="\n").write("\n".join(lines))


def wanted_keys() -> list:
    inv = yaml.safe_load(open(ASSETS, encoding="utf-8"))
    keys = []
    for a in inv["assets"]:
        if a.get("maintenance") and a.get("wazuh_agent"):
            keys += [a["wazuh_agent"], a["wazuh_agent"] + "->any"]
    return keys


def sync() -> None:
    keys = wanted_keys()
    # A CDB list must not be empty; the placeholder key matches no agent name.
    body = "".join(f"{k}:maintenance\n" for k in keys) or "__none__:placeholder\n"
    b = wps.Box()
    changed = b.put(body.encode(), LIST, mode="660")
    conf = b.sudo("cat /var/ossec/etc/ossec.conf")
    if CONF_LINE not in conf:
        b.sudo(f"cp -a /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak-maintenance && "
               f"sed -i '0,/<\\/ruleset>/s||    {CONF_LINE}\\n  </ruleset>|' /var/ossec/etc/ossec.conf")
        print("ossec.conf: list added to <ruleset>")
        changed = True
    if changed:
        b.sudo("/var/ossec/bin/wazuh-analysisd -t")
        b.sudo("systemctl restart wazuh-manager && sleep 5 && systemctl is-active wazuh-manager")
        print("wazuh-manager restarted")
    else:
        print("list unchanged")
    print("maintenance:", ", ".join(k for k in keys if "->" not in k) or "(none)")


def main() -> None:
    args = sys.argv[1:]
    if args and args[0] == "set":
        host, reason = args[1], args[2]
        change = args[args.index("--change") + 1] if "--change" in args else None
        value = f'{{since: {dt.date.today()}, reason: "{reason}"' + (f", change: {change}" if change else "") + "}"
        edit_assets(host, value)
    elif args and args[0] == "clear":
        edit_assets(args[1], None)
    elif args:
        raise SystemExit(__doc__)
    sync()
    sync_uptime()


def sync_uptime() -> None:
    """Pause/resume the host's Uptime Kuma monitors (setup-uptime-kuma.py sync), when reachable."""
    import subprocess
    try:
        r = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "setup-uptime-kuma.py"), "sync"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=120)
        lines = [x for x in r.stdout.splitlines() if "pause" in x or "resume" in x]
        print("uptime kuma:", "; ".join(lines) or ("no change" if r.returncode == 0 else "sync failed"))
    except Exception as ex:  # SOAR01 suspended: health check still covers the host
        print("uptime kuma: not reachable,", type(ex).__name__)


if __name__ == "__main__":
    main()
