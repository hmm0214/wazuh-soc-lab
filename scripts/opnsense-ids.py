"""Configure Suricata (Services > Intrusion Detection) on FW01 for Phase 3.

usage: python opnsense-ids.py apply     (settings + rulesets + download rules + restart)
       python opnsense-ids.py status    (service status, enabled rulesets, last alerts)

IDS mode only (pcap, no blocking) on CORP, DMZ and ATTACK. Alerts also go to syslog
in EVE JSON format ("syslog_eve"), which the remote syslog target ships to Wazuh.
Safe to re-run.
"""
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("opn", os.path.join(HERE, "opnsense-config.py"))
opn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(opn)

# opt1 = CORP, opt2 = DMZ, opt3 = ATTACK (lan = SOC is not inspected: it is our own traffic)
INTERFACES = "opt1,opt2,opt3"

# ET Open categories that match what this lab does. FW01 has 3 GB RAM, so not everything.
RULESETS = [
    "emerging-attack_response.rules",   # signs a host was compromised (e.g. "uid=0(root)" in output)
    "emerging-exploit.rules",
    "emerging-malware.rules",
    "emerging-scan.rules",              # nmap, nikto, sqlmap, masscan...
    "emerging-web_server.rules",
    "emerging-web_specific_apps.rules",
    "emerging-sql.rules",
    "emerging-user_agents.rules",
    "emerging-policy.rules",
    "emerging-dns.rules",
    "emerging-shellcode.rules",
    "emerging-coinminer.rules",
    "emerging-current_events.rules",
]

SETTINGS = {
    "ids": {
        "general": {
            "enabled": "1",
            "ips": "0",
            "mode": "pcap",
            "promisc": "0",
            "interfaces": INTERFACES,
            # Protected zones only (CORP, DMZ). Most ET rules match $EXTERNAL_NET -> $HOME_NET,
            # so SOC (our laptop) and ATTACK (Kali) must count as "external" to trigger them.
            "homenet": "10.10.10.0/24,10.10.20.0/24",
            "syslog": "0",
            "syslog_eve": "1",
            "LogPayload": "0",
        }
    }
}


def apply(s) -> None:
    print("set general:", opn.api(s, "ids/settings/set", SETTINGS))
    print("rulesets:", opn.api(s, "ids/settings/toggleRuleset/" + ",".join(RULESETS) + "/1", {}))
    print("save:", opn.api(s, "ids/settings/set", SETTINGS))
    print("download + reload rules:", opn.api(s, "ids/service/updateRules", {}))
    print("reconfigure:", opn.api(s, "ids/service/reconfigure", {}))


def status(s) -> None:
    print("service:", opn.api(s, "ids/service/status"))
    rows = opn.api(s, "ids/settings/listRulesets").get("rows", [])
    print("enabled rulesets:", [r["filename"] for r in rows if str(r.get("enabled")) == "1"])
    alerts = opn.api(s, "ids/service/queryAlerts", {"current": 1, "rowCount": 10, "searchPhrase": ""})
    for a in alerts.get("rows", []) if isinstance(alerts, dict) else []:
        print(a.get("timestamp"), a.get("src_ip"), "->", a.get("dest_ip"), a.get("alert"))


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in ("apply", "status"):
        raise SystemExit(__doc__)
    s = opn.session()
    apply(s) if sys.argv[1] == "apply" else status(s)


if __name__ == "__main__":
    main()
