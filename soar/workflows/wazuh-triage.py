# Wazuh alert triage: the code of the single "Shuffle Tools / execute_python" step of the
# "Wazuh alert triage" workflow (deployed by scripts/setup-soar01-workflow.py).
#
# Shuffle fills these placeholders at run time:
#   $exec            the webhook body sent by the Wazuh 'shuffle' integration
#   $abuseipdb_key   workflow variables (not stored in this file or in git)
#   $virustotal_key
#   $iris_api_key
#   $chat_webhook    optional: Discord webhook URL, or Telegram
#                    https://api.telegram.org/bot<token>/sendMessage?chat_id=<id>; empty = off
#
# Flow: parse alert -> enrich (AbuseIPDB for external IPs, VirusTotal for SHA256)
#       -> priority -> one DFIR-IRIS case per (rule, host, source/account) while open
#       -> chat message for every new High case (not for duplicates).
import ipaddress
import json
import re

import requests
import urllib3

urllib3.disable_warnings()

IRIS = "https://10.10.30.20"
ABUSE_KEY = "$abuseipdb_key"
VT_KEY = "$virustotal_key"
IRIS_KEY = "$iris_api_key"
CHAT = "$chat_webhook"
# Phase 5 AD detections and decoy-account rules: always High.
HIGH_RULES = {"100500", "100501", "100502", "100503", "100504", "100505", "100506",
              "100507", "100508", "100509", "100510"}
# IRIS severity ids (GET /api/v2/manage/severities): the case severity field follows the priority.
SEVERITY = {"High": 5, "Medium": 1}
# Rules on a server's answer (Suricata alert from server to client): the actor is the destination.
ACTOR_IS_DEST = {"100510"}

body = json.loads(r'''$exec''')
a = body.get("all_fields", body)          # the shuffle integration wraps the alert
rule = a.get("rule", {})
agent = a.get("agent", {})
data = a.get("data", {})
ed = data.get("win", {}).get("eventdata", {})

computer = data.get("win", {}).get("system", {}).get("computer", "")
if not computer.startswith("RULETEST-") and a.get("location", "").startswith("RULETEST-"):
    computer = a["location"]              # raw-log test cases carry the test name as their location
if computer.startswith("RULETEST-"):
    # Events injected by scripts/wazuh-ruletest.py: test data, never a case.
    print(json.dumps({"result": "skipped", "reason": "rule test event", "computer": computer}))
    raise SystemExit(0)

# Vulnerability findings (one alert per CVE per host; 1,659 alerts in one minute for one DC01
# scan) belong to vulnerability management, not alert triage: no case, no enrichment calls.
if "vulnerability-detector" in rule.get("groups", []):
    print(json.dumps({"result": "skipped", "reason": "vulnerability finding", "rule": rule.get("id")}))
    raise SystemExit(0)

rid = str(rule.get("id", ""))
level = int(rule.get("level", 0))
src = ed.get("ipAddress") or data.get("srcip") or data.get("src_ip") or ""
if rid in ACTOR_IS_DEST and data.get("dest_ip"):
    src = data["dest_ip"]
if src in ("-", "::1", "127.0.0.1"):
    src = ""
# 4662 (object access) names the actor in subjectUserName and has no targetUserName.
user = ed.get("targetUserName") or ed.get("subjectUserName") or ed.get("user") or data.get("dstuser") or ""
m = re.search(r"SHA256=([A-Fa-f0-9]{64})", ed.get("hashes") or "")
sha256 = m.group(1).lower() if m else ""

enrich = {}
if src:
    try:
        ip = ipaddress.ip_address(src)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_private or ip.is_loopback):
        enrich["abuseipdb"] = "skipped: internal address"
    elif ip is not None:
        try:
            r = requests.get("https://api.abuseipdb.com/api/v2/check",
                             params={"ipAddress": src, "maxAgeInDays": 90},
                             headers={"Key": ABUSE_KEY, "Accept": "application/json"}, timeout=20)
            d = r.json().get("data", {}) if r.ok else {}
            enrich["abuseipdb"] = {k: d.get(k) for k in ("abuseConfidenceScore", "countryCode", "isp", "totalReports")} if d else f"error {r.status_code}"
        except requests.RequestException as ex:
            enrich["abuseipdb"] = f"unavailable: {type(ex).__name__}"
# Enrichment is best effort: a lookup that fails (no Internet, API down, quota) is recorded in
# the case and never stops the case from being opened.
if sha256:
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": VT_KEY}, timeout=20)
        if r.status_code == 404:
            enrich["virustotal"] = "not found"
        elif r.ok:
            st = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            enrich["virustotal"] = {k: st.get(k) for k in ("malicious", "suspicious", "harmless", "undetected")}
        else:
            enrich["virustotal"] = f"error {r.status_code}"
    except requests.RequestException as ex:
        enrich["virustotal"] = f"unavailable: {type(ex).__name__}"

abuse, vt = enrich.get("abuseipdb"), enrich.get("virustotal")
high = (rid in HIGH_RULES or level >= 12
        or (isinstance(abuse, dict) and (abuse.get("abuseConfidenceScore") or 0) >= 50)
        or (isinstance(vt, dict) and (vt.get("malicious") or 0) >= 3))
priority = "High" if high else "Medium"

soc_id = f"wazuh-{rid}-{agent.get('name', 'na')}-{src or user or 'na'}"
H = {"Authorization": "Bearer " + IRIS_KEY, "Content-Type": "application/json"}


def open_case_ids():
    found = requests.get(f"{IRIS}/api/v2/cases", params={"case_soc_id": soc_id},
                         headers=H, verify=False, timeout=20).json().get("data", [])
    return sorted(c["case_id"] for c in found if not c.get("close_date"))


def post_chat(msg):
    if not CHAT.startswith("https://"):
        return "off"
    try:
        # Discord reads "content", Telegram sendMessage reads "text"; each ignores the other.
        c = requests.post(CHAT, json={"content": msg, "text": msg}, timeout=15)
        return "sent" if c.ok else f"error {c.status_code}"
    except requests.RequestException as e:
        return f"error {type(e).__name__}"


open_cases = open_case_ids()
if open_cases:
    # A High alert joining an open Medium case escalates it: rename to [High] and page once.
    # Without this a rule raised to High (100551 after GD-20261215-01) stays silent while an
    # older Medium case of the same host is open.
    result, chat = "duplicate", "off"
    if priority == "High":
        cid = open_cases[0]
        cur = requests.get(f"{IRIS}/api/v2/cases/{cid}", headers=H, verify=False, timeout=20).json()
        name = cur.get("case_name", "")
        if "[Medium]" in name:
            u = requests.put(f"{IRIS}/api/v2/cases/{cid}", json={"case_name": name.replace("[Medium]", "[High]", 1),
                                                                 "severity_id": SEVERITY["High"]},
                             headers=H, verify=False, timeout=20)
            result = "duplicate, escalated to High" if u.ok else f"duplicate, escalate error {u.status_code}"
            if u.ok:
                chat = post_chat(f"[High] IRIS case #{cid} escalated from Medium: Wazuh {rid} (L{level}) "
                                 f"{rule.get('description', '')[:150]}\nHost {agent.get('name', '-')}\n"
                                 f"{IRIS}/case?cid={cid}")
    print(json.dumps({"result": result, "case_id": open_cases[0], "soc_id": soc_id, "chat": chat}))
else:
    mitre = ", ".join(rule.get("mitre", {}).get("id", []) or [])
    lines = [
        f"**Priority:** {priority}",
        f"**Rule:** {rid} (level {level}) {rule.get('description', '')}",
        f"**MITRE:** {mitre or '-'}",
        f"**Host:** {agent.get('name', '-')} ({agent.get('ip', '-')})",
        f"**Account:** {user or '-'}",
        f"**Source IP:** {src or '-'}",
        f"**SHA256:** {sha256 or '-'}",
        f"**Wazuh alert:** {a.get('id', '-')} at {a.get('timestamp', '-')}",
        "", "**Enrichment**", "```", json.dumps(enrich, indent=2), "```",
        "", "**Raw alert (truncated)**", "```", json.dumps(a, indent=1)[:6000], "```",
    ]
    case = {
        "case_name": f"[{priority}] Wazuh {rid} - {rule.get('description', '')[:80]} - {agent.get('name', '')}",
        "case_description": "\n".join(lines),
        "case_customer_id": 1,
        "case_soc_id": soc_id,
    }
    r = requests.post(f"{IRIS}/api/v2/cases", json=case, headers=H, verify=False, timeout=20)
    out = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    result = "created" if r.status_code == 201 else f"error {r.status_code}"
    # Shuffle runs executions in parallel, so two alerts for the same incident can both pass
    # the check above. Settle it after the fact: the lowest open case id wins, a later one
    # removes itself. Every racer reaches the same answer.
    # IRIS case_soc_id search is eventually consistent: under a burst (e.g. 6 DCSync alerts in
    # one second) several racers could each see a lower id and all delete themselves, leaving no
    # case (IR-20261215-01). So after deleting self, re-check; if nothing is left for this soc_id,
    # recreate — the one racer that ends up alone keeps its case.
    if r.status_code == 201:
        ids = open_case_ids()
        if ids and ids[0] < out.get("case_id", 0):
            requests.delete(f"{IRIS}/api/v2/cases/{out['case_id']}", headers=H, verify=False, timeout=20)
            if open_case_ids():
                result, out = "duplicate (parallel run)", {"case_id": open_case_ids()[0]}
            else:
                r = requests.post(f"{IRIS}/api/v2/cases", json=case, headers=H, verify=False, timeout=20)
                out = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
                result = "created" if r.status_code == 201 else f"error {r.status_code}"
    if result == "created":
        # IRIS ignores severity_id on create (always Low): set it right after.
        requests.put(f"{IRIS}/api/v2/cases/{out['case_id']}", json={"severity_id": SEVERITY[priority]},
                     headers=H, verify=False, timeout=20)
    chat = "off"
    if result == "created" and priority == "High":
        chat = post_chat(f"[High] IRIS case #{out.get('case_id')}: Wazuh {rid} (L{level}) {rule.get('description', '')[:150]}\n"
                         f"Host {agent.get('name', '-')} | account {user or '-'} | source {src or '-'}\n"
                         f"Enrichment: {json.dumps(enrich)[:300]}\n{IRIS}/case?cid={out.get('case_id')}")
    print(json.dumps({"result": result, "case_id": out.get("case_id"), "soc_id": soc_id,
                      "priority": priority, "enrichment": enrich, "chat": chat}))
