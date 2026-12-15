"""Test detection rules on SIEM01 by injecting Windows events and reading the alerts they raise.

usage: python wazuh-ruletest.py [tests/wazuh/ad-attacks.json ...]   (default: every tests/wazuh/*.json)
       python wazuh-ruletest.py --install    first copy configs/wazuh/manager/rules/*.xml, check them
                                              with wazuh-analysisd -t and restart the manager

Why not wazuh-logtest: Windows events are decoded by a decoder built into wazuh-analysisd
(windows_eventchannel) that only runs for messages arriving on the event channel queue, the
way the Windows agent sends them. wazuh-logtest decodes the same text as plain JSON, so no
Windows rule (60000 and below) can ever match there.

So each test event is written to the manager's analysis queue exactly as an agent would send it
("f:EventChannel:" + {"Message", "Event": "<Event>...</Event>"}), and the script then reads the
new lines of alerts.json. Every case gets its own computer name (RULETEST-<run>-<case>) so its
alerts are easy to find and clearly marked as tests in the dashboard. Test IPs come from the
documentation range 192.0.2.0/24 so they never correlate with real lab traffic.

Cases (tests/wazuh/*.json): events are written as the Windows event (System + EventData with the
original field names, single backslashes), or as {"log": "<raw line>"} for any other source (syslog,
auditd records joined on one line the way the agent groups them, command output). Raw lines are
queued as a local log whose location is the case's RULETEST name, so their alerts are found by
location; the decoders do not depend on it. `expect`: this rule ID must alert for the case.
`not_expect`: this rule ID must not alert for the case. Level 0 rules raise no alert, so a
negative case passes when the rule is simply absent.
"""
import glob
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, run  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(REPO, "configs", "wazuh", "manager", "rules")

REMOTE = r'''
import json, os, random, socket, sys, time
from xml.sax.saxutils import escape as _escape

# analysisd reads the Event value as raw JSON text (that is also why Windows paths end up with
# doubled backslashes in win.eventdata): a double quote would arrive as \" and break the XML.
# Windows renders attributes with single quotes, so do the same and encode every double quote.
ENT = {'"': "&quot;", "'": "&apos;"}
def escape(v):
    return _escape(v, ENT)
def quoteattr(v):
    return "'" + escape(v) + "'"

QUEUE = "/var/ossec/queue/sockets/queue"
ALERTS = "/var/ossec/logs/alerts/alerts.json"
RUN = "%04d" % random.randint(0, 9999)


def to_wire(ev, computer):
    s, d = ev["System"], ev["EventData"]
    system = ("<Provider Name=%s/><EventID>%s</EventID><Level>%s</Level><Keywords>%s</Keywords>"
              "<TimeCreated SystemTime=%s/><Channel>%s</Channel><Computer>%s</Computer>") % (
        quoteattr(s["Provider"]), s["EventID"], s["Level"], s["Keywords"], quoteattr(s["TimeCreated"]),
        escape(s["Channel"]), escape(computer))
    data = "".join("<Data Name=%s>%s</Data>" % (quoteattr(k), escape(v)) for k, v in d.items())
    xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>%s</System>"
           "<EventData>%s</EventData></Event>") % (system, data)
    return "f:EventChannel:" + json.dumps({"Message": "soclab rule test", "Event": xml})


cases = []
for path in sys.argv[1:]:
    cases += json.load(open(path))["cases"]

start = os.path.getsize(ALERTS)
q = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
q.connect(QUEUE)
for i, c in enumerate(cases):
    c["computer"] = "RULETEST-%s-%02d" % (RUN, i)
    for ev in c["events"]:
        wire = ("1:%s:%s" % (c["computer"], ev["log"])) if "log" in ev else to_wire(ev, c["computer"])
        q.send(wire.encode())
        time.sleep(0.05)
    time.sleep(0.3)
q.close()
time.sleep(8)

seen = {}
with open(ALERTS, "rb") as fh:
    fh.seek(start)
    for line in fh:
        try:
            a = json.loads(line)
        except ValueError:
            continue
        comp = a.get("data", {}).get("win", {}).get("system", {}).get("computer", "")
        if not comp.startswith("RULETEST-"):
            comp = a.get("location", "")
        if comp.startswith("RULETEST-" + RUN):
            seen.setdefault(comp, []).append((a["rule"]["id"], a["rule"]["level"], a["rule"]["description"]))

fails = 0
for c in cases:
    got = seen.get(c["computer"], [])
    ids = [r[0] for r in got]
    ok = (("expect" not in c or c["expect"] in ids) and ("not_expect" not in c or c["not_expect"] not in ids))
    fails += not ok
    want = ("= " + c["expect"]) if "expect" in c else ("!= " + c["not_expect"])
    last = got[-1] if got else ("-", "-", "no alert")
    print("%-4s %-60s (want %s) alerts: %s | %s" % ("PASS" if ok else "FAIL", c["name"][:60], want,
          ",".join(sorted(set(ids))) or "none", last[2][:80]))
print("\nrun %s: %d case(s), %d failed" % (RUN, len(cases), fails))
sys.exit(1 if fails else 0)
'''

INSTALL = r"""
set -e
for f in /tmp/soclab-rt/rules/*.xml; do install -o wazuh -g wazuh -m 660 "$f" /var/ossec/etc/rules/; done
/var/ossec/bin/wazuh-analysisd -t && echo "config test OK"
systemctl restart wazuh-manager
sleep 20
systemctl is-active wazuh-manager
"""


def main() -> int:
    args = sys.argv[1:]
    install = "--install" in args
    files = [a for a in args if a != "--install"] or sorted(glob.glob(os.path.join(REPO, "tests", "wazuh", "*.json")))
    c, pw = connect("siem01")
    run(c, pw, "mkdir -p /tmp/soclab-rt/rules /tmp/soclab-rt/cases")
    s = c.open_sftp()
    with s.open("/tmp/soclab-rt/run.py", "wb") as fh:
        fh.write(REMOTE.encode())
    names = []
    for path in files:
        name = os.path.basename(path)
        s.put(path, f"/tmp/soclab-rt/cases/{name}")
        names.append(f"/tmp/soclab-rt/cases/{name}")
    if install:
        for path in glob.glob(os.path.join(RULES, "*.xml")):
            with s.open(f"/tmp/soclab-rt/rules/{os.path.basename(path)}", "wb") as fh:
                fh.write(open(path, "rb").read().replace(b"\r\n", b"\n"))
    s.close()
    rc = 0
    if install:
        rc = run(c, pw, "sudo bash -s", INSTALL.encode())
    if rc == 0:
        rc = run(c, pw, "sudo timeout 120 python3 /tmp/soclab-rt/run.py " + " ".join(names))
    run(c, pw, "rm -rf /tmp/soclab-rt")
    return rc


if __name__ == "__main__":
    sys.exit(main())
