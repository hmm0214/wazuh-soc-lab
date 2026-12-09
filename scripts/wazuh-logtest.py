"""Run detection test cases through wazuh-logtest on SIEM01 and report PASS/FAIL.

usage: python wazuh-logtest.py [tests/wazuh/ad-attacks.json ...]   (default: every tests/wazuh/*.json)
       python wazuh-logtest.py --install    copy configs/wazuh/manager/rules/*.xml first and
                                             check them with wazuh-analysisd -t (no restart)

Each case is a list of Windows event channel events (JSON as the agent sends it). The events
are sent in order to the manager's logtest socket in one session, so frequency / correlation
rules see the earlier events. `expect` / `not_expect` are checked against the rule that
matched the last event. Logtest builds the ruleset from disk for every new session, so new
rule files are tested before the manager is restarted.
"""
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, run  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(REPO, "configs", "wazuh", "manager", "rules")

REMOTE = r'''
import json, socket, struct, sys

SOCK = "/var/ossec/queue/sockets/logtest"

def call(params):
    req = json.dumps({"version": 1, "origin": {"name": "soclab", "module": "logtest"},
                      "command": "log_processing", "parameters": params}).encode()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(SOCK)
    s.sendall(struct.pack("<I", len(req)) + req)
    size = struct.unpack("<I", s.recv(4))[0]
    buf = b""
    while len(buf) < size:
        buf += s.recv(size - len(buf))
    s.close()
    return json.loads(buf)

fails = 0
for path in sys.argv[1:]:
    for c in json.load(open(path))["cases"]:
        token, rule = None, {}
        for ev in c["events"]:
            p = {"location": "EventChannel", "log_format": "eventchannel", "event": json.dumps(ev)}
            if token:
                p["token"] = token
            r = call(p)
            if r.get("error"):
                print("ERROR", c["name"], r)
                break
            token = r["data"]["token"]
            rule = r["data"]["output"].get("rule", {})
        rid, lvl = rule.get("id", "-"), rule.get("level", "-")
        ok = True
        if "expect" in c and rid != c["expect"]:
            ok = False
        if "not_expect" in c and rid == c["not_expect"]:
            ok = False
        fails += not ok
        want = ("= " + c["expect"]) if "expect" in c else ("!= " + c["not_expect"])
        print("%-4s %-62s rule %-6s L%-3s (want %s) %s" % ("PASS" if ok else "FAIL", c["name"][:62],
              rid, lvl, want, rule.get("description", "")[:70]))
print("\n%d failed" % fails)
sys.exit(1 if fails else 0)
'''

INSTALL = r"""
set -e
for f in /tmp/soclab-lt/rules/*.xml; do install -o wazuh -g wazuh -m 660 "$f" /var/ossec/etc/rules/; done
/var/ossec/bin/wazuh-analysisd -t && echo "config test OK (manager not restarted)"
"""


def main() -> int:
    args = sys.argv[1:]
    install = "--install" in args
    files = [a for a in args if a != "--install"] or sorted(glob.glob(os.path.join(REPO, "tests", "wazuh", "*.json")))
    c, pw = connect("siem01")
    run(c, pw, "mkdir -p /tmp/soclab-lt/rules /tmp/soclab-lt/cases")
    s = c.open_sftp()
    with s.open("/tmp/soclab-lt/run.py", "wb") as fh:
        fh.write(REMOTE.encode())
    names = []
    for path in files:
        name = os.path.basename(path)
        s.put(path, f"/tmp/soclab-lt/cases/{name}")
        names.append(f"/tmp/soclab-lt/cases/{name}")
    if install:
        for path in glob.glob(os.path.join(RULES, "*.xml")):
            with s.open(f"/tmp/soclab-lt/rules/{os.path.basename(path)}", "wb") as fh:
                fh.write(open(path, "rb").read().replace(b"\r\n", b"\n"))
    s.close()
    rc = 0
    if install:
        rc = run(c, pw, "sudo bash -s", INSTALL.encode())
    if rc == 0:
        rc = run(c, pw, "sudo python3 /tmp/soclab-lt/run.py " + " ".join(names))
    run(c, pw, "rm -rf /tmp/soclab-lt")
    return rc


if __name__ == "__main__":
    sys.exit(main())
