"""Create (or update) the "Wazuh alert triage" workflow in Shuffle on SOAR01 through the API.

usage: python setup-soar01-workflow.py [--test] [--keys-env FILE]

Workflow: Webhook trigger -> Shuffle Tools / execute_python running
soar/workflows/wazuh-triage.py. API keys become workflow variables, so they are never in git:
  - SHUFFLE_ADMIN_USER / SHUFFLE_ADMIN_PASSWORD from ../.env
  - VIRUSTOTAL_API_KEY / ABUSEIPDB_API_KEY from ../.env, or from FILE given with --keys-env
    (an env file kept elsewhere on the admin host)
  - the IRIS API key is read from IRIS (administrator) at deploy time.
  - CHAT_WEBHOOK_URL from ../.env (optional): Discord webhook or Telegram sendMessage URL;
    new High cases are posted there. Empty or missing = no chat messages.
Prints the webhook URL and stores it in ../.env as SHUFFLE_WEBHOOK_URL.
--test posts a sample alert (rule 100503, external source IP) to the webhook.
"""
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import env  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHUFFLE = "http://10.10.30.20:5001"
HOOK_BASE = "http://10.10.30.20:3001"
IRIS = "https://10.10.30.20"
NAME = "Wazuh alert triage"
KEYS_ENV = sys.argv[sys.argv.index("--keys-env") + 1] if "--keys-env" in sys.argv else None


def http(method, url, body=None, token=None, verify=True):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                 headers=h, method=method)
    ctx = None if verify else ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, timeout=60, context=ctx) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as ex:
        return ex.code, ex.read().decode(errors="replace")


def read_env(path):
    out = {}
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            if "=" in line and not line.startswith("#"):
                k, v = line.strip().split("=", 1)
                out[k] = v
    return out


def key(e, name):
    v = e.get(name) or (read_env(KEYS_ENV).get(name) if KEYS_ENV else None)
    if not v:
        sys.exit(f"{name} not found in .env" + (f" or {KEYS_ENV}" if KEYS_ENV else " (use --keys-env FILE)"))
    return v


def iris_api_key(e):
    s, t = http("POST", IRIS + "/api/v2/auth/login",
                {"username": "administrator", "password": e["IRIS_ADMIN_PASSWORD"]}, verify=False)
    tok = json.loads(t)["tokens"]
    tok = tok.get("access_token") or next(iter(tok.values()))
    s, t = http("GET", IRIS + "/api/v2/me", token=tok, verify=False)
    return json.loads(t)["user_api_key"]


def shuffle_session(e):
    s, t = http("POST", SHUFFLE + "/api/v1/login",
                {"username": e["SHUFFLE_ADMIN_USER"], "password": e["SHUFFLE_ADMIN_PASSWORD"]})
    for c in json.loads(t).get("cookies", []):
        if c.get("key") == "session_token":
            return c["value"]
    sys.exit(f"Shuffle login failed: {s}")


def save_env(name, value):
    path = os.path.join(REPO, ".env")
    lines = open(path, encoding="utf-8").read().splitlines()
    lines = [ln for ln in lines if not ln.startswith(name + "=")] + [f"{name}={value}"]
    open(path, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")


def deploy(e):
    tok = shuffle_session(e)
    s, t = http("GET", SHUFFLE + "/api/v1/workflows", token=tok)
    wfs = json.loads(t)
    wf = next((w for w in wfs if w["name"] == NAME), None)
    if wf is None:
        s, t = http("POST", SHUFFLE + "/api/v1/workflows",
                    {"name": NAME, "description": "Wazuh alert -> enrich (AbuseIPDB, VirusTotal) -> DFIR-IRIS case"},
                    token=tok)
        wf = json.loads(t)
    wid = wf["id"]
    s, t = http("GET", f"{SHUFFLE}/api/v1/workflows/{wid}", token=tok)
    wf = json.loads(t)

    # Reuse the Shuffle Tools action that a new workflow starts with (correct app id/version).
    base = next(a for a in wf["actions"] if a["app_name"] == "Shuffle Tools")
    code = open(os.path.join(REPO, "soar", "workflows", "wazuh-triage.py"), encoding="utf-8").read()
    param = dict(base["parameters"][0], name="code", value=code, example="", multiline=True)
    action = dict(base, name="execute_python", label="triage", parameters=[param],
                  isStartNode=True, position={"x": 450, "y": 300})

    old = [t_ for t_ in (wf.get("triggers") or []) if t_.get("trigger_type") == "WEBHOOK"]
    trig_id = old[0]["id"] if old else str(uuid.uuid4())
    hook_url = f"{HOOK_BASE}/api/v1/hooks/webhook_{trig_id}"
    trigger = {
        "app_name": "Webhook", "app_version": "1.0.0", "name": "Webhook", "label": "wazuh_alert",
        "description": "Wazuh shuffle integration (alerts level >= 10)", "environment": "Shuffle",
        "id": trig_id, "isStartNode": False, "trigger_type": "WEBHOOK", "type": "TRIGGER",
        "status": "uninitialized", "position": {"x": 150, "y": 300},
        "parameters": [{"name": "url", "value": hook_url}, {"name": "tmp", "value": ""},
                       {"name": "auth_headers", "value": ""}, {"name": "custom_response_body", "value": ""},
                       {"name": "await_response", "value": "v1"}],
    }
    branch = {"id": str(uuid.uuid4()), "source_id": trig_id, "destination_id": action["id"],
              "has_errors": False, "conditions": []}
    variables = [
        {"id": str(uuid.uuid4()), "name": "abuseipdb_key", "value": key(e, "ABUSEIPDB_API_KEY"), "description": "AbuseIPDB API key"},
        {"id": str(uuid.uuid4()), "name": "virustotal_key", "value": key(e, "VIRUSTOTAL_API_KEY"), "description": "VirusTotal API key"},
        {"id": str(uuid.uuid4()), "name": "iris_api_key", "value": iris_api_key(e), "description": "DFIR-IRIS API key (administrator)"},
        {"id": str(uuid.uuid4()), "name": "chat_webhook", "value": e.get("CHAT_WEBHOOK_URL", ""), "description": "Discord/Telegram URL for High cases (empty = off)"},
    ]
    wf.update(actions=[action], triggers=[trigger], branches=[branch], start=action["id"],
              workflow_variables=variables)
    s, t = http("PUT", f"{SHUFFLE}/api/v1/workflows/{wid}", wf, token=tok)
    print("save workflow:", s, "" if s == 200 else t[:300])
    if s != 200:
        sys.exit(1)

    hook = {"name": "wazuh_alert", "type": "webhook", "id": trig_id, "workflow": wid, "start": action["id"],
            "environment": "Shuffle", "auth": "", "custom_response": "", "version": "v1"}
    s, t = http("POST", SHUFFLE + "/api/v1/hooks/new", hook, token=tok)
    print("start webhook:", s, t[:200])
    save_env("SHUFFLE_WEBHOOK_URL", hook_url)
    print("webhook:", hook_url)
    return tok, wid, hook_url


def test(tok, wid, hook_url):
    sample = {"severity": 3, "title": "Password spraying followed by a successful logon", "rule_id": "100503",
              "all_fields": {
                  "id": f"test-{int(time.time())}", "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S+0000", time.gmtime()),
                  "rule": {"id": "100503", "level": 13, "description": "Password spraying followed by a successful logon (test)",
                           "mitre": {"id": ["T1110.003"]}},
                  "agent": {"id": "002", "name": "WS01", "ip": "10.10.10.21"},
                  "data": {"win": {"eventdata": {"ipAddress": "185.220.101.1", "targetUserName": "temp.contractor"}}}}}
    s, t = http("POST", hook_url, sample)
    print("post sample:", s, t[:200])
    exec_id = (json.loads(t) if t.startswith("{") else {}).get("execution_id")
    for _ in range(30):
        time.sleep(4)
        s, t = http("GET", f"{SHUFFLE}/api/v1/workflows/{wid}/executions", token=tok)
        runs = json.loads(t) if t.startswith("[") else json.loads(t).get("executions", [])
        run = next((r for r in runs if r.get("execution_id") == exec_id), runs[0] if runs else None)
        if run and run.get("status") in ("FINISHED", "ABORTED", "FAILURE"):
            print("execution:", run.get("status"))
            for res in run.get("results") or []:
                print(" ", res.get("action", {}).get("label"), res.get("status"), str(res.get("result"))[:600])
            return run.get("status") == "FINISHED"
    print("execution did not finish in time")
    return False


if __name__ == "__main__":
    e = env()
    tok, wid, url = deploy(e)
    if "--test" in sys.argv:
        sys.exit(0 if test(tok, wid, url) else 1)
