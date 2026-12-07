"""Install the index retention policy (configs/wazuh/ism-retention.json) on SIEM01
and attach it to the indices that already exist. Safe to run again.

usage: python wazuh-ism.py
"""
import importlib.util
import json
import os
import shlex

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("wps", os.path.join(HERE, "wazuh-push-groups.py"))
wps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wps)
POLICY = "soclab-retention"


def main() -> None:
    b = wps.Box()
    auth = shlex.quote(b.e["WAZUH_DASHBOARD_USER"] + ":" + b.e["WAZUH_DASHBOARD_PASSWORD"])

    def api(method: str, path: str, body=None) -> dict:
        cmd = f"curl -sk -u {auth} -X {method} -H 'Content-Type: application/json' https://localhost:9200/{path}"
        if body is not None:
            cmd += " -d " + shlex.quote(json.dumps(body))
        i, o, e = b.c.exec_command(cmd)
        return json.loads(o.read().decode() or "{}")

    policy = json.load(open(os.path.join(HERE, "..", "configs", "wazuh", "ism-retention.json")))
    cur = api("GET", f"_plugins/_ism/policies/{POLICY}")
    if "policy" in cur:
        r = api("PUT", f"_plugins/_ism/policies/{POLICY}?if_seq_no={cur['_seq_no']}&if_primary_term={cur['_primary_term']}", policy)
    else:
        r = api("PUT", f"_plugins/_ism/policies/{POLICY}", policy)
    print("policy:", r.get("_id", r))
    for pat in policy["policy"]["ism_template"][0]["index_patterns"]:
        r = api("POST", f"_plugins/_ism/add/{pat}", {"policy_id": POLICY})
        print(pat, "-> attached:", r.get("updated_indices", r))
    for line in api("GET", "_cat/indices/wazuh-*?format=json&s=index"):
        print(f"  {line['index']:<40} {line['docs.count']:>9} docs {line['store.size']:>8}")


if __name__ == "__main__":
    main()
