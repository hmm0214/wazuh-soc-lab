"""Install the index retention policy (configs/wazuh/ism-retention.json) on SIEM01
and attach it to the indices that already exist. Safe to run again.

The indexer is a single node, so a replica can never be assigned. The ISM plugin creates its
own indices (.opendistro-ism-config, ism-managed-index-history-*, job-scheduler-lock) with one
replica, which leaves the cluster yellow. The script sets the history indices to 0 replicas and
makes new ones start with 0 (CHG-20261214-01). .opendistro-ism-config and
.opendistro-job-scheduler-lock are protected system indices: the admin user gets 403, so those two
are changed with the indexer admin certificate (/etc/wazuh-indexer/certs/admin.pem, root only on
SIEM01; approved by the lab owner 2026-12-14).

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
        cmd = (f"curl -sk -u {auth} -X {method} -H 'Content-Type: application/json' "
               + shlex.quote(f"https://localhost:9200/{path}"))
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
    r = api("PUT", "_cluster/settings",
            {"persistent": {"plugins.index_state_management.history.number_of_replicas": 0}})
    print("ism history replicas 0:", r.get("acknowledged", r))
    r = api("PUT", ".opendistro-ism-managed-index-history-*/_settings?expand_wildcards=all",
            {"index": {"number_of_replicas": 0}})
    print("ism history indices replicas 0:", r.get("acknowledged", r))
    # protected system indices: only the admin certificate may change their settings.
    # Box.sudo wraps the command in repr() quotes, so the command itself carries no quotes:
    # the JSON body goes up as a file.
    sftp = b.c.open_sftp()
    with sftp.open("/tmp/soclab-replicas0.json", "w") as fh:
        fh.write(json.dumps({"index": {"number_of_replicas": 0}}))
    sftp.close()
    cert = "/etc/wazuh-indexer/certs"
    for idx in (".opendistro-ism-config", ".opendistro-job-scheduler-lock"):
        out = b.sudo(f"curl -sk --cert {cert}/admin.pem --key {cert}/admin-key.pem -X PUT "
                     f"-H Content-Type:application/json https://localhost:9200/{idx}/_settings "
                     "--data-binary @/tmp/soclab-replicas0.json")
        print(idx, "replicas 0:", json.loads(out or "{}").get("acknowledged", out[:200]))
    b.sudo("rm -f /tmp/soclab-replicas0.json")
    print("cluster:", api("GET", "_cluster/health").get("status"))
    for line in api("GET", "_cat/indices/wazuh-*?format=json&s=index"):
        print(f"  {line['index']:<40} {line['docs.count']:>9} docs {line['store.size']:>8}")


if __name__ == "__main__":
    main()
