"""Collect Velociraptor artifacts from one endpoint and save the results as JSONL.

usage: python velociraptor-collect.py HOST ARTIFACT [ARTIFACT ...] [--param NAME=VALUE ...] [--timeout S] [--out DIR]
       python velociraptor-collect.py HOST --flow F.XXXX [--out DIR]   (fetch the results of an existing flow)
  HOST       client hostname (DC01, WS01, web01), case-insensitive
  --param    artifact parameter, passed to every artifact (e.g. Command=... for Windows.System.PowerShell)
  --timeout  per-collection timeout on the client (default 600 s). Windows.System.PowerShell feeds the
             command to an interactive shell that never exits, so it ends only by this timeout; its
             output is complete well before
  --out      output folder (default ~/soclab-backups/velociraptor/collections); one file per
             artifact source: <out>/<HOST>/<artifact>.jsonl

Runs on SOAR01 with the API identity (scripts/setup-velociraptor.py). The client must be online:
the flow is scheduled, then polled until FINISHED or ERROR (15 min at most). Collected data can
hold host details, so it stays outside the repo; hunt reports quote only what they need.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect  # noqa: E402

VR = "/usr/local/bin/velociraptor --api_config /etc/velociraptor/api.config.yaml"


def vql_rows(c, pw: str, vql: str) -> list[dict]:
    sftp = c.open_sftp()
    with sftp.open("/tmp/soclab-collect.vql", "w") as f:
        f.write(vql)
    sftp.close()
    cmd = (f"cd /tmp && {VR} query --format jsonl \"$(cat /tmp/soclab-collect.vql)\"; "
           "rc=$?; rm -f /tmp/soclab-collect.vql; exit $rc")
    i, o, e = c.exec_command("sudo -k -S -p '' bash -c '" + cmd.replace("'", "'\"'\"'") + "'")
    i.write(pw + "\n")
    i.flush()
    out = o.read().decode("utf-8", errors="replace")
    err = e.read().decode("utf-8", errors="replace")
    if o.channel.recv_exit_status():
        raise SystemExit("query failed: " + err.strip()[-500:])
    return [json.loads(ln) for ln in out.splitlines() if ln.startswith("{")]


def vql_str(s: str) -> str:
    if "'''" in s:
        raise SystemExit("parameter must not contain '''")
    # a quote right next to the delimiter would end the string early: pad with a space, only
    # then (leading/trailing spaces break globs; PowerShell ignores them)
    pre = " " if s.startswith("'") else ""
    post = " " if s.endswith("'") else ""
    return "'''" + pre + s + post + "'''"


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:]
    if len(args) < 2:
        print(__doc__)
        return 2
    out = os.path.expanduser("~/soclab-backups/velociraptor/collections")
    params, arts, timeout, flow = {}, [], 600, None
    it = iter(args[1:])
    for a in it:
        if a == "--param":
            k, v = next(it).split("=", 1)
            params[k] = v
        elif a == "--out":
            out = next(it)
        elif a == "--timeout":
            timeout = int(next(it))
        elif a == "--flow":
            flow = next(it)
        else:
            arts.append(a)
    host = args[0]
    c, pw = connect("soar01")
    found = vql_rows(c, pw, "SELECT client_id, os_info.hostname AS host, last_seen_at FROM clients() "
                            f"WHERE os_info.hostname =~ '(?i)^{host}$'")
    if not found:
        raise SystemExit(f"no client named {host}")
    cid, host = found[0]["client_id"], found[0]["host"]
    if flow:  # existing flow: cancel it if still running, then fetch what it has
        st = vql_rows(c, pw, f"SELECT state FROM flows(client_id='{cid}', flow_id='{flow}')")[0]
        if st["state"] == "RUNNING" or st["state"] == "IN_PROGRESS":
            vql_rows(c, pw, f"SELECT cancel_flow(client_id='{cid}', flow_id='{flow}') FROM scope()")
            time.sleep(5)
    else:
        env = ", ".join(f"`{k}`={vql_str(v)}" for k, v in params.items())
        art_list = "[" + ", ".join(f"'{a}'" for a in arts) + "]"
        flow = vql_rows(c, pw, f"SELECT collect_client(client_id='{cid}', artifacts={art_list}, "
                               f"env=dict({env}), timeout={timeout}).flow_id AS flow FROM scope()")[0]["flow"]
        print(f"{host} {cid} flow {flow}: {', '.join(arts)}")
    t0 = time.time()
    while True:
        st = vql_rows(c, pw, f"SELECT state, status, total_collected_rows AS rows, artifacts_with_results AS res "
                             f"FROM flows(client_id='{cid}', flow_id='{flow}')")[0]
        if st["state"] in ("FINISHED", "ERROR") or time.time() - t0 > timeout + 120:
            break
        time.sleep(10)
    print(f"state {st['state']} after {time.time() - t0:.0f}s, {st['rows']} rows {st.get('status') or ''}")
    if st["state"] not in ("FINISHED", "ERROR") and not st["rows"]:
        print("no rows: a client resumed from suspend can keep a dead connection (seen on WEB01). Restart the "
              "client service (systemctl restart velociraptor-client / Restart-Service Velociraptor), "
              "then fetch with --flow " + flow)
    folder = os.path.join(out, host)
    os.makedirs(folder, exist_ok=True)
    for src in st.get("res") or []:
        rows = vql_rows(c, pw, f"SELECT * FROM source(client_id='{cid}', flow_id='{flow}', artifact='{src}')")
        path = os.path.join(folder, src.replace("/", "__") + ".jsonl")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"  {src}: {len(rows)} rows -> {path}")
    # ERROR with results is normal when Windows.System.PowerShell ran into the timeout
    return 0 if st.get("res") else 1


if __name__ == "__main__":
    sys.exit(main())
