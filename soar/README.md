# SOAR & case management (Phase 6)

Automates the repetitive L1 steps: receive a high-severity Wazuh alert, enrich the
indicators, open a case, and notify — so the analyst starts from a triaged case instead
of a raw alert.

```
 SIEM01 (Wazuh manager)                    SOAR01 (10.10.30.20, SOC zone)
 alert level >= 10                          +-------------------------------+
   --<integration> shuffle webhook-->       |  Shuffle   (workflows)        |
                                            |    |  enrich                  |
                                            |    +--> AbuseIPDB (IP)        |  --> Internet 443
                                            |    +--> VirusTotal (hash)     |
                                            |    |  create case             |
                                            |    +--> DFIR-IRIS (cases)     |
                                            |    |  notify                  |
                                            |    +--> Discord / Telegram    |
                                            +-------------------------------+
```

## Components

| Host | Service | Port | Purpose |
|---|---|---|---|
| SOAR01 | Shuffle | 3001 / 3443 | Receive alerts, run enrichment + response workflows |
| SOAR01 | DFIR-IRIS (v3.0.0-beta.1, repo default) | 443 | Case management (one case per investigation); self-signed cert from `setup.sh` |
| SOAR01 | Uptime Kuma 1.23.16 (OPS O4, `scripts/setup-uptime-kuma.py`) | 3005 | Service uptime checks, chat on DOWN, health check heartbeat |
| SOAR01 | Velociraptor v0.77.4 (systemd, `scripts/setup-velociraptor.py`) | 8000 clients, 8889 GUI (SOC only), 8001 API (local) | Endpoint DFIR and hunts; clients on DC01, WS01, WEB01 |
| SOAR01 | Escalation: a High alert joining an open `[Medium]` case renames it `[High]`, sets IRIS severity High and pages once; every new case gets its IRIS severity from the priority (CHG-20261215-02) | - | No silent duplicates |
| SIEM01 | Wazuh `shuffle` integration | - | Push alerts level >= 10 to the Shuffle webhook |
| external | AbuseIPDB, VirusTotal | 443 | Free-tier IP / file reputation |

## VM facts

- Name `SOAR01`, Ubuntu 24.04, **6 GB** RAM, 2 vCPU, disk >= 30 GB. `setup.sh` also cuts
  Shuffle's hard-coded 3 GB OpenSearch heap to 768 MB: at 4 GB with the default heap the VM
  ran out of memory while pulling the IRIS images.
- NIC on **VMnet12 (SOC)**, MAC `00:50:56:3a:30:20` (the autoinstall matches this MAC),
  static `10.10.30.20/24` gw `10.10.30.254`, DNS `1.1.1.1`.
- Admin access from the laptop (`10.10.30.1`) like SIEM01: SSH, and the web UIs over the
  SOC route (`scripts/labssh.py soar01`).

## Build (needs the Internet from the SOC zone)

1. `.env` (never committed): `SOAR01_USER`, `SOAR01_PASSWORD`, `IRIS_DB_PASSWORD`,
   `IRIS_ADMIN_PASSWORD`. The VirusTotal / AbuseIPDB keys are not needed for the build; they
   become Shuffle workflow variables in the next section.
2. VM: 30 GB disk (`vmware-vdiskmanager -c -s 30GB`), 6 GB / 2 vCPU, VMnet12 with the MAC
   above, Ubuntu 24.04 ISO + seed ISO from `python scripts/build-soar01-seed.py OUT.iso`.
   The live-server installer stops once at "Continue with autoinstall? (yes|no)" unless
   `autoinstall` is on the kernel command line; answer `yes` on the console (or over VNC).
3. `python scripts/setup-soar01.py` runs [`configs/soar01/setup.sh`](../configs/soar01/setup.sh):
   clones Shuffle and DFIR-IRIS into `/opt/soar`, caps the OpenSearch heap, generates the IRIS
   secrets and a self-signed TLS certificate, and starts both stacks.
4. Firewall: nothing to add. The SOC zone already reaches the Internet (enrichment APIs)
   and Wazuh manager -> SOAR01 is intra-SOC.
5. If a workflow run stays in `EXECUTING` after a reboot ("Worker dispatch timeout" in the
   `shuffle-orborus` log): `docker service rm shuffle-workers && docker restart shuffle-orborus`.

## Wire Wazuh -> Shuffle

1. Create the Shuffle admin account in the UI once, put `SHUFFLE_ADMIN_USER` /
   `SHUFFLE_ADMIN_PASSWORD` in `.env`.
2. `python scripts/setup-soar01-workflow.py --test [--keys-env FILE]` — builds the
   [workflow](workflows/wazuh-alert-triage.json) through the Shuffle API (Webhook ->
   `execute_python` running [wazuh-triage.py](workflows/wazuh-triage.py)), stores the
   AbuseIPDB / VirusTotal / IRIS keys as workflow variables, starts the webhook, writes
   `SHUFFLE_WEBHOOK_URL` to `.env`, and runs a sample alert through it.
3. `python scripts/setup-soar01-integration.py` — puts the `<integration>` block with that
   webhook into `ossec.conf` on SIEM01 (backup, config test, rollback on failure, restart).
4. Optional chat alerts: set `CHAT_WEBHOOK_URL` in `.env` (Discord webhook, or Telegram
   `https://api.telegram.org/bot<token>/sendMessage?chat_id=<id>`) and re-run step 2. Every new
   High case is posted there; duplicates are not.
5. After a SOAR01 outage: `python scripts/soar-backfill.py --since <UTC> [--agent X] [--dry-run]`
   sends the alerts raised meanwhile through the same Wazuh integration script.

## Playbooks

- [Brute force / password spraying](playbooks/brute-force-spraying.md)
- [Malware on an endpoint](playbooks/malware-endpoint.md)

Exported workflow JSON lands here (`soar/workflows/`) once built, with secrets stripped.

## Verify

- Run `scripts/attack-scenarios/04-ad-enum.sh` and `05-kerberoast.sh` from KALI01 -> decoy and
  Kerberoasting alerts -> one IRIS case per incident (and a chat message if configured).
- EICAR on WS01 -> Defender 1116 -> IRIS case with the VirusTotal verdict.

## Status (2026-12-12)

Deployed and verified end to end ([CHG-20261211-01](../ops/changes/CHG-20261211-01.md)):

| Test | Result |
|---|---|
| Sample 100503 alert, external source IP | IRIS case, priority High, AbuseIPDB score 100 |
| Same alert again | `duplicate`, no second case |
| Sysmon alert with the EICAR SHA256 | IRIS case, priority High, VirusTotal 65 engines malicious |
| Live: 10 failed SSH logins on SIEM01 | Wazuh 5712 / 5551 / 40112 -> integration -> 3 IRIS cases; internal IP -> AbuseIPDB skipped |

Deployment is scripted end to end: `setup-soar01.py` (stack), `setup-soar01-workflow.py`
(workflow + webhook, `--test` posts a sample alert), `setup-soar01-integration.py` (Wazuh side).
SOAR01 reaches AbuseIPDB / VirusTotal through FW01 with the existing SOC rules; no extra
firewall rule was needed.

**AD attack chain through the pipeline (2026-12-12).** The attacks ran while SOAR01 was off (not
enough RAM for all five VMs), then the 53 alerts at level ≥ 10 from DC01 were sent with
`soar-backfill.py`. The first pass exposed three workflow bugs, all fixed:

| Bug | Effect | Fix |
|---|---|---|
| Duplicate check only before creating | Parallel executions opened 7 cases for one incident (100509) | Re-check after creating; lowest open case id wins, the extra case deletes itself |
| Enrichment exceptions not caught | With no Internet, alerts carrying a hash (VirusTotal lookup) produced no case | Lookups are best effort: the error is written into the case |
| 4662 has no `targetUserName` | Every decoy read folded into `...-na` | Fall back to `subjectUserName` |

Second pass: **53 alerts → 10 cases**, one per incident (decoy enumeration, decoy roasting,
Kerberoasting, AS-REP roasting, privileged group change, service payload, and one benign case
for the admin's own WinRM sessions). Chat notification is live on a Discord channel (2026-12-12):
the Kerberos user-enumeration case (100510) posted its message; the case uses the Suricata
`dest_ip` as the actor, because that alert is raised on the KDC's answer to the client.

**Resume after a suspend:** ports 3001/443/5001 accept and then reset connections while
every container shows "Up" (docker-proxy to bridge path broken); seen after 3 of 3 resumes.
Automated: a watchdog timer ([configs/soar01/watchdog/](../configs/soar01/watchdog/), installed by
`scripts/setup-soar01-watchdog.py`) checks Shuffle and IRIS every minute and, after two failed
checks in a row, restarts Docker, removes `shuffle-workers` and restarts orborus (at most once per
10 minutes). Test 2026-12-12: suspend/resume → repaired by itself 2.5 minutes after resume.
Log: `journalctl -t soar-watchdog`.

The page on 3001 can answer while the Shuffle backend behind it is down, and the webhook then gets
502. The watchdog therefore checks the API as well (`/api/v1/getinfo`): after five failed checks in a
row it restarts `shuffle-backend` and `shuffle-frontend` (the frontend's nginx keeps the backend's old
address), and the alerts refused meanwhile are replayed (CHG-20270102-01).
It also starts `shuffle-orborus` when that is not running: without it Shuffle accepts alerts and leaves
them queued. Each Docker repair also removes the old swarm tasks it leaves behind; their
records kept unused image layers and had filled the disk to 85 %.

**Auto-backfill after a repair:** the ~2-3 minutes of alerts Shuffle drops during the outage are
replayed automatically. The watchdog records the last healthy moment (`/var/lib/soar-watchdog/last-ok`)
and, right after `repair done`, SSHes to a dedicated `soarbackfill` account on SIEM01 using a private
key held only on SOAR01 (RSA-3072 — SIEM01 runs sshd in FIPS mode, which rejects Ed25519). That
account can run nothing but a forced command that accepts two UTC timestamps and replays the alerts
in that window through `/var/ossec/integrations/shuffle` (the same path integratord uses; the
webhook stays in a root-only file on SIEM01). Installed by
[`scripts/setup-soar-backfill.py`](../scripts/setup-soar-backfill.py) (`status`, `test <since> <until>`);
the manual counterpart stays [`scripts/soar-backfill.py`](../scripts/soar-backfill.py). Log line:
`soar-backfill` on both hosts. Verified 2026-12-13: replay sent a level-12 alert end to end, and the
forced command rejects any other command or an injected timestamp. Fixed 2026-12-14 (drill): a
replay sent right after the repair was accepted by the webhook and dropped, because the Shuffle
worker was not back yet; the watchdog now waits for a `shuffle-workers` container running for 30 s,
and keeps an unsent window in `/var/lib/soar-watchdog/backfill-pending` for the next healthy check
(CHG-20261214-02).

Large windows are sent in batches of about 40 alerts, one batch per check: the replay returns the time
of the next unsent alert, the watchdog stores it and continues there, also after an interruption.
Only an HTTP 2xx from Shuffle counts as sent: the Wazuh integration script itself exits 0 on a 502.
A failed alert is retried once; three failures in a row stop the replay and keep the rest of the window.
The daily archive files are read as well, so a window across midnight is complete
(CHG-20261226-02; offline tests in [`tests/soar/`](../tests/soar/test_backfill_replay.py)).

**Vulnerability findings** (group `vulnerability-detector`, one alert per CVE per host, 1,659 in
one minute for a DC01 scan) are skipped by the workflow: they belong to vulnerability management,
and each would be a Shuffle run ([false-positive review](../reports/false-positive-review-2026-12-12.md)).
