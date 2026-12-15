# Threat hunts

Hypothesis-driven hunts over the lab's telemetry. Each report follows the same structure:

```
Hypothesis -> Data needed -> Queries -> Results -> Conclusion -> Detection / visibility follow-up
```

| ID | Date | Hypothesis | Data | Result |
|---|---|---|---|---|
| [H1](H1-persistence-windows.md) | 2026-12-15 | An attacker left persistence on a Windows host (service, scheduled task, Run key, new or privileged account) | Wazuh alerts index, 14 days | 13 malicious artefacts, all traced to recorded exercises; 4 smbexec services from 2026-12-07 had only a level 5 alert at the time and would now raise 100504 (level 13) |
| [H2](H2-credential-access-lolbins.md) | 2026-12-15 | An attacker collected credentials (Kerberoasting, AS-REP, DCSync, LSASS) or ran code through built-in binaries | Wazuh alerts index, 14 days; command-line stacking | All credential artefacts traced to exercises; encoded PowerShell on WS01 had only a level 3 alert, new rules 100529/100531 |
| [H3](H3-persistence-endpoints-velociraptor.md) | 2026-12-15 | Persistence that never raised an alert exists on the hosts (services, tasks, Run keys in any user hive, WMI, cron, systemd, SSH keys), and the H1 artefacts were not removed | Velociraptor collections from DC01, WS01, WEB01 | No unknown persistence; all H1 artefacts removed; Run key timestamp dates the Atomic Red Team cleanup; clients stall after VM resume (stale firewall state) |
| [H4](H4-splunk-botsv3.md) | 2026-12-15 | On the Splunk BOTSv3 dataset: encoded PowerShell, privileged group changes, new listening ports, C2 traffic from servers, public S3 buckets; and the lab's SPL runs on real Splunk data | Splunk 10.6.2 with BOTSv3 (~2 million events) on KALI01 | Full Frothly chain: phishing → Empire on 3 hosts → UAC bypass → `svcvnc` admin; Struts endpoint → reverse shell → UID 0 account → bind shell 1337; public bucket. Lab SPL finds the launchers and the group change only once Windows fields are extracted |

## Tooling
- `scripts/wazuh-query.py`: raw OpenSearch queries and nested terms aggregations against `wazuh-alerts-*` on SIEM01 (body sent over SFTP, never on a command line). Example:
  `python scripts/wazuh-query.py --q 'data.win.system.eventID:7045' --agg agent.name --agg data.win.eventdata.serviceName`
- `scripts/wazuh-alerts.py`: alert listing by rule, agent, field.
- `scripts/velociraptor-collect.py`: collect Velociraptor artifacts from one endpoint and save JSONL outside the repo. Example:
  `python scripts/velociraptor-collect.py WS01 Windows.System.TaskScheduler Windows.System.Services`
- `scripts/velociraptor-persistence-review.py`: separate stock persistence from added entries in those collections.
- `scripts/velociraptor-persistence-baseline.py HOST`: collect the H3 set again and diff it against the H3 baseline (`scripts/velociraptor-baseline-diff.py`), so a repeat hunt reviews only what changed.
- `scripts/wazuh-retrohunt.py RULE_ID`: run a new rule's conditions over the alerts already indexed (retro-hunt step for every new rule).
- `scripts/setup-velociraptor.py query "VQL"`: ad-hoc VQL on the server.
- `scripts/setup-splunk-bots.py search "SPL"`: SPL against the BOTSv3 Splunk on KALI01 (`setup`, `status`, `stop`, `start`).

## Known limit of the data
SIEM01 indexes **alerts only** (`logall` off, retention 14 days). An event that matched no rule at level 3 or more is not searchable, so a hunt over this index answers "what did the rules see", not "what happened on the host". Host-side collection (Velociraptor, H3) covers the rest.

Events injected by `scripts/wazuh-ruletest.py` (computer name `RULETEST-*`, agent `wazuh-server`) are test data and are excluded from every hunt.
