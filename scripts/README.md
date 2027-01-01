# Scripts

The lab is built and operated from these scripts. Each one prints its usage from the docstring; credentials come from a local `.env` that is not in the repository.

| Script | What it does |
|---|---|
| [scripts/setup-vmnets.ps1](setup-vmnets.ps1) | Creates the four isolated VMware networks |
| [scripts/opnsense-build-config.py](opnsense-build-config.py) | Turns a stock OPNsense `config.xml` into the segmented lab firewall (zones, aliases, rule matrix) |
| [scripts/opnsense-ids.py](opnsense-ids.py) | Configures Suricata through the OPNsense API (interfaces, rulesets, HOME_NET, EVE syslog) |
| [scripts/build-dc01-iso.py](build-dc01-iso.py) · [configs/dc01/](../configs/dc01/) | Zero-touch Windows Server 2022: unattended setup, static IP, AD forest promotion, NTP, DNS |
| [scripts/build-ws01-iso.py](build-ws01-iso.py) · [configs/ws01/](../configs/ws01/) | Zero-touch Windows 11 workstation joined to the domain |
| [scripts/ad-populate.ps1](ad-populate.ps1) | 54 users in 6 departments plus 5 deliberate, ATT&CK-mapped AD weaknesses |
| [configs/gpo/](../configs/gpo/) | Audit-policy and remote-management GPOs as code |
| [scripts/deploy-wazuh-agent.py](deploy-wazuh-agent.py) · [scripts/install-sysmon.ps1](install-sysmon.ps1) | Agent and Sysmon rollout over WinRM |
| [scripts/wazuh-manager-config.py](wazuh-manager-config.py) · [configs/wazuh/](../configs/wazuh/) | Pushes decoders, rules and remote syslog config; validates with `wazuh-analysisd -t` before restart |
| [scripts/wazuh-alerts.py](wazuh-alerts.py) | Alert search and per-host/per-rule summaries from the indexer API |
| [scripts/attack-scenarios/](attack-scenarios/) | 13 repeatable attack scenarios: the AD chain, Kerberos user enumeration, WinRM from the attack zone and SQL injection on the web server from the Kali VM, Atomic Red Team on WS01; plus cleanup |
| [scripts/setup-soar01.py](setup-soar01.py) · [setup-soar01-workflow.py](setup-soar01-workflow.py) · [setup-soar01-integration.py](setup-soar01-integration.py) | SOAR host bring-up (Shuffle + DFIR-IRIS), triage workflow built through the Shuffle API, Wazuh integration with config test and automatic rollback |
| [scripts/setup-velociraptor.py](setup-velociraptor.py) · [velociraptor-collect.py](velociraptor-collect.py) | Velociraptor server and clients (release hash pinned), artifact collection to JSONL, ad-hoc VQL |
| [scripts/setup-aws-lab.py](setup-aws-lab.py) | AWS lab: checks the account guard rails, builds trail + bucket + read-only reader + `aws-s3` wodle and the index-template fix, runs the CloudTrail attack exercise, tears everything down |
| [scripts/forensics/](forensics/) | Memory forensics scenario and cleanup for WS01, Volatility 3 triage with a generated YARA rule and output hashes |

Operations: [soc-healthcheck.py](soc-healthcheck.py), [soc-backup.py](soc-backup.py), [soc-restore-drill.py](soc-restore-drill.py), [soc-monthly-report.py](soc-monthly-report.py), [wazuh-maintenance.py](wazuh-maintenance.py). Detection work: [wazuh-ruletest.py](wazuh-ruletest.py), [wazuh-retrohunt.py](wazuh-retrohunt.py), [wazuh-fp-review.py](wazuh-fp-review.py).
