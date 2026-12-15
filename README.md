# Home SOC Lab: Wazuh SIEM · Active Directory · Suricata IDS · Adversary Emulation

A self-built Security Operations Center lab. It models a small company network (firewall with four security zones, an Active Directory domain, a workstation, a public-facing web server), centralizes logs from every layer into a SIEM, attacks the network with real tooling mapped to MITRE ATT&CK, and measures what the SOC detects and what it misses.

Everything is built from scripts and documented: zero-touch OS installs, firewall config generated from code, SIEM rules and agent configuration in version control, repeatable attack scenarios, and change and incident records kept the way an MSSP keeps them.

<p align="center"><img src="docs/img/architecture.svg" alt="Lab architecture: OPNsense firewall with Suricata IDS, CORP / DMZ / SOC / ATTACK zones, Wazuh SIEM" width="100%"></p>

## At a glance

| Area | What was built or found |
|---|---|
| **Scale** | 7 VMs, 4 isolated network zones (CORP, DMZ, SOC, ATTACK) behind an OPNsense firewall; AD domain with 54 users across 6 departments, OUs, groups, GPOs |
| **Telemetry** | Windows Security (Advanced Audit Policy via GPO), Sysmon, PowerShell 4103/4104, Defender, Task Scheduler; Linux auditd, auth.log, nginx; OPNsense firewall log; Suricata EVE alerts |
| **Network detection** | Suricata 8 in IDS mode on 3 zones, 13 ET Open rulesets, alerts shipped over syslog/TCP with a custom Wazuh decoder and severity-mapped rules |
| **Adversary emulation** | 10 ATT&CK techniques from a Kali attacker: recon, user enumeration, AS-REP roasting, password spraying, BloodHound, Kerberoasting, DCSync, remote execution, lateral movement; plus 6 Atomic Red Team endpoint tests on WS01 ([report](reports/atomic-red-team-ws01.md)) |
| **Detection results** | 3 techniques detected well, 3 partially, **4 detection gaps** (log present, no alert), documented in an [attack → log → alert matrix](reports/attack-matrix.md) |
| **Detection engineering** | Wrote and tested detections that close the gaps (AS-REP roasting, Kerberoasting, DCSync, spraying-that-succeeded, service execution, privileged group changes): [40 Wazuh rules](configs/wazuh/manager/rules/) (AD/endpoint, firewall, Linux, Suricata correlation, web SQLi, log loss) + [Suricata rules](configs/opnsense/suricata/soclab-local.rules) for Kerberos user enumeration and WinRM from outside the management zone (no host log names the source) + [Sigma](detections/sigma/) + generated Splunk queries, a [55-case test harness](scripts/wazuh-ruletest.py); every new rule is retro-hunted over the index before deployment; every rule has fired on real events except 100529 (the stock rule 92057 claims the one live case first), 100532 (its trigger has not recurred) and 100533/100534 (added after the exercise that needed them; 100533 matches that exercise in the retro-hunt), which are covered by tests |
| **Deception** | A decoy service account (SPN, no pre-auth, read-audit SACL, unusable password) turns AD enumeration and BloodHound, which leave no default log, into alerts; also catches roasting aimed at it ([decoy follow-up](reports/attack-matrix.md#decoy-account-follow-up-2026-12-12)) |
| **SOAR & case management** | Wazuh alerts (level ≥ 10) → Shuffle → enrichment (AbuseIPDB for external IPs, VirusTotal for file hashes) → priority → one DFIR-IRIS case per rule/host/source, duplicates folded in even across parallel runs. Stack, workflow and SIEM integration deployed by script; the AD attack chain produced 53 alerts → 10 cases ([soar/](soar/)) |
| **Threat hunting & DFIR** | Four hypothesis-driven [hunts](reports/hunts/) (persistence in the alert index, credential access and LOLBins, persistence on the hosts themselves with Velociraptor, and the Splunk [BOTSv3](reports/hunts/H4-splunk-botsv3.md) dataset where the lab's SPL ran on real Splunk data and six uncovered techniques became the rule backlog) that found one more detection gap (encoded PowerShell, now rules 100529/100531); Velociraptor server and clients on every endpoint; a [memory forensics](reports/forensics/WS01-memory-2026-12-15.md) case on a 4 GiB workstation image with Volatility 3 that recovered every planted artefact (masquerading binary, orphaned implant, decoded command line, listener, an already-exited process) and showed that the decoded payload reached Script Block Logging but no alert |
| **Tuning** | False-positive review over 7 days ([report](reports/false-positive-review-2026-12-12.md)): five benign sources tuned with narrow child rules, each with a negative test; vulnerability findings kept out of SOAR |
| **Operations finding** | Found that the Windows SIEM agent **silently dropped ~95,000 events** (including the antivirus detections) during an attack; root-caused, fixed (≈50 → ≈280 events/s), and wrote it up as an incident ([case study](reports/case-study-agent-log-loss.md)) |
| **Automation** | 50+ scripts: unattended Windows Server/Windows 11/Kali builds, firewall config generator, OPNsense and Wazuh API tooling, agent deployment, 13 scripted attack scenarios |
| **Operations** | Scheduled [health check](scripts/soc-healthcheck.py) (agents, silent log sources, indexer health and disk forecast, config drift against git, clock skew, backup age) with chat alerts on new and cleared problems; **log-loss alerting**: an agent offline outside planned maintenance opens a High case, planned maintenance comes from the [asset inventory](ops/assets.yaml); drills measured detection at 16–18 min and exposed a SOAR backfill bug that was fixed; [Uptime Kuma](configs/soar01/uptime-kuma/) checks every service each minute (targets generated from the inventory, paused during planned maintenance, heartbeat from the health check, DOWN in 74 s in a drill); a [game day](ops/incidents/OPS-INC-20261215-01.md) (agent stopped on the web server, detected in 3 min, restored in 7) showed the rule fired in 4 s but paged nobody and 6.5 min of journald logs were lost, fixed the same night (agent stop pages, duplicate alerts escalate an open case, journald catch-up, Docker watchdog); daily config [backup](scripts/soc-backup.py) of firewall, SIEM and SOAR with a [restore drill](ops/reports/restore-drill-2026-12-15.md) that measures RTO per component (SIEM 2 s, SOAR 28 s with every case table matching, firewall 1 s) and RPO; an [inventory report](scripts/soc-inventory.py) of assets, agents and expected log sources; an [HA design](ops/ha-design.md) (not deployed: ~21 GB more RAM); [SOPs](ops/sop/) and a generated [monthly report](ops/reports/monthly-2026-12.md) |
| **Process** | [Change records](ops/changes/), [incident records](ops/incidents/) with timeline, MTTD/MTTR and root cause |

## Highlights

**1. AD attack chain vs. default detections** · [reports/attack-matrix.md](reports/attack-matrix.md)
Ran a full chain from an unauthenticated foothold to domain compromise (DCSync of `krbtgt`). Default Wazuh rules caught the noisy steps (scanning, spraying, brute force) but none of the quiet credential attacks: AS-REP roasting, Kerberoasting and DCSync left the right events (4768 `PreAuthType=0`, 4769 `0x17`, 4662 replication GUIDs) with no alert. Each gap is now closed by a custom rule, tested with an event-injection harness and re-run against live attack traffic ([detections/](detections/)). One finding from this work: a stock level-0 rule silently shadowed every 4769, which is why Kerberoasting produced no alert at all.

<p align="center"><img src="docs/img/attack-chain.svg" alt="AD attack chain: 3 techniques detected, 3 partial, 4 gaps" width="100%"></p>

**2. Silent log loss under attack** · [reports/case-study-agent-log-loss.md](reports/case-study-agent-log-loss.md)
While the domain controller was under attack, the agent's send buffer overflowed and ~95,000 events were discarded, including Microsoft Defender blocking a backdoor account. Measured the real throughput ceiling (≈50–65 EPS regardless of configuration), tested two fixes (one was rejected by the agent and rolled back), and verified the final fix end to end.

**3. Network vs. endpoint visibility** · [reports/case-study-network-vs-endpoint.md](reports/case-study-network-vs-endpoint.md)
Compared IDS and host telemetry on the same attacks: SYN scans are visible only on the network, SQL injection without a tool signature only in web logs, an EICAR download only on the endpoint, and same-subnet traffic never reaches the IDS at all.

**4. Hunting what the alerts cannot show** · [reports/hunts/](reports/hunts/) · [reports/forensics/](reports/forensics/)
The SIEM keeps alerts only, so a hunt over it answers "what did the rules see". Velociraptor collections from the hosts filled the rest (every user hive, WMI, systemd, SSH keys) and dated the cleanup of an earlier exercise from a registry timestamp. A memory image of the workstation, taken by suspending the VM, gave back the decoded payload of an encoded PowerShell implant from three places: the implant, Defender (AMSI) and the EventLog service. It also exposed a Wazuh limit: with a 1,000+ character argument the rule description was left unexpanded.

**5. Zone-aware detections**
Custom rules raise an alert when the firewall blocks DMZ → CORP or DMZ → SOC traffic: by design the web server never initiates those connections, so one attempt suggests a compromised DMZ host probing inward.

## Architecture

The diagram at the top shows the zones, hosts and log flows. Firewall policy (least privilege between zones):

| From \ To | CORP | DMZ | SOC | ATTACK | Internet |
|---|---|---|---|---|---|
| **CORP** | — | HTTP/HTTPS | Wazuh 1514/1515 only | ❌ | ✅ |
| **DMZ** | ❌ (alerted) | — | Wazuh 1514/1515 only (else alerted) | ❌ | updates |
| **SOC** | admin, IR | ✅ | — | ❌ | ✅ |
| **ATTACK** | ✅ *assumed breach* | ✅ | ❌ | — | ✅ |

Full addressing and design notes: [docs/ip-plan.md](docs/ip-plan.md) · logging coverage: [docs/logging-baseline.md](docs/logging-baseline.md)

## Tech stack (in use)

| Area | Tools |
|---|---|
| SIEM | Wazuh 4.14 (manager, indexer, dashboard), custom decoders and rules, index lifecycle policy |
| Endpoint telemetry | Sysmon (sysmon-modular), Windows Advanced Audit Policy, PowerShell logging, Microsoft Defender, Linux auditd |
| Network | OPNsense 26.7, Suricata 8 (ET Open), syslog-ng |
| Identity | Active Directory, Group Policy, Kerberos auditing |
| SOAR / case management | Shuffle, DFIR-IRIS, AbuseIPDB and VirusTotal APIs, Docker |
| Hunting / DFIR | Velociraptor (VQL), Volatility 3, YARA |
| Adversary emulation | Kali Linux, Impacket, NetExec, BloodHound, John the Ripper, Nmap, Hydra |
| Automation | Python (OPNsense/Wazuh REST APIs, WinRM via pypsrp, SSH via paramiko), PowerShell, Bash, unattended installs |
| Framework | MITRE ATT&CK |

## Automation (infrastructure as code)

| Script | What it does |
|---|---|
| [scripts/setup-vmnets.ps1](scripts/setup-vmnets.ps1) | Creates the four isolated VMware networks |
| [scripts/opnsense-build-config.py](scripts/opnsense-build-config.py) | Turns a stock OPNsense `config.xml` into the segmented lab firewall (zones, aliases, rule matrix) |
| [scripts/opnsense-ids.py](scripts/opnsense-ids.py) | Configures Suricata through the OPNsense API (interfaces, rulesets, HOME_NET, EVE syslog) |
| [scripts/build-dc01-iso.py](scripts/build-dc01-iso.py) · [configs/dc01/](configs/dc01/) | Zero-touch Windows Server 2022: unattended setup, static IP, AD forest promotion, NTP, DNS |
| [scripts/build-ws01-iso.py](scripts/build-ws01-iso.py) · [configs/ws01/](configs/ws01/) | Zero-touch Windows 11 workstation joined to the domain |
| [scripts/ad-populate.ps1](scripts/ad-populate.ps1) | 54 users in 6 departments plus 5 deliberate, ATT&CK-mapped AD weaknesses |
| [configs/gpo/](configs/gpo/) | Audit-policy and remote-management GPOs as code |
| [scripts/deploy-wazuh-agent.py](scripts/deploy-wazuh-agent.py) · [scripts/install-sysmon.ps1](scripts/install-sysmon.ps1) | Agent and Sysmon rollout over WinRM |
| [scripts/wazuh-manager-config.py](scripts/wazuh-manager-config.py) · [configs/wazuh/](configs/wazuh/) | Pushes decoders, rules and remote syslog config; validates with `wazuh-analysisd -t` before restart |
| [scripts/wazuh-alerts.py](scripts/wazuh-alerts.py) | Alert search and per-host/per-rule summaries from the indexer API |
| [scripts/attack-scenarios/](scripts/attack-scenarios/) | 13 repeatable attack scenarios: the AD chain, Kerberos user enumeration, WinRM from the attack zone and SQL injection on the web server from the Kali VM, Atomic Red Team on WS01; plus cleanup |
| [scripts/setup-soar01.py](scripts/setup-soar01.py) · [setup-soar01-workflow.py](scripts/setup-soar01-workflow.py) · [setup-soar01-integration.py](scripts/setup-soar01-integration.py) | SOAR host bring-up (Shuffle + DFIR-IRIS), triage workflow built through the Shuffle API, Wazuh integration with config test and automatic rollback |
| [scripts/setup-velociraptor.py](scripts/setup-velociraptor.py) · [velociraptor-collect.py](scripts/velociraptor-collect.py) | Velociraptor server and clients (release hash pinned), artifact collection to JSONL, ad-hoc VQL |
| [scripts/forensics/](scripts/forensics/) | Memory forensics scenario and cleanup for WS01, Volatility 3 triage with a generated YARA rule and output hashes |

## Repository layout

```
docs/       Build guides per phase (Vietnamese), IP plan, logging baseline, lab journal
configs/    Sysmon, Wazuh (decoders, rules, agent groups), OPNsense, GPO, unattended installs
scripts/    Build, deployment and API automation; attack-scenarios/
reports/    Attack matrix, case studies, hunts, forensics (English)
detections/ Custom Wazuh rules, Sigma rules, generated Splunk queries, per-rule docs
tests/      Event-injection test cases for the detection rules
soar/       Triage workflow (Shuffle), playbooks, SOAR host notes
ops/        Change records, incident records, templates, asset inventory
```

Build guides are written in Vietnamese; this README, the attack matrix and the case studies are in English.

## Disclaimer

All attacks were run only against systems I own, inside an isolated lab network. Credentials are lab-only and are kept out of the repository.

Sysmon configuration is based on [sysmon-modular](https://github.com/olafhartong/sysmon-modular) by Olaf Hartong (MIT).
