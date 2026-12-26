# Home SOC Lab: Wazuh SIEM · Active Directory · Suricata IDS · Adversary Emulation

**TL;DR.** A small company network built from scripts (OPNsense firewall with four zones, Active Directory, a Windows 11 workstation, a public web server), monitored by Wazuh, Suricata and Velociraptor, with alerts triaged automatically through Shuffle into DFIR-IRIS cases. The network was attacked with real tooling mapped to MITRE ATT&CK; the default rules missed 4 of 10 AD techniques, and each gap was closed with a tested custom detection. Along the way the lab caught its own SIEM agent silently dropping ~95,000 events under attack, and that became an incident write-up.

**7 VMs · 4 network zones · 10 AD attack techniques + 6 Atomic Red Team tests · 57 custom Wazuh rules (47 detections, 10 noise tuning) · 93 rule test cases · full-chain AD purple-team capstone · AWS CloudTrail pipeline run on a real account · 13 scripted attack scenarios · 4 threat hunts · 1 memory forensics case · 50+ automation scripts**

<p align="center"><img src="docs/img/architecture.svg" alt="Lab architecture: OPNsense firewall with Suricata IDS, CORP / DMZ / SOC / ATTACK zones, Wazuh SIEM" width="100%"></p>

## At a glance

| Area | Summary |
|---|---|
| **Environment** | 7 VMs in CORP, DMZ, SOC and ATTACK zones behind OPNsense; AD domain with 54 users, OUs, groups and GPOs. Every host is built unattended from [scripts/](scripts/). |
| **Telemetry** | Windows Security (audit policy via GPO), Sysmon, PowerShell 4103/4104, Defender, auditd, nginx, firewall log and Suricata EVE, all in Wazuh. [Logging baseline](docs/logging-baseline.md) |
| **Attack vs. detection** | 10 AD techniques from Kali plus 6 Atomic Red Team tests: 3 detected, 3 partial, 4 gaps. [Attack matrix](reports/attack-matrix.md) · [Atomic report](reports/atomic-red-team-ws01.md) |
| **Detection engineering** | [57 Wazuh rules](configs/wazuh/manager/rules/) (47 detections, 10 noise tuning), [Suricata rules](configs/opnsense/suricata/soclab-local.rules), [Sigma](detections/sigma/) and generated Splunk queries, a [93-case test harness](scripts/wazuh-ruletest.py) and a retro-hunt before each deployment. A decoy AD account turns enumeration and roasting into alerts. [detections/](detections/) |
| **Cloud** | AWS CloudTrail → S3 → Wazuh `aws-s3` module, built and torn down by [one script](scripts/setup-aws-lab.py). An exercise on a real account (new access key, admin policy, public bucket, trail stopped) fired 5 custom rules; the run exposed a wodle region gap for IAM events and alerts the indexer silently rejected, both fixed. [CHG-20261215-09](ops/changes/CHG-20261215-09.md) |
| **SOAR** | Level ≥ 10 alerts → Shuffle → AbuseIPDB / VirusTotal enrichment → one DFIR-IRIS case per rule, host and source, with duplicates folded in. [soar/](soar/) |
| **Hunting & DFIR** | Four hypothesis-driven [hunts](reports/hunts/), including Splunk [BOTSv3](reports/hunts/H4-splunk-botsv3.md); Velociraptor on every endpoint; a Volatility 3 [memory case](reports/forensics/WS01-memory-2026-12-15.md) that recovered every planted artefact. |
| **Operations** | [Health check](scripts/soc-healthcheck.py) with chat alerts, Uptime Kuma, log-loss alerting tied to the [asset inventory](ops/assets.yaml), daily [backups](scripts/soc-backup.py) with a measured [restore drill](ops/reports/restore-drill-2026-12-15.md), a [game day](ops/incidents/OPS-INC-20261215-01.md), an [HA design](ops/ha-design.md), [SOPs](ops/sop/) and a [monthly report](ops/reports/monthly-2026-12.md). |
| **Process** | [Change records](ops/changes/), [incident records](ops/incidents/), a full-chain [capstone incident report](reports/incidents/IR-20261215-01.md) (AD compromise → DCSync, detection, containment, root cause, lessons) with its [IR playbook](soar/playbooks/ad-domain-compromise.md), and a [false-positive review](reports/false-positive-review-2026-12-12.md). |

## Screenshots

| | |
|---|---|
| ![Wazuh Discover: custom soclab rules at level 10 and above](docs/img/ui-wazuh-alerts.png) | ![Wazuh MITRE ATT&CK dashboard over 14 days](docs/img/ui-wazuh-mitre.png) |
| Wazuh: custom rule hits (level ≥ 10, 14 days) | Wazuh: MITRE ATT&CK view |
| ![DFIR-IRIS case list](docs/img/ui-iris-cases.png) | ![DFIR-IRIS case with enrichment and raw alert](docs/img/ui-iris-case.png) |
| DFIR-IRIS: cases opened by the SOAR workflow | DFIR-IRIS: a triaged case (closed as a false positive and tuned) |
| ![OPNsense Suricata alerts including custom SOCLAB signatures](docs/img/ui-suricata.png) | ![Velociraptor client list](docs/img/ui-velociraptor.png) |
| Suricata on OPNsense, including the custom SOCLAB signatures | Velociraptor clients on every endpoint |
| ![Wazuh agents by status, OS and group](docs/img/ui-wazuh-agents.png) | ![Uptime Kuma service monitors](docs/img/ui-kuma.png) |
| Wazuh agents and agent groups | Uptime Kuma: per-minute service checks |

Screenshots are taken by [scripts/capture-screenshots.py](scripts/capture-screenshots.py) (headless Chrome over the DevTools protocol). Hosts that are suspended between sessions show as disconnected.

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
| Cloud | AWS CloudTrail, S3, IAM, Wazuh AWS module (boto3), OpenSearch index templates |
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
| [scripts/setup-aws-lab.py](scripts/setup-aws-lab.py) | AWS lab: checks the account guard rails, builds trail + bucket + read-only reader + `aws-s3` wodle and the index-template fix, runs the CloudTrail attack exercise, tears everything down |
| [scripts/forensics/](scripts/forensics/) | Memory forensics scenario and cleanup for WS01, Volatility 3 triage with a generated YARA rule and output hashes |

## Repository layout

```
docs/       Build guides per phase (Vietnamese), IP plan, logging baseline, lab journal
configs/    Sysmon, Wazuh (decoders, rules, agent groups), OPNsense, GPO, unattended installs
scripts/    Build, deployment and API automation; attack-scenarios/
reports/    Attack matrix, case studies, hunts, forensics (English)
detections/ Custom Wazuh rules, Sigma rules, generated Splunk queries, per-rule docs
tests/      Event-injection test cases for the detection rules, offline tests for the SOAR backfill
soar/       Triage workflow (Shuffle), playbooks, SOAR host notes
ops/        Change records, incident records, templates, asset inventory
```

Build guides are written in Vietnamese; this README, the attack matrix and the case studies are in English.

## Disclaimer

All attacks were run only against systems I own, inside an isolated lab network. Administrator, service and API credentials are kept out of the repository. The weak passwords in [scripts/ad-populate.ps1](scripts/ad-populate.ps1) are deliberate: they belong to simulated accounts that the attack scenarios are meant to crack.

Sysmon configuration is based on [sysmon-modular](https://github.com/olafhartong/sysmon-modular) by Olaf Hartong (MIT).
