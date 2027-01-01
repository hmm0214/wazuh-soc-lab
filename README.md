# Home SOC Lab: Wazuh SIEM · Active Directory · Suricata IDS · Adversary Emulation

A small company network, attacked with real tooling and monitored like a SOC would. Seven VMs in four firewall zones (Active Directory, a Windows 11 workstation, a public web server) send their logs to Wazuh; alerts become DFIR-IRIS cases through Shuffle.

- **Detection gaps found and closed.** 10 AD attack techniques run against the default rules: 3 detected, 3 partial, 4 missed. Each gap now has a tested custom rule. [Attack matrix](reports/attack-matrix.md)
- **Silent log loss caught.** The SIEM agent dropped ~95,000 events on the domain controller during an attack, Defender alerts included. [Case study](reports/case-study-agent-log-loss.md)
- **Full-chain incident report.** AD compromise up to DCSync, with timeline, containment and root cause. [Incident report](reports/incidents/IR-20261215-01.md)

**57 custom Wazuh rules** (47 detections, 10 noise tuning) · **93 rule test cases** · **20 Sigma rules** · **13 scripted attack scenarios** · **4 threat hunts** · **1 memory forensics case** · **AWS CloudTrail pipeline**

<p align="center"><img src="docs/img/architecture.svg" alt="Lab architecture: OPNsense firewall with Suricata IDS, CORP / DMZ / SOC / ATTACK zones, Wazuh SIEM" width="100%"></p>

## What is in it

| Area | Summary |
|---|---|
| **Telemetry** | Windows Security, Sysmon, PowerShell, Defender, auditd, nginx, firewall and Suricata logs in Wazuh. [Logging baseline](docs/logging-baseline.md) |
| **Detection engineering** | [Wazuh rules](configs/wazuh/manager/rules/), [Sigma](detections/sigma/) with generated Splunk queries, a [test harness](scripts/wazuh-ruletest.py), a retro-hunt before each deployment and a decoy AD account. [detections/](detections/) |
| **SOAR** | Alerts at level 10 and above are enriched with AbuseIPDB and VirusTotal, then opened as one case per rule, host and source. [soar/](soar/) |
| **Hunting and DFIR** | Four [hunts](reports/hunts/) (one on Splunk [BOTSv3](reports/hunts/H4-splunk-botsv3.md)), Velociraptor on every endpoint, a Volatility 3 [memory case](reports/forensics/WS01-memory-2026-12-15.md). |
| **Cloud** | CloudTrail → S3 → Wazuh on a real AWS account, then torn down; five custom rules fired. [CHG-20261215-09](ops/changes/CHG-20261215-09.md) |
| **Operations** | Health checks, log-loss alerting, [backups](scripts/soc-backup.py) with a [restore drill](ops/reports/restore-drill-2026-12-15.md), [change](ops/changes/) and [incident](ops/incidents/) records, [SOPs](ops/sop/), a [monthly report](ops/reports/monthly-2026-12.md). |
| **Automation** | VMs built unattended; firewall, SIEM and SOAR configured by script. [scripts/](scripts/) |

## Screenshots

| | |
|---|---|
| ![Wazuh Discover: custom soclab rules at level 10 and above](docs/img/ui-wazuh-alerts.png) | ![Wazuh MITRE ATT&CK dashboard over 14 days](docs/img/ui-wazuh-mitre.png) |
| Wazuh: custom rule hits (level ≥ 10, 14 days) | Wazuh: MITRE ATT&CK view |
| ![DFIR-IRIS case list](docs/img/ui-iris-cases.png) | ![DFIR-IRIS case for the DCSync alert, with conclusion, evidence and response](docs/img/ui-iris-case.png) |
| DFIR-IRIS: cases opened by the SOAR workflow | DFIR-IRIS: the DCSync case with its assets and indicators |
| ![OPNsense Suricata alerts including custom SOCLAB signatures](docs/img/ui-suricata.png) | ![Velociraptor client list](docs/img/ui-velociraptor.png) |
| Suricata on OPNsense, including the custom SOCLAB signatures | Velociraptor clients on every endpoint |
| ![Wazuh agents by status, OS and group](docs/img/ui-wazuh-agents.png) | ![Uptime Kuma service monitors](docs/img/ui-kuma.png) |
| Wazuh agents and agent groups | Uptime Kuma: per-minute service checks |

Screenshots are taken by [scripts/capture-screenshots.py](scripts/capture-screenshots.py) (headless Chrome over the DevTools protocol). Hosts that are suspended between sessions show as disconnected.

## Highlights

**1. AD attack chain vs. default detections** · [attack matrix](reports/attack-matrix.md)
The default rules caught the noisy steps (scanning, spraying, brute force) and missed the quiet ones. AS-REP roasting, Kerberoasting and DCSync left the right events (4768, 4769, 4662) but no alert. For Kerberoasting the cause was a stock level-0 rule that claimed every 4769 first.

<p align="center"><img src="docs/img/attack-chain.svg" alt="AD attack chain: 3 techniques detected, 3 partial, 4 gaps" width="100%"></p>

**2. Silent log loss under attack** · [case study](reports/case-study-agent-log-loss.md)
The agent's send buffer overflowed and ~95,000 events were discarded. Measuring showed a real ceiling of about 50–65 events per second whatever the configuration said. One fix was rejected by the agent and rolled back; the second was verified end to end.

**3. Network vs. endpoint visibility** · [case study](reports/case-study-network-vs-endpoint.md)
SYN scans show up only on the network, SQL injection without a tool signature only in web logs, an EICAR download only on the endpoint. Traffic inside one subnet never reaches the IDS.

**4. Hunting what the alerts cannot show** · [hunts](reports/hunts/) · [forensics](reports/forensics/)
The SIEM stores alerts only, so Velociraptor collected the rest from the hosts. A memory image of the workstation gave back the decoded payload of an encoded PowerShell implant from three separate processes.

## Architecture

The diagram at the top shows the zones, hosts and log flows. Firewall policy (least privilege between zones):

| From \ To | CORP | DMZ | SOC | ATTACK | Internet |
|---|---|---|---|---|---|
| **CORP** | — | HTTP/HTTPS | Wazuh 1514/1515 only | ❌ | ✅ |
| **DMZ** | ❌ (alerted) | — | Wazuh 1514/1515 only (else alerted) | ❌ | updates |
| **SOC** | admin, IR | ✅ | — | ❌ | ✅ |
| **ATTACK** | ✅ *assumed breach* | ✅ | ❌ | — | ✅ |

Full addressing and design notes: [docs/ip-plan.md](docs/ip-plan.md) · logging coverage: [docs/logging-baseline.md](docs/logging-baseline.md)

## Tech stack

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
