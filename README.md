# Home SOC Lab: Wazuh SIEM · Active Directory · Suricata IDS · Adversary Emulation

A self-built Security Operations Center lab. It models a small company network (firewall with four security zones, an Active Directory domain, a workstation, a public-facing web server), centralizes logs from every layer into a SIEM, attacks the network with real tooling mapped to MITRE ATT&CK, and measures what the SOC detects and what it misses.

Everything is built from scripts and documented: zero-touch OS installs, firewall config generated from code, SIEM rules and agent configuration in version control, repeatable attack scenarios, and change and incident records kept the way an MSSP keeps them.

> **Status:** phases 0–4 complete (infrastructure, telemetry, network detection, adversary emulation). Phase 5 (detection engineering) is in progress. See the [roadmap](#roadmap).

## At a glance

| | |
|---|---|
| **Scale** | 6 VMs, 4 isolated network zones (CORP, DMZ, SOC, ATTACK) behind an OPNsense firewall; AD domain with 54 users across 6 departments, OUs, groups, GPOs |
| **Telemetry** | Windows Security (Advanced Audit Policy via GPO), Sysmon, PowerShell 4103/4104, Defender, Task Scheduler; Linux auditd, auth.log, nginx; OPNsense firewall log; Suricata EVE alerts |
| **Network detection** | Suricata 8 in IDS mode on 3 zones, 13 ET Open rulesets, alerts shipped over syslog/TCP with a custom Wazuh decoder and severity-mapped rules |
| **Adversary emulation** | 10 ATT&CK techniques from a Kali attacker: recon, user enumeration, AS-REP roasting, password spraying, BloodHound, Kerberoasting, DCSync, remote execution, lateral movement |
| **Detection results** | 3 techniques detected well, 3 partially, **4 detection gaps** (log present, no alert), documented in an [attack → log → alert matrix](reports/attack-matrix.md) |
| **Operations finding** | Found that the Windows SIEM agent **silently dropped ~95,000 events** (including the antivirus detections) during an attack; root-caused, fixed (≈50 → ≈280 events/s), and wrote it up as an incident ([case study](reports/case-study-agent-log-loss.md)) |
| **Automation** | 30+ scripts: unattended Windows Server/Windows 11/Kali builds, firewall config generator, OPNsense and Wazuh API tooling, agent deployment, 10 attack scenarios |
| **Process** | [Change records](ops/changes/), [incident records](ops/incidents/) with timeline, MTTD/MTTR and root cause, health-check and reporting templates |

## Highlights

**1. AD attack chain vs. default detections** · [reports/attack-matrix.md](reports/attack-matrix.md)
Ran a full chain from an unauthenticated foothold to domain compromise (DCSync of `krbtgt`). Default Wazuh rules caught the noisy steps (scanning, spraying, brute force) but none of the quiet credential attacks: AS-REP roasting, Kerberoasting and DCSync left the right events (4768 `PreAuthType=0`, 4769 `0x17`, 4662 replication GUIDs) with no alert. Each gap is now a Phase 5 detection backlog item.

**2. Silent log loss under attack** · [reports/case-study-agent-log-loss.md](reports/case-study-agent-log-loss.md)
While the domain controller was under attack, the agent's send buffer overflowed and ~95,000 events were discarded, including Microsoft Defender blocking a backdoor account. Measured the real throughput ceiling (≈50–65 EPS regardless of configuration), tested two fixes (one was rejected by the agent and rolled back), and verified the final fix end to end.

**3. Network vs. endpoint visibility** · [reports/case-study-network-vs-endpoint.md](reports/case-study-network-vs-endpoint.md)
Compared IDS and host telemetry on the same attacks: SYN scans are visible only on the network, SQL injection without a tool signature only in web logs, an EICAR download only on the endpoint, and same-subnet traffic never reaches the IDS at all.

**4. Zone-aware detections**
Custom rules raise an alert when the firewall blocks DMZ → CORP or DMZ → SOC traffic: by design the web server never initiates those connections, so one attempt suggests a compromised DMZ host probing inward.

## Architecture

```mermaid
flowchart TB
    INET((Internet))
    FW["FW01 · OPNsense 26.7<br/>4-zone firewall + Suricata IDS"]
    INET --- FW

    subgraph CORP["CORP 10.10.10.0/24"]
        DC["DC01 · Windows Server 2022<br/>AD DS · DNS · GPO"]
        WS["WS01 · Windows 11<br/>domain workstation"]
    end
    subgraph DMZ["DMZ 10.10.20.0/24"]
        WEB["WEB01 · Ubuntu 24.04<br/>nginx + OWASP Juice Shop"]
    end
    subgraph SOC["SOC 10.10.30.0/24"]
        SIEM["SIEM01 · Wazuh 4.14<br/>manager · indexer · dashboard"]
    end
    subgraph ATK["ATTACK 10.10.40.0/24"]
        KALI["KALI01 · Kali Linux<br/>Impacket · NetExec · BloodHound"]
    end

    FW --- CORP & DMZ & SOC & ATK
    DC & WS -. "agent: Security, Sysmon,<br/>PowerShell, Defender" .-> SIEM
    WEB -. "agent: auditd, auth, nginx" .-> SIEM
    FW -. "syslog/TCP: Suricata EVE + filterlog" .-> SIEM
    KALI == "attacks" ==> CORP & DMZ
```

Firewall policy (least privilege between zones):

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
| Adversary emulation | Kali Linux, Impacket, NetExec, BloodHound, John the Ripper, Nmap, Hydra |
| Automation | Python (OPNsense/Wazuh REST APIs, WinRM via pypsrp, SSH via paramiko), PowerShell, Bash, unattended installs |
| Framework | MITRE ATT&CK |

## Roadmap

| # | Phase | Deliverable | Status |
|---|---|---|---|
| 0 | Foundations & planning | Network design, IP plan, firewall matrix | ✅ |
| 1 | [Network + Active Directory](docs/phase-01-network-ad.md) | Segmented firewall, AD domain, unattended DC01/WS01 builds | ✅ |
| 2 | [SIEM + endpoint telemetry](docs/phase-02-siem-telemetry.md) | Wazuh agents, audit GPO, Sysmon, [logging baseline](docs/logging-baseline.md) | ✅ |
| 3 | [Network detection](docs/phase-03-network-detection.md) | Suricata + firewall log → Wazuh, custom decoder, zone-aware rules, validation | ✅ |
| 4 | [Adversary emulation](docs/phase-04-adversary-emulation.md) | 10-technique AD attack chain, [attack matrix](reports/attack-matrix.md), log-loss fix | ✅ |
| OPS | SOC operations | Change & incident management, inventory, health checks, log-loss alerting, backup/restore drills | 🟡 in progress |
| 5 | [Detection engineering](docs/phase-05-detection-engineering.md) | Rules for the Phase 4 gaps, false-positive tuning, re-test | 🟡 in progress |
| 6 | SOAR & case management | Automated enrichment (VirusTotal, AbuseIPDB), case management | planned |
| 7 | Cloud security | AWS CloudTrail / Azure Sentinel detections, honeypot | planned |
| 8 | Threat hunting & DFIR | Hypothesis-driven hunts, memory forensics | planned |
| 9 | Purple-team capstone | End-to-end incident with full IR report | planned |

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
| [scripts/attack-scenarios/](scripts/attack-scenarios/) | 10 repeatable attack scenarios run from the Kali VM |

## Repository layout

```
docs/       Build guides per phase (Vietnamese), IP plan, logging baseline, lab journal
configs/    Sysmon, Wazuh (decoders, rules, agent groups), OPNsense, GPO, unattended installs
scripts/    Build, deployment and API automation; attack-scenarios/
reports/    Attack matrix and case studies (English)
ops/        Change records, incident records, templates, asset inventory
```

Build guides are written in Vietnamese; this README, the attack matrix and the case studies are in English.

## Disclaimer

All attacks were run only against systems I own, inside an isolated lab network. Credentials are lab-only and are kept out of the repository.

Sysmon configuration is based on [sysmon-modular](https://github.com/olafhartong/sysmon-modular) by Olaf Hartong (MIT).
