# Home SOC Lab — Hybrid (On-prem + AWS + Azure)

A self-built Security Operations Center lab that simulates a small company network, attacks it, and detects, investigates and responds to those attacks the way a real SOC does.

> Status: 🚧 In progress — see [Roadmap](#roadmap)

## Architecture

```mermaid
flowchart TB
    subgraph CLOUD["☁️ Cloud"]
        AWS["AWS<br/>CloudTrail · GuardDuty<br/>EC2 Cowrie honeypot"]
        AZ["Azure<br/>Microsoft Sentinel<br/>Entra ID sign-in logs"]
    end

    subgraph LOCAL["🖥️ VMware Workstation"]
        FW["FW01 — OPNsense<br/>+ Suricata IDS"]
        subgraph CORP["CORP 10.10.10.0/24"]
            DC["DC01<br/>Win Server 2022 · AD/DNS"]
            WS["WS01<br/>Windows 11 · Sysmon"]
        end
        subgraph DMZ["DMZ 10.10.20.0/24"]
            WEB["WEB01<br/>Ubuntu · DVWA / Juice Shop"]
        end
        subgraph SOC["SOC 10.10.30.0/24"]
            SIEM["SIEM01<br/>Wazuh"]
            SOAR["SOAR01<br/>Shuffle + DFIR-IRIS"]
        end
        subgraph ATK["ATTACK 10.10.40.0/24"]
            KALI["KALI01"]
        end
    end

    FW --- CORP & DMZ & SOC & ATK
    DC & WS & WEB -. agent logs .-> SIEM
    FW -. Suricata alerts .-> SIEM
    SIEM -- alerts --> SOAR
    AWS -. CloudTrail via S3 .-> SIEM
```

Full addressing: [docs/ip-plan.md](docs/ip-plan.md)

## Tech stack

| Area | Tools |
|---|---|
| SIEM / XDR | Wazuh, Microsoft Sentinel (KQL), Splunk Free (SPL) |
| Endpoint telemetry | Sysmon, Windows Advanced Audit Policy, PowerShell logging, auditd |
| Network | OPNsense, Suricata (ET Open), Zeek (optional) |
| Identity | Active Directory, Group Policy, Entra ID |
| Adversary emulation | Atomic Red Team, Kali Linux, Impacket, Sliver |
| SOAR / Case mgmt | Shuffle, DFIR-IRIS, VirusTotal, AbuseIPDB |
| Hunting / DFIR | Velociraptor, Volatility 3, Eric Zimmerman tools |
| Cloud | AWS CloudTrail, GuardDuty, Cowrie honeypot, Azure Sentinel |
| Framework | MITRE ATT&CK, Sigma, ATT&CK Navigator |

## Roadmap

| # | Phase | Deliverable | Status |
|---|---|---|---|
| 0 | Foundations & planning | Network diagram, IP plan | 🟡 |
| 1 | [Network + Active Directory](docs/phase-01-network-ad.md) | OPNsense + AD domain, unattended DC01/WS01 builds | ✅ |
| 2 | [SIEM + endpoint telemetry](docs/phase-02-siem-telemetry.md) | Wazuh agents, audit GPO, Sysmon, [logging baseline](docs/logging-baseline.md) | ✅ |
| 3 | [Network detection](docs/phase-03-network-detection.md) | Suricata IDS + firewall log → Wazuh, custom decoder and zone-aware rules, Kali + EICAR validation | ✅ |
| OPS | SOC operations (runs alongside 4–9) | Agent/log-source inventory, health checks, log-loss alerting, uptime monitoring, change management, backup/restore drills, SOPs, game days, monthly ops report | ⬜ |
| 4 | [Adversary emulation](docs/phase-04-adversary-emulation.md) | 10-step AD attack chain from KALI01, [attack → log → alert matrix](reports/attack-matrix.md), agent log-loss fix | ✅ (Atomic Red Team optional, paused) |
| 5 | [Detection engineering](docs/phase-05-detection-engineering.md) | Custom Wazuh/Sigma rules, ATT&CK coverage (backlog of 11 items from Phase 4) | ⏭ next |
| 6 | SOAR & case management | Automated enrichment workflow | ⬜ |
| 7 | Cloud security | CloudTrail detections, honeypot report, KQL | ⬜ |
| 8 | Threat hunting & DFIR | Hunting reports, memory forensics | ⬜ |
| 9 | Purple-team capstone | Full incident report + IR playbook | ⬜ |
| 10 | Write-ups | Blog posts, polished repo | ⬜ |

## Automation (infrastructure as code)

The lab is rebuilt from scripts rather than by clicking through installers:

| Script | What it does |
|---|---|
| [scripts/setup-vmnets.ps1](scripts/setup-vmnets.ps1) | Creates the four isolated VMware networks (VMnet10–13) |
| [scripts/opnsense-build-config.py](scripts/opnsense-build-config.py) | Turns a stock OPNsense `config.xml` into the segmented lab firewall (zones, aliases, rule matrix) |
| [scripts/opnsense-config.py](scripts/opnsense-config.py) | Downloads / restores OPNsense configuration through the web GUI |
| [scripts/build-dc01-iso.py](scripts/build-dc01-iso.py) + [configs/dc01/](configs/dc01/) | Zero-touch Windows Server 2022 install: unattended setup, VMware Tools, static IP, AD forest promotion |
| [configs/dc01/post-promotion.ps1](configs/dc01/post-promotion.ps1) | NTP for the PDC emulator, DNS forwarders, AD population, GPO skeleton |
| [scripts/ad-populate.ps1](scripts/ad-populate.ps1) | 50+ users across 6 departments plus 5 deliberate, ATT&CK-mapped weaknesses |
| [scripts/test-firewall-from-corp.ps1](scripts/test-firewall-from-corp.ps1) | Verifies the firewall matrix from the CORP zone |

## Repository layout

```
docs/               Build guides & checklists per phase
diagrams/           Network / workflow diagrams
configs/            Sysmon, Wazuh, OPNsense, GPO configs
scripts/            AD population, attack scenarios
detections/         Wazuh XML, Sigma, KQL, SPL rules
attack-navigator/   ATT&CK coverage layers
soar/               Shuffle workflow exports
reports/            Incident, hunting and honeypot reports
```

## Disclaimer

All attacks are performed only against systems I own, inside an isolated lab network. Credentials in this repo are lab-only.
