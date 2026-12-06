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
| 0 | Foundations & planning | Network diagram, IP plan | ⬜ |
| 1 | [Network + Active Directory](docs/phase-01-network-ad.md) | OPNsense + AD domain, user population script | ⬜ |
| 2 | [SIEM + endpoint telemetry](docs/phase-02-siem-telemetry.md) | Wazuh deployment, logging baseline | ⬜ |
| 3 | [Network detection](docs/phase-03-network-detection.md) | Suricata → Wazuh | ⬜ |
| 4 | [Adversary emulation](docs/phase-04-adversary-emulation.md) | Attack → log → alert matrix | ⬜ |
| 5 | [Detection engineering](docs/phase-05-detection-engineering.md) | Custom Wazuh/Sigma rules, ATT&CK coverage | ⬜ |
| 6 | SOAR & case management | Automated enrichment workflow | ⬜ |
| 7 | Cloud security | CloudTrail detections, honeypot report, KQL | ⬜ |
| 8 | Threat hunting & DFIR | Hunting reports, memory forensics | ⬜ |
| 9 | Purple-team capstone | Full incident report + IR playbook | ⬜ |
| 10 | Write-ups | Blog posts, polished repo | ⬜ |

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
