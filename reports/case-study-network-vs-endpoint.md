# Case study: what the network sees vs. what the endpoint sees

The same attacks were run against the lab and checked against two independent sources:
- **Network:** Suricata IDS on the OPNsense firewall plus the firewall's own block log, shipped to Wazuh over syslog.
- **Endpoint:** the Wazuh agent on the target host (web server logs, auth.log, auditd, Windows Security, Sysmon, Defender).

Setup and step-by-step results: [docs/phase-03-network-detection.md](../docs/phase-03-network-detection.md) (Vietnamese).

## Results

| Test | Network (Suricata / firewall) | Endpoint (Wazuh agent) |
|---|---|---|
| SYN port scan from Kali (`nmap -sS`) | ✅ `ET SCAN` signatures | ❌ connections never complete, so the host logs nothing |
| Version/script scan (`nmap -sV -sC`) | ✅ level 10, **29 identical alerts for one scan** | ❌ only raw nginx access lines |
| SSH brute force (`hydra`, 60 attempts) | ✅ "frequent SSH connections" (many connections from one source) | ✅ which usernames were tried and whether any succeeded (5710, 5763) |
| `sqlmap` user agent | ✅ `ET SCAN Sqlmap` | ❌ |
| SQL injection payload with a normal user agent | ❌ no signature matched | ✅ web attack rule on the nginx log |
| Path traversal (`../../etc/passwd`) | ✅ | ✅ (the only test both sides caught) |
| Nikto, 1 request vs. 8 requests | ❌ / ✅ (signature threshold: 5 requests in 60 s) | ❌ / ❌ |
| DMZ host probing CORP or SOC | ✅ custom zone-aware rules (level 8) | ❌ |
| EICAR test file downloaded over HTTP | ❌ ET Open has no generic EICAR signature | ✅ Defender detection (level 12) + Sysmon file-create alert |
| AS-REP roasting, Kerberoasting, DCSync from Kali (ATTACK → CORP) | ⚠️ traffic crosses the IDS, but the only alert was a **false positive** (an old MS14-068 "GoldenPac" signature matching normal Kerberos) | ⚠️ the right events are logged (4768, 4769, 4662) but no default rule fires (Phase 5 work) |
| Same attacks from a compromised CORP workstation | ❌ same-subnet traffic never crosses the firewall | same as above |

## Takeaways
1. **Neither layer is enough on its own.** Each one catches attacks the other misses, and only one test was caught by both.
2. **Reconnaissance is a network problem.** Half-open scans leave nothing on the host.
3. **Encrypted or "clean-looking" payloads are an endpoint problem.** Without a tool signature, only the application log saw the SQL injection. Over HTTPS the firewall IDS would be blind entirely.
4. **Placement matters.** An IDS on the firewall does not see east–west traffic inside a zone, which is where most Active Directory attacks happen.
5. **Thresholds create blind spots.** A slow scanner stays under the 5-requests-per-minute Nikto threshold.
6. **Volume is its own problem.** One scan produced 29 level-10 alerts; real environments need aggregation (one alert per source per time window).
7. **A misconfigured IDS fails silently.** With `HOME_NET` set too wide, the attacker counted as "internal" and Suricata raised nothing, with no error. Every configuration change is now validated with a real attack.

## What was built for this
- Suricata in IDS mode on three zones with 13 ET Open rulesets, configured via the OPNsense API ([scripts/opnsense-ids.py](../scripts/opnsense-ids.py)).
- Syslog over TCP to Wazuh, plus a custom decoder that parses the syslog-wrapped EVE JSON ([configs/wazuh/manager/decoders/](../configs/wazuh/manager/decoders/)).
- Rules that map Suricata severity 1/2/3 to Wazuh levels 10/7/4, and zone-aware firewall rules ([configs/wazuh/manager/rules/](../configs/wazuh/manager/rules/)).
