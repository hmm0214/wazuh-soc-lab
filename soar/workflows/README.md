# Shuffle workflows

**Deployed workflow:** "Wazuh alert triage" — [wazuh-alert-triage.json](wazuh-alert-triage.json)
(export, secrets blanked) with its single step [wazuh-triage.py](wazuh-triage.py). It is created
through the Shuffle API by `scripts/setup-soar01-workflow.py`; no UI work is needed. The
node-by-node UI build below is kept as a reference for extending it with Shuffle's own apps
(AbuseIPDB / VirusTotal / DFIR-IRIS / chat).

The workflow logic is in the playbooks ([brute force / spraying](../playbooks/brute-force-spraying.md),
[malware endpoint](../playbooks/malware-endpoint.md)). Shuffle workflows are built in the web
UI; this is the node-by-node build for the **brute force / spraying** workflow (the one
verified first). Export the finished workflow to JSON (with secrets stripped) back into this folder.

## Prerequisites in Shuffle
- An **AbuseIPDB** and a **VirusTotal** authentication set under *Admin -> App Auth* (paste the
  account API keys here).
- The **DFIR-IRIS** app configured with the IRIS URL (`https://10.10.30.20`) and an API token
  created in IRIS (*My settings -> API*).

## Brute force / spraying workflow

1. **Webhook trigger** — create it, copy the URL. Put the id into
   `configs/wazuh/manager/integration-shuffle.xml` and deploy the integration on SIEM01.
2. **Parse alert** (Shuffle Tools / regex or JSON path) — pull from the Wazuh alert body:
   - `rule.id`, `rule.level`, `rule.description`
   - source IP: `data.win.eventdata.ipAddress` (Windows) or `data.srcip` (syslog)
   - `data.win.eventdata.targetUserName`, `agent.name`, `timestamp`
3. **Condition** — if the source IP is in `10.10.0.0/16`, set a variable `origin=internal`
   (skip the WAN-block suggestion later); else `origin=external`.
4. **AbuseIPDB check** — HTTP GET `https://api.abuseipdb.com/api/v2/check`
   headers `Key: <auth>`, `Accept: application/json`; query `ipAddress=<src>&maxAgeInDays=90`.
   Keep `abuseConfidenceScore`, `countryCode`, `isp`, `totalReports`.
5. **Create IRIS case** (DFIR-IRIS app -> add case) —
   title `Brute force / spraying - $agent.name - $timestamp`,
   description = alert summary + extracted fields + the AbuseIPDB result; attach the raw alert
   as a note; set priority High if `rule.id == 100503` (a success) or `abuseConfidenceScore >= 50`.
6. **Notify** (Discord/Telegram app) — one line: host, account, source IP + abuse score,
   verdict, and the IRIS case link.
7. *(Optional, leave disabled)* a branch that, only for `origin=external` **and** rule 100503,
   writes a "proposed block" note to the case. No automatic blocking in the lab.

## Export

*Workflow menu -> Export*. Before committing the JSON here, remove any embedded auth/token
values (they belong in App Auth, not in the exported workflow).

## Verify

Deploy the integration, then run `scripts/attack-scenarios/02-password-spray.sh` from KALI01.
Expect a Shuffle run, an IRIS case with the AbuseIPDB enrichment for 10.10.40.10, and a
notification. Then clone the workflow for the malware playbook (swap AbuseIPDB for a
VirusTotal hash lookup).
