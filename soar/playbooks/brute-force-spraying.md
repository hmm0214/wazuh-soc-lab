# Playbook — Brute force / password spraying

**Trigger:** Wazuh alert level >= 10 whose rule points at authentication abuse —
4625 bursts (60122, 60204 "multiple failures same source"), 4776 on DC01, or the
Phase 5 rule **100503** "password spraying that succeeded" (many failures from one
source followed by a success).

**MITRE:** T1110.003 (password spraying), T1110.001 (brute force).

## Automated steps (Shuffle workflow)

1. **Receive** the Wazuh alert on the webhook trigger.
2. **Extract**: `data.win.eventdata.ipAddress` / `data.srcip`, `data.win.eventdata.targetUserName`,
   `agent.name`, `rule.id`, `rule.level`, `timestamp`.
3. **Enrich the source IP** with AbuseIPDB (`/api/v2/check`, `maxAgeInDays=90`).
   Keep `abuseConfidenceScore`, `countryCode`, `isp`, `totalReports`.
4. **Decide**:
   - Source IP is lab-internal (10.10.0.0/16) -> note "internal origin", do not block at WAN.
   - `abuseConfidenceScore >= 50` or rule 100503 (success) -> raise case priority to High.
5. **Create a DFIR-IRIS case** titled `Brute force / spraying - <agent.name> - <UTC>` with:
   the alert summary, the extracted fields, the AbuseIPDB result, and the raw alert as a note.
6. **Notify** Discord/Telegram with a one-line summary and the IRIS case link.
7. **(Optional, approval-gated) Containment**: if 100503 (a success) **and** the source is
   external, call Wazuh active response `firewall-drop` on the agent, or add the IP to the
   OPNsense block alias. In the lab this stays manual — document it as a proposed action in
   the case, do not auto-block.

## Analyst (human) steps

- Confirm whether any **4624 success** followed the failures from the same source/account
  (that is the line between "attempted" and "compromised").
- If a success: identify what the account can reach, reset its password, check for
  follow-on activity (new logons, Kerberos TGS requests, DCSync).
- Close as **TP** (escalate / incident) or **Benign TP** (known pen-test window, recorded).

## Evidence to attach to the case

- Wazuh alert id(s) and rule id(s), the time window (UTC) reviewed.
- Source IP enrichment (AbuseIPDB score, reports).
- The success/no-success determination with the 4624 alert id if present.

## Lab verification

Run `scripts/attack-scenarios/02-password-spray.sh` from KALI01. Expect: a Shuffle run,
an IRIS case with the AbuseIPDB enrichment for 10.10.40.10, and a notification.
