# Case study: the SIEM agent silently dropped ~95,000 events during an attack

| | |
|---|---|
| Date | 2026-12-07 (UTC) |
| Asset | DC01, the domain controller (Wazuh agent 001) |
| Severity | SEV1: a critical asset lost telemetry while it was under attack |
| Impact | ~95,000 events discarded, including Microsoft Defender detections (1116/1117) of a blocked backdoor account |
| Time to detect / to restore | ~12 min after the first automatic alert / ~31 min after the start |
| Full record | [ops/incidents/OPS-INC-20261208-02.md](../ops/incidents/OPS-INC-20261208-02.md) (Vietnamese) · change [CHG-20261208-06](../ops/changes/CHG-20261208-06.md) |

## Summary
During the adversary-emulation phase, the attacker VM guessed ~20,000 passwords against the domain controller and then ran remote command execution over SMB. The domain controller generated security events faster than the Wazuh agent could forward them. The agent's send buffer filled up and the agent discarded new events. Among the lost events were Microsoft Defender's detections. Defender had blocked the attacker from creating a backdoor Domain Admin account, but the SOC never saw it.

The fix was verified end to end: after the change, the same type of activity reached the SIEM within 5 seconds with no loss.

## How it was noticed
Wazuh did raise alerts from the first second: rule 202 (buffer 90%), 203 ("events may be lost", level 9) and 204 ("flooded", level 12). Nobody was notified, because no alerting channel existed yet. The gap was found while reconciling the attack log against the SIEM. Service-creation alerts (7045) arrived up to 6 minutes late, and there were no Defender alerts at all, even though the Defender channel is collected.

## Timeline (UTC)
| Time | Event |
|---|---|
| 21:22 | Password guessing against the Domain Admin account starts (~20,000 × 4625/4776) |
| 21:23:48 | Agent buffer alerts 202 → 203 → 204 |
| 21:27:31 | Flood ends; DCSync runs right after it (the real attack hides behind the noise) |
| 21:29–21:34 | Remote execution (smbexec) plus a hung `wmiexec` process cause a second flood; Defender blocks the backdoor |
| ~21:36 | Analyst notices late 7045 alerts and missing Defender alerts |
| ~21:40 | Agent state confirms the loss: `msg_count=187941`, `msg_sent=93012` |
| 21:40–21:55 | Diagnosis and two fix attempts (see below) |
| 21:55 | Fix deployed to all Windows agents |
| 22:06 | Verified during the next attack step: alert arrives 5 s after the event |

## Diagnosis
1. **Is the manager overloaded?** No. Analysis queues were at 0% and SIEM01's CPU was idle.
2. **Is the agent host overloaded?** No. The agent used ~2% CPU.
3. **What is the real send rate?** Measured ≈50–65 events/s, **whatever `events_per_second` was set to** (500 by default, then 1000).
4. **Hypothesis:** the agent sleeps `1000 / EPS` ms between events, and Windows cannot sleep for less than one timer tick (~15.6 ms). That puts the ceiling at ≈64 events/s, which matches the measurement. This is inferred from the measurements; the agent source was not read to confirm it.

## Fix attempts
| Attempt | Result |
|---|---|
| Raise `events_per_second` to 1000 | No change: still ≈50–65 EPS |
| Set `events_per_second` to 0 (unlimited) | **Rejected** by the agent (error 1235), and the agent then refused the *whole* shared configuration. Rolled back immediately |
| Disable the client buffer (`<client_buffer><disabled>yes</disabled>`) | ≈280 EPS, `msg_sent = msg_count`, manager queues stay at 0%. **Kept** |

The final configuration is in version control with the measurements in a comment: [configs/wazuh/shared/windows/agent.conf](../configs/wazuh/shared/windows/agent.conf).

## Root cause
- **Technical:** the Windows agent's effective rate limit is far below the configured value, and an attack can produce events much faster than that.
- **Monitoring:** the SIEM raised high-severity alerts about its own health, but they had no route to a person.
- **Design:** every log channel shares one buffer, so noisy events (4625 logon failures, 5140 share access) pushed out high-value events (Defender detections, new services).

## Residual risk
- With no client-side throttling, a flooded host can push a large burst into the manager. The manager absorbed this one easily, but analysis-engine drops (`events_dropped`) now need monitoring.
- **Log flooding to blind the SIEM is a real attacker technique.** The pressure has moved from the agent to the manager. It has not gone away.

## Takeaways
1. **"No alert" only means "no attack" if the logs actually arrived.** Pipeline health alerts are security alerts.
2. **Detection without notification is not detection.** The SIEM knew within a second; people found out 12 minutes later.
3. **Measure, don't trust the config value.** The setting said 500 EPS; the system did ~60.
4. **Test changes on one agent before pushing to a group:** an invalid value made the agent reject all of its shared configuration.

## Follow-ups
- Health check that compares `msg_count` with `msg_sent` per agent, and a notification channel for rules 203/204 (SOC operations track).
- Detection rules that raise severity for Defender 1116/1117 and for suspicious service creation (Phase 5 backlog, [attack matrix](attack-matrix.md)).
