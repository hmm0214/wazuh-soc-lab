#!/bin/bash
# WEB01 watchdog (systemd timer, every minute).
# After a VM suspend/resume, docker0 on WEB01 can lose its IPv4 address: the juice-shop container
# still shows "Up", nginx answers 502 and Uptime Kuma reports the site down (seen 2026-12-15,
# OPS-INC-20261215-01; same family as the SOAR01 fault, CHG-20261212-05). Fix: restart dockerd.
# Acts only on that exact signature, so a stopped container (a real outage, or a game day fault)
# is left alone for the people on call:
#   - container juice-shop is running, AND
#   - 127.0.0.1:3000 gives no HTTP answer within 5 s, AND
#   - docker0 has no IPv4 address,
#   - for 2 checks in a row; at most one repair per 10 minutes.
# Decisions go to syslog with tag web-watchdog (journalctl -t web-watchdog); the Wazuh agent
# ships them to the SIEM.
set -u
STATE=/run/web-watchdog
mkdir -p "$STATE"
log() { logger -t web-watchdog "$*"; }

running=$(docker inspect -f '{{.State.Running}}' juice-shop 2>/dev/null || echo false)
if [ "$running" != "true" ]; then
    rm -f "$STATE/fails"; exit 0          # stopped container: not ours to fix
fi
if curl -s -o /dev/null -m 5 http://127.0.0.1:3000/; then
    rm -f "$STATE/fails"; exit 0
fi
if ip -4 addr show docker0 2>/dev/null | grep -q 'inet '; then
    log "juice-shop not answering but docker0 has IPv4: not the resume fault, no action"
    rm -f "$STATE/fails"; exit 0
fi
fails=$(( $(cat "$STATE/fails" 2>/dev/null || echo 0) + 1 ))
echo "$fails" > "$STATE/fails"
if [ "$fails" -lt 2 ]; then
    log "check failed ($fails/2): juice-shop up, no answer on 3000, docker0 without IPv4"
    exit 0
fi
now=$(date +%s); last=$(cat "$STATE/last-repair" 2>/dev/null || echo 0)
if [ $(( now - last )) -lt 600 ]; then
    log "repair skipped: last repair $(( now - last )) s ago (limit 600 s)"; exit 0
fi
echo "$now" > "$STATE/last-repair"
log "repair: restart docker (docker0 lost IPv4 after resume)"
systemctl restart docker
for i in $(seq 1 20); do
    curl -s -o /dev/null -m 3 http://127.0.0.1:3000/ && { log "repair done: juice-shop answers"; rm -f "$STATE/fails"; exit 0; }
    sleep 3
done
log "repair failed: juice-shop still not answering"
exit 1
