#!/bin/bash
# SOAR01 watchdog (systemd timer, every minute).
# After a VM suspend/resume the Docker networking on SOAR01 breaks: Shuffle (3001) and IRIS (443)
# accept TCP and then reset every connection, while all containers still show "Up". The fix is
# always the same (CHG-20261212-02/-04): restart dockerd, remove the stuck swarm worker service,
# restart orborus (it recreates the workers). This script detects the state and runs that fix.
#   - A check fails when Shuffle or IRIS gives no HTTP answer within 5 s on 127.0.0.1 or the LAN IP.
#   - Repair only after 2 failed checks in a row (one slow answer is not an outage).
#   - At most one repair per 10 minutes, so a real fault does not cause a restart loop.
# Every decision goes to syslog with tag soar-watchdog (journalctl -t soar-watchdog).
set -u
STATE=/run/soar-watchdog
mkdir -p "$STATE"
log() { logger -t soar-watchdog "$*"; }

ip=$(hostname -I | awk '{print $1}')
check() {
    local h
    for h in 127.0.0.1 "$ip"; do
        curl -s -o /dev/null -m 5 "http://$h:3001/" || return 1
        curl -sk -o /dev/null -m 5 "https://$h/" || return 1
    done
    return 0
}

# Docker itself still starting (boot, or right after our own repair): not our case.
systemctl is-active -q docker || { log "docker not active, skip"; exit 0; }

if check; then
    [ -f "$STATE/fails" ] && log "Shuffle and IRIS answer again"
    rm -f "$STATE/fails"
    exit 0
fi

fails=$(( $(cat "$STATE/fails" 2>/dev/null || echo 0) + 1 ))
echo "$fails" > "$STATE/fails"
log "check failed ($fails in a row): Shuffle 3001 or IRIS 443 gives no HTTP answer"
[ "$fails" -lt 2 ] && exit 0

now=$(date +%s)
last=$(cat "$STATE/last-repair" 2>/dev/null || echo 0)
if [ $(( now - last )) -lt 600 ]; then
    log "repair skipped: last repair $(( now - last )) s ago (limit 600 s)"
    exit 0
fi
echo "$now" > "$STATE/last-repair"

log "repair: restart docker, remove shuffle-workers, restart shuffle-orborus"
systemctl restart docker
for _ in $(seq 1 30); do docker info >/dev/null 2>&1 && break; sleep 2; done
docker service rm shuffle-workers >/dev/null 2>&1 && log "removed service shuffle-workers"
docker restart shuffle-orborus >/dev/null 2>&1 && log "restarted shuffle-orborus"

for _ in $(seq 1 18); do
    if check; then log "repair done: Shuffle and IRIS answer"; rm -f "$STATE/fails"; exit 0; fi
    sleep 10
done
log "repair did not help: Shuffle or IRIS still down after 3 min, needs an operator"
exit 1
