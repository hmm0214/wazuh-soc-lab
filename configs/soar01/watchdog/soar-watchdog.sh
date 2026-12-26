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
PERSIST=/var/lib/soar-watchdog           # survives reboot; holds the last-OK timestamp
mkdir -p "$STATE" "$PERSIST"
log() { logger -t soar-watchdog "$*"; }

# Auto-backfill: after a repair, replay the alerts SIEM01 raised while Shuffle was down.
SIEM=10.10.30.10
BFKEY=/root/.ssh/soar_backfill_rsa
BFUSER=soarbackfill
# Shuffle accepts webhook calls before its worker exists and then drops them silently, so a
# replay right after "repair done" is lost (drill 2026-12-14: 23 alerts sent, 0 executions).
# Wait until a shuffle-workers container has been running for 30 s (at most 4 min).
# The backend starts later than nginx in front of it: "/" answers 200 while the webhook still gets
# 502 (2026-12-26: 19 alerts), so the API must answer too (401 without a key is fine).
workers_ready() {
    local id started code
    code=$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:3001/api/v1/getinfo)
    case "$code" in 2??|4??) ;; *) return 1 ;; esac
    id=$(docker ps -q --filter name=shuffle-workers | head -1)
    [ -n "$id" ] || return 1
    started=$(date -d "$(docker inspect -f '{{.State.StartedAt}}' "$id")" +%s 2>/dev/null) || return 1
    [ $(( $(date +%s) - started )) -ge 30 ]
}
# The window still owed is kept in $PENDING as "SINCE UNTIL" (UTC). UNTIL is "-" while Shuffle is not
# ready yet, because alerts are still being lost and the end is not known.
# SIEM01 sends one batch per call and returns where the next one starts, so a large window is
# worked off over several checks and an interrupted one continues where it stopped.
PENDING="$PERSIST/backfill-pending"
utc() { date -u -d "@$1" +%Y-%m-%dT%H:%M:%S; }
# backfill SINCE UNTIL: returns 0 when the window is finished, 1 when part of it is still owed.
backfill() {
    local since=$1 until=$2 out result next
    if [ ! -f "$BFKEY" ]; then
        log "backfill skipped: $BFKEY missing (run setup-soar-backfill.py)"
        return 0
    fi
    echo "$since $until" > "$PENDING"
    for _ in $(seq 1 24); do workers_ready && break; sleep 10; done
    if ! workers_ready; then
        log "backfill deferred: Shuffle worker not ready, window from $since kept"
        return 1
    fi
    [ "$until" = "-" ] && until=$(utc "$(date +%s)")
    echo "$since $until" > "$PENDING"
    log "backfill: replay SIEM01 alerts $since .. $until"
    out=$(ssh -i "$BFKEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
              -o ConnectTimeout=10 "$BFUSER@$SIEM" "$since $until" 2>&1)
    result=$(echo "$out" | grep '^RESULT ' | tail -1)
    next=$(echo "$result" | sed -n 's/.* next=\([0-9T:-]*\)$/\1/p')
    if [ -z "$next" ]; then
        log "backfill failed, window kept: $(echo "$out" | tail -1)"
        return 1
    fi
    if [ "$next" != "-" ]; then
        echo "$next $until" > "$PENDING"
        log "backfill continues on the next check: ${result#RESULT }"
        return 1
    fi
    rm -f "$PENDING"
    log "backfill done: ${result#RESULT }"
    return 0
}
# After a repair: everything since the last healthy check, or since the point an earlier,
# unfinished backfill had reached. One minute of slack so an alert on the boundary is not missed.
backfill_after_repair() {
    local last since
    if [ -f "$PENDING" ]; then
        read -r since _ < "$PENDING"
    else
        last=$(cat "$PERSIST/last-ok" 2>/dev/null || echo 0)
        if [ "$last" -le 0 ] || [ $(( $(date +%s) - last )) -lt 90 ]; then
            log "backfill skipped: no last-OK mark, or a gap under 90 s"
            return 0
        fi
        since=$(utc $(( last - 60 )))
    fi
    backfill "$since" -
}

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
    # a window still owed from an earlier repair: retry it before moving the last-OK mark
    if [ -f "$PENDING" ]; then
        read -r since until < "$PENDING"
        backfill "$since" "$until" || exit 0
    fi
    date +%s > "$PERSIST/last-ok"   # remember the last healthy moment for the next backfill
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
    if check; then
        log "repair done: Shuffle and IRIS answer"
        rm -f "$STATE/fails"
        backfill_after_repair && date +%s > "$PERSIST/last-ok"
        exit 0
    fi
    sleep 10
done
log "repair did not help: Shuffle or IRIS still down after 3 min, needs an operator"
exit 1
