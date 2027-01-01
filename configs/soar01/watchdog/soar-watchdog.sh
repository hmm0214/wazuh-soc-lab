#!/bin/bash
# SOAR01 watchdog (systemd timer, every minute).
# After a VM suspend/resume the Docker networking on SOAR01 breaks: Shuffle (3001) and IRIS (443)
# accept TCP and then reset every connection, while all containers still show "Up". The fix is
# always the same (CHG-20261212-02/-04): restart dockerd, remove the stuck swarm worker service,
# restart orborus (it recreates the workers). This script detects the state and runs that fix.
#   - A check fails when Shuffle or IRIS gives no HTTP answer within 5 s on 127.0.0.1 or the LAN IP.
#   - Repair only after 2 failed checks in a row (one slow answer is not an outage).
#   - At most one repair per 10 minutes, so a real fault does not cause a restart loop.
#   - Shuffle's page can answer while its backend is down (nginx returns 502 to the webhook). The API
#     is checked separately: after 5 failed checks in a row the backend and the frontend are restarted.
#   - shuffle-orborus hands queued alerts to the workers; when it is not running it is started.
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
api_ok() {
    local code
    code=$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:3001/api/v1/getinfo)
    case "$code" in 2??|4??) return 0 ;; *) return 1 ;; esac
}
# Without orborus Shuffle accepts alerts and queues them, but nothing runs (2027-01-02).
orborus_up() { [ "$(docker inspect -f '{{.State.Running}}' shuffle-orborus 2>/dev/null)" = true ]; }
# orborus keeps a fixed address on the swarm network. When Docker restarts, another task can take
# that address first and orborus then fails to start ("Address already in use"). Detached from the
# network it gets a new one. The worker service goes first; orborus creates it again.
restart_orborus() {
    docker service rm shuffle-workers >/dev/null 2>&1 && log "removed service shuffle-workers"
    docker network disconnect -f shuffle_swarm_executions shuffle-orborus >/dev/null 2>&1
    if timeout 90 docker restart shuffle-orborus >/dev/null 2>&1; then
        log "restarted shuffle-orborus"
    else
        log "restart of shuffle-orborus failed"
    fi
}
workers_ready() {
    local id started
    api_ok && orborus_up || return 1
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

# Every repair leaves the previous swarm tasks behind, as Exited or Dead containers. They keep old
# image layers: 80 of them had filled the disk to 85 % by 2027-01-02. "docker rm" answers "No such
# container" for the Dead ones (the daemon lists them but has already dropped them), so their
# records are removed while dockerd is stopped. Only swarm tasks marked Dead; volumes stay.
drop_dead_records() {
    python3 - <<'PY'
import glob, json, os, shutil
n = 0
for f in glob.glob('/var/lib/docker/containers/*/config.v2.json'):
    try:
        c = json.load(open(f))
    except (OSError, ValueError):
        continue
    labels = (c.get('Config') or {}).get('Labels') or {}
    if (c.get('State') or {}).get('Dead') and 'com.docker.swarm.service.name' in labels:
        shutil.rmtree(os.path.dirname(f), ignore_errors=True)
        n += 1
print(n)
PY
}
cleanup_docker() {
    timeout 180 docker container prune -f --filter label=com.docker.swarm.service.name >/dev/null 2>&1
    timeout 180 docker image prune -f >/dev/null 2>&1
    log "cleanup: exited swarm tasks and untagged images removed, disk $(df --output=pcent / | tail -1 | tr -d ' ')"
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
    # Backend down behind a working page. last-ok stays where it was, so the alerts refused
    # meanwhile are replayed once the API answers again.
    if ! api_ok; then
        n=$(( $(cat "$STATE/api-fails" 2>/dev/null || echo 0) + 1 ))
        echo "$n" > "$STATE/api-fails"
        log "Shuffle API check failed ($n in a row): the page answers, the backend does not"
        now=$(date +%s)
        last=$(cat "$STATE/last-api-repair" 2>/dev/null || echo 0)
        if [ "$n" -ge 5 ] && [ $(( now - last )) -ge 600 ]; then
            echo "$now" > "$STATE/last-api-repair"
            # The frontend too: its nginx resolves the backend once, and a restarted backend can
            # get another address (2027-01-02: 502 went on with the backend healthy).
            log "repair: restart shuffle-backend and shuffle-frontend"
            docker restart shuffle-backend shuffle-frontend >/dev/null 2>&1 || log "restart failed"
        fi
        exit 0
    fi
    if ! orborus_up; then
        log "repair: shuffle-orborus is not running (queued alerts wait for it)"
        restart_orborus
    fi
    if [ -f "$STATE/api-fails" ]; then
        log "Shuffle API answers again"
        backfill_after_repair || { rm -f "$STATE/api-fails"; exit 0; }
        rm -f "$STATE/api-fails"
    fi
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
systemctl stop docker.socket docker
log "removed $(drop_dead_records) dead container records"
systemctl start docker.socket docker
for _ in $(seq 1 30); do docker info >/dev/null 2>&1 && break; sleep 2; done
restart_orborus

for _ in $(seq 1 18); do
    if check; then
        log "repair done: Shuffle and IRIS answer"
        rm -f "$STATE/fails"
        backfill_after_repair && date +%s > "$PERSIST/last-ok"
        cleanup_docker
        exit 0
    fi
    sleep 10
done
log "repair did not help: Shuffle or IRIS still down after 3 min, needs an operator"
exit 1
