#!/bin/bash
# Forced command for the soarbackfill SSH key on SIEM01 (set in authorized_keys with
#   command="/usr/local/sbin/soar-backfill-forced.sh",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty).
# The key can therefore run nothing but this script. SOAR01 passes the window as the SSH command,
# e.g.  ssh soarbackfill@siem01 "2026-12-13T01:00:00 2026-12-13T01:05:00".
# We validate it is exactly two UTC timestamps (optionally a level), then run the replay as root
# through a narrow sudoers rule. Anything else is rejected and logged.
set -u
logger -t soar-backfill "request from ${SSH_CONNECTION%% *}: ${SSH_ORIGINAL_COMMAND:-<none>}"

read -r since until level extra <<< "${SSH_ORIGINAL_COMMAND:-}"
re='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$'
if [[ -n "$extra" || ! "$since" =~ $re || ! "$until" =~ $re ]]; then
    logger -t soar-backfill "rejected: not two valid UTC timestamps"
    echo "expected: <since-utc> <until-utc> [min_level]" >&2
    exit 2
fi
if [[ -n "$level" && ! "$level" =~ ^[0-9]+$ ]]; then
    logger -t soar-backfill "rejected: bad level '$level'"
    exit 2
fi

exec sudo /usr/local/sbin/soar-backfill-replay.py "$since" "$until" ${level:+$level}
