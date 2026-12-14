#!/bin/sh
# Drop forwarded packets from Docker bridges that conntrack marks INVALID.
# Such packets (late TCP teardown of Shuffle swarm workers on docker_gwbridge, 172.19.0.0/16)
# skip the nat table, so MASQUERADE never rewrites them and they leave SOAR01 with a private
# source address: FW01 logged them as 87702 (hunt H3). Idempotent; runs after every docker start.
set -e
for IF in docker_gwbridge docker0 'br-+'; do
  iptables -C DOCKER-USER -i "$IF" -m conntrack --ctstate INVALID -j DROP 2>/dev/null ||
    iptables -I DOCKER-USER -i "$IF" -m conntrack --ctstate INVALID -j DROP
done
