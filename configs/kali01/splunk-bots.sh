#!/bin/bash
# Splunk + BOTSv3 dataset on KALI01 (CHG-20261215-05). Run as root.
# Needs /root/.splunk-bots-pw (admin password, mode 600). Idempotent; log in /var/log/splunk-bots-setup.log.
set -euo pipefail
IMAGE="splunk/splunk:latest"
DATA_URL="https://botsdataset.s3.amazonaws.com/botsv3/botsv3_data_set.tgz"
DATA_MD5="d7ccca99a01cff070dff3c139cdc10eb"
DIR=/opt/bots
mkdir -p "$DIR/apps"

echo "[$(date -u +%T)] docker"
if ! command -v docker >/dev/null; then
  DEBIAN_FRONTEND=noninteractive apt-get update -q
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q docker.io
fi
systemctl enable --now docker

echo "[$(date -u +%T)] dataset"
if [ ! -d "$DIR/apps/botsv3_data_set" ]; then
  [ -f "$DIR/botsv3_data_set.tgz" ] || curl -fsSL -o "$DIR/botsv3_data_set.tgz.part" "$DATA_URL"
  [ -f "$DIR/botsv3_data_set.tgz.part" ] && mv "$DIR/botsv3_data_set.tgz.part" "$DIR/botsv3_data_set.tgz"
  echo "$DATA_MD5  $DIR/botsv3_data_set.tgz" | md5sum -c -
  tar -xzf "$DIR/botsv3_data_set.tgz" -C "$DIR/apps"
fi
ls "$DIR/apps"

echo "[$(date -u +%T)] image"
docker pull -q "$IMAGE"

echo "[$(date -u +%T)] container"
if ! docker ps -a --format '{{.Names}}' | grep -qx splunk-bots; then
  # the image runs Splunk as uid/gid 41812
  chown -R 41812:41812 "$DIR/apps/botsv3_data_set"
  docker run -d --name splunk-bots --restart unless-stopped \
    -p 127.0.0.1:8000:8000 -p 127.0.0.1:8089:8089 \
    -e SPLUNK_START_ARGS=--accept-license \
    -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
    -e SPLUNK_PASSWORD="$(cat /root/.splunk-bots-pw)" \
    -v "$DIR/apps/botsv3_data_set:/opt/splunk/etc/apps/botsv3_data_set" \
    "$IMAGE" >/dev/null
fi
docker start splunk-bots >/dev/null
for i in $(seq 1 60); do
  s=$(docker inspect -f '{{.State.Health.Status}}' splunk-bots 2>/dev/null || echo none)
  [ "$s" = healthy ] && break
  sleep 10
done
echo "[$(date -u +%T)] health=$s"
docker exec splunk-bots sudo -u splunk /opt/splunk/bin/splunk version 2>/dev/null | tail -1 || true
echo SPLUNK-BOTS-SETUP-DONE
