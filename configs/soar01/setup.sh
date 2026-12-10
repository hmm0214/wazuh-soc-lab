#!/usr/bin/env bash
# SOAR01 post-install setup (run as root). Brings up the SOAR stack on 10.10.30.20:
#   - Shuffle   (automation / workflows)   : http 3001, https 3443, backend 5001
#   - DFIR-IRIS (case management)          : https 443
# The caller (scripts/setup-soar01.py) uploads this file plus the two compose dirs
# into /tmp/soclab/ and exports IRIS_DB_PASSWORD / IRIS_ADMIN_PASSWORD from .env.
# Safe to run again: it only (re)clones and (re)starts what is missing.
set -euo pipefail
: "${IRIS_DB_PASSWORD:?set IRIS_DB_PASSWORD}"
: "${IRIS_ADMIN_PASSWORD:?set IRIS_ADMIN_PASSWORD}"
OPT=/opt/soar
export DEBIAN_FRONTEND=noninteractive

echo "== kernel tunables (OpenSearch mmap)"
sysctl -w vm.max_map_count=262144 >/dev/null
grep -q vm.max_map_count /etc/sysctl.d/99-shuffle.conf 2>/dev/null \
  || echo "vm.max_map_count=262144" > /etc/sysctl.d/99-shuffle.conf

mkdir -p "$OPT"

echo "== Shuffle"
if [ ! -d "$OPT/Shuffle" ]; then
  git clone --depth 1 https://github.com/Shuffle/Shuffle "$OPT/Shuffle"
fi
cd "$OPT/Shuffle"
# OpenSearch data dir must be owned by uid 1000 or the node refuses to start.
mkdir -p shuffle-database
chown -R 1000:1000 shuffle-database
# Cap the OpenSearch heap. Shuffle's docker-compose.yml hard-codes -Xms3072m -Xmx3072m in
# the service environment (a value in .env does not override it); on a 4 GB VM that alone
# used 3.6 GB RSS and froze the box (2026-12-11).
sed -i 's/-Xms[0-9]*[mg] -Xmx[0-9]*[mg]/-Xms768m -Xmx768m/' docker-compose.yml
docker compose up -d
echo "Shuffle up on https://10.10.30.20:3443 (http 3001)"

echo "== DFIR-IRIS"
if [ ! -d "$OPT/iris-web" ]; then
  git clone --depth 1 https://github.com/dfir-iris/iris-web "$OPT/iris-web"
fi
cd "$OPT/iris-web"
if [ ! -f .env ]; then
  cp .env.example .env
  # The image refuses to start while any secret is still __MUST_BE_CHANGED__.
  # Lab credentials come from the host .env; the two crypto secrets are generated here.
  SALT=$(openssl rand -hex 32)
  SKEY=$(openssl rand -hex 32)
  sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${IRIS_DB_PASSWORD}|" .env
  sed -i "s|^POSTGRES_ADMIN_PASSWORD=.*|POSTGRES_ADMIN_PASSWORD=${IRIS_DB_PASSWORD}|" .env
  sed -i "s|^IRIS_SECRET_KEY=.*|IRIS_SECRET_KEY=${SKEY}|" .env
  sed -i "s|^IRIS_SECURITY_PASSWORD_SALT=.*|IRIS_SECURITY_PASSWORD_SALT=${SALT}|" .env
  # Seed the first admin login (both lines are commented out in .env.example).
  sed -i "s|^#\?IRIS_ADM_USERNAME=.*|IRIS_ADM_USERNAME=administrator|" .env
  sed -i "s|^#\?IRIS_ADM_PASSWORD=.*|IRIS_ADM_PASSWORD=${IRIS_ADMIN_PASSWORD}|" .env
fi
# The repo ships no TLS cert; nginx crash-loops until KEY_FILENAME/CERT_FILENAME exist.
CERTS=certificates/web_certificates
if [ ! -f "$CERTS/iris_dev_cert.pem" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 730 \
    -keyout "$CERTS/iris_dev_key.pem" -out "$CERTS/iris_dev_cert.pem" \
    -subj "/CN=soar01.soclab.internal" -addext "subjectAltName=IP:10.10.30.20,DNS:soar01" 2>/dev/null
  chmod 644 "$CERTS/iris_dev_cert.pem"
  chmod 640 "$CERTS/iris_dev_key.pem"; chgrp 101 "$CERTS/iris_dev_key.pem"   # nginx uid/gid 101 in the container
fi
docker compose pull
docker compose up -d
echo "IRIS up on https://10.10.30.20 (login: administrator / value of IRIS_ADMIN_PASSWORD)"

echo
echo "== running containers"
docker ps --format '{{.Names}}  {{.Status}}' | sort
rm -rf /tmp/soclab
