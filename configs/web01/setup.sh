#!/usr/bin/env bash
# WEB01 post-install setup (run as root). The caller sets WAZUH_REG_PASS first
# (scripts/setup-web01.py does it from .env) and uploads the files in /tmp/soclab/.
#  - OWASP Juice Shop container on 127.0.0.1:3000, nginx reverse proxy on :80
#  - auditd with the Neo23x0 ruleset
#  - Wazuh agent 4.14.8 (groups linux, linux-dmz), password enrollment
# Safe to run again.
set -euo pipefail
: "${WAZUH_REG_PASS:?set WAZUH_REG_PASS}"
MANAGER=10.10.30.10
SRC=/tmp/soclab
export DEBIAN_FRONTEND=noninteractive

echo "== packages"
apt-get update -qq
apt-get install -y -qq gnupg python3-docker >/dev/null

echo "== Juice Shop"
# systemd-networkd must not touch Docker's links: after a VM suspend/resume it dropped
# docker0's 172.17.0.1, nginx -> 127.0.0.1:3000 hung and the site timed out (2026-12-08).
printf '[Match]
Name=docker0 veth* br-*

[Link]
Unmanaged=yes
' > /etc/systemd/network/05-docker-unmanaged.network
networkctl reload
if ! docker ps -a --format '{{.Names}}' | grep -qx juice-shop; then
  docker run -d --name juice-shop --restart unless-stopped -p 127.0.0.1:3000:3000 bkimminich/juice-shop >/dev/null
fi
docker ps --filter name=juice-shop --format '{{.Names}} {{.Status}} {{.Image}}'

echo "== nginx"
install -m 644 "$SRC/nginx-juiceshop.conf" /etc/nginx/sites-available/juiceshop
ln -sf /etc/nginx/sites-available/juiceshop /etc/nginx/sites-enabled/juiceshop
rm -f /etc/nginx/sites-enabled/default
nginx -t 2>&1 | tail -1
systemctl reload nginx

echo "== auditd (Neo23x0 rules)"
install -m 640 "$SRC/audit.rules" /etc/audit/rules.d/audit.rules
augenrules --load >/dev/null 2>&1 || true
echo "audit rules loaded: $(auditctl -l | wc -l)"

echo "== Wazuh agent"
if ! dpkg -s wazuh-agent >/dev/null 2>&1; then
  curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq
  WAZUH_MANAGER=$MANAGER WAZUH_REGISTRATION_SERVER=$MANAGER WAZUH_REGISTRATION_PASSWORD="$WAZUH_REG_PASS" \
  WAZUH_AGENT_GROUP="linux,linux-dmz" WAZUH_AGENT_NAME=WEB01 \
    apt-get install -y -qq wazuh-agent=4.14.8-1 >/dev/null
  apt-mark hold wazuh-agent >/dev/null      # agent must never be newer than the manager
fi
# journald: resume from the saved position after an agent stop/restart instead of reading only
# new events (default). Without it, everything logged while the agent was down is lost
# (game day GD-20261215-01, OPS-INC-20261215-01).
F=/var/ossec/etc/ossec.conf
grep -q '<only-future-events>no</only-future-events>' $F || \
  sed -i 's#^\(\s*\)<location>journald</location>#&\n\1<only-future-events>no</only-future-events>#' $F
# Commands from the centralized config (group linux: UID 0 accounts, listening ports) only run
# with remote_commands enabled.
L=/var/ossec/etc/local_internal_options.conf
grep -q '^logcollector.remote_commands=1' $L || printf '\n# centralized config may run commands\nlogcollector.remote_commands=1\n' >> $L
systemctl daemon-reload
systemctl enable --now wazuh-agent >/dev/null 2>&1
systemctl restart wazuh-agent
sleep 15
grep -E "Connected to the server|Valid key|ERROR" /var/ossec/logs/ossec.log | tail -3
rm -rf "$SRC"
