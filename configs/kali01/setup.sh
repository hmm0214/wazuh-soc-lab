#!/bin/bash
# KALI01 first-boot setup (attacker box, ATTACK zone). Run as root from the KALISETUP ISO:
#   sudo mount -o ro LABEL=KALISETUP /mnt && sudo bash /mnt/setup.sh
# __PASSWORD_HASH__ is replaced by scripts/build-kali01-iso.py (KALI01_PASSWORD from .env).
# No Wazuh agent here on purpose: this is the adversary's machine, not a monitored asset.
set -euo pipefail
exec > >(tee /root/kali01-setup.log) 2>&1

echo "== hostname"
hostnamectl set-hostname kali01
sed -i 's/^127\.0\.1\.1.*/127.0.1.1\tkali01/' /etc/hosts
grep -q kali01 /etc/hosts || echo -e "127.0.1.1\tkali01" >> /etc/hosts

echo "== time: UTC (VMware RTC is set to UTC in the .vmx)"
timedatectl set-timezone UTC
timedatectl set-ntp true || true

echo "== password for user kali (default kali/kali replaced)"
echo 'kali:__PASSWORD_HASH__' | chpasswd -e

echo "== static IP 10.10.40.10/24, gateway FW01, DNS = DC01 (for AD attacks) then 1.1.1.1"
CON=$(nmcli -t -f NAME,TYPE con show | awk -F: '$2=="802-3-ethernet"{print $1; exit}')
nmcli con mod "$CON" ipv4.method manual ipv4.addresses 10.10.40.10/24 ipv4.gateway 10.10.40.254 \
      ipv4.dns "10.10.10.10 1.1.1.1" ipv4.dns-search soclab.internal ipv6.method disabled
nmcli con up "$CON"

echo "== SSH (reachable only from the laptop 10.10.30.1, by an FW01 rule)"
systemctl enable --now ssh

echo "== done"
ip -4 addr show | grep inet
