#!/bin/bash
# SIEM01: 2 GB swapfile + vm.swappiness=10 (OPS-INC-20261210-01: 6 GB RAM, no swap, froze when memory ran out).
# Low swappiness: swap only as a last resort, the indexer heap is not memory-locked.
# Run: python scripts/labssh.py siem01 -f configs/siem01/add-swap.sh   (idempotent)
set -e
if [ ! -f /swapfile ]; then
  dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
  command -v restorecon >/dev/null && restorecon /swapfile || true
fi
swapon --show | grep -q /swapfile || swapon /swapfile
grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap defaults 0 0' >> /etc/fstab
echo 'vm.swappiness = 10' > /etc/sysctl.d/90-soclab-swap.conf
sysctl -q -p /etc/sysctl.d/90-soclab-swap.conf
swapon --show; cat /proc/sys/vm/swappiness; grep swapfile /etc/fstab; free -m | sed -n 2,3p
