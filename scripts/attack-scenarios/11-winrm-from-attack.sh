#!/bin/bash
# WinRM (PowerShell Remoting) into DC01 from KALI01, the way evil-winrm / netexec winrm start.
#   T1021.006 Remote Services: Windows Remote Management
# Wrong password on purpose: the TCP session and the WinRM HTTP exchange are what the network
# rule (Suricata sid 1000511 -> Wazuh 100511) sees; host events of WinRM carry no source address.
# Run: python scripts/labssh.py kali01 -f scripts/attack-scenarios/11-winrm-from-attack.sh
set -u
echo "== start $(date -u +%FT%TZ)"
echo "== netexec winrm 10.10.10.10 (5985)"
netexec winrm 10.10.10.10 -u administrator -p 'NotThePassword-1' </dev/null 2>&1 | tail -n 3
echo "== end $(date -u +%FT%TZ)"
