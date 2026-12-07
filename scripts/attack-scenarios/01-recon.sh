#!/bin/bash
# Phase 4 step 1 — network recon of CORP from KALI01 (ATT&CK T1046 Network Service Discovery)
# Run on KALI01 as root:  python scripts/labssh.py kali01 -f scripts/attack-scenarios/01-recon.sh
set -u
echo "== start $(date -u +%FT%TZ)"
echo "== host discovery (ping sweep) 10.10.10.0/24"
nmap -sn -T4 10.10.10.0/24 -oG - | grep "Status: Up"
echo "== AD ports on DC01"
nmap -sS -sV -T4 -p 53,88,135,139,389,445,464,636,3268,3389,5985 10.10.10.10 | grep -E "^[0-9]+/tcp|Service Info"
echo "== SMB info (signing, domain)"
nmap -p445 --script smb2-security-mode,smb-os-discovery 10.10.10.10 | grep -E "\||signing"
echo "== end $(date -u +%FT%TZ)"
