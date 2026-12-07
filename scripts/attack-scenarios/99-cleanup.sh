#!/bin/bash
# Undo the attack-side changes of Phase 4 (run on KALI01 with the assumed DA credential).
# Deletes the backdoor account svc_update. Loot on Kali (hashes, BloodHound zip) stays in /home/kali.
set -u
cd /home/kali
P=$(cat .da-assumed)
timeout 90 netexec smb 10.10.10.10 -u it.helpdesk -p "$P" --exec-method smbexec -x 'net user svc_update /delete /domain' </dev/null 2>/dev/null | grep -iE "success|error|not"
