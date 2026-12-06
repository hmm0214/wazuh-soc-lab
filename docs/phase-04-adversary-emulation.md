# Phase 4 — Mô phỏng tấn công

**Mục tiêu:** tự sinh "dữ liệu tấn công thật" để có cái mà phát hiện. Hiểu attacker làm gì thì mới phát hiện được.

> ⚠️ Snapshot tất cả VM trước mỗi buổi tấn công. Chỉ tấn công máy trong lab.

## Checklist
### Atomic Red Team (trên WS01)
- [ ] Cài Invoke-AtomicRedTeam, chạy từng test, ghi lại kết quả
- [ ] Gợi ý bắt đầu: T1059.001 (PowerShell), T1053.005 (Scheduled Task), T1547.001 (Run key), T1003.001 (LSASS dump), T1087 (Account discovery), T1218 (LOLBins)

### Chuỗi tấn công từ KALI01 (dùng điểm yếu từ `ad-populate.ps1`)
| # | Bước | Công cụ | ATT&CK |
|---|---|---|---|
| 1 | Recon mạng | nmap | T1046 |
| 2 | Liệt kê AD | ldapsearch / BloodHound (SharpHound) | T1087.002 |
| 3 | Password spraying | kerbrute / NetExec | T1110.003 |
| 4 | AS-REP roasting `svc_backup` | Impacket GetNPUsers | T1558.004 |
| 5 | Kerberoasting `svc_sql` | Impacket GetUserSPNs + hashcat | T1558.003 |
| 6 | Lateral movement | Impacket psexec / wmiexec | T1021.002, T1047 |
| 7 | Credential dumping | secretsdump / mimikatz | T1003 |
| 8 | Persistence | scheduled task, new admin user | T1053.005, T1136.002 |
| 9 | Exfil | HTTP POST / DNS | T1048 |

### Web (WEB01)
- [ ] SQL injection, command injection, upload webshell trên DVWA/Juice Shop

## Deliverable
- [ ] `reports/attack-matrix.md`: cột *Kỹ thuật · ATT&CK · Lệnh đã chạy · Log sinh ra (event ID) · Wazuh có alert? · Ghi chú*
- [ ] Script/ghi chú lệnh tấn công trong `scripts/attack-scenarios/`
