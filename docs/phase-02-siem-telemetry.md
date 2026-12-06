# Phase 2 — SIEM + Endpoint telemetry

**Mục tiêu:** mọi máy gửi log về Wazuh; log Windows đủ chi tiết để phát hiện tấn công.


## Checklist
### SIEM01 (VM có sẵn `SOC-WAZUH01`, đã chuyển sang `10.10.30.10` ở Phase 1)
- [ ] Đổi mật khẩu mặc định của OVA (user hệ điều hành + user `admin` của dashboard), lưu vào `.env`
- [ ] Kiểm tra dung lượng đĩa (`df -h`) — indexer cần chỗ; mở rộng disk nếu < 20 GB trống
- [ ] Cấu hình giữ log (index lifecycle) ~30 ngày để không đầy đĩa

### Agent
- [ ] Wazuh agent trên DC01, WS01 (MSI, qua GPO hoặc thủ công), WEB01 (deb)
- [ ] Đặt agent group: `windows-dc`, `windows-ws`, `linux-dmz`

### Windows telemetry (GPO `SOC - Audit Policy`)
- [ ] Advanced Audit Policy: Logon/Logoff, Account Logon (Kerberos), Account Management, Process Creation, DS Access
- [ ] *Include command line in process creation events* (4688)
- [ ] PowerShell Module + Script Block Logging (4103/4104)
- [ ] Sysmon với config **sysmon-modular** (olafhartong) → lưu config vào `configs/sysmon/`
- [ ] Wazuh agent thu `Microsoft-Windows-Sysmon/Operational` và `Microsoft-Windows-PowerShell/Operational`

### Linux telemetry
- [ ] WEB01 (IP `10.10.20.10`): cài DVWA hoặc OWASP Juice Shop (Docker), auditd với ruleset Neo23x0
- [ ] Wazuh thu `/var/log/auth.log`, access log Apache/Nginx, audit.log

### Dashboard
- [ ] Logon thất bại theo user/nguồn, process mới hiếm gặp, thay đổi nhóm admin, PowerShell đáng ngờ

## Kiểm chứng
- [ ] Agent "Active" trên Wazuh cho cả 3 máy
- [ ] Mở `notepad.exe` trên WS01 → thấy Sysmon Event ID 1 trên Wazuh
- [ ] Đăng nhập sai 5 lần → thấy event 4625 + alert brute force

## Deliverable
- [ ] `docs/logging-baseline.md`: bảng event ID quan trọng (4624, 4625, 4648, 4672, 4688, 4720, 4728/4732, 4768, 4769, 4104, Sysmon 1/3/7/8/10/11/13/22) — mỗi dòng: ý nghĩa, ví dụ tấn công liên quan, ATT&CK
- [ ] Ảnh dashboard
