# SOP — Agent offline / nguồn log im lặng

**Tín hiệu vào:**

| Tín hiệu | Nguồn | Nghĩa |
|---|---|---|
| Case High "Log loss: Wazuh agent X disconnected for 15 minutes" (rule 100550 L12) + tin chat | SIEM → SOAR | Agent im bặt không báo trước: máy suspend/treo/mất mạng, hoặc agent bị giết |
| Case High + chat "Wazuh agent X stopped outside planned maintenance" (100551 L12, trước GD-20261215-01 là L10 không gọi người) | SIEM → SOAR | Dịch vụ agent dừng gọn: khởi động lại máy, hoặc ai đó dừng dịch vụ (T1562.001) |
| Tin chat "[Health check] 🔴 MỚI Agent · X" / "Nguồn log · X · kênh" | `soc-healthcheck.py --notify` | Agent mất kết nối khi máy vẫn chạy, hoặc một kênh log ngừng gửi trong khi agent vẫn sống |

Đã diễn tập thật 2026-12-14 (CHG-20261214-02): tắt kênh Sysmon DC01 → health check phát hiện sau 16 phút 44 giây; suspend DC01 → 100550 sau 17 phút 30 giây → case High + chat; dừng agent → 100551 ngay, health check nhắn khi kéo dài.

## 1. Xác nhận (5 phút)
1. Máy có trong bảo trì không? `ops/assets.yaml` (`maintenance`). Có mà vẫn nhận 100550 → danh sách trên SIEM01 chưa đồng bộ: `python scripts/wazuh-maintenance.py`.
2. Máy còn sống không? `python scripts/soc-healthcheck.py --stdout`, nhóm Máy (probe TCP).
3. Trạng thái agent: `python scripts/wazuh-ssh.py "sudo /var/ossec/bin/agent_control -l"`.

## 2. Chẩn đoán theo trường hợp
- **Máy không phản hồi:** VM suspend/tắt ngoài kế hoạch, hoặc treo. Kiểm VMware; nếu là tắt có chủ đích mà quên đánh dấu → đóng case "Benign: bảo trì không đánh dấu", chạy `wazuh-maintenance.py set`, xem [planned-maintenance.md](planned-maintenance.md).
- **Máy chạy, agent Disconnected:** dịch vụ agent (`Get-Service WazuhSvc` / `systemctl status wazuh-agent`), log agent (`C:\Program Files (x86)\ossec-agent\ossec.log`, `/var/ossec/logs/ossec.log`), đường mạng tới `10.10.30.10:1514` (firewall, `Test-NetConnection`). Dịch vụ bị dừng mà không có change → coi là sự cố an ninh: tìm ai dừng (Security 7036/7040 trên System log, 4688 `sc stop`/`net stop`, PowerShell 4104 `Stop-Service`) và escalate theo playbook.
- **Agent Active, một kênh im lặng:** kênh có bị tắt không (`Get-WinEvent -ListLog <kênh>` → `IsEnabled`); dịch vụ sinh log còn chạy không (Sysmon64: không dừng được bằng `Stop-Service`, nên phải xem driver/kênh); cấu hình `agent.conf` của group có còn kênh đó không (Drift trong health check). Tắt kênh hoặc gỡ Sysmon không có change = T1562.002, xử lý như sự cố an ninh.
- **Syslog FW01:** health check đo gói trên cổng 514 của SIEM01; không có gói → System > Settings > Logging > Remote trên FW01, `allowed-ips` trên SIEM01.

## 3. Khôi phục
Bật lại dịch vụ/kênh, kiểm agent Active và nguồn có sự kiện mới (health check 🟢, tin chat "HẾT").

## 4. Đánh giá log bị mất
- Agent im bặt (suspend, mất mạng): agent Windows/Linux giữ sự kiện trong bộ đệm và gửi lại khi nối lại nếu `client_buffer` bật; DC01 và WS01 tắt `client_buffer` (CHG-20261208-06) nên phần sự kiện vượt quá hàng đợi bị mất. Kênh Event Log vẫn giữ sự kiện trên máy: có thể đọc lại tại chỗ khi điều tra.
- Kênh bị tắt: sự kiện trong khoảng đó **không được ghi ở đâu cả**, không gửi bù được.
- Alert đến SIEM nhưng SOAR tắt: watchdog SOAR01 tự gửi bù sau khi sửa (`journalctl -t soar-watchdog`, dòng `backfill done`); gửi tay bằng `scripts/soar-backfill.py`.

## 5. Ghi nhận
OPS-INC với: bắt đầu, phát hiện (MTTD), khôi phục (MTTR), khoảng log bị mất và có gửi bù được không, nguyên nhân, hành động phòng ngừa. Bảo trì quên đánh dấu chỉ cần ghi chú trong báo cáo tháng.
