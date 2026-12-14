# Health check — 2026-12-14

Phạm vi: khách hàng SOCLAB. Người thực hiện: SOC Ops (`scripts/soc-healthcheck.py`). Thời điểm: 2026-12-14 09:27 (+07). Máy đang chạy lúc kiểm tra: FW01, DC01, SIEM01.

## Tóm tắt
🟢 25 · 🟡 10 · 🔴 1.

Việc cần làm ngay:
- Backup · Lần gần nhất: Làm backup/khôi phục: backup FW01, Wazuh, IRIS, Shuffle và thử khôi phục

| Nhóm | Hạng mục | Trạng thái | Chi tiết | Hành động khắc phục | Người | Hạn |
|---|---|---|---|---|---|---|
| Máy | FW01 | 🟢 | phản hồi: 10.10.30.254:443 |  |  |  |
| Máy | DC01 | 🟢 | phản hồi: 10.10.10.10:5985, 10.10.10.10:389 |  |  |  |
| Máy | WS01 | 🟡 | không phản hồi; đang bảo trì: Luân phiên RAM: VM chỉ bật khi có việc | Không mở sự cố; bật lại theo kế hoạch | SOC Ops | 2026-12-21 |
| Máy | WEB01 | 🟡 | không phản hồi; đang bảo trì: Luân phiên RAM: VM chỉ bật khi có việc | Không mở sự cố; bật lại theo kế hoạch | SOC Ops | 2026-12-21 |
| Máy | SIEM01 | 🟢 | phản hồi: 10.10.30.10:443, 10.10.30.10:1514, 10.10.30.10:55000 |  |  |  |
| Máy | SOAR01 | 🟡 | không phản hồi; đang bảo trì: Luân phiên RAM: VM chỉ bật khi có việc | Không mở sự cố; bật lại theo kế hoạch | SOC Ops | 2026-12-21 |
| Coverage | Máy trong AD | 🟢 | 2 máy, đều có trong inventory: DC01, WS01 |  |  |  |
| Agent | DC01 | 🟢 | 001 Active, v4.14.8 |  |  |  |
| Agent | WS01 | 🟡 | 002 Disconnected, v4.14.8 | Máy đang bảo trì | SOC Ops | 2026-12-21 |
| Agent | WEB01 | 🟡 | 003 Disconnected, v4.14.8 | Máy đang bảo trì | SOC Ops | 2026-12-21 |
| Agent | Buffer agent (202/203/204, 24 h) | 🟢 | không có cảnh báo đầy hàng đợi |  |  |  |
| Nguồn log | FW01 · syslog FW01 | 🟢 | lần cuối 13 phút trước (ngưỡng 30 phút) |  |  |  |
| Nguồn log | DC01 · Security | 🟢 | lần cuối 0 phút trước (ngưỡng 15 phút) |  |  |  |
| Nguồn log | DC01 · Microsoft-Windows-Sysmon/Operational | 🟢 | lần cuối 0 phút trước (ngưỡng 15 phút) |  |  |  |
| Nguồn log | WS01 · Security | 🟡 | không đo: máy không chạy |  |  |  |
| Nguồn log | WS01 · Microsoft-Windows-Sysmon/Operational | 🟡 | không đo: máy không chạy |  |  |  |
| Nguồn log | WEB01 · /var/log/audit/audit.log | 🟡 | không đo: máy không chạy |  |  |  |
| Nguồn log | WEB01 · journald | 🟡 | không đo: máy không chạy |  |  |  |
| Manager | Dịch vụ Wazuh | 🟢 | 11 dịch vụ cần thiết đang chạy |  |  |  |
| Manager | events_dropped / discarded | 🟢 | analysisd nhận 1322, rơi 0; remoted bỏ 0; hàng đợi 0% (đếm từ lần khởi động manager gần nhất) |  |  |  |
| Indexer | Cluster health | 🟡 | yellow, 52 shard, 2 chưa gán: .opendistro-ism-config(replica), .opendistro-job-scheduler-lock(replica) | Replica của index hệ thống được bảo vệ, không mất dữ liệu; đổi về 0 cần chứng chỉ admin indexer (CHG-20261214-01) | SOC Ops | 2026-12-21 |
| Indexer | Heap JVM | 🟢 | 46% đã dùng |  |  |  |
| Indexer | Đĩa và dự báo đầy | 🟢 | đĩa dùng 44% (21.8/50 GiB); alert ~12 MiB/ngày (trung bình 7 index gần nhất) → ~1752 ngày tới ngưỡng 85% |  |  |  |
| ISM | Chính sách giữ log | 🟢 | wazuh-alerts-4.x-2026.12.14 gắn policy soclab-retention |  |  |  |
| ISM | Index cũ nhất | 🟢 | wazuh-alerts-4.x-2026.12.06 (8 ngày) |  |  |  |
| Drift | Rule, decoder, agent.conf so với git | 🟢 | 13 file khớp git |  |  |  |
| FW01 | Packet filter | 🟢 | Status: Enabled for 1 days 00:32:25 |  |  |  |
| FW01 | Suricata | 🟢 | PID 37173 |  |  |  |
| FW01 | Ruleset Suricata (ET) | 🟢 | cập nhật 2 ngày trước |  |  |  |
| FW01 | Syslog TCP 514 tới SIEM01 | 🟢 | 2 phiên đang mở |  |  |  |
| Chứng chỉ | Dashboard Wazuh | 🟢 | hết hạn 2036-09-15 (còn 3563 ngày) |  |  |  |
| Chứng chỉ | Web GUI FW01 | 🟢 | hết hạn 2028-01-08 (còn 390 ngày) |  |  |  |
| Thời gian | SIEM01 | 🟢 | lệch -0.1 s so với laptop |  |  |  |
| Thời gian | FW01 | 🟢 | lệch -0.7 s so với laptop |  |  |  |
| Thời gian | DC01 | 🟢 | lệch +0.1 s so với laptop |  |  |  |
| Backup | Lần gần nhất | 🔴 | không có backup trong ~/soclab-backups | Làm backup/khôi phục: backup FW01, Wazuh, IRIS, Shuffle và thử khôi phục | SOC Ops | 2026-12-14 |

## Thay đổi từ lần trước
Lần kiểm tra đầu tiên.

## Giới hạn
Độ tươi của nguồn log đo bằng alert trong index (SIEM01 tắt logall): nguồn chỉ được tính là còn gửi khi có sự kiện sinh alert. Nguồn có `max_silence_min: null` không đo.
