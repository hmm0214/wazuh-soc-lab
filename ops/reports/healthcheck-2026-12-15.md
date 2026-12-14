# Health check — 2026-12-15

Phạm vi: khách hàng SOCLAB. Người thực hiện: SOC Ops (`scripts/soc-healthcheck.py`). Thời điểm: 2026-12-15 06:18 (+07). Máy đang chạy lúc kiểm tra: FW01, SIEM01, SOAR01.

## Tóm tắt
🟢 23 · 🟡 13 · 🔴 0.

| Nhóm | Hạng mục | Trạng thái | Chi tiết | Hành động khắc phục | Người | Hạn |
|---|---|---|---|---|---|---|
| Máy | FW01 | 🟢 | phản hồi: 10.10.30.254:443 |  |  |  |
| Máy | DC01 | 🟡 | không phản hồi; đang bảo trì: Luân phiên RAM | Không mở sự cố; bật lại theo kế hoạch | SOC Ops | 2026-12-22 |
| Máy | WS01 | 🟡 | không phản hồi; đang bảo trì: Luân phiên RAM: VM chỉ bật khi có việc | Không mở sự cố; bật lại theo kế hoạch | SOC Ops | 2026-12-22 |
| Máy | WEB01 | 🟡 | không phản hồi; đang bảo trì: Luân phiên RAM | Không mở sự cố; bật lại theo kế hoạch | SOC Ops | 2026-12-22 |
| Máy | SIEM01 | 🟢 | phản hồi: 10.10.30.10:443, 10.10.30.10:1514, 10.10.30.10:55000 |  |  |  |
| Máy | SOAR01 | 🟢 | phản hồi: 10.10.30.20:22, 10.10.30.20:443, 10.10.30.20:8000 |  |  |  |
| Coverage | Máy trong AD | 🟡 | DC01 không chạy, bỏ qua | Chạy lại khi DC01 bật | SOC Ops | 2026-12-22 |
| Agent | DC01 | 🟡 | 001 Disconnected, v4.14.8 | Máy đang bảo trì | SOC Ops | 2026-12-22 |
| Agent | WS01 | 🟢 | 002 Active, v4.14.8 |  |  |  |
| Agent | WEB01 | 🟡 | 003 Disconnected, v4.14.8 | Máy đang bảo trì | SOC Ops | 2026-12-22 |
| Agent | Buffer agent (202/203/204, 24 h) | 🟡 | WEB01: 202×1 | Hàng đợi chạm 90 %, chưa rơi sự kiện: đối chiếu thời điểm (resume, cập nhật gói); lặp lại thì kiểm EPS | SOC Ops | 2026-12-22 |
| Nguồn log | DC01 · Security | 🟡 | không đo: máy không chạy |  |  |  |
| Nguồn log | DC01 · Microsoft-Windows-Sysmon/Operational | 🟡 | không đo: máy không chạy |  |  |  |
| Nguồn log | WS01 · Security | 🟡 | không đo: máy không chạy |  |  |  |
| Nguồn log | WS01 · Microsoft-Windows-Sysmon/Operational | 🟡 | không đo: máy không chạy |  |  |  |
| Nguồn log | WEB01 · /var/log/audit/audit.log | 🟡 | không đo: máy không chạy |  |  |  |
| Nguồn log | WEB01 · journald | 🟡 | không đo: máy không chạy |  |  |  |
| Manager | Dịch vụ Wazuh | 🟢 | 11 dịch vụ cần thiết đang chạy |  |  |  |
| Manager | events_dropped / discarded | 🟢 | analysisd nhận 9832, rơi 0; remoted bỏ 0; hàng đợi 0% (đếm từ lần khởi động manager gần nhất) |  |  |  |
| Indexer | Cluster health | 🟢 | green, 53 shard, 0 chưa gán |  |  |  |
| Indexer | Heap JVM | 🟢 | 52% đã dùng |  |  |  |
| Indexer | Đĩa và dự báo đầy | 🟢 | đĩa dùng 44% (22.0/50 GiB); alert ~15 MiB/ngày (trung bình 7 index gần nhất) → ~1439 ngày tới ngưỡng 85% |  |  |  |
| ISM | Chính sách giữ log | 🟢 | wazuh-alerts-4.x-2026.12.14 gắn policy soclab-retention |  |  |  |
| ISM | Index cũ nhất | 🟢 | wazuh-alerts-4.x-2026.12.06 (8 ngày) |  |  |  |
| Drift | Rule, decoder, agent.conf so với git | 🟢 | 13 file khớp git |  |  |  |
| FW01 | Packet filter | 🟢 | Status: Enabled for 1 days 11:35:27 |  |  |  |
| FW01 | Suricata | 🟢 | PID 37173 |  |  |  |
| FW01 | Ruleset Suricata (ET) | 🟢 | cập nhật 3 ngày trước |  |  |  |
| FW01 | Syslog TCP 514 tới SIEM01 | 🟢 | 2 phiên đang mở, 5 gói dữ liệu trong 30 s |  |  |  |
| Chứng chỉ | Dashboard Wazuh | 🟢 | hết hạn 2036-09-15 (còn 3562 ngày) |  |  |  |
| Chứng chỉ | Web GUI FW01 | 🟢 | hết hạn 2028-01-08 (còn 389 ngày) |  |  |  |
| Chứng chỉ | DFIR-IRIS | 🟢 | hết hạn 2028-12-09 (còn 725 ngày) |  |  |  |
| Thời gian | SIEM01 | 🟢 | lệch +0.0 s so với laptop |  |  |  |
| Thời gian | FW01 | 🟢 | lệch -0.5 s so với laptop |  |  |  |
| Thời gian | SOAR01 | 🟢 | lệch +0.8 s so với laptop |  |  |  |
| Backup | Lần gần nhất | 🟢 | 0.0 ngày trước (velociraptor\collections-20261215b\WS01\Windows.System.PowerShell.jsonl) |  |  |  |

## Thay đổi từ lần trước
So với healthcheck-2026-12-14.md:
- Agent · WS01: 🟡 → 🟢
- Agent · Buffer agent (202/203/204, 24 h): 🟢 → 🟡
- Indexer · Cluster health: 🟡 → 🟢

## Giới hạn
Độ tươi của nguồn log đo bằng alert trong index (SIEM01 tắt logall): nguồn chỉ được tính là còn gửi khi có sự kiện sinh alert. Nguồn có `max_silence_min: null` không đo.
