# Inventory — 2026-12-15

Khách hàng: SOCLAB. Sinh bởi `scripts/soc-inventory.py` lúc 2026-12-15 06:54 (+07). Nguồn: `ops/assets.yaml`, Wazuh manager, indexer (alert 14 ngày).

## 1. Tài sản trong phạm vi

| Tài sản | IP | Vùng | Mức quan trọng | Thu log | Máy | Bảo trì |
|---|---|---|---|---|---|---|
| FW01 | 10.10.10.254, 10.10.20.254, 10.10.30.254, 10.10.40.254 | all (gateway) | critical | syslog TCP 514 -> SIEM01 (không cài agent) | chạy |  |
| DC01 | 10.10.10.10 | CORP | critical | Wazuh agent 001, groups windows + windows-dc (client_buffer tắt, CHG-20261208-06) | tắt | Luân phiên RAM |
| WS01 | 10.10.10.21 | CORP | medium | Wazuh agent 002, groups windows + windows-ws (client_buffer tắt, CHG-20261208-06) | tắt | Luân phiên RAM: VM chỉ bật khi có việc |
| WEB01 | 10.10.20.10 | DMZ | high | Wazuh agent 003, groups linux + linux-dmz | tắt | Luân phiên RAM |
| SIEM01 | 10.10.30.10 | SOC | critical | tự giám sát (wazuh-manager local logs) + health check (health check) | chạy |  |
| SOAR01 | 10.10.30.20 | SOC | high | chưa có agent; nhận alert từ SIEM01 qua integration shuffle (CHG-20261211-01) | chạy |  |

## 2. Agent trên manager

| Agent | ID | Trạng thái | Phiên bản | OS | Nhóm | Keep-alive cuối | Trong inventory |
|---|---|---|---|---|---|---|---|
| DC01 | 001 | Disconnected | v4.14.8 | Microsoft Windows Server 2022 Standard Evaluation | windows, windows-dc | 2026-12-14 22:09 UTC | có |
| WS01 | 002 | Disconnected | v4.14.8 | Microsoft Windows 11 Enterprise Evaluation | windows, windows-ws | 2026-12-14 23:00 UTC | có |
| WEB01 | 003 | Disconnected | v4.14.8 | Linux | linux, linux-dmz | 2026-12-14 22:06 UTC | có |

## 3. Nguồn log dự kiến

| Tài sản | Nguồn | Alert cuối | Alert 7 ngày | Ngưỡng im lặng | Ghi chú |
|---|---|---|---|---|---|
| FW01 | suricata (EVE JSON alert) | 2026-12-14 18:00 UTC (5.9 giờ trước) | 12 | — |  |
| FW01 | filterlog | 2026-12-14 22:56 UTC (58 phút trước) | 212 | — |  |
| FW01 | syslog FW01 | 2026-12-14 22:56 UTC (58 phút trước) | 234 | — |  |
| DC01 | Security | 2026-12-14 22:09 UTC (1.8 giờ trước) | 8990 | 15 phút |  |
| DC01 | Microsoft-Windows-Sysmon/Operational | 2026-12-14 22:08 UTC (1.8 giờ trước) | 909 | 15 phút |  |
| DC01 | Microsoft-Windows-PowerShell/Operational | 2026-12-14 22:07 UTC (1.8 giờ trước) | 116 | — |  |
| DC01 | Directory Service | không có (14 ngày) | 0 | — | chỉ sinh alert khi có sự kiện |
| DC01 | DNS Server | không có (14 ngày) | 0 | — | chỉ sinh alert khi có sự kiện |
| DC01 | Microsoft-Windows-Windows Defender/Operational | 2026-12-14 22:07 UTC (1.8 giờ trước) | 62 | — |  |
| WS01 | Security | 2026-12-14 23:00 UTC (54 phút trước) | 10637 | 15 phút |  |
| WS01 | Microsoft-Windows-Sysmon/Operational | 2026-12-14 23:00 UTC (54 phút trước) | 1562 | 15 phút |  |
| WS01 | Microsoft-Windows-PowerShell/Operational | 2026-12-14 23:00 UTC (54 phút trước) | 74 | — |  |
| WS01 | Microsoft-Windows-Windows Defender/Operational | 2026-12-14 22:59 UTC (54 phút trước) | 138 | — |  |
| WEB01 | /var/log/nginx/access.log | 2026-12-14 18:01 UTC (5.9 giờ trước) | 25 | — |  |
| WEB01 | /var/log/audit/audit.log | 2026-12-14 22:02 UTC (1.9 giờ trước) | 38 | 15 phút |  |
| WEB01 | journald | 2026-12-14 22:05 UTC (1.8 giờ trước) | 364 | 60 phút |  |

## 4. Khối lượng alert 7 ngày theo agent

| Agent | Tổng | L3–6 | L7–9 | L10+ |
|---|---|---|---|---|
| WS01 | 12857 | 12487 | 55 | 315 |
| DC01 | 11968 | 10032 | 518 | 1418 |
| wazuh-server | 6049 | 5572 | 106 | 371 |
| WEB01 | 654 | 468 | 177 | 9 |

## 5. Ngoài phạm vi

| Tài sản | IP | Vùng | Lý do |
|---|---|---|---|
| KALI01 | 10.10.40.10 | ATTACK | Máy tấn công của red team, không giám sát theo hợp đồng |
| laptop | 10.10.30.1 | SOC | Máy quản trị của đội SOC |

## 6. Cần xử lý

- Không có: inventory khớp với manager và mọi nguồn có ngưỡng đều đã thấy alert.
