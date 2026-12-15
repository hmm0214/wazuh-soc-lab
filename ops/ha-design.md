# Thiết kế HA cho nền tảng SOC (thiết kế, chưa triển khai)

**Trạng thái:** thiết kế. Lab chạy mỗi thành phần trên một máy vì ngân sách RAM (32 GB cho toàn bộ lab, SIEM01 6 GB, SOAR01 6 GB, FW01 3 GB). Tài liệu này ghi lại điểm lỗi đơn hiện có, kiến trúc HA mục tiêu, tài nguyên cần thêm, và cách kiểm thử chuyển đổi dự phòng khi triển khai.

## 1. Hiện trạng và điểm lỗi đơn

| Thành phần | Hiện tại | Khi hỏng | Giảm thiểu đang có |
|---|---|---|---|
| FW01 (OPNsense) | 1 máy, gateway của cả 4 vùng | Mất định tuyến giữa các vùng, mất Internet, mất Suricata và syslog firewall | Backup config hằng ngày, khôi phục đo 1 s (bản config), snapshot `FW01 - zones+rules` |
| Wazuh manager (SIEM01) | 1 node | Agent đệm sự kiện cục bộ; syslog FW01 có đệm syslog-ng (~60 s đã kiểm); không có alert mới | Backup `/var/ossec/etc` + `client.keys` (agent không cần đăng ký lại), health check 15 phút, Uptime Kuma |
| Wazuh indexer | 1 node, 0 replica | Mất alert trong index nếu hỏng đĩa; dashboard ngừng | ISM giữ 14 ngày; alert cũ không có backup (chấp nhận ở lab) |
| Wazuh dashboard | 1 node, cùng SIEM01 | Mất giao diện; manager vẫn nhận log | Uptime Kuma báo DOWN sau ~74 s |
| SOAR01 (Shuffle, IRIS, Velociraptor, Uptime Kuma) | 1 máy, Docker | Không tạo case tự động, không chat; alert vẫn ở indexer | Watchdog + backfill (gửi bù alert ≥ L7 sau khi sửa), backup DB IRIS và workflow (khôi phục đo 28 s) |
| Laptop quản trị | Chạy health check và backup theo lịch | Không có health check định kỳ, không có backup mới | Heartbeat health check vào Uptime Kuma: mất heartbeat thì Kuma báo |

## 2. Kiến trúc mục tiêu

```
                 ┌──────────── VIP 10.10.30.9 (keepalived) ────────────┐
agents ──1514──▶ │ LB1 (HAProxy)                 LB2 (HAProxy)          │
agents ──1515──▶ │   1514 → mọi manager            1515 → master        │
FW01  ──514 ───▶ │   514  → mọi manager                                 │
                 └───────────────┬───────────────────────┬──────────────┘
                                 ▼                       ▼
                    wazuh-master (10.10.30.11)   wazuh-worker (10.10.30.12)
                         │ cluster 1516 (khoá chung)    │
                         └──── Filebeat → cả 3 indexer ─┘
                                 ▼
              indexer-1 / indexer-2 / indexer-3 (cluster-manager eligible, replica 1)
                                 ▼
              dashboard-1, dashboard-2 (cấu hình cả 3 indexer) sau cùng VIP, cổng 443
```

### Wazuh manager: cluster master/worker
- `ossec.conf` của cả hai node có khối `<cluster>`: cùng `<name>` và `<key>` (32 ký tự), `<node_type>master|worker</node_type>`, `<nodes>` trỏ tới master, cổng 1516 chỉ mở giữa hai manager.
- Master giữ và đồng bộ sang worker: rule, decoder, CDB list (danh sách bảo trì `wazuh-maintenance.py`), `client.keys`, cấu hình nhóm agent. Mọi thay đổi (`wazuh-manager-config.py`, `wazuh-push-groups.py`) chỉ đẩy vào master.
- Đăng ký agent (1515) chỉ tới master; nhận sự kiện (1514) ở cả hai node.
- Integration Shuffle (`integration-shuffle.xml`) cấu hình trên cả hai node; chống trùng ở workflow (theo `case_soc_id`) đã xử lý việc cùng một sự cố đến từ hai node.

### Agent: hai cách chuyển đổi dự phòng
1. **Qua load balancer (chọn):** agent trỏ tới VIP; HAProxy chia 1514 theo kết nối, kiểm sức khoẻ TCP. Thêm manager không phải sửa agent.
2. **Không có LB:** agent khai báo nhiều khối `<server>`; agent dùng địa chỉ đầu, mất kết nối thì chuyển sang địa chỉ sau. Dùng làm phương án dự phòng khi LB hỏng.

### Indexer: 3 node
- 3 node để có đa số (quorum) khi bầu cluster manager; 2 node không chịu được mất 1 node mà không rủi ro split-brain.
- `number_of_replicas: 1` cho `wazuh-alerts-*` (template) và cho index hệ thống; bỏ thiết lập replica 0 hiện có trong `scripts/wazuh-ism.py` (CHG-20261214-01, chỉ đúng cho 1 node).
- Snapshot repository (ổ chia sẻ hoặc S3) hằng ngày để có backup alert, thứ hiện tại không có.

### Syslog FW01
- FW01 gửi tới VIP:514 TCP; HAProxy chuyển tới manager đang sống. syslog-ng trên FW01 đệm khi mất kết nối (đã thấy nối lại sau ~60 s khi restart manager).

### FW01: cặp CARP
- OPNsense HA: 2 firewall, CARP VIP cho gateway mỗi vùng (.254), pfsync đồng bộ trạng thái kết nối, XMLRPC đồng bộ cấu hình từ node chính.
- Cần một interface riêng cho pfsync. Suricata chạy trên cả hai node, cùng ruleset.
- Đồng bộ trạng thái giữ được kết nối đang mở khi chuyển node (rút kinh nghiệm CHG-20261215-04: mất state làm client Velociraptor kẹt sau resume).

### SOAR01
- IRIS: PostgreSQL streaming replication sang node dự phòng; ứng dụng chuyển node thủ công (RTO phút). Backup `pg_dump` vẫn giữ (đã khôi phục thử 28 s).
- Shuffle: workflow là dữ liệu cấu hình, dựng lại từ export (`setup-soar01-workflow.py`); worker chạy ở nhiều node Docker swarm.
- Uptime Kuma: đặt ngoài cụm SOAR (giám sát không được nằm cùng chỗ với thứ nó giám sát).

## 3. Tài nguyên cần thêm (ước tính)

| Thành phần | Hiện tại | HA | Thêm |
|---|---|---|---|
| Wazuh manager | 1 (chung SIEM01) | 2 × 2 GB | +2 GB (worker) |
| Indexer | 1 (heap 2,5 GB, chung SIEM01) | 3 × 4 GB | +8 GB |
| Dashboard | 1 (chung SIEM01) | 2 × 1 GB | +1 GB |
| Load balancer | 0 | 2 × 0,5 GB | +1 GB |
| FW01 | 1 × 3 GB | 2 × 3 GB | +3 GB |
| SOAR | 1 × 6 GB | 2 × 6 GB | +6 GB |
| **Cộng** | | | **~21 GB thêm**, vượt ngân sách 32 GB của laptop |

## 4. Kiểm thử khi triển khai

| Thử | Cách | Đạt khi |
|---|---|---|
| Mất worker | Dừng `wazuh-manager` trên worker | Agent chuyển sang master trong < 60 s; không có 203/204; alert liên tục |
| Mất master | Dừng master | Nhận sự kiện tiếp tục trên worker; đăng ký agent mới tạm ngừng (đã biết) |
| Mất 1 indexer | Tắt indexer-2 | Cluster yellow, không mất ghi; green lại sau khi bật |
| Mất LB chính | Dừng keepalived trên LB1 | VIP sang LB2 trong vài giây; agent kết nối lại |
| Chuyển node FW01 | Tắt FW chính | CARP chuyển, kết nối đang mở (WinRM, Velociraptor) không đứt |
| Khôi phục IRIS | Chuyển sang node dự phòng | Case cuối cùng có mặt; workflow tạo case mới |

Đo MTTR từng thử và ghi vào báo cáo tháng; mỗi thử là một CHG có rollback.

## 5. Phần làm được trong lab hiện tại
- Backup + diễn tập khôi phục có đo RTO/RPO: `scripts/soc-backup.py`, `scripts/soc-restore-drill.py` ([báo cáo 2026-12-15](reports/restore-drill-2026-12-15.md)).
- Phát hiện mất log và agent offline (cảnh báo mất log), health check và Uptime Kuma: giảm thời gian phát hiện khi một điểm lỗi đơn hỏng.
- Agent dự phòng nhiều `<server>`: có thể thêm ngay khi có manager thứ hai.
