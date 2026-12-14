# SOP — Backup và khôi phục FW01 / SIEM01 / SOAR01

**Khi nào dùng:** cấu hình hỏng sau một thay đổi, máy dựng lại, hoặc định kỳ (backup hằng tuần, thử khôi phục hằng tháng).

**Backup:** `python scripts/soc-backup.py` → `~/soclab-backups/YYYY-MM-DD_HHMM/` + `manifest.json`; giữ 10 bản mới nhất. Bản backup chứa hash mật khẩu, khoá agent và dữ liệu case, nên chỉ lưu trên laptop, không đưa vào repo. Health check báo 🔴 khi backup mới nhất cũ hơn 14 ngày.

## 1. Chọn và kiểm bản backup
```
python scripts/soc-backup.py verify [~/soclab-backups/<thời điểm>]
```
Mọi dòng phải `OK`. `SKIP` nghĩa là máy đó không chạy lúc backup: chọn một bản cũ hơn có máy đó.

## 2. Thử khôi phục vào vùng tạm (không đè cấu hình đang chạy)
Dùng để chứng minh bản backup dùng được, hoặc để xem thay đổi trước khi khôi phục thật.
- SIEM01: chép `siem01/wazuh-etc.tar.gz` vào `/tmp`, rồi chạy bằng root:
  ```
  mkdir /tmp/restore-test && tar xzf /tmp/wazuh-etc.tar.gz -C /tmp/restore-test
  diff -rq /tmp/restore-test/var/ossec/etc /var/ossec/etc
  /var/ossec/bin/wazuh-analysisd -t -c /tmp/restore-test/var/ossec/etc/ossec.conf
  rm -rf /tmp/restore-test /tmp/wazuh-etc.tar.gz
  ```
  `diff` chỉ ra những gì đã đổi kể từ lúc backup; `-t` phải đạt.
- SOAR01: `pg_restore --list iris-db.dump` (trong container DB) phải liệt kê được các bảng.

Cả ba máy một lần, có đo RTO/RPO và báo cáo: `python scripts/soc-restore-drill.py` → `ops/reports/restore-drill-YYYY-MM-DD.md` (SIEM01 vào `/tmp/restore-drill`; IRIS DB vào một container PostgreSQL tạm cùng image, không mạng, so số dòng mọi bảng; workflow Shuffle so với API; FW01 so với cấu hình đang chạy). Làm hằng tháng.

## 3. Khôi phục thật
Mở CHG loại Emergency (hoặc Normal nếu có kế hoạch) trước khi làm.
- **FW01:** `python scripts/opnsense-config.py restore <backup>/fw01/config.xml`. Không vào được GUI: console option 13 (restore a backup), hoặc revert snapshot `FW01 - zones+rules` rồi restore. Sau đó kiểm 5 test firewall (`scripts/test-firewall-from-corp.ps1`) và syslog về SIEM01.
- **SIEM01:** root: `tar xzf wazuh-etc.tar.gz -C /`, `wazuh-analysisd -t`, `systemctl restart wazuh-manager`. Policy ISM: `python scripts/wazuh-ism.py`. Kiểm: agent Active, `python scripts/wazuh-ruletest.py` đạt hết.
- **SOAR01:** dựng lại bằng `scripts/setup-soar01.py`; trong container DB của IRIS: `pg_restore -c -d iris_db iris-db.dump`; workflow: `scripts/setup-soar01-workflow.py` (hoặc import `shuffle-workflows.json`). Kiểm: gửi một alert thử, case mở trong IRIS.

## 4. Sau khi khôi phục
Chạy `python scripts/soc-healthcheck.py` (Drift phải 🟢: khôi phục từ backup có thể đưa về một bản rule cũ hơn git, khi đó chạy `scripts/wazuh-manager-config.py` để cài lại từ git). Đóng CHG kèm kết quả.

## Đã làm thật
- 2026-12-14: thử khôi phục SIEM01 vào vùng tạm: không có khác biệt, `analysisd -t` đạt (CHG-20261214-03).
- Phase 1: áp cấu hình FW01 bằng `opnsense-config.py restore` khi dựng firewall.
- 2026-12-15: diễn tập khôi phục có đo (`soc-restore-drill.py`, bản `2026-12-15_0654`): SIEM01 2 s (`analysisd -t` đạt, 0 file khác, `client.keys` trùng), SOAR01 28 s (133 bảng khớp, 45 case), FW01 1 s (13 luật, 4 alias trùng). RPO lúc thử 5 phút; thiết kế ≤ 24 giờ. [Báo cáo](../reports/restore-drill-2026-12-15.md).
