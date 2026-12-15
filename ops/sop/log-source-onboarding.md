# SOP — Đưa một nguồn log mới vào SIEM

**Khi nào dùng:** thêm một kênh log trên máy đã có agent, một thiết bị gửi syslog, hoặc một lệnh agent định kỳ. Đưa cả một **máy** mới vào giám sát: [onboarding-checklist.md](onboarding-checklist.md) (SOP này là một bước trong đó).

**Đầu ra:** log về tới manager, được decode đúng, ít nhất một rule sinh alert khi có sự kiện cần thấy, nguồn có trong inventory với ngưỡng im lặng, có CHG.

## 1. Xác định nguồn
| Loại | Cách thu | Ví dụ trong lab |
|---|---|---|
| Kênh Windows Event Log | `<localfile><location>KÊNH</location><log_format>eventchannel</log_format>` trong `configs/wazuh/shared/<nhóm>/agent.conf` | Sysmon, PowerShell/Operational, Directory Service |
| File log Linux | `<localfile>` với `syslog`/`json`/`audit` trong nhóm `linux*` | nginx access, auditd |
| journald | `<localfile><location>journald</location>` | WEB01 (đọc tiếp sau khi agent dừng: CHG-20261215-02) |
| Syslog từ thiết bị | `<remote>` syslog chỉ cho IP nguồn (`configs/wazuh/manager/remote-syslog.xml`) + luật FW cho TCP 514 | FW01 Suricata EVE + filterlog |
| Lệnh agent định kỳ | `<localfile><log_format>full_command</log_format>` + `logcollector.remote_commands=1` trên agent | `soclab listening ports` (CHG-20261215-04) |

Ước lượng khối lượng (sự kiện/giây) trước: agent Windows đã từng rơi ~95k sự kiện khi buffer quá nhỏ (OPS-INC-20261208-02).

## 2. Cấu hình
1. Sửa file trong git (`configs/wazuh/shared/…/agent.conf` hoặc `configs/wazuh/manager/…`), không sửa thẳng trên SIEM01.
2. Đẩy: `python scripts/wazuh-push-groups.py` (agent.conf của nhóm) hoặc `python scripts/wazuh-manager-config.py` (decoder, rule, ossec.conf; có kiểm `wazuh-analysisd -t`).
3. Agent nhận cấu hình mới sau ~1 phút (hash nhóm đổi), không cần restart, trừ `local_internal_options.conf`.

## 3. Decode và rule
1. Lấy một mẫu log thật, chạy `wazuh-logtest` (Linux/syslog) hoặc bơm bằng `python scripts/wazuh-ruletest.py` (event Windows: logtest không dùng được). Xem decoder nào khớp và trường nào được tách.
2. Không có decoder phù hợp: viết decoder trong `configs/wazuh/manager/decoders/` (ví dụ `soclab-suricata-syslog.xml`: decoder `json` gốc chỉ khớp log bắt đầu bằng `{`).
3. Rule: dùng rule gốc nếu đủ; rule riêng (dải 100xxx) cần ca test dương và âm trong `tests/wazuh/`.

## 4. Kiểm chứng trên dữ liệu thật
1. Tạo một sự kiện thật ở nguồn (đăng nhập sai, mở cổng, truy cập web…).
2. `python scripts/wazuh-alerts.py --since 15m --agent <AGENT>`: alert có mặt, trường đúng.
3. Kiểm không rơi sự kiện: không có 203/204 cho agent đó trong 24 giờ (health check nhóm "Buffer agent").

## 5. Inventory và giám sát nguồn
1. Thêm vào `expected_logs` của tài sản trong `ops/assets.yaml`. Nguồn sinh alert đều đặn: đặt `max_silence_min` (health check báo 🔴 khi im quá ngưỡng). Nguồn chỉ có alert khi có sự cố: `max_silence_min: null`.
2. `python scripts/soc-inventory.py`: nguồn mới có "Alert cuối".
3. Cập nhật `docs/logging-baseline.md`.

## 6. Đóng
CHG → Verified kèm mẫu alert và chi phí đo được (số alert/ngày thêm vào index).

## Đã làm thật
- CHG-20261208-02/03: syslog FW01 (Suricata), decoder riêng, rule 100300–100302 theo severity.
- CHG-20261208-04: filterlog, rule 100310/100311.
- CHG-20261215-02: journald WEB01 đọc tiếp các sự kiện khi agent dừng (5/5 đăng nhập được gửi bù).
- CHG-20261215-04: lệnh agent `soclab listening ports` trên WS01, rule 100535/100536; chi phí ~580 alert L3/ngày.
