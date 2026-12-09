# Phase 5 — Detection engineering

**Mục tiêu:** lấp các ô "có log nhưng không có alert" trong [attack matrix](../reports/attack-matrix.md) của Phase 4 bằng rule tự viết, có test và tài liệu.
**Kết quả chính:** [detections/](../detections/) — 8 rule Wazuh, 7 rule Sigma, truy vấn Splunk sinh từ Sigma, 18 ca test.

## 📍 Trạng thái (2026-12-10)
| Hạng mục | Trạng thái | Ghi chú |
|---|---|---|
| Rule Wazuh 100500–100520 | ✅ | [`configs/wazuh/manager/rules/soclab-ad-attacks.xml`](../configs/wazuh/manager/rules/soclab-ad-attacks.xml), deploy theo CHG-20261210-01 |
| Bộ test tự động | ✅ 18/18 | [`tests/wazuh/ad-attacks.json`](../tests/wazuh/ad-attacks.json) + [`scripts/wazuh-ruletest.py`](../scripts/wazuh-ruletest.py) |
| Sigma + Splunk | ✅ | [`detections/sigma/`](../detections/sigma/) (`sigma check` sạch), [`detections/splunk/`](../detections/splunk/) |
| Chạy lại chuỗi tấn công Phase 4 | ✅ (2026-12-10) | 100500–100504 bắn trên tấn công thật; Defender 1116 về tới SIEM, không flood. 100505/100506 bị Defender chặn nên giữ mức kiểm bằng event bơm. [Kết quả](../reports/attack-matrix.md) |
| Theo dõi FP một ngày bình thường | ⬜ | |

---

## 1. Rule mới và lý do

| ID | Level | Phát hiện | Log | Vì sao rule gốc bỏ sót |
|---|---|---|---|---|
| 100500 | 12 | TGT cấp không cần pre-auth (AS-REP roasting) | 4768 `PreAuthType=0` | 4768 thành công chỉ tới 60103 (level 0) |
| 100501 | 12 | Vé dịch vụ RC4 cho tài khoản dịch vụ là user (Kerberoasting) | 4769 `0x17`/`0x18` | Rule gốc 92651 (level 0) nhận mọi 4769 có IP IPv4 → im lặng hoàn toàn |
| 100502 | 14 | Tài khoản không phải DC dùng quyền replication (DCSync) | 4662 GUID `1131f6aa`/`1131f6ad`/`89e95b76` | Không có rule cho 4662 |
| 100503 | 13 | Đăng nhập thành công từ IP vừa gây 60204 trong 10 phút (spraying trúng) | 4625 → 4624 | 60204 chỉ báo "nhiều lần sai", không nối với lần đúng |
| 100504 | 13 | Service mới có binary là dòng lệnh (`%COMSPEC%`, `cmd /Q /c`, `\\127.0.0.1\`) | 7045 | 61138 chỉ L5 cho mọi service mới |
| 100505 | 12 | `cmd.exe` có cha là `services.exe` | Sysmon 1 | Không có rule |
| 100506 | 12 | Thêm thành viên vào nhóm đặc quyền | 4728 / 4732 / 4756 | Rule gốc L5 cho mọi nhóm |
| 100520 | 3 | Tuning: Edge tạo lại shortcut trên desktop chung | Sysmon 11 | 92207 L12 mỗi lần Edge cập nhật |

Chi tiết từng rule (logic, cách test, FP đã biết, cách xử lý khi có alert): [detections/README.md](../detections/README.md).

## 2. Cách viết rule con trong Wazuh: điểm chính

Rule tự viết nằm trong `/var/ossec/etc/rules/`, được nạp **sau** ruleset gốc. Một event đi xuống cây rule: ở mỗi tầng, rule con đầu tiên khớp sẽ thắng. Vì vậy:

- Gắn rule vào **đúng cha**: tra file rule gốc của đúng phiên bản (ở đây v4.14.0) để biết event đi qua rule nào.
- Một rule gốc **level 0** cùng cha có thể "nuốt" event trước. Kerberoasting là ví dụ: 4769 khớp 60106 (Windows Logon Success), nhưng 92651 (con level 0 của 60106, mọi đăng nhập có IP IPv4) khớp trước, nên rule con của 60106 không bao giờ được xét. Sửa: `<if_sid>60106,92651</if_sid>`.
- Đường dẫn Windows trong `win.eventdata` giữ dấu `\` **nhân đôi** (`C:\\Users\\Public`): regex dùng `\\+` giữa các thư mục.
- Rule tương quan (100503) dùng `if_matched_sid` + `same_field` + `timeframe`, giống rule gốc 40112 nhưng so `win.eventdata.ipAddress` (event Windows không có trường `srcip`).

## 3. Kiểm thử rule

**`wazuh-logtest` không test được event Windows.** Decoder `windows_eventchannel` nằm trong `wazuh-analysisd` và chỉ chạy cho message đến qua hàng đợi event channel (đúng đường agent Windows gửi). Logtest giải mã cùng nội dung thành JSON thường, nên không rule Windows nào khớp.

Cách làm ở đây ([`scripts/wazuh-ruletest.py`](../scripts/wazuh-ruletest.py)):
1. Mỗi ca test là một chuỗi event Windows (System + EventData, tên trường gốc).
2. Script đóng gói từng event đúng như agent: `f:EventChannel:{"Message": ..., "Event": "<Event>...</Event>"}` (thuộc tính XML dùng nháy đơn như Windows xuất), ghi vào socket `/var/ossec/queue/sockets/queue`.
3. Đọc phần mới của `alerts.json`, so rule ID với `expect` / `not_expect`.
4. Event test mang tên máy `RULETEST-<run>-<ca>` và IP dải tài liệu `192.0.2.0/24`: không lẫn với dữ liệu thật, lọc được khỏi báo cáo.

```
python scripts/wazuh-ruletest.py              # chạy mọi tests/wazuh/*.json
python scripts/wazuh-ruletest.py --install    # chép rule, wazuh-analysisd -t, restart manager, rồi chạy
```

Mỗi rule có ít nhất một ca **phải bắn** và một ca **không được bắn** (vé AES thường, replication của `DC01$`, nhóm phòng ban, service bình thường, cmd từ explorer…). Kết quả: **18/18**. Lần chạy đầu 17/18 chính là lỗi 92651 ở mục 2.

## 4. Sigma và Splunk

Mỗi rule (trừ tuning) có bản Sigma trong [`detections/sigma/`](../detections/sigma/). Spraying trúng dùng **correlation** của Sigma: `value_count` (≥ 5 tài khoản khác nhau sai từ một IP trong 10 phút) rồi `temporal_ordered` với một lần 4624 cùng IP.

```
sigma check detections/sigma/
sigma convert -t splunk -p splunk_windows detections/sigma/
sigma convert -t splunk -p sysmon -p splunk_windows detections/sigma/cmd-from-services.yml
```
Bản Splunk sinh ra nằm trong [`detections/splunk/`](../detections/splunk/): viết một lần, dùng cho SIEM khác.

## 5. Chưa phủ được

| Kỹ thuật (dòng matrix) | Vì sao |
|---|---|
| Kiểm tra user qua Kerberos (2) | Audit lỗi Kerberos AS đã bật, nhưng lần chạy Phase 4 không thấy 4768 lỗi 0x6 hay 4771 cho tên không tồn tại. Kiểm lại ở lần chạy tới. |
| Liệt kê LDAP / BloodHound (5) | Truy vấn LDAP không được log mặc định (event 1644 cần registry, rất ồn). Hướng khác: tài khoản mồi (honeytoken). |

## Sự cố trong phase này
- [OPS-INC-20261210-01](../ops/incidents/OPS-INC-20261210-01.md): SIEM01 treo vì phiên logtest không được đóng (mỗi phiên giữ một bộ rule trong RAM, máy 6 GB không có swap). Phòng ngừa: [CHG-20261210-02](../ops/changes/CHG-20261210-02.md) (swap 2 GB, đổi mật khẩu OS).
