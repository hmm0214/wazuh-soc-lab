# Phase 5 — Detection engineering

**Mục tiêu:** lấp các ô "có log nhưng không có alert" trong [attack matrix](../reports/attack-matrix.md) của Phase 4 bằng rule tự viết, có test và tài liệu.
**Kết quả chính:** [detections/](../detections/) — 14 rule phát hiện Wazuh (gồm 3 rule tài khoản mồi, 100510/100511 dựa trên Suricata) + 6 rule tuning, 2 rule Suricata riêng, 11 rule Sigma, truy vấn Splunk sinh từ Sigma, 34 ca test. Mọi rule đã bắn trên sự kiện thật.

## 📍 Trạng thái (2026-12-12)
| Hạng mục | Trạng thái | Ghi chú |
|---|---|---|
| Rule Wazuh 100500–100520 | ✅ | [`configs/wazuh/manager/rules/soclab-ad-attacks.xml`](../configs/wazuh/manager/rules/soclab-ad-attacks.xml), deploy theo CHG-20261210-01 |
| Bộ test tự động | ✅ 34/34 | [`tests/wazuh/ad-attacks.json`](../tests/wazuh/ad-attacks.json) + [`scripts/wazuh-ruletest.py`](../scripts/wazuh-ruletest.py) |
| Sigma + Splunk | ✅ | [`detections/sigma/`](../detections/sigma/) (`sigma check` sạch), [`detections/splunk/`](../detections/splunk/) |
| Chạy lại chuỗi tấn công Phase 4 | ✅ (2026-12-10) | 100500–100504 bắn trên tấn công thật; Defender 1116 về tới SIEM, không flood. 100505/100506 bị Defender chặn nên giữ mức kiểm bằng event bơm. [Kết quả](../reports/attack-matrix.md) |
| Tài khoản mồi + rule 100507–100509 | ✅ (2026-12-12) | `svc_sqlreport` ([`configs/dc01/decoy-account.ps1`](../configs/dc01/decoy-account.ps1)), [CHG-20261212-01](../ops/changes/CHG-20261212-01.md). Bắn trên liệt kê LDAP/BloodHound, Kerberoasting, AS-REP roasting thật |
| Dò user qua Kerberos: Suricata sid 1000510 + rule 100510 | ✅ (2026-12-12) | [`soclab-local.rules`](../configs/opnsense/suricata/soclab-local.rules), [CHG-20261212-03](../ops/changes/CHG-20261212-03.md). Đòn thật từ KALI01 → 100510 L12 |
| 100505 / 100506 trên sự kiện thật | ✅ (2026-12-12) | 100506 sửa lỗi bị rule gốc 60159 che; 100505/100504 bằng service `%COMSPEC%` trên DC01 |
| Rà soát báo nhầm (7 ngày) | ✅ (2026-12-12) | [`scripts/wazuh-fp-review.py`](../scripts/wazuh-fp-review.py), [báo cáo](../reports/false-positive-review-2026-12-12.md): tuning 100521–100523, 100312, 100530; WinRM từ ngoài vùng SOC → 100511 |
| Atomic Red Team trên WS01 | ✅ (2026-12-12) | 6 kỹ thuật, [báo cáo](../reports/atomic-red-team-ws01.md); điểm mù scheduled task → 100524 |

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
| 100506 | 12 | Thêm thành viên vào nhóm đặc quyền (chỉ thêm, ghi ai thêm ai) | 4728 / 4732 / 4756 | Rule gốc L5 cho mọi nhóm; rule theo SID (60159 Domain Admins…) báo "group changed" cho cả thêm lẫn gỡ, không nói ai |
| 100507 | 13 | Hoạt động Kerberos (TGT, pre-auth lỗi) cho tài khoản mồi | 4768 / 4771 `svc_sqlreport` | Không có khái niệm tài khoản mồi trong rule gốc |
| 100508 | 13 | Vé dịch vụ cho SPN của tài khoản mồi (mọi kiểu mã hoá) | 4769 `ServiceName=svc_sqlreport` | Như trên; bắt cả khi công cụ xin vé AES |
| 100509 | 12 | Đọc object tài khoản mồi qua LDAP (liệt kê AD, BloodHound) | 4662 với objectGUID mồi (nhờ SACL) | Truy vấn LDAP không có log mặc định |
| 100510 | 12 | Dò user qua Kerberos: Suricata sid 1000510 (5 lần KRB-ERROR 6 tới một client trong 60 s) | Suricata EVE từ FW01 | DC **không ghi event** cho tên không tồn tại; chỉ thấy trên mạng |
| 100511 | 12 | WinRM (5985/5986) vào CORP từ ngoài vùng SOC: Suricata sid 1000511 | Suricata EVE từ FW01 | Log host của phiên WinRM không có IP nguồn |
| 100524 | 10 | `schtasks /create` có `/tr` chạy shell/script host | Sysmon 1 | Chỉ 92154 L4 (nạp taskschd.dll) |
| 100520 | 3 | Tuning: Edge tạo lại shortcut trên desktop chung | Sysmon 11 | 92207 L12 mỗi lần Edge cập nhật |
| 100521–100523, 100312, 100530 | 3–8 | Tuning sau rà soát báo nhầm (WinRM quản trị, file thử chính sách PowerShell, sdbinst định kỳ, gói agent cũ sau suspend, veth Docker) | — | [Báo cáo](../reports/false-positive-review-2026-12-12.md) |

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

## 5. Tài khoản mồi (2026-12-12)

Hai điểm mù cuối của Phase 4 (liệt kê LDAP/BloodHound, kẻ tấn công chọn mục tiêu roasting) không có log mặc định. Cách xử lý: một tài khoản **không ai dùng** nhưng trông hấp dẫn, nên mọi lần chạm vào nó đều là tấn công.

| Thuộc tính của `svc_sqlreport` | Để làm gì | Event | Rule |
|---|---|---|---|
| SPN `MSSQLSvc/sqlrpt01.soclab.internal:1433` | Công cụ Kerberoasting xin vé cho mọi SPN | 4769 | 100508 |
| Không cần pre-auth | Công cụ AS-REP roasting liệt kê và xin TGT | 4768 | 100507 |
| SACL: Everyone, Read Property, Success | Liệt kê LDAP đọc object → DC ghi 4662 kèm objectGUID | 4662 | 100509 |
| Mật khẩu ngẫu nhiên 64 ký tự, không lưu | Hash roast được cũng không crack được, mồi không thành cửa vào | — | — |

Kết quả tấn công thật (kịch bản 04 và 05 từ KALI01, 2026-12-12): kẻ tấn công thấy `svc_sqlreport` trong cả danh sách kerberoastable lẫn không cần pre-auth; Wazuh có **100509 ×17** (đọc object), **100507** (AS-REP), **100508 ×2** (vé dịch vụ), cùng 100500/100501 cho các mục tiêu thật. Không có báo nhầm từ tài khoản máy; Administrator đọc object khi tạo mồi cũng sinh 4662 (đã ghi trong rule: đóng benign).

## 6. Chưa phủ được

| Kỹ thuật (dòng matrix) | Vì sao |
|---|---|
| — | Mọi dòng của matrix Phase 4 đã có alert. Giới hạn còn lại: alert liệt kê LDAP phụ thuộc việc kẻ tấn công đọc tới object mồi; dò user qua Kerberos chỉ thấy khi traffic đi qua FW01. |

## 7. Kiểm chứng trên sự kiện thật (2026-12-12)

| Rule | Cách tạo sự kiện thật | Kết quả |
|---|---|---|
| 100506 | Tạo user test bị vô hiệu hoá, thêm vào Domain Admins, gỡ, xoá (bằng Administrator) | Lần 1: **không bắn**: rule gốc 60159 "Domain Admins Group Changed" (theo SID `-512`) khớp trước. Bộ test bơm không lộ lỗi vì event mẫu thiếu `TargetSid`. Sửa: 100506 làm con của các rule SID, chỉ bắn với 4728/4732/4756; test case thêm `TargetSid` + ca "gỡ khỏi nhóm". Lần 2: **100506 L12** khi thêm, 60159 khi gỡ |
| 100505, 100504 | Service `SocTestSvc` binPath `%COMSPEC% /Q /c echo … > C:\Windows\Temp\…` trên DC01, start, xoá (đúng dấu vết smbexec để lại) | **100505 L12** (cmd.exe ← services.exe) và **100504 L13** |
| 100507–100509 | Kịch bản 04, 05 từ KALI01 | Như mục 5 |
| 100510 | Kịch bản 10 từ KALI01: `nmap krb5-enum-users` + `GetNPUsers -usersfile`, 12 tên (4 tồn tại) | Kẻ tấn công tìm ra 4 user; Suricata sid 1000510 (DC01:88 → KALI01) và **100510 L12** cùng giây. Cài rule cần SSH vào FW01 (chỉ nghe ở SOC), script `opnsense-local-rules.py` |

Rút ra: test bơm event chỉ tốt bằng event mẫu. Event mẫu phải lấy từ sự kiện thật (đủ trường), nếu không rule gốc khớp trước sẽ không lộ ra.

## Sự cố trong phase này
- [OPS-INC-20261210-01](../ops/incidents/OPS-INC-20261210-01.md): SIEM01 treo vì phiên logtest không được đóng (mỗi phiên giữ một bộ rule trong RAM, máy 6 GB không có swap). Phòng ngừa: [CHG-20261210-02](../ops/changes/CHG-20261210-02.md) (swap 2 GB, đổi mật khẩu OS).
