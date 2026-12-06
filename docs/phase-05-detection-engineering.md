# Phase 5 — Detection engineering

**Mục tiêu:** lấp các ô "không có alert" trong attack matrix của Phase 4 bằng rule tự viết.

## Checklist
- [ ] Học cú pháp rule Wazuh (XML, `if_sid`, `field`, `frequency`/`timeframe`) và **Sigma**
- [ ] Mỗi kỹ thuật ở Phase 4 chưa có alert → viết 1 rule Wazuh + 1 rule Sigma tương đương
- [ ] Gợi ý rule đầu tiên:
  - [ ] Kerberoasting: 4769 với encryption type `0x17` (RC4)
  - [ ] AS-REP roasting: 4768 với pre-auth type `0`
  - [ ] Password spraying: nhiều 4625/4771 từ 1 IP tới nhiều user trong 5 phút
  - [ ] Thêm user vào Domain Admins: 4728/4732
  - [ ] LSASS access: Sysmon 10 với TargetImage `lsass.exe`
  - [ ] PowerShell encoded command: 4104 / Sysmon 1 chứa `-enc`
- [ ] Chạy lại tấn công → xác nhận alert; chạy hoạt động bình thường 1 ngày → ghi nhận false positive và tuning
- [ ] Dùng `sigma-cli` convert Sigma sang query Splunk/KQL để thấy tính "viết 1 lần, dùng nhiều SIEM"
- [ ] ATT&CK Navigator: tô màu kỹ thuật đã phát hiện được → export JSON vào `attack-navigator/`

## Mẫu tài liệu cho mỗi rule (`detections/<tên-rule>.md`)
```
Tên / ID · ATT&CK · Mô tả · Log nguồn · Logic · Cách test · False positive đã biết · Cách xử lý khi có alert
```

## Deliverable
- [ ] ≥ 15 rule có test + tài liệu (mục tiêu dài hạn: 30+)
- [ ] Ảnh ATT&CK Navigator coverage
