# Danh sách thay đổi

| ID | Ngày | Tiêu đề | Tài sản | Trạng thái | Ghi chú |
|---|---|---|---|---|---|
| [CHG-20261208-01](CHG-20261208-01.md) | 2026-12-08 | Bật Suricata IDS trên FW01 | FW01 | Verified | Ghi bù. Kiểm thử đầu thất bại (HOME_NET), sửa trong cửa sổ |
| [CHG-20261208-02](CHG-20261208-02.md) | 2026-12-08 | FW01 gửi syslog về SIEM01 | FW01, SIEM01 | Verified | Ghi bù |
| [CHG-20261208-03](CHG-20261208-03.md) | 2026-12-08 | Wazuh: syslog, decoder Suricata, level theo severity | SIEM01 | Verified | Ghi bù |
| [CHG-20261208-04](CHG-20261208-04.md) | 2026-12-08 | Rule 100310/100311 (DMZ → CORP/SOC bị chặn) | SIEM01 | Verified | Ghi bù |
| [CHG-20261208-05](CHG-20261208-05.md) | 2026-12-08 | Luật FW: laptop → KALI01:22 | FW01 | Implemented | Ghi bù. Thiếu config sau change + 2 kiểm thử chiều chặn |

Việc tồn đọng từ các change ghi bù:
- [ ] Thư mục backup cấu hình cố định (thay cho thư mục tạm), backup/khôi phục.
- [ ] Xuất `configs/opnsense/config-phase4.xml` (đã che mật khẩu) sau CHG-05.
- [ ] Kiểm chứng KALI01 → SOC và SIEM01 → KALI01:22 bị chặn (CHG-05).
- [ ] Cập nhật `docs/ip-plan.md` với luật laptop → KALI01:22 (nếu chưa có).
