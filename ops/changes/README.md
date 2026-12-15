# Danh sách thay đổi

| ID | Ngày | Tiêu đề | Tài sản | Trạng thái | Ghi chú |
|---|---|---|---|---|---|
| [CHG-20261208-01](CHG-20261208-01.md) | 2026-12-08 | Bật Suricata IDS trên FW01 | FW01 | Verified | Ghi bù. Kiểm thử đầu thất bại (HOME_NET), sửa trong cửa sổ |
| [CHG-20261208-02](CHG-20261208-02.md) | 2026-12-08 | FW01 gửi syslog về SIEM01 | FW01, SIEM01 | Verified | Ghi bù |
| [CHG-20261208-03](CHG-20261208-03.md) | 2026-12-08 | Wazuh: syslog, decoder Suricata, level theo severity | SIEM01 | Verified | Ghi bù |
| [CHG-20261208-04](CHG-20261208-04.md) | 2026-12-08 | Rule 100310/100311 (DMZ → CORP/SOC bị chặn) | SIEM01 | Verified | Ghi bù |
| [CHG-20261208-05](CHG-20261208-05.md) | 2026-12-08 | Luật FW: laptop → KALI01:22 | FW01 | Verified | Ghi bù. Kiểm chiều chặn 10/10 và xuất config ngày 2026-12-15 |
| [CHG-20261208-06](CHG-20261208-06.md) | 2026-12-08 | Tắt buffer agent Wazuh Windows | DC01, WS01 | Verified | Ghi bù. **Emergency** (OPS-INC-20261208-02). 2 lần thử thất bại, 1 lần phải rollback |
| [CHG-20261208-07](CHG-20261208-07.md) | 2026-12-08 | KALI01 boot không GUI | KALI01 | Verified | Ghi bù |
| [CHG-20261208-08](CHG-20261208-08.md) | 2026-12-08 | Suspend WEB01 (khoảng trống giám sát có kế hoạch) | WEB01 | Closed | Ghi bù. Đóng 2026-12-14: WEB01 resume cho CHG-20261213-03; suspend sau đó theo dõi bằng `maintenance` (CHG-20261214-01) |
| [CHG-20261208-09](CHG-20261208-09.md) | 2026-12-08 | Snapshot DC01, WS01 trước Phase 4 | DC01, WS01 | Verified | Ghi bù. Giữ làm điểm khôi phục, xem lại sau Phase 9 |
| [CHG-20261210-01](CHG-20261210-01.md) | 2026-12-10 | Rule phát hiện tấn công AD 100500–100520 | SIEM01 | Verified | 18/18 test qua; 100500–100504 bắn trên tấn công thật |
| [CHG-20261210-02](CHG-20261210-02.md) | 2026-12-10 | SIEM01: đổi mật khẩu OS, thêm swap 2 GB | SIEM01 | Verified | Phòng ngừa OPS-INC-20261210-01 |
| [CHG-20261211-01](CHG-20261211-01.md) | 2026-12-11 | SOAR01 (Shuffle + DFIR-IRIS), integration Wazuh → Shuffle | SOAR01, SIEM01 | Verified | `wazuh-manager` dừng ~1 phút ở lần chèn integration đầu (rollback từ backup) |
| [CHG-20261212-01](CHG-20261212-01.md) | 2026-12-12 | DC01: tài khoản mồi `svc_sqlreport`; SIEM01: rule 100507–100509, sửa 100506 | DC01, SIEM01 | Verified | 100506 bị rule gốc 60159 che trên sự kiện thật, sửa trong change |
| [CHG-20261212-02](CHG-20261212-02.md) | 2026-12-12 | DC01: sửa đồng hồ nhảy sau resume (w32time); SOAR01: restart Docker, sửa workflow; KALI01: xoá loot | DC01, SOAR01, KALI01 | Verified | Emergency (giờ DC); thêm kiểm lệch giờ DC vào health check |
| [CHG-20261212-03](CHG-20261212-03.md) | 2026-12-12 | FW01: bật SSH (chỉ SOC), rule Suricata riêng sid 1000510 dò user Kerberos; SIEM01: rule 100510 | FW01, SIEM01 | Verified | Đòn thật từ KALI01 → 100510 L12 |
| [CHG-20261212-04](CHG-20261212-04.md) | 2026-12-12 | SOAR01: thông báo Discord cho case High, 100510 lấy `dest_ip` làm nguồn, restart Docker sau resume | SOAR01 | Verified | Case #36 → chat sent |
| [CHG-20261212-05](CHG-20261212-05.md) | 2026-12-12 | SOAR01: watchdog systemd tự sửa Docker sau suspend/resume | SOAR01 | Verified | Thử resume → tự chạy lại sau 2,5 phút |
| [CHG-20261212-06](CHG-20261212-06.md) | 2026-12-12 | FW01: SSH chỉ bằng khoá, Suricata sid 1000511 (WinRM); SIEM01: 100511, tuning 100521–100523/100312/100530, 100524; SOAR01: bỏ qua quét lỗ hổng; WS01: Atomic Red Team | FW01, SIEM01, SOAR01, WS01 | Verified | Test 34/34; ART 5/6 có alert, 1 điểm mù đã vá |
| [CHG-20261213-01](CHG-20261213-01.md) | 2026-12-13 | SIEM01: rule 100525 (mô tả Defender), 100526–100528 (comsvcs MiniDump, rundll32 mshtml, lsass VM_READ); Sigma/SPL | SIEM01, WS01 | Verified | Test 44/44; thử thật: Defender chặn, rule là tầng dự phòng |
| [CHG-20261213-02](CHG-20261213-02.md) | 2026-12-13 | Auto-backfill SOAR: watchdog lưu last-ok, SSH khoá RSA forced-command tới SIEM01 replay alert khoảng mất ra Shuffle | SOAR01, SIEM01 | Verified | Replay thật gửi 100525; forced-command chặn lệnh lạ |
| [CHG-20261213-03](CHG-20261213-03.md) | 2026-12-13 | Tấn công web Juice Shop từ KALI01; rule 100540/100541 nâng UNION SQLi lên L10/L12 | SIEM01, WEB01, KALI01 | Verified | UNION dump 24 cred → 100541 L12; login-bypass là điểm mù |
| [CHG-20261214-01](CHG-20261214-01.md) | 2026-12-14 | Health check health check (`soc-healthcheck.py`), trường probe/agent/maintenance trong assets; ISM: replica 0 cho index lịch sử, sửa lỗi quote URL trong wazuh-ism.py | SIEM01 | Verified | 25🟢 10🟡 1🔴 (chưa backup); sau đó cluster green (2 index hệ thống đổi bằng chứng chỉ admin) |
| [CHG-20261214-02](CHG-20261214-02.md) | 2026-12-14 | Cảnh báo mất log: decoder agent disconnected, rule 100550–100552, CDB list bảo trì sinh từ assets.yaml (`wazuh-maintenance.py`), health check `--notify` ra chat; watchdog SOAR01 đợi worker trước khi backfill | SIEM01, SOAR01 | Verified | Diễn tập: Sysmon im lặng MTTD 16m44s; agent DC01 im bặt → 100550 sau 17m30s → case #38 High + chat; sửa lỗi auto-backfill gửi trước khi Shuffle worker sẵn sàng |
| [CHG-20261214-03](CHG-20261214-03.md) | 2026-12-14 | Backup cấu hình FW01, SIEM01, SOAR01 ra laptop (`soc-backup.py`, verify), thử khôi phục SIEM01 vào vùng tạm | FW01, SIEM01, SOAR01 (chỉ đọc) | Verified | Verify 10/10 (3 máy); khôi phục SIEM01 vào vùng tạm khớp 100%; pg_restore đọc được dump IRIS |
| [CHG-20261214-04](CHG-20261214-04.md) | 2026-12-14 | Tác vụ định kỳ trên laptop: health check 15 phút, backup hằng ngày (`--scheduled`, bỏ qua khi lab tắt); FW01 restart ntpd sau resume | Laptop, FW01 | Verified | Lượt đầu bắt FW01 lệch -5,2 giờ → sửa → tin "đã hết" |
| [CHG-20261215-01](CHG-20261215-01.md) | 2026-12-15 | Uptime Kuma trên SOAR01: 11 monitor từ `assets.yaml`, chat khi DOWN, heartbeat của health check, uptime % cho báo cáo tháng | SOAR01, SIEM01, laptop | Verified | Dừng dashboard → DOWN sau 74 s, chat; health check cũng báo |
| [CHG-20261215-02](CHG-20261215-02.md) | 2026-12-15 | Sau game day GD-20261215-01: 100551 lên L12 (gọi người trực), case trùng mức High nâng case Medium, journald WEB01 đọc tiếp sau khi agent dừng, watchdog Docker WEB01 | SIEM01, SOAR01, WEB01 | Verified | Case #45 nâng [High]; 5/5 đăng nhập trong lúc agent dừng được gửi bù; watchdog tự sửa docker0 sau ~2 phút |
| [CHG-20261215-03](CHG-20261215-03.md) | 2026-12-15 | Velociraptor v0.77.4: server SOAR01 (systemd), client DC01/WS01/WEB01, firewall CORP/DMZ → SOAR01:8000; tinh chỉnh 92151 cho mscorsvw (100532) | SOAR01, FW01, DC01, WS01, WEB01, SIEM01 | Verified | 3 client đăng ký; thu thập thử WS01 xong; từ WS01 chỉ 8000 mở |
| [CHG-20261215-04](CHG-20261215-04.md) | 2026-12-15 | Đề xuất Phase 8: rule 4104 mở socket (100533/100534), lệnh agent cổng nghe + 100535/100536, retro-hunt, hook resume Velociraptor, DOCKER-USER chặn INVALID trên SOAR01, WS01 không tự reboot cập nhật | SIEM01, SOAR01, WS01, DC01, WEB01 | Verified | Chạy lại kịch bản forensics: 100533 ×2 và 100536 trong 10 s; WEB01 client có lại 2 s sau resume |
| [CHG-20261215-05](CHG-20261215-05.md) | 2026-12-15 | Splunk + dataset BOTSv3 trên KALI01 (hunt H4), RAM Kali tạm 4 GB | KALI01 | Verified | SPL của lab chạy trên Splunk thật: bắt đúng khi có trường Windows |
| [CHG-20261215-06](CHG-20261215-06.md) | 2026-12-15 | Tinh chỉnh 61618: svchost dịch vụ khởi động trước Sysmon lúc boot (100537 L3) | SIEM01 | Implemented | Retro-hunt 78/80; test 58/58; chờ lần boot WS01 kế tiếp để thấy trên sự kiện thật |
| [CHG-20261215-07](CHG-20261215-07.md) | 2026-12-15 | Rule backlog H4 (100538, 100539, 100560–100565), lệnh agent Linux, audit `history_tamper`, rule CloudTrail 100570–100576; workflow bỏ qua test log thô | SIEM01, WEB01, SOAR01 | Verified | Test 89/89; mọi rule Linux bắn trên sự kiện thật WEB01; 0 case mới từ test |
| [CHG-20261215-08](CHG-20261215-08.md) | 2026-12-15 | Capstone IR-20261215-01: chuỗi tấn công AD, containment block FW01 (gỡ sau), sửa race chống trùng SOAR (case DCSync bị mất) | FW01, SOAR01, IRIS, DC01/WS01/KALI01 | Verified | Mọi bước có alert; DCSync L14; cửa hậu bị Defender chặn, lateral bị firewall chặn; fix: 1 case DCSync sống sót |
| [CHG-20261215-09](CHG-20261215-09.md) | 2026-12-15 | Phase 7 chạy thật: CloudTrail → wodle aws-s3 → Wazuh; sửa 2 lỗi (wodle bỏ sót vùng us-east-1 của IAM global; index template map AWS object thành flat_object để alert không bị rớt); AWS teardown | AWS (tạm), SIEM01, setup-aws-lab.py | Verified | 5/5 rule bắn trong analysisd; 100570/571/573/574 lên dashboard; 100572 xác minh qua logtest + bơm trực tiếp; billing về 0 |

Việc tồn đọng từ các change ghi bù:
- [x] Thư mục backup cấu hình cố định: `~/soclab-backups/` bằng `scripts/soc-backup.py` (CHG-20261214-03).
- [x] Xuất cấu hình FW01 đã che bí mật: `configs/opnsense/config-2026-12-15.xml` (thay cho bản phase 4; gồm mọi change tới nay) (2026-12-15).
- [x] Kiểm chứng KALI01 → SOC và SIEM01 → KALI01:22 bị chặn (CHG-05): 10/10 kết quả đúng thiết kế, ghi ở `docs/ip-plan.md` (2026-12-15).
- [x] Resume WEB01, đóng CHG-08 (2026-12-14).
- [x] Snapshot DC01, WS01 (CHG-09): giữ cả hai mỗi máy làm điểm khôi phục sạch cho Phase 8–9; xem lại sau Phase 9. Ổ C còn 125 GB (2026-12-15).
- [x] Cập nhật `docs/ip-plan.md` với luật laptop → KALI01:22 (2026-12-15).
