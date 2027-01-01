# Báo cáo vận hành tháng 2026-12 — khách hàng SOCLAB

Sinh bằng `scripts/soc-monthly-report.py` lúc 2027-01-02 04:59 (+07). Mỗi con số lấy từ bản ghi trong `ops/` hoặc từ SIEM01 (số alert: file lưu theo ngày; dung lượng: indexer).

## 1. Tóm tắt cho quản lý
- Giám sát 6 tài sản (3 có agent Wazuh, 1 gửi syslog); 2 tài sản ngoài phạm vi.
- 132,361 alert trong 10 ngày có dữ liệu; 701 alert mức 12–15, 4,214 mức 10–11.
- 83 case được mở trên DFIR-IRIS trong tháng (52 High): 83 đã đóng, 0 còn mở.
- 4 sự cố vận hành (2 SEV1), tất cả đã đóng.
- 37 thay đổi có bản ghi, 2 rollback; 0 chưa kiểm chứng xong (mục 7).
- Dung lượng: đĩa SIEM01 dùng 43%, alert tăng ~2 MiB/ngày, còn hơn một năm tới ngưỡng 85 % (đo lúc sinh báo cáo).

## 2. Phạm vi giám sát
| Chỉ số | Tháng này |
|---|---|
| Tài sản trong phạm vi / có agent hoặc syslog | 6 / 4 |
| Nguồn log dự kiến / có ngưỡng im lặng (đo được) | 16 / 6 |
| Ngoài phạm vi | KALI01, laptop |

## 3. Tính sẵn sàng
Uptime Kuma trên SOAR01, kiểm mỗi 60 s, đo từ 2026-12-15 (CHG-20261215-01). Tỉ lệ = số lần kiểm đạt trên tổng số lần kiểm trong tháng, chỉ gồm lúc SOAR01 chạy; monitor của máy trong bảo trì có kế hoạch được tạm dừng. Lần thử lại là lần kiểm lỗi chưa đủ số lần để báo DOWN.

| Dịch vụ | Lần kiểm | Đạt | DOWN | Thử lại | Tỉ lệ đạt |
|---|---|---|---|---|---|
| DC01 DNS soclab.internal | 8 | 6 | 0 | 2 | 75.00% |
| DC01 LDAP 389 | 8 | 6 | 0 | 2 | 75.00% |
| FW01 web GUI | 890 | 886 | 0 | 4 | 99.55% |
| Health check heartbeat | 60 | 58 | 2 | 0 | 96.67% |
| SIEM01 Wazuh dashboard | 891 | 882 | 3 | 6 | 98.99% |
| SIEM01 agent enrollment 1515 | 891 | 885 | 0 | 6 | 99.33% |
| SIEM01 agent events 1514 | 891 | 882 | 0 | 9 | 98.99% |
| SIEM01 syslog 514 | 891 | 882 | 0 | 9 | 98.99% |
| SOAR01 DFIR-IRIS | 872 | 870 | 0 | 2 | 99.77% |
| SOAR01 Shuffle | 872 | 869 | 0 | 3 | 99.66% |
| SOAR01 Velociraptor frontend 8000 | 731 | 729 | 0 | 2 | 99.73% |
| WEB01 Juice Shop | 411 | 395 | 4 | 12 | 96.11% |

Lab bật VM theo nhu cầu do giới hạn RAM; các khoảng tắt có kế hoạch được ghi bằng `maintenance` trong `assets.yaml` (CHG-20261214-01).

Health check trong tháng:
- healthcheck-2026-12-14.md: 🟢 22 · 🟡 14 · 🔴 0.
- healthcheck-2026-12-15.md: 🟢 23 · 🟡 13 · 🔴 0.

## 4. Sự cố vận hành
| ID | Mức | Tiêu đề | MTTD | MTTR | Log mất | Trạng thái |
|---|---|---|---|---|---|---|
| OPS-INC-20261208-01 | SEV3 | Mật khẩu OS của SIEM01 bị in ra output của script quản trị [GHI BÙ] | Vài giây | dưới 1 giờ (ước tính) |  | Closed |
| OPS-INC-20261208-02 | SEV1 | Agent Wazuh trên DC01 làm rơi ~95.000 sự kiện trong lúc bị tấn công | ~12 phút (alert có ngay, người biết sau ~12 phút) | ~31 phút tính từ lúc bắt đầu, ~19 phút tính từ lúc phát hiện | ~95.000 sự kiện trong 21:23 – 21:35 UTC. **Không gửi bù được**: sự kiện bị bỏ khi buffer đ | Closed |
| OPS-INC-20261210-01 | SEV1 | SIEM01 treo do hết RAM khi kiểm thử rule; mật khẩu OS hiện trên consol | ~1 phút | ~11 phút | Không: chỉ SIEM01 đang chạy, mọi agent và FW01 đều tắt | Closed |
| OPS-INC-20261215-01 | SEV2 | Wazuh agent WEB01 dừng ngoài bảo trì (game day GD-20261215-01) | 2 phút 54 giây | 7 phút 03 giây | 00:39:11 → 00:45:46 (journald): ít nhất 4 lần đăng nhập SSH (00:39:13, 00:39:14, 00:43:53, | Closed (hành động ph |

## 5. Thay đổi
| ID | Tiêu đề | Trạng thái | Kết quả |
|---|---|---|---|
| CHG-20261208-01 | Bật Suricata IDS trên FW01 | Verified | Ghi bù. Kiểm thử đầu thất bại (HOME_NET), sửa trong cửa sổ |
| CHG-20261208-02 | FW01 gửi syslog về SIEM01 | Verified | Ghi bù |
| CHG-20261208-03 | Wazuh: syslog, decoder Suricata, level theo severity | Verified | Ghi bù |
| CHG-20261208-04 | Rule 100310/100311 (DMZ → CORP/SOC bị chặn) | Verified | Ghi bù |
| CHG-20261208-05 | Luật FW: laptop → KALI01:22 | Verified | Ghi bù. Kiểm chiều chặn 10/10 và xuất config ngày 2026-12-15 |
| CHG-20261208-06 | Tắt buffer agent Wazuh Windows | Verified | Ghi bù. **Emergency** (OPS-INC-20261208-02). 2 lần thử thất bại, 1 lần phải rollback |
| CHG-20261208-07 | KALI01 boot không GUI | Verified | Ghi bù |
| CHG-20261208-08 | Suspend WEB01 (khoảng trống giám sát có kế hoạch) | Closed | Ghi bù. Đóng 2026-12-14: WEB01 resume cho CHG-20261213-03; suspend sau đó theo dõi bằng `m |
| CHG-20261208-09 | Snapshot DC01, WS01 trước Phase 4 | Verified | Ghi bù. Giữ làm điểm khôi phục, xem lại sau Phase 9 |
| CHG-20261210-01 | Rule phát hiện tấn công AD 100500–100520 | Verified | 18/18 test qua; 100500–100504 bắn trên tấn công thật |
| CHG-20261210-02 | SIEM01: đổi mật khẩu OS, thêm swap 2 GB | Verified | Phòng ngừa OPS-INC-20261210-01 |
| CHG-20261211-01 | SOAR01 (Shuffle + DFIR-IRIS), integration Wazuh → Shuffle | Verified | `wazuh-manager` dừng ~1 phút ở lần chèn integration đầu (rollback từ backup) |
| CHG-20261212-01 | DC01: tài khoản mồi `svc_sqlreport`; SIEM01: rule 100507–100509, sửa 100506 | Verified | 100506 bị rule gốc 60159 che trên sự kiện thật, sửa trong change |
| CHG-20261212-02 | DC01: sửa đồng hồ nhảy sau resume (w32time); SOAR01: restart Docker, sửa workflow; KALI01: xoá loot | Verified | Emergency (giờ DC); thêm kiểm lệch giờ DC vào health check |
| CHG-20261212-03 | FW01: bật SSH (chỉ SOC), rule Suricata riêng sid 1000510 dò user Kerberos; SIEM01: rule 100510 | Verified | Đòn thật từ KALI01 → 100510 L12 |
| CHG-20261212-04 | SOAR01: thông báo Discord cho case High, 100510 lấy `dest_ip` làm nguồn, restart Docker sau resume | Verified | Case #36 → chat sent |
| CHG-20261212-05 | SOAR01: watchdog systemd tự sửa Docker sau suspend/resume | Verified | Thử resume → tự chạy lại sau 2,5 phút |
| CHG-20261212-06 | FW01: SSH chỉ bằng khoá, Suricata sid 1000511 (WinRM); SIEM01: 100511, tuning 100521–100523/100312/100530, 100 | Verified | Test 34/34; ART 5/6 có alert, 1 điểm mù đã vá |
| CHG-20261213-01 | SIEM01: rule 100525 (mô tả Defender), 100526–100528 (comsvcs MiniDump, rundll32 mshtml, lsass VM_READ); Sigma/ | Verified | Test 44/44; thử thật: Defender chặn, rule là tầng dự phòng |
| CHG-20261213-02 | Auto-backfill SOAR: watchdog lưu last-ok, SSH khoá RSA forced-command tới SIEM01 replay alert khoảng mất ra Sh | Verified | Replay thật gửi 100525; forced-command chặn lệnh lạ |
| CHG-20261213-03 | Tấn công web Juice Shop từ KALI01; rule 100540/100541 nâng UNION SQLi lên L10/L12 | Verified | UNION dump 24 cred → 100541 L12; login-bypass là điểm mù |
| CHG-20261214-01 | Health check health check (`soc-healthcheck.py`), trường probe/agent/maintenance trong assets; ISM: replica 0 cho index  | Verified | 25🟢 10🟡 1🔴 (chưa backup); sau đó cluster green (2 index hệ thống đổi bằng chứng chỉ admin) |
| CHG-20261214-02 | Cảnh báo mất log: decoder agent disconnected, rule 100550–100552, CDB list bảo trì sinh từ assets.yaml (`wazuh | Verified | Diễn tập: Sysmon im lặng MTTD 16m44s; agent DC01 im bặt → 100550 sau 17m30s → case #38 Hig |
| CHG-20261214-03 | Backup cấu hình FW01, SIEM01, SOAR01 ra laptop (`soc-backup.py`, verify), thử khôi phục SIEM01 vào vùng tạm | Verified | Verify 10/10 (3 máy); khôi phục SIEM01 vào vùng tạm khớp 100%; pg_restore đọc được dump IR |
| CHG-20261214-04 | Tác vụ định kỳ trên laptop: health check 15 phút, backup hằng ngày (`--scheduled`, bỏ qua khi lab tắt); FW01 r | Verified | Lượt đầu bắt FW01 lệch -5,2 giờ → sửa → tin "đã hết" |
| CHG-20261215-01 | Uptime Kuma trên SOAR01: 11 monitor từ `assets.yaml`, chat khi DOWN, heartbeat của health check, uptime % cho  | Verified | Dừng dashboard → DOWN sau 74 s, chat; health check cũng báo |
| CHG-20261215-02 | Sau game day GD-20261215-01: 100551 lên L12 (gọi người trực), case trùng mức High nâng case Medium, journald W | Verified | Case #45 nâng [High]; 5/5 đăng nhập trong lúc agent dừng được gửi bù; watchdog tự sửa dock |
| CHG-20261215-03 | Velociraptor v0.77.4: server SOAR01 (systemd), client DC01/WS01/WEB01, firewall CORP/DMZ → SOAR01:8000; tinh c | Verified | 3 client đăng ký; thu thập thử WS01 xong; từ WS01 chỉ 8000 mở |
| CHG-20261215-04 | Đề xuất Phase 8: rule 4104 mở socket (100533/100534), lệnh agent cổng nghe + 100535/100536, retro-hunt, hook r | Verified | Chạy lại kịch bản forensics: 100533 ×2 và 100536 trong 10 s; WEB01 client có lại 2 s sau r |
| CHG-20261215-05 | Splunk + dataset BOTSv3 trên KALI01 (hunt H4), RAM Kali tạm 4 GB | Verified | SPL của lab chạy trên Splunk thật: bắt đúng khi có trường Windows |
| CHG-20261215-06 | Tinh chỉnh 61618: svchost dịch vụ khởi động trước Sysmon lúc boot (100537 L3) | Verified | Retro-hunt 78/80; test 58/58; boot WS01 thật: 7× 100537 L3, 0× 61618, không case |
| CHG-20261215-07 | Rule backlog H4 (100538, 100539, 100560–100565), lệnh agent Linux, audit `history_tamper`, rule CloudTrail 100 | Verified | Test 89/89; mọi rule Linux bắn trên sự kiện thật WEB01; 0 case mới từ test |
| CHG-20261215-08 | Capstone IR-20261215-01: chuỗi tấn công AD, containment block FW01 (gỡ sau), sửa race chống trùng SOAR (case D | Verified | Mọi bước có alert; DCSync L14; cửa hậu bị Defender chặn, lateral bị firewall chặn; fix: 1  |
| CHG-20261215-09 | Phase 7 chạy thật: CloudTrail → wodle aws-s3 → Wazuh; sửa 2 lỗi (wodle bỏ sót vùng us-east-1 của IAM global; i | Verified | 5/5 rule bắn trong analysisd; 100570/571/573/574 lên dashboard; 100572 xác minh qua logtes |
| CHG-20261216-01 | SIEM01: rule 100313 hạ mức gói FW01 chặn từ WEB01 tới bridge Docker 172.17.0.0/16 (docker0 mất địa chỉ sau res | Verified | Test 93/93; đối chứng: 20 gói chặn thường vẫn ra 87702 |
| CHG-20261226-01 | Sau khi dọn ổ đĩa host: snapshot FW01/DC01/WS01/KALI01 đã gộp; ngắt ISO cài đặt không còn trên host khỏi FW01, | Verified | 7/7 VM resume được, đĩa nhất quán; dcdiag sạch; 100313 bắn thật 42 lần, 0 lần 87702 |
| CHG-20261226-02 | Gửi bù SOAR theo lô, đọc file alert qua nửa đêm, chỉ mã 2xx mới tính là đã gửi, đợi API Shuffle sẵn sàng, cùng | Verified | 66/66 alert có lần chạy workflow; tắt backend thì cửa sổ được giữ rồi gửi đủ 25/25 |

Tổng: 37 change, 2 có rollback (toàn phần hoặc một bước): CHG-20261208-06, CHG-20261211-01.

## 6. Phát hiện và dung lượng
| Mức | Số alert |
|---|---|
| 0-6 | 125,512 |
| 7-9 | 1,934 |
| 10-11 | 4,214 |
| 12-15 | 701 |

Trung bình 13,236 alert/ngày có dữ liệu, cao nhất 87,255 (ngày tấn công thử).

Rule mức ≥ 10 nhiều nhất:
| Rule | Mức | Số | Mô tả |
|---|---|---|---|
| 60204 | 10 | 2,702 | Multiple Windows Logon Failures |
| 23505 | 10 | 1,406 | CVE-2026-83976 affects Microsoft Windows Server 2022 Standard Evaluation |
| 92151 | 12 | 237 | Binary loaded PowerShell automation library - Possible unmanaged Powershell execution by s |
| 23506 | 13 | 89 | CVE-2026-69910 affects Microsoft Windows Server 2022 Standard Evaluation |
| 61618 | 12 | 80 | Sysmon - Suspicious Process - svchost.exe |
| 92213 | 15 | 63 | Executable file dropped in folder commonly used by malware |
| 100503 | 13 | 61 | Successful logon for temp.contractor from 10.10.40.10 after multiple logon failures from t |
| 100300 | 10 | 40 | Suricata (high): ET SCAN Nikto Web App Scan in Progress [10.10.30.1 -> 10.10.20.10:80] |
| 100509 | 12 | 39 | Decoy account object read by SOCLAB\temp.contractor: directory enumeration (LDAP/BloodHoun |
| 92206 | 12 | 20 | DLL file created by printer spool service, possible malware binary drop from PrintNightmar |
| 2502 | 10 | 16 | syslog: User missed the password more than one time |
| 87702 | 10 | 15 | Multiple pfSense firewall blocks events from same source. |

Index alert lúc sinh báo cáo (giữ 14 ngày): 2, tổng 4 MiB; trung bình 7 ngày gần nhất 2 MiB/ngày; đĩa 43% của 49.9 GiB.

Case IRIS được mở trong tháng: 83 (52 High); đã đóng 83, còn mở 0.

## 7. Kết quả, blocker, PIC, bước tiếp theo
| Việc | Kết quả | Blocker | PIC | Bước tiếp theo |
|---|---|---|---|---|
| — | Mọi change đã kiểm chứng | | | |
