# Phase 4 — Mô phỏng tấn công (adversary emulation)

**Mục tiêu:** tự tạo "dữ liệu tấn công thật" để có thứ mà phát hiện. Hiểu attacker làm gì thì mới phát hiện được.
**Kết quả chính:** [reports/attack-matrix.md](../reports/attack-matrix.md) — bảng *tấn công → log → alert* và backlog cho Phase 5.

> ⚠️ Snapshot VM trước mỗi buổi tấn công. Chỉ tấn công máy trong lab.

## 📍 Trạng thái (2026-12-08)
| Hạng mục | Trạng thái | Ghi chú |
|---|---|---|
| KALI01 (10.10.40.10, ATTACK) | ✅ | Kali 2026.3 VMware image; [`configs/kali01/setup.sh`](../configs/kali01/setup.sh) + [`scripts/build-kali01-iso.py`](../scripts/build-kali01-iso.py); boot không GUI (tiết kiệm ~4 GB RAM host); snapshot `KALI01 - base` |
| Chuỗi tấn công AD (10 bước) | ✅ | [`scripts/attack-scenarios/01..09`](../scripts/attack-scenarios/) |
| Attack matrix + backlog Phase 5 | ✅ | [reports/attack-matrix.md](../reports/attack-matrix.md) |
| Sửa agent làm rơi log | ✅ | `client_buffer disabled` cho nhóm `windows` |
| EICAR qua HTTP (WEB01 → WS01) | ✅ | Defender + Sysmon bắt, Suricata không có chữ ký ([phase-03](phase-03-network-detection.md)) |

Mở rộng:
- Atomic Red Team trên WS01 (2026-12-12): 6 kỹ thuật, Defender bật ([báo cáo](../reports/atomic-red-team-ws01.md)).
- Tấn công web vào WEB01 (Juice Shop) từ KALI01 (2026-12-13): SQLi login bypass + UNION SQLi dump 24 credential ([báo cáo](../reports/web-attack-web01.md)). Phát hiện: stock chỉ L6 (31106 hạ cấp khi trả 200) → thêm rule 100540 L10 / 100541 L12 cho UNION SQLi; login-bypass (payload ở body POST) là điểm mù của pipeline chỉ dựa nginx access.log.

---

## Chuẩn bị

**KALI01** chỉ quản lý qua SSH từ laptop: `python scripts/labssh.py kali01 "lệnh"`. FW01 có luật riêng *chỉ* cho 10.10.30.1 → 10.10.40.10:22; chiều ATTACK → SOC vẫn bị chặn.

Chạy một kịch bản: `python scripts/labssh.py kali01 -f scripts/attack-scenarios/0X-....sh` (chạy bằng root trên Kali).

Đối chiếu sau mỗi bước:
```
python scripts/wazuh-alerts.py --since 5m --summary --skip-rule 67027 --skip-rule 60106 --skip-rule 60137
python scripts/wazuh-alerts.py --since 15m --field data.win.system.eventID=4769 --summary
```
`--summary` gom alert theo máy + rule. `--skip-rule` bỏ các rule ồn (process created, logon thường).

**Danh sách user "OSINT":** chỉ tên đăng nhập (không mật khẩu) lấy từ `scripts/lab-credentials.csv` + vài tên đoán, chép vào `/home/kali/users.txt`.

## Chuỗi tấn công (đã chạy)

```
recon ─► kiểm tra user ─► AS-REP roast ─► spraying ─► liệt kê AD ─► Kerberoast ─► đoán DA ─► DCSync ─► thực thi trên DC ─► lateral WS01
 (01)        (02)           (02)            (03)         (04)          (05)          (06)       (07)          (08)              (09)
```

| Bước | Script | Ý tưởng | Kết quả tấn công | Phòng thủ thấy? |
|---|---|---|---|---|
| Recon | `01-recon.sh` | nmap tìm DC, cổng AD | Thấy DNS/Kerberos/LDAP/SMB; WinRM bị lọc | ✅ Suricata + firewall |
| User + AS-REP | `02-asrep-roast.sh` | Hỏi KDC không cần mật khẩu | `svc_backup` lộ hash; không crack được | ❌ (4768 PreAuthType=0 có log, không rule) |
| Spraying | `03-password-spray.sh` | 8 mật khẩu × 59 user | `temp.contractor` / `Welcome1!` | ✅ 60204 L10 |
| Liệt kê AD | `04-ad-enum.sh` | LDAP + BloodHound bằng user thường | Thấy cả 5 điểm yếu trong 12 s | ⚠️ gần như không |
| Kerberoast | `05-kerberoast.sh` | Xin TGS cho `svc_sql`, crack offline | Crack trong 31 s | ❌ (4769 0x17 có log, không rule) |
| Đoán DA | `06-target-domain-admin.sh` | ~20.000 mật khẩu cho `it.helpdesk` | Không ra | ✅ 60204, nhưng **agent ngập, rơi log** |
| DCSync | `07-dcsync.sh` | *Assumed breach*: giả định có mật khẩu DA | Hash `krbtgt` → mất domain | ❌ (4662 có log, không rule) |
| Backdoor trên DC | `08-persistence.sh` | smbexec tạo user + thêm Domain Admins | **Defender chặn** | ⚠️ 7045 L5 trễ; Defender alert **bị rơi** |
| Lateral WS01 | `09-lateral-ws01.sh` | 4 cách thực thi từ xa | smbexec chạy được | ⚠️ 61138 L5 (sau khi sửa agent: 5 s) |

Dọn dẹp: `99-cleanup.sh` (xóa `svc_update` nếu đã tạo — lần này Defender chặn nên không có). Trên Kali còn `/home/kali/.da-assumed` (mật khẩu DA giả định) và loot: xóa khi kết thúc Phase 4.

## Ba phát hiện chính

1. **4/10 kỹ thuật không có alert dù log đã có** (AS-REP, kiểm tra user, Kerberoasting, DCSync). Đây là các đòn AD quan trọng nhất. Rule mặc định của Wazuh bắt tốt *brute force* (ồn ào) nhưng bỏ qua các đòn *im lặng*. → Phase 5.
2. **Pipeline log có thể là điểm yếu.** Agent Windows làm rơi ~95.000 sự kiện khi bị tấn công ồn ào, gồm chính alert Defender. Đo thật: agent chỉ gửi ~50 sự kiện/giây dù cấu hình 500 hay 1000. Đã tắt `client_buffer` → ~280/giây, không rơi. *Kẻ tấn công có thể cố tình gây nhiễu để làm SIEM mù.*
3. **Phòng thủ nhiều lớp có tác dụng:** firewall Windows chặn WMI/DCOM từ vùng ATTACK, Defender chặn tạo backdoor trên DC. Nhưng nếu SIEM không nhận được log của các lớp đó thì SOC không biết có tấn công.

## Phát hiện cấu hình (cho báo cáo sự cố / Phase 9)
- `LockoutThreshold = 0`: domain không bao giờ khóa tài khoản.
- Mật khẩu ban đầu ghi trong Description, người dùng không đổi.
- Tài khoản dịch vụ có SPN dùng mật khẩu dạng "Password + số + ký tự".
- Tài khoản không yêu cầu Kerberos pre-auth.
- Tài khoản helpdesk là Domain Admin (quyền quá mức).
- Ticket RC4 (0x17) vẫn được cấp → nên tắt RC4 cho tài khoản dịch vụ.

## Lỗi thường gặp khi chạy kịch bản
| Triệu chứng | Nguyên nhân | Cách xử lý |
|---|---|---|
| Script dừng giữa chừng, không có output | Công cụ (john, hashcat, netexec) đọc stdin = phần còn lại của script (`bash -s`) | Thêm `</dev/null` cho từng công cụ |
| hashcat không ra gì | VM không có OpenCL/GPU | Dùng John: `--format=krb5asrep` / `krb5tgs`, `--rules=best64` |
| wmiexec treo mãi | Firewall đích chặn cổng DCOM động | Luôn bọc `timeout`; đổi `--exec-method smbexec` |
| Tiến trình tấn công cũ chạy ngầm gây nhiễu log | Lệnh treo bị bỏ dở | `pgrep -f '[w]miexec'`; `pkill -f` tự diệt shell nếu mẫu khớp chính nó |
| `--put /home/kali/...` báo không có file | Git Bash đổi đường dẫn Unix | `MSYS_NO_PATHCONV=1` |
| RAM không đủ bật WS01 | VM chiếm gấp đôi RAM khai báo (Hyper-V) | Kali boot không GUI; tạm suspend WEB01 |
