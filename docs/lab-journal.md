# Lab journal

Mỗi buổi ghi ngắn. Ghi: đã làm gì, lỗi gặp, cách sửa.

## Mẫu
### YYYY-MM-DD — Phase X
- **Đã làm:**
- **Lỗi gặp:**
- **Cách sửa / rút kinh nghiệm:**
- **Ảnh chụp:** (đường dẫn)

---

### 2026-12-07 — Phase 1: firewall + domain controller
- **Đã làm:** tạo VMnet10–13; cài OPNsense 26.7 và cấu hình 4 zone + luật firewall bằng file `config.xml` sinh từ script; cài DC01 hoàn toàn tự động (autounattend → VMware Tools → IP tĩnh → `Install-ADDSForest`); tạo 54 user + 5 điểm yếu cố ý; test firewall 4/4 PASS.
- **Lỗi gặp & cách xử lý:**
  - VMware Workstation trên Windows chỉ có **VMnet0–19** → đổi thiết kế từ VMnet20/30/40 sang VMnet11/12/13 (subnet giữ nguyên).
  - VM tự viết `.vmx` thiếu **PCI bridge** → không gắn được card mạng thứ 4 ("no more PCI slots").
  - Trình cài OPNsense cần **≥ 3 GB RAM** để clone hệ thống live → tạm nâng RAM, cài xong hạ về 2 GB.
  - OPNsense 26.x lưu luật firewall theo **model MVC mới** (`OPNsense/Firewall/Filter/rules`, có `sequence`) → luật chặn phải có sequence nhỏ hơn luật "allow LAN" mặc định, nếu không sẽ không bao giờ khớp.
  - FreeBSD đọc đồng hồ BIOS của VMware như UTC → lệch 7 giờ cho tới khi NTP sửa. Kerberos chỉ chịu lệch < 5 phút, nên DC (PDC emulator) phải sync NTP ngoài.
  - Sau khi nâng cấp DC, Administrator cục bộ thành Administrator domain (SID khác) → không ghi đè được file cũ do tài khoản cục bộ tạo.
  - Card mạng của Wazuh OVA chuyển sang VMnet12 nhưng không phát gói nào (không DHCP, không trả lời IP cũ) → cấu hình mạng bên trong gắn với card cũ; cần đăng nhập console để sửa.
- **Ảnh chụp:** (thêm sau: OPNsense interfaces/rules, ADUC cây OU)

### 2026-12-07 — Phase 1: WS01 dựng lại
- **Đã làm:** bỏ VM `WIN11-ENDPT01` (VMware mã hóa vì có vTPM, quên mật khẩu → không mở được, xóa luôn). Dựng `WS01` mới tự động: Windows 11 Enterprise Eval, join `soclab.internal`, kích hoạt, test firewall 5/5 PASS. Cài lại Wazuh từ OVA thành `SIEM01-Wazuh` ở 10.10.30.10.
- **Lỗi gặp & cách xử lý:**
  - VM Windows 11 có **vTPM thì VMware bắt buộc mã hóa VM**. Quên mật khẩu mã hóa là mất VM. Lab dùng khóa `LabConfig` (BypassTPMCheck/BypassSecureBootCheck) để cài Win11 không cần vTPM. Mật khẩu mới nào cũng ghi ngay vào `.env`.
  - VMware chỉ boot được đĩa **NVMe khi dùng firmware UEFI**. VM dùng BIOS/MBR thì để đĩa SATA.
  - OOBE Windows 11 vẫn hỏi quốc gia/bàn phím nếu unattend thiếu `Microsoft-Windows-International-Core` trong pass `oobeSystem`.
  - `stage1.log` dừng ở dòng "== Network" nên tưởng script chết giữa chừng. Chạy lại thì báo "WS01 đã có trong domain": thực ra script đã chạy hết (join cần DNS 10.10.10.10, tức bước mạng đã xong), chỉ có transcript bị cụt khi máy reboot. Rút kinh nghiệm: **kiểm tra trạng thái thật** (`PartOfDomain`, `Test-ComputerSecureChannel`, `nltest /dsgetdc`) thay vì chỉ tin log. Phòng xa: đã chuyển cài VMware Tools xuống cuối stage1 (bộ cài có thể tự reboot).
  - Bản Eval mới cài báo "License is expired" cho tới khi ra Internet và chạy `slmgr /ato` → được 90 ngày.
