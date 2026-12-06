# Phase 1 — Hạ tầng mạng + Active Directory

**Mục tiêu:** dựng một "công ty giả" gồm firewall chia 4 zone, domain `soclab.internal` với DC01 và WS01.
**Tham chiếu:** [ip-plan.md](ip-plan.md)

---

## Bước 1 — Tạo mạng ảo trong VMware

1. Mở VMware Workstation → **Edit → Virtual Network Editor** → bấm **Change Settings** (cần quyền admin/UAC).
2. **Add Network…** → chọn `VMnet10` → OK. Cấu hình:
   - Chọn **Host-only**
   - **Bỏ tick** *Connect a host virtual adapter to this network*
   - **Bỏ tick** *Use local DHCP service*
   - Subnet IP `10.10.10.0`, Subnet mask `255.255.255.0`
3. Lặp lại cho:
   - `VMnet20` → `10.10.20.0` (bỏ host adapter, bỏ DHCP)
   - `VMnet30` → `10.10.30.0` — **giữ tick** host adapter (để máy host mở được web OPNsense/Wazuh), bỏ DHCP
   - `VMnet40` → `10.10.40.0` (bỏ host adapter, bỏ DHCP)
4. Apply. Kiểm tra trên Windows: `ipconfig` phải thấy *VMware Network Adapter VMnet30* với IP `10.10.30.1`.

## Bước 2 — FW01 (OPNsense)

### 2.1 Tạo VM
- New VM → Custom → Guest OS: **Other → FreeBSD 14 64-bit** → 2 vCPU, 2 GB RAM, 20 GB disk.
- Network adapter — **thứ tự quan trọng**, thêm đủ 5 card:

| Card | Network | Trong OPNsense | Vai trò |
|---|---|---|---|
| 1 | NAT (VMnet8) | em0 | WAN |
| 2 | VMnet30 | em1 | LAN → đổi tên **SOC** |
| 3 | VMnet10 | em2 | OPT1 → **CORP** |
| 4 | VMnet20 | em3 | OPT2 → **DMZ** |
| 5 | VMnet40 | em4 | OPT3 → **ATTACK** |

> Lý do chọn SOC làm "LAN": OPNsense chỉ cho vào web GUI từ LAN lúc đầu, và chỉ VMnet30 có host adapter → mở được GUI ngay từ máy host.

### 2.2 Cài đặt
1. Boot ISO → đăng nhập `installer` / `opnsense` → Install (UFS) → đặt mật khẩu root → Reboot, gỡ ISO.
2. Ở console, đăng nhập `root`:
   - Option **1) Assign interfaces**: không tạo VLAN, WAN = `em0`, LAN = `em1`, optional: `em2`, `em3`, `em4`.
   - Option **2) Set interface IP**: LAN → `10.10.30.254/24`, không bật DHCP, không dùng IPv6, giữ HTTPS.
3. Trên Windows mở `https://10.10.30.254` → đăng nhập root → chạy hết wizard (hostname `fw01`, domain `soclab.internal`, DNS `1.1.1.1`). Ở bước WAN: **bỏ tick "Block RFC1918 private networks"** (WAN là mạng NAT 192.168.x).

### 2.3 Cấu hình các zone
**Interfaces → [OPT1]**: Enable, Description `CORP`, IPv4 Static `10.10.10.254/24`. Làm tương tự:
- OPT2 → `DMZ` `10.10.20.254/24`
- OPT3 → `ATTACK` `10.10.40.254/24`
- LAN → đổi Description thành `SOC`

**Services → ISC DHCPv4** (hoặc Dnsmasq trên bản mới): bật cho CORP/DMZ/ATTACK, dải `.100–.200`. Với CORP, DNS server = `10.10.10.10` (DC01).

### 2.4 Firewall rules
**Firewall → Aliases**, tạo:
| Alias | Type | Nội dung |
|---|---|---|
| `RFC1918` | Network | `10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16` |
| `SIEM01` | Host | `10.10.30.10` |
| `WAZUH_PORTS` | Port | `1514, 1515` |
| `WEB_PORTS` | Port | `80, 443` |

**Firewall → Rules**, mỗi interface (rule đọc từ trên xuống, khớp rule nào dừng ở đó):

*CORP*
1. Pass TCP → `SIEM01` port `WAZUH_PORTS`
2. Pass TCP → `DMZ net` port `WEB_PORTS`
3. Pass any → destination `RFC1918` **Invert** ✅ (= ra Internet)
4. (mặc định chặn phần còn lại)

*DMZ*
1. Pass TCP → `SIEM01` port `WAZUH_PORTS`
2. Pass any → `RFC1918` Invert (Internet để update)

*SOC* (LAN): giữ rule mặc định *allow LAN to any* (SOC được quyền vào mọi zone để điều tra). Sau đó thêm 1 rule **Block** SOC → `ATTACK net`, đặt trên cùng.

*ATTACK*
1. Block → `SOC net` (attacker không được đụng vào SIEM)
2. Pass any → any

> ✍️ Ghi vào lab journal: vì sao ATTACK → CORP được mở? (Mô phỏng "assume breach": attacker đã ở trong mạng.)

Snapshot: **FW01 – zones+rules**. Export config: **System → Configuration → Backups → Download** → lưu vào `configs/opnsense/` (xóa/làm mờ hash mật khẩu trước khi commit nếu repo public).

## Bước 3 — DC01 (Windows Server 2022)

### 3.1 Tạo VM & cài
- Guest OS Windows Server 2022, 2 vCPU, 3 GB, 60 GB, NIC = **VMnet10**.
- Cài bản **Standard (Desktop Experience)**. Cài VMware Tools → reboot.

### 3.2 IP tĩnh, đổi tên (PowerShell Admin)
```powershell
New-NetIPAddress -InterfaceAlias "Ethernet0" -IPAddress 10.10.10.10 -PrefixLength 24 -DefaultGateway 10.10.10.254
Set-DnsClientServerAddress -InterfaceAlias "Ethernet0" -ServerAddresses 1.1.1.1
Rename-Computer -NewName DC01 -Restart
```
(Kiểm tra tên card bằng `Get-NetAdapter` nếu không phải `Ethernet0`.)

### 3.3 Cài AD DS & nâng cấp thành Domain Controller
```powershell
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName "soclab.internal" -DomainNetbiosName "SOCLAB" -InstallDns -Force
# Nhập DSRM password khi được hỏi → máy tự reboot
```
Sau reboot, đăng nhập `SOCLAB\Administrator`:
```powershell
Set-DnsClientServerAddress -InterfaceAlias "Ethernet0" -ServerAddresses 127.0.0.1
Add-DnsServerForwarder -IPAddress 1.1.1.1, 8.8.8.8
Resolve-DnsName google.com   # phải ra IP
```
Snapshot: **DC01 – promoted clean**.

### 3.4 Tạo user, group và điểm yếu có chủ đích
Copy `scripts/ad-populate.ps1` vào DC01 (kéo-thả qua VMware Tools), chạy:
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\ad-populate.ps1
```
Script tạo cây OU `Corp`, ~50 user theo 6 phòng ban, group theo phòng ban, và **5 điểm yếu cố ý** để tấn công ở Phase 4 (danh sách in ra cuối script). Mật khẩu lưu ở `lab-credentials.csv` cạnh script — file này đã bị `.gitignore` chặn.

Snapshot: **DC01 – populated**.

## Bước 4 — WS01 (Windows 11 Enterprise)

### 4.1 Tạo VM
- Guest OS Windows 11 x64 → VMware sẽ yêu cầu **mã hóa VM** để có TPM ảo → chọn *Encrypt only the files needed to support a TPM*, đặt mật khẩu (ghi lại!).
- 2 vCPU, 4 GB, 64 GB, NIC = **VMnet10**.
- Lúc setup, chọn **Sign-in options → Domain join instead** để tạo local account (ví dụ `localadmin`).
- Cài VMware Tools.

### 4.2 IP & join domain
```powershell
New-NetIPAddress -InterfaceAlias "Ethernet0" -IPAddress 10.10.10.21 -PrefixLength 24 -DefaultGateway 10.10.10.254
Set-DnsClientServerAddress -InterfaceAlias "Ethernet0" -ServerAddresses 10.10.10.10
Rename-Computer -NewName WS01 -Restart
# sau reboot:
Add-Computer -DomainName soclab.internal -Credential SOCLAB\Administrator -OUPath "OU=Workstations,OU=Corp,DC=soclab,DC=internal" -Restart
```
Đăng nhập bằng một user domain bất kỳ lấy từ `lab-credentials.csv` (dạng `SOCLAB\ten.ho`).

Snapshot: **WS01 – domain joined**.

## Bước 5 — GPO cơ bản (chuẩn bị cho Phase 2)
Trên DC01 mở **Group Policy Management**, tạo GPO `SOC - Audit Policy` link vào OU `Corp` (chi tiết các setting sẽ làm ở Phase 2). Bây giờ chỉ cần biết cách tạo/link GPO và chạy `gpupdate /force` trên WS01, `gpresult /r` để kiểm tra.

---

## ✅ Kiểm chứng Phase 1
| Kiểm tra | Lệnh / cách | Kết quả mong đợi |
|---|---|---|
| WS01 ra Internet | `Test-NetConnection 1.1.1.1 -Port 443` | `TcpTestSucceeded : True` |
| WS01 phân giải domain | `nslookup soclab.internal` | trả về `10.10.10.10` |
| Đăng nhập domain | Login `SOCLAB\<user>` trên WS01 | thành công |
| User đã tạo | Trên DC01: `(Get-ADUser -Filter *).Count` | ≥ 50 |
| Firewall chặn đúng | Từ WS01: `Test-NetConnection 10.10.40.254 -Port 443` | thất bại (CORP → ATTACK bị chặn) |
| Host vào GUI | Trình duyệt Windows: `https://10.10.30.254` | trang login OPNsense |
| Log firewall | OPNsense → Firewall → Log Files → Live View | thấy dòng block từ CORP → ATTACK |

## 📦 Deliverable cho repo
- [ ] Ảnh chụp: Virtual Network Editor, OPNsense interfaces + rules, ADUC với cây OU
- [ ] `configs/opnsense/config-phase1.xml` (đã làm sạch)
- [ ] Lab journal: những lỗi đã gặp và cách sửa
- [ ] Cập nhật bảng Roadmap trong README: Phase 1 ✅

## Khi gặp lỗi thường gặp
- **WS01 không join được domain** → 90% là DNS: WS01 phải dùng DNS `10.10.10.10`, không phải `1.1.1.1`.
- **Không vào được GUI OPNsense** → kiểm tra card 2 của FW01 đúng VMnet30 và host adapter VMnet30 có IP `10.10.30.1`.
- **Máy trong CORP không ra Internet** → thiếu rule Pass (Invert RFC1918) trên CORP, hoặc WAN đang bật *Block private networks*.
- **Bản Evaluation báo hết hạn** → revert snapshot hoặc `slmgr /rearm`.
