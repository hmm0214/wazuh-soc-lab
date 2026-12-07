# Phase 1 — Hạ tầng mạng + Active Directory

**Mục tiêu:** dựng một "công ty giả" gồm firewall chia 4 zone, domain `soclab.internal` với DC01 và WS01.
**Tham chiếu:** [ip-plan.md](ip-plan.md)

## 📍 Trạng thái (2026-12-07)
| Hạng mục | Trạng thái | Cách đã làm |
|---|---|---|
| Bước 1 — VMnet10–13 | ✅ | `scripts/setup-vmnets.ps1` |
| Bước 2 — FW01 OPNsense 26.7 | ✅ 4 zone, 4 alias, 8 luật, snapshot `FW01 - zones+rules` | Cài qua console, cấu hình bằng `scripts/opnsense-build-config.py` + `scripts/opnsense-config.py restore` |
| Bước 3 — DC01 + domain `soclab.internal` | ✅ NTP, DNS forwarder, snapshot `DC01 - promoted + populated` | Cài không cần thao tác: `scripts/build-dc01-iso.py` (autounattend + `configs/dc01/stage1.ps1`), rồi `configs/dc01/post-promotion.ps1` |
| Bước 3.4 — 54 user + 5 điểm yếu | ✅ | `scripts/ad-populate.ps1` (mật khẩu: `scripts/lab-credentials.csv`, không commit) |
| Bước 5 — GPO `SOC - Audit Policy` | ✅ đã tạo + link OU Corp (nội dung ở Phase 2) | |
| Kiểm tra firewall từ CORP | ✅ 4/4 PASS | `scripts/test-firewall-from-corp.ps1` |
| Bước 4 — WS01 | ✅ dựng mới (WIN11-ENDPT01 mã hóa, quên mật khẩu → đã xóa): Win11 Enterprise Eval, 10.10.10.21, join domain, kích hoạt đến 2027-03-07, test firewall 5/5 PASS, snapshot `WS01 - domain joined + activated` | Cài không cần thao tác: `scripts/build-ws01-iso.py` (autounattend + `configs/ws01/stage1.ps1`) |
| Bước 6 — Wazuh → 10.10.30.10 | ✅ cài lại OVA thành VM `SIEM01-Wazuh` (VMnet12, MAC tĩnh `00:50:56:3A:30:10`), snapshot `SIEM01 - static IP + new passwords` | Mật khẩu OS + dashboard trong `.env` |

Mật khẩu root OPNsense và Administrator DC01 nằm trong `.env` ở gốc repo (không commit).

---

## Bước 1 — Tạo mạng ảo trong VMware

> ✅ **Đã làm tự động** bằng [scripts/setup-vmnets.ps1](../scripts/setup-vmnets.ps1) (chạy với quyền admin). Các bước GUI dưới đây để tham khảo / dựng lại bằng tay.
> ⚠️ VMware Workstation trên Windows chỉ có **VMnet0–VMnet19** → dùng VMnet10–13, số VMnet không cần trùng với octet thứ 3 của subnet.

1. Mở VMware Workstation → **Edit → Virtual Network Editor** → bấm **Change Settings** (cần quyền admin/UAC).
2. **Add Network…** → chọn `VMnet10` → OK. Cấu hình:
   - Chọn **Host-only**
   - **Bỏ tick** *Connect a host virtual adapter to this network*
   - **Bỏ tick** *Use local DHCP service*
   - Subnet IP `10.10.10.0`, Subnet mask `255.255.255.0`
3. Lặp lại cho:
   - `VMnet11` → `10.10.20.0` (bỏ host adapter, bỏ DHCP)
   - `VMnet12` → `10.10.30.0` — **giữ tick** host adapter (để máy host mở được web OPNsense/Wazuh), bỏ DHCP
   - `VMnet13` → `10.10.40.0` (bỏ host adapter, bỏ DHCP)
4. Apply. Kiểm tra trên Windows: `ipconfig` phải thấy *VMware Network Adapter VMnet12* với IP `10.10.30.1`.

## Bước 2 — FW01 (OPNsense)

### 2.1 Tạo VM
- New VM → Custom → Guest OS: **Other → FreeBSD 14 64-bit** → 2 vCPU, 2 GB RAM, 20 GB disk.
- Network adapter — **thứ tự quan trọng**, thêm đủ 5 card:

| Card | Network | Trong OPNsense | Vai trò |
|---|---|---|---|
| 1 | NAT (VMnet8) | em0 | WAN |
| 2 | VMnet12 | em1 | LAN → đổi tên **SOC** |
| 3 | VMnet10 | em2 | OPT1 → **CORP** |
| 4 | VMnet11 | em3 | OPT2 → **DMZ** |
| 5 | VMnet13 | em4 | OPT3 → **ATTACK** |

> Lý do chọn SOC làm "LAN": OPNsense chỉ cho vào web GUI từ LAN lúc đầu, và chỉ VMnet12 có host adapter → mở được GUI ngay từ máy host.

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

## Bước 4 — WS01 (dùng VM có sẵn `WIN11-ENDPT01`)

VM này đã cài sẵn Windows 11 (có TPM ảo, VM được mã hóa một phần — mật khẩu mã hóa VMware đặt lúc tạo VM vẫn cần khi mở/sửa VM). Giữ nguyên tên máy `WIN11-ENDPT01` (13 ký tự, hợp lệ cho domain).

### 4.1 Chuẩn bị
1. **Snapshot trước khi sửa:** `WIN11-ENDPT01 – before soclab migration`.
2. VM Settings (tắt máy trước):
   - Memory **8 GB → 4 GB**, CPU **4 → 2** (để đủ RAM chạy cả lab)
   - Network Adapter: **Host-only (VMnet1) → Custom: VMnet10**

### 4.2 IP & join domain
Trong Windows (PowerShell Admin). Card đang nhận DHCP từ VMnet1, đổi sang IP tĩnh:
```powershell
Get-NetAdapter                                   # xem tên card, thường là "Ethernet0"
Remove-NetIPAddress -InterfaceAlias "Ethernet0" -Confirm:$false -ErrorAction SilentlyContinue
New-NetIPAddress -InterfaceAlias "Ethernet0" -IPAddress 10.10.10.21 -PrefixLength 24 -DefaultGateway 10.10.10.254
Set-DnsClientServerAddress -InterfaceAlias "Ethernet0" -ServerAddresses 10.10.10.10
Add-Computer -DomainName soclab.internal -Credential SOCLAB\Administrator -OUPath "OU=Workstations,OU=Corp,DC=soclab,DC=internal" -Restart
```
> Nếu máy này đã cài Wazuh agent, agent đang trỏ tới IP cũ `192.168.216.128` → sẽ mất kết nối, sửa ở Bước 6.
Đăng nhập bằng một user domain bất kỳ lấy từ `lab-credentials.csv` (dạng `SOCLAB\ten.ho`).

Snapshot: **WS01 – domain joined**.

## Bước 5 — GPO cơ bản (chuẩn bị cho Phase 2)
Trên DC01 mở **Group Policy Management**, tạo GPO `SOC - Audit Policy` link vào OU `Corp` (chi tiết các setting sẽ làm ở Phase 2). Bây giờ chỉ cần biết cách tạo/link GPO và chạy `gpupdate /force` trên WS01, `gpresult /r` để kiểm tra.

## Bước 6 — Đưa 2 VM có sẵn vào mạng mới

### 6.1 SIEM01 = `SOC-WAZUH01` (Wazuh 4.14.8 OVA)
VM này đang có 2 card: VMnet1 (host-only, `192.168.216.128`) và NAT. Trong lab mới chỉ cần **1 card ở VMnet12**, ra Internet qua firewall.

1. Snapshot: `SOC-WAZUH01 – before soclab migration` (snapshot cũ `M1-Wazuh-Core-Ready` vẫn giữ).
2. VM Settings: Network Adapter 1 → **Custom: VMnet12**; Network Adapter 2 (NAT) → **Remove**.
3. Bật VM, đăng nhập console (OVA mặc định `wazuh-user` / `wazuh`, nếu chưa đổi). OVA chạy **Amazon Linux 2023**, mạng do **systemd-networkd** quản lý. Đặt IP tĩnh:
   ```bash
   networkctl list                     # xem tên card, thường là eth0 (hoặc ens33/ens160)
   IF=eth0                             # sửa cho đúng tên ở trên
   sudo tee /etc/systemd/network/10-static.network >/dev/null <<EOF
   [Match]
   Name=$IF

   [Network]
   Address=10.10.30.10/24
   Gateway=10.10.30.254
   DNS=10.10.10.10
   DNS=1.1.1.1
   EOF
   sudo systemctl restart systemd-networkd
   ip -4 a show $IF; ping -c2 1.1.1.1
   ```
   File `10-…` đứng trước file DHCP mặc định nên được ưu tiên. Nếu `networkctl` báo không tồn tại thì máy dùng NetworkManager → dùng `nmcli` (báo tôi).
4. Mở dashboard từ Windows: `https://10.10.30.10`.

### 6.2 Trỏ agent trên WIN11-ENDPT01 về IP mới
PowerShell Admin trên WIN11-ENDPT01:
```powershell
$conf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
(Get-Content $conf) -replace '<address>192\.168\.216\.128</address>', '<address>10.10.30.10</address>' | Set-Content $conf
Restart-Service WazuhSvc
Select-String -Path 'C:\Program Files (x86)\ossec-agent\ossec.log' -Pattern 'Connected to the server' | Select-Object -Last 1
```
Trên dashboard Wazuh, agent phải trở lại **Active**.

Snapshot cả hai: `... – soclab phase1 done`.

---

## ✅ Kiểm chứng Phase 1
| Kiểm tra | Lệnh / cách | Kết quả mong đợi | Kết quả 2026-12-07 |
|---|---|---|---|
| WS01 ra Internet | `Test-NetConnection 1.1.1.1 -Port 443` | `TcpTestSucceeded : True` | ✅ |
| WS01 phân giải domain | `nslookup soclab.internal` | trả về `10.10.10.10` | ✅ |
| Đăng nhập domain | Login `SOCLAB\<user>` trên WS01 | thành công | ✅ `SOCLAB\khanh.ngo` ([ảnh](img/phase1-ws01-domain-user.png)) |
| WS01 đúng OU | `([adsisearcher]'(cn=WS01)').FindOne().Path` | `OU=Workstations,OU=Corp` | ✅ ([ảnh](img/phase1-ws01-ou.png)) |
| User đã tạo | Trên DC01: `(Get-ADUser -Filter *).Count` | ≥ 50 | ✅ 54 user |
| Firewall chặn đúng | Từ WS01: `Test-NetConnection 10.10.40.254 -Port 443` | thất bại (CORP → ATTACK bị chặn) | ✅ 5/5 PASS ([ảnh](img/phase1-ws01-firewall-test.png)) |
| Host vào GUI | Trình duyệt Windows: `https://10.10.30.254` | trang login OPNsense | ✅ |
| Log firewall | OPNsense → Firewall → Log Files → Live View | thấy dòng block từ CORP → ATTACK | ⏭ xem lại ở Phase 3 (log firewall → Wazuh) |
| Wazuh ở IP mới | Trình duyệt Windows: `https://10.10.30.10` | dashboard mở được | ⏭ kiểm tra ở đầu Phase 2 (cài agent mới cho DC01/WS01) |

## 📦 Deliverable cho repo
- [x] Ảnh chụp WS01 (`docs/img/phase1-*.png`). Còn thiếu (tùy chọn): OPNsense interfaces + rules, ADUC cây OU
- [x] `configs/opnsense/config-phase1.xml` (đã làm sạch bằng `scripts/opnsense-sanitize.py`)
- [x] Lab journal: những lỗi đã gặp và cách sửa
- [x] Cập nhật bảng Roadmap trong README: Phase 1 ✅

## Khi gặp lỗi thường gặp
- **WS01 không join được domain** → 90% là DNS: WS01 phải dùng DNS `10.10.10.10`, không phải `1.1.1.1`.
- **Không vào được GUI OPNsense** → kiểm tra card 2 của FW01 đúng VMnet12 và host adapter VMnet12 có IP `10.10.30.1`.
- **Máy trong CORP không ra Internet** → thiếu rule Pass (Invert RFC1918) trên CORP, hoặc WAN đang bật *Block private networks*.
- **Bản Evaluation báo hết hạn** → revert snapshot hoặc `slmgr /rearm`.
