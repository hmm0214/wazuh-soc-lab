# Logging baseline — event ID nào nói lên điều gì

Bảng tra cứu cho analyst. Cột **Có trong lab** = đã bật và đã thấy về Wazuh (Phase 2). Cột **Wazuh rule** chỉ ghi các rule đã quan sát thực tế trong lab.

## Windows Security log (bật bằng GPO `SOC - Audit Policy`)

| Event ID | Ý nghĩa | Tấn công liên quan | ATT&CK | Ghi ở | Wazuh rule (đã thấy) |
|---|---|---|---|---|---|
| **4624** | Đăng nhập thành công. Xem `LogonType`: 2 tại chỗ, 3 qua mạng, 10 RDP | Dùng tài khoản đánh cắp, lateral movement (type 3/10 lạ) | T1078 | máy được đăng nhập | 60106 |
| **4625** | Đăng nhập thất bại. `Status/SubStatus` cho biết lý do (0xC000006A sai mật khẩu, 0xC0000064 user không tồn tại) | Brute force, password spraying | T1110 | máy được đăng nhập | 60122 (L5), **60204** nhiều lần (L10) |
| **4634 / 4647** | Đăng xuất | Tính thời lượng phiên | — | | 60137 |
| **4648** | Đăng nhập bằng credential tường minh (`runas`, `net use /user:`) | Lateral movement bằng mật khẩu lấy được | T1078 | máy nguồn | |
| **4672** | Phiên đăng nhập có quyền đặc biệt (admin) | Admin đăng nhập ở nơi lạ | T1078.002 | | |
| **4688** | Process được tạo, **có CommandLine** | Gần như mọi kỹ thuật thực thi | T1059 | mọi máy | 67027 (L3) |
| **4697** | Service được cài | Persistence, PsExec | T1543.003 | | |
| **4698 / 4702** | Scheduled task tạo / sửa | Persistence | T1053.005 | | |
| **4719** | Audit policy bị đổi | Attacker tắt log | T1562.002 | | |
| **4720 / 4726** | Tạo / xóa user | Tạo tài khoản backdoor | T1136.002 | DC | |
| **4722 / 4725** | Bật / tắt user | | T1098 | DC | |
| **4728 / 4732 / 4756** | Thêm thành viên vào nhóm global / local / universal | Leo quyền: thêm vào Domain Admins | T1098 | DC | |
| **4738** | User bị sửa (vd. bật "không cần Kerberos pre-auth") | Chuẩn bị AS-REP roasting | T1098 | DC | |
| **4740** | Tài khoản bị khóa | Hậu quả của brute force | T1110 | DC | |
| **4768** | Xin vé TGT (Kerberos AS) | AS-REP roasting (`PreAuthType=0`) | T1558.004 | DC | |
| **4769** | Xin vé dịch vụ TGS | **Kerberoasting**: nhiều 4769 `TicketEncryptionType=0x17` (RC4) | T1558.003 | DC | |
| **4771** | Kerberos pre-auth thất bại | Brute force/spraying qua Kerberos | T1110 | DC | |
| **4776** | DC kiểm tra credential NTLM | Spraying qua NTLM; thấy cả khi máy khác bị brute force | T1110 | DC | 60104 (L5) |
| **4662** | Truy cập object AD (cần SACL) | **DCSync**: quyền replication từ máy không phải DC | T1003.006 | DC | |
| **5136** | Object AD bị sửa | Đổi GPO, ACL, thuộc tính user | T1484 | DC | |
| **5140 / 5145** | Truy cập share mạng (`C$`, `ADMIN$`, `IPC$`) | Lateral movement, PsExec | T1021.002 | máy đích | |
| **1102** | Security log bị xóa | Xóa dấu vết | T1070.001 | | |

## Sysmon (`Microsoft-Windows-Sysmon/Operational`)

| EID | Ý nghĩa | Vì sao quan trọng | ATT&CK |
|---|---|---|---|
| **1** | Process create, kèm hash, process cha, command line | Cây process: `winword.exe → powershell.exe` là dấu hiệu phishing | T1059 |
| **3** | Kết nối mạng | Process lạ gọi ra Internet (C2), kết nối 445/5985 nội bộ (lateral) | T1071 |
| **7** | DLL được nạp | DLL side-loading | T1574.002 |
| **8** | CreateRemoteThread | Process injection | T1055 |
| **10** | Process access | **Đọc bộ nhớ LSASS** (Mimikatz) | T1003.001 |
| **11** | File create | Thả công cụ/mã độc. Ví dụ FP đã gặp: `__PSScriptPolicyTest_*.ps1` → rule 92213 | T1105 |
| **12/13/14** | Registry tạo/sửa/đổi tên | Run key persistence | T1547.001 |
| **15** | Alternate Data Stream | Giấu payload, Mark-of-the-Web | T1564.004 |
| **22** | DNS query (tên miền + process hỏi) | C2, DGA, tunneling | T1071.004 |
| **25** | Process tampering | Process hollowing | T1055.012 |

Rule Wazuh đã thấy: 92021 (PowerShell xóa file), 92213 (file thực thi thả vào thư mục hay bị mã độc dùng), 92217 (file thực thi thả vào thư mục gốc Windows).

## PowerShell

| Log / EID | Ý nghĩa | Ghi chú |
|---|---|---|
| PowerShell/Operational **4104** | Script block, **nội dung đã giải mã** | Bắt được cả `-EncodedCommand`, `IEX (New-Object Net.WebClient)...`. Wazuh rule 91816 (truy vấn biến môi trường) đã thấy |
| PowerShell/Operational **4103** | Module logging: từng lệnh + tham số | Nhiều dữ liệu, có ích khi điều tra |
| Windows PowerShell **400** | Engine khởi động, có `HostVersion` | `HostVersion=2.0` = **downgrade attack** để né 4104 |

## Khác

| Nguồn | EID | Ý nghĩa |
|---|---|---|
| Defender/Operational | 1116 / 1117 | Phát hiện / đã xử lý mã độc |
| Defender/Operational | 5001 | **Real-time protection bị tắt** |
| TaskScheduler/Operational | 106 / 140 / 141 / 200 | Task đăng ký / sửa / xóa / chạy |
| System | 7045 | Service mới được cài (PsExec để lại `PSEXESVC`) |

## Linux / web (WEB01)

| Nguồn | Sự kiện | Wazuh rule (đã thấy) | Tấn công liên quan |
|---|---|---|---|
| nginx access.log | Request chứa SQL (`UNION SELECT`, `' OR '1'='1`) | 31103 (L7), 31164 (L6) | SQL injection, T1190 |
| nginx access.log | Request tấn công nhưng server trả **200** | 31106 (L6) | Tấn công web *có thể đã thành công* |
| nginx access.log | Lỗi 400 / nhiều lỗi 4xx từ một IP | 31101 (L5) | Quét, fuzzing, T1595 |
| auth.log | `useradd` / `groupadd` | 5902, 5901 (L8) | Tạo tài khoản backdoor, T1136.001 |
| auth.log | SSH đăng nhập sai nhiều lần | (sẽ thấy ở Phase 4) | Brute force SSH, T1110 |
| audit.log (auditd) | `execve`, đọc file nhạy cảm, sửa `/etc/` | cần rule riêng (Phase 5) | Thực thi, đánh cắp credential |
| Docker | container start/stop/exec | docker-listener | Container escape, chạy công cụ trong container |

## Network (FW01 → Wazuh, Phase 3)

| Nguồn | Sự kiện | Wazuh rule | Ghi chú |
|---|---|---|---|
| Suricata (EVE JSON qua syslog) | Alert ET, severity 1 / 2 / 3 | **100300 L10** / **100301 L7** / 100302 L4 (gốc 86601 L3) | Đã thấy: `ET SCAN Sqlmap`, `ET SCAN Nikto ... in Progress` (≥ 5 request/60 s), `ET WEB_SERVER /etc/passwd Detected in URI` |
| OPNsense filterlog | `pass` | 87700 L0 (không lưu) | |
| OPNsense filterlog | `block` một lần | 87701 (`no_log`) | Chỉ ghi `/var/ossec/logs/firewall/firewall.log` |
| OPNsense filterlog | ≥ 18 block / 45 s cùng nguồn | 87702 L10 | Quét cổng |
| OPNsense filterlog | block **DMZ → CORP** / **DMZ → SOC** | **100310 L8** / **100311 L8** | Rule theo kiến trúc mạng: DMZ không bao giờ cần vào trong |

## Cách dùng bảng này
1. Gặp alert → tra EID ở đây để biết *nó nghĩa là gì* và *nên hỏi gì tiếp*.
2. Phase 4 (tấn công): mỗi kỹ thuật → đoán trước EID nào sẽ xuất hiện → kiểm tra trên Wazuh.
3. Phase 5: EID có trong log nhưng **không có alert** = chỗ cần viết rule.
