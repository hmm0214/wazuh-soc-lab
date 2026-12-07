# Phase 2 — SIEM + Endpoint telemetry

**Mục tiêu:** mọi máy gửi log về Wazuh; log Windows đủ chi tiết để phát hiện tấn công.
**Tham chiếu:** [logging-baseline.md](logging-baseline.md) (event ID nào nói lên điều gì)

## 📍 Trạng thái (2026-12-07) — ✅ Phase 2 xong
| Hạng mục | Trạng thái | Cách đã làm |
|---|---|---|
| 0 — Kênh quản trị laptop → CORP (WinRM) | ✅ | route `10.10.0.0/16 → 10.10.30.254`, GPO `SOC - Remote Management`, [`scripts/labps.py`](../scripts/labps.py) |
| 1 — SIEM01 chạy ổn với 6 GB | ✅ | heap indexer 2,5 GB; [`scripts/wazuh-ssh.py`](../scripts/wazuh-ssh.py) |
| 2 — GPO `SOC - Audit Policy` | ✅ DC01 + WS01 | [`configs/gpo/soc-audit-policy.ps1`](../configs/gpo/soc-audit-policy.ps1) |
| 3 — Sysmon 15.22 + sysmon-modular | ✅ DC01 + WS01 | [`scripts/install-sysmon.ps1`](../scripts/install-sysmon.ps1), [`configs/sysmon/`](../configs/sysmon/) |
| 4 — Wazuh agent + group + mật khẩu đăng ký | ✅ DC01 (001), WS01 (002) Active | [`scripts/deploy-wazuh-agent.py`](../scripts/deploy-wazuh-agent.py), [`configs/wazuh/shared/`](../configs/wazuh/shared/) |
| 5 — Giữ log 14 ngày (ISM) | ✅ | [`configs/wazuh/ism-retention.json`](../configs/wazuh/ism-retention.json), [`scripts/wazuh-ism.py`](../scripts/wazuh-ism.py) |
| 6 — Kiểm chứng | ✅ brute force L10, 4688 + command line, Sysmon, 4104 | xem cuối trang |
| 7 — WEB01 (Ubuntu 24.04, DMZ) + Juice Shop + auditd + agent | ✅ WEB01 (003) Active | [`scripts/build-web01-seed.py`](../scripts/build-web01-seed.py), [`scripts/setup-web01.py`](../scripts/setup-web01.py), [`configs/web01/`](../configs/web01/) |

---

## Bức tranh tổng thể

```
 DC01 / WS01                                   SIEM01 (Wazuh 10.10.30.10)
 ┌──────────────────────────────┐              ┌──────────────────────────────┐
 │ Security log  ← GPO audit    │   agent      │ manager: decode + rule match │
 │ Sysmon log    ← Sysmon       │ ──1514/tcp─▶ │ indexer: lưu alert (14 ngày) │
 │ PowerShell log← GPO 4103/4104│  (qua FW01)  │ dashboard: https://10.10.30.10│
 └──────────────────────────────┘              └──────────────────────────────┘
```

Ba tầng dữ liệu, mỗi tầng trả lời một câu hỏi:
1. **Security log (Advanced Audit Policy)**: *ai* đăng nhập, *tài khoản/nhóm nào* bị đổi, *vé Kerberos* nào được xin.
2. **Sysmon**: *process nào* chạy, cha nó là ai, *kết nối mạng* đi đâu, *file/registry* nào bị tạo, *DNS* hỏi tên gì.
3. **PowerShell logging**: *nội dung thật* của script, kể cả khi attacker mã hóa (`-EncodedCommand`). Event 4104 ghi lại script sau khi đã giải mã.

Thiếu tầng nào thì có loại tấn công "vô hình" với SOC. Ví dụ: không có 4769 thì không bắt được Kerberoasting, không có Sysmon 10 thì không bắt được Mimikatz đọc bộ nhớ LSASS.

---

## Bước 0 — Kênh quản trị từ laptop (SOC) vào CORP

Quản trị và điều tra đi qua một **jump host** trong vùng SOC, không thao tác trực tiếp trên từng máy:
- Laptop có IP `10.10.30.1` trên VMnet12 (vùng SOC). Thêm route để đi tới các vùng khác qua firewall:
  `route -p add 10.10.0.0 mask 255.255.0.0 10.10.30.254` (cần quyền admin). Firewall vẫn quyết định cho hay chặn: SOC → ATTACK vẫn bị chặn.
- **WinRM** (PowerShell Remoting, TCP 5985):
  - DC01 bật tay: `Enable-PSRemoting -Force`, luật firewall chỉ cho `LocalSubnet` + `10.10.30.0/24`.
  - Mọi máy trong OU Corp: GPO **`SOC - Remote Management`** ([script](../configs/gpo/soc-remote-management.ps1)). Script bật dịch vụ WinRM, cho WinRM lắng nghe, và thêm luật firewall chỉ cho vùng SOC.
- Dùng: `python scripts/labps.py ws01 "Get-Process | select -First 5"` hoặc `-f file.ps1`.

> **Double-hop:** từ laptop vào DC01 rồi từ DC01 truy cập tiếp WS01 sẽ bị *Access denied*, vì NTLM không chuyển tiếp danh tính sang máy thứ ba. `labps.py` tạo sẵn biến `$LabCred` để script tự xác thực lại ở bước thứ hai.

> **DC01 nhận mạng "Public"**: DC khởi động trước khi tìm thấy chính nó nên Windows tưởng là mạng lạ. Sửa: registry `NlaSvc\Parameters\AlwaysExpectDomainController=1`, DNS `10.10.10.10, 127.0.0.1`, rồi restart card mạng. Sai profile thì luật firewall áp sai → dịch vụ AD có thể bị chặn.

## Bước 1 — SIEM01

- RAM 8 → **6 GB** để chạy được cả bộ (FW01 3 + DC01 3 + WS01 4 + SIEM01 6). Heap indexer giảm theo: `/etc/wazuh-indexer/jvm.options` → `-Xms2560m -Xmx2560m` (quy tắc: tối đa một nửa RAM).
- ⚠️ VM đang **suspend** thì không đổi RAM được ("memory size mismatch"). Phải resume, shutdown sạch, rồi mới sửa `.vmx`.
- Đĩa 25 GB: riêng cơ sở dữ liệu lỗ hổng (`/var/ossec/queue/vd`) đã ~9 GB. Theo dõi bằng `python scripts/wazuh-ssh.py "df -h /"`.

## Bước 2 — GPO `SOC - Audit Policy`

[`configs/gpo/soc-audit-policy.ps1`](../configs/gpo/soc-audit-policy.ps1), chạy trên DC01: `python scripts/labps.py dc01 -f configs/gpo/soc-audit-policy.ps1`

| Thiết lập | Vì sao |
|---|---|
| 21 subcategory **Advanced Audit Policy** (bảng trong script) | Mặc định Windows *không* ghi 4688, 4769 chi tiết, 5136, 4698... |
| *Force audit policy subcategory settings* (`SCENoApplyLegacyAuditPolicy=1`) | Nếu không, chính sách audit "kiểu cũ" của Default Domain Controllers Policy sẽ ghi đè |
| *Include command line in process creation events* | 4688 có `CommandLine`: thấy được `powershell -enc ...`, `whoami /priv` |
| PowerShell **Script Block Logging** (4104) + **Module Logging** (4103) | Thấy nội dung script sau khi giải mã |
| Security log 512 MB | Log nhỏ thì sự kiện cũ bị ghi đè trước khi kịp điều tra |

GPO được link vào **cả OU `Corp` lẫn OU `Domain Controllers`**. DC01 không nằm trong Corp, nên nếu chỉ link Corp thì DC, máy quan trọng nhất, sẽ không được audit. Thứ tự link = 1 để thắng các GPO khác.

Kiểm tra trên từng máy:
```powershell
gpupdate /force
auditpol /get /category:*          # xem subcategory nào đang bật Success/Failure
```

> 🔧 Kỹ thuật: Advanced Audit Policy trong GPO là file `audit.csv` trong SYSVOL (`...\Machine\Microsoft\Windows NT\Audit\audit.csv`). Phải đăng ký client-side extension `{F3CCC681-...}` vào `gPCMachineExtensionNames` và tăng version GPO, client mới áp dụng. Script làm việc này tự động, và lấy GUID subcategory từ `auditpol /list /subcategory:* /v` để không gõ sai.

## Bước 3 — Sysmon

- Cấu hình: **sysmon-modular** của Olaf Hartong, profile *Balanced*, release `configs-a45dedb13a43`. Đã đối chiếu SHA256 với file `SHA256SUMS` của release. Repo không còn chứa file XML ở nhánh `master`, phải tải từ **Releases**.
- Cài/cập nhật (mỗi máy):
  ```
  python scripts/labps.py ws01 --put configs/sysmon/sysmonconfig.xml C:\soclab\sysmonconfig.xml
  python scripts/labps.py ws01 -f scripts/install-sysmon.ps1
  ```
  Script tải Sysmon từ Sysinternals, **kiểm tra chữ ký số Microsoft**, cài, rồi đặt log 256 MB. Chạy lại thì chỉ nạp lại config (`Sysmon64 -c`).
- Xem nhanh trên máy: Event Viewer → *Applications and Services Logs → Microsoft → Windows → Sysmon → Operational*.

> 🐛 Sysmon in dòng banner ra **stderr**. PowerShell với `$ErrorActionPreference='Stop'` + `2>&1` coi đó là lỗi và dừng script giữa chừng. Lần đầu DC01 đã chép xong file nhưng chưa tạo dịch vụ vì lỗi này. Sửa: gọi qua `cmd /c "... > log 2>&1"` rồi kiểm tra `$LASTEXITCODE`.

## Bước 4 — Wazuh agent

**Group** (cấu hình tập trung, manager đẩy xuống agent):
| Group | Thu thêm | File |
|---|---|---|
| `windows` | Sysmon, PowerShell/Operational, Windows PowerShell, Defender, TaskScheduler (106/140/141/200) | [`shared/windows/agent.conf`](../configs/wazuh/shared/windows/agent.conf) |
| `windows-dc` | Directory Service, DNS Server | [`shared/windows-dc/agent.conf`](../configs/wazuh/shared/windows-dc/agent.conf) |
| `windows-ws` | (để dành) | [`shared/windows-ws/agent.conf`](../configs/wazuh/shared/windows-ws/agent.conf) |

Agent đã tự đọc Application/System/Security từ `ossec.conf` mặc định.

**Mật khẩu đăng ký agent**: mặc định Wazuh cho *mọi máy* tự đăng ký agent. Attacker trong mạng có thể đăng ký agent giả rồi bơm log rác hoặc che giấu dấu vết. Đã bật `use_password` và lưu mật khẩu trong `.env` (`WAZUH_AGENT_REG_PASSWORD`).

```
python scripts/wazuh-push-groups.py          # tạo group, đẩy agent.conf, bật mật khẩu
python scripts/deploy-wazuh-agent.py dc01 ws01
```
Script cài agent tải đúng **4.14.8-1** (agent không được mới hơn manager), **kiểm tra chữ ký Wazuh** của MSI, và xóa log cài đặt vì log đó chứa mật khẩu.

Kiểm tra trên manager: `python scripts/wazuh-ssh.py "sudo /var/ossec/bin/agent_control -l"` → DC01, WS01 **Active**.

## Bước 6 — WEB01: web server trong DMZ

Mô phỏng máy chủ web công khai, thứ attacker thấy đầu tiên.

| Thành phần | Chi tiết |
|---|---|
| VM | `WEB01`: Ubuntu 24.04.5, 2 vCPU / 2 GB / 25 GB, VMnet11 (DMZ), `10.10.20.10`, DNS 1.1.1.1 (DMZ không được hỏi DC01, đúng nguyên tắc phân vùng) |
| Cài đặt | **Autoinstall** không cần thao tác: [`configs/web01/user-data`](../configs/web01/user-data) đóng thành seed ISO nhãn `CIDATA` bằng [`scripts/build-web01-seed.py`](../scripts/build-web01-seed.py). Ubuntu hỏi *"Continue with autoinstall? (yes/no)"* một lần (vì không sửa kernel command line) |
| Ứng dụng | **OWASP Juice Shop** (Docker, chỉ lắng nghe `127.0.0.1:3000`) sau **nginx** reverse proxy cổng 80 → có `access.log` cho Wazuh |
| Telemetry | **auditd** với ruleset Neo23x0 (207 rule), `auth.log`, nginx access/error log, docker-listener |
| Agent | Wazuh 4.14.8, group `linux` + `linux-dmz`, giữ phiên bản bằng `apt-mark hold` (agent không được mới hơn manager) |

```
python scripts/build-web01-seed.py C:/Users/Admin/Downloads/soclab-iso/soclab-web01-seed.iso   # trước khi cài
python scripts/setup-web01.py                                                                  # sau khi cài
python scripts/labssh.py web01 "sudo docker ps"                                               # quản trị
```
Juice Shop: mở `http://10.10.20.10` từ laptop.

> 🕒 **Giờ hệ thống**: VMware đưa giờ địa phương của laptop vào RTC, Linux hiểu là UTC → sau mỗi lần boot WEB01 lệch +7 giờ cho tới khi NTP sửa (~1 phút). Log trong khoảng đó có timestamp sai: điều tra sẽ đặt sự kiện sai chỗ trên timeline. Sửa triệt để: thêm `rtc.diffFromUTC = 0` vào `WEB01.vmx` (khi VM tắt).

## Bước 5 — Giữ log 14 ngày

Chính sách ISM `soclab-retention` xóa index `wazuh-alerts-*`, `wazuh-archives-*`, `wazuh-monitoring-*`, `wazuh-statistics-*` cũ hơn 14 ngày: `python scripts/wazuh-ism.py`.

## Tra cứu alert từ laptop

Cổng 9200 của indexer không mở ra ngoài (đúng như vậy). [`scripts/wazuh-alerts.py`](../scripts/wazuh-alerts.py) truy vấn qua SSH:
```
python scripts/wazuh-alerts.py --since 30m --agent WS01 --min-level 5
python scripts/wazuh-alerts.py --since 1h --rule 60204
python scripts/wazuh-alerts.py --since 1h --cmd "*EncodedCommand*"
python scripts/wazuh-alerts.py --since 1h --field data.win.eventdata.image=*notepad* --json
```
Hoặc dùng dashboard: `https://10.10.30.10` → *Threat Hunting* / *Discover*.

---

## ✅ Kiểm chứng (2026-12-07)

| Kiểm tra | Cách làm | Kết quả |
|---|---|---|
| Agent Active | `agent_control -l` | ✅ DC01 001, WS01 002 |
| Audit policy áp dụng | `auditpol /get /category:*` trên cả 2 máy | ✅ 21 subcategory, 4688 có command line, ScriptBlock=1 |
| **Brute force** | 10 lần `net use \\WS01\IPC$` sai mật khẩu, user không tồn tại | ✅ 10× rule **60122** (4625, L5) trên WS01 + rule **60204 "Multiple Windows Logon Failures" (L10)**; DC01 ghi **4776** (60104) cho cùng user → tương quan 2 máy |
| Process + command line | chạy `whoami /priv`, `notepad.exe` | ✅ 4688 (rule 67027) có đủ command line |
| PowerShell mã hóa | `powershell -EncodedCommand ...` | ⚠️ có 4688 + 4104 nhưng **không có alert riêng** → **lỗ hổng phát hiện**, làm ở Phase 5 |
| Sysmon | process/file event | ✅ EID 1, 11 về Wazuh (rule 92xxx) |
| **SQL injection** (từ laptop vào Juice Shop) | `?q=')) UNION SELECT id,email,password...--` | ✅ rule **31103 (L7)**; `' OR '1'='1` → **31164** |
| XSS / LFI | `?q=<script>alert(document.cookie)</script>`, `?page=../../../../etc/passwd` | ✅ rule **31106 "A web attack returned code 200 (success)" (L6)**: tấn công *có thể đã thành công*, ưu tiên điều tra |
| Path traversal mã hóa | `/ftp/..%2f..%2f..%2fetc%2fpasswd` | ⚠️ chỉ 31101 "400 error" (L5) → gap |
| Quét bằng scanner | 10 request `User-Agent: Nikto` | ⚠️ không alert (Juice Shop trả 200 cho mọi đường dẫn nên rule "nhiều lỗi 400" không bắt) → gap |
| Tạo user trên Linux | `useradd soclabtest` | ✅ rule **5902 "New user added" (L8)** + 5901 |
| Đọc `/etc/shadow` (auditd) | `cat /etc/shadow` | ⚠️ có trong audit.log nhưng không alert: key của rule Neo23x0 không có trong danh sách key Wazuh nhận diện → gap |

### Hai phát hiện "như thật" để mang vào Phase 5
1. **False positive mức 15**: rule **92213 "Executable file dropped in folder commonly used by malware"** bắn mỗi khi PowerShell khởi động. Nguyên nhân: PowerShell tự tạo file thử `%TEMP%\__PSScriptPolicyTest_*.ps1` để kiểm tra chính sách thực thi. Analyst đóng là *benign*; detection engineer viết rule loại trừ đúng tên file này (không loại trừ cả thư mục Temp!).
2. **Detection gap**: `-EncodedCommand` chỉ ra alert mức 3 chung chung. Cần rule riêng (ATT&CK **T1027 / T1059.001**).

3. **Gap trên WEB01**: traversal mã hóa, scanner User-Agent, auditd key (`/etc/shadow`, `susp_*`).

Bonus: Wazuh tự chấm **CIS Benchmark** cho WS01 (28%) và WEB01 (CIS Ubuntu 24.04). Đây là đầu vào cho bài "hardening" sau này.

## 📦 Deliverable
- [x] Script/config cho mọi bước (đường dẫn ở bảng trạng thái)
- [x] [logging-baseline.md](logging-baseline.md): bảng event ID quan trọng
- [x] WEB01 + Juice Shop + auditd + agent

## Khi gặp lỗi thường gặp
- **Agent "Never connected"/"Pending"**: chờ 1–2 phút; kiểm tra FW cho CORP → `10.10.30.10:1514/1515`; xem `C:\Program Files (x86)\ossec-agent\ossec.log`.
- **Đăng ký agent bị từ chối**: sai/thiếu `WAZUH_REGISTRATION_PASSWORD`.
- **`auditpol` không đổi sau gpupdate**: thiếu CSE audit trong `gPCMachineExtensionNames` hoặc version GPO chưa tăng (script đã xử lý).
- **Indexer chết, dashboard báo lỗi**: thường do hết RAM (heap quá lớn) hoặc hết đĩa (`df -h /`).
