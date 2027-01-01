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

### 2026-12-07 — Phase 2: SIEM + telemetry
- **Đã làm:** kênh WinRM từ laptop vào CORP (route + GPO), GPO audit 21 subcategory + 4688 command line + PowerShell 4103/4104, Sysmon 15.22 (sysmon-modular), Wazuh agent cho DC01/WS01 với group + mật khẩu đăng ký, giữ log 14 ngày. Kiểm chứng: brute force → rule 60204 (L10).
- **Lỗi gặp & cách xử lý:**
  - VM Wazuh đang **suspend** → đổi RAM xong không resume được ("memory size mismatch"). Phải resume ở RAM cũ, shutdown sạch rồi mới đổi.
  - **Double-hop**: WinRM laptop → DC01 → WS01 bị *Access denied* (NTLM không chuyển tiếp danh tính). Truyền credential tường minh ở bước thứ hai.
  - DC01 nhận mạng **Public** vì khởi động trước khi FW01/AD sẵn sàng → `AlwaysExpectDomainController=1` + restart card mạng.
  - GPO lần đầu **không được link** vì lỗi ưu tiên toán tử: `-not $a -contains $b` ≠ `$b -notin $a`. Trong PowerShell, `,` cũng được tính trước `+` khi truyền tham số cho constructor.
  - Sysmon in banner ra stderr → PowerShell (`ErrorAction Stop` + `2>&1`) coi là lỗi → cài dở. Gọi qua `cmd /c` và xét `$LASTEXITCODE`.
  - GPO mới tạo: dịch vụ WinRM để *delayed start* nên ~2 phút sau boot mới mở cổng. Kiểm tra quá sớm sẽ tưởng GPO hỏng.
  - **False positive mức 15** (rule 92213) do PowerShell tự tạo `__PSScriptPolicyTest_*.ps1`. Điều tra bằng JSON đầy đủ của alert → kết luận benign.
  - `-EncodedCommand` không có alert riêng → **detection gap** cho Phase 5.
  - Đĩa SIEM01: cơ sở dữ liệu CVE (`/var/ossec/queue/vd`) ~9 GB trên đĩa 25 GB, chứ không phải index alert (chỉ vài MB). Luôn đo trước khi đoán.
- **WEB01 (DMZ):**
  - Ubuntu autoinstall vẫn hỏi *"Continue with autoinstall?"* nếu không thêm `autoinstall` vào kernel command line. Gõ `yes` một lần là xong.
  - Lúc đang cài, cổng SSH 22 đã mở (SSH của môi trường cài đặt) nên tưởng xong rồi. Phải chờ tới khi **đăng nhập được bằng tài khoản thật**.
  - Juice Shop trả 200 cho mọi đường dẫn (single-page app) → rule "nhiều lỗi 404/400" của Wazuh không bắt được scanner. Detection phụ thuộc vào hành vi của chính ứng dụng.
  - Sau reboot, giờ lệch +7h khoảng 1 phút (VMware RTC = giờ địa phương, Linux coi là UTC) cho tới khi NTP sửa. Lần thứ hai gặp lỗi kiểu này (FW01 cũng vậy) → giờ hệ thống phải là thứ kiểm tra đầu tiên.

### 2026-12-08 — Phase 3: Suricata + log firewall về Wazuh
- **Đã làm:** Suricata 8.0.6 (IDS) trên FW01 cho CORP/DMZ/ATTACK với 13 ruleset ET Open; alert EVE JSON và log firewall (`filterlog`) gửi về Wazuh bằng syslog TCP 514; decoder + rule riêng. Kiểm chứng: sqlmap, Nikto, path traversal, WEB01 dò CORP/SOC.
- **Lỗi gặp & cách xử lý:**
  - Suricata chạy, rule đã nạp, nhưng **không có alert nào**: HOME_NET để `10.0.0.0/8` nên laptop cũng là "người nhà", rule `$EXTERNAL_NET -> $HOME_NET` không khớp. IDS sai cấu hình thì **im lặng chứ không báo lỗi**.
  - `testmynids.org` (trang test IDS kinh điển) giờ là tên miền rao bán. Phép thử phụ thuộc vào trang bên ngoài có thể hỏng bất cứ lúc nào.
  - Nikto 1 request không có alert, 8 request thì có: rule có **threshold** (≥ 5 trong 60 s).
  - Wazuh nhận syslog (tcpdump thấy) nhưng *No decoder matched*: decoder `json` gốc chỉ khớp log bắt đầu bằng `{`, còn log qua syslog có header phía trước. Viết decoder theo `program_name`.
  - Mọi alert Suricata đều level 3 (rule gốc 86601) → chấm lại theo severity của ET.
  - Log chặn của firewall có về nhưng không thành alert: rule 87701 có `no_log`. Đọc rule gốc trước khi kết luận "hỏng".
  - Restart Wazuh manager → FW01 mất kết nối syslog khoảng 60 s; syslog-ng đệm lại và gửi bù. Kiểm tra ngay sau restart sẽ tưởng mất log.
  - `labssh.py` gửi mật khẩu sudo vào stdin, nhưng SIEM01 là **NOPASSWD** nên sudo không đọc → `bash -s` đọc mật khẩu như một lệnh và **in nó ra lỗi**. Sửa: hỏi `sudo -n true` trước, chỉ gửi mật khẩu khi cần. Rút kinh nghiệm: không bao giờ đưa secret qua stdin mà không chắc ai sẽ đọc nó.
  - File `__pycache__/*.pyc` đã lỡ được commit từ trước → thêm vào `.gitignore`.

### 2026-12-08 — Phase 4: chuỗi tấn công AD + agent Wazuh làm rơi log
- **Đã làm:** dựng KALI01 (Kali 2026.3 VMware image, ISO KALISETUP + một lệnh qua VNC). Chạy 9 kỹ thuật từ Kali vào DC01: recon, kiểm tra user qua Kerberos, AS-REP roasting, password spraying, liệt kê AD + BloodHound, Kerberoasting, đoán mật khẩu Domain Admin, DCSync (assumed breach), thực thi từ xa + backdoor. Kết quả: [reports/attack-matrix.md](../reports/attack-matrix.md).
- **Lỗi gặp & cách xử lý:**
  - **Agent DC01 làm rơi ~95.000 sự kiện**, gồm cả Defender 1116/1117 (Defender đã chặn backdoor nhưng SIEM không biết). Đo được: agent Windows chỉ gửi **~50–65 sự kiện/giây** dù `events_per_second` = 500 hay 1000, CPU agent ~2%, manager rảnh (queue 0%). Nghi do agent ngủ `1000/EPS` ms giữa mỗi sự kiện mà Windows ngủ tối thiểu ~15,6 ms. `events_per_second=0` không hợp lệ (lỗi 1235, agent từ chối **cả** shared config). Giải pháp: `client_buffer disabled=yes` → **~280 sự kiện/giây, không rơi**. Rút kinh nghiệm: **đo throughput thật của pipeline log**, đừng tin con số trong file cấu hình; alert 203/204 là sự cố, không phải cảnh báo vặt.
  - Kẻ tấn công **cố tình gây nhiễu** (brute force, polling C$) có thể làm SIEM mù đúng lúc làm đòn thật.
  - `hashcat` không chạy trong VM không có OpenCL → dùng John (CPU). Kerberoast `svc_sql` crack trong 31 s với rockyou + best64; AS-REP `svc_backup` không crack được.
  - `bash -s` (script qua stdin) + công cụ đọc stdin (john, hashcat, netexec) = phần còn lại của script bị "ăn" → luôn `</dev/null`.
  - `impacket-wmiexec` treo vô hạn (firewall DC01 không mở cổng WMI động cho ATTACK) và **tiếp tục chạy ngầm** gây nhiễu log. `pkill -f wmiexec.py` tự diệt luôn shell chạy nó → dùng mẫu `[w]miexec`. Luôn bọc công cụ tấn công trong `timeout`.
  - Git Bash đổi `/home/kali/...` thành đường dẫn Windows khi truyền làm tham số → `MSYS_NO_PATHCONV=1`.
  - Python ghi `'\1'` trong heredoc ra ký tự điều khiển `\x01` → kiểm tra bằng `cat -A`.

### 2026-12-12 — Phase 5–6: tài khoản mồi, kiểm chứng rule trên sự kiện thật, backfill SOAR
- **Đã làm:** tạo tài khoản mồi `svc_sqlreport` trên DC01 (SPN giả, không cần preauth, SACL đọc → 4662) và rule 100507–100509 (TGT/AS-REP, service ticket, đọc LDAP object mồi). Bộ test rule 25/25. Chạy lại kịch bản 04/05 từ KALI01: cả ba rule mồi đều bắn. 100504/100505/100506 bắn trên sự kiện thật. Thêm Sigma + SPL cho ba rule mồi. Workflow SOAR: chặn trùng case khi chạy song song, enrichment lỗi không làm mất case, bỏ qua event test, tuỳ chọn gửi chat cho case High. `scripts/soar-backfill.py` đẩy lại alert phát sinh khi SOAR01 tắt: 53 alert → 10 case (#24–#33). Sơ đồ kiến trúc thêm SOAR01.
- **Lỗi gặp & cách xử lý:**
  - **100506 không bao giờ bắn trên sự kiện thật:** rule gốc theo SID nhóm (60154, 60159, …) khớp 4728 trước, vì sự kiện thật có `TargetSid`. Test injection thiếu trường này nên vẫn PASS. Sửa: 100506 làm con của các rule đó, test thêm `TargetSid`.
  - **Liệt kê user qua Kerberos không để lại event** trên DC (KDC_ERR_C_PRINCIPAL_UNKNOWN không sinh 4768/4771). Cần rule mạng (Suricata KRB-ERROR code 6); chưa làm.
  - **Đồng hồ DC01 nhảy qua lại sau khi suspend lâu:** VMware Tools đặt giờ host, w32time kéo về giờ cũ (Secure Time Seeding), lệch vượt `MaxPosPhaseCorrection` nên NTP từ chối sửa. WinRM trả 400 trong lúc nhảy. Sửa: tắt `UtilizeSslTimeData`, nới phase correction, peer NTP thủ công, resync (CHG-20261212-02).
  - **SOAR01 sau resume:** docker-proxy nhận kết nối rồi reset → restart Docker, gỡ service `shuffle-workers`, restart orborus.
  - **Case trùng:** Shuffle chạy nhiều execution song song, kiểm tra trùng trước khi tạo không đủ (7 case cho một 100509). Sửa: kiểm tra lại sau khi tạo, case có id nhỏ nhất thắng.
  - **Mất case khi VirusTotal lỗi DNS:** exception trong enrichment làm hỏng cả execution → bọc try/except, ghi "unavailable".
  - RAM không đủ cho WS01 cạnh FW01 + SIEM01 + DC01 + KALI01 → test 100505 chạy trên DC01. SOAR01 chạy riêng sau khi suspend DC01/FW01/KALI01.

### 2026-12-12 — Phase 5: rule mạng cho dò user qua Kerberos
- **Đã làm:** bật SSH trên FW01 (chỉ nghe ở SOC) bằng `scripts/opnsense-ssh.py`; rule Suricata riêng sid 1000510 (5 lần KRB-ERROR 6 tới một client trong 60 s) đẩy bằng `scripts/opnsense-local-rules.py`; rule Wazuh 100510 L12. Kịch bản 10 từ KALI01 (12 tên, 4 tồn tại) → Suricata + 100510 cùng giây. Mọi dòng matrix Phase 4 giờ đều có alert (CHG-20261212-03).
- **Lỗi gặp & cách xử lý:**
  - Trang Administration của OPNsense là form cũ: lưu là ghi lại **mọi** trường. Script đọc giá trị hiện tại của cả trang, chỉ đổi phần SSH, rồi so config trước/sau.
  - Bộ tải rule của OPNsense chỉ nhận URL http/https → đặt file `.rules` thẳng vào thư mục rule; `installRules.py` nạp mọi `*.rules`, bộ cập nhật chỉ xoá bộ rule có trong cấu hình.
  - Shell root của OPNsense là csh: `2>/dev/null` lỗi.
  - Rule con của 100301 phải đặt trong `soclab-suricata.xml`: Wazuh nạp file rule theo thứ tự tên.

### 2026-12-12 — Phase 6: watchdog cho SOAR01
- **Đã làm:** timer systemd `soar-watchdog` mỗi phút kiểm Shuffle/IRIS; hỏng 2 lần liền thì restart Docker, gỡ `shuffle-workers`, restart orborus (tối đa 1 lần/10 phút). Thử suspend/resume: tự chạy lại sau 2,5 phút (CHG-20261212-05).
- **Lỗi gặp & cách xử lý:** lỗi mạng Docker sau resume lặp lại 3/3 lần → sửa tay lần thứ ba thì nên tự động hoá. Không dùng script resume của VMware Tools vì nó không chạy khi suspend cứng.

### 2026-12-12 — Việc nhỏ còn lại: SSH khoá, rà soát báo nhầm, Atomic Red Team
- **Đã làm:** SSH FW01 chỉ bằng khoá. Rà soát 7 ngày alert (`wazuh-fp-review.py`): 5 nguồn nhiễu → tuning hẹp, mỗi tuning có ca test âm; WinRM: chuyển câu hỏi "ai kết nối" sang mạng (Suricata 1000511 → 100511). Atomic Red Team 6 kỹ thuật trên WS01: 5 có alert, scheduled task là điểm mù → 100524. Test 34/34 (CHG-20261212-06).
- **Lỗi gặp & cách xử lý:**
  - 4624 của WinRM qua NTLM có `IpAddress = -`, Sysmon 7 không có IP → không thể phân biệt admin và kẻ tấn công trên host; dùng rule mạng.
  - WinRM từ ATTACK bị firewall Windows của DC01 chặn (GPO chỉ mở cho SOC) → rule Suricata bắt SYN thay vì phiên đã thiết lập.
  - Execution policy của WS01 chặn module → `Set-ExecutionPolicy -Scope Process Bypass` chỉ cho phiên chạy.
  - Bản master của Atomic Red Team không còn `T1070.001.yaml` (404) → bỏ qua.
  - Defender chặn 3 bài theo dòng lệnh ("Access is denied" khi khởi tạo tiến trình) nhưng cả 3 vẫn lên SIEM.

### 2026-12-13 — Phase 5: rule dự phòng cho credential dumping, tấn công web
- **Đã làm:** 100525 (tên mối đe doạ, mức, hành động của Defender trong mô tả), 100526–100528 (comsvcs MiniDump, rundll32 mshtml, Sysmon 10 đọc lsass), test 44/44 (CHG-20261213-01). SOAR tự gửi bù alert phát sinh khi SOAR01 tắt, qua SSH forced-command tới SIEM01 (CHG-20261213-02). Tấn công Juice Shop từ KALI01: UNION SQLi lấy 24 credential → 100541 L12 (CHG-20261213-03).
- **Lỗi gặp & cách xử lý:**
  - Defender (Tamper Protection bật) chặn cả hai kỹ thuật dump trước khi có event Sysmon → 100526–100528 là tầng dự phòng khi Defender bị tắt hoặc can thiệp.
  - SQLi login-bypass không để lại dấu vết khác request bình thường trong log nginx → ghi là điểm mù.

### 2026-12-14 — OPS: health check, cảnh báo mất log, backup
- **Đã làm:** `soc-healthcheck.py` 12 nhóm kiểm (CHG-20261214-01); rule 100550–100552 cảnh báo agent im lặng ngoài bảo trì, danh sách bảo trì sinh từ `ops/assets.yaml` (CHG-20261214-02); `soc-backup.py` + khôi phục SIEM01 vào vùng tạm (CHG-20261214-03); tác vụ định kỳ: health check 15 phút, backup hằng ngày (CHG-20261214-04).
- **Lỗi gặp & cách xử lý:**
  - Indexer một node nhưng index hệ thống có replica → cluster yellow; đặt replica 0 (2 index hệ thống chỉ đổi được bằng chứng chỉ admin).
  - Lượt health check định kỳ đầu tiên bắt FW01 lệch -5,2 giờ → khởi động lại ntpd.
  - Diễn tập: Sysmon im lặng phát hiện sau 16m44s; agent DC01 mất kết nối → 100550 sau 17m30s → case High.

### 2026-12-15 — OPS: Uptime Kuma, game day đầu tiên
- **Đã làm:** Uptime Kuma 11 monitor sinh từ `assets.yaml` (CHG-20261215-01). Game day GD-20261215-01 (agent WEB01 dừng ngoài bảo trì): MTTD 2m54s, MTTR 7m03s (OPS-INC-20261215-01), hành động phòng ngừa ở CHG-20261215-02.
- **Lỗi gặp & cách xử lý:** đăng nhập SSH trong lúc agent dừng không lên SIEM → journald WEB01 đọc tiếp từ vị trí cũ khi agent chạy lại, 5/5 được gửi bù.

### 2026-12-15 — Phase 8: hunting và DFIR
- **Đã làm:** hunt H1–H3 trên dữ liệu Wazuh và Velociraptor (server SOAR01, client DC01/WS01/WEB01, CHG-20261215-03); memory forensics WS01 bằng Volatility 3; hunt H4 trên Splunk BOTSv3 (CHG-20261215-05); rule đề xuất từ các hunt (CHG-20261215-04, CHG-20261215-07); tinh chỉnh 61618 lúc boot (CHG-20261215-06).
- **Lỗi gặp & cách xử lý:**
  - Client Velociraptor kẹt sau resume vì FW01 đã hết state kết nối → khởi động lại client, thêm hook sau resume.
  - `windows.netscan` rỗng trên Windows 11 build 26100 → dùng `netstat` của Volatility.
  - Dòng lệnh dài hơn ~1.000 ký tự → Wazuh không thay biến trong mô tả rule; bỏ `commandLine` khỏi mô tả 100529/100531.

### 2026-12-15 — Phase 9: capstone chiếm miền
- **Đã làm:** chuỗi tấn công AD 01→09 từ KALI01 tới DCSync; cửa hậu bị Defender chặn, lateral sang WS01 bị firewall chặn, mọi bước có alert. Containment (chặn 10.10.40.10 tại FW01) áp dụng rồi gỡ. Báo cáo `reports/incidents/IR-20261215-01.md` và playbook `soar/playbooks/ad-domain-compromise.md` (CHG-20261215-08).
- **Lỗi gặp & cách xử lý:** case DCSync không được tạo: 6 alert tới song song, mỗi lần chạy thấy case khác cũ hơn nên tự xoá case của mình → không còn case nào. Sửa: sau khi xoá, kiểm lại; nếu không còn case thì tạo lại. Phát lại 6 alert → đúng 1 case.

### 2026-12-15 — Phase 7: CloudTrail trên tài khoản AWS thật
- **Đã làm:** `setup-aws-lab.py` dựng trail + bucket + user đọc log + wodle `aws-s3`, chạy bài diễn tập (access key mới, AdministratorAccess, bucket công khai, tắt trail), rồi teardown; access key của lab đã xoá (CHG-20261215-09).
- **Lỗi gặp & cách xử lý:**
  - Tài khoản Free Plan bị SCP chỉ cho tạo tài nguyên ở ap-southeast-2 và chặn GuardDuty → đổi vùng, GuardDuty thành tuỳ chọn.
  - Sự kiện IAM (global) nằm dưới prefix `us-east-1` của bucket, wodle chỉ quét vùng lab → thêm `us-east-1`.
  - 100572 bắn trong analysisd nhưng không lên dashboard: indexer từ chối alert vì `data.aws.responseElements` map `keyword` còn CloudTrail gửi object (`mapper_parsing_exception` trong log Filebeat) → index template map các trường này thành `flat_object`.

### 2026-12-16 — Phase 5: tinh chỉnh 87702, xác nhận 100537
- **Đã làm:** đọc `previous_output` của 14 alert 87702 trong 30 ngày: 4 lần từ WEB01 đều là 12 SYN tới `172.17.0.2:3000` (container của chính WEB01) → rule 100313 L3, bộ test `tests/wazuh/firewall.json`, 93/93 (CHG-20261216-01). Khởi động lại WS01: 7 alert 100537 L3, 0 alert 61618, không case mới → CHG-20261215-06 Verified.
- **Lỗi gặp & cách xử lý:** 87701 là `no_log` nên gói bị chặn lẻ không có trong index alert; danh sách gói được đếm lấy từ trường `previous_output` của chính alert 87702. Case đối chứng tạm: 20 gói chặn tới một địa chỉ khác vẫn ra 87702, nên case "không có 87702" thật sự kiểm được tinh chỉnh chứ không đúng vì rule tần suất không chạy.

### 2026-12-26 — Phase 6: gửi bù alert khi SOAR gián đoạn lâu
- **Đã làm:** script gửi bù chia lô, đọc file alert lưu theo ngày, gửi lại alert lỗi một lần, cùng mức L10 với integration (CHG-20261226-02). Báo cáo IR-20261215-01 đổi trạng thái thành Contained vì eradication không chạy trên domain lab.
- **Lỗi gặp & cách xử lý:** tối 2026-12-15 cửa sổ có 605 alert, vượt trần 200, nên bị từ chối mỗi phút và log không ghi lý do. File alert lưu theo ngày có thể chứa vài ngày nếu máy suspend qua nửa đêm, nên chọn file theo thời điểm sửa cuối thay vì theo tên.

### 2027-01-02 — Vận hành: watchdog SOAR, đĩa SOAR01, báo cáo tháng
- **Đã làm:** watchdog kiểm cả API Shuffle và tự khởi động lại backend; tự dọn container swarm cũ; báo cáo tháng đếm từ file alert lưu theo ngày; mô tả rule 100506 kèm SID; cập nhật ruleset ET Open (CHG-20270102-01).
- **Lỗi gặp & cách xử lý:**
  - Đĩa SOAR01 lên 85 %: 76 container ở trạng thái Dead giữ image cũ, `docker rm` trả lời "No such container" dù `docker ps -a` vẫn liệt kê → xoá hồ sơ của chúng trong `/var/lib/docker/containers` lúc dockerd dừng, rồi xoá image không dùng.
  - Báo cáo tháng lấy số alert từ indexer, nơi chỉ giữ 14 ngày: chạy vào đầu tháng sau thì thiếu hơn nửa tháng → đọc file lưu theo ngày trên SIEM01.
  - Uptime 30 ngày của Uptime Kuma tính cả khoảng VM suspend vào lần kiểm đầu sau resume (FW01 còn 62 %) → báo cáo dùng tỉ lệ lần kiểm đạt trong tháng.
