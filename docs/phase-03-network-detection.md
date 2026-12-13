# Phase 3 — Network detection (Suricata IDS + log firewall)

**Mục tiêu:** phát hiện tấn công ở tầng mạng, không chỉ trên từng máy. Đưa cả alert IDS lẫn log chặn của firewall về Wazuh.
**Tham chiếu:** [logging-baseline.md](logging-baseline.md) (mục Network), [ip-plan.md](ip-plan.md) (luật firewall).

## 📍 Trạng thái (2026-12-08)
| Hạng mục | Trạng thái | Cách đã làm |
|---|---|---|
| 1 — Suricata trên FW01, chế độ IDS | ✅ CORP, DMZ, ATTACK; 13 ruleset ET Open | [`scripts/opnsense-ids.py`](../scripts/opnsense-ids.py) |
| 2 — Alert Suricata → Wazuh (syslog) | ✅ rule 100300–100302 (L10/L7/L4) | [`configs/wazuh/manager/`](../configs/wazuh/manager/), [`scripts/wazuh-manager-config.py`](../scripts/wazuh-manager-config.py) |
| 3 — Log firewall → Wazuh | ✅ rule 100310/100311 (DMZ → CORP/SOC bị chặn, L8) | như trên |
| 4 — Kiểm chứng không cần Kali | ✅ sqlmap, Nikto, path traversal, DMZ dò CORP | xem cuối trang |
| 5 — Kiểm chứng bằng Kali (nmap, hydra) | ✅ KALI01 (10.10.40.10) → WEB01 | xem "Kiểm chứng bằng Kali" |
| 6 — EICAR qua HTTP (Suricata + Defender) | ✅ Defender → Wazuh 62123 L12; Suricata **không** có chữ ký | [`configs/web01/eicar-test.sh`](../configs/web01/eicar-test.sh), xem "EICAR" |
| 7 — Zeek, Wireshark | Tùy chọn | |

---

## Bức tranh tổng thể

```
  laptop / Kali ──┐                         FW01 (OPNsense)
  (SOC / ATTACK)  │   traffic giữa các vùng   ┌───────────────────────────────┐
                  └─────────────────────────→ │ pf (firewall): pass / block   │──filterlog──┐
                                              │ Suricata (IDS, chỉ quan sát)  │──EVE JSON───┤ syslog TCP 514
                                              └───────────────────────────────┘             │
                                                                                            ▼
                                              SIEM01 Wazuh manager (chỉ nhận từ 10.10.30.254)
                                               decoder pf / json(suricata) → rule → alert → dashboard
```

**Vì sao cần cả mạng lẫn máy?**
- Agent trên máy thấy *bên trong* máy: tiến trình, file, đăng nhập. Nhưng không phải máy nào cũng cài được agent (máy in, camera, thiết bị IoT, máy của khách), và attacker có thể tắt agent.
- IDS thấy *trên đường truyền*: công cụ quét, payload tấn công, kết nối tới C2. Nhưng không thấy gì bên trong HTTPS đã mã hóa, và không thấy traffic không đi qua nó (ví dụ WS01 ↔ DC01 cùng vùng CORP).
- Hai nguồn bổ sung cho nhau. Bảng so sánh ở cuối trang.

**IDS và IPS:**
- **IDS** (Intrusion *Detection*) chỉ báo, không chặn. Lab dùng IDS (`mode pcap`): Suricata nhận *bản sao* gói tin.
- **IPS** (Intrusion *Prevention*) chặn luôn. Một rule sai có thể chặn nhầm traffic thật.
- Lab giữ IDS: rule mới (gồm rule riêng sid 1000510/1000511) chạy ở chế độ chỉ báo để đo báo nhầm; chỉ chuyển sang IPS khi tỉ lệ báo nhầm đã biết.

---

## Bước 1 — Suricata trên FW01

Chạy: `python scripts/opnsense-ids.py apply` (an toàn khi chạy lại), xem trạng thái bằng `python scripts/opnsense-ids.py status`.
Làm tay trên GUI: **Services → Intrusion Detection → Administration**.

| Cài đặt | Giá trị | Vì sao |
|---|---|---|
| Enabled / IPS mode | bật / **tắt** | Chỉ phát hiện, không chặn |
| Capture mode | PCAP live (IDS) | |
| Interfaces | CORP (opt1), DMZ (opt2), ATTACK (opt3) | Không soi SOC: đó là traffic quản trị của đội SOC |
| **Home networks** | `10.10.10.0/24, 10.10.20.0/24` | Xem bên dưới, quan trọng nhất |
| Rulesets | 13 bộ ET Open: attack_response, exploit, malware, scan, web_server, web_specific_apps, sql, user_agents, policy, dns, shellcode, coinminer, current_events | FW01 chỉ có 3 GB RAM. Chỉ bật bộ liên quan tới lab |
| Enable eve syslog output | bật | Alert ra syslog dạng EVE JSON, để chuyển tiếp về Wazuh |

**HOME_NET (điểm mấu chốt của bước này):**
- Phần lớn rule ET viết theo dạng `alert http $EXTERNAL_NET any -> $HOME_NET any (...)`, tức "từ ngoài vào trong". `EXTERNAL_NET` mặc định là `!$HOME_NET`.
- Lúc đầu để mặc định `10.0.0.0/8`: laptop (10.10.30.1) bị coi là "người nhà", nên sqlmap đánh vào WEB01 **không có alert nào**.
- Sửa: HOME_NET = chỉ những vùng cần bảo vệ (CORP, DMZ). SOC và ATTACK thành "bên ngoài", đúng với cách Kali sẽ tấn công ở Phase 4.
- Hệ quả cần nhớ: tấn công **trong cùng HOME_NET** (DMZ → CORP) sẽ không khớp các rule đó. Nhưng DMZ → CORP đã bị firewall chặn và có alert riêng (Bước 3).

Kiểm tra nhanh trên FW01: **Services → Intrusion Detection → Alerts**.

## Bước 2 — Alert Suricata về Wazuh

**Phía FW01:** **System → Settings → Logging → Remote**, thêm đích: TCP4, `10.10.30.10:514`, Applications = `suricata`.
- Dùng **TCP** chứ không UDP: UDP mất gói thì không ai biết. TCP có kết nối, và syslog-ng giữ log trong bộ đệm khi mất kết nối. Đã thấy thật: restart Wazuh, khoảng 60 giây sau FW01 nối lại và gửi bù.

**Phía Wazuh** (`python scripts/wazuh-manager-config.py`):
1. [`remote-syslog.xml`](../configs/wazuh/manager/remote-syslog.xml): bật nghe syslog TCP 514 với `allowed-ips` = **chỉ** 10.10.30.254. Máy khác gửi syslog giả sẽ bị bỏ.
2. Decoder [`soclab-suricata-syslog.xml`](../configs/wazuh/manager/decoders/soclab-suricata-syslog.xml):
   - Log đến có dạng `... fw01.soclab.internal suricata[37173]: {"event_type":"alert",...}`.
   - Decoder `json` có sẵn của Wazuh chỉ khớp log **bắt đầu bằng `{`**, nên ban đầu `wazuh-logtest` báo *No decoder matched*.
   - Decoder mới khớp theo `program_name` = `suricata`, và cũng được đặt tên `json` để các rule Suricata có sẵn (86600–86604, yêu cầu `decoded_as json`) dùng được ngay.
3. Rule [`soclab-suricata.xml`](../configs/wazuh/manager/rules/soclab-suricata.xml):
   - Rule có sẵn 86601 gán **mọi** alert Suricata level 3, nên alert nguy hiểm chìm giữa các alert thường.
   - Rule mới chấm lại theo `alert.severity` của ET: 1 → **L10** (100300), 2 → **L7** (100301), 3 → **L4** (100302).

Thử một dòng log trước khi đợi traffic thật:
```
sudo /var/ossec/bin/wazuh-logtest     # dán một dòng syslog, xem decoder + rule nào khớp
```

## Bước 3 — Log firewall về Wazuh

**FW01:** thêm một đích syslog nữa, Applications = `filterlog`.

**Wazuh:**
- Decoder `pf` có sẵn (viết cho pfSense, cùng định dạng với OPNsense) tách được action, srcip, dstip, dstport.
- `pass` → rule 87700 (L0), không lưu thành alert. `block` → rule 87701.
- **87701 có `no_log`**: một lần bị chặn lẻ **không bao giờ thành alert**. Chỉ khi một IP bị chặn ≥ 18 lần trong 45 giây (kiểu quét cổng) thì rule 87702 mới báo L10.
- Với lab này như vậy chưa đủ, nên thêm [`soclab-firewall.xml`](../configs/wazuh/manager/rules/soclab-firewall.xml):

| Rule | Level | Khi nào | Vì sao |
|---|---|---|---|
| 100310 | 8 | Firewall chặn **DMZ → CORP** | Theo thiết kế, DMZ không bao giờ cần mở kết nối vào CORP. Một lần thử = web server có thể đã bị chiếm và đang dò đường vào trong (T1021) |
| 100311 | 8 | Firewall chặn **DMZ → SOC** | DMZ chỉ được gửi tới Wazuh qua 1514/1515. Thử cổng khác = đang dò vùng bảo mật |

> Rule **dựa trên kiến trúc mạng**: chỉ viết được khi biết rõ vùng nào được nói chuyện với vùng nào ([ip-plan.md](ip-plan.md)).

---

## ✅ Kiểm chứng (2026-12-08)

Tất cả chạy từ laptop (vùng SOC, được coi là "bên ngoài") hoặc từ WEB01:

| Phép thử | Lệnh | Suricata / firewall (mạng) | WEB01 agent (máy) |
|---|---|---|---|
| sqlmap (User-Agent) | `curl -A "sqlmap/1.8#stable (https://sqlmap.org)" http://10.10.20.10/rest/products/search?q=1` | ✅ `ET SCAN Sqlmap SQL Injection Scan` → 100301 L7 | ❌ không có rule cho User-Agent |
| Payload SQL injection | `.../search?q=1' UNION SELECT NULL--` (User-Agent thường) | ❌ không rule nào khớp | ✅ 31103 L7 (nginx) |
| Path traversal | `curl --path-as-is http://10.10.20.10/../../../../etc/passwd` | ✅ `ET WEB_SERVER /etc/passwd Detected in URI` → L7 | ✅ 31104 L6 |
| Nikto, **1 request** | `curl -A "Mozilla/5.00 (Nikto/2.1.6) ..."` | ❌ | ❌ |
| Nikto, **8 request** | lặp 8 lần | ✅ `ET SCAN Nikto Web App Scan in Progress` → **100300 L10** | ❌ |
| WEB01 dò CORP | từ WEB01: `echo > /dev/tcp/10.10.10.10/445` (và 3389) | ✅ firewall chặn → **100310 L8** | ❌ (cần auditd rule cho `connect`, Phase 5) |
| WEB01 dò SOC | từ WEB01: `echo > /dev/tcp/10.10.30.10/22` | ✅ firewall chặn → **100311 L8** | ❌ |

Tra alert từ laptop:
```
python scripts/wazuh-alerts.py --since 1h --field rule.groups=suricata
python scripts/wazuh-alerts.py --since 1h --field rule.groups=soclab
```
Trên dashboard: **Threat Hunting → Events**, lọc `rule.groups: suricata` hoặc `rule.id: 100310`.

### Điều rút ra (mang vào Phase 5)
1. **Mạng và máy bổ sung cho nhau:** chỉ path traversal là cả hai cùng thấy. Mỗi bên có những đòn chỉ mình nó bắt được.
2. **Ngưỡng (threshold):** rule Nikto cần ≥ 5 request trong 60 giây. Scanner chạy chậm (`nikto -Pause 15`) sẽ lọt. Đáng viết rule Wazuh đếm theo cửa sổ dài hơn.
3. **Payload SQLi không có User-Agent công cụ** chỉ endpoint thấy. Nếu web chạy HTTPS thì IDS ở firewall **mù hoàn toàn**: phải giải mã ở reverse proxy hoặc dựa vào log ứng dụng.
4. **Không thấy traffic cùng vùng:** WS01 → DC01 (Kerberoasting, spraying ở Phase 4) không đi qua FW01, nên Suricata không thấy. Chỉ dựa vào log Windows.
5. **HOME_NET sai = IDS im lặng mà không báo lỗi gì.** Luôn kiểm chứng bằng tấn công thật sau mỗi lần đổi cấu hình.

### Kiểm chứng bằng Kali (2026-12-08, KALI01 → WEB01)

| Phép thử (từ KALI01) | Suricata (mạng) | WEB01 agent (máy) |
|---|---|---|
| `sudo nmap -sS -T4 --top-ports 200 10.10.20.10` | ✅ `ET SCAN Suspicious inbound to MSSQL/Oracle/PostgreSQL/mySQL port` → 100301 L7 (8 alert) | ❌ |
| `nmap -sV -sC -p80 10.10.20.10` | ✅ `ET SCAN Nmap Scripting Engine User-Agent Detected` → 100300 L10 (**29 alert cho 1 lần quét**) | ❌ (chỉ log truy cập nginx) |
| `hydra -L users -P pw -t 4 ssh://10.10.20.10` (60 lần thử) | ✅ `ET SCAN Potential SSH Scan` L7, `ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack` L10 | ✅ 5710 ×57 (user không tồn tại), 5760, 5503, **5763 L10** (brute force), 5551 L10, 2502 L10 |

**Điều rút ra thêm:**
6. **Quét SYN (`-sS`) chỉ để lại dấu ở mạng.** Máy không ghi gì vì kết nối không bao giờ hoàn tất. Chỉ IDS và firewall thấy được giai đoạn trinh sát.
7. **Brute force SSH: cả hai bên cùng thấy**, mỗi bên một góc. Mạng thấy *nhiều kết nối từ một nguồn*; máy thấy *tên user nào bị thử* và *có lần nào thành công không*. Analyst cần cả hai để kết luận.
8. **Alert fatigue (quá tải alert):** một lần quét `-sC` sinh **29 alert L10** giống hệt nhau. Phase 5 cần gom nhóm (một alert cho mỗi nguồn trong N phút).

### EICAR qua HTTP (2026-12-08, WEB01 → WS01)

**EICAR** là một chuỗi 68 byte vô hại mà mọi phần mềm diệt virus đồng ý coi là "virus thử nghiệm". Dùng để kiểm tra cả đường đi: AV có phát hiện không → log có về SIEM không → IDS mạng có thấy file đi qua không.

Cách làm:
1. WEB01 phục vụ file tạm thời: `python scripts/labssh.py web01 -f configs/web01/eicar-test.sh` (script ghép chuỗi EICAR từ hai nửa, để file trong repo không bị Defender trên laptop xóa).
2. WS01 tải về qua HTTP (CORP → DMZ, đi qua FW01 nên Suricata nhìn thấy):
   `Invoke-WebRequest http://10.10.20.10/eicar-test/eicar.com -OutFile C:\Users\Public\Downloads\eicar.com`
3. Gỡ file khỏi WEB01: chạy lại script với `MODE=off`.

| Lớp | Kết quả |
|---|---|
| Suricata (FW01) | ❌ **Không alert.** ET Open không còn chữ ký EICAR chung (chữ ký cũ nằm trong `emerging-deleted.rules`; chỉ còn vài chữ ký EICAR rất hẹp như "Symantec MIME overflow", "X-Powered-By Kaspersky") |
| Defender (WS01) | ✅ 1116 `Virus:DOS/EICAR_Test_File` (Severe), 1117 Quarantine. Phát hiện **16 s sau khi tải** (lúc file được đọc/quét), không phải ngay lúc ghi |
| Wazuh | ✅ **62123 L12** (1 s sau 1116), 62124 L3 (1117), và **92207 L12** "Executable file dropped in Users\Public" (Sysmon) |

**Điều rút ra:**
9. **IDS mạng chỉ bắt được cái nó có chữ ký.** File độc tải qua HTTP rõ ràng vẫn lọt nếu ruleset không có mẫu. Muốn thấy ở mạng: thêm rule tùy biến (`content:"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"`), hoặc trích file + tra hash (Suricata file-extraction, Zeek). Ghi vào backlog Phase 5.
10. **Mô tả rule mặc định có thể sai.** 62123 hiện "potentially unwanted software ()": tên mối đe dọa để trống, vì Windows đặt tên trường có dấu cách (`threat Name`). Analyst phải mở chi tiết alert. Phase 5: rule con hiện `threat Name` và `path`.
11. **Hai alert độc lập cho cùng một sự kiện** (Defender + Sysmon file-create) giúp tin cậy hơn: nếu Defender bị tắt, Sysmon vẫn thấy file thực thi rơi vào thư mục lạ.

## 📦 Deliverable
- [x] Suricata + log firewall chạy, alert về Wazuh có level hợp lý
- [x] Bảng so sánh mạng / máy (ở trên)
- [x] Kali: `nmap -sS` → ET SCAN, hydra SSH → Suricata + auth.log
- [x] EICAR qua HTTP: Defender bắt, Suricata không (2026-12-08)

## Khi gặp lỗi thường gặp
| Triệu chứng | Nguyên nhân hay gặp | Kiểm tra |
|---|---|---|
| Suricata chạy nhưng không có alert nào | HOME_NET bao cả nguồn tấn công; ruleset chưa tải | `opnsense-ids.py status`; log Suricata: **Services → Intrusion Detection → Log File** |
| Alert có trên FW01 nhưng không về Wazuh | Chưa bật eve syslog; đích syslog sai; manager vừa restart (đợi ~60 s) | Trên SIEM01: `ss -tn \| grep :514` phải có kết nối ESTAB từ 10.10.30.254 |
| Có log về (tcpdump thấy) nhưng không có alert | Decoder không khớp | `wazuh-logtest` với dòng log thật |
| Không thấy log block đơn lẻ trên dashboard | Rule 87701 có `no_log` (thiết kế của Wazuh) | Xem `/var/ossec/logs/firewall/firewall.log`, hoặc viết rule con như 100310 |
| FW01 chậm / hết RAM | Bật quá nhiều ruleset | Tắt bớt ruleset; **Lobby → Dashboard** xem RAM |
