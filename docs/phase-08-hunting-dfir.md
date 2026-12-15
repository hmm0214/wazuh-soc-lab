# Phase 8 — Threat hunting & DFIR

**Mục tiêu:** chủ động tìm dấu vết tấn công mà không chờ alert, và điều tra trực tiếp trên endpoint (trạng thái máy, bộ nhớ).
**Kết quả chính:** 4 hunting report ([reports/hunts/](../reports/hunts/)), 1 báo cáo memory forensics ([reports/forensics/](../reports/forensics/)), Velociraptor (server SOAR01, client DC01/WS01/WEB01), Volatility 3 trên KALI01, 7 rule mới (100529, 100531–100536), retro-hunt và baseline diff.

## 📍 Trạng thái (2026-12-15)
| Hạng mục | Trạng thái | Ghi chú |
|---|---|---|
| H1 persistence trên dữ liệu Wazuh | ✅ | [H1](../reports/hunts/H1-persistence-windows.md): 13 artefact, đều thuộc bài tập đã ghi |
| H2 credential access + LOLBin | ✅ | [H2](../reports/hunts/H2-credential-access-lolbins.md): gap `-EncodedCommand` → rule 100529/100531 |
| Velociraptor v0.77.4 | ✅ | [CHG-20261215-03](../ops/changes/CHG-20261215-03.md), [`scripts/setup-velociraptor.py`](../scripts/setup-velociraptor.py) |
| H3 persistence trên endpoint (Velociraptor) | ✅ | [H3](../reports/hunts/H3-persistence-endpoints-velociraptor.md): không có persistence lạ, artefact H1 đã gỡ hết |
| Memory forensics WS01 (Volatility 3) | ✅ | [WS01-memory-2026-12-15](../reports/forensics/WS01-memory-2026-12-15.md): tìm lại đủ mọi artefact |
| Case IRIS phát sinh trong phase | ✅ | Đóng qua API kèm kết luận (gồm #62–#70 của bài forensics và kiểm thử rule mới); IRIS 0 case mở |
| Artefact trên đĩa (Prefetch, Amcache, ShellBags, EVTX) | ✅ | Thu bằng Velociraptor thay KAPE; mục 4 và [báo cáo forensics](../reports/forensics/WS01-memory-2026-12-15.md) |
| Việc đề xuất của H1–H3 và forensics | ✅ | Mục 6, [CHG-20261215-04](../ops/changes/CHG-20261215-04.md) |
| H4 Splunk + dataset BOTSv3 | ✅ | [H4](../reports/hunts/H4-splunk-botsv3.md): chuỗi Frothly đầy đủ; SPL của lab bắt đúng khi có trường Windows; 6 kỹ thuật chưa có rule. [CHG-20261215-05](../ops/changes/CHG-20261215-05.md) |

---

## 1. Quy trình hunt

Mỗi hunt là một giả thuyết, viết theo cùng một khung:

```
Giả thuyết → Dữ liệu cần → Query (Wazuh / VQL) → Kết quả → Kết luận → Rule / visibility đề xuất
```

Ba nguồn dữ liệu bổ sung cho nhau:

| Nguồn | Trả lời được | Không trả lời được |
|---|---|---|
| Index alert Wazuh (`wazuh-alerts-*`, 14 ngày, `logall` tắt) | Rule đã thấy gì, lúc nào, trên máy nào | Sự kiện không khớp rule nào ở mức ≥ 3; hiện trạng trên máy |
| Velociraptor (thu trực tiếp trên endpoint) | Hiện trạng: service, task, Run key mọi hive, WMI, cron, systemd, SSH key, timestamp registry | Lịch sử đã bị xoá khỏi máy |
| Bộ nhớ (Volatility 3) | Tiến trình ẩn hoặc đã thoát, dòng lệnh đã giải mã, socket, chuỗi trong RAM | Những gì đã rời khỏi bộ nhớ |

Event do bộ test rule bơm vào (`RULETEST-*`, agent `wazuh-server`) bị loại khỏi mọi hunt.

## 2. Kết quả các hunt

| ID | Giả thuyết | Kết quả | Thay đổi phát hiện |
|---|---|---|---|
| H1 | Có persistence trên máy Windows (service, task, Run key, tài khoản mới/đặc quyền) | 13 artefact độc hại, đều thuộc bài tập; 4 service smbexec ngày 12-07 khi đó chỉ có alert L5, nay sẽ ra 100504 (L13) | Không cần rule mới |
| H2 | Có thu thập credential (Kerberoast, AS-REP, DCSync, LSASS) hoặc chạy mã qua LOLBin | Mọi dấu vết khớp bài tập. `powershell -EncodedCommand` trên WS01 chỉ có 67027 L3 | **100529** (Sysmon 1) và **100531** (4688), L10; Sigma + SPL |
| H3 | Có persistence không gây alert, và artefact H1 chưa được gỡ | Không có gì lạ trên DC01, WS01, WEB01; artefact H1 đã gỡ; LastWrite Run key Administrator WS01 (12-11 21:21:42) xác định thời điểm dọn Atomic Red Team | **100532**: tinh chỉnh 92151 cho `mscorsvw.exe` (NGEN) |
| H4 | Trên BOTSv3 (Splunk): PowerShell mã hoá, nhóm đặc quyền, cổng nghe mới, C2 từ máy chủ, bucket S3 công khai | Phishing → Empire trên 3 máy → vượt UAC → `svcvnc` admin; Struts → reverse shell `tomcat8` → tài khoản UID 0 → bind shell 1337; bucket `frothlywebcode` công khai 56 phút | Không đổi rule; SPL cần add-on Windows (ghi trong detections/README); backlog 6 kỹ thuật (H4 mục 5) |

## 3. Velociraptor

```
DC01, WS01 (CORP) ─┐
                   ├── TCP 8000 ──> SOAR01 10.10.30.20  frontend :8000  (mọi client)
WEB01 (DMZ) ───────┘                                    GUI      :8889  (chỉ vùng SOC)
                                                        API      127.0.0.1:8001
```

| Thành phần | Chi tiết |
|---|---|
| Server | SOAR01, systemd `velociraptor` (user riêng, `MemoryMax=768M`), unit ở [`configs/soar01/velociraptor/`](../configs/soar01/velociraptor/) |
| Client | DC01 (WinRM), WEB01 (SSH, `velociraptor-client`, `MemoryMax=256M`), WS01 (VMware guest operations khi DC01 tắt: `client ws01 --guest`) |
| Firewall | FW01 seq 105 CORP và seq 205 DMZ → 10.10.30.20:8000; mọi cổng khác của SOAR01 vẫn bị chặn (đã kiểm từ WS01) |
| Bí mật | Mật khẩu admin trong `.env`; client config và API config ở `~/soclab-backups/velociraptor/`, không nằm trong git |
| Bản phát hành | Tải từ GitHub, SHA256 ghim trong script |

| Lệnh | Việc |
|---|---|
| `python scripts/setup-velociraptor.py server` | Cài server, tạo user admin và API identity (role `administrator,api`) |
| `python scripts/setup-velociraptor.py client dc01\|web01\|ws01 [--guest]` | Cài client |
| `python scripts/setup-velociraptor.py status` | Danh sách client, lần cuối thấy |
| `python scripts/setup-velociraptor.py query "VQL"` | VQL tùy ý trên server |
| `python scripts/velociraptor-collect.py HOST ART... [--param K=V] [--timeout S] [--flow F]` | Thu artifact, lưu JSONL ngoài repo; `--flow` lấy hoặc huỷ flow có sẵn |
| `python scripts/velociraptor-persistence-review.py HOST` | Tách persistence mặc định khỏi mục được thêm |
| `python scripts/velociraptor-persistence-baseline.py HOST` | Thu lại bộ persistence của H3 rồi so với baseline |
| `python scripts/velociraptor-baseline-diff.py BASE NEW [HOST]` | So hai lần thu theo định danh ổn định (tên service, đường dẫn task, giá trị registry ...) |
| `python scripts/setup-velociraptor.py resume-hook HOST [--guest]` | Hook VMware Tools restart client sau khi resume |
| `python scripts/labguest.py ws01 -f FILE.ps1` | PowerShell trên WS01 qua VMware Tools khi DC01 tắt |

Lưu ý vận hành:
- Sau khi resume VM, client dùng lại kết nối TCP cũ; FW01 đã hết state nên chặn (100311). Hook resume của VMware Tools restart client: WEB01 có lại kết nối 2 s sau khi resume.
- `Windows.System.PowerShell` không tự kết thúc: luôn đặt `--timeout` ngắn.
- `Windows.Sys.StartupItems` chỉ đọc hive đang nạp: chạy kèm `Windows.Registry.NTUser`.
- Đổi quyền API identity (`acl grant`) cần restart server.

## 4. Memory forensics

| Bước | Cách làm |
|---|---|
| Kịch bản | [`scripts/forensics/ws01-memory-scenario.ps1`](../scripts/forensics/ws01-memory-scenario.ps1): implant PowerShell `-EncodedCommand` nghe cổng 4444, `PING.EXE` đổi tên thành `C:\ProgramData\svchost.exe`, lệnh dò quét; lành tính, tự dừng sau 2 giờ. Dọn: [`ws01-memory-cleanup.ps1`](../scripts/forensics/ws01-memory-cleanup.ps1) |
| Thu RAM | Suspend VM → `.vmem` (4 GiB) + `.vmss`. Không có công cụ nào chạy trong guest nên bộ nhớ không bị ghi đè |
| Chuỗi bảo quản | SHA256 khớp ở laptop, trên KALI01 và sau phân tích; bằng chứng lưu ngoài repo, bản trên KALI01 đã xoá |
| Phân tích | Volatility 3 (2.28.2), venv `/opt/volatility3` trên KALI01, [`scripts/forensics/vol-triage.sh`](../scripts/forensics/vol-triage.sh): pslist, pstree, psscan, cmdline, netscan, netstat, malfind, svcscan, filescan, YARA theo marker |

Kết quả: tìm lại đủ artefact: `svchost.exe` sai chỗ và sai cha, implant mồ côi, dòng lệnh giải mã, `0.0.0.0:4444` (netstat), `ipconfig.exe` đã thoát (psscan), payload trong implant, trong Defender (AMSI) và trong service EventLog (4104).

Artefact trên đĩa sau khi dọn (Velociraptor thay KAPE): Prefetch `SVCHOST.EXE-61EA24B4.pf` ghi `C:\PROGRAMDATA\SVCHOST.EXE` chạy 2 lần; Amcache giữ SHA1 của file `svchost.exe` trùng SHA1 `PING.EXE`; EVTX còn 48 event có marker của kịch bản. Xoá file không xoá được bằng chứng thực thi.

Ghi chú phương pháp: `windows.netscan` rỗng trên build 26100, dùng `windows.netstat`; YARA cần `ascii wide` cho chuỗi UTF-16 của .NET/PowerShell; vùng RWX trong tiến trình .NET mà `malfind` báo là bộ nhớ JIT.

## 5. Thay đổi phát hiện trong phase

| Rule | Mức | Nội dung | Test |
|---|---|---|---|
| 100529 | 10 | PowerShell `-EncodedCommand` (Sysmon 1) | 2 case |
| 100531 | 10 | PowerShell `-EncodedCommand` (4688) | 3 case, gồm dòng lệnh Base64 dài |
| 100532 | 3 | Tinh chỉnh 92151: `mscorsvw.exe` (NGEN) chạy bằng SYSTEM | 2 case |
| 100533 | 10 | Script block 4104 mở `TcpListener`/`HttpListener` | 2 case; bắn thật lần chạy lại |
| 100534 | 12 | Script block 4104 dạng reverse shell (TcpClient + `GetStream()` + `iex`/cmd) | 2 case |
| 100535 | 7 | Tập cổng nghe thay đổi (lệnh agent, `check_diff`) | bắn thật khi listener thử 4445 đóng |
| 100536 | 10 | Script host đang nghe cổng TCP (lệnh agent; con của 100535) | bắn thật: implant 4444 và listener thử 4445 |

Mô tả của 100529/100531 không chứa dòng lệnh: với giá trị dài hơn ~1.000 ký tự Wazuh không thay biến `$(...)` trong mô tả. Dòng lệnh vẫn ở trường `win.eventdata.commandLine`. Bộ test: 55/55 PASS (sau khi thêm 100533/100534).

Trên event thật (index, 2026-12-15): 100531 đã bắn một lần (WS01, bài forensics). 100529 chưa bắn: ở lần chạy thật, rule gốc 92057 (L12, powershell sinh powershell mã hoá) khớp trước. 100532 chưa bắn vì NGEN chưa chạy lại. Hai rule này hiện chỉ được kiểm bằng test.

## 6. Việc đề xuất (gộp từ H1–H3 và forensics)

| # | Việc | Nguồn | Trạng thái |
|---|---|---|---|
| 1 | Rule 4104 cho script block mở listener hoặc socket | Forensics | ✅ 100533, 100534; Sigma + SPL |
| 2 | Rule script host nghe cổng TCP (Sysmon 3 chỉ có kết nối ra) | Forensics | ✅ lệnh agent `soclab listening ports` (nhóm `windows-ws`), 100535, 100536 |
| 3 | Bước retro-hunt cho mỗi rule mới | H1 | ✅ `scripts/wazuh-retrohunt.py`, ghi trong `detections/README.md` |
| 4 | Collection H3 làm baseline, lần sau chỉ so khác biệt | H3 | ✅ DC01 0 khác biệt; WEB01 1, WS01 1, đều đã giải thích (CHG-20261215-04) |
| 5 | Restart client Velociraptor sau khi resume VM | H3 | ✅ hook VMware Tools trên WEB01, DC01, WS01 |
| 6 | SOAR01: chặn gói INVALID trong `DOCKER-USER` (87702) | H3 | ✅ `soclab-docker-user.service` |
| 7 | WS01 không tự reboot vì Windows Update | H3 | ✅ `AUOptions=3`, cài trong cửa sổ bảo trì |
| 8 | Artefact trên đĩa (Prefetch, Amcache, ShellBags, EVTX) | Kế hoạch ban đầu | ✅ bằng Velociraptor (KAPE cần đăng ký tải, các artifact Velociraptor đọc cùng nguồn) |
| 9 | Splunk + dataset BOTS | Kế hoạch ban đầu | ✅ H4: image Docker `splunk/splunk` và BOTSv3 (320 MB) không cần tài khoản; chạy trên KALI01 (RAM tạm 4 GB), dừng sau khi hunt. SPL của lab chạy trên dữ liệu thật |
| 10 | Rule cho 6 kỹ thuật BOTSv3 lab chưa bắt (UID 0, vượt UAC fodhelper, WmiPrvSE → shell, reverse shell từ dịch vụ web, xoá `.bash_history`, cổng nghe trên WEB01) | H4 | ✅ 2026-12-15: 100538, 100539, 100560–100565, kiểm chứng thật trên WEB01 (CHG-20261215-07) |

Thay đổi hệ thống: [CHG-20261215-04](../ops/changes/CHG-20261215-04.md).

## 7. Giới hạn

- Index chỉ giữ alert (`logall` tắt, 14 ngày): hunt trên index trả lời "rule đã thấy gì", không phải "máy đã làm gì". Phần còn lại cần Velociraptor hoặc bộ nhớ.
- Bài memory forensics dùng kịch bản tự dựng, biết trước đáp án; giá trị nằm ở việc kiểm công cụ, phương pháp và lỗ hổng phát hiện, không ở việc tìm ra kẻ tấn công.
