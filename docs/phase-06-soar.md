# Phase 6 — SOAR & case management

**Mục tiêu:** tự động hóa phần lặp lại của analyst L1: nhận alert mức cao từ Wazuh, enrich chỉ dấu, mở case, không tạo case trùng.
**Kết quả chính:** [soar/](../soar/) — SOAR01 (Shuffle + DFIR-IRIS), workflow "Wazuh alert triage", 2 playbook, integration Wazuh → Shuffle; triển khai hoàn toàn bằng script.

## 📍 Trạng thái (2026-12-12)
| Hạng mục | Trạng thái | Ghi chú |
|---|---|---|
| SOAR01 (Ubuntu 24.04, 6 GB, 10.10.30.20) | ✅ | Dựng bằng CLI: vmdk + `.vmx` + autoinstall seed ISO |
| Shuffle + DFIR-IRIS (Docker) | ✅ | [`configs/soar01/setup.sh`](../configs/soar01/setup.sh) qua [`scripts/setup-soar01.py`](../scripts/setup-soar01.py) |
| Workflow triage | ✅ | [`soar/workflows/`](../soar/workflows/), dựng qua Shuffle API bằng [`scripts/setup-soar01-workflow.py`](../scripts/setup-soar01-workflow.py) |
| Integration Wazuh → Shuffle (level ≥ 10) | ✅ | [`scripts/setup-soar01-integration.py`](../scripts/setup-soar01-integration.py), CHG-20261211-01 |
| Kiểm chứng end-to-end | ✅ | Alert mẫu + alert thật (mục 4) |
| Thông báo chat (Discord/Telegram) | ✅ (2026-12-12) | Kênh Discord; chỉ case High mới. Kiểm: case #36 (100510) → `chat: sent` ([CHG-20261212-04](../ops/changes/CHG-20261212-04.md)) |
| Chuỗi tấn công AD qua pipeline | ✅ (2026-12-12) | 53 alert ≥ L10 từ DC01 → 10 case IRIS (mục 5); sửa 3 lỗi workflow |

---

## 1. Kiến trúc

```
SIEM01 (Wazuh manager)  ──<integration> shuffle, level ≥ 10──>  SOAR01 :3001 webhook
                                                                    │ Shuffle Tools / execute_python
                                                                    ├─ AbuseIPDB  (IP nguồn bên ngoài)
                                                                    ├─ VirusTotal (SHA256 trong event Sysmon)
                                                                    └─ DFIR-IRIS  (case, chống trùng)
```

| Máy | Dịch vụ | Cổng |
|---|---|---|
| SOAR01 | Shuffle (frontend / backend API) | 3001, 3443 / 5001 |
| SOAR01 | DFIR-IRIS (v3.0.0-beta.1, cert tự ký) | 443 |
| SIEM01 | `wazuh-integratord`, integration `shuffle` có sẵn của Wazuh | — |

Firewall: không thêm luật. Vùng SOC đã ra được Internet (API enrich); SIEM01 → SOAR01 cùng vùng SOC.

## 2. Workflow "Wazuh alert triage"

Một trigger Webhook và một bước `execute_python` (app Shuffle Tools có sẵn) chạy [`wazuh-triage.py`](../soar/workflows/wazuh-triage.py):

1. Đọc alert (integration bọc alert trong `all_fields`): rule, level, MITRE, agent, `ipAddress`/`srcip`, tài khoản, SHA256 trong `hashes` của Sysmon.
2. Enrich: IP **ngoài** → AbuseIPDB (score, quốc gia, ISP, số báo cáo); IP nội bộ → bỏ qua; có SHA256 → VirusTotal (`last_analysis_stats`).
3. Priority **High** khi: rule tự viết 100500–100509, level ≥ 12, AbuseIPDB ≥ 50, hoặc VirusTotal ≥ 3 engine độc; còn lại **Medium**.
4. Case IRIS với `case_soc_id = wazuh-<rule>-<host>-<ip|tài khoản>` (tài khoản: `targetUserName`, nếu không có thì `subjectUserName` như ở 4662). Đã có case **đang mở** cùng khóa → không tạo mới. Shuffle chạy nhiều execution song song, nên sau khi tạo, workflow kiểm tra lại: có case cùng khóa với id nhỏ hơn thì xoá case vừa tạo (mọi execution song song đều ra cùng một kết quả).
5. Enrichment là **best effort**: tra cứu lỗi (không ra Internet, API lỗi, hết quota) được ghi vào case, không làm mất case.
6. Event của bộ test rule (`RULETEST-*`) và kết quả quét lỗ hổng (nhóm `vulnerability-detector`, một alert cho mỗi CVE: 1.659 alert trong một phút khi quét DC01) bị bỏ qua. Case High mới (không phải trùng) → tin nhắn tới `CHAT_WEBHOOK_URL` (Discord webhook hoặc Telegram `sendMessage`) nếu đã cấu hình.

Key API (AbuseIPDB, VirusTotal, IRIS) là **workflow variable** trong Shuffle, không nằm trong git; bản export [`wazuh-alert-triage.json`](../soar/workflows/wazuh-alert-triage.json) để trống giá trị.

Playbook đầy đủ (gồm bước của analyst): [brute force / password spraying](../soar/playbooks/brute-force-spraying.md), [malware trên endpoint](../soar/playbooks/malware-endpoint.md).

## 3. Triển khai

| Bước | Lệnh |
|---|---|
| Seed ISO autoinstall | `python scripts/build-soar01-seed.py OUT.iso` |
| Stack Shuffle + IRIS | `python scripts/setup-soar01.py` |
| Workflow + webhook (+ alert mẫu) | `python scripts/setup-soar01-workflow.py --test` |
| Integration trên SIEM01 | `python scripts/setup-soar01-integration.py` |
| Gửi bù tay alert phát sinh khi SOAR01 tắt (watchdog tự gửi bù sau khi sửa) | `python scripts/soar-backfill.py --since <UTC> [--until <UTC>] [--agent X] [--dry-run]` |

Vấn đề gặp khi dựng và cách xử lý (đã đưa vào script):

| Vấn đề | Nguyên nhân | Xử lý |
|---|---|---|
| Autoinstall dừng giữa chừng | Ubuntu live-server hỏi "Continue with autoinstall? (yes\|no)" khi kernel không có tham số `autoinstall` | Trả lời `yes` trên console |
| IRIS không khởi động | Bản mới dùng `.env.example`, bắt buộc `IRIS_SECRET_KEY`, `IRIS_SECURITY_PASSWORD_SALT`; nginx cần cert | `setup.sh` sinh secret + cert tự ký (SAN 10.10.30.20) |
| SOAR01 treo, SSH không phản hồi | `docker-compose.yml` của Shuffle ghi cứng heap OpenSearch 3 GB (RSS 3,6 GB trên VM 4 GB); giá trị trong `.env` không ghi đè được | Sửa heap 768 MB trong compose, VM 6 GB |
| Workflow kẹt `EXECUTING` sau reboot | Service `shuffle-workers` cũ trong swarm không nhận việc ("Worker dispatch timeout") | `docker service rm shuffle-workers`, restart `shuffle-orborus` |
| SOAR01 resume sau nhiều giờ suspend: cổng 3001/443/5001 nhận kết nối rồi reset, container vẫn "Up" | Đường docker-proxy → bridge hỏng sau resume | `systemctl restart docker`, rồi cách xử lý worker ở dòng trên. **Tự động hoá** (CHG-20261212-05): timer `soar-watchdog` mỗi phút kiểm Shuffle/IRIS, hỏng 2 lần liền thì tự sửa; thử suspend/resume → tự chạy lại sau 2,5 phút; lần resume sau đó tự sửa sau ~3 phút |
| `wazuh-manager` dừng ~1 phút khi chèn integration | Regex trích block lấy cả phần chú thích của file mẫu; script vẫn restart dù `wazuh-analysisd -t` lỗi | Khôi phục backup; script bỏ chú thích trước khi trích, lỗi kiểm tra → tự rollback, không restart |

## 4. Kiểm chứng

| Test | Kết quả |
|---|---|
| Alert mẫu 100503, IP nguồn bên ngoài | Case High, AbuseIPDB score 100 (DE, 500 báo cáo) |
| Gửi lại đúng alert đó | `duplicate`, không có case thứ hai |
| Alert Sysmon có SHA256 của EICAR | Case High, VirusTotal 65 engine báo độc |
| **Alert thật:** 10 lần đăng nhập SSH sai (user không tồn tại) vào SIEM01 | Wazuh 5712 (L10), 5551 (L10), 40112 (L12) → 3 case IRIS; IP nội bộ → bỏ qua AbuseIPDB |

Case 40112 ("nhiều lần xác thực thất bại rồi thành công") đến từ phiên SSH quản trị đăng nhập ngay sau chuỗi đăng nhập sai, cùng IP: tương quan đúng, hoạt động hợp lệ (Benign True Positive). Case mẫu đã xóa sau test.

## 5. Chuỗi tấn công AD qua pipeline (2026-12-12)

RAM không đủ chạy cùng lúc FW01, SIEM01, DC01, KALI01 và SOAR01, nên làm hai bước:
1. Tấn công (FW01, SIEM01, DC01, KALI01; SOAR01 tắt): kịch bản 04, 05 và các phép thử thật của Phase 5. Integration vẫn gọi webhook và thất bại: đúng tình huống SOAR gián đoạn.
2. SOAR01 bật lại → [`scripts/soar-backfill.py`](../scripts/soar-backfill.py) đọc alert ≥ L10 của DC01 trong khoảng thời gian đó từ `alerts.json` và chạy chính script `/var/ossec/integrations/shuffle` cho từng alert, như integratord làm.

Lần chạy đầu (53 alert) lộ **3 lỗi** của workflow:

| Lỗi | Hậu quả | Sửa |
|---|---|---|
| Chống trùng chỉ kiểm trước khi tạo | Worker vừa sống lại chạy nhiều execution song song → 100509 có **7 case** cùng khóa | Kiểm lại sau khi tạo; id nhỏ nhất thắng, case thừa tự xoá |
| Lỗi tra VirusTotal ném exception | FW01 tắt → không phân giải DNS → alert có hash (92151, 100505) **không thành case** | Enrichment best effort: ghi `unavailable`, vẫn tạo case |
| Khóa chống trùng của 4662 thiếu tài khoản | `wazuh-100509-DC01-na`: mọi người đọc mồi gộp chung | Dùng `subjectUserName` khi không có `targetUserName` |

Lần chạy lại (xoá case của lần đầu): **53 alert → 10 case**, đúng một case cho mỗi sự việc:

| Case | Rule | Ý nghĩa |
|---|---|---|
| #24 | 92151 L12 (×45 alert) | PowerShell automation library nạp trong `wsmprovhost` do phiên WinRM quản trị của Administrator: Benign TP, ứng viên tuning |
| #25 | 100509 (×17) | `temp.contractor` đọc object mồi: liệt kê AD |
| #26, #28 | 100501, 100500 | Kerberoasting `svc_sql`, AS-REP roasting `svc_backup` từ 10.10.40.10 |
| #27, #29 | 100508, 100507 | Kerberoasting và AS-REP roasting nhắm vào mồi |
| #30, #31 | 60159, 100506 | Thêm/gỡ tài khoản test khỏi Domain Admins (phép thử có kế hoạch) |
| #32, #33 | 100504, 100505 | Service chạy `%COMSPEC%` (phép thử có kế hoạch) |
| #36 | 100510 L12 | Dò user qua Kerberos từ 10.10.40.10 (kịch bản 10); case High đầu tiên có tin nhắn Discord. Case #34 cùng alert ghi nhầm IP của DC (alert Suricata đi từ server về client) → sửa workflow lấy `dest_ip` cho 100510, xoá #34 |
| #35 | 100300 L10 | ET "Possible GoldenPac Priv Esc in-use" cùng lúc với `GetNPUsers`: AS-REQ không kèm PAC khớp chữ ký; cùng nguồn với #36, không có khai thác MS14-068 → Benign TP, gộp với #36 |

## 6. Việc còn lại
- Tuning 92151 cho phiên WinRM quản trị (Sysmon 7 không có IP nguồn: cần tương quan với 4624 logon type 3 từ 10.10.30.1).
- Theo dõi số case/ngày; nâng ngưỡng hoặc lọc theo nhóm rule nếu ồn.
