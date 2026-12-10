# Phase 6 — SOAR & case management

**Mục tiêu:** tự động hóa phần lặp lại của analyst L1: nhận alert mức cao từ Wazuh, enrich chỉ dấu, mở case, không tạo case trùng.
**Kết quả chính:** [soar/](../soar/) — SOAR01 (Shuffle + DFIR-IRIS), workflow "Wazuh alert triage", 2 playbook, integration Wazuh → Shuffle; triển khai hoàn toàn bằng script.

## 📍 Trạng thái (2026-12-11)
| Hạng mục | Trạng thái | Ghi chú |
|---|---|---|
| SOAR01 (Ubuntu 24.04, 6 GB, 10.10.30.20) | ✅ | Dựng bằng CLI: vmdk + `.vmx` + autoinstall seed ISO |
| Shuffle + DFIR-IRIS (Docker) | ✅ | [`configs/soar01/setup.sh`](../configs/soar01/setup.sh) qua [`scripts/setup-soar01.py`](../scripts/setup-soar01.py) |
| Workflow triage | ✅ | [`soar/workflows/`](../soar/workflows/), dựng qua Shuffle API bằng [`scripts/setup-soar01-workflow.py`](../scripts/setup-soar01-workflow.py) |
| Integration Wazuh → Shuffle (level ≥ 10) | ✅ | [`scripts/setup-soar01-integration.py`](../scripts/setup-soar01-integration.py), CHG-20261211-01 |
| Kiểm chứng end-to-end | ✅ | Alert mẫu + alert thật (mục 4) |
| Thông báo chat (Discord/Telegram) | ⬜ | Chưa chọn kênh |
| Chạy chuỗi tấn công AD qua pipeline | ⬜ | Cần DC01 + KALI01 chạy cùng SIEM01 + SOAR01 |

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
3. Priority **High** khi: rule tự viết 100500–100506, level ≥ 12, AbuseIPDB ≥ 50, hoặc VirusTotal ≥ 3 engine độc; còn lại **Medium**.
4. Case IRIS với `case_soc_id = wazuh-<rule>-<host>-<ip|tài khoản>`. Đã có case **đang mở** cùng khóa → không tạo mới, nên nhiều alert cùng rule, cùng máy, cùng nguồn gộp vào 1 case.

Key API (AbuseIPDB, VirusTotal, IRIS) là **workflow variable** trong Shuffle, không nằm trong git; bản export [`wazuh-alert-triage.json`](../soar/workflows/wazuh-alert-triage.json) để trống giá trị.

Playbook đầy đủ (gồm bước của analyst): [brute force / password spraying](../soar/playbooks/brute-force-spraying.md), [malware trên endpoint](../soar/playbooks/malware-endpoint.md).

## 3. Triển khai

| Bước | Lệnh |
|---|---|
| Seed ISO autoinstall | `python scripts/build-soar01-seed.py OUT.iso` |
| Stack Shuffle + IRIS | `python scripts/setup-soar01.py` |
| Workflow + webhook (+ alert mẫu) | `python scripts/setup-soar01-workflow.py --test` |
| Integration trên SIEM01 | `python scripts/setup-soar01-integration.py` |

Vấn đề gặp khi dựng và cách xử lý (đã đưa vào script):

| Vấn đề | Nguyên nhân | Xử lý |
|---|---|---|
| Autoinstall dừng giữa chừng | Ubuntu live-server hỏi "Continue with autoinstall? (yes\|no)" khi kernel không có tham số `autoinstall` | Trả lời `yes` trên console |
| IRIS không khởi động | Bản mới dùng `.env.example`, bắt buộc `IRIS_SECRET_KEY`, `IRIS_SECURITY_PASSWORD_SALT`; nginx cần cert | `setup.sh` sinh secret + cert tự ký (SAN 10.10.30.20) |
| SOAR01 treo, SSH không phản hồi | `docker-compose.yml` của Shuffle ghi cứng heap OpenSearch 3 GB (RSS 3,6 GB trên VM 4 GB); giá trị trong `.env` không ghi đè được | Sửa heap 768 MB trong compose, VM 6 GB |
| Workflow kẹt `EXECUTING` sau reboot | Service `shuffle-workers` cũ trong swarm không nhận việc ("Worker dispatch timeout") | `docker service rm shuffle-workers`, restart `shuffle-orborus` |
| `wazuh-manager` dừng ~1 phút khi chèn integration | Regex trích block lấy cả phần chú thích của file mẫu; script vẫn restart dù `wazuh-analysisd -t` lỗi | Khôi phục backup; script bỏ chú thích trước khi trích, lỗi kiểm tra → tự rollback, không restart |

## 4. Kiểm chứng

| Test | Kết quả |
|---|---|
| Alert mẫu 100503, IP nguồn bên ngoài | Case High, AbuseIPDB score 100 (DE, 500 báo cáo) |
| Gửi lại đúng alert đó | `duplicate`, không có case thứ hai |
| Alert Sysmon có SHA256 của EICAR | Case High, VirusTotal 65 engine báo độc |
| **Alert thật:** 10 lần đăng nhập SSH sai (user không tồn tại) vào SIEM01 | Wazuh 5712 (L10), 5551 (L10), 40112 (L12) → 3 case IRIS; IP nội bộ → bỏ qua AbuseIPDB |

Case 40112 ("nhiều lần xác thực thất bại rồi thành công") đến từ phiên SSH quản trị đăng nhập ngay sau chuỗi đăng nhập sai, cùng IP: tương quan đúng, hoạt động hợp lệ (Benign True Positive). Case mẫu đã xóa sau test.

## 5. Việc còn lại
- Thông báo chat khi có case mới (chỉ case mới, không gửi alert trùng).
- Chạy lại chuỗi tấn công Phase 4 qua pipeline: password spraying (100503), Kerberoasting (100501), DCSync (100502).
- Theo dõi số case/ngày; nâng ngưỡng hoặc lọc theo nhóm rule nếu ồn (SSH brute force vào chính SIEM01 cũng thành case).
