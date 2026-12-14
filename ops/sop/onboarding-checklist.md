# SOP — Onboarding: đưa một tài sản / nguồn log mới vào giám sát

**Khi nào dùng:** khách hàng thêm máy chủ, máy trạm, thiết bị mạng hoặc nguồn log (cloud, ứng dụng). Một tài sản chỉ coi là "được giám sát" khi đi hết 7 bước và health check báo 🟢.

**Đã làm thật theo các bước này:** DC01, WS01 (agent Windows + GPO audit + Sysmon, Phase 2), WEB01 (agent Linux + auditd + nginx, Phase 2), FW01 (syslog Suricata + filterlog, Phase 3).

## 1. Thu thập thông tin
- [ ] Tên, IP, vùng mạng, hệ điều hành, vai trò, đầu mối phía khách hàng (owner), mức quan trọng.
- [ ] Máy có cài được agent không (thiết bị mạng/appliance thì không → syslog).
- [ ] Đường mạng tới SIEM01: agent cần `10.10.30.10:1514` (dữ liệu) và `:1515` (đăng ký); syslog cần TCP 514. Có luật firewall chưa (`docs/ip-plan.md`)?

## 2. Thống nhất phạm vi
- [ ] Nguồn log nào được thu, nguồn nào không (và lý do). Ví dụ KALI01: ngoài phạm vi, vẫn ghi vào `out_of_scope` của `assets.yaml`.
- [ ] Use case cần phát hiện trên tài sản này (DC: Kerberos/DCSync; web: SQLi/quét; firewall: dò vùng cấm).
- [ ] Thời gian giữ log (hiện tại 14 ngày, ISM `soclab-retention`).

## 3. Triển khai thu thập
**Windows (domain):**
- [ ] Máy nằm trong OU có link GPO `SOC - Audit Policy` (máy DC nằm trong OU Domain Controllers, phải link riêng). Kiểm: `auditpol /get /category:*`.
- [ ] Sysmon: `labps.py HOST --put configs/sysmon/sysmonconfig.xml ...` rồi `install-sysmon.ps1` (kiểm chữ ký Microsoft).
- [ ] Agent: thêm host vào `GROUPS` của `scripts/deploy-wazuh-agent.py` (group `windows` + `windows-dc`/`windows-ws`), chạy script. Agent không được mới hơn manager (4.14.8).

**Linux:**
- [ ] Agent đúng phiên bản manager, `apt-mark hold`; group `linux` (+ group theo vùng, ví dụ `linux-dmz`).
- [ ] auditd + ruleset; log ứng dụng thêm vào `agent.conf` của group (`configs/wazuh/shared/`), đẩy bằng `wazuh-push-groups.py`.

**Thiết bị mạng / không cài agent:**
- [ ] Syslog **TCP** (không dùng UDP: mất gói không ai biết) tới `10.10.30.10:514`.
- [ ] Thêm IP nguồn vào `allowed-ips` (`configs/wazuh/manager/remote-syslog.xml`); IP khác bị bỏ.
- [ ] Decoder: dán một dòng log mẫu vào `wazuh-logtest`. "No decoder matched" thì viết decoder (`configs/wazuh/manager/decoders/`), cài bằng `wazuh-manager-config.py`.

## 4. Kiểm chứng log
- [ ] Agent **Active** (`agent_control -l`), không phải "Never connected".
- [ ] Mỗi nguồn trong phạm vi có ít nhất một sự kiện trên dashboard / `wazuh-alerts.py`. Với Windows: một lần đăng nhập sai (4625), một tiến trình mới (Sysmon 1).
- [ ] Không có alert 202/203/204 (buffer agent đầy) sau 1 giờ. Nguồn ồn (DC) cân nhắc `client_buffer` (CHG-20261208-06).
- [ ] Đồng hồ máy khớp (≤ 10 s), xem [time-skew.md](time-skew.md).

## 5. Kiểm chứng use case
- [ ] Mỗi use case ở bước 2 có ít nhất một ca thử: bơm sự kiện (`wazuh-ruletest.py`) hoặc chạy kịch bản thật (`scripts/attack-scenarios/`). Ghi kết quả (alert ID, level) vào `reports/attack-matrix.md` hoặc CHG.
- [ ] Nếu use case không có rule: ghi là điểm mù, mở việc cho detection engineering.

## 6. Cập nhật inventory và giám sát vận hành
- [ ] Thêm tài sản vào `ops/assets.yaml`: `probe` (ip:cổng để biết máy đang chạy), `wazuh_agent`, `expected_logs` với `max_silence_min` cho nguồn ồn đều đặn (Security, Sysmon: 15; syslog firewall: 30), `null` cho nguồn chỉ có khi có sự việc.
- [ ] `python scripts/soc-healthcheck.py`: mọi mục của tài sản mới 🟢; Coverage không còn máy AD nằm ngoài inventory.
- [ ] Từ giờ agent offline ngoài bảo trì sẽ báo 100550 (L12). Hướng dẫn owner thủ tục [planned-maintenance.md](planned-maintenance.md).
- [ ] Lần backup kế tiếp (`soc-backup.py`) có cấu hình mới.

## 7. Bàn giao
- [ ] CHG cho toàn bộ thay đổi (GPO, agent group, decoder, rule, firewall), trạng thái Verified kèm bằng chứng bước 4–5.
- [ ] Ghi cho owner: nguồn nào được thu, use case nào được phát hiện, điểm mù đã biết, thủ tục bảo trì, kênh liên hệ SOC.
