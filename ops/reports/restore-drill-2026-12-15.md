# Restore drill — 2026-12-15

Bản backup: `2026-12-15_0654` (manifest: 5 mục). Bắt đầu thử: 2026-12-15 06:59 (+07). Công cụ: `scripts/soc-restore-drill.py`. Khôi phục vào vùng tạm cạnh hệ thống đang chạy; không ghi đè cấu hình thật.

## Kết quả

| Phần | RTO đo được | Kết quả |
|---|---|---|
| SIEM01 | 2 s | đạt |
| SOAR01 | 28 s | đạt |
| FW01 | 1 s | đạt |

**RPO:** bản backup 5 phút tuổi lúc thử. Lịch backup hằng ngày 20:00 (CHG-20261214-04) nên RPO thiết kế ≤ 24 giờ khi lab chạy; dữ liệu đổi sau bản backup là phần sẽ mất (bảng chi tiết bên dưới).

## SIEM01

| Bước | | Chi tiết | Thời điểm |
|---|---|---|---|
| giải nén vào /tmp/restore-drill | ✅ | var/ossec/etc + api/configuration | 1 s |
| `wazuh-analysisd -t` trên ossec.conf khôi phục | ✅ | exit 0 | 2 s |
| khác biệt với /var/ossec/etc đang chạy | ✅ | 0 file | 2 s |
| client.keys trùng bản đang chạy | ✅ | agent kết nối lại không cần đăng ký lại | 2 s |
| policy ISM trùng bản đang chạy | ✅ | states giống nhau | 2 s |

## SOAR01

| Bước | | Chi tiết | Thời điểm |
|---|---|---|---|
| container PostgreSQL tạm (cùng image IRIS DB, không mạng) | ✅ | ghcr.io/dfir-iris/iris-db:v3.0.0-beta.1 | 15 s |
| pg_restore | ✅ | rc=0 | 22 s |
| số dòng mọi bảng: bản khôi phục so với iris_db đang chạy | ✅ | 133 bảng, cases 45/45; khớp hết | 26 s |
| case mới nhất và case đang mở trong bản khôi phục | ✅ | max id | đang mở = 72|3 | 27 s |
| workflow Shuffle trong bản export so với API | ✅ | Wazuh alert triage (1 action) | 28 s |

## FW01

| Bước | | Chi tiết | Thời điểm |
|---|---|---|---|
| config.xml của bản backup đọc được | ✅ | luật filter 13, alias 4, user 1 | 0 s |
| so với cấu hình đang chạy | ✅ | giống nhau | 1 s |

## Phạm vi

- Đo thời gian khôi phục **dữ liệu và cấu hình** vào một hệ thống còn sống. Không đo thời gian dựng lại máy từ đầu (OVA/autoinstall): lab không đủ RAM để chạy một SIEM01 thứ hai.
- Alert trong indexer không nằm trong backup (chỉ cấu hình); mất SIEM01 là mất alert cũ, chấp nhận ở lab.
