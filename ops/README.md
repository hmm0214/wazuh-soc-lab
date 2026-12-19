# ops/ — vận hành lab theo quy trình của một MSSP


Khách hàng giả: **SOCLAB** (`soclab.internal` + DMZ). Bên cung cấp dịch vụ (MSSP): đội SOC của lab.

| Thư mục / file | Nội dung | Ai cập nhật |
|---|---|---|
| [assets.yaml](assets.yaml) | Tài sản trong phạm vi giám sát, owner, nguồn log dự kiến, mục tiêu uptime | Tay, mỗi khi có tài sản mới hoặc thay đổi |
| `inventory.md` | Trạng thái thật của agent và nguồn log | Sinh tự động bằng `scripts/soc-inventory.py` (inventory, chưa có) |
| [changes/](changes/) | Mỗi thay đổi một file `CHG-YYYYMMDD-NN.md`. Danh sách: [changes/README.md](changes/README.md) | Trước và sau khi thay đổi |
| [incidents/](incidents/) | Sự cố vận hành (mất log, agent offline, dịch vụ chết, lộ thông tin) và postmortem | Khi có sự cố |
| [templates/](templates/) | Mẫu change, incident, báo cáo | Hiếm khi |

## Quy trình một thay đổi (từ 2026-12-08)
1. Tạo `changes/CHG-YYYYMMDD-NN.md` từ [templates/change.md](templates/change.md), trạng thái **Draft**.
2. Người duyệt (chủ lab) đổi sang **Approved**. Chỉ thực hiện change đã Approved.
3. Backup trước khi làm (FW01: `scripts/opnsense-config.py` download; Wazuh: file trong `configs/wazuh/` đã nằm trong git).
4. Thực hiện → kiểm thử theo kế hoạch → **Verified** hoặc **Rolled back**.
5. Lưu bằng chứng, commit với số CHG trong commit message, cập nhật [changes/README.md](changes/README.md) và inventory nếu liên quan.

Ticket: GitHub Issues của repo (nhãn `change`, `ops-incident`, `request`, `drill`), sẽ bật khi bắt đầu cảnh báo mất log. Trước đó file trong `changes/` và `incidents/` là bản ghi chính.

## Ghi bù
Các bản ghi có nhãn **[GHI BÙ]** được viết sau khi việc đã làm (Phase 3 làm trước khi có quy trình). Thông tin lấy từ git log, docs và journal; không có phê duyệt trước thật. Ghi rõ như vậy để không giả vờ đã có quy trình từ đầu.
