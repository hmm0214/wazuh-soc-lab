# SOP — Thay đổi luật firewall FW01

**Khi nào dùng:** cần mở một luồng mới giữa các vùng (ví dụ client của một công cụ mới gọi về vùng SOC), đóng một luồng, hoặc sửa luật đang có.

**Nguyên tắc:** mở hẹp nhất có thể (một vùng nguồn, một IP đích, một cổng, TCP), mô tả luật nói rõ mục đích, luật chặn mặc định của vùng giữ nguyên ở cuối. Mọi thay đổi có CHG (`ops/templates/change.md`) trước khi làm.

## 1. Chuẩn bị
1. Ghi trong CHG: vùng nguồn, đích (IP:cổng), giao thức, lý do, người duyệt, cách rollback. Đối chiếu `docs/ip-plan.md` (bảng luồng được phép).
2. Chọn số thứ tự (`sequence`) theo vùng: CORP 1xx, DMZ 2xx, SOC 3xx…, đặt **trên** luật chặn của vùng đó.
3. Sao lưu cấu hình đang chạy:
   ```
   python scripts/opnsense-config.py download ~/soclab-backups/fw01/config-before-CHG-<id>.xml
   ```

## 2. Thực hiện (API, không sửa tay trên GUI)
```
python scripts/opnsense-config.py api firewall/filter/add_rule @rule.json
python scripts/opnsense-config.py api firewall/filter/apply "{}"
```
`rule.json` chứa `{"rule": {"enabled": "1", "sequence": "105", "action": "pass", "interface": "opt1", "ipprotocol": "inet", "protocol": "TCP", "source_net": "opt1", "destination_net": "10.10.30.20", "destination_port": "8000", "description": "CORP -> Velociraptor frontend (SOAR01:8000)"}}`. API trả `uuid` của luật: ghi vào CHG để rollback.

## 3. Kiểm thử (cả chiều được mở lẫn chiều phải vẫn chặn)
1. Từ một máy trong vùng nguồn: cổng vừa mở phải kết nối được (`Test-NetConnection IP -Port N` trên Windows, `nc -zv IP N` trên Linux).
2. Các cổng khác của cùng đích phải vẫn bị chặn (thử ít nhất 3 cổng đang mở ở đích nhưng không thuộc luật mới).
3. `python scripts/wazuh-alerts.py --since 15m --rule 100311` (DMZ → SOC bị chặn) và 100310 (DMZ → CORP): chỉ có các lần thử chặn có chủ đích.
4. Bộ test vùng: `scripts/test-firewall-from-corp.ps1` phải đạt như trước.
5. Xuất cấu hình mới đã che bí mật vào `configs/opnsense/` khi gộp nhiều thay đổi (`scripts/opnsense-sanitize.py`).

## 4. Rollback
`python scripts/opnsense-config.py api firewall/filter/del_rule/<uuid> "{}"` rồi `apply`. Nếu nhiều luật cùng hỏng: `python scripts/opnsense-config.py restore <bản sao lưu ở bước 1>`.

## 5. Đóng
Cập nhật `docs/ip-plan.md` (bảng luồng), monitor Uptime Kuma nếu luồng là một dịch vụ (`assets.yaml` trường `uptime`), CHG → Verified kèm kết quả kiểm thử.

## Đã làm thật
- CHG-20261208-05: luật laptop → KALI01:22; kiểm chiều chặn 10/10.
- CHG-20261215-03: seq 105 CORP và seq 205 DMZ → SOAR01:8000 qua API; từ WS01 chỉ 8000 mở, 8889/8001/443/22/3001/3005 vẫn bị chặn.
