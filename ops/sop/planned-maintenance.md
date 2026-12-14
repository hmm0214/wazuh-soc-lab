# SOP — Bảo trì có kế hoạch (tắt / suspend / bật lại một máy được giám sát)

**Khi nào dùng:** trước khi tắt, suspend hay reboot có chủ đích một tài sản trong `ops/assets.yaml` (trong lab: luân phiên RAM giữa các VM).

**Vì sao:** agent offline ngoài bảo trì là sự cố mất log: rule 100550 (L12) mở case High và gửi chat sau 15 phút. Bảo trì đã ghi trước thì 100552 (L3) chỉ lưu lại, health check báo 🟡 thay vì 🔴. Health check và SIEM cùng đọc một nguồn: trường `maintenance` trong `assets.yaml`.

## Trước khi tắt

1. Kiểm máy không đang là bằng chứng của một case mở trong IRIS (đang điều tra thì không suspend).
2. Đánh dấu bảo trì (sửa `assets.yaml`, đồng bộ danh sách trên SIEM01, manager restart khoảng 10 giây; tạm dừng monitor Uptime Kuma của máy nếu SOAR01 đang chạy):
   ```
   python scripts/wazuh-maintenance.py set WS01 "Luân phiên RAM" [--change CHG-YYYYMMDD-NN]
   ```
   Bảo trì kéo dài hoặc có đổi cấu hình thì mở CHG và ghi mã CHG vào lệnh.
3. Tắt hoặc suspend máy. Với FW01: tắt từ console/GUI (option 5), không dùng tắt cứng.

## Trong khi tắt
- Health check báo máy 🟡 "đang bảo trì", nguồn log của máy "không đo".
- Thời gian máy tắt là khoảng trống giám sát có chủ đích. Báo cáo tháng (báo cáo tháng) tính các khoảng này.

## Sau khi bật lại

1. Chờ agent về Active (`agent_control -l` trên SIEM01, hoặc mục Agent của health check).
2. Bỏ đánh dấu:
   ```
   python scripts/wazuh-maintenance.py clear WS01
   ```
3. Chờ khoảng 5 phút cho đồng hồ đồng bộ (xem [time-skew.md](time-skew.md)), rồi chạy `python scripts/soc-healthcheck.py`. Máy, agent, nguồn log và thời gian phải 🟢.
4. Máy riêng:
   - SOAR01: watchdog tự sửa mạng Docker trong khoảng 3 phút và tự backfill các alert bị lỡ (CHG-20261212-05, CHG-20261213-02).
   - WEB01: nếu Juice Shop không trả lời, `systemctl restart docker && docker start juice-shop`.

## Quên đánh dấu
100550 mở case High. Xử lý: xác nhận máy tắt có chủ đích → đóng case với kết luận "Benign: bảo trì không đánh dấu", chạy `set` cho máy đó, ghi nhận xét vào báo cáo tháng. Một case như vậy cho thấy cảnh báo hoạt động, không phải lỗi của rule.
