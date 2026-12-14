# SOP — Lệch giờ hệ thống

**Khi nào dùng:** health check báo 🟡/🔴 ở nhóm "Thời gian"; Kerberos lỗi (`KRB_AP_ERR_SKEW`); mốc thời gian trong log không khớp giữa các máy; sau khi resume một VM đã suspend lâu.

**Vì sao quan trọng:** Kerberos từ chối khi lệch > 5 phút. Alert Wazuh mang `timestamp` lúc manager nhận nên vẫn đúng, nhưng giờ *bên trong* sự kiện (`systemTime` Windows, header syslog, `timestamp` của EVE Suricata) là giờ của máy nguồn. Lệch giờ làm sai timeline điều tra.

**Ngưỡng (`scripts/soc-healthcheck.py`):** 🟢 ≤ 10 s, 🟡 ≤ 120 s, 🔴 > 120 s so với laptop.

## Các kiểu đã gặp

| Máy | Hiện tượng | Nguyên nhân | Nguồn |
|---|---|---|---|
| DC01 | Giờ nhảy qua lại giữa ngày cũ và ngày đúng mỗi 1–2 phút sau resume | w32time giữ trạng thái trước suspend; lệch > `MaxPosPhaseCorrection` (48 giờ) nên từ chối chỉnh (Time-Service 34); Secure Time Seeding bật | CHG-20261212-02 |
| WEB01, FW01 | Sau reboot lệch +7 giờ khoảng 1 phút | RTC của VMware theo giờ địa phương, hệ điều hành coi là UTC | lab-journal 2026-12-07 |
| FW01 | Sau resume chậm ~18,5 giờ, tự đúng sau ~5 phút | Đồng hồ đứng trong lúc suspend; ntpd chỉnh sau khi liên lạc được nguồn | CHG-20261214-01 |
| FW01 | Sau resume chậm 5,2 giờ, **sau hơn 1 giờ vẫn chưa tự đúng** (ntpd mới có 3 mẫu) | Như trên; thời gian ntpd tự chỉnh không ổn định | Health check theo lịch 2026-12-14 17:18 |
| SIEM01 | `NTPSynchronized=no` vài phút đầu sau resume | chrony chưa chọn được nguồn | CHG-20261214-01 |

## Các bước

1. **Đo:** `python scripts/soc-healthcheck.py --stdout`, xem nhóm "Thời gian". Lệch theo giờ (không phải giây) gần như luôn là đồng hồ đứng khi suspend hoặc nhầm UTC/giờ địa phương.
2. **Vừa resume?** Linux và DC01 thường tự đúng trong vài phút: chờ 5 phút rồi đo lại, về 🟢 thì ghi vào báo cáo. FW01 thì sửa ngay (bước 3), vì có lần hơn 1 giờ vẫn chưa tự đúng.
3. **Vẫn lệch, theo từng máy:**
   - Windows (DC01, WS01): `w32tm /query /status`, `w32tm /query /source`; xem Event Log System, nguồn Time-Service (event 34/36/129). Sửa: `w32tm /resync /force`. Nếu event 34 (lệch quá giới hạn) trên DC thì áp dụng cấu hình của CHG-20261212-02 (`UtilizeSslTimeData=0`, phase correction không giới hạn, peer NTP thủ công), restart `w32time`. WS01 lấy giờ từ DC01, nên sửa DC01 trước.
   - FW01 (OPNsense): `ntpq -pn` (cột `reach` = 0 nghĩa là chưa liên lạc được nguồn nào). Sửa ngay, không chờ ntpd tự chỉnh: `python scripts/labssh.py fw01 "pluginctl -s ntpd restart"` (ntpd chạy với `-g`: sau khi pool trả đủ mẫu, thường ~3 phút, nhảy giờ một lần). `configctl ntpd restart` không tồn tại trên OPNsense 26.7. Kiểm WAN và DNS của FW01 nếu `reach` vẫn bằng 0.
   - Linux (SIEM01, WEB01, SOAR01): `timedatectl`, `chronyc -n sources` (cần một dòng `^*`). Sửa: `chronyc makestep`.
4. **Đo lại** bằng health check; mục "Thời gian" phải 🟢.
5. **Đánh giá ảnh hưởng tới log:** xác định khoảng thời gian máy bị lệch. Sự kiện trong khoảng đó có giờ nội bộ sai: khi dựng timeline, dùng `timestamp` của Wazuh (giờ nhận) cho khoảng này và ghi chú vào case liên quan.
6. **Ghi lại:** nếu phải đổi cấu hình (w32time, NTP) thì mở CHG. Nếu lệch đã làm hỏng một việc (Kerberos lỗi, timeline sai trong case) thì mở OPS-INC.

## Phòng ngừa
- Sau khi bật lại lab, chạy health check **trước** khi tái hiện tấn công hay đọc timeline.
- DC01 là nguồn giờ của domain: kiểm DC01 đầu tiên.
