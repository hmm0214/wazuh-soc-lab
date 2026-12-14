# IP plan & quy ước đặt tên

## Domain
| Mục | Giá trị |
|---|---|
| AD DNS name | `soclab.internal` (`.internal` là TLD dành riêng cho mạng nội bộ — không dùng `.local` vì xung đột mDNS) |
| NetBIOS | `SOCLAB` |
| Gateway mọi subnet | `.254` (OPNsense). Không dùng `.1` vì VMware gán `.1` cho card ảo của máy host |

## Mạng ảo VMware
VMware trên Windows chỉ hỗ trợ VMnet0–19, nên số VMnet (10–13) khác với octet thứ 3 của subnet (10/20/30/40). Tạo tự động: [scripts/setup-vmnets.ps1](../scripts/setup-vmnets.ps1).

| VMnet | Zone | Subnet | Loại | Host adapter | DHCP VMware |
|---|---|---|---|---|---|
| VMnet8 | WAN | (NAT mặc định) | NAT | có | có |
| VMnet10 | CORP | 10.10.10.0/24 | Host-only | **tắt** | **tắt** |
| VMnet11 | DMZ | 10.10.20.0/24 | Host-only | **tắt** | **tắt** |
| VMnet12 | SOC | 10.10.30.0/24 | Host-only | **bật** (host = 10.10.30.1, để mở Wazuh dashboard từ Windows) | **tắt** |
| VMnet13 | ATTACK | 10.10.40.0/24 | Host-only | **tắt** | **tắt** |

## Máy ảo
| Hostname | Zone | IP | OS | vCPU | RAM | Disk | Phase |
|---|---|---|---|---|---|---|---|
| FW01 | tất cả | WAN: DHCP · .254 mỗi zone | OPNsense 26.7 | 2 | 2 GB | 20 GB | 1 |
| DC01 | CORP | 10.10.10.10 | Windows Server 2022 Std Eval (Desktop) | 2 | 3 GB | 60 GB | 1 |

MAC cố định của FW01 (để nhận đúng card trong OPNsense): `00:50:56:3A:00:01` WAN · `:00:30` SOC · `:00:10` CORP · `:00:20` DMZ · `:00:40` ATTACK. DC01: `00:50:56:3A:10:10`.
| WS01 *(VM có sẵn `WIN11-ENDPT01`)* | CORP | 10.10.10.21 | Windows 11 Enterprise Eval | 2 | 4 GB | 64 GB | 1 |
| WS02 | CORP | 10.10.10.22 | Windows 11 (tùy chọn) | 2 | 3 GB | 64 GB | 4+ |
| WEB01 | DMZ | 10.10.20.10 | Ubuntu Server 24.04 | 1 | 1 GB | 20 GB | 2 |
| SIEM01 *(VM có sẵn `SOC-WAZUH01`)* | SOC | 10.10.30.10 | Wazuh 4.14.8 OVA (Amazon Linux 2023) | 4 | 8 GB | 50 GB | 1 |
| SOAR01 | SOC | 10.10.30.20 | Ubuntu Server 24.04 | 2 | 4 GB | 40 GB | 6 |
| KALI01 | ATTACK | 10.10.40.10 | Kali Linux | 2 | 2 GB | 40 GB | 4 |

DHCP của OPNsense (cho máy mới/test): `.100–.200` trong mỗi zone.

**VM có sẵn trước khi bắt đầu lab** (đang ở VMnet1 `192.168.216.0/24`): `SOC-WAZUH01` (.128) và `WIN11-ENDPT01` (.129). Cả hai sẽ được chuyển sang IP plan này ở [Phase 1 – Bước 6](phase-01-network-ad.md#bước-6--đưa-2-vm-có-sẵn-vào-mạng-mới). Không dùng tên host SIEM01/WS01 trong VM — tên trong cột Hostname chỉ là vai trò; tên máy thật giữ nguyên `wazuh-server` và `WIN11-ENDPT01`.

## Profile chạy (32 GB RAM)
| Profile | VM bật | RAM ước tính |
|---|---|---|
| Core | FW01, SIEM01, DC01, WS01 | ~17 GB |
| Attack | Core + WEB01 + KALI01 | ~20 GB |
| Full SOC | Attack + SOAR01 | ~24 GB |

Nếu máy chậm: giảm SIEM01 xuống 6 GB, WS01 xuống 3 GB.

## Ma trận firewall (OPNsense)
| Từ \ Đến | CORP | DMZ | SOC | ATTACK | Internet |
|---|---|---|---|---|---|
| CORP | — | HTTP/HTTPS | Wazuh 1514/1515, Velociraptor 10.10.30.20:8000 | ❌ | ✅ |
| DMZ | ❌ | — | Wazuh 1514/1515, Velociraptor 10.10.30.20:8000 | ❌ | ✅ (update) |
| SOC | ✅ (quản trị, IR) | ✅ | — | ❌ (trừ laptop 10.10.30.1 → KALI01 TCP 22) | ✅ |
| ATTACK | ✅ *(cố ý cho phép để mô phỏng tấn công)* | ✅ | ❌ | — | ✅ |

Ghi chú: ATTACK → CORP được mở để giả lập attacker đã vào được mạng nội bộ. Khi không tấn công, tắt KALI01.

Velociraptor (CHG-20261215-03): client trên DC01, WS01, WEB01 gọi về frontend SOAR01 TCP 8000 (luật seq 105 CORP, 205 DMZ). GUI 8889 và API 8001 không mở cho CORP/DMZ. Kiểm 2026-12-15 từ WS01: 10.10.30.20:8000 mở; 8889, 8001, 443, 22, 3001, 3005 bị chặn.

Ngoại lệ duy nhất của SOC → ATTACK: laptop quản trị 10.10.30.1 SSH vào KALI01 (10.10.40.10:22) để chạy kịch bản tấn công; luật nằm trên luật chặn SOC → ATTACK (CHG-20261208-05). Kiểm 2026-12-15: laptop → KALI01:22 mở; SIEM01 → KALI01:22 bị chặn; KALI01 → SIEM01 (22, 443, 514, 1514), SOAR01 (443, 3005), FW01 (22, 443), laptop đều bị chặn; KALI01 → Internet mở.
