# Phase 3 — Network detection

**Mục tiêu:** phát hiện tấn công ở tầng mạng, không chỉ trên endpoint.

## Checklist
- [ ] OPNsense: **Services → Intrusion Detection** bật Suricata ở chế độ IDS (chưa IPS) trên CORP, DMZ, ATTACK
- [ ] Tải ruleset **ET Open**, bật nhóm: scan, exploit, web_server, malware, policy
- [ ] Đẩy log Suricata (EVE JSON) về Wazuh qua syslog → decoder Suricata có sẵn của Wazuh
- [ ] (Tùy chọn) Zeek trên VM nhỏ với NIC ở chế độ promiscuous (VMware: cho phép trong `.vmx`)
- [ ] Học Wireshark: mở pcap mẫu từ malware-traffic-analysis.net, nhận diện C2 beacon, DNS lạ

## Kiểm chứng
- [ ] `nmap -sS` từ KALI01 vào CORP → alert ET SCAN trên Wazuh
- [ ] Brute force SSH vào WEB01 (hydra) → alert từ cả Suricata lẫn auth.log
- [ ] Tải EICAR test file qua HTTP → alert

## Deliverable
- [ ] Bảng so sánh: tấn công nào chỉ thấy ở network, chỉ thấy ở endpoint, thấy ở cả hai
