# Changelog – Sentinel IDS

All notable changes to this project are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [V3.0] – 2026-11-10

### Added (chức năng mới)
- **Kiểm tra kết nối (IP / Domain)**: người dùng tự thêm IP riêng hoặc tên miền máy chủ, kiểm tra theo **4 bước có pop-up động** (DNS → Ping → TCP → HTTP/TLS, kèm hạn chứng chỉ). Có "kiểm tra nhanh" gõ thẳng IP/domain.
- **Trung tâm thông báo (Notification Hub)** — chống tràn khi *gửi tin* (12 cơ chế theo tài liệu): lọc theo mức độ, **leo thang**, **tóm tắt (digest)**, **định tuyến** (gửi đúng người theo loại/mức), **hàng đợi + gửi lại (retry)**, **giới hạn tần suất** theo người nhận & theo tài khoản gửi, **lưu trữ bền vững + nhật ký gửi**, **lọc nội dung nhạy cảm**, **bảo vệ thông tin gửi mail** (TLS bắt buộc), **danh sách bỏ qua + chế độ bảo trì**, **thông báo hết sự cố (recovery)**, **tuỳ chỉnh theo từng người dùng** (kênh, loại, giờ yên lặng).
- **Kênh Discord & Slack** (webhook) song song Telegram & Email.
- **Phân tích PCAP**: đọc file `.pcap`/`.pcapng` ngay trên máy chủ (không cần thư viện ngoài) → top IP/cổng/cuộc trò chuyện + phát hiện nghi vấn quét cổng / SYN flood / ICMP flood. Kéo-thả file.
- **So sánh Snort vs Suricata**: dán/đọc log hai IDS, ghép theo SID (trùng / riêng mỗi bên) + bảng so sánh tính năng.
- **Chặn IP qua Wazuh Active Response** (ngoài iptables qua SSH): chọn chế độ `ssh` / `wazuh` / cả hai.
- **Sao lưu & Khôi phục**: đóng gói toàn bộ dữ liệu thành 1 file `.sentinel-backup` (tuỳ chọn mật khẩu bảo vệ `secret.key`); sao lưu **tự động** định kỳ, chọn phần cần khôi phục.
- **Đóng gói thành ứng dụng desktop** (Electron): cài như app bình thường (`.exe`/`.dmg`/`.AppImage`) — xem `desktop/`. **Docker Compose** để chạy 1 lệnh — xem `docker-compose.yml`.
- **HTTPS cho chính ứng dụng** (tự tạo chứng chỉ tự ký nếu cần).

### Changed / Improved
- **Hiệu năng**: backend tự **nén gzip** phản hồi lớn (tải danh sách cảnh báo nhanh hơn nhiều); file dữ liệu lớn ghi JSON gọn; gộp ghi đĩa (debounce) → nhẹ & nhanh hơn bản trước.
- **"Ghi nhớ đăng nhập"**: thêm **gia hạn trượt** — phiên có tick sẽ không bị đăng xuất khi đang dùng; kiểm thử xác nhận *giữ đăng nhập qua restart backend*, *phiên không tick bị bỏ khi đóng/chạy lại*, *đăng xuất thu hồi ngay*.
- **Animation** nhẹ nhàng cho toàn giao diện (hiện trang, modal, toast, hàng bảng, pop-up kiểm tra) — tôn trọng `prefers-reduced-motion`.
- **Chú thích tiếng Việt cho người mới** ở mọi file mới (backend & frontend) và README viết lại.
- Bổ sung `test/test_v3_features.js` (**20 kiểm thử** cho các chức năng mới). Tổng kiểm thử: **70 + 8 + 20 đạt**.

---

## [V2.2] – 2026-11-06

### Added (chức năng blue-team mới)
- **Chạy kịch bản tấn công từ web** (Nmap, Hydra, sqlmap, hping3, curl) từ VM `attacker`, kèm **đo hiệu quả phát hiện** tự động (TP, số cảnh báo, độ trễ).
- **Gom cảnh báo thành sự cố + dòng thời gian** theo IP nguồn; **thống kê chi tiết** (top IP, top chữ ký, theo giờ) và **ánh xạ MITRE ATT&CK**.
- **Đọc `eve.json`** của Suricata (nhiều trường hơn `fast.log`), tự nhận diện theo `logPath`.
- **Chống tràn cảnh báo**: gộp cảnh báo cùng IP+loại theo tần suất thành 1 cảnh báo đại diện có bộ đếm (cấu hình trong *Cài đặt hệ thống*).
- **Báo cáo theo khoảng thời gian** (Từ/Đến + nút nhanh) với biểu đồ, **xuất CSV và PDF**.
- **Gửi Email cảnh báo (SMTP)** song song Telegram — tự viết SMTP qua `net`/`tls`, không thêm thư viện (hỗ trợ STARTTLS 587 / TLS 465, nút gửi email thử).
- **Danh sách trắng (Whitelist)** IP/SID để giảm báo động giả.

### Fixed
- Sửa xung đột `window.Views.reports` bị định nghĩa trùng ở `account.js` khiến trang **Báo cáo mới** (thống kê/MITRE) bị ghi đè bởi bản cũ — nay `reports.js` là trang Báo cáo duy nhất.
- Sửa tiêu đề thẻ "Top 10…" hiển thị lỗi `[object SVGSVGElement]` do nối chuỗi với phần tử icon.
- Căn giữa lại nút **"Áp dụng"** theo chiều dọc so với ô lịch "Đến" trên thanh chọn khoảng thời gian.

### Changed
- Gỡ bản ứng dụng cũ trùng lặp (`public/` + `server/`) khỏi gói, chỉ giữ ứng dụng hiện hành `Sentinel-IDS/` (giữ `.git` để push lên GitHub).
- Thêm **chú thích tiếng Việt cho người mới** ở đầu mỗi file và tại các đoạn logic khó; viết lại README hướng dẫn chạy + giải thích mọi chức năng.
- Bổ sung `test/test_new_features.js` (8 kiểm thử cho các chức năng mới). Toàn bộ kiểm thử: **70 + 8 đạt**.

---

## [V1.3] – 2026-10-22

### Merged
- Pulled teammate's **V1.2** refactor (`feat: Update the whole code [ V1.2 ]`, commit `9ac4e82`) into the local `main` branch via a clean fast-forward merge.
- No merge conflicts – working tree was clean after discarding stale runtime data files (`server/data/agents.json`, `server/data/alerts.json`) that are no longer part of the V1.2 project structure.

### Changed
- Bumped backend `package.json` version from `2.0.0` → `2.1.0` to track this integration point.

### Project structure after V1.3
```
Sentinel-IDS/
├─ backend/             # Node.js API server (port 3000)
│  ├─ server.js
│  ├─ src/auth.js · config.js · http.js
│  ├─ src/db/store.js
│  ├─ src/routes/index.js
│  ├─ src/security/crypto.js
│  ├─ src/services/   alerts · audit · blocklist · events · monitor
│  │                  portpolicy · rules · sensors · settings · ssh
│  │                  telegram · terminals · tools · tunnels · users · vms · wazuh
│  ├─ test/selftest.js
│  └─ data/            (runtime – gitignored)
├─ frontend/            # Vanilla HTML/CSS/JS UI (port 5173)
│  ├─ index.html · serve.js · css/style.css
│  └─ js/  api · app · config · sound · ui
│         views/  account · admin · alerts · dashboard · gateway · ports · security
├─ scripts/
│  ├─ eve_forwarder.py  # Streams Suricata fast.log via SSH → backend /api/alerts
│  └─ block_ip.sh       # Manual IP block helper
├─ docs/LAB_SETUP.md
├─ start.bat / start.sh
├─ CHANGELOG.md         ← this file (added in V1.3)
└─ README.md
```

---

## [V1.2] – 2026-10-22

### Added (teammate's contribution)
- Full project restructure under `Sentinel-IDS/` (52 new files, 4 011 insertions).
- Modular backend: auth (JWT + scrypt), AES-256-GCM VM password encryption, SSH host-key TOFU.
- Gateway with SSH tunnelling, multi-tool dropdown (Wazuh, OpenSearch, DVWA, SSH Terminal, custom TCP, etc.).
- Real-time Suricata log streaming (SSH `tail -F fast.log`), Wazuh API/Indexer integration.
- Telegram bot notifications (real API calls).
- Admin panel: user management, VM management, Suricata rule deployment, IP blocklist (iptables via SSH), audit log, system settings.
- Port management with per-user port ranges and probe feature.
- `start.bat` / `start.sh` one-click launcher.
- Self-test suite (`backend/test/selftest.js`, 58 checks).
- `docs/LAB_SETUP.md` for VM preparation guide.

### Removed
- All mock data, random alert generators, hard-coded credentials, localStorage stubs.

---

## [V1.1] – Earlier

- Automatic live SSH Suricata log streamer from Victim VM.
- Removed all mock alerts / generators for 100 % real-world data.
- Real-time agent status sync via SSE/polling.

---

## [V1.0] – Initial

- Complete Sentinel IDS dashboard, attack simulator, and lab setup for the MMT project.
