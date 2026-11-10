# Sentinel IDS — Ứng dụng Desktop (cài đặt như app bình thường)

Thư mục này biến Sentinel IDS thành **một ứng dụng desktop cài đặt được** (file `.exe` cho Windows, `.dmg` cho macOS, `.AppImage`/`.deb` cho Linux). Người dùng chỉ cần **bấm icon** để chạy — không cần mở VS Code hay gõ lệnh. Bên trong, app vẫn tự khởi động Backend (API, cổng 3000) và Frontend (UI, cổng 5173) y như khi chạy trong VS Code, nên **mọi chức năng (Internet, SSH, Wazuh, gateway…) hoạt động bình thường**.

> Công nghệ: **Electron** (Chromium + Node.js) đóng gói bằng **electron-builder**.

## 1. Chạy thử (dev) — xem app desktop ngay trên máy
```bash
# 1) Cài thư viện backend một lần (nếu chưa):  cd ../backend && npm install
cd desktop
npm install          # tải Electron + electron-builder (vài trăm MB, chỉ lần đầu)
npm start            # mở cửa sổ ứng dụng Sentinel IDS
```
Cửa sổ sẽ hiện "Đang khởi động…" vài giây rồi vào thẳng giao diện (đăng nhập `admin` / `admin1234`).

## 2. Đóng gói thành file cài đặt (để tải về & cài như app khác)
```bash
cd desktop
npm install
npm run dist           # tạo bản cài cho HỆ ĐIỀU HÀNH ĐANG DÙNG
# hoặc chỉ định nền tảng:
npm run dist:win       # Windows  -> dist/Sentinel IDS Setup x.y.z.exe
npm run dist:mac       # macOS    -> dist/Sentinel IDS-x.y.z.dmg
npm run dist:linux     # Linux    -> dist/Sentinel IDS-x.y.z.AppImage (+ .deb)
```
File cài đặt nằm trong `desktop/dist/`. Gửi file đó cho người dùng; họ cài như phần mềm thông thường, có **shortcut ngoài desktop** và trong menu Start/Applications.

> **Lưu ý về nền tảng:** mỗi hệ điều hành nên được build **trên chính nó** (build `.exe` trên Windows, `.dmg` trên macOS). Build chéo cần cấu hình thêm (wine/mono cho Windows từ Linux).

## 3. App lưu dữ liệu ở đâu?
Để không mất dữ liệu khi cập nhật app, dữ liệu (users, VM, cảnh báo, `secret.key`…) được lưu trong thư mục **userData** của hệ điều hành:
- Windows: `%APPDATA%\Sentinel IDS\data`
- macOS: `~/Library/Application Support/Sentinel IDS/data`
- Linux: `~/.config/Sentinel IDS/data`

## 4. Đổi icon
Thay `assets/icon.png` (512×512) — và `assets/icon.ico` (Windows), `assets/icon.icns` (macOS) nếu muốn icon đẹp cho từng nền tảng. Đã có sẵn `assets/icon.svg`/`icon.png` làm mẫu.

## 5. So sánh 3 cách chạy
| Cách | Dành cho | Ưu điểm |
|---|---|---|
| **VS Code** (`start.bat`/`start.sh`) | Lập trình, debug | Sửa code thấy ngay, xem log 2 cửa sổ |
| **Docker** (`docker compose up`) | Chạy trên server/máy khác | Đồng nhất môi trường, không cần cài Node |
| **Desktop app** (thư mục này) | Người dùng cuối | Cài & chạy bằng 1 cú bấm, có icon, tự chạy nền |

## 6. Khắc phục sự cố
| Triệu chứng | Cách xử lý |
|---|---|
| App báo "Không khởi động được máy chủ nền" | Cổng 3000 hoặc 5173 đang bị chiếm → đóng tiến trình đang dùng cổng đó rồi mở lại app |
| Build lỗi thiếu Node | Cài Node.js ≥ 18 trước khi `npm install` |
| macOS báo "app chưa xác minh" | Chuột phải → Open (lần đầu), hoặc ký (code-sign) nếu phát hành rộng |
