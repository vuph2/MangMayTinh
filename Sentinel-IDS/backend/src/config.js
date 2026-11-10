'use strict';
/**
 * config.js — CAU HINH chung cua Backend (doc tu bien moi truong / file .env).
 *
 * Cho nguoi moi:
 *  - "Bien moi truong" (environment variable) la cac gia tri dat ben ngoai chuong trinh,
 *    vd: PORT=3000. Nho vay doi cau hinh ma KHONG phai sua code.
 *  - process.env.X doc bien X. Neu khong co -> dung gia tri mac dinh sau dau "||".
 *  - File .env (copy tu .env.example) duoc nap tu dong o ham loadEnv() ben duoi.
 */
const fs = require('fs');
const path = require('path');

// Nap file .env (khong can thu vien ngoai nhu dotenv).
// Moi dong dang KEY=VALUE -> dat vao process.env neu chua co san.
(function loadEnv() {
  const p = path.join(__dirname, '..', '.env');
  if (!fs.existsSync(p)) return;                                    // khong co .env -> bo qua
  for (const line of fs.readFileSync(p, 'utf8').split(/\r?\n/)) {   // tach tung dong (ho tro ca Windows \r\n)
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);       // regex bat "TEN = gia tri"
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^["']|["']$/g, ''); // bo dau nhay bao quanh
  }
})();

// Ham nho: doc bien kieu true/false. ('false','0','no','off' -> false)
const bool = (v, d) => v === undefined || v === '' ? d : !['false', '0', 'no', 'off'].includes(String(v).toLowerCase());
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, '..', 'data');   // noi luu du lieu JSON

module.exports = {
  PORT: parseInt(process.env.PORT, 10) || 3000,                   // cong cua API backend
  BIND_HOST: process.env.BIND_HOST || '127.0.0.1',                // 127.0.0.1 = chi may nay; 0.0.0.0 = moi may trong mang
  TUNNEL_BIND_HOST: process.env.TUNNEL_BIND_HOST || '127.0.0.1',  // host mo cac cong tunnel Gateway
  FRONTEND_PORT: parseInt(process.env.FRONTEND_PORT, 10) || 5173,
  // Danh sach "nguon" (origin) Frontend duoc phep goi API (CORS). Them https://... khi bat HTTPS.
  FRONTEND_ORIGINS: (process.env.FRONTEND_ORIGIN || 'http://localhost:5173,http://127.0.0.1:5173,https://localhost:5173,https://127.0.0.1:5173')
    .split(',').map(s => s.trim()).filter(Boolean),
  ADMIN_USERNAME: process.env.ADMIN_USERNAME || 'admin',
  ADMIN_PASSWORD: process.env.ADMIN_PASSWORD || 'admin1234',
  // true = moi lan khoi dong backend se ep tai khoan admin ve dung ADMIN_USERNAME / ADMIN_PASSWORD
  ADMIN_FORCE: bool(process.env.ADMIN_FORCE, true),
  APP_SECRET: process.env.APP_SECRET || '',                       // khoa ma hoa; trong = tu sinh data/secret.key
  DATA_DIR,
  // MOI: HTTPS cho chinh ung dung. HTTPS=true -> dung TLS_CERT/TLS_KEY (trong = tu tao chung chi tu ky bang openssl)
  HTTPS: bool(process.env.HTTPS, false),
  TLS_CERT: process.env.TLS_CERT || path.join(DATA_DIR, 'tls', 'cert.pem'),
  TLS_KEY: process.env.TLS_KEY || path.join(DATA_DIR, 'tls', 'key.pem'),
  TOKEN_TTL_SEC: 8 * 3600,               // phien thuong song 8 gio
  REMEMBER_TTL_SEC: 30 * 86400,          // phien "Ghi nho dang nhap" song 30 ngay (tu gia han khi con < 7 ngay)
  MAX_BODY: 1024 * 256,                  // gioi han kich thuoc body JSON thuong (256 KB)
  MAX_UPLOAD: 1024 * 1024 * 30,          // MOI: gioi han rieng cho upload pcap / file sao luu (30 MB, dang base64)
  MAX_ALERTS: 2000,                      // so canh bao toi da giu trong bo nho/file
  MAX_AUDIT: 5000                        // so dong nhat ky toi da
};
