'use strict';
/**
 * main.js — Tien trinh CHINH cua ung dung desktop (Electron).
 *
 * Y tuong (cho nguoi moi):
 *  - Electron = Chromium (trinh duyet) + Node.js dong goi thanh 1 ung dung cai dat duoc (.exe/.dmg/.AppImage).
 *  - Thay vi mo VS Code roi chay 2 lenh, ung dung nay TU khoi dong Backend (API 3000) va Frontend (UI 5173)
 *    o nen (child process), roi mo 1 CUA SO hien giao dien giong het khi chay trong trinh duyet.
 *  - Nho vay nguoi dung chi can bam icon la chay — van ket noi Internet, SSH, Wazuh... binh thuong,
 *    vi ben trong van la dung Backend/Frontend Node.js nhu cu.
 *
 * Khi dong app -> tu tat ca 2 tien trinh con (khong de "treo" cong).
 */
const { app, BrowserWindow, Menu, shell, dialog } = require('electron');
const { spawn } = require('child_process');
const path = require('path');
const http = require('http');
const fs = require('fs');

const BACKEND_PORT = 3000;
const FRONTEND_PORT = 5173;
// Khi dong goi (packaged), ma nguon nam trong resources/app.asar.unpacked; khi chay dev thi o thu muc cha.
const ROOT = app.isPackaged ? path.join(process.resourcesPath, 'app') : path.join(__dirname, '..');
const BACKEND_DIR = path.join(ROOT, 'backend');
const FRONTEND_DIR = path.join(ROOT, 'frontend');
// Luu du lieu vao thu muc userData cua he dieu hanh (vd ~/.config/Sentinel IDS) -> khong mat khi cap nhat app
const DATA_DIR = path.join(app.getPath('userData'), 'data');

let backend = null, frontend = null, win = null;

// Khoi dong 1 tien trinh Node (server) va dinh kem log vao console cua app
function startNode(dir, env) {
  const p = spawn(process.execPath, ['server.js'], {
    cwd: dir,
    env: { ...process.env, ...env, ELECTRON_RUN_AS_NODE: '1' },   // chay file nhu Node thuan
    stdio: ['ignore', 'pipe', 'pipe']
  });
  p.stdout.on('data', d => process.stdout.write('[' + path.basename(dir) + '] ' + d));
  p.stderr.on('data', d => process.stderr.write('[' + path.basename(dir) + '] ' + d));
  return p;
}
// Frontend dung serve.js (khong phai server.js)
function startFrontend() {
  const p = spawn(process.execPath, ['serve.js'], {
    cwd: FRONTEND_DIR,
    env: { ...process.env, ELECTRON_RUN_AS_NODE: '1', PORT: String(FRONTEND_PORT), HOST: '127.0.0.1', API_BASE: `http://127.0.0.1:${BACKEND_PORT}/api` },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  p.stdout.on('data', d => process.stdout.write('[frontend] ' + d));
  p.stderr.on('data', d => process.stderr.write('[frontend] ' + d));
  return p;
}

// Doi 1 cong HTTP san sang (thu lai nhieu lan) truoc khi mo cua so
function waitForServer(port, tries = 60) {
  return new Promise((resolve, reject) => {
    const tryOnce = n => {
      const req = http.get({ host: '127.0.0.1', port, path: '/' }, res => { res.resume(); resolve(true); });
      req.on('error', () => n <= 0 ? reject(new Error('timeout cong ' + port)) : setTimeout(() => tryOnce(n - 1), 500));
    };
    tryOnce(tries);
  });
}

async function createWindow() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  backend = startNode(BACKEND_DIR, { PORT: String(BACKEND_PORT), BIND_HOST: '127.0.0.1', DATA_DIR,
    FRONTEND_ORIGIN: `http://localhost:${FRONTEND_PORT},http://127.0.0.1:${FRONTEND_PORT}` });
  frontend = startFrontend();

  win = new BrowserWindow({
    width: 1360, height: 900, minWidth: 900, minHeight: 600,
    title: 'Sentinel IDS', backgroundColor: '#16151b',
    webPreferences: { contextIsolation: true, nodeIntegration: false }
  });
  // Mo link ngoai (vd trang Wazuh qua gateway) bang trinh duyet mac dinh, khong mo trong app
  win.webContents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' }; });

  const splash = `data:text/html,<body style="background:%2316151b;color:%232ee6b8;font:16px system-ui;display:grid;place-items:center;height:100vh;margin:0">Đang khởi động Sentinel IDS…</body>`;
  win.loadURL(splash);

  try {
    await Promise.all([waitForServer(BACKEND_PORT), waitForServer(FRONTEND_PORT)]);
    win.loadURL(`http://127.0.0.1:${FRONTEND_PORT}/`);
  } catch (e) {
    dialog.showErrorBox('Sentinel IDS', 'Không khởi động được máy chủ nền: ' + e.message + '\nHãy kiểm tra cổng 3000/5173 có đang bị chiếm không.');
  }
  win.on('closed', () => { win = null; });
}

// Menu toi gian + phim tat (Reload, DevTools, Thoat)
function buildMenu() {
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    { label: 'Sentinel IDS', submenu: [{ role: 'reload' }, { role: 'toggleDevTools' }, { type: 'separator' }, { role: 'quit' }] },
    { label: 'Sửa', submenu: [{ role: 'copy' }, { role: 'paste' }, { role: 'selectAll' }] }
  ]));
}

app.whenReady().then(() => { buildMenu(); createWindow(); });
app.on('activate', () => { if (!win) createWindow(); });
app.on('window-all-closed', () => app.quit());
// Dam bao tat tien trinh con khi thoat (khong de cong 3000/5173 bi giu)
function killKids() { for (const p of [backend, frontend]) { try { p && p.kill(); } catch {} } }
app.on('before-quit', killKids);
process.on('exit', killKids);
