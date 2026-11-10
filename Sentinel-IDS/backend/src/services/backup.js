'use strict';
/**
 * backup.js — SAO LUU & KHOI PHUC du lieu (muc 7 "Co the phat trien them" trong tai lieu tuan 5).
 *
 * Cho nguoi moi:
 *  - Toan bo du lieu nam trong cac file data/*.json. Sao luu = gom tat ca vao 1 "goi" JSON duy nhat.
 *  - secret.key (khoa giai ma mat khau VM/Telegram...) CHI duoc dua vao goi neu nguoi dung dat
 *    MAT KHAU BAO VE. Khi do khoa duoc ma hoa AES-256-GCM bang khoa sinh tu mat khau (scrypt).
 *  - Goi duoc nen gzip roi doi sang base64 -> tai ve 1 file .sentinel-backup gon nhe.
 *  - Sao luu tu dong: moi N gio ghi 1 ban vao data/backups/, giu lai K ban moi nhat.
 */
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');
const store = require('../db/store');
const settings = require('./settings');
const { HttpError } = require('../http');

const DIR = path.join(store.DATA_DIR, 'backups');
const SKIP = new Set(['notify_queue']);                       // hang doi tam thoi -> khong can sao luu
const VERSION = 1;

// Ma hoa / giai ma secret.key bang mat khau nguoi dung nhap
function sealSecret(secret, pass) {
  const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(pass, salt, 32);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(secret, 'utf8'), c.final()]);
  return [salt, iv, c.getAuthTag(), ct].map(b => b.toString('base64')).join('.');
}
function openSecret(blob, pass) {
  try {
    const [salt, iv, tag, ct] = blob.split('.').map(s => Buffer.from(s, 'base64'));
    const d = crypto.createDecipheriv('aes-256-gcm', crypto.scryptSync(pass, salt, 32), iv);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(ct), d.final()]).toString('utf8');
  } catch { throw new HttpError(400, 'Mat khau bao ve khong dung (khong giai ma duoc secret.key)'); }
}

/** create(opts): tao goi sao luu. Tra ve { name, size, b64 } (b64 = noi dung file da nen). */
function create({ password = '', by = 'system' } = {}) {
  store.flushAll();                                           // ghi het du lieu dang cho xuong dia truoc
  const collections = {};
  for (const n of store.names()) {
    if (SKIP.has(n)) continue;
    try { collections[n] = JSON.parse(fs.readFileSync(path.join(store.DATA_DIR, n + '.json'), 'utf8').replace(/^﻿/, '')); } catch {}
  }
  const bundle = { app: 'sentinel-ids', version: VERSION, createdAt: Date.now(), by, collections };
  const keyFile = path.join(store.DATA_DIR, 'secret.key');
  if (password && fs.existsSync(keyFile)) bundle.secret = sealSecret(fs.readFileSync(keyFile, 'utf8').trim(), password);
  const b64 = zlib.gzipSync(Buffer.from(JSON.stringify(bundle))).toString('base64');
  const d = new Date(), pad = x => String(x).padStart(2, '0');
  const name = `sentinel-${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}.sentinel-backup`;
  return { name, size: b64.length, b64, collections: Object.keys(collections).length, withSecret: !!bundle.secret };
}

// Doc goi (base64 gzip) -> object, kiem tra dung dinh dang
function parse(b64) {
  let bundle;
  try { bundle = JSON.parse(zlib.gunzipSync(Buffer.from(String(b64 || ''), 'base64')).toString('utf8')); }
  catch { throw new HttpError(400, 'File sao luu hong hoac khong dung dinh dang'); }
  if (!bundle || bundle.app !== 'sentinel-ids' || typeof bundle.collections !== 'object') throw new HttpError(400, 'Khong phai file sao luu Sentinel IDS');
  return bundle;
}

/** restore(b64, opts): khoi phuc. only = danh sach collection muon khoi phuc (rong = tat ca). */
function restore(b64, { password = '', only = [] } = {}) {
  const bundle = parse(b64);
  const restored = [];
  for (const [n, data] of Object.entries(bundle.collections)) {
    if (!/^[a-z0-9_]+$/i.test(n) || SKIP.has(n)) continue;    // chi chap nhan ten file an toan
    if (only.length && !only.includes(n)) continue;
    store.replace(n, data); restored.push(n);
  }
  if (restored.includes('settings')) settings.migrate();       // bo sung khoa moi neu ban sao luu cu
  let restartRequired = false;
  if (bundle.secret && password) {
    const secret = openSecret(bundle.secret, password);
    const keyFile = path.join(store.DATA_DIR, 'secret.key');
    const cur = fs.existsSync(keyFile) ? fs.readFileSync(keyFile, 'utf8').trim() : '';
    if (cur !== secret) { fs.writeFileSync(keyFile, secret, { mode: 0o600 }); restartRequired = true; }  // khoa moi chi co hieu luc sau khi chay lai
  }
  return { restored, createdAt: bundle.createdAt, restartRequired, hadSecret: !!bundle.secret };
}

// ---- Sao luu tu dong vao data/backups ----
function listAuto() {
  if (!fs.existsSync(DIR)) return [];
  return fs.readdirSync(DIR).filter(f => f.endsWith('.sentinel-backup')).map(f => ({ name: f, size: fs.statSync(path.join(DIR, f)).size, at: fs.statSync(path.join(DIR, f)).mtimeMs })).sort((a, b) => b.at - a.at);
}
function readAuto(name) {
  if (!/^[\w.-]+\.sentinel-backup$/.test(name)) throw new HttpError(400, 'Ten file khong hop le');   // chong "../" (path traversal)
  const f = path.join(DIR, name);
  if (!fs.existsSync(f)) throw new HttpError(404, 'Khong tim thay ban sao luu');
  return fs.readFileSync(f, 'utf8');
}
function runAuto() {
  const b = create({ by: 'auto' });
  fs.mkdirSync(DIR, { recursive: true });
  fs.writeFileSync(path.join(DIR, b.name), b.b64, { mode: 0o600 });
  const keep = settings.get().backup.keep;
  for (const old of listAuto().slice(keep)) try { fs.unlinkSync(path.join(DIR, old.name)); } catch {}
  return b.name;
}
function start() {
  const tick = () => {
    const c = settings.get().backup;
    if (!c.autoEnabled) return;
    const last = listAuto()[0];
    if (!last || Date.now() - last.at >= c.everyHours * 3600000) { try { runAuto(); } catch (e) { console.error('[backup]', e.message); } }
  };
  setTimeout(tick, 20000).unref();
  setInterval(tick, 15 * 60000).unref();
}

module.exports = { create, restore, parse, listAuto, readAuto, runAuto, start };
