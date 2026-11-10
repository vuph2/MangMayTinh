'use strict';
/**
 * nettest.js — KIEM TRA KET NOI toi 1 dia chi IP hoac TEN MIEN (Domain) ma nguoi dung tu them.
 *
 * Cho nguoi moi:
 *  - Moi user co 1 danh sach "dich" rieng (IP private/cong khai, hoac domain may chu cua minh).
 *  - Kiem tra gom 4 buoc, Frontend goi lan luot de hien popup tien trinh tung buoc:
 *      1) DNS   : doi ten mien -> dia chi IP (dns.lookup). Voi IP thi bo qua.
 *      2) Ping  : gui goi ICMP (lenh ping cua he dieu hanh) xem may co phan hoi khong + do tre.
 *      3) TCP   : thu mo ket noi toi DUNG 1 cong ma nguoi dung chon (vd 22, 80, 443) — giong telnet.
 *      4) HTTP  : neu cong la web -> gui yeu cau HEAD/GET, doc ma trang thai va chung chi TLS (han dung).
 *  - Chi kiem tra 1 cong moi lan va co gioi han tan suat -> day la cong cu chan doan ket noi,
 *    khong phai cong cu quet mang.
 */
const dns = require('dns').promises;
const net = require('net');
const tls = require('tls');
const http = require('http');
const https = require('https');
const { execFile } = require('child_process');
const store = require('../db/store');
const vms = require('./vms');
const { HttpError } = require('../http');

const col = store.open('nettargets', []);
const uid = () => 'nt-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 5);
const DOMAIN_RE = /^(?=.{1,253}$)(?!-)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$|^localhost$/;

// Kiem tra gia tri nguoi dung nhap: kind='ip' phai la IPv4/IPv6; kind='domain' phai dung dang ten mien
function validate(kind, value) {
  const v = String(value || '').trim().toLowerCase();
  if (kind === 'ip' && !net.isIP(v)) throw new HttpError(400, 'Dia chi IP khong hop le (vd 192.168.56.102 hoac ::1)');
  if (kind === 'domain' && !DOMAIN_RE.test(v)) throw new HttpError(400, 'Ten mien khong hop le (vd example.com)');
  if (!['ip', 'domain'].includes(kind)) throw new HttpError(400, 'Loai dich phai la ip hoac domain');
  return v;
}
const port = p => { const n = parseInt(p, 10); if (!(n >= 1 && n <= 65535)) throw new HttpError(400, 'Cong phai trong 1-65535'); return n; };

// Nguoi dung thuong khong duoc nhap dich tuy y (theo chinh sach admin) -> chi duoc VM trong he thong
function checkPolicy(user, host) {
  if (user.role === 'admin' || !user.portPolicy || user.portPolicy.allowCustomTarget) return;
  if (!vms.isKnownHost(host)) throw new HttpError(403, 'Tai khoan cua ban chi duoc kiem tra cac VM trong he thong');
}

// ---------- Danh sach dich da luu ----------
const list = user => col.data.filter(t => t.ownerId === user.id);   // moi user chi thay danh sach cua minh
function add(user, b) {
  const kind = b.kind, value = validate(kind, b.value);
  checkPolicy(user, value);
  if (col.data.filter(t => t.ownerId === user.id).length >= 50) throw new HttpError(409, 'Toi da 50 dich');
  if (col.data.some(t => t.ownerId === user.id && t.value === value)) throw new HttpError(409, 'Dich nay da co trong danh sach');
  const t = { id: uid(), ownerId: user.id, kind, value, label: String(b.label || '').slice(0, 60), port: b.port ? port(b.port) : (kind === 'domain' ? 443 : 22), createdAt: Date.now(), last: null };
  col.data.push(t); col.save(); return t;
}
function owned(user, id) { const t = col.data.find(x => x.id === id && x.ownerId === user.id); if (!t) throw new HttpError(404, 'Khong tim thay dich'); return t; }
function update(user, id, b) {
  const t = owned(user, id);
  if (b.label !== undefined) t.label = String(b.label).slice(0, 60);
  if (b.port !== undefined) t.port = port(b.port);
  col.save(); return t;
}
function remove(user, id) { const t = owned(user, id); col.data.splice(col.data.indexOf(t), 1); col.save(); }
function saveResult(user, id, result) { const t = col.data.find(x => x.id === id && x.ownerId === user.id); if (t) { t.last = { ...result, at: Date.now() }; col.save(); } }

// ---------- Cac buoc kiem tra ----------
async function stepDns(host) {
  if (net.isIP(host)) return { ok: true, skipped: true, addresses: [host], ms: 0, note: 'La dia chi IP, khong can phan giai' };
  const t0 = Date.now();
  try {
    const r = await Promise.race([dns.lookup(host, { all: true }), new Promise((_, j) => setTimeout(() => j(new Error('DNS timeout')), 5000))]);
    return { ok: true, addresses: r.map(a => a.address), ms: Date.now() - t0 };
  } catch (e) { return { ok: false, error: e.code === 'ENOTFOUND' ? 'Khong tim thay ten mien (NXDOMAIN)' : e.message, ms: Date.now() - t0 }; }
}

function stepPing(host) {
  return new Promise(resolve => {
    const win = process.platform === 'win32';
    const args = win ? ['-n', '3', '-w', '1500', host] : ['-c', '3', '-W', '2', host];
    const t0 = Date.now();
    execFile('ping', args, { timeout: 9000 }, (err, out = '') => {
      const times = [...String(out).matchAll(/time[=<]\s*([\d.]+)\s*ms/gi)].map(m => +m[1]);   // lay "time=1.23 ms" tu ket qua
      const ok = times.length > 0;
      resolve({ ok, sent: 3, received: times.length, avgMs: ok ? Math.round(times.reduce((a, b) => a + b, 0) / times.length * 10) / 10 : null,
        ms: Date.now() - t0, error: ok ? '' : (err && err.code === 'ENOENT' ? 'May chu khong co lenh ping' : 'Khong nhan duoc phan hoi ICMP (co the bi tuong lua chan)') });
    });
  });
}

function stepTcp(host, p) {
  return new Promise(resolve => {
    const s = new net.Socket(); const t0 = Date.now(); let done = false;
    const end = (ok, error) => { if (done) return; done = true; s.destroy(); resolve({ ok, port: p, ms: Date.now() - t0, error: error || '' }); };
    s.setTimeout(4000);
    s.once('connect', () => end(true));
    s.once('timeout', () => end(false, 'Het thoi gian (cong bi loc hoac may tat)'));
    s.once('error', e => end(false, e.code === 'ECONNREFUSED' ? 'Cong dong (ket noi bi tu choi)' : e.message));
    s.connect(p, host);
  });
}

function stepHttp(host, p, scheme) {
  const useTls = scheme ? scheme === 'https' : [443, 8443, 9443].includes(p);
  return new Promise(resolve => {
    const t0 = Date.now(); const lib = useTls ? https : http;
    const req = lib.request({ host, port: p, method: 'GET', path: '/', timeout: 6000, rejectUnauthorized: false, servername: net.isIP(host) ? undefined : host, headers: { 'User-Agent': 'Sentinel-IDS-ConnTest' } }, res => {
      let cert = null;
      if (useTls && res.socket.getPeerCertificate) {
        const c = res.socket.getPeerCertificate();
        if (c && c.valid_to) cert = { subject: (c.subject && c.subject.CN) || '', issuer: (c.issuer && (c.issuer.O || c.issuer.CN)) || '', validTo: Date.parse(c.valid_to), daysLeft: Math.floor((Date.parse(c.valid_to) - Date.now()) / 86400000), authorized: res.socket.authorized, authError: res.socket.authorizationError || '' };
      }
      res.resume();
      resolve({ ok: res.statusCode < 500, status: res.statusCode, server: String(res.headers.server || '').slice(0, 80), scheme: useTls ? 'https' : 'http', ms: Date.now() - t0, cert });
    });
    req.on('timeout', () => req.destroy(new Error('Het thoi gian cho phan hoi HTTP')));
    req.on('error', e => resolve({ ok: false, scheme: useTls ? 'https' : 'http', ms: Date.now() - t0, error: e.message }));
    req.end();
  });
}

/** run(user, step, body): chay 1 buoc. body = { host, port, scheme }. */
async function run(user, step, b) {
  const host = String(b.host || '').trim().toLowerCase();
  if (!(net.isIP(host) || DOMAIN_RE.test(host))) throw new HttpError(400, 'Host khong hop le');
  checkPolicy(user, host);
  if (step === 'dns') return stepDns(host);
  if (step === 'ping') return stepPing(host);
  if (step === 'tcp') return stepTcp(host, port(b.port));
  if (step === 'http') return stepHttp(host, port(b.port), ['http', 'https'].includes(b.scheme) ? b.scheme : '');
  throw new HttpError(400, 'Buoc kiem tra khong hop le');
}

module.exports = { list, add, update, remove, run, saveResult, validate };
