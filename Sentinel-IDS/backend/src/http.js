'use strict';
/**
 * http.js — Router + cac tien ich HTTP toi gian (KHONG can thu vien express).
 *
 * Cho nguoi moi:
 *  - Router: luu danh sach "duong dan -> ham xu ly". Vd '/users/:id' se khop '/users/u-123'
 *    va tra ve params = { id: 'u-123' }.
 *  - sendJson(): gui ket qua ve trinh duyet dang JSON. MOI: tu NEN GZIP khi du lieu lon
 *    (vd danh sach 1000 canh bao) -> tai nhanh hon 5-10 lan qua mang.
 *  - readBody(): doc than (body) cua request POST/PUT va doi tu chuoi JSON -> object.
 *  - rateLimit(): chong spam (vd doan mat khau) bang cach dem so lan goi trong 1 khoang thoi gian.
 */
const zlib = require('zlib');
const cfg = require('./config');
const { localize, langOf } = require('./i18n');   // dich thong bao sang tieng Anh khi Frontend gui X-Lang: en

// Loi HTTP co kem ma trang thai (400, 401, 403, 404...). throw new HttpError(404, '...') o bat ky dau.
class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

class Router {
  constructor() { this.routes = []; }
  // add(): dang ky 1 route. opts = quyen ({ auth, roles, upload }), handler = ham xu ly.
  add(method, path, opts, handler) {
    if (typeof opts === 'function') { handler = opts; opts = {}; }   // cho phep bo qua opts
    const keys = [];
    // Doi '/users/:id' thanh regex ^/users/([^/]+)/?$ va nho ten tham so 'id'
    const re = new RegExp('^' + path.replace(/:([A-Za-z]+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '/?$');
    this.routes.push({ method, re, keys, opts, handler });
  }
  // Viet tat cho tung phuong thuc HTTP
  get(p, o, h) { this.add('GET', p, o, h); }
  post(p, o, h) { this.add('POST', p, o, h); }
  put(p, o, h) { this.add('PUT', p, o, h); }
  patch(p, o, h) { this.add('PATCH', p, o, h); }
  delete(p, o, h) { this.add('DELETE', p, o, h); }
  // match(): tim route dau tien khop method + duong dan
  match(method, pathname) {
    for (const r of this.routes) {
      if (r.method !== method) continue;
      const m = pathname.match(r.re);
      if (!m) continue;
      const params = {};
      r.keys.forEach((k, i) => { params[k] = decodeURIComponent(m[i + 1]); });
      return { route: r, params };
    }
    return null;
  }
}

// CORS: cho phep trinh duyet o Frontend (khac cong) goi API. Chi chap nhan origin trong danh sach.
function corsHeaders(req) {
  const origin = req.headers.origin;
  const h = { 'Vary': 'Origin, Accept-Encoding' };
  if (origin && cfg.FRONTEND_ORIGINS.includes(origin)) {
    h['Access-Control-Allow-Origin'] = origin;
    h['Access-Control-Allow-Methods'] = 'GET, POST, PUT, PATCH, DELETE, OPTIONS';
    h['Access-Control-Allow-Headers'] = 'Content-Type, Authorization, X-Ingest-Key, X-Lang';
    h['Access-Control-Max-Age'] = '600';                       // trinh duyet nho ket qua "preflight" 10 phut
  }
  return h;
}

// Gui JSON. Body > 1.5KB va trinh duyet ho tro gzip -> nen lai (nhanh hon nhieu tren mang LAN/Wi-Fi).
function sendJson(req, res, status, data) {
  let body = Buffer.from(JSON.stringify(localize(data, langOf(req))));   // en -> dich cac chuoi tieng Viet, vi -> giu nguyen
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',                         // chong trinh duyet "doan" kieu file
    'Cache-Control': 'no-store',                                 // du lieu that -> khong cache
    ...corsHeaders(req)
  };
  if (body.length > 1500 && /\bgzip\b/.test(req.headers['accept-encoding'] || '')) {
    body = zlib.gzipSync(body, { level: 5 });                    // level 5 = can bang toc do / ty le nen
    headers['Content-Encoding'] = 'gzip';
  }
  headers['Content-Length'] = body.length;
  res.writeHead(status, headers);
  res.end(body);
}

// Doc body JSON cua request. limit = so byte toi da (route upload duoc phep lon hon).
function readBody(req, limit = cfg.MAX_BODY) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => {
      size += c.length;
      if (size > limit) { reject(new HttpError(413, 'Payload qua lon (toi da ' + Math.round(limit / 1048576 * 10) / 10 + ' MB)')); req.destroy(); return; }
      chunks.push(c);                                            // gom tung "manh" du lieu
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});                    // khong co body -> object rong
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { reject(new HttpError(400, 'JSON khong hop le')); }
    });
    req.on('error', reject);
  });
}

// Gioi han toc do theo khoa (IP / user). Vuot max lan trong windowMs -> loi 429.
const buckets = new Map();
function rateLimit(key, max, windowMs) {
  const now = Date.now();
  let b = buckets.get(key);
  if (!b || b.reset < now) { b = { n: 0, reset: now + windowMs }; buckets.set(key, b); }
  b.n++;
  if (b.n > max) throw new HttpError(429, `Qua nhieu yeu cau. Thu lai sau ${Math.ceil((b.reset - now) / 1000)}s`);
}
// Moi phut don cac "xo dem" da het han de khong ton bo nho. unref() = khong giu tien trinh song vi timer nay.
setInterval(() => { const n = Date.now(); for (const [k, b] of buckets) if (b.reset < n) buckets.delete(k); }, 60000).unref();

// Lay IP cua client (bo tien to IPv6 "::ffff:" cua dia chi IPv4)
const clientIp = req => (req.socket.remoteAddress || '').replace(/^::ffff:/, '');

module.exports = { Router, HttpError, sendJson, readBody, corsHeaders, rateLimit, clientIp };
