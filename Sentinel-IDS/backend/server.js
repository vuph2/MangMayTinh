'use strict';
/**
 * Sentinel IDS v2 - BACKEND (Data access + API server)
 * Chay:  cd backend && npm install && npm start
 *
 * File nay la "cua ngo": nhan moi request HTTP(S), kiem tra quyen, goi dung handler trong routes/,
 * va mo cac luong realtime (SSE) cho canh bao / terminal. Logic that nam trong src/services/*.
 *
 * MOI o ban nay:
 *  - Ho tro HTTPS (cfg.HTTPS=true): tu tao chung chi tu ky neu chua co, de bao mat chinh ung dung.
 *  - Route "upload" (pcap / sao luu) duoc phep body lon hon (cfg.MAX_UPLOAD) thay vi 256KB.
 *  - Khoi dong them: trung tam thong bao (notify) va sao luu tu dong (backup).
 */
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const url = require('url');
const cfg = require('./src/config');
const { HttpError, sendJson, readBody, corsHeaders, rateLimit, clientIp } = require('./src/http');
const { langOf } = require('./src/i18n');
const A = require('./src/auth');
const events = require('./src/services/events');
const users = require('./src/services/users');
const router = require('./src/routes');

const alerts = require('./src/services/alerts');
const blocklist = require('./src/services/blocklist');
const tunnels = require('./src/services/tunnels');
const terminals = require('./src/services/terminals');
const monitor = require('./src/services/monitor');
const sensors = require('./src/services/sensors');
const wazuh = require('./src/services/wazuh');
const notify = require('./src/services/notify');      // MOI
const backup = require('./src/services/backup');      // MOI
const store = require('./src/db/store');
const termSvc = terminals;

users.bootstrapAdmin();
// "Cam" cac ham phan ung su co vao alerts: khi co canh bao -> co the tu chan IP / ngat tunnel.
alerts.setHooks({ block: (ip, o) => blocklist.block(ip, o), cut: (a, reason) => tunnels.cutForIncident(a, reason) });

// Ham xu ly chung cho moi request (dung cho ca HTTP va HTTPS)
async function handle(req, res) {
  const { pathname, query } = url.parse(req.url, true);
  if (req.method === 'OPTIONS') { res.writeHead(204, corsHeaders(req)); return res.end(); }
  if (!pathname.startsWith('/api/')) return sendJson(req, res, 404, { error: 'Backend chi phuc vu /api. Hay mo Frontend (mac dinh http://localhost:' + cfg.FRONTEND_PORT + ')' });
  const p = pathname.slice(4);

  try {
    rateLimit('ip:' + clientIp(req), 600, 60000);

    // --- SSE su kien realtime (xac thuc bang ve 1 lan) ---
    if (p === '/events' && req.method === 'GET') {
      const user = A.consumeTicket(query.ticket, 'sse');
      if (!user) throw new HttpError(401, 'Ve SSE khong hop le');
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive', 'X-Accel-Buffering': 'no', ...corsHeaders(req) });
      res.write('retry: 3000\n\n');
      events.addClient(res, user, langOf(req, query));   // SSE khong gui duoc header -> ngon ngu di theo ?lang=
      return;
    }
    // --- SSE dau ra Terminal ---
    const tm = /^\/terminal\/([^/]+)\/stream$/.exec(p);
    if (tm && req.method === 'GET') {
      const user = A.consumeTicket(query.ticket, 'term:' + tm[1]);
      if (!user) throw new HttpError(401, 'Ve terminal khong hop le');
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive', ...corsHeaders(req) });
      res.lang = langOf(req, query);
      termSvc.subscribe(user, tm[1], res);
      return;
    }
    if (/^\/terminal\/[^/]+\/ticket$/.test(p) && req.method === 'POST') {
      const user = A.fromRequest(req); if (!user) throw new HttpError(401, 'Chua dang nhap');
      const id = p.split('/')[2];
      return sendJson(req, res, 200, { ticket: A.issueTicket(user, 'term:' + id) });
    }

    const m = router.match(req.method, p);
    if (!m) throw new HttpError(404, 'Khong co API: ' + req.method + ' ' + p);
    const { route, params } = m;
    let user = null;
    if (route.opts.auth === 'ingest') {
      user = A.fromRequest(req);
      if (!user && !A.checkIngestKey(req)) throw new HttpError(401, 'Thieu/sai X-Ingest-Key');
      if (user && user.role !== 'admin') throw new HttpError(403, 'Chi admin');
    } else if (route.opts.auth) {
      user = A.fromRequest(req);
      if (!user) throw new HttpError(401, 'Chua dang nhap hoac phien het han');
      if (route.opts.roles && !route.opts.roles.includes(user.role)) throw new HttpError(403, 'Khong du quyen (can quyen admin)');
    }
    // Route "upload" (pcap / sao luu) duoc phep body lon hon, cac route khac gioi han 256KB (chong lam day RAM).
    const limit = route.opts.upload ? cfg.MAX_UPLOAD : cfg.MAX_BODY;
    const body = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) ? await readBody(req, limit) : {};
    const result = await route.handler({ req, res, params, query, body, user });
    sendJson(req, res, route.method === 'POST' && route.opts.created ? 201 : 200, result === undefined ? { ok: true } : result);
  } catch (e) {
    const status = e instanceof HttpError ? e.status : (e && e.status) || 500;
    if (status === 500) console.error('[500]', req.method, pathname, e);
    if (!res.headersSent) sendJson(req, res, status, { error: status === 500 ? 'Loi may chu' : e.message });
  }
}

// Tao server HTTP hoac HTTPS tuy cau hinh
function createServer() {
  if (!cfg.HTTPS) return http.createServer(handle);
  const { cert, key } = ensureTlsCert();
  return https.createServer({ cert, key }, handle);
}

// Tao chung chi TLS tu ky neu chua co (chi dung cho lab; moi truong that nen dung chung chi hop le)
function ensureTlsCert() {
  try {
    if (fs.existsSync(cfg.TLS_CERT) && fs.existsSync(cfg.TLS_KEY))
      return { cert: fs.readFileSync(cfg.TLS_CERT), key: fs.readFileSync(cfg.TLS_KEY) };
    fs.mkdirSync(path.dirname(cfg.TLS_CERT), { recursive: true });
    console.log('[https] Dang tao chung chi tu ky (self-signed) bang openssl...');
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '825',
      '-subj', '/CN=sentinel-ids.local', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
      '-keyout', cfg.TLS_KEY, '-out', cfg.TLS_CERT], { stdio: 'ignore' });
    fs.chmodSync(cfg.TLS_KEY, 0o600);
    return { cert: fs.readFileSync(cfg.TLS_CERT), key: fs.readFileSync(cfg.TLS_KEY) };
  } catch (e) {
    console.error('[https] Khong tao duoc chung chi (can openssl). Chay tam bang HTTP. Loi:', e.message);
    cfg.HTTPS = false;
    return null;
  }
}

const server = createServer();
server.listen(cfg.PORT, cfg.BIND_HOST, () => {
  const scheme = cfg.HTTPS ? 'https' : 'http';
  console.log('====================================================');
  console.log('  Sentinel IDS v2 - BACKEND (API)');
  console.log(`  API:      ${scheme}://${cfg.BIND_HOST}:${cfg.PORT}/api`);
  console.log(`  Frontend: ${cfg.FRONTEND_ORIGINS[0]}  (chay rieng: cd frontend && npm start)`);
  if (cfg.HTTPS) console.log('  (HTTPS bat — chung chi tu ky, trinh duyet se canh bao 1 lan, bam "Advanced -> Proceed")');
  console.log('====================================================');
  monitor.start(); sensors.start(); wazuh.start(); notify.start(); backup.start();   // MOI: notify + backup
});

function shutdown() {
  console.log('\n[shutdown] Dang dong tunnel / terminal va luu du lieu...');
  try { tunnels.stopAll('server-shutdown'); terminals.closeAll(); } catch {}
  store.flushAll(); process.exit(0);
}
process.on('SIGINT', shutdown); process.on('SIGTERM', shutdown);
process.on('uncaughtException', e => console.error('[uncaught]', e));
process.on('unhandledRejection', e => console.error('[unhandled]', e));
