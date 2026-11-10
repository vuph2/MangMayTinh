'use strict';
/**
 * settings.js — Noi luu TOAN BO cau hinh he thong (1 file settings.json).
 *
 * Giai thich cho nguoi moi:
 *  - "settings" la mot object JSON duy nhat, duoc luu xuong file qua lop store.
 *  - Nhung gi la bi mat (token Telegram, mat khau Wazuh, mat khau email, webhook Discord/Slack)
 *    duoc MA HOA truoc khi luu (ham encrypt), va khi gui ra Frontend thi bi che di (ham masked).
 *  - Khi them khoa cau hinh moi o ban nang cap, ham migrate() tu dien gia tri mac dinh,
 *    nho vay file settings.json cu van chay duoc ma khong loi.
 *  - update(body) chi nhan DUNG kieu du lieu cho phep (so trong khoang, chuoi gioi han do dai...)
 *    -> chong du lieu rac / tan cong qua API.
 */
const store = require('../db/store');
const { randomToken, encrypt, decrypt } = require('../security/crypto');
const { HttpError } = require('../http');

const SEVS = ['Low', 'Medium', 'High'];

// Gia tri mac dinh cho toan bo cau hinh. Moi lan khoi dong neu thieu khoa nao se lay o day.
const defaults = () => ({
  ingestKey: randomToken(24),                 // khoa de API ngoai gui canh bao vao (X-Ingest-Key)
  telegram: { enabled: false, tokenEnc: '', chatId: '', minSeverity: 'High' },
  // Email (SMTP). secure=true: cong 465 (TLS ngay). false: cong 587 (STARTTLS).
  // MOI: verifyTLS = kiem tra chung chi may chu mail; requireTLS = KHONG gui mat khau neu ket noi chua ma hoa.
  email: { enabled: false, host: '', port: 587, secure: false, user: '', passEnc: '', from: '', to: '', minSeverity: 'High', verifyTLS: true, requireTLS: true },
  // MOI: kenh Discord / Slack qua "Incoming Webhook" (URL bi mat -> ma hoa)
  discord: { enabled: false, webhookEnc: '', minSeverity: 'High' },
  slack: { enabled: false, webhookEnc: '', minSeverity: 'High' },
  // MOI: TRUNG TAM THONG BAO — chong tran, leo thang, digest, retry, gioi han, bao tri, recovery...
  notify: {
    cooldownSec: 300,          // cung 1 su co (IP+loai) chi bao 1 lan moi 5 phut; phan con lai gom vao digest
    escalateSeverity: 'High',  // canh bao >= muc nay VUOT QUA cooldown (leo thang) — '' = tat
    digestEnabled: true, digestMin: 15,          // gui ban tom tat cac canh bao bi gop moi 15 phut
    recoveryEnabled: true, recoveryMin: 10,      // het canh bao 10 phut -> gui "da het su co"
    retryMax: 5,               // so lan gui lai toi da khi kenh loi (cach nhau tang dan: 30s, 1m, 2m...)
    perRecipientPerHour: 30,   // moi nguoi nhan toi da 30 tin/gio
    perAccountPerMin: 20,      // moi tai khoan gui (bot Telegram, SMTP...) toi da 20 tin/phut
    redact: true,              // loc noi dung nhay cam (mat khau, token, cookie) truoc khi gui
    includePayload: false,     // co dinh kem payload/log tho trong thong bao khong
    maintenance: { enabled: false, until: 0, reason: '' },   // che do bao tri: tam ngung thong bao
    suppress: [],              // danh sach bo qua thong bao: { id, kind:'ip'|'type'|'sid', value, until, reason }
    routes: []                 // dinh tuyen: { id, name, channel, target(Enc), minSeverity, types[], enabled }
  },
  wazuh: { enabled: false, host: '', apiPort: 55000, apiUser: 'wazuh', apiPassEnc: '', indexerPort: 9200, indexerUser: 'admin', indexerPassEnc: '', verifyTLS: false, pollSec: 15 },
  // MOI: cach chan IP — 'ssh' (iptables qua SSH), 'wazuh' (Wazuh Active Response), 'both' (ca hai)
  activeResponse: { mode: 'ssh', wazuhCommand: '!firewall-drop', wazuhAgents: 'all' },
  autoBlock: { enabled: false, threshold: 5, windowSec: 60, durationSec: 3600 },
  // Chong tran canh bao trong DANH SACH: gop canh bao giong nhau (cung IP + loai) trong 1 cua so thoi gian
  floodControl: { enabled: true, windowSec: 30, threshold: 5 },
  incident: { autoCut: true, minSeverity: 'High', notifyTelegram: true },
  gateway: { maxLifetimeMin: 60, idleMin: 0, maxTunnelsPerUser: 5 },
  security: { allowRegistration: true },
  backup: { autoEnabled: true, everyHours: 24, keep: 7 },   // MOI: sao luu tu dong vao data/backups
  healthIntervalSec: 5
});

// Mo (hoac tao) file settings.json
const col = store.open('settings', defaults());

// migrate(): bo sung cac khoa con THIEU khi nang cap phien ban (giu nguyen gia tri cu).
function migrate() {
  const d = defaults();
  for (const k of Object.keys(d)) {
    if (col.data[k] === undefined) col.data[k] = d[k];                 // khoa moi hoan toan -> dien mac dinh
    else if (typeof d[k] === 'object' && !Array.isArray(d[k]))
      col.data[k] = { ...d[k], ...col.data[k] };                      // object -> tron mac dinh voi gia tri cu
  }
  col.save(true);
}
migrate();

const get = () => col.data;                       // lay toan bo cau hinh (dang object that, co ca ...Enc)

// So sanh muc do nghiem trong: canh bao >= nguong moi gui thong bao
const SEV = { Low: 1, Medium: 2, High: 3 };
const sevAtLeast = (sev, min) => (SEV[sev] || 0) >= (SEV[min] || 3);

/** masked(): tra ve ban SAO da che bi mat (token/password/webhook) de gui an toan ra Frontend. */
function masked() {
  const s = JSON.parse(JSON.stringify(col.data));                     // sao chep sau de khong dung vao ban that
  s.telegram.hasToken = !!s.telegram.tokenEnc; delete s.telegram.tokenEnc;
  s.email.hasPass = !!s.email.passEnc; delete s.email.passEnc;        // chi bao "da co mat khau hay chua"
  s.discord.hasWebhook = !!s.discord.webhookEnc; delete s.discord.webhookEnc;
  s.slack.hasWebhook = !!s.slack.webhookEnc; delete s.slack.webhookEnc;
  s.wazuh.hasApiPass = !!s.wazuh.apiPassEnc; delete s.wazuh.apiPassEnc;
  s.wazuh.hasIndexerPass = !!s.wazuh.indexerPassEnc; delete s.wazuh.indexerPassEnc;
  // Route Discord/Slack: target la URL bi mat -> chi hien 1 phan
  s.notify.routes = (s.notify.routes || []).map(r => { const o = { ...r }; if (o.targetEnc) { o.target = maskUrl(decrypt(o.targetEnc)); delete o.targetEnc; } return o; });
  return s;
}
const maskUrl = u => u ? u.slice(0, 32) + '…' : '';

// Lam sach so nguyen trong khoang [min, max], neu khong hop le thi tra mac dinh
const num = (v, min, max, dflt) => { const n = parseInt(v, 10); return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : dflt; };
const sev = (v, cur) => SEVS.includes(v) ? v : cur;
const short = (v, n) => String(v).trim().slice(0, n);
const rid = () => 'r-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 5);

// Kiem tra URL webhook hop le (chi https, de khong bi loi dung goi noi bo)
function webhookOk(u) { try { const x = new URL(u); return x.protocol === 'https:'; } catch { return false; } }

/** update(body): cap nhat tung nhom cau hinh. Chi nhan dung kieu/khoa cho phep (chong rac). */
function update(body) {
  const s = col.data;
  if (body.telegram) {
    const t = body.telegram;
    if (t.enabled !== undefined) s.telegram.enabled = !!t.enabled;
    if (typeof t.chatId === 'string') s.telegram.chatId = short(t.chatId, 64);
    s.telegram.minSeverity = sev(t.minSeverity, s.telegram.minSeverity);
    if (typeof t.token === 'string' && t.token) s.telegram.tokenEnc = encrypt(t.token.trim()); // chi ghi de khi co token moi
  }
  if (body.email) {
    const e = body.email;
    if (e.enabled !== undefined) s.email.enabled = !!e.enabled;
    if (typeof e.host === 'string') s.email.host = short(e.host, 253);
    if (e.port !== undefined) s.email.port = num(e.port, 1, 65535, 587);
    if (e.secure !== undefined) s.email.secure = !!e.secure;
    if (e.verifyTLS !== undefined) s.email.verifyTLS = !!e.verifyTLS;
    if (e.requireTLS !== undefined) s.email.requireTLS = !!e.requireTLS;
    if (typeof e.user === 'string') s.email.user = short(e.user, 190);
    if (typeof e.from === 'string') s.email.from = short(e.from, 190);
    if (typeof e.to === 'string') s.email.to = short(e.to, 400);       // co the nhieu dia chi, cach nhau dau phay
    s.email.minSeverity = sev(e.minSeverity, s.email.minSeverity);
    if (typeof e.pass === 'string' && e.pass) s.email.passEnc = encrypt(e.pass);  // chi ma hoa/ghi khi co mat khau moi
  }
  for (const ch of ['discord', 'slack']) {                            // 2 kenh webhook giong nhau
    const c = body[ch]; if (!c) continue;
    if (c.enabled !== undefined) s[ch].enabled = !!c.enabled;
    s[ch].minSeverity = sev(c.minSeverity, s[ch].minSeverity);
    if (typeof c.webhook === 'string' && c.webhook) {
      if (!webhookOk(c.webhook)) throw new HttpError(400, ch + ': webhook phai la URL https://');
      s[ch].webhookEnc = encrypt(c.webhook.trim());
    }
  }
  if (body.notify) updateNotify(body.notify);
  if (body.wazuh) {
    const w = body.wazuh;
    if (w.enabled !== undefined) s.wazuh.enabled = !!w.enabled;
    if (typeof w.host === 'string') s.wazuh.host = short(w.host, 253);
    if (w.apiPort !== undefined) s.wazuh.apiPort = num(w.apiPort, 1, 65535, 55000);
    if (w.indexerPort !== undefined) s.wazuh.indexerPort = num(w.indexerPort, 1, 65535, 9200);
    if (typeof w.apiUser === 'string') s.wazuh.apiUser = w.apiUser.trim();
    if (typeof w.indexerUser === 'string') s.wazuh.indexerUser = w.indexerUser.trim();
    if (typeof w.apiPass === 'string' && w.apiPass) s.wazuh.apiPassEnc = encrypt(w.apiPass);
    if (typeof w.indexerPass === 'string' && w.indexerPass) s.wazuh.indexerPassEnc = encrypt(w.indexerPass);
    if (w.verifyTLS !== undefined) s.wazuh.verifyTLS = !!w.verifyTLS;
    if (w.pollSec !== undefined) s.wazuh.pollSec = num(w.pollSec, 5, 3600, 15);
  }
  if (body.activeResponse) {
    const a = body.activeResponse;
    if (['ssh', 'wazuh', 'both'].includes(a.mode)) s.activeResponse.mode = a.mode;
    if (typeof a.wazuhCommand === 'string' && /^!?[A-Za-z0-9_.-]{1,64}$/.test(a.wazuhCommand.trim())) s.activeResponse.wazuhCommand = a.wazuhCommand.trim();
    if (typeof a.wazuhAgents === 'string' && /^(all|[0-9, ]{1,200})$/.test(a.wazuhAgents.trim())) s.activeResponse.wazuhAgents = a.wazuhAgents.trim() || 'all';
  }
  if (body.autoBlock) {
    const a = body.autoBlock;
    if (a.enabled !== undefined) s.autoBlock.enabled = !!a.enabled;
    if (a.threshold !== undefined) s.autoBlock.threshold = num(a.threshold, 1, 1000, 5);
    if (a.windowSec !== undefined) s.autoBlock.windowSec = num(a.windowSec, 5, 86400, 60);
    if (a.durationSec !== undefined) s.autoBlock.durationSec = num(a.durationSec, 0, 31536000, 3600);
  }
  if (body.floodControl) {
    const f = body.floodControl;
    if (f.enabled !== undefined) s.floodControl.enabled = !!f.enabled;
    if (f.windowSec !== undefined) s.floodControl.windowSec = num(f.windowSec, 1, 3600, 30);
    if (f.threshold !== undefined) s.floodControl.threshold = num(f.threshold, 2, 10000, 5);
  }
  if (body.incident) {
    const i = body.incident;
    if (i.autoCut !== undefined) s.incident.autoCut = !!i.autoCut;
    s.incident.minSeverity = sev(i.minSeverity, s.incident.minSeverity);
    if (i.notifyTelegram !== undefined) s.incident.notifyTelegram = !!i.notifyTelegram;
  }
  if (body.gateway) {
    const g = body.gateway;
    if (g.maxLifetimeMin !== undefined) s.gateway.maxLifetimeMin = num(g.maxLifetimeMin, 0, 10080, 60);
    if (g.idleMin !== undefined) s.gateway.idleMin = num(g.idleMin, 0, 1440, 0);
    if (g.maxTunnelsPerUser !== undefined) s.gateway.maxTunnelsPerUser = num(g.maxTunnelsPerUser, 1, 100, 5);
  }
  if (body.backup) {
    const b = body.backup;
    if (b.autoEnabled !== undefined) s.backup.autoEnabled = !!b.autoEnabled;
    if (b.everyHours !== undefined) s.backup.everyHours = num(b.everyHours, 1, 720, 24);
    if (b.keep !== undefined) s.backup.keep = num(b.keep, 1, 60, 7);
  }
  if (body.security && body.security.allowRegistration !== undefined) s.security.allowRegistration = !!body.security.allowRegistration;
  if (body.healthIntervalSec !== undefined) s.healthIntervalSec = num(body.healthIntervalSec, 2, 300, 5);
  col.save();
  return masked();
}

// Cap nhat nhom "notify" (trung tam thong bao)
function updateNotify(n) {
  const t = col.data.notify;
  if (n.cooldownSec !== undefined) t.cooldownSec = num(n.cooldownSec, 0, 86400, 300);
  if (n.escalateSeverity !== undefined) t.escalateSeverity = SEVS.includes(n.escalateSeverity) ? n.escalateSeverity : '';
  for (const k of ['digestEnabled', 'recoveryEnabled', 'redact', 'includePayload']) if (n[k] !== undefined) t[k] = !!n[k];
  if (n.digestMin !== undefined) t.digestMin = num(n.digestMin, 1, 1440, 15);
  if (n.recoveryMin !== undefined) t.recoveryMin = num(n.recoveryMin, 1, 1440, 10);
  if (n.retryMax !== undefined) t.retryMax = num(n.retryMax, 0, 20, 5);
  if (n.perRecipientPerHour !== undefined) t.perRecipientPerHour = num(n.perRecipientPerHour, 1, 10000, 30);
  if (n.perAccountPerMin !== undefined) t.perAccountPerMin = num(n.perAccountPerMin, 1, 10000, 20);
  if (n.maintenance) {
    const m = n.maintenance;
    t.maintenance = {
      enabled: !!m.enabled,
      until: m.enabled ? (parseInt(m.until, 10) || 0) : 0,             // 0 = bao tri den khi tat thu cong
      reason: short(m.reason || '', 200)
    };
  }
  if (Array.isArray(n.suppress)) {
    t.suppress = n.suppress.slice(0, 200).filter(x => ['ip', 'type', 'sid'].includes(x.kind) && x.value !== undefined && String(x.value).trim())
      .map(x => ({ id: x.id || rid(), kind: x.kind, value: short(x.value, 120), until: parseInt(x.until, 10) || 0, reason: short(x.reason || '', 200) }));
  }
  if (Array.isArray(n.routes)) {
    const old = new Map((t.routes || []).map(r => [r.id, r]));
    t.routes = n.routes.slice(0, 50).filter(r => ['telegram', 'email', 'discord', 'slack'].includes(r.channel)).map(r => {
      const o = { id: r.id || rid(), name: short(r.name || r.channel, 60), channel: r.channel, minSeverity: SEVS.includes(r.minSeverity) ? r.minSeverity : 'High',
        types: Array.isArray(r.types) ? r.types.map(x => short(x, 80)).filter(Boolean).slice(0, 20) : [], enabled: r.enabled !== false };
      if (r.channel === 'discord' || r.channel === 'slack') {
        // URL webhook bi mat: nhan URL moi (ma hoa) hoac giu ban cu neu client gui ban da che (co dau …)
        if (typeof r.target === 'string' && r.target && !r.target.endsWith('…')) {
          if (!webhookOk(r.target)) throw new HttpError(400, 'Route ' + o.name + ': webhook phai la https://');
          o.targetEnc = encrypt(r.target.trim());
        } else if (old.get(o.id) && old.get(o.id).targetEnc) o.targetEnc = old.get(o.id).targetEnc;
        else throw new HttpError(400, 'Route ' + o.name + ': thieu URL webhook');
      } else o.target = short(r.target || '', 200);
      return o;
    });
  }
}

// Tao lai khoa ingest moi (khi nghi bi lo)
function regenerateIngestKey() { col.data.ingestKey = randomToken(24); col.save(); return col.data.ingestKey; }

module.exports = { get, masked, update, sevAtLeast, regenerateIngestKey, decrypt, migrate, SEV };
