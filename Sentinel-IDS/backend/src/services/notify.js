'use strict';
/**
 * notify.js — TRUNG TAM THONG BAO (Notification Hub) + CHONG TRAN CANH BAO khi gui tin.
 *
 * Van de: 1 cuoc tan cong co the sinh hang tram canh bao/phut. Neu moi canh bao gui 1 tin Telegram/Email
 * thi nguoi truc bi "ngap" tin, bot bi Telegram chan, SMTP bi khoa. File nay giai quyet bang 12 co che
 * (dung theo danh sach "Chong tran canh bao" trong tai lieu tuan 5):
 *
 *   1. Loc theo muc do (minSeverity) cho tung kenh / tung tuyen / tung nguoi dung.
 *   2. Leo thang (escalation): canh bao muc cao (mac dinh High) VUOT QUA thoi gian cho (cooldown).
 *   3. Ban tom tat (digest): canh bao bi gop trong luc cooldown -> gom lai gui 1 tin tom tat dinh ky.
 *   4. Dinh tuyen (routing): gui DUNG NGUOI theo muc do / loai tan cong (vd SQLi -> nhom web).
 *   5. Hang doi + gui lai (queue + retry): kenh loi thi thu lai voi thoi gian cho tang dan (30s, 60s, 120s...).
 *   6. Gioi han tong (global rate limit) theo NGUOI NHAN (tin/gio) va theo TAI KHOAN GUI (tin/phut).
 *   7. Luu tru ben vung + nhat ky gui: hang doi va nhat ky nam trong file JSON -> restart khong mat.
 *   8. Loc noi dung truoc khi gui: che mat khau/token/cookie, bo ky tu dieu khien, chong @everyone...
 *   9. Bao ve thong tin gui mail: (xem email.js) TLS bat buoc + kiem tra chung chi + ma hoa mat khau.
 *  10. Danh sach bo qua (suppression) theo IP/loai/SID co thoi han + CHE DO BAO TRI (tam ngung thong bao).
 *  11. Thong bao HET SU CO (recovery): khong con canh bao cua su co trong N phut -> bao "da on dinh".
 *  12. Tuy chinh cho nguoi dung: moi user tu chon kenh, muc do, loai tan cong, gio yen lang (quiet hours).
 *
 * Kenh ho tro: Telegram, Email (SMTP), Discord (webhook), Slack (webhook).
 */
const crypto = require('crypto');
const store = require('../db/store');
const settings = require('./settings');
const telegram = require('./telegram');
const email = require('./email');
const events = require('./events');
const users = require('./users');
const { decrypt } = require('../security/crypto');

// ---- Du lieu ben vung (muc 7) ----
const queue = store.open('notify_queue', []);                       // tin dang cho gui / cho gui lai
const logCol = store.open('notify_log', []);                        // nhat ky gui (moi nhat o dau)
const stateCol = store.open('notify_state', { incidents: {}, digest: [], lastDigest: 0 });  // su co dang theo doi + digest
if (!stateCol.data.incidents) stateCol.data = { incidents: {}, digest: [], lastDigest: 0 };
const st = () => stateCol.data;

const rate = new Map();                                             // khoa -> [moc thoi gian da gui] (muc 6)
const SEV_ICON = { High: '🚨', Medium: '⚠️', Low: 'ℹ️' };
const nid = () => 'n-' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex');
const sevAtLeast = settings.sevAtLeast;

// ======================= 8. LOC NOI DUNG =======================
// Che cac gia tri nhay cam co the nam trong payload (vd tan cong brute-force gui kem mat khau).
const SECRET_PATTERNS = [
  [/(pass(word)?|pwd|passwd|token|secret|api[_-]?key|access[_-]?key|auth)(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s&;,]+)/gi, '$1$3***'],
  [/(authorization\s*:\s*)(bearer|basic)?\s*[A-Za-z0-9._~+/=-]+/gi, '$1$2 ***'],
  [/((set-)?cookie\s*:\s*)[^\r\n]+/gi, '$1***'],
  [/(PHPSESSID|JSESSIONID|session(id)?)=[^\s;&]+/gi, '$1=***'],
  [/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, '***JWT***']            // chuoi giong JWT
];
function redact(text) {
  let s = String(text || '').replace(/[\u0000-\u0008\u000B-\u001F\u007F]/g, '');          // bo ky tu dieu khien (tru \t \n)
  if (settings.get().notify.redact) for (const [re, rep] of SECRET_PATTERNS) s = s.replace(re, rep);
  return s;
}
// Lam an toan theo tung kenh: Discord chong @everyone/@here; Slack doi < > & thanh ma HTML
const forChannel = (ch, s) => ch === 'discord' ? s.replace(/@(everyone|here)/g, '@​$1') : ch === 'slack' ? s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;') : s;

// Dinh dang noi dung 1 canh bao thanh tieu de + than tin
function formatAlert(a) {
  const n = settings.get().notify;
  const title = `[${a.sev.toUpperCase()}] ${a.type}`;
  let text = `${a.signature || a.type}\n${a.ip || '?'}${a.src_port ? ':' + a.src_port : ''} -> ${a.dst_ip || '?'}${a.dst_port ? ':' + a.dst_port : ''} (${a.proto})\n` +
    `Nguon: ${a.source}${a.agent ? ' / ' + a.agent : ''}${a.sid ? ' · SID ' + a.sid : ''}` +
    (a.mitre ? `\nMITRE: ${a.mitre.tactic} / ${a.mitre.technique}` : '') +
    `\nLuc: ${new Date(a.ts).toLocaleString('vi-VN')}`;
  if (n.includePayload && a.payload) text += '\nPayload: ' + String(a.payload).slice(0, 300);
  return { title, text: redact(text) };
}

// ======================= 10. BO QUA + BAO TRI =======================
function maintenanceActive() {
  const m = settings.get().notify.maintenance || {};
  if (!m.enabled) return false;
  if (m.until && Date.now() > m.until) {                            // het gio bao tri -> tu tat
    settings.update({ notify: { maintenance: { enabled: false } } });
    addLog({ kind: 'system', channel: '-', target: '-', status: 'info', title: 'Ket thuc che do bao tri (tu dong)' });
    return false;
  }
  return true;
}
function suppressedBy(a) {
  const now = Date.now();
  return (settings.get().notify.suppress || []).find(x => (!x.until || x.until > now) &&
    ((x.kind === 'ip' && x.value === a.ip) || (x.kind === 'type' && x.value === a.type) || (x.kind === 'sid' && +x.value === +a.sid)));
}

// ======================= 1 + 4 + 12. CHON NGUOI NHAN =======================
// Tra ve danh sach { channel, target, account } se nhan tin cho canh bao muc "sev", loai "type".
function recipients(sev, type, { kind = 'alert' } = {}) {
  const s = settings.get(), out = [], add = (channel, target, account, who) => { if (target && !out.some(o => o.channel === channel && o.target === target)) out.push({ channel, target, account, who }); };
  // (a) Kenh chung cua he thong (Cai dat he thong)
  if (s.telegram.enabled && s.telegram.chatId && sevAtLeast(sev, s.telegram.minSeverity)) add('telegram', s.telegram.chatId, 'telegram-bot', 'system');
  if (s.email.enabled && s.email.to && sevAtLeast(sev, s.email.minSeverity)) add('email', s.email.to, 'smtp:' + (s.email.user || s.email.host), 'system');
  for (const ch of ['discord', 'slack']) if (s[ch].enabled && s[ch].webhookEnc && sevAtLeast(sev, s[ch].minSeverity)) add(ch, 'enc:' + s[ch].webhookEnc, ch + '-webhook', 'system');
  // (b) Dinh tuyen: route chi nhan loai tan cong duoc liet ke (rong = moi loai) va muc do du nguong
  for (const r of s.notify.routes || []) {
    if (!r.enabled || !sevAtLeast(sev, r.minSeverity)) continue;
    if (kind === 'alert' && r.types && r.types.length && !r.types.includes(type)) continue;
    const target = r.targetEnc ? 'enc:' + r.targetEnc : r.target;
    add(r.channel, target, r.channel === 'email' ? 'smtp:' + (s.email.user || s.email.host) : r.channel === 'telegram' ? 'telegram-bot' : r.channel + '-webhook', 'route:' + r.name);
  }
  // (c) Tuy chinh tung nguoi dung (muc 12)
  const hour = new Date().getHours();
  for (const u of users.list()) {
    const p = u.notifyPrefs; if (!p || !p.enabled || u.disabled) continue;
    if (!sevAtLeast(sev, p.minSeverity || 'High')) continue;
    if (kind === 'alert' && p.types && p.types.length && !p.types.includes(type)) continue;
    if (kind === 'digest' && p.digest === false) continue;
    const qs = p.quietStart, qe = p.quietEnd;                       // gio yen lang: chi nhan High
    const quiet = Number.isInteger(qs) && Number.isInteger(qe) && qs !== qe && (qs < qe ? hour >= qs && hour < qe : hour >= qs || hour < qe);
    if (quiet && sev !== 'High') continue;
    if (p.telegram && u.telegramChatId && s.telegram.tokenEnc) add('telegram', u.telegramChatId, 'telegram-bot', 'user:' + u.username);
    if (p.email && u.email && s.email.host) add('email', u.email, 'smtp:' + (s.email.user || s.email.host), 'user:' + u.username);
  }
  return out;
}

// ======================= 5. HANG DOI =======================
function enqueue(item) {
  queue.data.push({ id: nid(), tries: 0, nextAt: Date.now(), createdAt: Date.now(), ...item });
  if (queue.data.length > 2000) queue.data.splice(0, queue.data.length - 2000);   // tran hang doi -> bo tin cu nhat
  queue.save();
  setImmediate(processQueue);
}
function dispatch(sev, type, title, text, kind) {
  const list = recipients(sev, type, { kind });
  for (const r of list) enqueue({ ...r, sev, type, title, text, kind });
  return list.length;
}

// ---- Gui that qua tung kenh ----
async function deliver(it) {
  const target = it.target.startsWith('enc:') ? decrypt(it.target.slice(4)) : it.target;    // giai ma URL webhook luc gui
  const body = forChannel(it.channel, `${SEV_ICON[it.sev] || ''} ${it.title}\n${it.text}`.trim());
  if (it.channel === 'telegram') return telegram.send(body, target);
  if (it.channel === 'email') return email.send({ subject: '[Sentinel IDS] ' + it.title, text: it.text, to: target });
  if (it.channel === 'discord' || it.channel === 'slack') {
    if (!/^https:\/\//.test(target)) throw new Error('Webhook khong hop le');
    const payload = it.channel === 'discord' ? { content: body.slice(0, 1990), allowed_mentions: { parse: [] } } : { text: body.slice(0, 3900) };
    const r = await fetch(target, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload), signal: AbortSignal.timeout(8000) });
    if (!r.ok) throw new Error(`${it.channel} HTTP ${r.status}`);
    return true;
  }
  throw new Error('Kenh khong ho tro: ' + it.channel);
}

// ---- 6. Gioi han tan suat ----
function allow(key, max, windowMs) {
  const now = Date.now(), arr = (rate.get(key) || []).filter(t => now - t < windowMs);
  rate.set(key, arr);
  if (arr.length >= max) return false;
  arr.push(now); return true;
}
const showTarget = it => it.target.startsWith('enc:') ? it.channel + '-webhook' : it.target;

let busy = false;
async function processQueue() {
  if (busy) return; busy = true;
  try {
    const n = settings.get().notify, now = Date.now();
    for (const it of queue.data.filter(x => x.nextAt <= now).slice(0, 25)) {   // moi luot toi da 25 tin
      // 6a. Gioi han theo tai khoan gui (bot/SMTP): vuot -> hoan 15 giay (giu trong hang doi)
      if (!allow('acc:' + it.account, n.perAccountPerMin, 60000)) { it.nextAt = now + 15000; continue; }
      // 6b. Gioi han theo nguoi nhan: vuot -> khong gui le nua, chuyen vao digest (khong mat thong tin)
      if (it.kind === 'alert' && !allow('rcpt:' + it.channel + ':' + it.target, n.perRecipientPerHour, 3600000)) {
        removeFromQueue(it); toDigest({ ts: it.createdAt, sev: it.sev, type: it.type, title: it.title, why: 'rate-limit' });
        addLog({ ...it, status: 'rate-limited' }); continue;
      }
      try {
        await deliver(it);
        removeFromQueue(it); addLog({ ...it, status: 'sent' });
      } catch (e) {
        it.tries++; it.lastError = String(e.message || e).slice(0, 200);
        if (it.tries > n.retryMax) { removeFromQueue(it); addLog({ ...it, status: 'failed' }); }      // het luot -> ghi that bai
        else it.nextAt = Date.now() + Math.min(3600000, 30000 * 2 ** (it.tries - 1));                 // cho tang dan: 30s,60s,120s...
      }
    }
    queue.save();
  } finally { busy = false; }
}
function removeFromQueue(it) { const i = queue.data.indexOf(it); if (i >= 0) queue.data.splice(i, 1); }

function addLog(it) {
  logCol.data.unshift({ ts: Date.now(), id: it.id || nid(), kind: it.kind || 'alert', channel: it.channel, target: it.target ? showTarget(it) : '-', who: it.who || '',
    sev: it.sev || '', title: String(it.title || '').slice(0, 160), status: it.status, tries: it.tries || 0, error: it.lastError || '' });
  if (logCol.data.length > 1000) logCol.data.length = 1000;
  logCol.save();
  events.emit('notify_log', logCol.data[0], { role: 'admin' });
}

// ======================= 2 + 3 + 11. SU CO, COOLDOWN, DIGEST, RECOVERY =======================
const keyOf = a => (a.ip || 'noip') + '|' + a.type;
function toDigest(item) { st().digest.push(item); if (st().digest.length > 5000) st().digest.shift(); stateCol.save(); }

/** onAlert(a): duoc alerts.js goi cho MOI canh bao moi. Quyet dinh gui ngay / gop vao digest / bo qua. */
function onAlert(a) {
  const n = settings.get().notify, now = Date.now();
  const k = keyOf(a), incs = st().incidents;
  const inc = incs[k] || (incs[k] = { key: k, ip: a.ip, type: a.type, sev: a.sev, firstTs: a.ts, lastTs: a.ts, count: 0, lastNotified: 0, lastSev: '', suppressed: 0 });
  inc.lastTs = Math.max(inc.lastTs, a.ts || now); inc.count++;
  if ((settings.SEV[a.sev] || 0) > (settings.SEV[inc.sev] || 0)) inc.sev = a.sev;
  stateCol.save();

  if (maintenanceActive()) { toDigest({ ts: a.ts, sev: a.sev, type: a.type, ip: a.ip, why: 'maintenance' }); return 'maintenance'; }   // 10
  const sup = suppressedBy(a); if (sup) return 'suppressed';                                                                         // 10

  if (inc.lastNotified && now - inc.lastNotified < n.cooldownSec * 1000) {
    // 2. Leo thang: muc >= escalateSeverity va (muc tang len HOAC da qua 60s tu tin truoc) -> gui ngay
    const esc = n.escalateSeverity && sevAtLeast(a.sev, n.escalateSeverity) &&
      ((settings.SEV[a.sev] || 0) > (settings.SEV[inc.lastSev] || 0) || now - inc.lastNotified >= 60000);
    if (!esc) { inc.suppressed++; toDigest({ ts: a.ts, sev: a.sev, type: a.type, ip: a.ip, why: 'cooldown' }); return 'cooldown'; }  // 3
    const f = formatAlert(a);
    dispatch(a.sev, a.type, '⬆ LEO THANG ' + f.title, f.text + `\n(${inc.count} canh bao tu ${new Date(inc.firstTs).toLocaleTimeString('vi-VN')})`, 'alert');
    inc.lastNotified = now; inc.lastSev = a.sev; stateCol.save(); return 'escalated';
  }
  const f = formatAlert(a);
  dispatch(a.sev, a.type, f.title, f.text, 'alert');
  inc.lastNotified = now; inc.lastSev = a.sev; inc.recovered = false; stateCol.save();
  return 'sent';
}

/** touch(a): canh bao bi gop o danh sach (flood control) -> chi cap nhat "lan cuoi thay" cho recovery. */
function touch(a) { const inc = st().incidents[keyOf(a)]; if (inc) { inc.lastTs = Date.now(); inc.count++; stateCol.save(); } }

// 3. Gui ban tom tat (digest). force=true: gui ngay khong cho chu ky.
function flushDigest(force = false) {
  const n = settings.get().notify, s = st();
  if (!s.digest.length || maintenanceActive()) return 0;
  if (!force && (!n.digestEnabled || Date.now() - (s.lastDigest || 0) < n.digestMin * 60000)) return 0;
  const items = s.digest.splice(0); s.lastDigest = Date.now(); stateCol.save();
  const groups = {};
  for (const it of items) { const g = groups[(it.ip || '-') + ' · ' + it.type] || (groups[(it.ip || '-') + ' · ' + it.type] = { n: 0, sev: 'Low' }); g.n++; if ((settings.SEV[it.sev] || 0) > (settings.SEV[g.sev] || 0)) g.sev = it.sev; }
  const maxSev = items.some(i => i.sev === 'High') ? 'High' : items.some(i => i.sev === 'Medium') ? 'Medium' : 'Low';
  const lines = Object.entries(groups).sort((a, b) => b[1].n - a[1].n).slice(0, 15).map(([k, g]) => `• ${k}: ${g.n} lan (${g.sev})`);
  const why = [...new Set(items.map(i => i.why))].join(', ');
  const text = redact(`${items.length} canh bao da duoc GOP (ly do: ${why}) tu ${new Date(Math.min(...items.map(i => i.ts || Date.now()))).toLocaleTimeString('vi-VN')}:\n${lines.join('\n')}` + (Object.keys(groups).length > 15 ? `\n… va ${Object.keys(groups).length - 15} nhom khac` : ''));
  return dispatch(maxSev, 'digest', `📋 Tom tat ${items.length} canh bao`, text, 'digest');
}

// 11. Thong bao het su co: su co da tung bao ma im lang >= recoveryMin phut
function checkRecovery() {
  const n = settings.get().notify, now = Date.now(), incs = st().incidents;
  for (const [k, inc] of Object.entries(incs)) {
    const quietMs = now - inc.lastTs;
    if (inc.lastNotified && n.recoveryEnabled && quietMs >= n.recoveryMin * 60000 && !maintenanceActive()) {
      dispatch(inc.sev, inc.type, `✅ Het su co: ${inc.type} tu ${inc.ip}`,
        `Khong con canh bao moi trong ${n.recoveryMin} phut.\nTong ${inc.count} canh bao, tu ${new Date(inc.firstTs).toLocaleString('vi-VN')} den ${new Date(inc.lastTs).toLocaleString('vi-VN')}.`, 'recovery');
      delete incs[k];
    } else if (quietMs > 6 * 3600000) delete incs[k];             // su co cu khong ai quan tam -> don
  }
  stateCol.save();
}

/** resolve(a): admin danh dau canh bao "da giai quyet" -> gui recovery ngay cho su co do (neu da bao). */
function resolve(a, by) {
  const k = keyOf(a), inc = st().incidents[k];
  if (!inc || !inc.lastNotified) return false;
  dispatch(inc.sev, inc.type, `✅ Da xu ly: ${inc.type} tu ${inc.ip}`, `Danh dau da giai quyet boi ${by || 'admin'}. Tong ${inc.count} canh bao.`, 'recovery');
  delete st().incidents[k]; stateCol.save(); return true;
}

/** system(): thong bao he thong (vd VM mat ket noi / co lai). Van qua loc muc do + hang doi + gioi han. */
function system(sev, title, text) { if (maintenanceActive()) return 0; return dispatch(sev, 'system', title, redact(text), 'system'); }

/** test(): gui tin thu ngay lap tuc qua 1 kenh (bo qua hang doi) de kiem tra cau hinh. */
async function test(channel, target) {
  const s = settings.get();
  const t = target || (channel === 'telegram' ? s.telegram.chatId : channel === 'email' ? s.email.to : s[channel] && s[channel].webhookEnc ? 'enc:' + s[channel].webhookEnc : '');
  if (!t) throw new Error('Chua co dich cho kenh ' + channel);
  if ((channel === 'discord' || channel === 'slack') && target && !/^https:\/\//.test(target)) throw new Error('Webhook phai la https://');
  const it = { channel, target: t, sev: 'Low', title: 'Tin thu nghiem tu Sentinel IDS', text: 'Neu ban doc duoc tin nay, kenh ' + channel + ' da hoat dong.', kind: 'test', who: 'test' };
  try { await deliver(it); addLog({ ...it, status: 'sent' }); return true; }
  catch (e) { addLog({ ...it, status: 'failed', lastError: e.message }); throw e; }
}

function status() {
  return {
    queue: queue.data.length, retrying: queue.data.filter(x => x.tries > 0).length, digest: st().digest.length,
    incidents: Object.values(st().incidents).sort((a, b) => b.lastTs - a.lastTs).slice(0, 50),
    lastDigest: st().lastDigest, maintenance: settings.get().notify.maintenance,
    sent24h: logCol.data.filter(l => l.status === 'sent' && Date.now() - l.ts < 86400000).length,
    failed24h: logCol.data.filter(l => l.status === 'failed' && Date.now() - l.ts < 86400000).length,
    channels: { telegram: !!settings.get().telegram.enabled, email: !!settings.get().email.enabled, discord: !!settings.get().discord.enabled, slack: !!settings.get().slack.enabled }
  };
}
const log = (limit = 200) => logCol.data.slice(0, Math.min(limit, 1000));
const clearQueue = () => { const n = queue.data.length; queue.data.length = 0; queue.save(); return n; };

let timer = null;
function start() {
  if (timer) return;
  timer = setInterval(() => { processQueue(); flushDigest(); checkRecovery(); }, 5000);
  timer.unref();
}

module.exports = { onAlert, touch, resolve, system, flushDigest, checkRecovery, processQueue, test, status, log, clearQueue, start, redact, recipients, formatAlert, _state: st };
