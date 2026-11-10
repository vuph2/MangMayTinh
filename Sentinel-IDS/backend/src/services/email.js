'use strict';
/**
 * email.js — Gui Email qua SMTP, KHONG dung thu vien ngoai.
 *
 * Giai thich cho nguoi moi (nganh mang):
 *  - SMTP la giao thuc gui mail. Ta "noi chuyen" voi may chu mail bang cac lenh text:
 *      EHLO  -> chao hoi           STARTTLS -> nang cap ket noi len ma hoa TLS (cong 587)
 *      AUTH LOGIN -> dang nhap     MAIL FROM / RCPT TO / DATA -> nguoi gui / nguoi nhan / noi dung
 *      QUIT -> ket thuc
 *  - May chu tra ve ma 3 so: 2xx = ok, 3xx = cho du lieu tiep, 4xx/5xx = loi.
 *  - 2 kieu bao mat: secure=true (465, TLS ngay tu dau) | secure=false (587, STARTTLS).
 *
 * MOI (bao ve thong tin gui mail — muc 9 cua danh sach chong tran):
 *  - verifyTLS: kiem tra chung chi may chu mail (chong gia mao/MITM lay mat mat khau).
 *  - requireTLS: KHONG BAO GIO gui mat khau qua ket noi chua ma hoa. Tat di chi khi dung SMTP lab
 *    (vd MailHog cong 1025) — luc do neu khong co STARTTLS van gui duoc (khong dang nhap).
 *  - Chong "header injection": bo ky tu xuong dong trong Subject/From/To de ke xau khong chen them header.
 *  - Mat khau luon ma hoa AES-256-GCM trong settings.json, khong bao gio tra ve trinh duyet.
 */
const net = require('net');
const tls = require('tls');
const settings = require('./settings');

// Doc 1 phan hoi SMTP day du. SMTP co the tra nhieu dong: "250-..." (con nua) va "250 ..." (dong cuoi).
function readReply(sock) {
  return new Promise((resolve, reject) => {
    let buf = '';
    const onData = d => {
      buf += d.toString('utf8');
      const lines = buf.split(/\r?\n/).filter(Boolean);
      const last = lines[lines.length - 1] || '';
      if (/^\d{3} /.test(last)) { cleanup(); resolve({ code: parseInt(last.slice(0, 3), 10), text: buf.trim() }); }  // gap dong cuoi -> xong
    };
    const onErr = e => { cleanup(); reject(e); };
    const onEnd = () => { cleanup(); reject(new Error('May chu SMTP dong ket noi som')); };
    const timer = setTimeout(() => { cleanup(); reject(new Error('Het thoi gian cho SMTP')); }, 12000);
    function cleanup() { clearTimeout(timer); sock.removeListener('data', onData); sock.removeListener('error', onErr); sock.removeListener('end', onEnd); }
    sock.on('data', onData); sock.on('error', onErr); sock.on('end', onEnd);
  });
}

// Gui 1 lenh roi doc phan hoi. Ma tra ve khong nam trong okCodes -> nem loi.
async function cmd(sock, line, okCodes) {
  if (line !== null) sock.write(line + '\r\n');
  const rep = await readReply(sock);
  if (okCodes && !okCodes.includes(rep.code)) throw new Error(`SMTP ${rep.code}: ${rep.text.slice(0, 300)}`);
  return rep;
}

// Nang cap socket thuong -> TLS (STARTTLS). verify=true thi tu choi chung chi gia/tu ky.
function upgradeTLS(sock, host, verify) {
  return new Promise((resolve, reject) => {
    const secured = tls.connect({ socket: sock, servername: host, rejectUnauthorized: verify }, () => resolve(secured));
    secured.once('error', reject);
  });
}

const clean = s => String(s || '').replace(/[\r\n]+/g, ' ').trim();          // bo xuong dong (chong header injection)
const okAddr = a => /^[^\s<>@,;"]+@[^\s<>@,;"]+$/.test(a);                   // kiem tra dia chi email co ban

/**
 * send({ subject, text, to? }, cfgOverride?): gui 1 email. cfg lay tu settings, co the ghi de de test.
 * to (tuy chon) = nguoi nhan rieng (dung cho dinh tuyen / thong bao ca nhan).
 */
async function send({ subject, text, to }, cfgOverride) {
  const s = settings.get().email;
  const cfg = {
    host: s.host, port: s.port, secure: s.secure, user: s.user,
    pass: s.passEnc ? settings.decrypt(s.passEnc) : '',
    from: s.from || s.user, to: to || s.to, verifyTLS: s.verifyTLS !== false, requireTLS: s.requireTLS !== false,
    ...(cfgOverride || {})
  };
  if (!cfg.host) throw new Error('Chua cau hinh may chu SMTP (host)');
  if (!cfg.to) throw new Error('Chua cau hinh nguoi nhan (to)');
  const from = clean(cfg.from || cfg.user);
  const rcpts = String(cfg.to).split(',').map(clean).filter(Boolean);
  const bad = rcpts.find(r => !okAddr(r)); if (bad) throw new Error('Dia chi nguoi nhan khong hop le: ' + bad);
  if (from && !okAddr(from)) throw new Error('Dia chi nguoi gui (From) khong hop le');

  // 1) Mo ket noi: secure=true -> TLS ngay; nguoc lai -> ket noi thuong (se STARTTLS sau)
  let sock = cfg.secure
    ? tls.connect({ host: cfg.host, port: cfg.port, servername: cfg.host, rejectUnauthorized: cfg.verifyTLS })
    : net.connect({ host: cfg.host, port: cfg.port });
  await new Promise((res, rej) => { sock.once(cfg.secure ? 'secureConnect' : 'connect', res); sock.once('error', rej); });
  let encrypted = !!cfg.secure;

  try {
    await cmd(sock, null, [220]);                                  // may chu chao 220
    const ehlo = await cmd(sock, 'EHLO sentinel-ids', [250]);      // tu gioi thieu, nhan danh sach tinh nang
    if (!cfg.secure) {
      if (/STARTTLS/i.test(ehlo.text)) {                           // may chu ho tro STARTTLS -> nang cap
        await cmd(sock, 'STARTTLS', [220]);
        sock = await upgradeTLS(sock, cfg.host, cfg.verifyTLS);
        encrypted = true;
        await cmd(sock, 'EHLO sentinel-ids', [250]);               // chao lai sau khi da ma hoa
      } else if (cfg.requireTLS) throw new Error('May chu SMTP khong ho tro STARTTLS — da tu choi gui mat khau qua ket noi khong ma hoa (tat "Bat buoc TLS" neu la SMTP lab)');
    }
    if (cfg.user) {                                                // dang nhap neu co tai khoan
      if (!encrypted && cfg.requireTLS) throw new Error('Tu choi AUTH khi chua ma hoa');
      await cmd(sock, 'AUTH LOGIN', [334]);
      await cmd(sock, Buffer.from(cfg.user).toString('base64'), [334]);
      await cmd(sock, Buffer.from(cfg.pass || '').toString('base64'), [235]);
    }
    await cmd(sock, `MAIL FROM:<${from}>`, [250]);                 // nguoi gui
    for (const r of rcpts) await cmd(sock, `RCPT TO:<${r}>`, [250, 251]); // tung nguoi nhan
    await cmd(sock, 'DATA', [354]);                                // bao sap gui noi dung
    const headers = [
      `From: Sentinel IDS <${from}>`, `To: ${rcpts.join(', ')}`, `Subject: ${encodeHeader(clean(subject))}`,
      `Date: ${new Date().toUTCString()}`, 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: 8bit', ''
    ].join('\r\n');
    const body = String(text).replace(/\r?\n/g, '\r\n').replace(/^\./gm, '..'); // "." dau dong -> ".." (khong ket thuc som)
    await cmd(sock, headers + '\r\n' + body + '\r\n.', [250]);
    await cmd(sock, 'QUIT', [221]).catch(() => {});               // loi o buoc chao tam biet khong quan trong
    return { encrypted };
  } finally {
    try { sock.end(); sock.destroy(); } catch {}
  }
}

// Ma hoa tieu de co dau tieng Viet theo chuan RFC 2047 (=?utf-8?B?...?=)
function encodeHeader(str) {
  const s = String(str || '').replace(/[\r\n]+/g, ' ');           // bo xuong dong truoc tien (chong header injection)
  if (/^[\x00-\x7F]*$/.test(s)) return s;                          // thuan ASCII -> giu nguyen
  return '=?utf-8?B?' + Buffer.from(s, 'utf8').toString('base64') + '?=';
}

/** notify(): gui nhung KHONG nem loi (giu de tuong thich voi code cu). */
async function notify(subject, text) {
  try { if (!settings.get().email.enabled) return false; await send({ subject, text }); return true; }
  catch (e) { console.error('[email]', e.message); return false; }
}

module.exports = { send, notify, encodeHeader };
