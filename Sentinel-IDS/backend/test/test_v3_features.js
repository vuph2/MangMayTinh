'use strict';
/**
 * test_v3_features.js — Kiem thu cac chuc nang MOI cua ban V3 (khong can mang/VM that):
 *  1. Trung tam thong bao: chong tran (cooldown), leo thang, digest, bo qua, bao tri, loc noi dung.
 *  2. Dinh tuyen (routing) + gioi han tan suat.
 *  3. Phan tich PCAP: tu sinh 1 file pcap trong bo nho roi phan tich.
 *  4. So sanh Snort vs Suricata (parse fast.log + eve.json, ghep theo SID).
 *  5. Sao luu & khoi phuc (round-trip), co mat khau bao ve secret.key.
 *  6. Kiem tra ket noi (nettest): DNS/TCP toi may cuc bo.
 *  7. Email: chong "header injection".
 * Chay:  DATA_DIR=$(mktemp -d) node test/test_v3_features.js
 */
const assert = require('assert');
const net = require('net');
const os = require('os');
const fs = require('fs');
const path = require('path');
if (!process.env.DATA_DIR) process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-v3-'));

const settings = require('../src/services/settings');
const notify = require('../src/services/notify');
const pcap = require('../src/services/pcap');
const compare = require('../src/services/compare');
const backup = require('../src/services/backup');
const nettest = require('../src/services/nettest');
const email = require('../src/services/email');
const store = require('../src/db/store');

let pass = 0, fail = 0;
const ok = (c, m) => { if (c) { pass++; console.log('  ✔', m); } else { fail++; console.log('  ✘ FAIL:', m); } };
const sleep = ms => new Promise(r => setTimeout(r, ms));

(async () => {
  console.log('--- TEST V3 (chuc nang moi) ---');

  // ---------- 1. Trung tam thong bao ----------
  console.log('[1] Trung tam thong bao (chong tran khi gui tin)');
  // Tat het kenh that -> notify se khong gui di dau, nhung van tinh logic cooldown/digest.
  settings.update({ telegram: { enabled: false }, email: { enabled: false }, discord: { enabled: false }, slack: { enabled: false },
    notify: { cooldownSec: 60, escalateSeverity: 'High', digestEnabled: true, digestMin: 1 } });
  const A = { id: 'a1', ip: '10.0.0.9', type: 'Port scan', sev: 'Medium', signature: 'nmap', proto: 'TCP', dst_ip: '10.0.0.1', ts: Date.now() };
  ok(notify.onAlert(A) === 'sent', 'Canh bao dau tien -> gui ngay (sent)');
  ok(notify.onAlert({ ...A, id: 'a2' }) === 'cooldown', 'Canh bao cung IP+loai trong cooldown -> gop (cooldown)');
  const esc = notify.onAlert({ ...A, id: 'a3', sev: 'High' });
  ok(esc === 'escalated', 'Canh bao High vuot cooldown -> leo thang (escalated), ket qua=' + esc);

  // Bo qua (suppression)
  settings.update({ notify: { suppress: [{ kind: 'ip', value: '10.0.0.9' }] } });
  ok(notify.onAlert({ ...A, id: 'a4', type: 'SQL injection' }) === 'suppressed', 'IP trong danh sach bo qua -> suppressed');
  settings.update({ notify: { suppress: [] } });

  // Che do bao tri
  settings.update({ notify: { maintenance: { enabled: true, reason: 'test' } } });
  ok(notify.onAlert({ ...A, id: 'a5', ip: '10.0.0.50', type: 'Flood' }) === 'maintenance', 'Dang bao tri -> maintenance (khong gui)');
  settings.update({ notify: { maintenance: { enabled: false } } });

  // Loc noi dung (redact): mat khau/cookie bi che
  const red = notify.redact('login password=SuperSecret123 Cookie: session=abc.def');
  ok(!red.includes('SuperSecret123') && !red.includes('abc.def'), 'Loc noi dung: mat khau & cookie bi che');

  // ---------- 2. PCAP ----------
  console.log('[2] Phan tich PCAP');
  const cap = buildPcap();
  const rep = pcap.analyze(cap.toString('base64'), 'test.pcap', 'tester');
  ok(rep.packets >= 30, 'Doc duoc ' + rep.packets + ' goi tu pcap tu tao');
  ok(rep.findings.some(f => f.kind === 'Port scan'), 'Phat hien nghi van "Port scan" (1 IP mo nhieu cong)');
  ok(rep.topPorts.length > 0 && rep.tcp > 0, 'Co thong ke top cong & dem TCP');

  // ---------- 3. So sanh Snort vs Suricata ----------
  console.log('[3] So sanh Snort vs Suricata');
  const suri = '01/01/2026-10:00:00.000000  [**] [1:2001:1] ET SCAN Nmap [**] [Classification: Attempted] [Priority: 1] {TCP} 1.1.1.1:5 -> 2.2.2.2:80';
  const snort = '01/01-10:00:01.000000  [**] [1:2001:1] ET SCAN Nmap [**] [Priority: 1] {TCP} 1.1.1.1:5 -> 2.2.2.2:80\n' +
                '01/01-10:00:02.000000  [**] [1:3003:2] SNORT-only rule [**] [Priority: 2] {TCP} 3.3.3.3:9 -> 2.2.2.2:22';
  const cmp = compare.compare(suri, snort);
  ok(cmp.a.total === 1 && cmp.b.total === 2, 'Dem dung so canh bao moi ben (Suricata 1, Snort 2)');
  ok(cmp.overlap.both.length === 1 && cmp.overlap.both[0].sid === 2001, 'Ghep dung canh bao TRUNG theo SID 2001');
  ok(cmp.overlap.onlyB.some(x => x.sid === 3003), 'Nhan ra canh bao chi Snort co (SID 3003)');

  // ---------- 4. Sao luu & khoi phuc ----------
  console.log('[4] Sao luu & khoi phuc (round-trip)');
  const wl = store.open('whitelist', { ips: [], sids: [] });
  wl.data.ips.push({ ip: '9.9.9.9', reason: 'backup-test', addedAt: Date.now() }); wl.save(true);
  const bak = backup.create({ password: 'protect123' });
  ok(bak.b64 && bak.withSecret, 'Tao goi sao luu co bao ve secret.key');
  wl.data.ips = []; wl.save(true);                               // xoa du lieu
  const rr = backup.restore(bak.b64, { password: 'protect123' });
  ok(rr.restored.includes('whitelist'), 'Khoi phuc tra lai collection whitelist');
  ok(store.open('whitelist', {}).data.ips.some(e => e.ip === '9.9.9.9'), 'Du lieu whitelist da duoc khoi phuc');
  let threw = false; try { backup.restore(bak.b64, { password: 'sai-mat-khau' }); } catch { threw = true; }
  ok(threw, 'Mat khau sai -> tu choi giai ma secret.key');

  // ---------- 5. Nettest (DNS/TCP cuc bo) ----------
  console.log('[5] Kiem tra ket noi (nettest)');
  const srv = net.createServer(s => s.end()).listen(0, '127.0.0.1');
  await new Promise(r => srv.once('listening', r));
  const portUsed = srv.address().port;
  const adminUser = { id: 'u1', role: 'admin', portPolicy: { allowCustomTarget: true } };
  const tcpOpen = await nettest.run(adminUser, 'tcp', { host: '127.0.0.1', port: portUsed });
  ok(tcpOpen.ok === true, 'TCP toi cong dang mo -> ok');
  const tcpClosed = await nettest.run(adminUser, 'tcp', { host: '127.0.0.1', port: 1 });
  ok(tcpClosed.ok === false, 'TCP toi cong dong -> that bai (dung ky vong)');
  srv.close();
  let badThrew = false; try { nettest.validate('ip', 'khong-phai-ip'); } catch { badThrew = true; }
  ok(badThrew, 'Nhap IP sai dinh dang -> bi tu choi');

  // ---------- 6. Email header injection ----------
  console.log('[6] Email chong header injection');
  const hdr = email.encodeHeader('Canh bao\r\nBcc: evil@x.com');
  ok(!/\r|\n/.test(hdr), 'Tieu de email bi loai bo ky tu xuong dong (chong chen header)');

  console.log(`\n========================================\nV3: ${pass} dat, ${fail} that bai\n========================================`);
  process.exit(fail ? 1 : 0);
})();

// Tu tao 1 file pcap (classic, little-endian, Ethernet) voi: 1 IP quet 25 cong + vai goi khac
function buildPcap() {
  const parts = [];
  const gh = Buffer.alloc(24);
  // magic bytes d4 c3 b2 a1 -> readUInt32BE = 0xd4c3b2a1 -> pcap classic LITTLE-endian (khop record header LE ben duoi)
  gh.writeUInt32BE(0xd4c3b2a1, 0); gh.writeUInt16LE(2, 4); gh.writeUInt16LE(4, 6);
  gh.writeUInt32LE(65535, 16); gh.writeUInt32LE(1, 20);        // snaplen, network=1 (Ethernet)
  parts.push(gh);
  const mkTcp = (src, dst, sport, dport, synFlag) => {
    const eth = Buffer.alloc(14); eth.writeUInt16BE(0x0800, 12);
    const ip = Buffer.alloc(20); ip[0] = 0x45; ip[9] = 6; ip.writeUInt16BE(40, 2);
    src.split('.').forEach((o, i) => ip[12 + i] = +o); dst.split('.').forEach((o, i) => ip[16 + i] = +o);
    const tcp = Buffer.alloc(20); tcp.writeUInt16BE(sport, 0); tcp.writeUInt16BE(dport, 2); tcp[12] = 0x50; tcp[13] = synFlag ? 0x02 : 0x10;
    return Buffer.concat([eth, ip, tcp]);
  };
  const addPkt = pkt => { const rh = Buffer.alloc(16); rh.writeUInt32LE(Math.floor(Date.now() / 1000), 0); rh.writeUInt32LE(0, 4); rh.writeUInt32LE(pkt.length, 8); rh.writeUInt32LE(pkt.length, 12); parts.push(rh, pkt); };
  for (let port = 20; port <= 44; port++) addPkt(mkTcp('192.168.1.66', '192.168.1.10', 40000, port, true));   // 25 cong -> port scan
  for (let i = 0; i < 5; i++) addPkt(mkTcp('192.168.1.20', '192.168.1.10', 50000 + i, 443, false));
  return Buffer.concat(parts);
}
