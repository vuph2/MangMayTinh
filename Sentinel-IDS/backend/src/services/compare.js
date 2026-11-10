'use strict';
/**
 * compare.js — SO SANH SNORT va SURICATA (chuc nang MOI).
 *
 * Cho nguoi moi:
 *  - Snort va Suricata la 2 phan mem IDS (phat hien xam nhap) pho bien. Chung doc cung mot luong mang
 *    va dua ra "alert". De danh gia, ta cho CA HAI chay tren cung luu luong roi so sanh ket qua.
 *  - File nay nhan log canh bao cua hai ben (dan tho vao, hoac doc tu VM sensor qua SSH) roi:
 *      1) Chuan hoa moi dong -> { gid, sid, msg, src, dst, proto, sev } (ho tro fast.log ca 2 phan mem,
 *         va eve.json cua Suricata).
 *      2) Ghep theo SID (chu ky). Tinh: so alert moi ben, so alert TRUNG (ca 2 cung bat), RIENG tung ben.
 *      3) So liat bang tinh nang tham khao (kien truc da luong, bo luat, hieu nang...).
 *  - Muc dich hoc tap: thay ro diem giong/khac de chon IDS phu hop cho do an.
 */
const ssh = require('./ssh');
const vms = require('./vms');
const { HttpError } = require('../http');

// fast.log cua Snort 2:   mm/dd-hh:mm:ss.ffffff  [**] [gid:sid:rev] msg [**] [Classification] [Priority: n] {PROTO} src:port -> dst:port
// fast.log cua Suricata:  mm/dd/yyyy-hh:mm:ss.ffffff  [**] [gid:sid:rev] msg [**] ... {PROTO} src:port -> dst:port
const FAST_RE = /\[\*\*\]\s*\[(\d+):(\d+):(\d+)\]\s*(.*?)\s*\[\*\*\](?:\s*\[Classification:\s*(.*?)\])?(?:\s*\[Priority:\s*(\d+)\])?\s*\{([A-Za-z0-9]+)\}\s*([0-9a-fA-F.:]+?):?(\d*)\s*->\s*([0-9a-fA-F.:]+?):?(\d*)/;

function parseFast(line) {
  const m = FAST_RE.exec(line);
  if (!m) return null;
  const prio = +m[6] || 3;
  return { gid: +m[1], sid: +m[2], rev: +m[3], msg: m[4].trim(), cls: m[5] || '', proto: m[7],
    src: m[8], sport: +m[9] || 0, dst: m[10], dport: +m[11] || 0, sev: prio === 1 ? 'High' : prio === 2 ? 'Medium' : 'Low' };
}
function parseEve(line) {
  let e; try { e = JSON.parse(line); } catch { return null; }
  if (e.event_type !== 'alert') return null;
  const a = e.alert || {};
  return { gid: +a.gid || 1, sid: +a.signature_id || 0, rev: +a.rev || 0, msg: a.signature || a.category || '', cls: a.category || '',
    proto: String(e.proto || 'TCP'), src: e.src_ip || '', sport: +e.src_port || 0, dst: e.dest_ip || '', dport: +e.dest_port || 0,
    sev: a.severity === 1 ? 'High' : a.severity === 2 ? 'Medium' : 'Low' };
}
// Nhan dang va parse ca 2 dinh dang
function parseLines(text) {
  const out = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    const t = line.trim(); if (!t) continue;
    const a = t.startsWith('{') ? parseEve(t) : parseFast(t);
    if (a && a.sid) out.push(a);
  }
  return out;
}

function summarize(alerts) {
  const bySid = {}, bySrc = {}, bySev = { High: 0, Medium: 0, Low: 0 };
  for (const a of alerts) {
    bySid[a.sid] = bySid[a.sid] || { sid: a.sid, msg: a.msg, count: 0 };
    bySid[a.sid].count++; bySev[a.sev] = (bySev[a.sev] || 0) + 1;
    if (a.src) bySrc[a.src] = (bySrc[a.src] || 0) + 1;
  }
  return { total: alerts.length, sids: bySid, bySev, uniqueSids: Object.keys(bySid).length, uniqueSrc: Object.keys(bySrc).length };
}

// Bang tinh nang tham khao (kien thuc chung, de nguoi doc so sanh 2 IDS)
const FEATURES = [
  { feature: 'Kiến trúc xử lý', suricata: 'Đa luồng (multi-threaded) — tận dụng nhiều CPU', snort: 'Snort 2: đơn luồng; Snort 3: đa luồng' },
  { feature: 'Định dạng log giàu thông tin', suricata: 'Có eve.json (JSON: flow, HTTP, TLS, DNS, file…)', snort: 'Chủ yếu unified2/fast.log; cần thêm công cụ để ra JSON' },
  { feature: 'Tương thích luật', suricata: 'Chạy được luật Snort + từ khoá riêng', snort: 'Luật Snort (gốc)' },
  { feature: 'Trích xuất file / bắt giao thức', suricata: 'Có sẵn (file extraction, app-layer)', snort: 'Hạn chế hơn (Snort 2)' },
  { feature: 'Ánh xạ MITRE ATT&CK', suricata: 'Qua metadata luật / tích hợp Wazuh', snort: 'Qua công cụ ngoài' },
  { feature: 'Hiệu năng mạng tốc độ cao', suricata: 'Tốt nhờ đa luồng + AF_PACKET', snort: 'Snort 3 cải thiện nhiều so với Snort 2' },
  { feature: 'Cộng đồng & bộ luật', suricata: 'ET Open/Pro, tích hợp tốt với SIEM', snort: 'Talos/Community rules, lâu đời' }
];

/** compare(a, b): so sanh 2 tap log (text). labelA/labelB de dat ten (mac dinh Suricata / Snort). */
function compare(textA, textB, labelA = 'Suricata', labelB = 'Snort') {
  const A = parseLines(textA), B = parseLines(textB);
  if (!A.length && !B.length) throw new HttpError(400, 'Khong doc duoc canh bao nao tu ca hai ben (kiem tra dinh dang fast.log / eve.json)');
  const sa = summarize(A), sb = summarize(B);
  const sidsA = new Set(Object.keys(sa.sids)), sidsB = new Set(Object.keys(sb.sids));
  const both = [...sidsA].filter(s => sidsB.has(s));
  const onlyA = [...sidsA].filter(s => !sidsB.has(s));
  const onlyB = [...sidsB].filter(s => !sidsA.has(s));
  const row = (sid, src) => ({ sid: +sid, msg: (src.sids[sid] || {}).msg || '', count: (src.sids[sid] || {}).count || 0 });
  return {
    labelA, labelB,
    a: { total: sa.total, uniqueSids: sa.uniqueSids, uniqueSrc: sa.uniqueSrc, bySev: sa.bySev },
    b: { total: sb.total, uniqueSids: sb.uniqueSids, uniqueSrc: sb.uniqueSrc, bySev: sb.bySev },
    overlap: {
      both: both.map(s => ({ sid: +s, msg: (sa.sids[s] || sb.sids[s]).msg, a: sa.sids[s].count, b: sb.sids[s].count })).sort((x, y) => (y.a + y.b) - (x.a + x.b)).slice(0, 50),
      onlyA: onlyA.map(s => row(s, sa)).sort((x, y) => y.count - x.count).slice(0, 50),
      onlyB: onlyB.map(s => row(s, sb)).sort((x, y) => y.count - x.count).slice(0, 50),
      agreementPct: (both.length / (new Set([...sidsA, ...sidsB]).size || 1) * 100).toFixed(1)
    },
    features: FEATURES
  };
}

// Doc fast.log tu 1 VM qua SSH (tien loi khi Snort/Suricata chay tren VM sensor)
async function readFromVm(vmId, logPath, lines = 2000) {
  const vm = vms.byId(vmId);
  if (!vm) throw new HttpError(404, 'Khong tim thay VM');
  const safe = String(logPath || '').trim();
  if (!/^[\w./-]+$/.test(safe)) throw new HttpError(400, 'Duong dan log khong hop le');
  const r = await ssh.exec(vm, `tail -n ${Math.min(+lines || 2000, 20000)} ${ssh.shq(safe)} 2>/dev/null`, { timeout: 15000 });
  return r.stdout || '';
}

module.exports = { compare, parseLines, readFromVm, FEATURES };
