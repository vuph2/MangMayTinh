'use strict';
/**
 * pcap.js — PHAN TICH file PCAP (ban ghi goi tin mang) — chuc nang MOI.
 *
 * Cho nguoi moi (nganh mang):
 *  - File .pcap / .pcapng la "hop den" ghi lai tung goi tin di qua card mang (bat bang Wireshark/tcpdump).
 *  - File nay tu DOC dinh dang nhi phan cua pcap (KHONG can thu vien ngoai) o muc header:
 *      Global header (24 byte): magic number cho biet thu tu byte (endian) va kieu lien ket (Ethernet...).
 *      Moi goi: Record header (16 byte: thoi gian + do dai) roi den du lieu goi.
 *  - Ta boc tung lop: Ethernet -> IP (IPv4/IPv6) -> TCP/UDP/ICMP, rut ra: IP nguon/dich, cong, giao thuc,
 *    co TCP (SYN/FIN/RST). Tu do thong ke: top IP, top cong, "cuoc tro chuyen" (conversation), va NGHI NGO
 *    tan cong don gian: quet cong (1 IP mo rat nhieu cong), SYN flood (nhieu SYN khong ACK), ICMP flood.
 *  - pcapng (dinh dang moi) phuc tap hon; ta doc duoc block Enhanced Packet (type 6) co ban.
 */
const store = require('../db/store');
const { HttpError } = require('../http');

const col = store.open('pcap_reports', []);                  // luu ket qua phan tich gan day
const MAX_PACKETS = 200000;                                  // tran thi dung (file lab thuong nho)

// Doc so nguyen theo endian (thu tu byte) da xac dinh tu magic number
const u16 = (b, o, le) => le ? b.readUInt16LE(o) : b.readUInt16BE(o);
const u32 = (b, o, le) => le ? b.readUInt32LE(o) : b.readUInt32BE(o);

// Boc 1 goi tin (tu lop lien ket) -> { src, dst, proto, sport, dport, flags, len }
function parsePacket(data, linkType) {
  let off = 0;
  if (linkType === 1) off = 14;                               // Ethernet: 14 byte header; lay EtherType o byte 12-13
  else if (linkType === 113) off = 16;                        // Linux "cooked" capture
  else if (linkType === 101) off = 0;                         // Raw IP
  const ethType = linkType === 1 ? data.readUInt16BE(12) : null;
  if (linkType === 1 && ethType === 0x8100) off += 4;         // co VLAN tag -> bo qua 4 byte
  if (off >= data.length) return null;
  const ver = data[off] >> 4;
  if (ver === 4) return parseIPv4(data, off);
  if (ver === 6) return parseIPv6(data, off);
  return null;
}
const ip4 = (b, o) => `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;
function parseIPv4(b, o) {
  const ihl = (b[o] & 0x0f) * 4, proto = b[o + 9], len = b.readUInt16BE(o + 2);
  const src = ip4(b, o + 12), dst = ip4(b, o + 16);
  return withL4(b, o + ihl, proto, src, dst, len);
}
function parseIPv6(b, o) {
  if (o + 40 > b.length) return null;
  const proto = b[o + 6];
  const hx = (s) => [...b.slice(s, s + 16)].map((x, i) => i % 2 ? x.toString(16) : x.toString(16) + ':').join('').replace(/:$/, '');
  return withL4(b, o + 40, proto, hx(o + 8), hx(o + 24), b.readUInt16BE(o + 4) + 40);
}
function withL4(b, o, proto, src, dst, len) {
  const P = { 6: 'TCP', 17: 'UDP', 1: 'ICMP', 58: 'ICMPv6' }[proto] || ('IP/' + proto);
  const r = { src, dst, proto: P, sport: 0, dport: 0, flags: '', len };
  if ((proto === 6 || proto === 17) && o + 4 <= b.length) { r.sport = b.readUInt16BE(o); r.dport = b.readUInt16BE(o + 2); }
  if (proto === 6 && o + 14 <= b.length) {                     // co TCP nam o byte 13 cua header TCP
    const f = b[o + 13];
    r.flags = [f & 2 && 'S', f & 16 && 'A', f & 1 && 'F', f & 4 && 'R', f & 8 && 'P', f & 32 && 'U'].filter(Boolean).join('');
  }
  return r;
}

// Doc file pcap "classic" (magic a1b2c3d4 / d4c3b2a1)
function readClassic(buf, le, nano) {
  const linkType = u32(buf, 20, le);
  const pkts = []; let off = 24;
  while (off + 16 <= buf.length && pkts.length < MAX_PACKETS) {
    const tsSec = u32(buf, off, le), tsFrac = u32(buf, off + 4, le), capLen = u32(buf, off + 8, le);
    off += 16;
    if (off + capLen > buf.length || capLen > 262144) break;
    const p = parsePacket(buf.slice(off, off + capLen), linkType);
    if (p) { p.ts = tsSec * 1000 + Math.floor(tsFrac / (nano ? 1e6 : 1e3)); pkts.push(p); }
    off += capLen;
  }
  return { pkts, linkType };
}

// Doc file pcapng (block-based) — lay Interface + Enhanced Packet Block (type 6)
function readPcapng(buf) {
  const le = buf.readUInt32LE(8) === 0x1A2B3C4D;               // Byte-Order Magic trong SHB
  const g32 = o => le ? buf.readUInt32LE(o) : buf.readUInt32BE(o);
  let off = 0, linkType = 1; const pkts = [];
  while (off + 12 <= buf.length && pkts.length < MAX_PACKETS) {
    const type = g32(off), len = g32(off + 4);
    if (len < 12 || off + len > buf.length) break;
    if (type === 1) linkType = le ? buf.readUInt16LE(off + 8) : buf.readUInt16BE(off + 8);   // Interface Description Block
    else if (type === 6) {                                      // Enhanced Packet Block
      const capLen = g32(off + 20), dataOff = off + 28;
      if (dataOff + capLen <= buf.length) { const p = parsePacket(buf.slice(dataOff, dataOff + capLen), linkType); if (p) { p.ts = Date.now(); pkts.push(p); } }
    }
    off += len;
  }
  return { pkts, linkType };
}

function readPcap(buf) {
  if (buf.length < 24) throw new HttpError(400, 'File qua nho / khong phai PCAP');
  const magic = buf.readUInt32BE(0);
  if (magic === 0xa1b2c3d4) return readClassic(buf, false, false);   // big-endian, micro giay
  if (magic === 0xd4c3b2a1) return readClassic(buf, true, false);    // little-endian, micro giay
  if (magic === 0xa1b23c4d) return readClassic(buf, false, true);    // nano giay
  if (magic === 0x4d3cb2a1) return readClassic(buf, true, true);
  if (magic === 0x0a0d0d0a) return readPcapng(buf);                  // pcapng
  throw new HttpError(400, 'Khong nhan dang duoc dinh dang (can .pcap hoac .pcapng)');
}

const LINK = { 1: 'Ethernet', 101: 'Raw IP', 113: 'Linux cooked', 127: '802.11' };

/**
 * analyze(b64, name): nhan file dang base64 (do Frontend tai len), phan tich va tra ve bao cao.
 */
function analyze(b64, name = 'capture.pcap', by = '') {
  const buf = Buffer.from(String(b64 || ''), 'base64');
  const { pkts, linkType } = readPcap(buf);
  if (!pkts.length) throw new HttpError(400, 'Khong doc duoc goi tin nao (dinh dang la khong ho tro hoac file rong)');

  const byProto = {}, srcCount = {}, dstPortCount = {}, convo = {}, synPerSrc = {}, synackPerPair = {}, portsPerSrc = {}, icmpPerSrc = {};
  let bytes = 0, tcp = 0, udp = 0, icmp = 0, minTs = Infinity, maxTs = 0, syn = 0, synack = 0;
  for (const p of pkts) {
    bytes += p.len || 0; byProto[p.proto] = (byProto[p.proto] || 0) + 1;
    srcCount[p.src] = (srcCount[p.src] || 0) + 1;
    if (p.ts) { minTs = Math.min(minTs, p.ts); maxTs = Math.max(maxTs, p.ts); }
    if (p.proto === 'TCP') {
      tcp++;
      if (p.dport) dstPortCount[p.dport] = (dstPortCount[p.dport] || 0) + 1;
      const c = `${p.src} → ${p.dst}:${p.dport}`; convo[c] = (convo[c] || 0) + 1;
      if (p.flags === 'S') { syn++; synPerSrc[p.src] = (synPerSrc[p.src] || 0) + 1; (portsPerSrc[p.src] = portsPerSrc[p.src] || new Set()).add(p.dport); }
      if (p.flags.includes('S') && p.flags.includes('A')) { synack++; synackPerPair[`${p.dst}->${p.src}`] = true; }
    } else if (p.proto === 'UDP') { udp++; if (p.dport) dstPortCount[p.dport] = (dstPortCount[p.dport] || 0) + 1; }
    else if (p.proto.startsWith('ICMP')) { icmp++; icmpPerSrc[p.src] = (icmpPerSrc[p.src] || 0) + 1; }
  }
  const top = (obj, n = 10) => Object.entries(obj).sort((a, b) => b[1] - a[1]).slice(0, n).map(([k, v]) => ({ k, v }));

  // --- Phat hien nghi ngo don gian (chi mang tinh canh bao so bo) ---
  const findings = [];
  for (const [ip, ports] of Object.entries(portsPerSrc)) if (ports.size >= 20) findings.push({ sev: 'High', kind: 'Port scan', detail: `${ip} mo toi ${ports.size} cong khac nhau (nghi quet cong — Nmap)` });
  for (const [ip, n] of Object.entries(synPerSrc)) { const acked = synack && synackPerPair[`${ip}->x`]; if (n >= 100 && n > (synack || 0) * 3) findings.push({ sev: 'High', kind: 'SYN flood', detail: `${ip} gui ${n} goi SYN nhung rat it SYN-ACK dap lai (nghi SYN flood)` }); }
  for (const [ip, n] of Object.entries(icmpPerSrc)) if (n >= 200) findings.push({ sev: 'Medium', kind: 'ICMP flood', detail: `${ip} gui ${n} goi ICMP (nghi ping flood)` });
  const uniqueSrc = Object.keys(srcCount).length;
  if (uniqueSrc >= 50 && tcp && syn > tcp * 0.6) findings.push({ sev: 'Medium', kind: 'Distributed', detail: `${uniqueSrc} IP nguon, ty le SYN cao — co the tan cong phan tan (DDoS)` });

  const durationMs = isFinite(minTs) ? maxTs - minTs : 0;
  const report = {
    id: 'pcap-' + Date.now().toString(36), name: String(name).slice(0, 120), by, at: Date.now(),
    packets: pkts.length, truncated: pkts.length >= MAX_PACKETS, bytes, link: LINK[linkType] || ('type ' + linkType),
    durationMs, pps: durationMs ? Math.round(pkts.length / (durationMs / 1000)) : null,
    tcp, udp, icmp, syn, synack, byProto,
    topTalkers: top(srcCount), topPorts: top(dstPortCount), topConversations: top(convo, 12),
    findings
  };
  col.data.unshift({ ...report, topConversations: report.topConversations.slice(0, 5) });   // luu ban rut gon
  if (col.data.length > 50) col.data.length = 50;
  col.save();
  return report;
}

const history = () => col.data.slice(0, 50);

module.exports = { analyze, history };
