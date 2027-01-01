'use strict';
/**
 * blocklist.js — "Active Response": chan 1 IP tan cong NGAY TREN may that.
 *
 * Cach hoat dong (cho nguoi moi):
 *  - He thong SSH vao cac VM co vai tro "victim" (may duoc bao ve) va chay lenh `iptables`
 *    de chan (DROP) moi goi tin den tu IP xau. Day la hanh dong that, khong phai gia lap.
 *  - Co the chan co thoi han (duration giay) — het han thi tu dong bo chan.
 *  - KHONG cho chan IP cua chinh he thong/may trung gian (de tranh tu cat ket noi cua minh).
 *  - MOI: che do "wazuh" / "both" gui lenh qua WAZUH ACTIVE RESPONSE (agent Wazuh tu chay firewall-drop),
 *    khong can SSH vao may nan nhan. Chon che do trong Cai dat he thong -> Xu ly su co.
 */
const os = require('os');
const net = require('net');
const store = require('../db/store');
const vms = require('./vms');
const ssh = require('./ssh');
const events = require('./events');
const audit = require('./audit');
const settings = require('./settings');
const wazuh = require('./wazuh');
const { HttpError } = require('../http');

const col = store.open('blocklist', {});

function ownAddresses() {
  const set = new Set(['127.0.0.1', '::1', '0.0.0.0']);
  for (const list of Object.values(os.networkInterfaces())) for (const i of list || []) set.add(i.address);
  for (const v of vms.all()) if ((v.roles || []).includes('gateway')) set.add(v.ip);
  return set;
}

const byRole = r => vms.all().filter(v => v.enabled && (v.roles || []).includes(r));
const enforcers = () => { const fw = byRole('firewall'); return fw.length ? fw : byRole('victim'); };   // co Firewall thi chi chan tai Firewall

// applyOn(): them (add=true) hoac go (add=false) luat chan IP tren 1 VM qua SSH.
//  - iptables -C : kiem tra luat da ton tai chua (tranh them trung)
//  - iptables -I INPUT : chen luat DROP vao dau chuoi INPUT (chan traffic vao may)
//  - DOCKER-USER      : chuoi danh cho container Docker (neu victim chay dich vu trong Docker)
//  - Khi go: lap lai -D cho den khi khong con luat nao (xoa sach)
async function applyOn(vm, ip, add) {
  // Router/Firewall: chan ca luu luong di xuyen qua (FORWARD), khong chi vao chinh no (INPUT)
  const fwd = !(vm.roles || []).includes('firewall') ? '' : add
    ? `iptables -C FORWARD -s ${ip} -j DROP 2>/dev/null || iptables -I FORWARD -s ${ip} -j DROP; `
    : `while iptables -C FORWARD -s ${ip} -j DROP 2>/dev/null; do iptables -D FORWARD -s ${ip} -j DROP; done; `;
  const cmd = fwd + (add
    ? `iptables -C INPUT -s ${ip} -j DROP 2>/dev/null || iptables -I INPUT -s ${ip} -j DROP; iptables -L DOCKER-USER -n >/dev/null 2>&1 && (iptables -C DOCKER-USER -s ${ip} -j DROP 2>/dev/null || iptables -I DOCKER-USER -s ${ip} -j DROP); true`
    : `while iptables -C INPUT -s ${ip} -j DROP 2>/dev/null; do iptables -D INPUT -s ${ip} -j DROP; done; iptables -L DOCKER-USER -n >/dev/null 2>&1 && while iptables -C DOCKER-USER -s ${ip} -j DROP 2>/dev/null; do iptables -D DOCKER-USER -s ${ip} -j DROP; done; true`);
  try {
    const r = await ssh.exec(vm, cmd, { sudo: true, timeout: 15000 });
    return { vmId: vm.id, vm: vm.name, ok: r.code === 0, error: r.code === 0 ? '' : (r.stderr || '').trim().slice(0, 200) };
  } catch (e) { return { vmId: vm.id, vm: vm.name, ok: false, error: e.message }; }
}

// MOI: chan qua Wazuh Active Response (Wazuh agent tu chay firewall-drop). Tra ve 1 dong ket qua giong applyOn.
async function applyWazuh(ip) {
  const w = settings.get().wazuh;
  if (!w.host) return { vmId: 'wazuh', vm: 'Wazuh AR', ok: false, error: 'Chua cau hinh Wazuh (Cai dat he thong)' };
  try {
    const r = await wazuh.activeResponse(ip);
    return { vmId: 'wazuh', vm: 'Wazuh AR', ok: r.ok, error: r.ok ? '' : (r.failed.join('; ') || r.message || 'Khong agent nao nhan lenh'), agents: r.affected };
  } catch (e) { return { vmId: 'wazuh', vm: 'Wazuh AR', ok: false, error: e.message }; }
}

// block(): chan IP theo che do trong Cai dat (activeResponse.mode): 'ssh' | 'wazuh' | 'both'
async function block(ip, { reason, duration = 3600, source = 'manual', ruleSid = null } = {}, user = null) {
  if (!net.isIP(ip)) throw new HttpError(400, 'IP khong hop le');
  if (ownAddresses().has(ip)) throw new HttpError(400, 'Khong the chan IP cua chinh he thong/may trung gian (se tu cat ket noi).');
  const mode = (settings.get().activeResponse || {}).mode || 'ssh';
  const jobs = [];
  if (mode !== 'wazuh') jobs.push(...enforcers().map(v => applyOn(v, ip, true)));   // iptables qua SSH tren cac VM victim
  if (mode !== 'ssh') jobs.push(applyWazuh(ip));                                       // Wazuh Active Response
  const results = await Promise.all(jobs);
  const okN = results.filter(r => r.ok).length;
  const entry = {
    ip, reason: String(reason || 'Chan thu cong tu Sentinel IDS').slice(0, 200), blockedAt: Date.now(),
    duration: Math.max(0, parseInt(duration, 10) || 0), source, ruleSid, results, mode,
    status: !results.length ? 'no-enforcer' : okN === results.length ? 'applied' : okN ? 'partial' : 'failed'
  };
  col.data[ip] = entry; col.save();
  events.emit('ip_blocked', entry);
  audit.log(user, 'blocklist.add', `${ip} (${entry.status}) ${entry.reason}`);
  return entry;
}

async function unblock(ip, user = null) {
  const entry = col.data[ip];
  if (!entry) throw new HttpError(404, 'IP khong co trong danh sach chan');
  const results = await Promise.all(enforcers().map(v => applyOn(v, ip, false)));
  // Wazuh firewall-drop khong co API "go chan": no tu go theo timeout trong ossec.conf cua agent.
  if (entry.mode && entry.mode !== 'ssh') results.push({ vmId: 'wazuh', vm: 'Wazuh AR', ok: true, error: '', note: 'firewall-drop tu go theo timeout cau hinh tren agent' });
  delete col.data[ip]; col.save();
  events.emit('ip_unblocked', { ip });
  audit.log(user, 'blocklist.remove', ip);
  return { ip, results };
}

async function reapply(ip, user) {
  const e = col.data[ip]; if (!e) throw new HttpError(404, 'IP khong co trong danh sach chan');
  return block(ip, { reason: e.reason, duration: e.duration, source: e.source, ruleSid: e.ruleSid }, user);
}

const list = () => Object.values(col.data).sort((a, b) => b.blockedAt - a.blockedAt);
const isBlocked = ip => !!col.data[ip];

setInterval(() => {
  for (const e of Object.values(col.data)) if (e.duration && Date.now() > e.blockedAt + e.duration * 1000) unblock(e.ip).catch(() => {});
}, 30000).unref();

module.exports = { block, unblock, reapply, list, isBlocked, enforcers };
