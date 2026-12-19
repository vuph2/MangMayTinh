'use strict';
/**
 * wazuh.js — Ket noi THAT toi Wazuh (mot nen tang SIEM/giam sat an ninh ma nguon mo).
 *  - Wazuh API (cong 55000, dang nhap lay JWT): xem trang thai, danh sach agent.
 *  - Wazuh Indexer / OpenSearch (cong 9200): truy van canh bao trong chi muc wazuh-alerts-*.
 *  - mapHit(): doi 1 ban ghi canh bao Wazuh thanh dinh dang canh bao chung cua he thong
 *    (giu ca truong MITRE rule.mitre neu co).
 * poll(): dinh ky keo canh bao moi tu Wazuh vao danh sach canh bao chung.
 * activeResponse(): MOI — chan IP thong qua Wazuh Active Response (firewall-drop tren agent).
 */
const https = require('https');
const settings = require('./settings');
const alerts = require('./alerts');
const store = require('../db/store');
const { HttpError } = require('../http');
const { decrypt } = require('../security/crypto');

const st = store.open('wazuh_state', { lastTs: '' });
let token = { value: '', exp: 0 };

function req({ method = 'GET', port, path, headers = {}, body }) {
  const w = settings.get().wazuh;
  if (!w.host) throw new HttpError(400, 'Chua cau hinh dia chi Wazuh (Cai dat he thong)');
  return new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : null;
    const r = https.request({
      host: w.host, port, path, method, rejectUnauthorized: !!w.verifyTLS, timeout: 10000,
      headers: { ...(data ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } : {}), ...headers }
    }, res => {
      let out = ''; res.on('data', c => { out += c; });
      res.on('end', () => {
        let json = null; try { json = JSON.parse(out); } catch {}
        resolve({ status: res.statusCode, json, text: out });
      });
    });
    r.on('timeout', () => r.destroy(new Error('Wazuh timeout')));
    r.on('error', reject); if (data) r.write(data); r.end();
  });
}

async function apiToken(force = false) {
  const w = settings.get().wazuh;
  if (!force && token.value && token.exp > Date.now()) return token.value;
  const basic = Buffer.from(`${w.apiUser}:${decrypt(w.apiPassEnc)}`).toString('base64');
  const r = await req({ method: 'POST', port: w.apiPort, path: '/security/user/authenticate?raw=true', headers: { Authorization: 'Basic ' + basic } });
  if (r.status !== 200) throw new HttpError(502, `Wazuh API tu choi dang nhap (HTTP ${r.status})`);
  token = { value: r.text.trim(), exp: Date.now() + 13 * 60000 };
  return token.value;
}
async function api(path) {
  const w = settings.get().wazuh;
  let t = await apiToken();
  let r = await req({ port: w.apiPort, path, headers: { Authorization: 'Bearer ' + t } });
  if (r.status === 401) { t = await apiToken(true); r = await req({ port: w.apiPort, path, headers: { Authorization: 'Bearer ' + t } }); }
  if (r.status >= 400) throw new HttpError(502, `Wazuh API loi HTTP ${r.status}`);
  return r.json;
}
// Goi Wazuh API voi phuong thuc bat ky (PUT/POST...) — dung cho Active Response
async function apiCall(method, path, body) {
  const w = settings.get().wazuh;
  let t = await apiToken();
  let r = await req({ method, port: w.apiPort, path, headers: { Authorization: 'Bearer ' + t }, body });
  if (r.status === 401) { t = await apiToken(true); r = await req({ method, port: w.apiPort, path, headers: { Authorization: 'Bearer ' + t }, body }); }
  if (r.status >= 400) throw new HttpError(502, `Wazuh API loi HTTP ${r.status}: ${((r.json && (r.json.detail || r.json.title)) || r.text || '').toString().slice(0, 200)}`);
  return r.json;
}

/**
 * MOI — WAZUH ACTIVE RESPONSE: yeu cau Wazuh Manager ra lenh cho cac agent chay script chan IP
 * (mac dinh "!firewall-drop" = script co san cua Wazuh, dung iptables tren may agent).
 *   PUT /active-response?agents_list=001,002   body: { command, arguments, alert: { data: { srcip } } }
 * Khac voi chan qua SSH: Backend KHONG can mat khau SSH cua may nan nhan — Wazuh agent tu thuc thi.
 * Go chan: firewall-drop tu go sau "timeout" khai bao trong ossec.conf (xem docs/LAB_SETUP.md).
 */
async function activeResponse(ip, { command, agents } = {}) {
  const ar = settings.get().activeResponse || {};
  const cmd = command || ar.wazuhCommand || '!firewall-drop';
  const list = String(agents || ar.wazuhAgents || 'all').replace(/\s+/g, '');
  const q = list && list !== 'all' ? '?agents_list=' + encodeURIComponent(list) : '';
  const j = await apiCall('PUT', '/active-response' + q, { command: cmd, arguments: [], alert: { data: { srcip: ip } } });
  const d = (j && j.data) || {};
  return { ok: !(d.failed_items || []).length && (d.total_affected_items === undefined || d.total_affected_items > 0), affected: d.affected_items || [], failed: (d.failed_items || []).map(f => (f.id || []).join(',') + ': ' + ((f.error && f.error.message) || 'loi')), message: (j && j.message) || '' };
}

async function indexer(path, body) {
  const w = settings.get().wazuh;
  const basic = Buffer.from(`${w.indexerUser}:${decrypt(w.indexerPassEnc)}`).toString('base64');
  const r = await req({ method: body ? 'POST' : 'GET', port: w.indexerPort, path, headers: { Authorization: 'Basic ' + basic }, body });
  if (r.status >= 400) throw new HttpError(502, `Wazuh Indexer loi HTTP ${r.status}`);
  return r.json;
}

async function status() {
  const out = { configured: !!settings.get().wazuh.host, api: { ok: false }, indexer: { ok: false } };
  if (!out.configured) return out;
  try { const j = await api('/'); out.api = { ok: true, version: j && j.data && j.data.api_version, hostname: j && j.data && j.data.hostname }; } catch (e) { out.api = { ok: false, error: e.message }; }
  try { const j = await indexer('/'); out.indexer = { ok: true, cluster: j && j.cluster_name, version: j && j.version && j.version.number }; } catch (e) { out.indexer = { ok: false, error: e.message }; }
  return out;
}
async function agents() {
  const j = await api('/agents?limit=500&select=id,name,ip,status,os.name,version,lastKeepAlive,group');
  return ((j && j.data && j.data.affected_items) || []).map(a => ({ id: a.id, name: a.name, ip: a.ip, status: a.status, os: a.os && a.os.name, version: a.version, lastKeepAlive: a.lastKeepAlive, group: a.group }));
}

const levelToSev = l => (l >= 10 ? 'High' : l >= 7 ? 'Medium' : 'Low');
function resolveSev(rule, d) {
  const suriSev = (d && d.alert && d.alert.severity) !== undefined ? d.alert.severity : (d && d.severity);
  if (suriSev !== undefined && suriSev !== null) {
    const n = +suriSev;
    if (n === 1) return 'High';
    if (n === 2) return 'Medium';
    return 'Low';
  }
  return levelToSev(rule && rule.level);
}

function mapHit(h) {
  const s = h._source || {}, rule = s.rule || {}, d = s.data || {}, agent = s.agent || {};
  const ip = d.srcip || d.src_ip || (d.alert && d.alert.src_ip) || (s.data && s.data.srcip) || agent.ip || '';
  const sig = (d.alert && d.alert.signature) || d.signature || rule.description || '';
  const sev = resolveSev(rule, d);
  let mitre = null;
  if (rule.mitre) {
    const id = Array.isArray(rule.mitre.id) ? rule.mitre.id[0] : rule.mitre.id;
    const tactic = Array.isArray(rule.mitre.tactic) ? rule.mitre.tactic[0] : rule.mitre.tactic;
    const techName = Array.isArray(rule.mitre.technique) ? rule.mitre.technique[0] : rule.mitre.technique;
    if (id || tactic) {
      mitre = { technique: id || '', tactic: tactic || '', techniqueName: techName || '' };
    }
  }
  return {
    ts: Date.parse(s.timestamp) || Date.now(), ip, src_port: +(d.src_port || d.srcport) || 0,
    dst_ip: d.dstip || d.dest_ip || agent.ip || '', dst_port: +(d.dest_port || d.dstport) || 0, proto: String(d.proto || 'TCP').toUpperCase(),
    type: (d.alert && d.alert.category) || (rule.groups && rule.groups[0]) || 'Wazuh alert',
    tool: d.alert ? 'Suricata' : 'Wazuh',
    sev,
    sid: +(d.alert && d.alert.signature_id) || +rule.id || 0,
    signature: sig,
    payload: String(s.full_log || '').slice(0, 1500),
    source: 'wazuh',
    agent: agent.name || '',
    dedupKey: 'wazuh|' + h._id,
    mitre: mitre || undefined
  };
}

async function searchAlerts(size = 100, since) {
  const body = { size, sort: [{ timestamp: 'asc' }], query: { range: { timestamp: { gt: since } } } };
  const j = await indexer('/wazuh-alerts-*/_search', body);
  return ((j && j.hits && j.hits.hits) || []);
}

/** Truy van Wazuh Indexer trong khoang [fromMs, toMs] va dong bo vao alerts store. */
async function queryRange(fromMs, toMs) {
  const w = settings.get().wazuh;
  if (!w.host) return [];
  const body = {
    size: 200,
    sort: [{ timestamp: 'asc' }],
    query: {
      range: {
        timestamp: {
          gte: new Date(fromMs).toISOString(),
          lte: new Date(toMs).toISOString()
        }
      }
    }
  };
  const j = await indexer('/wazuh-alerts-*/_search', body);
  const hits = (j && j.hits && j.hits.hits) || [];
  const mapped = [];
  for (const h of hits) {
    const m = mapHit(h);
    alerts.add(m);
    mapped.push(m);
  }
  return mapped;
}
async function recentAlerts(size = 50) {
  const j = await indexer('/wazuh-alerts-*/_search', { size, sort: [{ timestamp: 'desc' }], query: { match_all: {} } });
  return ((j && j.hits && j.hits.hits) || []).map(mapHit);
}

let polling = false;
async function poll() {
  const w = settings.get().wazuh;
  if (!w.enabled || !w.host || polling) return;
  polling = true;
  try {
    const since = st.data.lastTs || new Date(Date.now() - 3600000).toISOString();
    const hits = await searchAlerts(200, since);
    for (const h of hits) { alerts.add(mapHit(h)); const t = h._source && h._source.timestamp; if (t) st.data.lastTs = t; }
    if (hits.length) st.save();
  } catch (e) { /* Wazuh tat/hoc sai mat khau: bo qua, thu lai o chu ky sau */ }
  finally { polling = false; }
}
function start() { const loop = () => poll().finally(() => setTimeout(loop, settings.get().wazuh.pollSec * 1000)); setTimeout(loop, 3000); }

module.exports = { status, agents, recentAlerts, start, poll, mapHit, activeResponse, queryRange };
