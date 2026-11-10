'use strict';
/**
 * discord.js — Gui thong bao qua Discord / Slack bang "Incoming Webhook".
 *
 * Cho nguoi moi:
 *  - "Webhook" la 1 dia chi URL bi mat; gui HTTP POST kem noi dung toi URL do la tin hien ngay trong kenh.
 *  - Discord mong body { content: "..." }; Slack mong { text: "..." }. Ca hai deu la JSON don gian.
 *  - URL webhook duoc MA HOA trong settings.json (giong token Telegram), khong tra ve trinh duyet.
 *  - Dung chung cho ca truong hop test nhanh. Viec gui hang loat co cooldown/retry nam o notify.js.
 */
const settings = require('./settings');
const { decrypt } = require('../security/crypto');

// Gui 1 tin toi webhook (url day du). kind = 'discord' | 'slack' quyet dinh dinh dang body.
async function post(kind, url, text) {
  if (!/^https:\/\//.test(url || '')) throw new Error('Webhook phai la URL https://');
  const safe = kind === 'discord' ? String(text).replace(/@(everyone|here)/g, '@​$1') : String(text);  // chong tag @everyone
  const body = kind === 'discord' ? { content: safe.slice(0, 1990), allowed_mentions: { parse: [] } } : { text: safe.slice(0, 3900) };
  const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(8000) });
  if (!res.ok) throw new Error(`${kind} HTTP ${res.status}`);
  return true;
}

// send(kind, text, overrideUrl?): dung URL da luu (giai ma) hoac URL tam (de test)
async function send(kind, text, overrideUrl) {
  const s = settings.get()[kind];
  const url = overrideUrl || (s && s.webhookEnc ? decrypt(s.webhookEnc) : '');
  if (!url) throw new Error('Chua cau hinh webhook ' + kind);
  return post(kind, url, text);
}

module.exports = { send, post };
