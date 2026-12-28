'use strict';
/** Hub Server-Sent Events: day su kien realtime xuong Frontend (co the nham toi 1 user / 1 role). */
const { localize } = require('../i18n');
const clients = new Map(); // id -> { res, user, lang }
let seq = 0;

function addClient(res, user, lang = 'vi') {
  const id = ++seq;
  clients.set(id, { res, user, lang });
  res.on('close', () => clients.delete(id));
  return id;
}

function emit(event, data, target = null) {
  const msg = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  let msgEn = null;                                  // ban tieng Anh, chi tao khi co client English
  for (const [id, c] of clients) {
    if (target) {
      if (target.userId && c.user.id !== target.userId && !(target.alsoAdmins && c.user.role === 'admin')) continue;
      if (target.role && c.user.role !== target.role) continue;
    }
    if (c.lang === 'en' && msgEn === null) msgEn = `event: ${event}\ndata: ${JSON.stringify(localize(data, 'en'))}\n\n`;
    try { c.res.write(c.lang === 'en' ? msgEn : msg); } catch { clients.delete(id); }
  }
}

setInterval(() => { for (const [id, c] of clients) { try { c.res.write(': ping\n\n'); } catch { clients.delete(id); } } }, 25000).unref();

module.exports = { addClient, emit, count: () => clients.size };
