'use strict';
/**
 * store.js — DATA ACCESS LAYER: luu du lieu ben vung bang cac file JSON trong thu muc data/.
 *
 * Cho nguoi moi:
 *  - Moi "collection" (bo suu tap) = 1 file, vd users -> data/users.json.
 *  - open(name, macDinh) tra ve object { data, save() }. Code khac chi sua col.data roi goi col.save().
 *  - Ghi NGUYEN TU (atomic): ghi ra file tam *.tmp roi doi ten (rename). Neu mat dien giua chung,
 *    file cu van con nguyen -> khong bao gio bi file JSON "dang do".
 *  - save() co "debounce": goi 100 lan trong 0.3 giay thi chi ghi dia 1 lan -> nhanh hon nhieu.
 *  - MOI: file lon (alerts, audit, nhat ky gui thong bao) ghi dang JSON gon (khong thut le)
 *    -> nho hon ~40% va ghi nhanh hon. replace() dung cho chuc nang KHOI PHUC sao luu.
 */
const fs = require('fs');
const path = require('path');
const { DATA_DIR } = require('../config');

fs.mkdirSync(DATA_DIR, { recursive: true });                 // tao thu muc data/ neu chua co
const opened = new Map();                                    // name -> collection da mo (moi file chi mo 1 lan)
const COMPACT = new Set(['alerts', 'audit', 'notify_log', 'notify_queue', 'pcap_reports']);   // file lon -> ghi gon

function open(name, defaultVal) {
  if (opened.has(name)) return opened.get(name);             // da mo roi -> dung lai (chung 1 ban trong bo nho)
  const file = path.join(DATA_DIR, name + '.json');
  let data = defaultVal;
  if (fs.existsSync(file)) {
    try { data = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^﻿/, '')); }   // bo ky tu BOM (Notepad Windows hay chen)
    catch (e) { console.error(`[store] Loi doc ${name}.json:`, e.message); fs.copyFileSync(file, file + '.corrupt-' + Date.now()); }  // giu lai ban hong de xem
  }
  const col = {
    name, file, data, _timer: null,
    // save(now=false): hen ghi sau 300ms (gop nhieu lan sua). now=true -> ghi ngay.
    save(now = false) {
      if (now) return col._flush();
      if (col._timer) return;                                // da hen roi -> khong hen them
      col._timer = setTimeout(col._flush, 300);
    },
    _flush() {
      clearTimeout(col._timer); col._timer = null;
      try {
        const tmp = file + '.tmp';
        const text = COMPACT.has(name) ? JSON.stringify(col.data) : JSON.stringify(col.data, null, 2);
        fs.writeFileSync(tmp, text, { mode: 0o600 });          // 0o600 = chi chu file doc/ghi duoc (bao mat)
        fs.renameSync(tmp, file);                              // doi ten = thao tac nguyen tu tren o dia
      } catch (e) { console.error(`[store] Loi ghi ${name}.json:`, e.message); }
    }
  };
  opened.set(name, col);
  if (!fs.existsSync(file)) col._flush();                    // tao file lan dau
  return col;
}

// replace(): thay TOAN BO du lieu 1 collection (dung khi khoi phuc ban sao luu). Cac service dang giu
// tham chieu "col" van thay du lieu moi vi ho luon doc col.data (khong copy ra bien rieng).
function replace(name, data) {
  const col = opened.get(name);
  if (col) { col.data = data; col._flush(); return true; }
  fs.writeFileSync(path.join(DATA_DIR, name + '.json'), JSON.stringify(data, null, 2), { mode: 0o600 });
  return false;
}

// Danh sach ten tat ca collection dang co tren dia (phuc vu sao luu)
const names = () => fs.readdirSync(DATA_DIR).filter(f => f.endsWith('.json')).map(f => f.slice(0, -5));

// Ghi ngay moi collection dang cho (goi khi tat server de khong mat du lieu)
function flushAll() { for (const c of opened.values()) if (c._timer) c._flush(); }
process.on('exit', flushAll);

module.exports = { open, replace, names, flushAll, DATA_DIR };
