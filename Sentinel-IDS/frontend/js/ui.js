/**
 * ui.js — Cac HAM TIEN ICH giao dien dung chung cho moi trang (view).
 *
 * Quan trong nhat cho nguoi moi la ham h(tag, props, ...children): no tao 1 phan tu DOM.
 *   Vi du:  h('button', { class: 'btn', onclick: fn }, 'Bam vao')  ->  <button class="btn">Bam vao</button>
 *   - props: thuoc tinh (class, style, onclick...). children: chu hoac phan tu con.
 *   - h() dung textContent (KHONG dung innerHTML) nen an toan truoc XSS (khong chen ma la).
 * Ngoai ra co: icon() (ve icon SVG), toast() (thong bao goc man hinh), modal()/confirmBox()
 *   (hop thoai), field()/input()/select()/check()/pw() (o nhap lieu), va cac ham dinh dang
 *   thoi gian (fmtTime...), T(vi, en) (chon chu theo ngon ngu), download() (tai file).
 * Moi file views/*.js dung cac ham nay de dung giao dien, va tu dang ky vao window.Views.
 */
window.Views = window.Views || {};
// replaceChildren an toan: bo qua null/undefined/false, tu lam phang mang
(function () {
  const orig = Element.prototype.replaceChildren;
  const flat = a => a.flatMap(x => Array.isArray(x) ? flat(x) : [x]).filter(x => x !== null && x !== undefined && x !== false);
  Element.prototype.replaceChildren = function (...kids) { return orig.apply(this, flat(kids)); };
})();
(function () {
  const LANG_KEY = 'sentinel_lang';
  let lang = localStorage.getItem(LANG_KEY) || 'vi';
  // T("tieng viet", "english")
  const T = (vi, en) => (lang === 'en' && en !== undefined ? en : vi);
  const getLang = () => lang;
  const setLang = l => { lang = l; localStorage.setItem(LANG_KEY, l); };

  // ---------- Hyperscript ----------
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
      else if (k === 'value') el.value = v;
      else if (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'readOnly') el[k] = !!v;
      else if (k === 'html') throw new Error('html= khong duoc phep (chong XSS)');
      else el.setAttribute(k, v === true ? '' : v);
    }
    const add = k => {
      if (k === undefined || k === null || k === false) return;
      if (Array.isArray(k)) return k.forEach(add);
      el.appendChild(k instanceof Node ? k : document.createTextNode(String(k)));
    };
    kids.forEach(add);
    return el;
  }

  // ---------- Icon ----------
  const P = {
    server: '<rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01M12 7h5M12 17h5"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.2 3 14.8 0 18M12 3c-3 3.2-3 14.8 0 18"/>',
    terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M12 15h5"/>',
    shield: '<path d="M12 2.5L19.5 5.3V11.5C19.5 16.3 16.4 19.9 12 21.6C7.6 19.9 4.5 16.3 4.5 11.5V5.3Z"/><path d="M9 12l2 2 4-4"/>',
    chart: '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',
    db: '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
    bolt: '<path d="M13 2L4 14h7l-1 8 9-12h-7z"/>',
    list: '<path d="M9 6h11M9 12h11M9 18h11M4 6h.01M4 12h.01M4 18h.01"/>',
    bell: '<path d="M6 16v-5a6 6 0 0112 0v5l2 2H4z"/><path d="M10 21h4"/>',
    plug: '<path d="M9 2v5M15 2v5M6 7h12v4a6 6 0 01-12 0zM12 17v5"/>',
    cube: '<path d="M12 2l9 5v10l-9 5-9-5V7z"/><path d="M12 12l9-5M12 12L3 7M12 12v10"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 4-6 8-6s8 2 8 6"/>',
    users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c0-3.6 3-5.5 6.5-5.5s6.5 1.9 6.5 5.5M16 4.8a3.5 3.5 0 010 6.4M18 14.8c2.2.6 3.5 2.2 3.5 5.2"/>',
    lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>',
    gear: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/>',
    ban: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
    file: '<path d="M6 3h8l5 5v13H6z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M19 5l-1.5 1.5M6.5 17.5L5 19"/>',
    moon: '<path d="M20 14A8 8 0 1110 4a7 7 0 0010 10z"/>',
    volume: '<path d="M11 5L6 9H2v6h4l5 4zM15.5 8.5a5 5 0 010 7M19 5a10 10 0 010 14"/>',
    mute: '<path d="M11 5L6 9H2v6h4l5 4zM23 9l-6 6M17 9l6 6"/>',
    x: '<path d="M6 6l12 12M18 6L6 18"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6"/>',
    edit: '<path d="M4 20h4L19 9l-4-4L4 16zM13.5 6.5l4 4"/>',
    refresh: '<path d="M20 11a8 8 0 00-14.5-4M4 4v4h4M4 13a8 8 0 0014.5 4M20 20v-4h-4"/>',
    copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/>',
    download: '<path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M7 10l5 5 5-5M12 15V3"/>',
    power: '<path d="M12 3v9M6.5 6.5a8 8 0 1011 0"/>',
    link: '<path d="M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1"/>',
    arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
    check: '<path d="M5 12l5 5 9-10"/>',
    eye: '<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/>',
    logout: '<path d="M9 4H5a2 2 0 00-2 2v12a2 2 0 002 2h4M16 8l4 4-4 4M20 12H9"/>',
    menu: '<path d="M4 6h16M4 12h16M4 18h16"/>',
    key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3"/>',
    route: '<circle cx="5" cy="6" r="2"/><circle cx="19" cy="18" r="2"/><path d="M7 6h7a3 3 0 010 6H10a3 3 0 000 6h7"/>',
    activity: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
    home: '<path d="M3 11l9-8 9 8M5 10v10h14V10"/>',
    open: '<path d="M14 4h6v6M20 4l-9 9M18 14v6H4V6h6"/>',
    scissors: '<circle cx="6" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M8.5 8l11 9M8.5 16l11-9"/>',
    eyeoff: '<path d="M3 3l18 18M10.6 6.1A10 10 0 0112 6c6 0 10 6 10 6a17 17 0 01-3.2 3.9M6.7 6.7C4 8.5 2 12 2 12s4 7 10 7c1.7 0 3.2-.4 4.5-1M9.9 9.9a3 3 0 004.2 4.2"/>',
    warn: '<path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18h.01"/>',
    // ---- Icon MOI cho cac chuc nang V3 ----
    bellring: '<path d="M6 16v-5a6 6 0 0112 0v5l2 2H4z"/><path d="M10 21h4"/><path d="M2 8a6 6 0 013-5M22 8a6 6 0 00-3-5"/>',
    mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>',
    discord: '<path d="M8 12a1 1 0 100-.01M16 12a1 1 0 100-.01"/><path d="M7 7c3-1 7-1 10 0l2 10c-1.5 1-3 1.6-4.5 2l-1-2M8 19c-1.5-.4-3-1-4.5-2L5.5 7"/>',
    slack: '<path d="M9 3a1.5 1.5 0 000 3h1.5V4.5A1.5 1.5 0 009 3zM9 8H4.5a1.5 1.5 0 100 3H9zM15 21a1.5 1.5 0 000-3h-1.5v1.5A1.5 1.5 0 0015 21zM15 16h4.5a1.5 1.5 0 100-3H15z"/>',
    network: '<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5v4M12 11.5L6 17M12 11.5L18 17"/>',
    packet: '<path d="M3 7l9-4 9 4v10l-9 4-9-4z"/><path d="M3 7l9 4 9-4M12 11v10"/>',
    scale: '<path d="M12 3v18M7 7h10M7 7l-3 6a3 3 0 006 0zM17 7l-3 6a3 3 0 006 0z"/>',
    save: '<path d="M5 3h12l4 4v14H5z"/><path d="M8 3v5h8V3M8 21v-7h8v7"/>',
    restore: '<path d="M3 12a9 9 0 109-9 9 9 0 00-7 3.5M3 3v4h4"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    wifi: '<path d="M5 12a10 10 0 0114 0M8.5 15.5a5 5 0 017 0M12 19h.01"/>',
    tool: '<path d="M14 7a4 4 0 00-5 5l-6 6 2 2 6-6a4 4 0 005-5l-2.5 2.5L14 11l-1.5-1.5z"/>'
  };
  const icon = (name, size = 18) => {
    const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    s.setAttribute('viewBox', '0 0 24 24'); s.setAttribute('width', size); s.setAttribute('height', size); s.setAttribute('class', 'i');
    s.innerHTML = P[name] || P.cube;   // P la hang so noi bo, khong chua du lieu nguoi dung
    return s;
  };

  // ---------- Toast ----------
  function toast(msg, type = 'info', ms = 3500) {
    let box = document.getElementById('toasts');
    if (!box) { box = h('div', { id: 'toasts' }); document.body.appendChild(box); }
    const el = h('div', { class: 'toast ' + type }, msg);
    box.appendChild(el);
    setTimeout(() => el.classList.add('out'), ms - 300);
    setTimeout(() => el.remove(), ms);
  }

  // ---------- Modal ----------
  function modal({ title, body, actions = [], wide = false, onClose, dismissable = true }) {
    const close = () => { ov.remove(); document.removeEventListener('keydown', esc); onClose && onClose(); };
    const esc = e => { if (e.key === 'Escape' && dismissable) close(); };
    // Chi dong khi NHAN va THA chuot deu o vung nen toi. (Boi den van ban roi tha chuot ra ngoai hop thoai
    // truoc day bi hieu nham la click ra ngoai -> dong hop thoai / mat du lieu dang nhap.)
    let downOnOv = false;
    const ov = h('div', { class: 'overlay', onmousedown: e => { downOnOv = e.target === ov; }, onclick: e => { if (e.target === ov && downOnOv && dismissable) close(); downOnOv = false; } },
      h('div', { class: 'modal' + (wide ? ' wide' : '') },
        h('div', { class: 'mh' }, h('b', {}, title), h('button', { class: 'ib', onclick: close, 'aria-label': 'close' }, icon('x'))),
        h('div', { class: 'mb' }, body),
        actions.length ? h('div', { class: 'mf' }, actions.map(a => h('button', { class: 'btn ' + (a.primary ? 'primary' : a.danger ? 'danger' : ''), onclick: async e => { const r = a.onClick ? await a.onClick(e, close) : undefined; if (r !== false && a.close !== false) close(); } }, a.label))) : null));
    document.body.appendChild(ov); document.addEventListener('keydown', esc);
    return { close, el: ov };
  }
  const confirmBox = (msg, label = T('Xác nhận', 'Confirm'), danger = true) => new Promise(res => {
    modal({ title: T('Xác nhận', 'Confirm'), body: h('p', {}, msg), onClose: () => res(false), actions: [{ label: T('Huỷ', 'Cancel'), onClick: () => res(false) }, { label, primary: !danger, danger, onClick: () => res(true) }] });
  });

  // ---------- Dropdown tuy bien (nut xo cac lua chon, co icon) ----------
  function dropdown({ items, value = null, placeholder = '', onChange, grouped = false, width }) {
    let cur = value, openState = false;
    const btn = h('button', { type: 'button', class: 'dd-btn', onclick: e => { e.stopPropagation(); toggle(); } });
    const list = h('div', { class: 'dd-list' });
    const root = h('div', { class: 'dd', style: width ? { width } : {} }, btn, list);
    const render = () => {
      const it = items.find(i => i.value === cur);
      btn.replaceChildren(it && it.icon ? h('span', { class: 'dd-ic' }, icon(it.icon, 18)) : null,
        h('span', { class: 'dd-t' }, it ? h('span', {}, it.label, it.sub ? h('small', {}, it.sub) : null) : h('span', { class: 'mut' }, placeholder)),
        h('span', { class: 'dd-car' }, '▾'));
      list.replaceChildren();
      let lastGroup = null;
      for (const i of items) {
        if (grouped && i.group && i.group !== lastGroup) { list.appendChild(h('div', { class: 'dd-g' }, i.group)); lastGroup = i.group; }
        list.appendChild(h('div', { class: 'dd-i' + (i.value === cur ? ' on' : '') + (i.disabled ? ' dis' : ''), onclick: e => { e.stopPropagation(); if (i.disabled) return; cur = i.value; close(); render(); onChange && onChange(cur, i); } },
          i.icon ? h('span', { class: 'dd-ic' }, icon(i.icon, 18)) : null,
          h('span', { class: 'dd-t' }, i.label, i.sub ? h('small', {}, i.sub) : null),
          i.badge ? h('span', { class: 'chip ' + (i.badgeClass || '') }, i.badge) : null));
      }
    };
    const close = () => { openState = false; root.classList.remove('open'); document.removeEventListener('click', close); };
    const toggle = () => { if (openState) return close(); openState = true; root.classList.add('open'); document.addEventListener('click', close); };
    render();
    root.get = () => cur;
    root.set = v => { cur = v; render(); };
    root.setItems = (it, v) => { items = it; if (v !== undefined) cur = v; render(); };
    return root;
  }

  // ---------- Format ----------
  const pad = n => String(n).padStart(2, '0');
  const fmtTime = ts => { if (!ts) return '—'; const d = new Date(ts); return `${pad(d.getDate())}/${pad(d.getMonth() + 1)} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };
  const fmtDateTime = ts => { if (!ts) return '—'; const d = new Date(ts); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };
  const timeAgo = ts => { if (!ts) return '—'; const s = Math.round((Date.now() - ts) / 1000); if (s < 10) return T('vừa xong', 'just now'); if (s < 60) return s + 's'; if (s < 3600) return Math.round(s / 60) + T(' phút trước', 'm ago'); if (s < 86400) return Math.round(s / 3600) + T(' giờ trước', 'h ago'); return Math.round(s / 86400) + T(' ngày trước', 'd ago'); };
  const fmtBytes = n => { n = n || 0; if (n < 1024) return n + ' B'; if (n < 1048576) return (n / 1024).toFixed(1) + ' KB'; return (n / 1048576).toFixed(1) + ' MB'; };
  const fmtUptime = s => { if (!s) return '—'; const d = Math.floor(s / 86400), hh = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return (d ? d + 'd ' : '') + hh + 'h ' + m + 'm'; };
  const copyText = async t => { try { await navigator.clipboard.writeText(t); toast(T('Đã sao chép', 'Copied'), 'ok', 1500); } catch { toast(T('Không sao chép được', 'Copy failed'), 'bad'); } };
  const download = (name, text, type = 'text/plain') => { const a = h('a', { href: URL.createObjectURL(new Blob([text], { type })), download: name }); document.body.appendChild(a); a.click(); a.remove(); };

  // Form helpers
  const field = (label, input, hint) => h('label', { class: 'fld' }, h('span', {}, label), input, hint ? h('small', { class: 'mut' }, hint) : null);
  const input = (attrs = {}) => h('input', { class: 'inp', ...attrs });
  // O nhap mat khau co nut "xem mat khau" (con mat). Tra ve phan tu co .value / .focus() nhu <input>.
  const pw = (attrs = {}) => {
    const inp = h('input', { class: 'inp', type: 'password', autocomplete: 'off', ...attrs });
    const btn = h('button', { type: 'button', class: 'ib pw-eye', tabindex: '-1', title: T('Hiện/ẩn mật khẩu', 'Show/hide password'), onmousedown: e => e.preventDefault(),
      onclick: () => { const show = inp.type === 'password'; inp.type = show ? 'text' : 'password'; btn.replaceChildren(icon(show ? 'eyeoff' : 'eye', 18)); inp.focus(); } }, icon('eye', 18));
    const w = h('div', { class: 'pw' }, inp, btn);
    Object.defineProperty(w, 'value', { get: () => inp.value, set: v => { inp.value = v; } });
    w.focus = () => inp.focus();
    return w;
  };
  const select = (opts, value, attrs = {}) => h('select', { class: 'inp', ...attrs }, opts.map(([v, l]) => h('option', { value: v, selected: String(v) === String(value) }, l)));
  const check = (label, checked, attrs = {}) => h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked, ...attrs }), h('span', {}, label));
  const sevChip = s => h('span', { class: 'sev ' + String(s).toLowerCase() }, s);
  const empty = (msg, sub) => h('div', { class: 'empty' }, h('b', {}, msg), sub ? h('p', {}, sub) : null);
  // spinner(): vong tron xoay nho — dung trong nut / popup khi dang cho ket qua
  const spinner = () => h('span', { class: 'spin' });
  // readFileB64(file): doc 1 file (pcap / sao luu) thanh chuoi base64 de gui len backend
  const readFileB64 = file => new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(String(r.result).split(',')[1] || ''); r.onerror = rej; r.readAsDataURL(file); });

  // ---------- Combo box (select) dung chung giao dien voi UI.dropdown ----------
  // Van de cu: <select> mac dinh mo ra popup cua trinh duyet (nen trang / chu xam nhat) -> khong khop giao dien toi cua app.
  // Cach lam: giu nguyen the <select> (code cu van doc .value / bat onchange nhu truoc), nhung khi bam vao thi ve
  // popup tu lam (cung kieu .dd-i voi UI.dropdown). Ho tro chuot, ban phim (Enter/Space/mui ten/Esc) va tu dong lat len tren khi het cho.
  (function enhanceSelects() {
    let pop = null, sel = null, opts = [], act = -1;
    function close(focusBack) {
      if (!pop) return;
      pop.remove(); if (sel) sel.classList.remove('open');
      document.removeEventListener('mousedown', onDown, true); document.removeEventListener('keydown', onKey, true);
      window.removeEventListener('resize', onWin); window.removeEventListener('scroll', onScroll, true);
      const s = sel; pop = sel = null; opts = []; act = -1;
      if (focusBack && s && s.isConnected) s.focus();
    }
    const onDown = e => { if (pop && !pop.contains(e.target) && e.target !== sel) close(); };
    const onWin = () => close();
    const onScroll = e => { if (pop && !pop.contains(e.target)) close(); };
    function setAct(i, scroll = true) {
      if (!pop) return;
      const kids = pop.children;
      if (kids[act]) kids[act].classList.remove('act');
      act = i;
      if (kids[act]) { kids[act].classList.add('act'); if (scroll) kids[act].scrollIntoView({ block: 'nearest' }); }
    }
    function step(dir) {
      let i = act;
      for (let n = 0; n < opts.length; n++) { i = (i + dir + opts.length) % opts.length; if (!opts[i].disabled) return setAct(i); }
    }
    function pick(i) {
      const o = opts[i]; if (!o || o.disabled) return;
      const s = sel; close(true);
      if (s.value !== o.value) { s.value = o.value; s.dispatchEvent(new Event('input', { bubbles: true })); s.dispatchEvent(new Event('change', { bubbles: true })); }
    }
    function onKey(e) {
      if (!pop) return;
      const stop = () => { e.preventDefault(); e.stopPropagation(); };
      if (e.key === 'Escape') { stop(); close(true); }                 // Esc chi dong popup, khong dong luon hop thoai phia sau
      else if (e.key === 'ArrowDown') { stop(); step(1); }
      else if (e.key === 'ArrowUp') { stop(); step(-1); }
      else if (e.key === 'Home') { stop(); setAct(opts.findIndex(o => !o.disabled)); }
      else if (e.key === 'End') { stop(); for (let i = opts.length - 1; i >= 0; i--) if (!opts[i].disabled) { setAct(i); break; } }
      else if (e.key === 'Enter' || e.key === ' ') { stop(); pick(act); }
      else if (e.key === 'Tab') close();
    }
    function open(s) {
      if (pop && sel === s) return close(true);
      close();
      opts = [...s.options].filter(o => !o.hidden);
      pop = document.createElement('div'); pop.className = 'sel-pop'; pop.setAttribute('role', 'listbox');
      opts.forEach((o, i) => {
        const d = document.createElement('div');
        d.className = 'dd-i' + (o.selected ? ' on' : '') + (o.disabled ? ' dis' : '');
        d.setAttribute('role', 'option'); d.textContent = o.textContent;
        d.addEventListener('mousedown', e => e.preventDefault());       // giu focus o <select>
        d.addEventListener('click', () => pick(i));
        d.addEventListener('mousemove', () => { if (!o.disabled && act !== i) setAct(i, false); });
        pop.appendChild(d);
      });
      document.body.appendChild(pop); sel = s; s.classList.add('open');
      // dinh vi: ngay duoi o chon, cung do rong; het cho phia duoi thi lat len tren
      const r = s.getBoundingClientRect();
      pop.style.minWidth = r.width + 'px';
      const ph = pop.offsetHeight, pw = pop.offsetWidth, below = innerHeight - r.bottom - 8, above = r.top - 8;
      const up = ph > below && above > below;
      pop.style.maxHeight = Math.max(120, Math.min(260, up ? above : below)) + 'px';
      const h2 = pop.offsetHeight;
      pop.style.left = Math.max(8, Math.min(r.left, innerWidth - pw - 8)) + 'px';
      pop.style.top = (up ? r.top - h2 - 4 : r.bottom + 4) + 'px';
      setAct(Math.max(0, opts.findIndex(o => o.selected)));
      document.addEventListener('mousedown', onDown, true); document.addEventListener('keydown', onKey, true);
      window.addEventListener('resize', onWin); window.addEventListener('scroll', onScroll, true);
    }
    document.addEventListener('mousedown', e => {
      const s = e.target.closest && e.target.closest('select.inp');
      if (!s || e.button !== 0 || s.disabled || s.multiple || s.size > 1) return;
      e.preventDefault(); s.focus(); open(s);
    });
    document.addEventListener('keydown', e => {
      if (pop) return;
      const s = e.target;
      if (!(s instanceof HTMLSelectElement) || !s.classList.contains('inp') || s.disabled || s.multiple) return;
      if (e.key === 'Enter' || e.key === ' ' || e.key === 'F4' || (e.altKey && e.key === 'ArrowDown')) { e.preventDefault(); open(s); }
    });
  })();

  window.UI = { h, icon, toast, modal, confirmBox, dropdown, T, getLang, setLang, fmtTime, fmtDateTime, timeAgo, fmtBytes, fmtUptime, copyText, download, field, input, pw, select, check, sevChip, empty, spinner, readFileB64 };
})();
