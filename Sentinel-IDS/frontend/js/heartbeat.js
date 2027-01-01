/** heartbeat.js — Nhip tim ve bang code (SVG, khong dung anh) + thanh "pin sac" cho Connection test. */
(function () {
  const NS = 'http://www.w3.org/2000/svg';
  // 1 nhip: [vi tri, do cao]  (am = len tren)
  const BEAT = [[0,0],[.12,-.3],[.24,.25],[.38,-1],[.54,.85],[.68,-.35],[.82,.2],[1,0]];
  const svgEl = (tag, cls) => { const e = document.createElementNS(NS, tag); e.setAttribute('class', cls); return e; };
  // Song: 5% thang -> 90% zic-zac -> 5% thang
  function wave(len) {
    const n = Math.max(1, Math.round(len / 45)), pts = [[0, 0]];
    for (let b = 0; b < n; b++) BEAT.forEach(([x, y]) => pts.push([len * (.05 + .9 * (b + x) / n), y]));
    pts.push([len, 0]); return pts;
  }
  const yAt = (p, x) => { for (let i = 1; i < p.length; i++) if (x <= p[i][0]) { const [a, c] = p[i - 1], [b, d] = p[i]; return b === a ? d : c + (d - c) * (x - a) / (b - a); } return 0; };
  const cut = (p, a, b) => [[a, yAt(p, a)], ...p.filter(q => q[0] > a && q[0] < b), [b, yAt(p, b)]];

<<<<<<< HEAD
  function makeTrack(box, rise = 0) {   // rise > 0: duong chu L (phai -> trai, roi di len)
=======
<<<<<<< HEAD
  function makeTrack(box, rise = 0) {   // rise > 0: duong chu L (phai -> trai, roi di len)
=======
<<<<<<< HEAD
  function makeTrack(box, rise = 0) {   // rise > 0: duong chu L (phai -> trai, roi di len)
=======
<<<<<<< HEAD
  function makeTrack(box, rise = 0) {   // rise > 0: duong chu L (phai -> trai, roi di len)
=======
  function makeTrack(box, vertical) {
>>>>>>> 2ca429ac576c57e500eefe368e2d89d291065446
>>>>>>> 0374c1509e294657fc52f5ad8e4dd35427149d4e
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
    const svg = svgEl('svg', 'hb-svg'), base = svgEl('polyline', 'hb-base'), live = svgEl('polyline', 'hb-live'), dot = svgEl('circle', 'hb-dot');
    dot.setAttribute('r', 3.5); svg.append(base, live, dot); box.prepend(svg);
    // from/to: 0..1 doc theo duong noi; head: vi tri cham sang
    return function draw(from, to, head) {
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 0374c1509e294657fc52f5ad8e4dd35427149d4e
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
      const w = box.clientWidth, len = w + rise; if (!w) return;
      const p = wave(len), mid = box.clientHeight / 2, amp = 17;
      const xy = ([x, y]) => {
        if (!rise) return [x, mid + y * amp];
        const a = y * amp * Math.min(1, Math.abs(x - w) / 14);                // thu nho o goc
        return x <= w ? [w - x, mid + a] : [a, mid - (x - w)];
      };
      const str = a => a.map(q => xy(q).join(',')).join(' ');
      if (rise) { p.push([w, yAt(p, w)]); p.sort((a, b) => a[0] - b[0]); }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
      const len = vertical ? box.clientHeight : box.clientWidth; if (!len) return;
      const p = wave(len), mid = vertical ? box.clientWidth / 2 : box.clientHeight / 2, amp = 17;
      const xy = ([x, y]) => vertical ? [mid + y * amp, len - x] : [x, mid + y * amp];   // doc: di tu duoi len
      const str = a => a.map(q => xy(q).join(',')).join(' ');
>>>>>>> 2ca429ac576c57e500eefe368e2d89d291065446
>>>>>>> 0374c1509e294657fc52f5ad8e4dd35427149d4e
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
      base.setAttribute('points', str(p));
      live.setAttribute('points', to > from ? str(cut(p, from * len, to * len)) : '');
      const on = head >= 0 && head <= 1;
      dot.style.display = on ? '' : 'none';
      if (on) { const [cx, cy] = xy([head * len, yAt(p, head * len)]); dot.setAttribute('cx', cx); dot.setAttribute('cy', cy); }
    };
  }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 0374c1509e294657fc52f5ad8e4dd35427149d4e
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
  // Trang thai Wazuh that, hoi backend moi 10 giay
  const wz = { at: 0, api: false, agent: false };
  async function pollWazuh() {
    wz.at = Date.now();
    try { wz.api = !!(await API.get('/wazuh/status')).api.ok; } catch { wz.api = false; }
    try { wz.agent = wz.api && (await API.get('/wazuh/agents')).some(a => a.id !== '000' && a.status === 'active'); } catch { wz.agent = false; }
  }
  function live() {
    const S = window.S || {}, on = (S.vms || []).filter(v => v.on);
    const tun = (S.tunnels || []).filter(x => x.running).length, hit = Date.now() - (S.lastAlertAt || 0) < 8000;
    const wazuh = wz.api || on.some(v => /wazuh/i.test(v.name));
    const ubuntu = wz.agent || on.some(v => !/wazuh|kali|attack/i.test(v.name));
    return { tun, hit,
<<<<<<< HEAD
      nodes: [wazuh, ubuntu, tun > 0 || hit, on.some(v => (v.roles || []).includes('firewall')) || tun > 0 || hit, tun > 0],       // Wazuh, Ubuntu, User, Firewall, Target
=======
      nodes: [wazuh, ubuntu, tun > 0 || hit, tun > 0 || hit, tun > 0],       // Wazuh, Ubuntu, User, Firewall, Target
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
      links: [wazuh && ubuntu && wz.agent, tun > 0, tun > 0, tun > 0] };
  }

  // Chi hien node dang bat; nhip tim chi chay tren doan co ket noi that
  function chain({ root, nodes, links, attack, fw }) {
    const tracks = links.map(l => makeTrack(l, 0)), atk = makeTrack(attack, 66);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
  // Chuoi node: chay toi (dau -> Dich) roi chay nguoc (Dich -> dau); attacker ban len Firewall
  function chain({ root, nodes, links, attack, fw }) {
    const tracks = links.map(l => makeTrack(l, false)), atk = makeTrack(attack, true);
>>>>>>> 2ca429ac576c57e500eefe368e2d89d291065446
>>>>>>> 0374c1509e294657fc52f5ad8e4dd35427149d4e
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
    const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
    let raf = 0, t = 0, last = 0, a = 0, seen = false;
    function frame(now) {
      if (root.isConnected) seen = true; else if (seen) { raf = 0; return; }
      const dt = Math.min(50, now - (last || now)); last = now;
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
      if (window.API && Date.now() - wz.at > 10000) pollWazuh();
      const st = live(), box = attack.parentNode;
      nodes.forEach((n, i) => n.classList.toggle('off', !st.nodes[i]));
      const ip = window.Tour && Tour.ip(), sub = ip && nodes[2].querySelector('small');
      if (sub && sub.textContent !== ip) sub.textContent = ip;
      links.forEach((l, i) => l.classList.toggle('off', !st.links[i]));
      box.classList.toggle('off', !st.hit);
      // Cot bi an thu ve 0 de phan dang hien luon nam GIUA
      const vis = i => st.nodes[i] || (i === 4 && st.hit), cols = [];
      nodes.forEach((n, i) => {
        cols.push(vis(i) ? 'minmax(86px,190px)' : '0px');
        if (i < 4) cols.push(vis(i) && vis(i + 1) ? 'minmax(76px,230px)' : vis(i) && [1, 2, 3, 4].some(k => k > i && vis(k)) ? '40px' : '0px');
      });
      const tpl = cols.join(' ');
      if (root.dataset.cols !== tpl) { root.dataset.cols = tpl; root.style.gridTemplateColumns = tpl; }
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
      if (window.API && Date.now() - wz.at > 10000) pollWazuh();
      const st = live(), box = attack.parentNode;
      nodes.forEach((n, i) => n.classList.toggle('off', !st.nodes[i]));
      links.forEach((l, i) => l.classList.toggle('off', !st.links[i]));
      box.classList.toggle('off', !st.hit);
>>>>>>> 0374c1509e294657fc52f5ad8e4dd35427149d4e
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
      root.classList.toggle('empty', !st.hit && !st.nodes.some(Boolean));
      if (root.classList.contains('guard')) {
        const linked = st.links.some(Boolean);
        root.classList.toggle('st-live', linked); root.classList.toggle('st-idle', !linked);
        const pill = root.querySelector('.path-pill');
        const txt = st.hit ? UI.T('Đang bị tấn công', 'Under attack') : st.tun ? 'LIVE · ' + st.tun : linked ? UI.T('Đã kết nối', 'Connected') : UI.T('Chưa có kết nối', 'No active connection');
        if (pill && pill.textContent !== txt) pill.textContent = txt;
      }
      const lo = st.links.indexOf(true), span = st.links.lastIndexOf(true) + 1 - lo;
      let g = -9, fwd = true;
      if (lo >= 0 && !still) {
        t = (t + dt / 800) % (span * 2); fwd = t < span; g = lo + (fwd ? t : span * 2 - t);
      }
      tracks.forEach((draw, i) => {
        const from = fwd ? g - .85 : g, to = fwd ? g : g + .85;
        if (st.links[i]) draw(Math.max(0, from - i), Math.min(1, to - i), g - i); else draw(0, 0, -1);
      });
      nodes.forEach((n, i) => n.classList.toggle('beat', Math.abs(g - i) < .16));
      a = st.hit ? (a + dt / 1400) % 1 : 0;
      const h = a / .7;
      atk(Math.max(0, h - .7), st.hit && !still ? Math.min(1, h) : 0, st.hit && !still ? h : -1);
      fw.classList.toggle('hit', st.hit && !still && a > .68 && a < .92);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
      const has = c => root.classList.contains(c);
      const move = !still && !has('st-idle') && !has('st-cut');
      const leg = has('st-probing') ? 500 : has('st-live') ? 700 : 1000;       // ms cho 1 doan
      const span = has('st-bad') ? links.length - 1 : links.length;          // loi: dung o Firewall
      t = (t + dt / leg) % (span * 2);
      const fwd = t < span, g = move ? (fwd ? t : span * 2 - t) : -9;
      tracks.forEach((draw, i) => {
        const lo = fwd ? g - .85 : g, hi = fwd ? g : g + .85;
        draw(Math.max(0, lo - i), Math.min(1, hi - i), g - i);
      });
      nodes.forEach((n, i) => n.classList.toggle('beat', Math.abs(g - i) < .16));
      a = (a + dt / 1400) % 1;                                                // tan cong: chay len, bi chan
      const h = still ? 1 : a / .7;
      atk(Math.max(0, h - .7), Math.min(1, h), still ? -1 : h);
      fw.classList.toggle('hit', !still && a > .68 && a < .92);
>>>>>>> 2ca429ac576c57e500eefe368e2d89d291065446
>>>>>>> 0374c1509e294657fc52f5ad8e4dd35427149d4e
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
      raf = requestAnimationFrame(frame);
    }
    const start = () => { if (!raf) { last = 0; seen = false; raf = requestAnimationFrame(frame); } };
    start(); return { start };
  }

  // Pin sac: User <-> Dich, sac toi roi sac nguoc lai trong luc kiem tra
  function battery(userLabel, targetLabel) {
    const { h } = UI, N = 16;
    const cells = Array.from({ length: N }, () => h('i'));
<<<<<<< HEAD
    const end = (ic, name) => h('div', { class: ic === 'user' ? 'batt-end you' : 'batt-end', title: ic === 'user' ? UI.T('Bấm để chọn IP máy cục bộ', 'Click to choose your local host IP') : name }, h('span', {}, UI.icon(ic, 22)), h('b', {}, name), ic === 'user' && window.Tour && Tour.ip() ? h('small', {}, Tour.ip()) : null);
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
    const end = (ic, name) => h('div', { class: 'batt-end', title: name }, h('span', {}, UI.icon(ic, 22)), h('b', {}, name), ic === 'user' && window.Tour && Tour.ip() ? h('small', {}, Tour.ip()) : null);
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
    const fw = end('network', 'Firewall / Router');
    const tgt = end('globe', targetLabel);
    const cap = h('small', { class: 'batt-cap', style: { gridColumn: '1 / -1', justifySelf: 'center', textAlign: 'center' } });
    const el = h('div', { class: 'batt', style: { gridTemplateColumns: '110px minmax(30px,1fr) auto minmax(30px,1fr) 110px' } }, end('user', userLabel), h('div', { class: 'batt-bar' }, cells.slice(0, N / 2)), fw, h('div', { class: 'batt-bar' }, cells.slice(N / 2)), tgt, cap);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
    const end = (ic, name) => h('div', { class: 'batt-end', title: name }, h('span', {}, UI.icon(ic, 22)), h('b', {}, name));
    const fw = end('network', 'Firewall / Router');
    const tgt = end('globe', targetLabel);
    const cap = h('small', { class: 'batt-cap' });
    const el = h('div', { class: 'batt' }, end('user', userLabel), h('div', { class: 'batt-bar' }, cells.slice(0, N / 2)), fw, h('div', { class: 'batt-bar' }, cells.slice(N / 2)), tgt, cap);
<<<<<<< HEAD
>>>>>>> 0374c1509e294657fc52f5ad8e4dd35427149d4e
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
    // Dung yen cho den khi bam Test. frac = ti le buoc kiem tra da qua (0..1)
    let cur = 0, goal = 0, timer = 0, result = null, back = -1;
    const paint = (from, to) => {
      cells.forEach((c, i) => c.className = i >= from && i < to ? 'on' : '');
      fw.classList.toggle('on', timer !== 0 && (from === N / 2 || to === N / 2));
    };
    const way = [userLabel, 'Firewall / Router'];
    const stop = () => { clearInterval(timer); timer = 0; fw.classList.remove('on'); };
    function show(ok, frac, text) {          // hien ket qua ngay, khong chay
      stop(); el.classList.remove('ok', 'bad'); el.classList.add(ok ? 'ok' : 'bad');
      cur = ok ? N : Math.max(1, Math.round(frac * N)); paint(0, cur);
      cap.textContent = text + ' (' + (ok ? 100 : Math.round(frac * 100)) + '%)';
    }
    function tick() {
      if (!el.isConnected) return stop();
      if (cur < goal) { cur++; paint(0, cur); cap.textContent = [...way, targetLabel].join(' → ') + ' · ' + Math.round(cur / N * 100) + '%'; return; }
      if (!result) return;
      if (result.ok && back < N) {              // thanh cong: chay nguoc Dich -> User 1 lan
        back++; paint(N - back, N); cap.textContent = [targetLabel, 'Firewall / Router', userLabel].join(' → '); return;
      }
      show(result.ok, result.frac, result.text);
    }
    function start(name) {
      stop(); if (name) api.setTarget(name);
      cur = goal = 0; result = null; back = 0; el.classList.remove('ok', 'bad'); paint(0, 0);
      timer = setInterval(tick, 60);
    }
    const api = {
      el, start, show,
      setTarget(name) { targetLabel = name; tgt.title = name; tgt.querySelector('b').textContent = name; },
      advance(frac) { goal = Math.round(frac * N); },
      finish(ok, frac, text) { goal = ok ? N : Math.round(frac * N); result = { ok, frac, text }; }
    };
    cap.textContent = UI.T('Bấm Kiểm tra để bắt đầu', 'Press Test to start');
    return api;
  }

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
  // Chuoi day du: Wazuh -> Ubuntu -> User -> Firewall/Router -> Target, attacker danh vao Firewall
  function guard() {
    const { h, icon, T } = UI;
    const node = (ic, name, cls) => h('div', { class: 'node filled ' + cls }, h('div', { class: 'ic' }, icon(ic, 24)), h('b', {}, name), h('small'));
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
=======
    let k = 0;
    const timer = setInterval(() => {
      if (!el.isConnected) return clearInterval(timer);
      const step = k++ % (N * 2), fwd = step < N, head = fwd ? step : N * 2 - 1 - step;
      cells.forEach((c, i) => c.className = (fwd ? i <= head : i >= head) ? 'on' : '');
      fw.classList.toggle('on', head === N / 2 - 1 || head === N / 2);
      cap.textContent = [userLabel, 'Firewall / Router', targetLabel][fwd ? 'slice' : 'toReversed']().join(' → ');
    }, 70);
    return { el, setTarget(name) { targetLabel = name; tgt.title = name; tgt.querySelector('b').textContent = name; }, finish(ok, text) {
      clearInterval(timer); fw.classList.remove('on'); el.classList.add(ok ? 'ok' : 'bad');
      cells.forEach((c, i) => c.className = ok || i < N / 2 ? 'on' : ''); cap.textContent = text;
    } };
  }
>>>>>>> 2ca429ac576c57e500eefe368e2d89d291065446
  // Chuoi day du: Wazuh -> Ubuntu -> User -> Firewall/Router -> Target, attacker danh vao Firewall
  function guard() {
    const { h, icon, T } = UI;
    const node = (ic, name, cls) => h('div', { class: 'node filled ' + cls }, h('div', { class: 'ic' }, icon(ic, 24)), h('b', {}, name));
>>>>>>> 0374c1509e294657fc52f5ad8e4dd35427149d4e
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
    const nodes = [node('server', 'Wazuh', 'tool'), node('server', 'Ubuntu', 'vm'), node('user', 'User', 'you'), node('network', 'Firewall / Router', 'fw'), node('globe', T('Đích', 'Target'), 'tgt')];
    const links = [0, 1, 2, 3].map(() => h('div', { class: 'link' }));
    const attack = h('div', { class: 'hb-line' });
    const atk = h('div', { class: 'hb-atk' }, attack, node('bolt', T('Kẻ tấn công', 'Attacker'), 'atk'));
<<<<<<< HEAD
    const root = h('div', { class: 'path hb guard st-idle' }, nodes[0], links[0], nodes[1], links[1], nodes[2], links[2], nodes[3], links[3], nodes[4], atk, h('div', { class: 'path-pill' }));
=======
<<<<<<< HEAD
    const root = h('div', { class: 'path hb guard st-idle' }, nodes[0], links[0], nodes[1], links[1], nodes[2], links[2], nodes[3], links[3], nodes[4], atk, h('div', { class: 'path-pill' }));
=======
<<<<<<< HEAD
    const root = h('div', { class: 'path hb guard st-idle' }, nodes[0], links[0], nodes[1], links[1], nodes[2], links[2], nodes[3], links[3], nodes[4], atk, h('div', { class: 'path-pill' }));
=======
<<<<<<< HEAD
    const root = h('div', { class: 'path hb guard st-idle' }, nodes[0], links[0], nodes[1], links[1], nodes[2], links[2], nodes[3], links[3], nodes[4], atk, h('div', { class: 'path-pill' }));
=======
    const root = h('div', { class: 'path hb guard st-ready' }, nodes[0], links[0], nodes[1], links[1], nodes[2], links[2], nodes[3], links[3], nodes[4], atk);
>>>>>>> 2ca429ac576c57e500eefe368e2d89d291065446
>>>>>>> 0374c1509e294657fc52f5ad8e4dd35427149d4e
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
    chain({ root, nodes, links, attack, fw: nodes[3] });
    return root;
  }
  // Gan 1 lan vao <main> de moi trang deu thay; tu gan lai khi trang ve lai noi dung
  function mount(main) {
    if (main._guard) return;
    const g = main._guard = guard();
    new MutationObserver(() => { if (g.parentNode !== main) main.prepend(g); }).observe(main, { childList: true });
    main.prepend(g);
  }
  window.Heartbeat = { chain, battery, guard, mount };
})();
