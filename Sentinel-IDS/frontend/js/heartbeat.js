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

  function makeTrack(box, vertical) {
    const svg = svgEl('svg', 'hb-svg'), base = svgEl('polyline', 'hb-base'), live = svgEl('polyline', 'hb-live'), dot = svgEl('circle', 'hb-dot');
    dot.setAttribute('r', 3.5); svg.append(base, live, dot); box.prepend(svg);
    // from/to: 0..1 doc theo duong noi; head: vi tri cham sang
    return function draw(from, to, head) {
      const len = vertical ? box.clientHeight : box.clientWidth; if (!len) return;
      const p = wave(len), mid = vertical ? box.clientWidth / 2 : box.clientHeight / 2, amp = 17;
      const xy = ([x, y]) => vertical ? [mid + y * amp, len - x] : [x, mid + y * amp];   // doc: di tu duoi len
      const str = a => a.map(q => xy(q).join(',')).join(' ');
      base.setAttribute('points', str(p));
      live.setAttribute('points', to > from ? str(cut(p, from * len, to * len)) : '');
      const on = head >= 0 && head <= 1;
      dot.style.display = on ? '' : 'none';
      if (on) { const [cx, cy] = xy([head * len, yAt(p, head * len)]); dot.setAttribute('cx', cx); dot.setAttribute('cy', cy); }
    };
  }

  // Chuoi node: chay toi (dau -> Dich) roi chay nguoc (Dich -> dau); attacker ban len Firewall
  function chain({ root, nodes, links, attack, fw }) {
    const tracks = links.map(l => makeTrack(l, false)), atk = makeTrack(attack, true);
    const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
    let raf = 0, t = 0, last = 0, a = 0, seen = false;
    function frame(now) {
      if (root.isConnected) seen = true; else if (seen) { raf = 0; return; }
      const dt = Math.min(50, now - (last || now)); last = now;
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
      raf = requestAnimationFrame(frame);
    }
    const start = () => { if (!raf) { last = 0; seen = false; raf = requestAnimationFrame(frame); } };
    start(); return { start };
  }

  // Pin sac: User <-> Dich, sac toi roi sac nguoc lai trong luc kiem tra
  function battery(userLabel, targetLabel) {
    const { h } = UI, N = 16;
    const cells = Array.from({ length: N }, () => h('i'));
    const end = (ic, name) => h('div', { class: 'batt-end', title: name }, h('span', {}, UI.icon(ic, 22)), h('b', {}, name));
    const fw = end('network', 'Firewall / Router');
    const tgt = end('globe', targetLabel);
    const cap = h('small', { class: 'batt-cap' });
    const el = h('div', { class: 'batt' }, end('user', userLabel), h('div', { class: 'batt-bar' }, cells.slice(0, N / 2)), fw, h('div', { class: 'batt-bar' }, cells.slice(N / 2)), tgt, cap);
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
  // Chuoi day du: Wazuh -> Ubuntu -> User -> Firewall/Router -> Target, attacker danh vao Firewall
  function guard() {
    const { h, icon, T } = UI;
    const node = (ic, name, cls) => h('div', { class: 'node filled ' + cls }, h('div', { class: 'ic' }, icon(ic, 24)), h('b', {}, name));
    const nodes = [node('server', 'Wazuh', 'tool'), node('server', 'Ubuntu', 'vm'), node('user', 'User', 'you'), node('network', 'Firewall / Router', 'fw'), node('globe', T('Đích', 'Target'), 'tgt')];
    const links = [0, 1, 2, 3].map(() => h('div', { class: 'link' }));
    const attack = h('div', { class: 'hb-line' });
    const atk = h('div', { class: 'hb-atk' }, attack, node('bolt', T('Kẻ tấn công', 'Attacker'), 'atk'));
    const root = h('div', { class: 'path hb guard st-ready' }, nodes[0], links[0], nodes[1], links[1], nodes[2], links[2], nodes[3], links[3], nodes[4], atk);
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
