/**
 * conntest.js — Trang "Kiem tra ket noi" (MOI).
 *
 * Cho nguoi moi:
 *  - Nguoi dung tu them DICH muon kiem tra: 1 dia chi IP (private/cong khai) hoac 1 TEN MIEN (domain).
 *  - Bam "Kiem tra" -> hien 1 POP-UP chay LAN LUOT 4 buoc, moi buoc co hieu ung rieng:
 *      DNS (phan giai ten mien) -> Ping (ICMP) -> TCP (mo cong) -> HTTP (ma trang thai + chung chi TLS).
 *  - Moi buoc goi 1 API rieng (/nettest/<buoc>) nen popup cap nhat tung buoc mot (cam giac "song").
 *  - Day la cong cu CHAN DOAN ket noi toi may/dich cua chinh nguoi dung, khong phai cong cu quet mang.
 */
(function () {
  const { h, icon, T, toast, confirmBox, modal, field, input, select, empty, spinner, fmtDateTime, dropdown } = UI;
  let rootEl, pageBatt, lastRun;   // thanh tren trang + ket qua lan test gan nhat

  // ---------- POP-UP kiem tra tung buoc ----------
  // STEPS: ten buoc + nhan + icon. Buoc 'ping'/'http' co the bo qua tuy dich.
  const STEPS = [
    { key: 'dns', vi: 'Phân giải tên miền (DNS)', en: 'DNS lookup', icon: 'globe' },
    { key: 'ping', vi: 'Kiểm tra sống (Ping/ICMP)', en: 'Ping (ICMP)', icon: 'wifi' },
    { key: 'tcp', vi: 'Mở cổng (TCP)', en: 'TCP connect', icon: 'plug' },
    { key: 'http', vi: 'Dịch vụ web (HTTP/TLS)', en: 'HTTP / TLS', icon: 'network' }
  ];

  function runPopup(target) {
    const host = target.value, port = target.port || (target.kind === 'domain' ? 443 : 22);
    const isWeb = [80, 443, 8080, 8443, 3000, 5601, 9000, 9200, 55000].includes(+port) || target.kind === 'domain';
    const steps = STEPS.filter(s => s.key !== 'http' || isWeb);
    // Tao cac dong buoc (DOM) de cap nhat dan
    const rowEls = {};
    const stepsBox = h('div', { class: 'conn-steps' }, steps.map(s => {
      const ic = h('span', { class: 'conn-ic' }, icon(s.icon, 18));
      const badge = h('span', { class: 'conn-badge chip' }, T('Chờ…', 'Queued'));
      const detail = h('small', {}, '');
      const row = h('div', { class: 'conn-step', 'data-k': s.key }, ic, h('div', { class: 'conn-body' }, h('b', {}, T(s.vi, s.en)), detail), badge);
      rowEls[s.key] = { row, ic, badge, detail };
      return row;
    }));
    const summary = h('div', { style: { display: 'none' } });
    const batt = Heartbeat.battery('User', host);   // pin sac User <-> Dich
    const m = modal({
      title: T('Kiểm tra kết nối — ', 'Connection test — ') + host + (port ? ':' + port : ''),
      body: h('div', {}, h('p', { class: 'mut', style: { marginTop: 0 } }, T('Đang kiểm tra lần lượt từng bước…', 'Running each step in order…')), batt.el, stepsBox, summary),
      actions: [{ label: T('Đóng', 'Close'), primary: true }]
    });

    const bars = () => [batt, pageBatt].filter(Boolean);
    lastRun = null;
    bars().forEach(b => b.start(host));
    (async () => {
      let allOk = true, anyRun = false, passed = 0, skipped = 0;
      for (const s of steps) {
        const el = rowEls[s.key];
        el.row.classList.add('active');
        el.ic.replaceChildren(spinner());
        el.badge.textContent = T('Đang chạy…', 'Running…');
        let res;
        try { res = await API.post('/nettest/' + s.key, { host, port: +port, scheme: isWeb ? (+port === 443 || target.kind === 'domain' ? 'https' : 'http') : undefined, saveTo: target.id }); }
        catch (e) { res = { ok: false, error: e.message }; }
        anyRun = true;
        el.row.classList.remove('active');
        applyStep(el, s.key, res);
        if (res.skipped) skipped++;          // buoc bo qua khong tinh vao ti le
        else if (res.ok) { passed++; bars().forEach(b => b.advance(passed / (steps.length - skipped))); }
        if (res.skipped) { el.row.classList.add('done'); }
        else { el.row.classList.add('done', res.ok ? 'ok' : 'bad'); if (!res.ok && (s.key === 'tcp')) allOk = false; else if (!res.ok && s.key !== 'ping') allOk = allOk; }
        if (!res.ok && s.key === 'dns' && !res.skipped) { allOk = false; break; }   // DNS that bai thi dung (khong co IP de thu tiep)
      }
<<<<<<< HEAD
      lastRun = { host, ok: allOk, frac: passed / Math.max(1, steps.length - skipped), text: allOk ? T('Đã kết nối', 'Connected') : T('Không tới được đích', 'Could not reach target') };
      bars().forEach(b => b.finish(lastRun.ok, lastRun.frac, lastRun.text));
=======
<<<<<<< HEAD
      lastRun = { host, ok: allOk, frac: passed / Math.max(1, steps.length - skipped), text: allOk ? T('Đã kết nối', 'Connected') : T('Không tới được đích', 'Could not reach target') };
      bars().forEach(b => b.finish(lastRun.ok, lastRun.frac, lastRun.text));
=======
<<<<<<< HEAD
      lastRun = { host, ok: allOk, frac: passed / Math.max(1, steps.length - skipped), text: allOk ? T('Đã kết nối', 'Connected') : T('Không tới được đích', 'Could not reach target') };
      bars().forEach(b => b.finish(lastRun.ok, lastRun.frac, lastRun.text));
=======
<<<<<<< HEAD
      lastRun = { host, ok: allOk, frac: passed / Math.max(1, steps.length - skipped), text: allOk ? T('Đã kết nối', 'Connected') : T('Không tới được đích', 'Could not reach target') };
      bars().forEach(b => b.finish(lastRun.ok, lastRun.frac, lastRun.text));
=======
      batt.finish(allOk, allOk ? T('Đã kết nối', 'Connected') : T('Kết nối thất bại', 'Connection failed'));
>>>>>>> 2ca429ac576c57e500eefe368e2d89d291065446
>>>>>>> 0374c1509e294657fc52f5ad8e4dd35427149d4e
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
      summary.style.display = '';
      const note = summary.parentNode && summary.parentNode.querySelector('p.mut');
      if (note) note.textContent = T('Đã kiểm tra xong', 'Test finished');
      summary.className = 'conn-summary ' + (allOk ? 'ok' : 'bad');
      summary.textContent = allOk ? T('✔ Kết nối tới đích hoạt động tốt', '✔ Target is reachable') : T('✘ Có bước kiểm tra thất bại — xem chi tiết ở trên', '✘ Some checks failed — see details above');
      setTimeout(() => { if (rootEl && document.contains(rootEl)) render(rootEl); }, 2500);   // doi thanh chay xong   // cap nhat ket qua "lan cuoi" trong danh sach
    })();
  }

  // Dien ket qua 1 buoc vao dong tuong ung (chu thich + nhan mau)
  function applyStep(el, key, res) {
    el.ic.replaceChildren(icon(res.skipped ? 'arrow' : res.ok ? 'check' : 'x', 18));
    el.badge.className = 'conn-badge chip ' + (res.skipped ? '' : res.ok ? 'ok' : 'bad');
    const ms = res.ms != null ? ' · ' + res.ms + ' ms' : '';
    if (res.skipped) { el.badge.textContent = T('Bỏ qua', 'Skipped'); el.detail.textContent = res.note || ''; return; }
    if (!res.ok) { el.badge.textContent = T('Lỗi', 'Fail'); el.detail.textContent = (res.error || '') + ms; return; }
    el.badge.textContent = 'OK' + ms;
    if (key === 'dns') el.detail.textContent = T('Địa chỉ: ', 'Resolved: ') + (res.addresses || []).join(', ');
    else if (key === 'ping') el.detail.textContent = `${res.received}/${res.sent} ` + T('gói trả lời', 'replies') + (res.avgMs != null ? ' · ' + res.avgMs + ' ms' : '');
    else if (key === 'tcp') el.detail.textContent = T('Cổng ', 'Port ') + res.port + T(' đang mở', ' is open');
    else if (key === 'http') {
      let t = `${res.scheme.toUpperCase()} ${res.status || ''}` + (res.server ? ' · ' + res.server : '');
      if (res.cert) t += ` · TLS: ${res.cert.subject || '?'} (${T('còn', 'valid')} ${res.cert.daysLeft} ${T('ngày', 'days')}${res.cert.authorized ? '' : ', ' + T('chứng chỉ tự ký', 'self-signed')})`;
      el.detail.textContent = t;
    }
  }

  // ---------- Them dich moi ----------
  function addModal(done) {
    const kind = select([['ip', T('Địa chỉ IP (private/công khai)', 'IP address')], ['domain', T('Tên miền (Domain)', 'Domain name')]], 'ip');
    const value = input({ placeholder: '192.168.56.102' });
    kind.addEventListener('change', () => { value.placeholder = kind.value === 'ip' ? '192.168.56.102' : 'example.com'; });
    const label = input({ placeholder: T('Ghi chú (tuỳ chọn)', 'Label (optional)') });
    const port = input({ type: 'number', placeholder: T('Cổng (mặc định 22 cho IP, 443 cho domain)', 'Port (default 22 / 443)') });
    const msg = h('div');
    modal({
      title: T('Thêm đích kiểm tra', 'Add a target'), wide: false,
      body: h('div', {}, field(T('Loại đích', 'Target type'), kind), field(T('Địa chỉ IP / Tên miền', 'IP / Domain'), value),
        field(T('Cổng cần kiểm tra', 'Port to test'), port), field(T('Ghi chú', 'Label'), label), msg),
      actions: [{ label: T('Huỷ', 'Cancel') }, { label: T('Thêm', 'Add'), primary: true, close: false, onClick: async (e, close) => {
        try { await API.post('/nettargets', { kind: kind.value, value: value.value.trim(), port: port.value || undefined, label: label.value.trim() }); close(); done(); }
        catch (er) { msg.className = 'banner bad'; msg.textContent = er.message; } return false;
      } }]
    });
  }

  // 1 the dich trong danh sach
  function targetCard(t, refresh) {
    const last = t.last;
    const lastChip = last ? h('span', { class: 'chip ' + (last.ok ? 'ok' : 'bad') }, (last.ok ? '✔ ' : '✘ ') + (last.step || '').toUpperCase() + ' · ' + fmtDateTime(last.at)) : h('span', { class: 'chip' }, T('Chưa kiểm tra', 'Not tested'));
    return h('div', { class: 'card vm' },
      h('div', { class: 'top' }, h('span', { class: 'av' }, icon(t.kind === 'domain' ? 'globe' : 'network', 22)),
        h('div', { style: { flex: 1, minWidth: 0 } }, h('b', {}, t.label || t.value), h('br'), h('small', { class: 'mono' }, t.value + ':' + t.port + ' · ' + (t.kind === 'domain' ? 'Domain' : 'IP'))),
        h('span', { class: 'chip ' + (t.kind === 'domain' ? 'pri' : '') }, t.kind)),
      h('div', {}, lastChip),
      h('div', { class: 'row' },
        h('button', { class: 'btn sm primary', onclick: () => runPopup(t) }, icon('activity', 14), T('Kiểm tra', 'Test')),
        h('button', { class: 'btn sm', onclick: () => editModal(t, refresh) }, icon('edit', 14)),
        h('button', { class: 'btn sm', onclick: async () => { if (await confirmBox(T('Xoá đích này?', 'Delete this target?'))) { await API.del('/nettargets/' + t.id); refresh(); } } }, icon('trash', 14))));
  }

  function editModal(t, done) {
    const label = input({ value: t.label || '' }), port = input({ type: 'number', value: t.port });
    modal({ title: T('Sửa đích', 'Edit target'), body: h('div', {}, field(T('Ghi chú', 'Label'), label), field(T('Cổng', 'Port'), port)),
      actions: [{ label: T('Huỷ', 'Cancel') }, { label: T('Lưu', 'Save'), primary: true, close: false, onClick: async (e, close) => { try { await API.patch('/nettargets/' + t.id, { label: label.value, port: +port.value }); close(); done(); } catch (er) { toast(er.message, 'bad'); } return false; } }] });
  }

  async function render(root) {
    rootEl = root;
    const refresh = () => render(root);
    const { targets } = await API.get('/nettargets');
    // Khu "kiem tra nhanh" — go thang IP/domain + cong roi kiem tra ngay (khong can luu)
    const qv = input({ placeholder: T('IP hoặc tên miền, ví dụ 192.168.56.102 hoặc example.com', 'IP or domain') });
    const qp = input({ type: 'number', placeholder: T('Cổng', 'Port'), style: { maxWidth: '110px' } });
    const quick = () => {
      const v = qv.value.trim().toLowerCase(); if (!v) return toast(T('Nhập IP hoặc tên miền', 'Enter IP or domain'), 'bad');
      const kind = /^[0-9.:a-f]+$/.test(v) && /[.:]/.test(v) ? 'ip' : 'domain';
      runPopup({ id: '', value: v, kind, port: +qp.value || (kind === 'domain' ? 443 : 22) });
    };
    const live = Heartbeat.battery('User', T('Đích', 'Target'));   // hien ngay tren trang
<<<<<<< HEAD
    pageBatt = live;
    if (lastRun) { live.setTarget(lastRun.host); live.show(lastRun.ok, lastRun.frac, lastRun.text); }
=======
<<<<<<< HEAD
    pageBatt = live;
    if (lastRun) { live.setTarget(lastRun.host); live.show(lastRun.ok, lastRun.frac, lastRun.text); }
=======
<<<<<<< HEAD
    pageBatt = live;
    if (lastRun) { live.setTarget(lastRun.host); live.show(lastRun.ok, lastRun.frac, lastRun.text); }
=======
<<<<<<< HEAD
    pageBatt = live;
    if (lastRun) { live.setTarget(lastRun.host); live.show(lastRun.ok, lastRun.frac, lastRun.text); }
=======
>>>>>>> 2ca429ac576c57e500eefe368e2d89d291065446
>>>>>>> 0374c1509e294657fc52f5ad8e4dd35427149d4e
>>>>>>> 233d523fad5680f9972bdd3dd4c60c0ae066fed3
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
    qv.addEventListener('input', () => live.setTarget(qv.value.trim() || T('Đích', 'Target')));
    qv.addEventListener('keydown', e => e.key === 'Enter' && quick());
    root.replaceChildren(
      h('div', { class: 'page-h' }, h('h2', {}, icon('network', 18), ' ', T('Kiểm tra kết nối (IP / Domain)', 'Connection test (IP / Domain)')),
        h('p', {}, T('Thêm IP riêng hoặc tên miền máy chủ của bạn rồi kiểm tra DNS → Ping → TCP → HTTP/TLS theo từng bước.', 'Add a private IP or your server domain, then test DNS → Ping → TCP → HTTP/TLS step by step.'))),
      h('div', { class: 'card', style: { marginBottom: '16px' } }, live.el),
      h('div', { class: 'card', style: { marginBottom: '16px' } }, h('h3', {}, icon('bolt', 16), ' ', T('Kiểm tra nhanh', 'Quick test')),
        h('div', { class: 'row' }, h('div', { style: { flex: 1, minWidth: '200px' } }, qv), qp, h('button', { class: 'btn primary', onclick: quick }, icon('activity', 14), T('Kiểm tra', 'Test')))),
      h('div', { class: 'row', style: { marginBottom: '12px', justifyContent: 'space-between' } }, h('h3', {}, T('Đích đã lưu', 'Saved targets'), ' ', h('span', { class: 'chip' }, targets.length)),
        h('button', { class: 'btn primary', onclick: () => addModal(refresh) }, icon('plus', 14), T('Thêm đích', 'Add target'))),
      targets.length ? h('div', { class: 'grid g3' }, targets.map(t => targetCard(t, refresh)))
        : empty(T('Chưa có đích nào', 'No targets yet'), T('Thêm IP private hoặc tên miền server để kiểm tra kết nối.', 'Add a private IP or server domain to test.')));
  }

  window.Views.conntest = { render };
})();
