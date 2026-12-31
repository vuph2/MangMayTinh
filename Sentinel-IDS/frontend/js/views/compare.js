/**
 * compare.js (view) — Trang "So sanh Snort vs Suricata" (CHI admin, MOI).
 *
 * Cho nguoi moi:
 *  - Dan log canh bao cua Suricata (ben A) va Snort (ben B) — dinh dang fast.log hoac eve.json —
 *    hoac doc truc tiep tu VM sensor qua SSH. Bam "So sanh".
 *  - Backend ghep theo SID (chu ky luat): cho biet ben nao bat nhieu hon, canh bao TRUNG (ca 2 cung thay),
 *    canh bao RIENG moi ben, va 1 bang tinh nang tham khao giua 2 IDS.
 */
(function () {
  const { h, icon, T, toast, empty, spinner, select } = UI;
  let rootEl;

  function sideCard(label, s, color) {
    return h('div', { class: 'cmp-side' }, h('b', { style: { color } }, s.total), h('span', { class: 'mut' }, label), h('br'),
      h('small', { class: 'mut' }, `${s.uniqueSids} ` + T('luật', 'SIDs') + ` · ${s.uniqueSrc} IP`),
      h('div', { style: { marginTop: '6px' } }, ['High', 'Medium', 'Low'].map(k => h('span', { class: 'chip ' + (k === 'High' ? 'bad' : k === 'Medium' ? 'warn' : 'ok') }, k[0] + ':' + (s.bySev[k] || 0)))));
  }

  function tableOf(title, rows, cols) {
    return h('div', { class: 'card' }, h('h3', {}, title, ' ', h('span', { class: 'chip' }, rows.length)),
      rows.length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, cols.map(c => h('th', {}, c)))),
        h('tbody', {}, rows.slice(0, 40).map(r => h('tr', {}, h('td', { class: 'mono' }, r.sid), h('td', {}, r.msg || '—'), r.a !== undefined ? h('td', {}, r.a) : null, r.b !== undefined ? h('td', {}, r.b) : null, r.count !== undefined ? h('td', {}, r.count) : null))))) : empty('—'));
  }

  function showResult(res, out) {
    out.replaceChildren(
      h('div', { class: 'card', style: { marginBottom: '14px' } },
        h('div', { class: 'cmp-cols' }, sideCard(res.labelA, res.a, 'var(--acc)'), h('div', { class: 'cmp-vs' }, 'VS'), sideCard(res.labelB, res.b, 'var(--pri)')),
        h('div', { style: { textAlign: 'center', marginTop: '12px' } }, h('span', { class: 'chip ' + (+res.overlap.agreementPct >= 50 ? 'ok' : 'warn') }, T('Mức đồng thuận (trùng SID): ', 'Agreement (shared SIDs): ') + res.overlap.agreementPct + '%'))),
      h('div', { class: 'grid', style: { gap: '14px', marginBottom: '14px' } },
        tableOf([icon('check', 14), ' ' + T('Cả hai cùng phát hiện', 'Detected by both')], res.overlap.both, ['SID', T('Chữ ký', 'Signature'), res.labelA, res.labelB]),
        h('div', { class: 'grid g2' },
          tableOf([icon('arrow', 14), ' ' + T('Chỉ ', 'Only ') + res.labelA], res.overlap.onlyA, ['SID', T('Chữ ký', 'Signature'), T('Số lượng', 'Count')]),
          tableOf([icon('arrow', 14), ' ' + T('Chỉ ', 'Only ') + res.labelB], res.overlap.onlyB, ['SID', T('Chữ ký', 'Signature'), T('Số lượng', 'Count')]))),
      featureTable(res.features));
  }

  function featureTable(features) {
    return h('div', { class: 'card' }, h('h3', {}, icon('scale', 16), ' ', T('So sánh tính năng (tham khảo)', 'Feature comparison (reference)')),
      h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl feat-tbl' }, h('thead', {}, h('tr', {}, [T('Tiêu chí', 'Feature'), 'Suricata', 'Snort'].map(c => h('th', {}, c)))),
        h('tbody', {}, features.map(f => h('tr', {}, h('td', {}, f.feature), h('td', {}, f.suricata), h('td', {}, f.snort)))))));
  }

  async function render(root) {
    rootEl = root;
    const taA = h('textarea', { class: 'inp mono', rows: 7, placeholder: T('Suricata fast.log hoặc eve.json…', 'Suricata fast.log or eve.json…') + '\n01/01/2026-10:00:00.0 [**] [1:2001:1] ET SCAN Nmap [**] ... {TCP} 1.1.1.1:5 -> 2.2.2.2:80' });
    const taB = h('textarea', { class: 'inp mono', rows: 7, placeholder: 'Snort fast.log…\n01/01-10:00:01.0 [**] [1:2001:1] ET SCAN Nmap [**] [Priority: 1] {TCP} 1.1.1.1:5 -> 2.2.2.2:80' });
    const out = h('div', { style: { marginTop: '16px' } });
    const sensors = (S.vms || []).filter(v => (v.roles || []).includes('sensor'));
    const vmSel = select([['', T('— đọc từ VM sensor —', '— read from sensor VM —')], ...sensors.map(v => [v.id, v.name + ' (' + v.ip + ')'])], '');
    const pathI = UI.input({ placeholder: '/var/log/suricata/fast.log', value: '/var/log/suricata/fast.log' });

    const loadVm = async which => {
      if (!vmSel.value) return toast(T('Chọn VM sensor trước', 'Pick a sensor VM'), 'bad');
      try { const r = await API.post('/compare/from-vm', { vmId: vmSel.value, logPath: pathI.value }); (which === 'a' ? taA : taB).value = r.text || ''; toast(T('Đã tải log từ VM', 'Loaded log from VM'), 'ok'); }
      catch (e) { toast(e.message, 'bad', 6000); }
    };
    const run = async () => {
      if (!taA.value.trim() && !taB.value.trim()) return toast(T('Dán log của ít nhất một bên', 'Paste at least one side'), 'bad');
      out.replaceChildren(h('div', { class: 'card', style: { textAlign: 'center', padding: '24px' } }, spinner(), ' ', T('Đang so sánh…', 'Comparing…')));
      try { showResult(await API.post('/compare', { a: taA.value, b: taB.value }), out); }
      catch (e) { out.replaceChildren(h('div', { class: 'banner bad' }, icon('warn'), e.message)); }
    };

    root.replaceChildren(
      h('div', { class: 'page-h' }, h('h2', {}, icon('scale', 18), ' ', T('So sánh Snort vs Suricata', 'Snort vs Suricata')),
        h('p', {}, T('Dán log cảnh báo (fast.log/eve.json) của hai IDS trên cùng lưu lượng, hoặc đọc từ VM sensor, rồi so sánh theo SID.', 'Paste alert logs (fast.log/eve.json) from both IDS, or read from a sensor VM, then compare by SID.'))),
      sensors.length ? h('div', { class: 'card', style: { marginBottom: '14px' } }, h('h3', {}, icon('server', 15), ' ', T('Đọc log từ VM sensor', 'Read log from sensor VM')),
        h('div', { class: 'row' }, h('div', { style: { width: '220px' } }, vmSel), h('div', { style: { flex: 1, minWidth: '200px' } }, pathI),
          h('button', { class: 'btn sm', onclick: () => loadVm('a') }, '→ ' + T('vào Suricata', 'to Suricata')), h('button', { class: 'btn sm', onclick: () => loadVm('b') }, '→ ' + T('vào Snort', 'to Snort')))) : null,
      h('div', { class: 'grid g2' },
        h('div', { class: 'card' }, h('h3', {}, h('span', { style: { color: 'var(--acc)' } }, 'Suricata'), ' — log A'), taA),
        h('div', { class: 'card' }, h('h3', {}, h('span', { style: { color: 'var(--pri)' } }, 'Snort'), ' — log B'), taB)),
      h('div', { class: 'row', style: { margin: '14px 0' } }, h('button', { class: 'btn primary', onclick: run }, icon('scale', 16), T('So sánh', 'Compare'))),
      out);
    showResultFeaturesFallback(out);
  }

  // Khi chua co ket qua, van hien bang tinh nang de nguoi dung co cai doc ngay
  async function showResultFeaturesFallback(out) {
    try { const { features } = await API.get('/compare/features'); out.replaceChildren(featureTable(features)); } catch {}
  }

  window.Views['a-compare'] = { render };
})();
