/**
 * pcap.js (view) — Trang "Phan tich PCAP" (CHI admin, MOI).
 *
 * Cho nguoi moi:
 *  - Keo-tha hoac chon 1 file .pcap/.pcapng (ban ghi goi tin tu Wireshark/tcpdump).
 *  - File duoc doc thanh base64 roi gui len backend; backend phan tich va tra ve:
 *    so goi, top IP, top cong, cuoc tro chuyen, va cac NGHI VAN (quet cong, SYN flood, ICMP flood).
 *  - Co hieu ung "dang phan tich" (spinner) va cac thanh bar xuat hien dan.
 */
(function () {
  const { h, icon, T, toast, empty, spinner, fmtBytes, fmtDateTime, readFileB64, sevChip } = UI;
  let rootEl;

  function bar(label, count, max, cls) {
    const pct = max ? Math.round(count / max * 100) : 0;
    return h('div', { class: 'rep-row' }, h('span', { class: 'rep-label mono', title: label }, label),
      h('div', { class: 'rep-bar-wrap' }, h('div', { class: 'rep-bar ' + (cls || ''), style: { width: pct + '%' } })), h('b', { class: 'rep-count' }, count));
  }

  function showReport(rep) {
    const maxT = rep.topTalkers[0] ? rep.topTalkers[0].v : 0, maxP = rep.topPorts[0] ? rep.topPorts[0].v : 0, maxC = rep.topConversations[0] ? rep.topConversations[0].v : 0;
    return h('div', { class: 'grid', style: { gap: '14px' } },
      h('div', { class: 'grid g4' },
        ...[[T('Số gói tin', 'Packets'), rep.packets + (rep.truncated ? '+' : '')], [T('Dung lượng', 'Bytes'), fmtBytes(rep.bytes)], ['TCP/UDP/ICMP', `${rep.tcp}/${rep.udp}/${rep.icmp}`],
          [T('Thời lượng', 'Duration'), rep.durationMs ? (rep.durationMs / 1000).toFixed(1) + 's' : '—'], ['SYN / SYN-ACK', `${rep.syn}/${rep.synack}`], [T('Liên kết', 'Link'), rep.link]].map(([l, v]) => h('div', { class: 'card stat' }, h('b', {}, v), h('span', {}, l)))),
      rep.findings.length ? h('div', { class: 'card' }, h('h3', {}, icon('warn', 16), ' ', T('Dấu hiệu nghi ngờ', 'Suspicious findings')),
        rep.findings.map(f => h('div', { class: 'banner ' + (f.sev === 'High' ? 'bad' : 'warn'), style: { marginBottom: '8px' } }, sevChip(f.sev), h('div', {}, h('b', {}, f.kind + ': '), f.detail)))) :
        h('div', { class: 'banner ok' }, icon('check', 16), T('Không thấy dấu hiệu quét cổng / flood rõ rệt trong file này.', 'No obvious port-scan / flood patterns found.')),
      h('div', { class: 'grid g2' },
        h('div', { class: 'card' }, h('h3', {}, icon('users', 15), ' ', T('Top IP nguồn', 'Top talkers')), rep.topTalkers.length ? h('div', { class: 'rep-list' }, rep.topTalkers.map(x => bar(x.k, x.v, maxT))) : empty('—')),
        h('div', { class: 'card' }, h('h3', {}, icon('plug', 15), ' ', T('Top cổng đích', 'Top destination ports')), rep.topPorts.length ? h('div', { class: 'rep-list' }, rep.topPorts.map(x => bar(':' + x.k, x.v, maxP, 'mitre-re'))) : empty('—'))),
      h('div', { class: 'card' }, h('h3', {}, icon('route', 15), ' ', T('Cuộc trò chuyện (src → dst:port)', 'Conversations')), rep.topConversations.length ? h('div', { class: 'rep-list' }, rep.topConversations.map(x => bar(x.k, x.v, maxC, 'mitre-lm'))) : empty('—')));
  }

  async function analyze(file, out) {
    if (!file) return;
    if (file.size > 28 * 1024 * 1024) return toast(T('File quá lớn (tối đa ~28MB)', 'File too large (~28MB max)'), 'bad');
    out.replaceChildren(h('div', { class: 'card', style: { textAlign: 'center', padding: '30px' } }, spinner(), ' ', T('Đang đọc & phân tích gói tin…', 'Reading & analyzing packets…')));
    try {
      const b64 = await readFileB64(file);
      const rep = await API.post('/pcap/analyze', { b64, name: file.name });
      toast(T('Đã phân tích ', 'Analyzed ') + rep.packets + ' ' + T('gói', 'packets'), 'ok');
      out.replaceChildren(showReport(rep));
      if (rootEl && document.contains(rootEl)) { const his = document.getElementById('pcap-his'); if (his) loadHistory(his, out); }
    } catch (e) { out.replaceChildren(h('div', { class: 'banner bad' }, icon('warn'), e.message)); }
  }

  async function loadHistory(box, out) {
    const { history } = await API.get('/pcap/history');
    box.replaceChildren(history.length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, [T('Thời gian', 'Time'), T('Tên file', 'File'), T('Số gói', 'Packets'), T('Nghi vấn', 'Findings'), T('Người', 'By')].map(c => h('th', {}, c)))),
      h('tbody', {}, history.map(r => h('tr', {}, h('td', {}, fmtDateTime(r.at)), h('td', { class: 'mono' }, r.name), h('td', {}, r.packets), h('td', {}, r.findings && r.findings.length ? h('span', { class: 'chip bad' }, r.findings.length) : h('span', { class: 'chip ok' }, 0)), h('td', {}, r.by || '—')))))) : empty(T('Chưa có lịch sử', 'No history')));
  }

  async function render(root) {
    rootEl = root;
    const out = h('div', { style: { marginTop: '16px' } });
    const fileInp = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap', style: { display: 'none' }, onchange: e => analyze(e.target.files[0], out) });
    const zone = h('div', { class: 'drop-zone', onclick: () => fileInp.click(),
      ondragover: e => { e.preventDefault(); zone.classList.add('over'); }, ondragleave: () => zone.classList.remove('over'),
      ondrop: e => { e.preventDefault(); zone.classList.remove('over'); analyze(e.dataTransfer.files[0], out); } },
      icon('packet', 34), h('p', {}, h('b', {}, T('Kéo-thả file .pcap / .pcapng vào đây', 'Drop a .pcap / .pcapng file here')), h('br'), T('hoặc bấm để chọn file', 'or click to choose a file')), fileInp);
    const his = h('div', { id: 'pcap-his' });
    root.replaceChildren(
      h('div', { class: 'page-h' }, h('h2', {}, icon('packet', 18), ' ', T('Phân tích PCAP', 'PCAP analysis')),
        h('p', {}, T('Đọc file bắt gói (Wireshark/tcpdump) để thống kê lưu lượng và phát hiện quét cổng / flood. Phân tích ngay trên máy chủ, không cần công cụ ngoài.', 'Parse a capture file to summarize traffic and spot scans / floods. Analyzed on the server, no external tools.'))),
      zone, out, h('h3', { style: { margin: '20px 0 10px' } }, T('Lịch sử phân tích', 'Analysis history')), his);
    loadHistory(his, out);
  }

  window.Views['a-pcap'] = { render };
})();
