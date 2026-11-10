/**
 * notify.js (view) — Trang "Trung tam thong bao" (CHI admin, MOI).
 *
 * Cho nguoi moi:
 *  - Hien trang thai TRUNG TAM THONG BAO: hang doi dang cho gui, so tin gui lai (retry), cac su co
 *    dang theo doi, va NHAT KY GUI (ai nhan gi, thanh cong/that bai).
 *  - Cho phep: bat/tat CHE DO BAO TRI (tam ngung thong bao), them DANH SACH BO QUA (suppression),
 *    quan ly cac TUYEN gui (routing) toi Discord/Slack, gui thu, gui digest ngay, xoa hang doi.
 *  - Tu lam moi khi co su kien 'notify_log' tu SSE.
 */
(function () {
  const { h, icon, T, toast, modal, confirmBox, field, input, select, check, empty, fmtDateTime, timeAgo } = UI;
  let rootEl;

  const stCls = s => s === 'sent' ? 'ok' : s === 'failed' ? 'bad' : s === 'rate-limited' ? 'warn' : '';

  async function render(root) {
    rootEl = root;
    const [st, logR, settings] = await Promise.all([API.get('/notify/status'), API.get('/notify/log?limit=200'), API.get('/settings')]);
    const n = settings.notify;
    const refresh = () => render(root);

    // --- The trang thai ---
    const chChip = (name, on) => h('span', { class: 'chip ' + (on ? 'ok' : '') }, (on ? '✔ ' : '○ ') + name);
    const statCards = h('div', { class: 'grid g4' },
      ...[[T('Đang chờ gửi', 'Queue'), st.queue], [T('Gửi lại (retry)', 'Retrying'), st.retrying], [T('Chờ tóm tắt', 'Pending digest'), st.digest],
        [T('Đã gửi 24h', 'Sent 24h'), st.sent24h], [T('Thất bại 24h', 'Failed 24h'), st.failed24h]].map(([l, v]) => h('div', { class: 'card stat' }, h('b', {}, v), h('span', {}, l))));

    // --- Che do bao tri ---
    const maint = st.maintenance || {};
    const maintCard = h('div', { class: 'card' }, h('h3', {}, icon('tool', 16), ' ', T('Chế độ bảo trì', 'Maintenance mode')),
      h('p', { class: 'mut', style: { marginTop: 0 } }, T('Khi bật, mọi thông báo bị tạm ngưng (vẫn gom vào bản tóm tắt). Dùng khi đang diễn tập / nâng cấp.', 'When on, all notifications pause (still collected into digest). Use during drills/upgrades.')),
      h('div', { class: 'row' },
        maint.enabled ? h('span', { class: 'chip warn' }, T('ĐANG BẢO TRÌ', 'MAINTENANCE ON') + (maint.reason ? ' · ' + maint.reason : '')) : h('span', { class: 'chip ok' }, T('Đang hoạt động bình thường', 'Normal')),
        maint.enabled
          ? h('button', { class: 'btn sm', onclick: async () => { await API.put('/settings', { notify: { maintenance: { enabled: false } } }); refresh(); } }, T('Tắt bảo trì', 'Turn off'))
          : h('button', { class: 'btn sm warn', onclick: () => maintModal(refresh) }, icon('tool', 14), T('Bật bảo trì', 'Enable'))));

    // --- Hanh dong nhanh ---
    const actions = h('div', { class: 'card' }, h('h3', {}, icon('bolt', 16), ' ', T('Kênh & Hành động', 'Channels & actions')),
      h('div', { class: 'row', style: { marginBottom: '10px' } }, chChip('Telegram', st.channels.telegram), chChip('Email', st.channels.email), chChip('Discord', st.channels.discord), chChip('Slack', st.channels.slack)),
      h('div', { class: 'row' },
        h('button', { class: 'btn sm', onclick: async () => { try { const nn = (await API.post('/notify/digest')).sent; toast(T('Đã gửi tóm tắt tới ', 'Digest sent to ') + nn + T(' người nhận', ' recipients'), 'ok'); } catch (e) { toast(e.message, 'bad'); } refresh(); } }, icon('file', 14), T('Gửi tóm tắt ngay', 'Flush digest')),
        h('button', { class: 'btn sm danger', onclick: async () => { if (await confirmBox(T('Xoá toàn bộ hàng đợi gửi?', 'Clear the send queue?'))) { await API.post('/notify/clear-queue'); refresh(); } } }, icon('trash', 14), T('Xoá hàng đợi', 'Clear queue'))));

    // --- Danh sach bo qua (suppression) ---
    const supRows = (n.suppress || []).map((x, i) => h('tr', {}, h('td', {}, h('span', { class: 'chip' }, x.kind)), h('td', { class: 'mono' }, x.value), h('td', {}, x.until ? fmtDateTime(x.until) : T('Vĩnh viễn', 'Permanent')), h('td', {}, x.reason || '—'),
      h('td', { class: 'act' }, h('button', { class: 'btn sm', onclick: async () => { const sup = n.suppress.filter((_, j) => j !== i); await API.put('/settings', { notify: { suppress: sup } }); refresh(); } }, icon('trash', 14)))));
    const supCard = h('div', { class: 'card' }, h('h3', {}, icon('ban', 16), ' ', T('Danh sách bỏ qua (Suppression)', 'Suppression list'), ' ', h('button', { class: 'btn sm', style: { marginLeft: 'auto' }, onclick: () => supModal(n, refresh) }, icon('plus', 14), T('Thêm', 'Add'))),
      (n.suppress || []).length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, [T('Loại', 'Kind'), T('Giá trị', 'Value'), T('Đến khi', 'Until'), T('Lý do', 'Reason'), ''].map(c => h('th', {}, c)))), h('tbody', {}, supRows))) : empty(T('Không bỏ qua cảnh báo nào', 'Nothing suppressed')));

    // --- Tuyen gui (routing) toi Discord/Slack ---
    const routeRows = (n.routes || []).map((rt, i) => h('tr', {}, h('td', {}, h('b', {}, rt.name)), h('td', {}, h('span', { class: 'chip' }, rt.channel)), h('td', {}, rt.minSeverity), h('td', {}, (rt.types || []).length ? rt.types.join(', ') : T('mọi loại', 'all')),
      h('td', {}, h('span', { class: 'chip ' + (rt.enabled ? 'ok' : '') }, rt.enabled ? 'on' : 'off')),
      h('td', { class: 'act' }, h('button', { class: 'btn sm', onclick: () => routeModal(n, rt, refresh) }, icon('edit', 14)), ' ', h('button', { class: 'btn sm', onclick: async () => { const rs = n.routes.filter((_, j) => j !== i); await API.put('/settings', { notify: { routes: rs.map(stripRoute) } }); refresh(); } }, icon('trash', 14)))));
    const routeCard = h('div', { class: 'card' }, h('h3', {}, icon('route', 16), ' ', T('Định tuyến gửi (Discord/Slack/…)', 'Routing'), ' ', h('button', { class: 'btn sm', style: { marginLeft: 'auto' }, onclick: () => routeModal(n, null, refresh) }, icon('plus', 14), T('Thêm tuyến', 'Add route'))),
      (n.routes || []).length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, [T('Tên', 'Name'), T('Kênh', 'Channel'), T('Mức', 'Min sev'), T('Loại', 'Types'), T('Bật', 'On'), ''].map(c => h('th', {}, c)))), h('tbody', {}, routeRows))) : empty(T('Chưa có tuyến nào', 'No routes'), T('Thêm tuyến để gửi đúng người theo loại/mức độ.', 'Route alerts to the right people by type/severity.')));

    // --- Su co dang theo doi ---
    const incRows = (st.incidents || []).slice(0, 30).map(i => h('tr', {}, h('td', { class: 'mono' }, i.ip || '—'), h('td', {}, i.type), h('td', {}, UI.sevChip(i.sev)), h('td', {}, i.count), h('td', {}, timeAgo(i.lastTs)), h('td', {}, i.lastNotified ? h('span', { class: 'chip ok' }, T('Đã báo', 'Notified')) : h('span', { class: 'chip' }, '—'))));

    // --- Nhat ky gui ---
    const logRows = (logR.log || []).map(l => h('tr', {}, h('td', {}, fmtDateTime(l.ts)), h('td', {}, h('span', { class: 'chip' }, l.channel)), h('td', { class: 'mono' }, l.target), h('td', {}, l.title), h('td', {}, h('span', { class: 'chip ' + stCls(l.status) }, l.status)), h('td', {}, l.tries || 0), h('td', { class: 'mut' }, l.error || '')));

    root.replaceChildren(
      h('div', { class: 'page-h' }, h('h2', {}, icon('bellring', 18), ' ', T('Trung tâm thông báo', 'Notification hub')),
        h('p', {}, T('Chống tràn khi gửi: cooldown, leo thang, tóm tắt, định tuyến, hàng đợi + gửi lại, giới hạn tần suất, bảo trì, recovery.', 'Send-side flood control: cooldown, escalation, digest, routing, queue+retry, rate limits, maintenance, recovery.'))),
      statCards,
      h('div', { class: 'grid g2', style: { margin: '14px 0' } }, maintCard, actions),
      h('div', { class: 'grid g2', style: { marginBottom: '14px' } }, supCard, routeCard),
      h('div', { class: 'card', style: { marginBottom: '14px' } }, h('h3', {}, icon('activity', 16), ' ', T('Sự cố đang theo dõi', 'Tracked incidents')),
        (st.incidents || []).length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['IP', T('Loại', 'Type'), T('Mức', 'Sev'), T('Số CB', 'Count'), T('Gần nhất', 'Last'), T('Thông báo', 'Notified')].map(c => h('th', {}, c)))), h('tbody', {}, incRows))) : empty(T('Không có sự cố đang theo dõi', 'No tracked incidents'))),
      h('div', { class: 'card' }, h('h3', {}, icon('list', 16), ' ', T('Nhật ký gửi thông báo', 'Delivery log')),
        (logR.log || []).length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, [T('Thời gian', 'Time'), T('Kênh', 'Channel'), T('Người nhận', 'Target'), T('Nội dung', 'Title'), T('Trạng thái', 'Status'), T('Lần thử', 'Tries'), T('Lỗi', 'Error')].map(c => h('th', {}, c)))), h('tbody', {}, logRows))) : empty(T('Chưa có nhật ký', 'No log yet'))));
  }

  function maintModal(done) {
    const reason = input({ placeholder: T('Lý do (vd: đang diễn tập)', 'Reason (e.g. drill)') });
    const mins = input({ type: 'number', placeholder: T('Số phút (trống = đến khi tắt tay)', 'Minutes (empty = until off)') });
    modal({ title: T('Bật chế độ bảo trì', 'Enable maintenance'), body: h('div', {}, field(T('Lý do', 'Reason'), reason), field(T('Thời lượng (phút)', 'Duration (min)'), mins)),
      actions: [{ label: T('Huỷ', 'Cancel') }, { label: T('Bật', 'Enable'), primary: true, close: false, onClick: async (e, close) => { const until = mins.value ? Date.now() + (+mins.value) * 60000 : 0; await API.put('/settings', { notify: { maintenance: { enabled: true, reason: reason.value, until } } }); close(); done(); } }] });
  }

  function supModal(n, done) {
    const kind = select([['ip', 'IP'], ['type', T('Loại tấn công', 'Attack type')], ['sid', 'SID']], 'ip');
    const value = input({ placeholder: '192.168.1.50' }), reason = input({ placeholder: T('Lý do', 'Reason') }), mins = input({ type: 'number', placeholder: T('Số phút (trống = vĩnh viễn)', 'Minutes (empty = permanent)') });
    modal({ title: T('Thêm vào danh sách bỏ qua', 'Add suppression'), body: h('div', {}, field(T('Loại', 'Kind'), kind), field(T('Giá trị', 'Value'), value), field(T('Lý do', 'Reason'), reason), field(T('Thời lượng (phút)', 'Duration (min)'), mins)),
      actions: [{ label: T('Huỷ', 'Cancel') }, { label: T('Thêm', 'Add'), primary: true, close: false, onClick: async (e, close) => {
        const sup = [...(n.suppress || []), { kind: kind.value, value: value.value.trim(), reason: reason.value, until: mins.value ? Date.now() + (+mins.value) * 60000 : 0 }];
        try { await API.put('/settings', { notify: { suppress: sup } }); close(); done(); } catch (er) { toast(er.message, 'bad'); } return false; } }] });
  }

  const stripRoute = r => ({ id: r.id, name: r.name, channel: r.channel, minSeverity: r.minSeverity, types: r.types, enabled: r.enabled, target: r.target });
  function routeModal(n, rt, done) {
    const name = input({ value: rt ? rt.name : '' }), channel = select([['discord', 'Discord'], ['slack', 'Slack'], ['telegram', 'Telegram'], ['email', 'Email']], rt ? rt.channel : 'discord');
    const target = input({ value: rt && rt.target && rt.target.endsWith('…') ? '' : (rt ? rt.target : ''), placeholder: T('URL webhook https:// (Discord/Slack) hoặc Chat ID / email', 'Webhook URL or Chat ID / email') });
    const minSev = select([['High', 'High'], ['Medium', 'Medium+'], ['Low', 'Low+']], rt ? rt.minSeverity : 'High');
    const types = input({ value: rt ? (rt.types || []).join(', ') : '', placeholder: T('Loại tấn công, cách nhau dấu phẩy (trống = mọi loại)', 'Attack types, comma-separated (empty = all)') });
    const en = check(T('Bật tuyến này', 'Enable'), rt ? rt.enabled : true);
    modal({ title: rt ? T('Sửa tuyến', 'Edit route') : T('Thêm tuyến gửi', 'Add route'), wide: true,
      body: h('div', { class: 'form-grid' }, field(T('Tên', 'Name'), name), field(T('Kênh', 'Channel'), channel), h('div', { class: 'full' }, field(T('Đích (webhook/Chat ID/email)', 'Target'), target, rt && rt.target && rt.target.endsWith('…') ? T('Để trống = giữ webhook cũ', 'Empty = keep current webhook') : '')), field(T('Mức tối thiểu', 'Min severity'), minSev), field(T('Loại tấn công', 'Attack types'), types), h('div', {}, en)),
      actions: [{ label: T('Huỷ', 'Cancel') }, { label: T('Lưu', 'Save'), primary: true, close: false, onClick: async (e, close) => {
        const route = { id: rt ? rt.id : undefined, name: name.value, channel: channel.value, target: target.value.trim(), minSeverity: minSev.value, types: types.value.split(',').map(s => s.trim()).filter(Boolean), enabled: en.querySelector('input').checked };
        const routes = rt ? n.routes.map(x => x.id === rt.id ? route : stripRoute(x)) : [...(n.routes || []).map(stripRoute), route];
        try { await API.put('/settings', { notify: { routes } }); close(); done(); } catch (er) { toast(er.message, 'bad', 6000); } return false; } }] });
  }

  window.Views['a-notify'] = { render, onEvent(ev) { if (ev === 'notify_log' && rootEl && document.contains(rootEl) && !document.querySelector('.overlay')) render(rootEl); } };
})();
