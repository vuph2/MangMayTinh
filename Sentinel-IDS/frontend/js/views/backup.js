/**
 * backup.js (view) — Trang "Sao luu & Khoi phuc" (CHI admin, MOI).
 *
 * Cho nguoi moi:
 *  - "Sao luu" = dong goi toan bo du lieu (users, VM, settings, canh bao…) thanh 1 file .sentinel-backup
 *    de tai ve may. Co the dat MAT KHAU bao ve de kem theo khoa giai ma (secret.key) an toan.
 *  - "Khoi phuc" = nap lai tu 1 file sao luu (co the chon chi khoi phuc 1 vai phan).
 *  - Backend cung tu dong sao luu dinh ky vao thu muc data/backups (xem danh sach ben duoi).
 */
(function () {
  const { h, icon, T, toast, modal, confirmBox, field, input, check, empty, fmtBytes, fmtDateTime, download, readFileB64, spinner } = UI;

  async function render(root) {
    const refresh = () => render(root);
    const [{ auto }, settings] = await Promise.all([API.get('/backup/list'), API.get('/settings')]);
    const b = settings.backup;

    // --- Tao sao luu ---
    const pw = UI.pw({ placeholder: T('(tuỳ chọn) mật khẩu bảo vệ khoá giải mã', '(optional) password to protect secret key') });
    const createBtn = h('button', { class: 'btn primary', onclick: async () => {
      createBtn.disabled = true; createBtn.replaceChildren(spinner(), ' ', T('Đang tạo…', 'Creating…'));
      try { const res = await API.post('/backup/create', { password: pw.value }); download(res.name, res.b64, 'application/octet-stream'); toast(T('Đã tạo & tải sao lưu (', 'Backup created (') + res.collections + T(' mục)', ' collections)'), 'ok'); refresh(); }
      catch (e) { toast(e.message, 'bad'); } finally { createBtn.disabled = false; createBtn.replaceChildren(icon('save', 14), T('Tạo & tải về', 'Create & download')); }
    } }, icon('save', 14), T('Tạo & tải về', 'Create & download'));

    // --- Khoi phuc tu file ---
    const fileInp = h('input', { type: 'file', accept: '.sentinel-backup,.json', style: { display: 'none' }, onchange: e => restoreFlow(e.target.files[0], refresh) });

    // --- Cau hinh sao luu tu dong ---
    const autoEn = check(T('Bật sao lưu tự động', 'Enable auto-backup'), b.autoEnabled), every = input({ type: 'number', value: b.everyHours }), keep = input({ type: 'number', value: b.keep });

    const autoRows = (auto || []).map(f => h('tr', {}, h('td', { class: 'mono' }, f.name), h('td', {}, fmtBytes(f.size)), h('td', {}, fmtDateTime(f.at)),
      h('td', { class: 'act' },
        h('button', { class: 'btn sm', onclick: async () => { const r = await API.get('/backup/auto/' + encodeURIComponent(f.name)); download(f.name, r.b64, 'application/octet-stream'); } }, icon('download', 14), T('Tải', 'Download')),
        h('button', { class: 'btn sm', onclick: async () => { const r = await API.get('/backup/auto/' + encodeURIComponent(f.name)); restoreConfirm(r.b64, refresh); } }, icon('restore', 14), T('Khôi phục', 'Restore')))));

    root.replaceChildren(
      h('div', { class: 'page-h' }, h('h2', {}, icon('save', 18), ' ', T('Sao lưu & Khôi phục', 'Backup & Restore')),
        h('p', {}, T('Đóng gói toàn bộ dữ liệu thành một file để lưu/khôi phục. Đặt mật khẩu để kèm khoá giải mã an toàn.', 'Package all data into one file to save/restore. Set a password to include the decryption key safely.'))),
      h('div', { class: 'grid g2' },
        h('div', { class: 'card' }, h('h3', {}, icon('save', 16), ' ', T('Tạo sao lưu', 'Create backup')),
          field(T('Mật khẩu bảo vệ (tuỳ chọn)', 'Protection password (optional)'), pw, T('Có mật khẩu = kèm khoá giải mã mật khẩu VM/Telegram… (an toàn). Không có = chỉ dữ liệu, khôi phục trên cùng máy.', 'With password = includes the key for VM/Telegram secrets. Without = data only, restore on the same host.')),
          createBtn),
        h('div', { class: 'card' }, h('h3', {}, icon('restore', 16), ' ', T('Khôi phục từ file', 'Restore from file')),
          h('p', { class: 'mut', style: { marginTop: 0 } }, T('Chọn file .sentinel-backup đã tải trước đó. Bạn sẽ chọn phần cần khôi phục ở bước sau.', 'Choose a .sentinel-backup file. You pick which parts to restore next.')),
          h('button', { class: 'btn', onclick: () => fileInp.click() }, icon('open', 14), T('Chọn file sao lưu…', 'Choose backup file…')), fileInp)),
      h('div', { class: 'card', style: { marginTop: '14px' } }, h('h3', {}, icon('clock', 16), ' ', T('Sao lưu tự động', 'Automatic backup')),
        h('div', { class: 'form-grid' }, h('div', {}, autoEn), field(T('Mỗi (giờ)', 'Every (hours)'), every), field(T('Giữ lại (bản gần nhất)', 'Keep (latest)'), keep)),
        h('div', { class: 'row' },
          h('button', { class: 'btn primary', onclick: async () => { await API.put('/settings', { backup: { autoEnabled: autoEn.querySelector('input').checked, everyHours: +every.value, keep: +keep.value } }); toast(T('Đã lưu', 'Saved'), 'ok'); refresh(); } }, T('Lưu cấu hình', 'Save settings')),
          h('button', { class: 'btn', onclick: async () => { try { const r = await API.post('/backup/run-auto'); toast(T('Đã tạo bản sao lưu: ', 'Backup created: ') + r.name, 'ok'); refresh(); } catch (e) { toast(e.message, 'bad'); } } }, icon('refresh', 14), T('Sao lưu ngay', 'Backup now')))),
      h('h3', { style: { margin: '20px 0 10px' } }, T('Các bản sao lưu tự động', 'Auto-backups'), ' ', h('span', { class: 'chip' }, (auto || []).length)),
      (auto || []).length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, [T('Tên file', 'File'), T('Dung lượng', 'Size'), T('Thời gian', 'Time'), ''].map(c => h('th', {}, c)))), h('tbody', {}, autoRows))) : empty(T('Chưa có bản sao lưu tự động', 'No auto-backups yet')));
  }

  // Doc file nguoi dung chon -> hoi mat khau + chon phan -> khoi phuc
  async function restoreFlow(file, done) {
    if (!file) return;
    // File .sentinel-backup chinh la chuoi base64 (gzip) -> doc thang bang file.text()
    try { const text = await file.text(); restoreConfirm(text.trim(), done); }
    catch (e) { toast(e.message, 'bad'); }
  }

  function restoreConfirm(b64, done) {
    const pw = UI.pw({ placeholder: T('(nếu bản sao lưu có mật khẩu)', '(if the backup was protected)') });
    const opts = { users: true, vms: true, settings: true, tools: true, rules: true, whitelist: true, blocklist: true, alerts: false, audit: false };
    const checks = Object.keys(opts).map(k => check(k, opts[k], { 'data-k': k }));
    const msg = h('div');
    modal({ title: T('Khôi phục dữ liệu', 'Restore data'), wide: true,
      body: h('div', {}, h('div', { class: 'banner warn' }, icon('warn'), T('Khôi phục sẽ GHI ĐÈ các phần được chọn. Nên tạo sao lưu hiện tại trước.', 'Restore OVERWRITES the selected parts. Back up the current state first.')),
        field(T('Mật khẩu bản sao lưu', 'Backup password'), pw),
        h('b', {}, T('Chọn phần cần khôi phục:', 'Parts to restore:')), h('div', { class: 'row', style: { marginTop: '6px' } }, checks), msg),
      actions: [{ label: T('Huỷ', 'Cancel') }, { label: T('Khôi phục', 'Restore'), danger: true, close: false, onClick: async (e, close) => {
        const only = checks.filter(c => c.querySelector('input').checked).map(c => c.querySelector('input').dataset.k);
        try { const r = await API.post('/backup/restore', { b64, password: pw.value, only }); close();
          modal({ title: T('Đã khôi phục', 'Restored'), body: h('div', {}, h('p', {}, T('Đã khôi phục: ', 'Restored: ') + (r.restored.join(', ') || '—')), r.restartRequired ? h('div', { class: 'banner warn' }, icon('warn'), T('Khoá giải mã đã thay đổi — hãy KHỞI ĐỘNG LẠI backend để áp dụng.', 'The decryption key changed — RESTART the backend to apply.')) : null), actions: [{ label: 'OK', primary: true }] });
          done && done();
        } catch (er) { msg.className = 'banner bad'; msg.textContent = er.message; } return false; } }] });
  }

  window.Views['a-backup'] = { render };
})();
