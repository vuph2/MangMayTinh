/**
 * account.js — Trang "Tai khoan cua toi".
 *  - Sua ho so (ten hien thi, email, Telegram chat ID)
 *  - Doi mat khau
 *  - Xem cac ket noi Gateway dang chay cua minh
 *
 * Luu y: trang "Bao cao" KHONG con o day nua — no da duoc tach rieng sang reports.js
 * (ban moi: co thong ke, top IP/chu ky, MITRE, chon khoang thoi gian, xuat CSV/PDF).
 */
(function () {
  const { h, icon, T, toast, field, input, select, check } = UI;

  // --- The "Tuy chinh thong bao ca nhan" (muc 12 chong tran): moi user tu chon cach nhan canh bao ---
  function notifyPrefsCard(me) {
    const p = me.notifyPrefs || {};
    const en = check(T('Nhận thông báo cá nhân (theo loại/mức bạn chọn)', 'Receive personal notifications'), p.enabled);
    const tg = check('Telegram (' + T('dùng Chat ID ở hồ sơ', 'uses your Chat ID') + ')', p.telegram);
    const em = check('Email (' + T('dùng email ở hồ sơ', 'uses your email') + ')', p.email);
    const dg = check(T('Nhận bản tóm tắt định kỳ (digest)', 'Receive periodic digest'), p.digest !== false);
    const sev = select([['High', 'High'], ['Medium', 'Medium+'], ['Low', 'Low+']], p.minSeverity || 'High');
    const types = input({ value: (p.types || []).join(', '), placeholder: T('Loại tấn công, cách nhau dấu phẩy (trống = mọi loại)', 'Attack types, comma-separated (empty = all)') });
    const hrs = Array.from({ length: 25 }, (_, i) => [i === 24 ? '' : i, i === 24 ? T('— tắt —', '— off —') : (i + 'h')]);
    const qs = select(hrs, p.quietStart ?? ''), qe = select(hrs, p.quietEnd ?? '');
    return h('div', { class: 'card', style: { marginTop: '14px' } }, h('h3', {}, icon('bellring'), T('Tuỳ chỉnh thông báo của tôi', 'My notification preferences')),
      h('p', { class: 'mut', style: { marginTop: 0 } }, T('Chọn kênh và loại cảnh báo bạn muốn nhận. "Giờ yên lặng" chỉ nhận mức High.', 'Pick channels and alert types. During "quiet hours" you only get High.')),
      h('div', {}, en), h('div', { class: 'row' }, tg, em, dg),
      h('div', { class: 'form-grid' }, field(T('Mức tối thiểu', 'Min severity'), sev), field(T('Loại tấn công', 'Attack types'), types),
        field(T('Giờ yên lặng: từ', 'Quiet hours: from'), qs), field(T('đến', 'to'), qe)),
      h('button', { class: 'btn primary', onclick: async () => {
        try { await API.put('/auth/notify-prefs', { enabled: en.querySelector('input').checked, telegram: tg.querySelector('input').checked, email: em.querySelector('input').checked, digest: dg.querySelector('input').checked, minSeverity: sev.value, types: types.value.split(',').map(s => s.trim()).filter(Boolean), quietStart: qs.value === '' ? null : +qs.value, quietEnd: qe.value === '' ? null : +qe.value }); toast(T('Đã lưu tuỳ chỉnh thông báo', 'Preferences saved'), 'ok'); }
        catch (e) { toast(e.message, 'bad'); }
      } }, T('Lưu tuỳ chỉnh', 'Save preferences')));
  }

  window.Views.account = {
    async render(root) {
      const me = (await API.get('/auth/me')).user; S.me = me;                 // lay thong tin minh
      // Cac o nhap ho so
      const dn = input({ value: me.displayName || '' }), em = input({ value: me.email || '' }), tg = input({ value: me.telegramChatId || '', placeholder: T('Chat ID Telegram của bạn', 'Your Telegram chat ID') });
      const o = UI.pw(), n = UI.pw(), n2 = UI.pw(), pmsg = h('div');          // o doi mat khau (pw = co nut hien/an)
      const sessions = (await API.get('/gateway/tunnels')).filter(t => t.running);
      root.replaceChildren(
        h('div', { class: 'page-h' }, h('h2', {}, T('Tài khoản của tôi', 'My account')), h('span', { class: 'chip' }, me.role)),
        h('div', { class: 'grid g2' },
          // --- The Ho so ---
          h('div', { class: 'card' }, h('h3', {}, icon('user'), T('Hồ sơ', 'Profile')),
            field('Username', input({ value: me.username, disabled: true })), field(T('Tên hiển thị', 'Display name'), dn), field('Email', em),
            field(T('Telegram Chat ID (nhận thông báo khi kết nối bị ngắt)', 'Telegram chat ID (gets notified when a link is cut)'), tg, T('Admin phải cấu hình Bot Token trong Cài đặt hệ thống.', 'An admin must configure the Bot Token in System settings.')),
            h('button', { class: 'btn primary', onclick: async () => { try { const r = await API.patch('/auth/profile', { displayName: dn.value, email: em.value, telegramChatId: tg.value.trim() }); S.me = r.user; toast(T('Đã lưu', 'Saved'), 'ok'); } catch (e) { toast(e.message, 'bad'); } } }, T('Lưu', 'Save'))),
          // --- The Doi mat khau ---
          h('div', { class: 'card' }, h('h3', {}, icon('lock'), T('Đổi mật khẩu', 'Change password')), pmsg,
            field(T('Mật khẩu hiện tại', 'Current password'), o), field(T('Mật khẩu mới', 'New password'), n), field(T('Nhập lại', 'Repeat'), n2),
            h('button', { class: 'btn primary', onclick: async () => {
              if (n.value !== n2.value) { pmsg.className = 'banner bad'; pmsg.textContent = T('Mật khẩu nhập lại không khớp', 'Passwords differ'); return; }
              try { const r = await API.post('/auth/change-password', { oldPassword: o.value, newPassword: n.value }); API.setToken(r.token); pmsg.className = 'banner ok'; pmsg.textContent = T('Đã đổi mật khẩu', 'Password changed'); o.value = n.value = n2.value = ''; } catch (e) { pmsg.className = 'banner bad'; pmsg.textContent = e.message; }
            } }, T('Đổi mật khẩu', 'Change password')))),
        // --- Tuy chinh thong bao ca nhan ---
        notifyPrefsCard(me),
        Tour.settingsCard(),
        // --- Danh sach ket noi Gateway dang chay ---
        h('div', { class: 'card', style: { marginTop: '14px' } }, h('h3', {}, icon('route'), T('Kết nối Gateway đang chạy', 'Running gateway connections'), ' ', h('span', { class: 'chip' }, sessions.length)),
          sessions.length ? sessions.map(t => h('div', { class: 'mono', style: { padding: '3px 0' } }, `:${t.localPort} → ${t.vmName} → ${t.targetHost}:${t.targetPort}`)) : h('span', { class: 'mut' }, T('Không có', 'None'))));
    }
  };
})();
