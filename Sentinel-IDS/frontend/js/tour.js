/** tour.js — Huong dan nguoi moi (ngon tay chi) + hoi dung IP may cuc bo lam "User". */
(function () {
  const key = k => 'sids.' + k + '.' + ((window.S && S.me && S.me.username) || '');
  const get = k => { try { return localStorage.getItem(key(k)) || ''; } catch { return ''; } };
  const set = (k, v) => { try { localStorage.setItem(key(k), v); } catch {} };
  // [trang, cach dung VI, EN, meo VI, EN]
  const STEPS = [
    ['menu', 'Mở/đóng menu bằng ☰.', 'Open or close the menu with ☰.', 'Phím Esc cũng đóng menu.', 'Esc also closes the menu.'],
    ['dashboard', 'Xem VM đang online, tổng cảnh báo, IP bị chặn, tunnel đang chạy và cảnh báo mới nhất.', 'Check VMs online, total alerts, blocked IPs, active tunnels and latest alerts.', 'Bắt đầu ở đây: nếu chưa có VM, hãy thêm ở Máy ảo (VM).', 'Start here: with no VM listed, add one under Virtual machines.'],
    ['alerts', 'Xem cảnh báo theo mức độ, mở dòng thời gian sự cố, chặn IP hoặc đánh dấu đã xử lý / báo nhầm.', 'Read alerts by severity, open the incident timeline, block the IP, or mark it resolved or false positive.', 'Xử lý mức cao nhất trước.', 'Handle the highest severity first.'],
    ['gateway', '1) Chọn chức năng. 2) Chọn máy ảo trung gian. 3) Nhập đích. 4) Kiểm tra đích rồi mở kết nối.', '1) Choose a tool. 2) Choose a gateway VM. 3) Enter the target. 4) Check the target, then open the connection.', 'Để trống đích thì dùng IP của VM.', 'Leave the target empty to use the VM IP.'],
    ['ports', 'Chọn chức năng và VM, nhập cổng đích, rồi bấm Thêm. Đổi port ngay trong danh sách.', 'Choose a tool and VM, enter the target port, then press Add. Change a port from the list.', 'Để trống cổng local để hệ thống tự cấp.', 'Leave the local port empty to have one allocated.'],
    ['conntest', 'Nhập IP hoặc tên miền và cổng, bấm Kiểm tra. Các bước: DNS, Ping, TCP, HTTP/TLS. Thêm đích để lưu.', 'Enter an IP or domain and port, press Test. Steps: DNS, Ping, TCP, HTTP/TLS. Use Add target to save it.', 'Ping lỗi nhưng TCP được thì đích vẫn tới được.', 'If Ping fails but TCP works, the target is still reachable.'],
<<<<<<< HEAD
    ['security', 'Nhập IP, lý do và thời hạn, rồi bấm Chặn. Bỏ chặn trong danh sách.', 'Enter the IP, reason and duration, then press Block. Unblock from the list.', 'Lệnh chặn chạy trên Router/Firewall (nếu có): đừng chặn IP của bạn.', 'Blocking runs on the Router/Firewall if you have one: never block your own IP.'],
    ['wazuh', 'Xem Wazuh có kết nối được không, các agent và cảnh báo của nó.', 'See whether Wazuh is reachable, plus its agents and alerts.', 'Nếu lỗi, kiểm tra Cài đặt hệ thống.', 'If it fails, check System settings.'],
    ['reports', 'Chọn khoảng thời gian để xem tổng số, loại tấn công, IP tấn công nhiều nhất và chữ ký.', 'Pick a range to see totals, attack types, top attackers and signatures.', 'Dùng số liệu này cho báo cáo đồ án.', 'Useful figures for your project report.'],
    ['account', 'Sửa hồ sơ, đổi mật khẩu, đặt thông báo, đặt thông báo. IP cục bộ: bấm icon User trên sơ đồ.', 'Edit your profile and password, set notifications, set notifications. Local IP: click the User icon on a diagram.', 'Đặt Chat ID Telegram để nhận thông báo.', 'Add a Telegram chat ID to receive notifications.'],
=======
    ['security', 'Nhập IP, lý do và thời hạn, rồi bấm Chặn. Bỏ chặn trong danh sách.', 'Enter the IP, reason and duration, then press Block. Unblock from the list.', 'Lệnh chặn chạy iptables thật trên VM victim: đừng chặn IP của bạn.', 'Blocking runs real iptables on victim VMs: never block your own IP.'],
    ['wazuh', 'Xem Wazuh có kết nối được không, các agent và cảnh báo của nó.', 'See whether Wazuh is reachable, plus its agents and alerts.', 'Nếu lỗi, kiểm tra Cài đặt hệ thống.', 'If it fails, check System settings.'],
    ['reports', 'Chọn khoảng thời gian để xem tổng số, loại tấn công, IP tấn công nhiều nhất và chữ ký.', 'Pick a range to see totals, attack types, top attackers and signatures.', 'Dùng số liệu này cho báo cáo đồ án.', 'Useful figures for your project report.'],
    ['account', 'Sửa hồ sơ, đổi mật khẩu, đặt thông báo, dùng IP cục bộ, xem lại hướng dẫn.', 'Edit your profile and password, set notifications, use your local IP, replay this guide.', 'Đặt Chat ID Telegram để nhận thông báo.', 'Add a Telegram chat ID to receive notifications.'],
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
    ['a-scenarios', 'Chọn máy tấn công và máy đích, rồi chạy kịch bản. Kết quả cho biết có phát hiện hay không.', 'Pick the attacker and target, then run a scenario. The result shows DETECTED or NOT DETECTED.', 'Chỉ chạy trên máy trong lab của bạn.', 'Only run these against your own lab machines.'],
    ['a-pcap', 'Chọn tệp bắt gói tin để xem top máy, cổng đích và dấu hiệu đáng ngờ.', 'Choose a capture file to see top talkers, destination ports and suspicious findings.', 'Tệp lớn quá sẽ bị từ chối: hãy cắt nhỏ.', 'Very large files are rejected: split them first.'],
    ['a-compare', 'Đọc log từ VM cảm biến hoặc dán log hai bên để so sánh.', 'Read the log from a sensor VM, or paste both logs, to compare.', 'Xem mục chỉ một bên phát hiện.', 'Look at what only one of them detected.'],
    ['a-notify', 'Bật kênh, xem hàng đợi và lỗi gửi, bật chế độ bảo trì khi cần.', 'Enable channels, watch the queue and failures, and use maintenance mode when needed.', 'Nhớ tắt bảo trì sau khi xong.', 'Turn maintenance mode off afterwards.'],
    ['a-users', 'Thêm, duyệt, mở khoá, đặt lại mật khẩu, chọn vai trò và port được cấp.', 'Add, approve, unlock or reset users, and set roles and allocated ports.', 'Chỉ cấp quyền admin khi cần.', 'Give admin only when needed.'],
    ['a-vms', 'Thêm VM (tên, IP, SSH, vai trò) rồi bấm Test SSH.', 'Add a VM (name, IP, SSH, role), then press Test SSH.', 'Làm bước này trước Gateway và chặn IP.', 'Do this before using Gateway or blocking.'],
    ['a-tools', 'Thêm hoặc sửa các chức năng hiện trong Gateway.', 'Add or edit the tools offered on the Gateway page.', 'Kiểm tra cổng trước khi lưu.', 'Check the port before saving.'],
    ['a-system', 'Cài đặt chung, gồm địa chỉ và tài khoản Wazuh.', 'General settings, including the Wazuh address and account.', 'Lưu rồi mở trang Wazuh để kiểm tra.', 'Save, then open the Wazuh page to check.'],
<<<<<<< HEAD
    ['a-backup', 'Tạo và tải bản sao lưu, bật tự động, hoặc khôi phục từ tệp.', 'Create and download a backup, enable auto-backup, or restore from a file.', 'Sao lưu trước khi thay đổi lớn.', 'Back up before big changes.'],
    ['a-audit', 'Xem ai đã làm gì, lúc nào.', 'See who did what, and when.', 'Dùng để kiểm tra khi có thay đổi lạ.', 'Check it after any unexpected change.']
  ];
  // buoc chi tiet trong tung trang
  const PAGES = {
    'a-audit': [['@select:0', '', 'Filter the log.', 'Lọc nhật ký.'], ['@table:0', '', 'Time, user, action, detail and IP for each operation.', 'Giờ, người, thao tác, chi tiết, IP của từng việc.']],
    'a-backup': [['Create backup', 'Tạo sao lưu', 'Create & download saves a copy of the data to your PC.', 'Tạo và tải bản sao dữ liệu về máy.'], ['Restore from file', 'Khôi phục từ file', 'Choose a backup file. It replaces current data.', 'Chọn tệp sao lưu. Dữ liệu hiện tại bị thay.'], ['Automatic backup', 'Sao lưu tự động', 'Set a schedule and Save settings; Backup now runs one immediately.', 'Đặt lịch rồi lưu; Sao lưu ngay chạy liền.'], ['Auto-backups', 'Các bản sao lưu tự động', 'Saved copies, each with Download and Restore.', 'Bản đã lưu, có Tải và Khôi phục.']],
    'a-system': [['Telegram Bot', 'Telegram Bot', 'Paste the bot token, then use Send real test.', 'Dán token bot rồi gửi thử.'], ['Email (SMTP)', 'Email (SMTP)', 'Mail server, account and password; then send a test email.', 'Máy chủ mail, tài khoản, mật khẩu; rồi gửi thử.'], ['Wazuh', 'Wazuh', 'Wazuh address and account. Save, then open the Wazuh page.', 'Địa chỉ và tài khoản Wazuh. Lưu rồi mở trang Wazuh.'], ['Incident response', 'Xử lý sự cố', 'What happens automatically when an incident occurs.', 'Việc tự làm khi có sự cố.'], ['Discord / Slack', 'Discord / Slack', 'Paste webhook links and test each one.', 'Dán webhook và thử từng cái.'], ['IP blocking (Active Response)', 'Cách chặn IP (Active Response)', 'Settings for blocking attacker IPs. Never include your own.', 'Cài đặt chặn IP tấn công. Đừng chặn IP của bạn.'], ['Notification hub (send-side limits)', 'Notification hub (send-side limits)', 'Limits how much is sent, to avoid floods.', 'Giới hạn lượng gửi để tránh dồn dập.'], ['Accounts', 'Tài khoản', 'Rules for registration and sign-in.', 'Quy định đăng ký và đăng nhập.'], ['Gateway', 'Máy trung gian (Gateway)', 'Limits for gateway connections.', 'Giới hạn cho kết nối Gateway.'], ['Save all', 'Lưu tất cả', 'Press this after any change, or it is lost.', 'Đổi gì cũng phải bấm Lưu, nếu không sẽ mất.']],
    'a-tools': [['Add tool', 'Thêm công cụ', 'Name, category, kind and default port, then save. It appears on Gateway.', 'Tên, loại, kiểu, cổng mặc định rồi lưu. Sẽ hiện ở Gateway.'], ['@table:0', '', 'Existing tools. The On column enables or hides a tool; edit from its row.', 'Công cụ hiện có. Cột Bật để ẩn/hiện; sửa trên từng dòng.']],
    'a-users': [['Add user', 'Thêm user', 'Set username, password, role and allocated ports.', 'Đặt tên, mật khẩu, vai trò, port được cấp.'], ['@table:0', '', 'Each row: role, status, ports, last login. Use the row buttons to edit, approve, unlock or delete.', 'Mỗi dòng: vai trò, trạng thái, port, lần đăng nhập. Dùng nút trên dòng để sửa, duyệt, mở khoá, xoá.']],
    'a-notify': [['Maintenance mode', 'Chế độ bảo trì', 'Enable it to pause notifications during tests.', 'Bật để tạm ngưng thông báo khi thử.'], ['Channels & actions', 'Kênh & Hành động', 'Channel status. Flush digest sends queued summaries now; Clear queue drops pending ones.', 'Trạng thái kênh. Gửi gộp ngay, hoặc xoá hàng đợi.'], ['Suppression list', 'Danh sách bỏ qua (Suppression)', 'Add items you do not want to be notified about.', 'Thêm mục không muốn nhận thông báo.'], ['Routing', 'Định tuyến gửi (Discord/Slack/…)', 'Add route decides which alerts go to which channel.', 'Thêm tuyến: cảnh báo nào đi kênh nào.'], ['Tracked incidents', 'Sự cố đang theo dõi', 'Incidents the hub is following.', 'Các sự cố đang được theo dõi.'], ['Delivery log', 'Nhật ký gửi thông báo', 'What was sent and what failed. Check here if a message is missing.', 'Tin đã gửi và lỗi. Thiếu tin thì xem ở đây.']],
    'a-compare': [['Suricata — log A', 'Suricata — log A', 'Paste or load the Suricata log here.', 'Dán hoặc nạp log Suricata.'], ['Snort — log B', 'Snort — log B', 'Paste or load the Snort log covering the same test.', 'Dán hoặc nạp log Snort của cùng lần thử.'], ['Compare', 'So sánh', 'Shows detections by both and by only one.', 'Hiện phát hiện chung và riêng của mỗi bên.'], ['Feature comparison (reference)', 'So sánh tính năng (tham khảo)', 'A reference table of the two tools for your report.', 'Bảng tham khảo hai công cụ cho báo cáo.']],
    'a-pcap': [['@input[type=file]:0', '', 'Upload a .pcap from Wireshark or tcpdump.', 'Tải tệp .pcap từ Wireshark hoặc tcpdump.'], ['Analysis history', 'Lịch sử phân tích', 'Earlier analyses, to reopen and compare.', 'Các lần phân tích trước để xem lại.']],
    'account': [['Profile', 'Hồ sơ', 'Change your display name and contact details, then Save.', 'Đổi tên hiển thị, liên hệ rồi Lưu.'], ['Change password', 'Đổi mật khẩu', 'Enter the current password, then the new one twice.', 'Nhập mật khẩu cũ rồi mật khẩu mới hai lần.'], ['My notification preferences', 'Tuỳ chỉnh thông báo của tôi', 'Choose which notifications reach you, then Save preferences.', 'Chọn thông báo muốn nhận rồi lưu.'], ['Running gateway connections', 'Kết nối Gateway đang chạy', 'Your open connections, so you can spot ones to close.', 'Các kết nối đang mở của bạn để biết cái cần đóng.']],
    'wazuh': [['!', '', 'To start: run the Wazuh VM, then set its address and account in System settings.', 'Bật máy Wazuh rồi nhập địa chỉ, tài khoản ở Cài đặt hệ thống.'], ['@.card:0', '', 'Connection status. An error here means wrong address or password, or the VM is off.', 'Trạng thái kết nối. Lỗi là sai địa chỉ, mật khẩu hoặc VM tắt.'], ['@table:0', '', 'Agents report to Wazuh, with status. Example: 001 ubuntu, active.', 'Agent gửi về Wazuh kèm trạng thái. Ví dụ 001 ubuntu, active.'], ['@table:1', '', 'Wazuh alerts from the agents.', 'Cảnh báo Wazuh từ các agent.']],
    'alerts': [['@input:0', '', 'Filter by IP: type all or part of an address, e.g. 192.168.56.102, to see only that source or target.', 'Lọc theo IP: gõ một phần hoặc cả địa chỉ, ví dụ 192.168.56.102.'], ['@select:0', '', 'All types: show one attack type only, such as Port scan.', 'Tất cả loại: chỉ hiện một loại tấn công, ví dụ Port scan.'], ['@select:1', '', 'All severities: choose High, Medium or Low. Check High first.', 'Tất cả mức độ: chọn High, Medium hoặc Low. Xem High trước.'], ['@select:2', '', 'All statuses: show alerts still Active, or ones already resolved or marked false positive.', 'Tất cả trạng thái: còn Active, đã xử lý hoặc báo nhầm.'], ['CSV', 'CSV', 'Downloads the alerts as a spreadsheet file.', 'Tải cảnh báo thành tệp bảng tính.'], ['Clear all', 'Xoá tất cả', 'Deletes the whole alert history. Export CSV first.', 'Xoá toàn bộ lịch sử. Nên xuất CSV trước.'], ['@table:0', '', 'Columns: time, level, attack, source, destination, MITRE, status. Open a row for details and actions. Example: High, Port scan, 192.168.56.102.', 'Cột: giờ, mức, loại, nguồn, đích, MITRE, trạng thái. Mở một dòng để xem chi tiết và xử lý. Ví dụ High, Port scan.']],
    'dashboard': [['@.card.stat:0', '', 'Online VMs / total. 0 means start your VMs.', 'Số VM online / tổng. 0 nghĩa là hãy bật VM.'], ['@.card.stat:1', '', 'All alerts ever recorded.', 'Tổng số cảnh báo đã ghi.'], ['@.card.stat:2', '', 'Alerts in the last hour. A jump may mean an attack now.', 'Cảnh báo 1 giờ qua. Tăng vọt có thể đang bị tấn công.'], ['@.card.stat:3', '', 'IPs currently blocked. Manage them in Blocklist & Rules.', 'IP đang bị chặn. Quản lý ở Chặn IP & Luật.'], ['@.card.stat:4', '', 'Running gateway connections.', 'Kết nối Gateway đang chạy.'], ['@.grid.g3:0', '', 'One card per VM: IP, role, CPU, RAM. Red dot = disconnected; check power and SSH.', 'Mỗi VM một thẻ: IP, vai trò, CPU, RAM. Chấm đỏ = mất kết nối; kiểm tra máy và SSH.'], ['@.grid.g2 > .card:0', '', 'Alerts every 5 minutes for the last 3 hours. Peaks show when attacks happened.', 'Cảnh báo mỗi 5 phút trong 3 giờ. Đỉnh là lúc bị tấn công.'], ['@.grid.g2 > .card:1', '', 'Newest alerts: level, type, source IP, age. Details are on the Alerts page.', 'Cảnh báo mới nhất: mức, loại, IP nguồn, thời gian. Chi tiết ở trang Cảnh báo.']],
    'gateway': [['#1.', '', 'Pick the service you want to reach through a VM, such as Wazuh or SSH.', 'Chọn dịch vụ muốn truy cập qua máy ảo, ví dụ Wazuh hoặc SSH.'], ['#2.', '', 'Pick the VM that relays your traffic. If empty, an admin adds one under Virtual machines.', 'Chọn máy ảo làm trung gian. Nếu trống, admin thêm ở Máy ảo (VM).'], ['Test target via VM', 'Kiểm tra đích qua VM', 'Checks that the VM can reach the target. Press this first; if it fails, check the VM, target and port.', 'Kiểm tra VM có tới được đích không. Bấm trước; nếu lỗi, xem lại VM, đích và cổng.'], ['Open connection', 'Mở kết nối', 'Opens the tunnel on a local port. It then appears under Your connections, where you close it when done.', 'Mở tunnel trên một cổng local. Sau đó xem ở Kết nối đang có và đóng khi xong.'], ['Your connections', 'Kết nối đang có', 'Each connection you open is listed here with Start, Change port and Delete. Example: "DVWA via Victim :1024". Empty until you open one.', 'Mỗi kết nối đã mở nằm ở đây, có Bật, Đổi port, Xoá. Ví dụ "DVWA qua Victim :1024". Trống cho đến khi bạn mở.']],
    'ports': [['Your port policy', 'Quyền cổng của bạn', 'Shows which ports you may use and your connection limit. Choose ports inside these ranges.', 'Cho biết cổng bạn được dùng và số kết nối tối đa. Chọn cổng trong khoảng này.'], ['Add a port', 'Thêm port mới', 'Fill in: tool, VM, target host and port, then local port. Empty host = VM IP; empty local port = automatic.', 'Điền: chức năng, VM, host và cổng đích, cổng local. Trống host = IP VM; trống cổng local = tự cấp.'], ['Check local port', 'Kiểm tra cổng local', 'Tells you whether the local port is free before you add it.', 'Cho biết cổng local còn trống không trước khi thêm.'], ['Add', 'Thêm', 'Creates the port. It is listed under Your ports, where you can change or delete it.', 'Tạo port. Xem ở Danh sách port, có thể đổi hoặc xoá.'], ['Your ports', 'Danh sách port của bạn', 'Your ports appear here. Example: local 1024 → Victim → port 80. Then open http://localhost:1024.', 'Port của bạn hiện ở đây. Ví dụ local 1024 → Victim → cổng 80, rồi mở http://localhost:1024.']],
    'conntest': [['@input:0', '', 'Type an IP or domain, without http://. Example: 192.168.56.101 or google.com.', 'Nhập IP hoặc tên miền, không kèm http://. Ví dụ 192.168.56.101 hoặc google.com.'], ['@input:1', '', 'Port of the service: 22 SSH, 80 HTTP, 443 HTTPS.', 'Cổng dịch vụ: 22 SSH, 80 HTTP, 443 HTTPS.'], ['Test', 'Kiểm tra', 'Runs DNS, Ping, TCP and HTTP/TLS in order. The bar shows progress; read the first failed step.', 'Chạy DNS, Ping, TCP, HTTP/TLS theo thứ tự. Thanh cho biết tiến độ; xem bước lỗi đầu tiên.'], ['Add target', 'Thêm đích', 'Saves an address you test often, so you can test it again with one click.', 'Lưu địa chỉ hay kiểm tra để bấm một lần là chạy lại.'], ['Saved targets', 'Đích đã lưu', 'Saved addresses appear as cards with Test, Edit and Delete. Example: name "google test", google.com, port 443.', 'Đích đã lưu hiện thành thẻ có Kiểm tra, Sửa, Xoá. Ví dụ "google test", google.com, cổng 443.']],
    'security': [['Block IP', 'Chặn IP', 'Enter the attacker IP, a reason and how long. This writes real iptables rules on the Router/Firewall, or on victim VMs if there is none.', 'Nhập IP tấn công, lý do, thời hạn. Lệnh tạo luật iptables trên Router/Firewall, hoặc VM victim nếu chưa có.'], ['Block', 'Chặn', 'Applies the block. Check the list for the result on each VM; use Unblock to undo.', 'Áp dụng chặn. Xem kết quả từng VM trong danh sách; dùng Bỏ chặn để gỡ.'], ['Rules', 'Luật Suricata', 'Tab for Suricata detection rules.', 'Tab quản lý luật phát hiện Suricata.'], ['Whitelist', 'Danh sách trắng', 'Tab for trusted IPs. Add your own PC and gateway so they are not blocked by mistake.', 'Tab IP tin cậy. Thêm máy của bạn và gateway để tránh chặn nhầm.']],
    'reports': [['24h', '24h', 'Choose the time range for every chart on this page.', 'Chọn khoảng thời gian cho mọi biểu đồ.'], ['Apply', 'Áp dụng', 'Reloads the report with your chosen range.', 'Tải lại báo cáo theo khoảng đã chọn.'], ['Export CSV', 'Xuất CSV', 'Downloads the data for Excel.', 'Tải dữ liệu để mở bằng Excel.'], ['Export PDF', 'Xuất PDF', 'Makes a printable report for your submission.', 'Tạo báo cáo để in hoặc nộp.']],
    'a-vms': [['Add VM', 'Thêm VM', 'Name, IP, SSH user, key or password, and role. Save first.', 'Tên, IP, user SSH, khoá hoặc mật khẩu, vai trò. Lưu trước.'], ['@.grid > .card:0', '', 'Each VM card has Test SSH, edit and delete. Fix SSH here before using Gateway or blocking.', 'Thẻ VM có Test SSH, sửa, xoá. Sửa lỗi SSH trước khi dùng Gateway hoặc chặn.']],
=======
    ['a-backup', 'Tạo và tải bản sao lưu, bật tự động, hoặc khôi phục từ tệp.', 'Create and download a backup, enable auto-backup, or restore from a file.', 'Sao lưu trước khi thay đổi lớn.', 'Back up before big changes.']
  ];
  // buoc chi tiet trong tung trang
  const PAGES = {
    'a-audit': [['!', '', 'Every action is logged with user and time. Example: "admin · block IP". Use it to see who changed what.', 'Mọi thao tác được ghi kèm người và giờ. Ví dụ "admin · chặn IP". Dùng để biết ai đổi gì.']],
    'a-backup': [['!', '', 'Create a backup and download it, or turn on automatic backup. Do this before big changes.', 'Tạo và tải bản sao lưu, hoặc bật tự động. Làm trước khi thay đổi lớn.'], ['!', '', 'To restore, choose a backup file. It replaces current data, so back up first.', 'Khôi phục bằng cách chọn tệp sao lưu. Dữ liệu hiện tại bị thay thế, hãy sao lưu trước.']],
    'a-system': [['!', '', 'Set the Wazuh address and account and other general settings. Save, then check the Wazuh page.', 'Đặt địa chỉ, tài khoản Wazuh và cài đặt chung. Lưu rồi kiểm tra ở trang Wazuh.']],
    'a-tools': [['!', '', 'A tool is a service offered in Gateway. Example: DVWA, HTTP, port 80. Add one, then pick it on Gateway.', 'Công cụ là dịch vụ hiện ở Gateway. Ví dụ DVWA, HTTP, cổng 80. Thêm rồi chọn ở Gateway.']],
    'a-users': [['!', '', 'Add a user with a name, role and allocated ports. Example: role user, ports 1024-1100.', 'Thêm người dùng với tên, vai trò, port được cấp. Ví dụ vai trò user, port 1024-1100.'], ['!', '', 'On each account you can approve, unlock, reset the password, edit or delete.', 'Với mỗi tài khoản: duyệt, mở khoá, đặt lại mật khẩu, sửa, xoá.']],
    'a-notify': [['!', '', 'Enable a channel, then watch the queue and failures. Example: a Telegram message for each High alert.', 'Bật kênh rồi theo dõi hàng đợi và lỗi. Ví dụ tin Telegram cho mỗi cảnh báo High.'], ['!', '', 'Maintenance mode pauses notifications while you test. Turn it off afterwards.', 'Chế độ bảo trì tạm ngưng thông báo khi thử nghiệm. Nhớ tắt sau đó.']],
    'a-compare': [['!', '', 'Read logs from your sensor VM, or paste Snort and Suricata logs. The table shows what both or only one detected.', 'Đọc log từ VM cảm biến hoặc dán log Snort và Suricata. Bảng cho biết cả hai hay chỉ một bên phát hiện.']],
    'a-pcap': [['!', '', 'To start: capture traffic with Wireshark or tcpdump, save a .pcap, then choose it here.', 'Bắt đầu: bắt gói bằng Wireshark hoặc tcpdump, lưu .pcap rồi chọn ở đây.'], ['!', '', 'Results show top talkers, destination ports and findings. Example: one host hitting many ports means a scan.', 'Kết quả gồm máy gửi nhiều, cổng đích, dấu hiệu. Ví dụ một máy gõ nhiều cổng là quét cổng.']],
    'account': [['!', '', 'Edit your profile and password, set notifications (Telegram Chat ID), and choose your local host IP.', 'Sửa hồ sơ, mật khẩu, thông báo (Telegram Chat ID) và chọn IP máy cục bộ.']],
    'wazuh': [['!', '', 'To start: run the Wazuh VM, then enter its address and account in System settings.', 'Để bắt đầu: bật máy Wazuh, rồi nhập địa chỉ và tài khoản ở Cài đặt hệ thống.'], ['!', '', 'Once connected you see status, agents (example: "001 ubuntu · active") and Wazuh alerts.', 'Khi kết nối được sẽ thấy trạng thái, agent (ví dụ "001 ubuntu · active") và cảnh báo.']],
    'alerts': [['!', '', 'Alerts come from Suricata and Wazuh. Example: "High · Port scan · 192.168.56.102". None yet means nothing was detected.', 'Cảnh báo đến từ Suricata và Wazuh. Ví dụ "High · Port scan · 192.168.56.102". Trống là chưa phát hiện gì.'], ['!', '', 'Open an alert to see its timeline, block the source IP, or mark it resolved or false positive.', 'Mở cảnh báo để xem dòng thời gian, chặn IP nguồn, hoặc đánh dấu đã xử lý / báo nhầm.']],
    'dashboard': [['!', '', 'Start here: VMs online, alerts, blocked IPs and tunnels. Zeros mean nothing is connected yet; add VMs first.', 'Bắt đầu ở đây: VM online, cảnh báo, IP bị chặn, tunnel. Số 0 nghĩa là chưa kết nối; hãy thêm VM trước.']],
    'gateway': [['#1.', '', 'Pick the service you want to reach through a VM, such as Wazuh or SSH.', 'Chọn dịch vụ muốn truy cập qua máy ảo, ví dụ Wazuh hoặc SSH.'], ['#2.', '', 'Pick the VM that relays your traffic. If empty, an admin adds one under Virtual machines.', 'Chọn máy ảo làm trung gian. Nếu trống, admin thêm ở Máy ảo (VM).'], ['Test target via VM', 'Kiểm tra đích qua VM', 'Checks that the VM can reach the target. Press this first; if it fails, check the VM, target and port.', 'Kiểm tra VM có tới được đích không. Bấm trước; nếu lỗi, xem lại VM, đích và cổng.'], ['Open connection', 'Mở kết nối', 'Opens the tunnel on a local port. It then appears under Your connections, where you close it when done.', 'Mở tunnel trên một cổng local. Sau đó xem ở Kết nối đang có và đóng khi xong.'], ['Your connections', 'Kết nối đang có', 'Each connection you open is listed here with Start, Change port and Delete. Example: "DVWA via Victim :1024". Empty until you open one.', 'Mỗi kết nối đã mở nằm ở đây, có Bật, Đổi port, Xoá. Ví dụ "DVWA qua Victim :1024". Trống cho đến khi bạn mở.']],
    'ports': [['Your port policy', 'Quyền cổng của bạn', 'Shows which ports you may use and your connection limit. Choose ports inside these ranges.', 'Cho biết cổng bạn được dùng và số kết nối tối đa. Chọn cổng trong khoảng này.'], ['Add a port', 'Thêm port mới', 'Fill in: tool, VM, target host and port, then local port. Empty host = VM IP; empty local port = automatic.', 'Điền: chức năng, VM, host và cổng đích, cổng local. Trống host = IP VM; trống cổng local = tự cấp.'], ['Check local port', 'Kiểm tra cổng local', 'Tells you whether the local port is free before you add it.', 'Cho biết cổng local còn trống không trước khi thêm.'], ['Add', 'Thêm', 'Creates the port. It is listed under Your ports, where you can change or delete it.', 'Tạo port. Xem ở Danh sách port, có thể đổi hoặc xoá.'], ['Your ports', 'Danh sách port của bạn', 'Your ports appear here. Example: local 1024 → Victim → port 80. Then open http://localhost:1024.', 'Port của bạn hiện ở đây. Ví dụ local 1024 → Victim → cổng 80, rồi mở http://localhost:1024.']],
    'conntest': [['@input:0', '', 'Type an IP or domain, without http://. Example: 192.168.56.101 or google.com.', 'Nhập IP hoặc tên miền, không kèm http://. Ví dụ 192.168.56.101 hoặc google.com.'], ['@input:1', '', 'Port of the service: 22 SSH, 80 HTTP, 443 HTTPS.', 'Cổng dịch vụ: 22 SSH, 80 HTTP, 443 HTTPS.'], ['Test', 'Kiểm tra', 'Runs DNS, Ping, TCP and HTTP/TLS in order. The bar shows progress; read the first failed step.', 'Chạy DNS, Ping, TCP, HTTP/TLS theo thứ tự. Thanh cho biết tiến độ; xem bước lỗi đầu tiên.'], ['Add target', 'Thêm đích', 'Saves an address you test often, so you can test it again with one click.', 'Lưu địa chỉ hay kiểm tra để bấm một lần là chạy lại.'], ['Saved targets', 'Đích đã lưu', 'Saved addresses appear as cards with Test, Edit and Delete. Example: name "google test", google.com, port 443.', 'Đích đã lưu hiện thành thẻ có Kiểm tra, Sửa, Xoá. Ví dụ "google test", google.com, cổng 443.']],
    'security': [['Block IP', 'Chặn IP', 'Enter the attacker IP, a reason and how long. This writes real iptables rules on victim VMs.', 'Nhập IP tấn công, lý do, thời hạn. Lệnh tạo luật iptables thật trên VM victim.'], ['Block', 'Chặn', 'Applies the block. Check the list for the result on each VM; use Unblock to undo.', 'Áp dụng chặn. Xem kết quả từng VM trong danh sách; dùng Bỏ chặn để gỡ.'], ['Rules', 'Luật Suricata', 'Tab for Suricata detection rules.', 'Tab quản lý luật phát hiện Suricata.'], ['Whitelist', 'Danh sách trắng', 'Tab for trusted IPs. Add your own PC and gateway so they are not blocked by mistake.', 'Tab IP tin cậy. Thêm máy của bạn và gateway để tránh chặn nhầm.']],
    'reports': [['24h', '24h', 'Choose the time range for every chart on this page.', 'Chọn khoảng thời gian cho mọi biểu đồ.'], ['Apply', 'Áp dụng', 'Reloads the report with your chosen range.', 'Tải lại báo cáo theo khoảng đã chọn.'], ['Export CSV', 'Xuất CSV', 'Downloads the data for Excel.', 'Tải dữ liệu để mở bằng Excel.'], ['Export PDF', 'Xuất PDF', 'Makes a printable report for your submission.', 'Tạo báo cáo để in hoặc nộp.']],
    'a-vms': [['Add VM', 'Thêm VM', 'Enter name, IP, SSH user and key or password, and a role (gateway, sensor, victim, attacker). Save, then Test SSH.', 'Nhập tên, IP, tài khoản SSH, khoá hoặc mật khẩu, vai trò. Lưu rồi Test SSH.']],
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
    'a-scenarios': [['Scenario configuration', 'Cấu hình kịch bản', 'Choose the attack type, the attacker VM and the target VM. Use lab machines only.', 'Chọn loại tấn công, máy tấn công và máy đích. Chỉ dùng máy lab.'], ['Run scenario', 'Chạy kịch bản', 'Starts the attack for real. Then watch Alerts for detections.', 'Chạy tấn công thật. Sau đó theo dõi Cảnh báo.'], ['Run history', 'Lịch sử thực thi', 'Past runs: DETECTED or NOT DETECTED, and how long detection took.', 'Các lần chạy: phát hiện hay không, mất bao lâu.']]
  };
  const heading = () => { const ok = e => e.offsetParent && !e.closest('.guard') && e.offsetHeight < 200;
    return ['main h1, main h2', 'main h3', 'main .page-h, main .head', '#navbtn'].map(q => [...document.querySelectorAll(q)].find(ok)).find(Boolean); };
  function find(r, p) {
    if (!p) return document.querySelector(selOf(r));
    if (p[0] === '!') return heading();
<<<<<<< HEAD
    if (p[0].startsWith('~')) return shown(p[0].slice(1));
=======
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
    const seen = e => e.offsetParent && !e.closest('.guard, .batt');
    if (p[0].startsWith('@')) { const [tag, n] = p[0].slice(1).split(':'); return [...document.querySelectorAll('main ' + tag)].filter(seen)[+n]; }
    if (p[0].startsWith('#')) {
      const lab = [...document.querySelectorAll('main *')].find(e => !e.children.length && seen(e) && e.textContent.trim().startsWith(p[0].slice(1) + ' '));
      return lab && lab.parentElement;
    }
<<<<<<< HEAD
    const want = UI.T(p[1], p[0]), all = [...document.querySelectorAll('main button, main h3, main .tabs *, main th')].filter(seen);
=======
    const want = UI.T(p[1], p[0]), all = [...document.querySelectorAll('main button, main h3, main .tabs *')].filter(seen);
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
    return all.find(e => e.textContent.trim() === want) || all.find(e => e.textContent.trim().startsWith(want));
  }
  const selOf = r => r === 'menu' ? '#navbtn' : '#nav a[data-r="' + r + '"]';
  let open = false;
<<<<<<< HEAD
  // cac thanh phan tren so do
  const DIAG = [
    ['tool', 'Wazuh: your monitoring server. It appears when Wazuh is online.', 'Wazuh: máy chủ giám sát. Hiện khi Wazuh online.'],
    ['vm', 'Ubuntu: your protected or gateway VM. A heartbeat to Wazuh means an active agent.', 'Ubuntu: máy được bảo vệ hoặc trung gian. Có nhịp tim tới Wazuh nghĩa là agent đang hoạt động.'],
    ['you', 'User: you. It appears with a running tunnel or an alert. After this help, click it to choose your local host IP.', 'User: là bạn. Hiện khi có tunnel hoặc cảnh báo. Sau khi đóng trợ giúp, bấm vào để chọn IP máy cục bộ.'],
    ['fw', 'Firewall / Router: appears when a Router/Firewall VM is online, or during a tunnel or alert. Only a real router VM does the protecting.', 'Firewall / Router: hiện khi VM Router/Firewall online, hoặc khi có tunnel hay cảnh báo. Chỉ VM router thật mới bảo vệ.'],
    ['tgt', 'Target: where your open tunnel goes.', 'Đích: nơi tunnel đang mở đi tới.'],
    ['atk', 'Attacker: appears for a few seconds after a new alert. The red pulse shows an alert arrived, not that it was blocked. Check Alerts.', 'Kẻ tấn công: hiện vài giây sau cảnh báo mới. Xung đỏ báo có cảnh báo, không có nghĩa đã chặn. Xem Cảnh báo.']
  ];
  const shown = sel => { const e = document.querySelector('main .path.hb ' + sel); return e && e.offsetParent && getComputedStyle(e).visibility !== 'hidden' ? e : null; };
=======
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
  // only: chi huong dan trang do (nut ?), khong co: huong dan toan bo (lan dau)
  function start(only) {
    if (open || !document.getElementById('navbtn')) return;
    open = true;
    if (!only) set('tour', '1');   // huong dan toan bo chi tu hien 1 lan
    const { h, T } = UI;
    const steps = STEPS.filter(s => (only ? s[0] === only : true) && document.querySelector(selOf(s[0]))).flatMap(s => [s, ...(PAGES[s[0]] || []).map(p => [...s, p])]);
    if (!steps.length) { open = false; return; }
<<<<<<< HEAD
    const route = only || 'dashboard';
    const diag = DIAG.filter(d => shown('.node.' + d[0])).map(d => [route, '', '', '', '', ['~.node.' + d[0], '', d[1], d[2]]]);
    // thanh phan chua hien: chi giai thich ngan gon, gom vao 1 buoc
    const BRIEF = { tool: ['Wazuh', 'when Wazuh is online', 'khi Wazuh online'], vm: ['Ubuntu', 'when the VM is online', 'khi VM online'],
      you: ['User', 'during a tunnel or alert', 'khi có tunnel hoặc cảnh báo'], fw: ['Firewall / Router', 'when the router VM is online, or during a tunnel or alert', 'khi VM router online, hoặc có tunnel, cảnh báo'],
      tgt: ['Target', 'while a tunnel is open', 'khi tunnel đang mở'], atk: ['Attacker', 'just after a new alert', 'ngay sau cảnh báo mới'] };
    const gone = DIAG.filter(d => !shown('.node.' + d[0])).map(d => BRIEF[d[0]]);
    const pill = document.querySelector('main .path.hb .path-pill');
    if (pill && pill.offsetParent && gone.length) {
      const list = i => gone.map(g => '• ' + g[0] + ': ' + g[i]).join('\n');
      diag.push([route, '', '', '', '', ['~.path-pill', '', 'Not showing now. Each appears:\n' + list(1), 'Chưa hiện. Từng phần sẽ hiện:\n' + list(2)]]);
    }
    steps.splice(1, 0, ...diag);
    const hole = h('button', { class: 'tour-hole' }), hand = h('div', { class: 'tour-hand' }), title = h('b'), text = h('p'), tip = h('p', { class: 'tour-tip' }), dots = h('div', { class: 'tour-dots' });
    const btn = (label, name, fn) => h('button', { class: 'btn sm', title: name, 'aria-label': name, onclick: fn }, label);
    const prev = btn('← ' + T('Quay lại bước trước', 'Go back to the previous step'), T('Quay lại bước trước', 'Go back to the previous step'), () => go(i - 1));
    const hint = h('p', { class: 'tour-hint' }, T('👉 Bấm bất kỳ đâu trên màn hình để tiếp tục', '👉 Click anywhere to continue'));
    const card = h('div', { class: 'tour-card', role: 'dialog' }, title, text, tip, hint, dots, h('div', { class: 'tour-row' }, prev, btn(T('Bỏ qua', 'Skip'), T('Bỏ qua', 'Skip'), () => end())));
    const root = h('div', { class: 'tour' }, hole, hand, card);
    root.addEventListener('click', e => { if (!card.contains(e.target)) advance(); });   // bam bat ky dau = da hieu
=======
    const hole = h('button', { class: 'tour-hole', onclick: () => advance() }), hand = h('div', { class: 'tour-hand' }), title = h('b'), text = h('p'), tip = h('p', { class: 'tour-tip' }), dots = h('div', { class: 'tour-dots' });
    const btn = (label, name, fn) => h('button', { class: 'btn sm', title: name, 'aria-label': name, onclick: fn }, label);
    const prev = btn('← ' + T('Quay lại bước trước', 'Go back to the previous step'), T('Quay lại bước trước', 'Go back to the previous step'), () => go(i - 1));
    const hint = h('p', { class: 'tour-hint' }, T('👉 Bấm vào chỗ được tô sáng để tiếp tục', '👉 Click the highlighted spot to continue'));
    const card = h('div', { class: 'tour-card', role: 'dialog' }, title, text, tip, hint, dots, h('div', { class: 'tour-row' }, prev, btn(T('Bỏ qua', 'Skip'), T('Bỏ qua', 'Skip'), () => end())));
    const root = h('div', { class: 'tour' }, hole, hand, card);
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
    document.body.appendChild(root);
    let i = 0;
    const menu = want => { if (document.getElementById('appbody').classList.contains('nav-open') !== want) document.getElementById('navbtn').click(); };
    // bam vao cho duoc chi: mo trang do roi sang buoc tiep
    function advance() { go(i + 1); }   // nut that khong bi bam, chi sang buoc tiep
    const onKey = e => { if (e.key === 'ArrowLeft') go(i - 1); else if (e.key === 'Escape') end(); };
    function end() { open = false; set('tour', '1'); root.remove(); document.removeEventListener('keydown', onKey); menu(false); }
    function go(n) {
      if (n >= steps.length) return end();
      i = Math.max(0, n);
      const [r, vi, en, tvi, ten, p] = steps[i], inMenu = !only && !p && r !== 'menu', mine = i;
      menu(inMenu);
      if (p && location.hash !== '#/' + r) location.hash = '#/' + r;
<<<<<<< HEAD
      title.textContent = p && p[0].startsWith('~') ? T('Sơ đồ kết nối', 'Connection diagram') : r === 'menu' ? 'Menu' : document.querySelector(selOf(r)).textContent.trim().replace(/\s*\d+\+?$/, '');
=======
      title.textContent = r === 'menu' ? 'Menu' : document.querySelector(selOf(r)).textContent.trim();
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
      text.textContent = p ? T(p[3], p[2]) : T(vi, en);
      tip.textContent = p ? '' : '💡 ' + T(tvi, ten);
      dots.replaceChildren(...steps.map((_, k) => h('i', { class: k === i ? 'on' : '' })));
      prev.disabled = !i;
      let tries = 0;
      const place = () => {
        if (!open || i !== mine) return;
        let el = find(r, only && !p ? ['!'] : p);
        if (!el && ++tries < 10) return setTimeout(place, 200);
        if (!el) {   // chua co du lieu: van giai thich, chi vao tieu de trang
          el = heading() || document.getElementById('navbtn');
          tip.textContent = UI.T('ℹ️ Mục này chưa hiện vì chưa có dữ liệu.', 'ℹ️ This item is not shown yet because there is no data.');
        }
        el.scrollIntoView({ block: inMenu ? 'nearest' : 'center' });
        const b = el.getBoundingClientRect();
        if (only && !p) tip.textContent = '💡 ' + UI.T(tvi, ten);
        Object.assign(hole.style, { left: b.left - 4 + 'px', top: b.top - 4 + 'px', width: b.width + 8 + 'px', height: b.height + 8 + 'px' });
        hole.setAttribute('aria-label', title.textContent); hole.focus({ preventScroll: true });
        const above = !inMenu && b.bottom + 50 + card.offsetHeight > innerHeight;
        hand.textContent = inMenu ? '👈' : above ? '👇' : '👆';
        const hx = inMenu ? b.right + 10 : b.left + Math.min(20, b.width / 2), hy = inMenu ? b.top : above ? b.top - 42 : b.bottom + 8;
        Object.assign(hand.style, { left: hx + 'px', top: hy + 'px' });
        card.style.left = Math.max(8, Math.min(inMenu ? hx + 48 : b.left, innerWidth - card.offsetWidth - 8)) + 'px';
        card.style.top = Math.max(8, Math.min(inMenu ? b.top - 20 : above ? hy - card.offsetHeight - 4 : hy + 40, innerHeight - card.offsetHeight - 8)) + 'px';
      };
      setTimeout(place, 350);
    }
    document.addEventListener('keydown', onKey);
    go(0);
  }
  // Hoi / chon IP may cuc bo (chi de hien thi o node "User")
  async function askIp(withTick) {
    const { h, T, modal, toast } = UI;
    let ips = [];
    try { ips = (await API.get('/myip')).ips; } catch (e) { toast(e.message, 'bad'); }
    const sel = h('select', { class: 'inp' }, ips.map(x => h('option', { value: x.ip }, x.ip + (x.name ? ' — ' + x.name : ''))));
    const tick = h('input', { type: 'checkbox' });
    const body = h('div', {}, h('p', {}, ips.length ? T('Dùng IP máy cục bộ của bạn làm "User" trên sơ đồ?', 'Use your local host IP as "User" in the diagram?') : T('Không tìm thấy IP mạng cục bộ.', 'No local network IP found.')),
      ips.length ? sel : null, withTick ? h('label', { class: 'tour-tick' }, tick, ' ', T('Đừng hỏi lại', "Don't ask me again")) : null);
    const done = use => (e, close) => { if (use !== null) set('ip', use ? sel.value : ''); if (tick.checked) set('noask', '1'); close(); };
    modal({ title: T('IP máy cục bộ', 'Local host IP'), body, actions: [{ label: T('Không dùng', "Don't use"), close: false, onClick: done(false) }].concat(ips.length ? [{ label: T('Dùng IP này', 'Use this IP'), primary: true, close: false, onClick: done(true) }] : []) });
    return body;
  }
  async function afterLogin() {
    const tour = () => { if (!get('tour')) start(); };
    if (get('noask')) return tour();
    const body = await askIp(true);
    const wait = setInterval(() => { if (!body.isConnected) { clearInterval(wait); tour(); } }, 300);
  }
<<<<<<< HEAD
  // bam vao icon "User" o bat ky so do nao de chon IP may cuc bo
  async function pickIp() {
    const body = await askIp(false);
    const w = setInterval(() => { if (!body.isConnected) { clearInterval(w); window.dispatchEvent(new HashChangeEvent('hashchange')); } }, 300);
  }
  document.addEventListener('click', e => { if (!open && e.target.closest('.node.you, .batt-end.you')) pickIp(); });
  const page = () => start(location.hash.slice(2) || 'dashboard');
  window.Tour = { start, page, afterLogin, ip: () => get('ip') };
=======
  function settingsCard() {
    const { h, T } = UI;
    const now = h('b', { class: 'mono' }, get('ip') || T('Chưa dùng', 'Not used'));
    const watch = body => { const w = setInterval(() => { if (!body.isConnected) { clearInterval(w); now.textContent = get('ip') || T('Chưa dùng', 'Not used'); } }, 300); };
    return h('div', { class: 'card', style: { marginTop: '14px' } }, h('h3', {}, T('IP máy cục bộ', 'Local host IP')),
      h('p', {}, T('Đang dùng: ', 'In use: '), now),
      h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: async () => watch(await askIp(false)) }, T('Dùng IP máy cục bộ', 'Use local host IP'))));
  }
  const page = () => start(location.hash.slice(2) || 'dashboard');
  window.Tour = { start, page, afterLogin, settingsCard, ip: () => get('ip') };
>>>>>>> 7c41d2bac72c8ccd95144d9f06248a405816b90d
})();
