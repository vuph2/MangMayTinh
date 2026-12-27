'use strict';
/**
 * i18n.js — Dich thong bao cua Backend sang tieng Anh khi giao dien dang o che do English.
 *
 * Van de cu: Backend viet thong bao loi bang tieng Viet khong dau ('Khong tim thay VM', ...),
 * Frontend chi dich duoc chu cua chinh no (ham T), nen o che do English van thay tieng Viet.
 *
 * Cach hoat dong:
 *  - Frontend gui header  X-Lang: en  (SSE thi gui ?lang=en).
 *  - sendJson() / events.emit() goi localize(data, lang) -> duyet moi chuoi trong du lieu tra ve
 *    va thay bang ban tieng Anh neu co trong tu dien ben duoi. Chuoi khong co trong tu dien
 *    (vd tin nhan cua Suricata, ten VM) duoc GIU NGUYEN.
 *  - Muon them thong bao moi: them 1 dong vao EXACT (chuoi tinh) hoac REGEX (chuoi co so/ten chen vao).
 */
const EXACT = {
  // ---- server / http / auth ----
  'Ve SSE khong hop le': 'Invalid SSE ticket',
  'Ve terminal khong hop le': 'Invalid terminal ticket',
  'Chua dang nhap': 'Not logged in',
  'Thieu/sai X-Ingest-Key': 'Missing or wrong X-Ingest-Key',
  'Chi admin': 'Admins only',
  'Chua dang nhap hoac phien het han': 'Not logged in or the session has expired',
  'Khong du quyen (can quyen admin)': 'Permission denied (admin required)',
  'Loi may chu': 'Server error',
  'JSON khong hop le': 'Invalid JSON',
  // ---- routes ----
  'Admin da tat chuc nang dang ky': 'Registration has been disabled by the admin',
  'Mat khau hien tai khong dung': 'Current password is incorrect',
  'Khong tim thay user': 'User not found',
  'Khong the tu xoa chinh minh': 'You cannot delete yourself',
  'Khong tim thay VM': 'VM not found',
  'Cong da gan cho tunnel khac': 'Port is already assigned to another tunnel',
  'Cong dang bi tien trinh khac su dung': 'Port is in use by another process',
  'Khong tim thay canh bao': 'Alert not found',
  'Trang thai khong hop le': 'Invalid status',
  'tai khoan bi khoa': 'account locked',
  'VM bi xoa': 'VM deleted',
  'yeu cau dat lai mat khau': 'password reset requested',
  'admin-policy-change (cong khong con duoc phep)': 'admin-policy-change (port no longer allowed)',
  'vm-down (may trung gian mat ket noi)': 'vm-down (gateway VM lost connection)',
  'expired (het thoi gian cho phep)': 'expired (allowed time ran out)',
  'idle (khong hoat dong)': 'idle (no activity)',
  '(da xoa)': '(deleted)',
  // ---- users ----
  'Mat khau toi thieu 8 ky tu': 'Password must be at least 8 characters',
  'Mat khau can co ca chu va so': 'Password must contain both letters and digits',
  'Username da ton tai': 'Username already exists',
  'Role khong hop le': 'Invalid role',
  'Khong the khoa admin cuoi cung': 'Cannot lock the last admin',
  'Khong the xoa admin cuoi cung': 'Cannot delete the last admin',
  'Sai ten dang nhap hoac mat khau': 'Wrong username or password',
  'Tai khoan dang cho admin duyet': 'Account is waiting for admin approval',
  'Tai khoan da bi vo hieu hoa': 'Account has been disabled',
  // ---- vms / ssh ----
  'Dia chi IP/host khong hop le': 'Invalid IP/host',
  'Thieu ten VM': 'VM name is missing',
  'Can name va ip': 'name and ip are required',
  'VM (ip:port) da ton tai': 'A VM with this ip:port already exists',
  'VM chua cau hinh tai khoan SSH': 'VM has no SSH account configured',
  'Host key cua VM da thay doi (nghi ngo MITM). Admin can "Reset host key" neu VM duoc cai lai.': 'The VM host key has changed (possible MITM). An admin must use "Reset host key" if the VM was reinstalled.',
  // ---- ports ----
  'Cong khong hop le (1-65535)': 'Invalid port (1-65535)',
  'Cong < 1024 bi cam': 'Ports below 1024 are not allowed',
  'Het cong local duoc cap. Hay giai phong cong hoac xin admin cap them.': 'No assigned local ports left. Free a port or ask an admin for more.',
  // ---- backup ----
  'Mat khau bao ve khong dung (khong giai ma duoc secret.key)': 'Wrong protection password (secret.key could not be decrypted)',
  'File sao luu hong hoac khong dung dinh dang': 'Backup file is corrupted or has the wrong format',
  'Khong phai file sao luu Sentinel IDS': 'Not a Sentinel IDS backup file',
  'Ten file khong hop le': 'Invalid file name',
  'Khong tim thay ban sao luu': 'Backup not found',
  // ---- blocklist / whitelist ----
  'Chua cau hinh Wazuh (Cai dat he thong)': 'Wazuh is not configured (System settings)',
  'Khong agent nao nhan lenh': 'No agent accepted the command',
  'IP khong hop le': 'Invalid IP',
  'Khong the chan IP cua chinh he thong/may trung gian (se tu cat ket noi).': 'Cannot block the IP of the system itself or the gateway VM (it would cut its own connection).',
  'Chan thu cong tu Sentinel IDS': 'Blocked manually from Sentinel IDS',
  'IP khong co trong danh sach chan': 'IP is not in the blocklist',
  'IP/CIDR khong hop le': 'Invalid IP/CIDR',
  'IP nay da co trong danh sach trang': 'This IP is already in the whitelist',
  'Khong tim thay IP trong danh sach trang': 'IP not found in the whitelist',
  'SID nay da co trong danh sach trang': 'This SID is already in the whitelist',
  'Khong tim thay SID trong danh sach trang': 'SID not found in the whitelist',
  // ---- compare (Snort vs Suricata) ----
  'Khong doc duoc canh bao nao tu ca hai ben (kiem tra dinh dang fast.log / eve.json)': 'Could not read any alert from either side (check the fast.log / eve.json format)',
  'Duong dan log khong hop le': 'Invalid log path',
  'Kiến trúc xử lý': 'Processing architecture',
  'Đa luồng (multi-threaded) — tận dụng nhiều CPU': 'Multi-threaded — uses many CPU cores',
  'Snort 2: đơn luồng; Snort 3: đa luồng': 'Snort 2: single-threaded; Snort 3: multi-threaded',
  'Định dạng log giàu thông tin': 'Rich log format',
  'Có eve.json (JSON: flow, HTTP, TLS, DNS, file…)': 'Has eve.json (JSON: flow, HTTP, TLS, DNS, file…)',
  'Chủ yếu unified2/fast.log; cần thêm công cụ để ra JSON': 'Mostly unified2/fast.log; needs extra tools for JSON',
  'Tương thích luật': 'Rule compatibility',
  'Chạy được luật Snort + từ khoá riêng': 'Runs Snort rules + its own keywords',
  'Luật Snort (gốc)': 'Snort rules (native)',
  'Trích xuất file / bắt giao thức': 'File extraction / protocol detection',
  'Có sẵn (file extraction, app-layer)': 'Built in (file extraction, app-layer)',
  'Hạn chế hơn (Snort 2)': 'More limited (Snort 2)',
  'Ánh xạ MITRE ATT&CK': 'MITRE ATT&CK mapping',
  'Qua metadata luật / tích hợp Wazuh': 'Via rule metadata / Wazuh integration',
  'Qua công cụ ngoài': 'Via external tools',
  'Hiệu năng mạng tốc độ cao': 'High-speed network performance',
  'Tốt nhờ đa luồng + AF_PACKET': 'Good thanks to multi-threading + AF_PACKET',
  'Snort 3 cải thiện nhiều so với Snort 2': 'Snort 3 improves a lot over Snort 2',
  'Cộng đồng & bộ luật': 'Community & rule sets',
  'ET Open/Pro, tích hợp tốt với SIEM': 'ET Open/Pro, integrates well with SIEMs',
  'Talos/Community rules, lâu đời': 'Talos/Community rules, long-established',
  // ---- email / telegram / notify ----
  'May chu SMTP dong ket noi som': 'SMTP server closed the connection early',
  'Het thoi gian cho SMTP': 'SMTP timed out',
  'Chua cau hinh may chu SMTP (host)': 'SMTP server (host) is not configured',
  'Chua cau hinh nguoi nhan (to)': 'Recipient (to) is not configured',
  'Dia chi nguoi gui (From) khong hop le': 'Invalid sender (From) address',
  'May chu SMTP khong ho tro STARTTLS — da tu choi gui mat khau qua ket noi khong ma hoa (tat "Bat buoc TLS" neu la SMTP lab)': 'The SMTP server does not support STARTTLS — refused to send the password over an unencrypted connection (turn off "Require TLS" for a lab SMTP server)',
  'Tu choi AUTH khi chua ma hoa': 'Refused AUTH on an unencrypted connection',
  'Chua cau hinh Bot Token': 'Bot Token is not configured',
  'Chua cau hinh Chat ID': 'Chat ID is not configured',
  'Webhook khong hop le': 'Invalid webhook',
  'Webhook phai la https://': 'Webhook must be https://',
  'Tin thu nghiem tu Sentinel IDS': 'Test message from Sentinel IDS',
  // ---- connection test ----
  'Dia chi IP khong hop le (vd 192.168.56.102 hoac ::1)': 'Invalid IP address (e.g. 192.168.56.102 or ::1)',
  'Ten mien khong hop le (vd example.com)': 'Invalid domain name (e.g. example.com)',
  'Loai dich phai la ip hoac domain': 'Target type must be ip or domain',
  'Cong phai trong 1-65535': 'Port must be between 1 and 65535',
  'Tai khoan cua ban chi duoc kiem tra cac VM trong he thong': 'Your account can only test VMs in the system',
  'Toi da 50 dich': 'Maximum 50 targets',
  'Dich nay da co trong danh sach': 'This target is already in the list',
  'Khong tim thay dich': 'Target not found',
  'La dia chi IP, khong can phan giai': 'It is an IP address, no resolving needed',
  'Khong tim thay ten mien (NXDOMAIN)': 'Domain name not found (NXDOMAIN)',
  'May chu khong co lenh ping': 'The server has no ping command',
  'Khong nhan duoc phan hoi ICMP (co the bi tuong lua chan)': 'No ICMP reply received (it may be blocked by a firewall)',
  'Het thoi gian (cong bi loc hoac may tat)': 'Timed out (port filtered or host is down)',
  'Cong dong (ket noi bi tu choi)': 'Port closed (connection refused)',
  'Het thoi gian cho phan hoi HTTP': 'Timed out waiting for the HTTP response',
  'Host khong hop le': 'Invalid host',
  'Buoc kiem tra khong hop le': 'Invalid test step',
  // ---- pcap ----
  'File qua nho / khong phai PCAP': 'File too small / not a PCAP',
  'Khong nhan dang duoc dinh dang (can .pcap hoac .pcapng)': 'Unrecognized format (.pcap or .pcapng required)',
  'Khong doc duoc goi tin nao (dinh dang la khong ho tro hoac file rong)': 'No packets could be read (unsupported format or empty file)',
  // ---- rules ----
  'Luat rong': 'Rule is empty',
  'Luat phai nam tren 1 dong': 'A rule must be on a single line',
  'Sai cu phap co ban: <action> <proto> <src> <sport> -> <dst> <dport> (options)': 'Basic syntax error: <action> <proto> <src> <sport> -> <dst> <dport> (options)',
  'Thieu sid:<so>;': 'Missing sid:<number>;',
  'Thieu msg:"...";': 'Missing msg:"...";',
  'Dau ngoac khong can bang': 'Unbalanced parentheses',
  'Khong tim thay luat': 'Rule not found',
  'VM khong phai sensor (Suricata)': 'VM is not a sensor (Suricata)',
  // ---- scenarios ----
  'Quét cổng SYN vào máy victim (100 cổng phổ biến)': 'SYN port scan against the victim (100 common ports)',
  'Quét nhận dạng hệ điều hành': 'Operating-system detection scan',
  'Thử mật khẩu SSH vào victim (giới hạn an toàn trong lab)': 'SSH password guessing against the victim (safe limits for the lab)',
  'Thử nghiệm SQL injection vào DVWA': 'SQL injection test against DVWA',
  'Gửi gói tin SYN trong 5 giây vào victim:80 (giới hạn thời gian)': 'Send SYN packets for 5 seconds to victim:80 (time-limited)',
  'Đọc file nhạy cảm (curl /etc/passwd)': 'Read a sensitive file (curl /etc/passwd)',
  'Thử đọc /etc/passwd qua lỗ hổng Path Traversal / LFI': 'Try to read /etc/passwd through a Path Traversal / LFI flaw',
  'Khong tim thay ket qua chay': 'Run result not found',
  'VM nay khong co vai tro "attacker". Chi chay kich ban tren may tan cong.': 'This VM does not have the "attacker" role. Scenarios only run on the attacker machine.',
  'VM chua cau hinh SSH': 'VM has no SSH configuration',
  'VM nay dang chay kich ban khac, vui long cho.': 'This VM is already running another scenario, please wait.',
  'IP/host muc tieu khong hop le': 'Invalid target IP/host',
  // ---- terminals ----
  'VM gateway khong hop le': 'Invalid gateway VM',
  'Dich khong hop le': 'Invalid target',
  'Tai khoan cua ban chi duoc SSH toi cac VM trong he thong': 'Your account can only SSH to VMs in the system',
  'Nhap tai khoan va mat khau cua may dich': 'Enter the username and password of the target machine',
  'Toi da 5 terminal cung luc': 'Maximum 5 terminals at the same time',
  'Phien SSH da dong': 'SSH session closed',
  'Mat ket noi toi VM trung gian': 'Lost connection to the gateway VM',
  'Khong tim thay terminal': 'Terminal not found',
  'Het thoi gian cho (30 phut)': 'Timed out (30 minutes)',
  'Server dang tat': 'Server is shutting down',
  'Da dong boi nguoi dung': 'Closed by the user',
  // ---- tools (gateway catalog) ----
  'SIEM/XDR mã nguồn mở – giao diện Wazuh (miễn phí)': 'Open-source SIEM/XDR – Wazuh interface (free)',
  'REST API của Wazuh Manager': 'Wazuh Manager REST API',
  'Truy vấn dữ liệu cảnh báo (OpenSearch)': 'Query alert data (OpenSearch)',
  'Trực quan hoá log, thay thế Kibana (miễn phí)': 'Log visualization, a Kibana replacement (free)',
  'Nền tảng IDS/NSM miễn phí (Suricata + Zeek)': 'Free IDS/NSM platform (Suricata + Zeek)',
  'Quản lý log tập trung (bản miễn phí)': 'Centralized log management (free edition)',
  'Xem cảnh báo Suricata eve.json': 'View Suricata eve.json alerts',
  'Dashboard giám sát (miễn phí)': 'Monitoring dashboards (free)',
  'Giám sát hạ tầng mạng (miễn phí)': 'Network infrastructure monitoring (free)',
  'Giám sát CPU/RAM/mạng thời gian thực': 'Real-time CPU/RAM/network monitoring',
  'Quản trị Linux qua web': 'Linux administration over the web',
  'Ứng dụng web cố ý có lỗi – chỉ dùng trong lab': 'Intentionally vulnerable web app – lab use only',
  'Đăng nhập SSH từ trình duyệt, đi qua VM trung gian': 'SSH login from the browser, through the gateway VM',
  'Cổng TCP tuỳ chọn': 'Custom TCP port',
  'Mở tunnel TCP tới host:port bất kỳ (RDP, DB…)': 'Open a TCP tunnel to any host:port (RDP, DB…)',
  'Mở website/đường link bất kỳ qua VM (đích chỉ thấy IP của VM)': 'Open any website/link through the VM (the destination only sees the VM IP)',
  'kind khong hop le': 'Invalid kind',
  'Thieu ten tool': 'Tool name is missing',
  'Khong tim thay tool': 'Tool not found',
  'Tool co san chi co the an (disable), khong xoa': 'Built-in tools can only be disabled, not deleted',
  // ---- tunnels ----
  'URL khong hop le': 'Invalid URL',
  'Chi ho tro http/https': 'Only http/https is supported',
  'Host dich khong hop le': 'Invalid target host',
  'Cong dich khong hop le': 'Invalid target port',
  'Tai khoan cua ban chi duoc mo dich la cac VM trong he thong': 'Your account can only open targets that are VMs in the system',
  'Tai khoan cua ban khong duoc mo website/link tuy y': 'Your account is not allowed to open arbitrary websites/links',
  'Khong tim thay tunnel': 'Tunnel not found',
  'Cong cu khong ton tai': 'Tool does not exist',
  'VM khong phai may trung gian (gateway) hop le': 'VM is not a valid gateway machine',
  'VM khong kha dung': 'VM is not available',
  'Host/cong khong hop le': 'Invalid host/port',
  'Khong duoc phep kiem tra host nay': 'You are not allowed to probe this host',
  // ---- wazuh ----
  'Chua cau hinh dia chi Wazuh (Cai dat he thong)': 'Wazuh address is not configured (System settings)'
};

// Chuoi bat dau bang PREFIX + noi dung dong (vd thong bao loi goc cua thu vien). Phan con lai cung duoc dich de quy.
const PREFIX = [
  ['telegram loi: ', 'telegram error: '], ['email loi: ', 'email error: '], ['discord loi: ', 'discord error: '], ['slack loi: ', 'slack error: '],
  ['Telegram loi: ', 'Telegram error: '], ['Email loi: ', 'Email error: '], ['Webhook loi: ', 'Webhook error: '],
  ['Dia chi nguoi nhan khong hop le: ', 'Invalid recipient address: '],
  ['Chua cau hinh webhook ', 'Webhook is not configured '],
  ['Kenh khong ho tro: ', 'Unsupported channel: '],
  ['Chua co dich cho kenh ', 'No target for channel '],
  ['Kich ban khong ton tai: ', 'Scenario does not exist: '],
  ['Khong thay file log: ', 'Log file not found: '],
  ['Khong ket noi duoc VM trung gian: ', 'Could not connect to the gateway VM: '],
  ['Dang nhap may dich that bai: ', 'Login to the target machine failed: '],
  ['Khong ket noi duoc VM: ', 'Could not connect to the VM: '],
  ['Khong mo duoc cong: ', 'Could not open the port: '],
  ['Khong co API: ', 'No such API: '],
  ['[Loi: ', '[Error: ']
];

// Chuoi co so / ten chen vao giua. Moi dong: [regex, thay the]. Ap dung lan luot tren chuoi.
const REGEX = [
  [/^Backend chi phuc vu \/api\. Hay mo Frontend \(mac dinh (.*)\)$/, 'The backend only serves /api. Open the Frontend (default $1)'],
  [/^Payload qua lon \(toi da (.*)\)$/, 'Payload too large (max $1)'],
  [/^Qua nhieu yeu cau\. Thu lai sau (\d+)s$/, 'Too many requests. Try again in $1s'],
  [/^Cong (\d+) duoc he thong su dung$/, 'Port $1 is used by the system'],
  [/^Cong (\d+) khong nam trong cong duoc cap hoac dai cong private cua ban$/, 'Port $1 is not in your assigned ports or private port range'],
  [/^Cong (\d+) da gan cho tunnel khac$/, 'Port $1 is already assigned to another tunnel'],
  [/^Cong (\d+) dang bi su dung tren may chu$/, 'Port $1 is in use on the server'],
  [/^Cong local (\d+) dang bi tien trinh khac su dung$/, 'Local port $1 is in use by another process'],
  [/^Da dat gioi han (\d+) tunnel\. Hay xoa bot truoc khi tao moi\.$/, 'Tunnel limit of $1 reached. Delete some before creating new ones.'],
  [/^Tunnel "(.*)" \(cong (\d+)\) da bi NGAT tai VM\. Ly do: (.*)\. IP cua ban khong bi lo toi dich\.$/, (m, a, b, c) => `Tunnel "${a}" (port ${b}) was CUT at the VM. Reason: ${translate(c)}. Your IP was not exposed to the destination.`],
  [/^Tai khoan bi khoa tam thoi, thu lai sau (\d+) phut$/, 'Account temporarily locked, try again in $1 min'],
  [/^SID (\d+) da ton tai$/, 'SID $1 already exists'],
  [/^(\d+) tunnel bi ngat do canh bao (.*)$/, '$1 tunnel(s) cut because of alert $2'],
  [/^Auto-block: (\d+) canh bao\/(\d+)s \((.*)\)$/, 'Auto-block: $1 alerts/$2s ($3)'],
  [/^VM khong toi duoc (.*): ([\s\S]*)$/, 'VM cannot reach $1: $2'],
  [/^Wazuh API tu choi dang nhap \(HTTP (\d+)\)$/, 'Wazuh API rejected the login (HTTP $1)'],
  [/^Wazuh API loi HTTP (.*)$/, 'Wazuh API error HTTP $1'],
  [/^Wazuh Indexer loi HTTP (.*)$/, 'Wazuh Indexer error HTTP $1'],
  [/^(\S+) mo toi (\d+) cong khac nhau \(nghi quet cong — Nmap\)$/, '$1 contacted $2 different ports (suspected port scan — Nmap)'],
  [/^(\S+) gui (\d+) goi SYN nhung rat it SYN-ACK dap lai \(nghi SYN flood\)$/, '$1 sent $2 SYN packets with very few SYN-ACK replies (suspected SYN flood)'],
  [/^(\S+) gui (\d+) goi ICMP \(nghi ping flood\)$/, '$1 sent $2 ICMP packets (suspected ping flood)'],
  [/^(\d+) IP nguon, ty le SYN cao — co the tan cong phan tan \(DDoS\)$/, '$1 source IPs with a high SYN ratio — possible distributed attack (DDoS)'],
  [/^Neu ban doc duoc tin nay, kenh (.*) da hoat dong\.$/, 'If you can read this, the $1 channel works.'],
  [/^🆕 Tai khoan moi cho duyet: (.*)$/, '🆕 New account waiting for approval: $1'],
  [/^🔑 (.*) yeu cau dat lai mat khau$/, '🔑 $1 requested a password reset'],
  [/^📋 Tom tat (\d+) canh bao$/, '📋 Summary of $1 alerts'],
  [/^✅ Da xu ly: (.*) tu (.*)$/, '✅ Resolved: $1 from $2'],
  [/^Danh dau da giai quyet boi (.*)\. Tong (\d+) canh bao\.$/, 'Marked as resolved by $1. Total: $2 alerts.'],
  [/^Khong con canh bao moi trong (\d+) phut\.\nTong (\d+) canh bao, tu (.*) den (.*)$/, 'No new alerts in the last $1 min.\nTotal: $2 alerts, from $3 to $4'],
  [/^(\d+) canh bao da duoc GOP \(ly do: (.*)\) tu (.*?):\n/, '$1 alerts were MERGED (reason: $2) since $3:\n'],
  [/\n\((\d+) canh bao tu (.*)\)$/, '\n($1 alerts since $2)'],
  [/: thieu URL webhook$/, ': missing webhook URL'],
  [/: webhook phai la https:\/\/$/, ': webhook must be https://']
];

const cache = new Map();      // chuoi goc -> chuoi tieng Anh (nho ket qua de nhanh khi tra 1000 canh bao)

function translate(s) {
  if (typeof s !== 'string' || s.length < 3) return s;
  const hit = cache.get(s);
  if (hit !== undefined) return hit;
  let out = EXACT[s];
  if (out === undefined) {
    out = s;
    for (const [vn, en] of PREFIX) if (s.startsWith(vn)) { out = en + translate(s.slice(vn.length)); break; }
    if (out === s) for (const [re, rep] of REGEX) if (re.test(s)) { out = s.replace(re, rep); break; }
  }
  if (cache.size > 5000) cache.clear();
  cache.set(s, out);
  return out;
}

// Duyet de quy: chuoi -> dich; mang/object -> tao ban sao da dich (khong sua du lieu goc dang luu trong bo nho)
function localize(data, lang) {
  if (lang !== 'en') return data;
  return walk(data, 0);
}
function walk(v, depth) {
  if (typeof v === 'string') return translate(v);
  if (!v || typeof v !== 'object' || depth > 12) return v;
  if (Array.isArray(v)) return v.map(x => walk(x, depth + 1));
  const o = {};
  for (const k of Object.keys(v)) o[k] = walk(v[k], depth + 1);
  return o;
}

// Ngon ngu cua request: header X-Lang (fetch) hoac ?lang= (EventSource khong gui duoc header)
function langOf(req, query) {
  const h = req && req.headers && req.headers['x-lang'];
  const q = query && query.lang;
  return String(h || q || '').toLowerCase().startsWith('en') ? 'en' : 'vi';
}

module.exports = { translate, localize, langOf, EXACT, PREFIX, REGEX };
