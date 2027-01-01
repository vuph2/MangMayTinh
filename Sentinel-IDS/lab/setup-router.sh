#!/bin/bash
# Bien 1 VM Ubuntu (2 card mang) thanh Router/Firewall + Suricata IPS. Chay: sudo bash setup-router.sh
#   card 1 (mang duoc bao ve) : 192.168.56.254   card 2 (mang tan cong) : 192.168.57.254
set -e
NET=${NET:-192.168.56.0/24}
ATT=${ATT:-192.168.57.0/24}
apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y suricata iptables-persistent openssh-server

echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-router.conf
sysctl -q -p /etc/sysctl.d/99-router.conf

mkdir -p /etc/suricata/rules
touch /etc/suricata/rules/local.rules          # luat them tu trong app
cat > /etc/suricata/rules/router.rules <<RULES
drop tcp $ATT any -> any any (msg:"ROUTER port scan"; flags:S; detection_filter:track by_src, count 20, seconds 10; sid:9000001; rev:1;)
drop tcp $ATT any -> any 22 (msg:"ROUTER SSH brute force"; flags:S; detection_filter:track by_src, count 5, seconds 60; sid:9000002; rev:1;)
drop icmp $ATT any -> any any (msg:"ROUTER ICMP flood"; itype:8; detection_filter:track by_src, count 20, seconds 5; sid:9000003; rev:1;)
drop http $ATT any -> any any (msg:"ROUTER SQL injection"; flow:to_server; http.uri; content:"union"; nocase; content:"select"; nocase; sid:9000004; rev:1;)
drop http $ATT any -> any any (msg:"ROUTER XSS"; flow:to_server; http.uri; content:"<script"; nocase; sid:9000005; rev:1;)
drop http $ATT any -> any any (msg:"ROUTER file read"; flow:to_server; http.uri; content:"etc/passwd"; nocase; sid:9000006; rev:1;)
RULES
for f in router.rules local.rules; do
  grep -q "/etc/suricata/rules/$f" /etc/suricata/suricata.yaml || sed -i "/^rule-files:/a\\  - /etc/suricata/rules/$f" /etc/suricata/suricata.yaml
done

mkdir -p /etc/systemd/system/suricata.service.d
cat > /etc/systemd/system/suricata.service.d/ips.conf <<'UNIT'
[Service]
Type=simple
ExecStart=
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml -q 0
UNIT

# Chi loc luu luong lien quan mang tan cong; Suricata tat thi luu luong do bi chan
q() { iptables -C "$@" -j NFQUEUE --queue-num 0 2>/dev/null || iptables -A "$@" -j NFQUEUE --queue-num 0; }
q FORWARD -s $ATT
q FORWARD -d $ATT
q INPUT -s $ATT
netfilter-persistent save

suricata -T -c /etc/suricata/suricata.yaml
systemctl daemon-reload && systemctl enable suricata && systemctl restart suricata
echo "Xong. Log: /var/log/suricata/fast.log"
