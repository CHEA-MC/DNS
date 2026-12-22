#!/usr/bin/env bash
# Install / update the MKGNPC web panel on port 8073 (default login admin / admin)
set -euo pipefail

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "Please run as root (sudo)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PANEL_SRC="$SCRIPT_DIR/fastdns-panel.py"
[ -f "$PANEL_SRC" ] || PANEL_SRC="/tmp/fastdns-panel.py"
[ -f "$PANEL_SRC" ] || { echo "fastdns-panel.py not found next to installer or in /tmp" >&2; exit 1; }

command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 1; }
[ -x /etc/openvpn/easy-rsa-fastdns/easyrsa ] || { echo "MKGNPC Easy-RSA is not installed" >&2; exit 1; }
[ -f /etc/openvpn/server/fastdns.conf ] || { echo "OpenVPN MKGNPC config not found" >&2; exit 1; }

TS="$(date +%Y%m%d-%H%M%S)"
mkdir -p /opt/fastdns-panel /etc/fastdns-panel /etc/openvpn/fastdns-ccd /root/app-backups
chmod 700 /etc/fastdns-panel /etc/openvpn/fastdns-ccd
install -m 0755 "$PANEL_SRC" /opt/fastdns-panel/panel.py
cat > /opt/fastdns-panel/connect-check.sh <<'EOF'
#!/bin/sh
exec /usr/bin/python3 /opt/fastdns-panel/panel.py --connect-check "${common_name:-}"
EOF
chmod 0755 /opt/fastdns-panel/connect-check.sh
cat > /opt/fastdns-panel/auth-check.sh <<'EOF'
#!/bin/sh
exec /usr/bin/python3 /opt/fastdns-panel/panel.py --auth-check-file "$1"
EOF
chmod 0755 /opt/fastdns-panel/auth-check.sh

# Standalone VLESS (Xray) binary — independent from 3x-UI at runtime
VLESS_BIN_DIR="/opt/fastdns-panel/bin"
VLESS_BIN="$VLESS_BIN_DIR/xray"
mkdir -p "$VLESS_BIN_DIR" /etc/fastdns-panel/vless
chmod 0700 /etc/fastdns-panel/vless
if [ -x /usr/local/x-ui/bin/xray-linux-amd64 ]; then
  install -m 0755 /usr/local/x-ui/bin/xray-linux-amd64 "$VLESS_BIN"
elif [ -x /usr/local/x-ui/bin/xray ]; then
  install -m 0755 /usr/local/x-ui/bin/xray "$VLESS_BIN"
elif [ ! -x "$VLESS_BIN" ]; then
  case "$(uname -m)" in
    x86_64|amd64) XRAY_URL="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip" ;;
    aarch64|arm64) XRAY_URL="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-arm64-v8a.zip" ;;
    *) XRAY_URL="" ;;
  esac
  if [ -n "$XRAY_URL" ] && curl -fsSL --max-time 180 -o /tmp/fastdns-xray.zip "$XRAY_URL"; then
    rm -rf /tmp/fastdns-xray-extract && mkdir -p /tmp/fastdns-xray-extract
    python3 - /tmp/fastdns-xray.zip /tmp/fastdns-xray-extract <<'PY'
import sys, zipfile
zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])
PY
    if [ -f /tmp/fastdns-xray-extract/xray ]; then
      install -m 0755 /tmp/fastdns-xray-extract/xray "$VLESS_BIN"
    fi
    rm -rf /tmp/fastdns-xray.zip /tmp/fastdns-xray-extract
  fi
fi
cat > /etc/cron.d/fastdns-panel <<'EOF'
*/5 * * * * root /usr/bin/python3 /opt/fastdns-panel/panel.py --sync-xui >>/var/log/fastdns-xui-sync.log 2>&1
20 3 * * * root /usr/bin/python3 /opt/fastdns-panel/panel.py --backup >>/var/log/fastdns-backup.log 2>&1
EOF
chmod 0644 /etc/cron.d/fastdns-panel

CONF="/etc/openvpn/server/fastdns.conf"
cp -a "$CONF" "/root/app-backups/openvpn-fastdns.conf.before-panel-$TS"
python3 - "$CONF" <<'PY'
import sys
conf = sys.argv[1]
lines = open(conf, "r", encoding="utf-8").read().splitlines()
out = []
has_ccd = False
has_mgmt = False
has_status = False
has_connect = False
for line in lines:
    s = line.strip()
    if s.startswith("status "):
        out.append("status /var/log/ovpn-status-fastdns.log 1")
        has_status = True
    elif s.startswith("local "):
        out.append("local 0.0.0.0")
    elif s.startswith("client-config-dir "):
        out.append("client-config-dir /etc/openvpn/fastdns-ccd")
        has_ccd = True
    elif s.startswith("management "):
        out.append("management 127.0.0.1 7505")
        has_mgmt = True
    elif s.startswith("client-connect "):
        out.append("client-connect /opt/fastdns-panel/connect-check.sh")
        has_connect = True
    else:
        out.append(line)
if not has_ccd:
    out.append("client-config-dir /etc/openvpn/fastdns-ccd")
if not has_mgmt:
    out.append("management 127.0.0.1 7505")
if not has_connect:
    out.append("client-connect /opt/fastdns-panel/connect-check.sh")
if not has_status:
    out.append("status /var/log/ovpn-status-fastdns.log 1")
open(conf, "w", encoding="utf-8").write("\n".join(out) + "\n")
PY
chmod 644 "$CONF"

cat > /etc/openvpn/fastdns-up.sh <<'EOF'
#!/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
if [ -n "${1:-}" ]; then
  ip link set dev "$1" txqueuelen 5000 2>/dev/null || true
fi
IFACE="$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')"
if [ -n "$IFACE" ]; then
  for NET in 10.9.0.0/24 10.10.0.0/24; do
    iptables -t nat -C POSTROUTING -s "$NET" -o "$IFACE" -j MASQUERADE 2>/dev/null || \
      iptables -t nat -A POSTROUTING -s "$NET" -o "$IFACE" -j MASQUERADE || true
  done
fi
exit 0
EOF
chmod 0755 /etc/openvpn/fastdns-up.sh
bash /etc/openvpn/fastdns-up.sh || true

AUTH_CONF="/etc/openvpn/server/fastdns-auth.conf"
if [ -f "$AUTH_CONF" ]; then
  cp -a "$AUTH_CONF" "/root/app-backups/openvpn-fastdns-auth.conf.before-panel-$TS"
fi
cat > "$AUTH_CONF" <<'EOF'
local 0.0.0.0
port 1195
proto udp
dev tun
topology subnet
server 10.10.0.0 255.255.255.0
duplicate-cn
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 8.8.8.8"
tun-mtu 1300
mssfix 1320
replay-window 1024 30
fast-io
sndbuf 1048576
rcvbuf 1048576
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA512
compress lz4-v2
push "compress lz4-v2"
keepalive 10 60
explicit-exit-notify 1
dh none
ca /etc/openvpn/fastdns-pki/ca.crt
cert /etc/openvpn/fastdns-pki/server.crt
key /etc/openvpn/fastdns-pki/server.key
tls-crypt /etc/openvpn/fastdns-pki/ta.key
script-security 3
up /etc/openvpn/fastdns-up.sh
persist-key
persist-tun
status /var/log/ovpn-status-fastdns-auth.log 1
verb 3
client-config-dir /etc/openvpn/fastdns-ccd
management 127.0.0.1 7506
auth-user-pass-verify /opt/fastdns-panel/auth-check.sh via-file
client-connect /opt/fastdns-panel/connect-check.sh
EOF
chmod 644 "$AUTH_CONF"

systemctl restart openvpn-server@fastdns
sleep 1

PUBIP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
if [ -z "$PUBIP" ]; then PUBIP="$(hostname -I 2>/dev/null | awk '{print $1}')"; fi
/usr/bin/python3 /opt/fastdns-panel/panel.py --init-config --public-ip "${PUBIP:-}"

cat > /etc/systemd/system/fastdns-panel.service <<'EOF'
[Unit]
Description=MKGNPC Web Panel (port 8073)
After=network-online.target openvpn-server@fastdns.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/fastdns-panel/panel.py
WorkingDirectory=/opt/fastdns-panel
Restart=always
RestartSec=2
Nice=-5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
chmod 644 /etc/systemd/system/fastdns-panel.service
systemctl daemon-reload
systemctl enable fastdns-panel >/dev/null 2>&1 || true
systemctl restart fastdns-panel
sleep 1
systemctl enable openvpn-server@fastdns-auth >/dev/null 2>&1 || true
systemctl restart openvpn-server@fastdns-auth || true
sleep 1

if [ -x "$VLESS_BIN" ]; then
  cat > /etc/systemd/system/fastdns-vless.service <<'EOF'
[Unit]
Description=MKGNPC Xray (VLESS / VMess / Trojan / Shadowsocks)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/fastdns-panel/bin/xray run -config /etc/fastdns-panel/vless/config.json
Restart=always
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 /etc/systemd/system/fastdns-vless.service
  systemctl daemon-reload
  /usr/bin/python3 /opt/fastdns-panel/panel.py --init-vless || true
  systemctl enable fastdns-vless >/dev/null 2>&1 || true
  systemctl restart fastdns-vless || true
  sleep 1
fi

iptables -C INPUT -p tcp --dport 8073 -j ACCEPT 2>/dev/null || iptables -A INPUT -p tcp --dport 8073 -j ACCEPT 2>/dev/null || true
iptables -C INPUT -p tcp --dport 8443 -j ACCEPT 2>/dev/null || iptables -A INPUT -p tcp --dport 8443 -j ACCEPT 2>/dev/null || true
for PORT in 1194 1195; do
  iptables -C INPUT -p udp --dport "$PORT" -j ACCEPT 2>/dev/null || iptables -A INPUT -p udp --dport "$PORT" -j ACCEPT 2>/dev/null || true
done
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi active; then
  ufw allow 8073/tcp >/dev/null 2>&1 || true
  ufw allow 8443/tcp >/dev/null 2>&1 || true
  ufw allow 1194/udp >/dev/null 2>&1 || true
  ufw allow 1195/udp >/dev/null 2>&1 || true
fi

echo "MKGNPC Panel installed."
echo "URL:    http://${PUBIP:-SERVER_IP}:8073"
echo "OpenVPN direct: UDP 1194 (certificate) / UDP 1195 (username + password)"
echo "VLESS standalone: TCP 8443 gRPC TLS (no 3x-UI required)"
echo "Login:  admin / admin  (change it inside the panel)"
systemctl is-active fastdns-panel || true
systemctl is-active openvpn-server@fastdns-auth || true
systemctl is-active fastdns-vless || true
ss -ltn | grep ':8073 ' || true
ss -ltn | grep ':8443 ' || true
ss -lunp | grep -E ':1194 |:1195 ' || true
