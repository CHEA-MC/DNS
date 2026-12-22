#!/usr/bin/env bash
# =======================================================================
# MKGNPC installer & manager (English)
#   UDP-over-DNS relay + OpenVPN upstream
#   Device -> local proxy 127.0.0.1:8080 -> DNS tunnel to VPS:53
#          -> fastdns-server -> OpenVPN 127.0.0.1:1194 -> internet
# =======================================================================
set -uo pipefail

REPO="CHEA-MC/DNS"
BASE="https://raw.githubusercontent.com/$REPO/refs/heads/main"
CONF_DIR="/etc/fastdns"
CONF_FILE="$CONF_DIR/fastdns.conf"
SERVER_BIN="/usr/local/bin/fastdns-server"
SELF_PATH="/usr/local/bin/fastdns"
SERVICE_FILE="/etc/systemd/system/fastdns.service"
OVPN_CONF="/etc/openvpn/server/fastdns.conf"
PKI_DIR="/etc/openvpn/fastdns-pki"
EASYRSA_DIR="/etc/openvpn/easy-rsa-fastdns"
TA_KEY="$PKI_DIR/ta.key"
CLIENT_PROFILE="/root/fastdns-client.ovpn"
UP_SCRIPT="/etc/openvpn/fastdns-up.sh"
SYSCTL_FILE="/etc/sysctl.d/99-fastdns.conf"
BACKUP_DIR="/root/fastdns-backups"
TS="$(date +%Y%m%d-%H%M%S)"

if [ -t 1 ] && [ "${TERM:-dumb}" != "dumb" ] && [ "${NO_COLOR:-}" = "" ]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_CYAN=$'\033[36m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_RED=$'\033[31m'
  C_DIM=$'\033[2m'
else
  C_RESET=""; C_BOLD=""; C_CYAN=""; C_GREEN=""; C_YELLOW=""; C_RED=""; C_DIM=""
fi

step() { printf '\n%s==> %s%s\n' "$C_BOLD$C_CYAN" "$*" "$C_RESET"; }
say()  { printf '  %s%s%s\n' "$C_DIM" "$*" "$C_RESET"; }
ok()   { printf '  %s[OK]%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '  %s[WARN]%s %s\n' "$C_YELLOW" "$C_RESET" "$*"; }
err()  { printf '  %s[ERROR]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }
die()  { err "$*"; exit 1; }

state_color() {
  case "$1" in
    active|enabled) printf '%s%s%s' "$C_GREEN" "$1" "$C_RESET" ;;
    failed|inactive|disabled) printf '%s%s%s' "$C_RED" "$1" "$C_RESET" ;;
    *) printf '%s%s%s' "$C_YELLOW" "$1" "$C_RESET" ;;
  esac
}

require_root() {
  if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
      exec sudo bash "$0" "$@"
    fi
    die "Please run as root (sudo)."
  fi
}

get_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) die "Unsupported architecture: $(uname -m) (only amd64/arm64 are supported)." ;;
  esac
}

is_elf() {
  [ -f "$1" ] && [ "$(head -c4 "$1" | od -An -tx1 | tr -d ' \n')" = "7f454c46" ]
}

download_file() {
  local url="$1" out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fSL --retry 3 --connect-timeout 10 -o "$out" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$out" "$url"
  else
    return 127
  fi
}

backup_configs() {
  local b="$BACKUP_DIR/install-$TS"
  mkdir -p "$b"
  for p in "$CONF_FILE" "$SERVICE_FILE" "$OVPN_CONF" "$CLIENT_PROFILE" "$SYSCTL_FILE" "$UP_SCRIPT"; do
    [ -e "$p" ] && cp -a "$p" "$b/" 2>/dev/null || true
  done
  [ -d "$PKI_DIR" ] && cp -a "$PKI_DIR" "$b/fastdns-pki" 2>/dev/null || true
  [ -d "$EASYRSA_DIR" ] && cp -a "$EASYRSA_DIR" "$b/easy-rsa-fastdns" 2>/dev/null || true
  echo "$b"
}

self_install() {
  local src="${BASH_SOURCE[0]:-$0}"
  [ -f "$src" ] || { warn "Cannot copy installer (not running from a file)."; return 0; }
  local rs ds
  rs="$(readlink -f "$src" 2>/dev/null || echo "$src")"
  ds="$(readlink -f "$SELF_PATH" 2>/dev/null || echo "$SELF_PATH")"
  if [ "$rs" = "$ds" ]; then return 0; fi
  mkdir -p "$BACKUP_DIR" /usr/local/bin
  if [ -e "$SELF_PATH" ]; then
    cp -a "$SELF_PATH" "$BACKUP_DIR/fastdns.before-english-$TS" 2>/dev/null || true
  fi
  if install -m 0755 "$src" "$SELF_PATH"; then
    ok "Installed command: /usr/local/bin/fastdns"
  else
    warn "Could not install /usr/local/bin/fastdns"
  fi
}

print_usage() {
  printf '\n  %s⚡ MKGNPC Manager%s  %s· English · UDP-over-DNS relay + OpenVPN%s\n' \
    "$C_BOLD$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
  printf '  %s──────────────────────────────────────────────────────────%s\n' "$C_DIM" "$C_RESET"
  cat <<EOF
  ${C_BOLD}Usage${C_RESET}
    fastdns                     Open interactive menu
    fastdns install [opts]      Install / repair MKGNPC + OpenVPN
    fastdns status              Service and active-client status
    fastdns start | stop | restart
    fastdns logs                Recent MKGNPC + OpenVPN logs
    fastdns diag                Full diagnostics
    fastdns config              Show /etc/fastdns/fastdns.conf
    fastdns ovpn-conf           Show server/client config (keys redacted)
    fastdns regen-pki           Regenerate certificates + client profile
    fastdns self-install        Install/update this command
    fastdns uninstall

  ${C_BOLD}Install options${C_RESET}
    --listen ADDR:PORT          MKGNPC listen address (default :53)
    --upstream ADDR:PORT        OpenVPN upstream (default 127.0.0.1:1194)
    --idle DURATION             Idle session timeout (default 24h0m0s)
    --queue N                   Downstream queue size (default 2048)
    --poll-only                 Queue packets until client polls
    --verbose                   Log every packet
    --no-openvpn                Relay only (no OpenVPN setup)
    --regen-pki                 Regenerate OpenVPN CA/certs/profile
    --public-ip IP              Public IP for the client route
    --bin PATH                  Use a local fastdns-server binary
    --url URL                   Download fastdns-server from URL
EOF
}

configure_resolver() {
  step "Configuring system resolver"
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && systemctl list-unit-files systemd-resolved.service >/dev/null 2>&1; then
    mkdir -p /etc/systemd/resolved.conf.d
    printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/fastdns.conf
    chmod 644 /etc/systemd/resolved.conf.d/fastdns.conf
    systemctl restart systemd-resolved >/dev/null 2>&1 || true
    sleep 1
    if ! getent hosts github.com >/dev/null 2>&1 || grep -qE '^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.(53|1)' /etc/resolv.conf 2>/dev/null; then
      rm -f /etc/resolv.conf
      printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > /etc/resolv.conf
      chmod 644 /etc/resolv.conf
    fi
    ok "systemd-resolved stub listener disabled"
  fi
}

install_fastdns_server_binary() {
  local bin="$1" url="$2"
  step "Installing MKGNPC server binary"
  local arch localbin tmp="" source=""
  arch="$(get_arch)"
  localbin="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd)/fastdns-server-linux-$arch"

  if [ -n "$bin" ]; then
    is_elf "$bin" || die "The file passed to --bin is not a valid Linux binary: $bin"
    install -m 0755 "$bin" "$SERVER_BIN" || die "Could not install server binary to $SERVER_BIN"
    ok "Installed server binary from $bin"
    return 0
  fi

  if [ -x "$SERVER_BIN" ]; then
    ok "Using existing server binary: $SERVER_BIN"
    return 0
  fi

  tmp="$(mktemp /tmp/fastdns-server.XXXXXX)"
  if is_elf "$localbin"; then
    source="file:$localbin"
  elif [ -n "$url" ]; then
    source="$url"
  else
    source="$BASE/fastdns-server-linux-$arch"
  fi

  if [ "${source#file:}" != "$source" ]; then
    cp "${source#file:}" "$tmp" || true
  else
    say "Downloading: $source"
    download_file "$source" "$tmp" || true
  fi

  if ! is_elf "$tmp"; then
    rm -f "$tmp"
    die "Could not download a valid fastdns-server binary from $source. Check network/DNS and retry."
  fi
  install -m 0755 "$tmp" "$SERVER_BIN" || { rm -f "$tmp"; die "Could not install server binary."; }
  rm -f "$tmp"
  ok "Installed server binary: $SERVER_BIN"
}

write_fastdns_config() {
  local listen="$1" upstream="$2" idle="$3" queue="$4" poll_only="$5" verbose="$6" args="$7" bin_url="$8"
  step "Writing MKGNPC configuration"
  mkdir -p "$CONF_DIR"
  chmod 755 "$CONF_DIR"
  cat > "$CONF_FILE" <<EOF
LISTEN="$listen"
UPSTREAM="$upstream"
IDLE="$idle"
QUEUE="$queue"
POLL_ONLY="$poll_only"
VERBOSE="$verbose"
ARGS="$args"
BIN_URL="$bin_url"
EOF
  chmod 644 "$CONF_FILE"

  cat > "$SERVICE_FILE" <<'EOF'
[Unit]
Description=MKGNPC server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/fastdns/fastdns.conf
Environment=GOGC=400
Environment=GOMEMLIMIT=256MiB
ExecStart=/usr/local/bin/fastdns-server $ARGS
Nice=-5
Restart=always
RestartSec=2
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 "$SERVICE_FILE"
  ok "Config: $CONF_FILE"
  ok "Service: $SERVICE_FILE"
}

ensure_openvpn_packages() {
  step "Checking OpenVPN packages"
  local need=0
  command -v openvpn >/dev/null 2>&1 || need=1
  command -v iptables >/dev/null 2>&1 || need=1
  if [ ! -x /usr/share/easy-rsa/easyrsa ] && [ ! -x "$EASYRSA_DIR/easyrsa" ]; then need=1; fi

  if [ "$need" -eq 1 ]; then
    if ! command -v apt-get >/dev/null 2>&1; then
      die "Missing OpenVPN/Easy-RSA/iptables and apt-get is unavailable. Install them manually or use --no-openvpn."
    fi
    say "Installing packages: openvpn easy-rsa iptables curl ca-certificates"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq || warn "apt-get update failed; trying existing package lists"
    if ! apt-get install -y -qq openvpn easy-rsa iptables curl ca-certificates >/dev/null 2>&1; then
      die "Could not install OpenVPN packages with apt-get. Fix apt/network and rerun the installer."
    fi
  fi

  command -v openvpn >/dev/null 2>&1 || die "OpenVPN binary is still missing."
  command -v iptables >/dev/null 2>&1 || die "iptables binary is still missing."
  local er_bin="$EASYRSA_DIR/easyrsa"
  [ -x "$er_bin" ] || er_bin="/usr/share/easy-rsa/easyrsa"
  ok "OpenVPN: $(openvpn --version 2>/dev/null | head -1)"
  ok "Easy-RSA: $("$er_bin" --version 2>/dev/null | grep -i '^Version:' | head -1 || true)"
}

ensure_easyrsa_dir() {
  if [ ! -x "$EASYRSA_DIR/easyrsa" ]; then
    mkdir -p "$EASYRSA_DIR"
    if [ -d /usr/share/easy-rsa ]; then
      cp -a /usr/share/easy-rsa/. "$EASYRSA_DIR/" || die "Could not copy Easy-RSA to $EASYRSA_DIR"
    else
      die "Easy-RSA files not found at /usr/share/easy-rsa."
    fi
  fi
  chmod 755 "$EASYRSA_DIR/easyrsa" 2>/dev/null || true
}

easyrsa_run() {
  local dir="$1"; shift
  local env_args=()
  if [ "${1:-}" = "--with-cn" ]; then
    env_args=(EASYRSA_REQ_CN="$2")
    shift 2
  fi
  (
    cd "$dir" || exit 1
    env -u EASYRSA_REQ_CN -u EASYRSA_REQ_CN_ALT "${env_args[@]}" EASYRSA_BATCH=1 \
      ./easyrsa --batch "$@"
  )
}

prepare_pki() {
  local regen="$1"
  local reuse=1
  local f
  for f in ca.crt server.crt server.key client.crt client.key ta.key; do
    [ -s "$PKI_DIR/$f" ] || reuse=0
  done
  if [ "$regen" -eq 1 ]; then reuse=0; fi

  if [ "$reuse" -eq 1 ]; then
    chmod 700 "$PKI_DIR" 2>/dev/null || true
    chmod 600 "$PKI_DIR"/* 2>/dev/null || true
    ok "Reusing existing OpenVPN certificates in $PKI_DIR"
    return 0
  fi

  step "Generating OpenVPN certificates with Easy-RSA"
  ensure_easyrsa_dir
  local pki="$EASYRSA_DIR/pki"
  if [ "$regen" -eq 1 ]; then rm -rf "$pki"; fi

  if [ ! -s "$pki/ca.crt" ] || [ ! -s "$pki/private/ca.key" ]; then
    rm -rf "$pki"
    easyrsa_run "$EASYRSA_DIR" init-pki >/dev/null 2>&1 || die "Easy-RSA init-pki failed."
    easyrsa_run "$EASYRSA_DIR" --with-cn "MKGNPC-CA" build-ca nopass >/tmp/fastdns-easyrsa-ca.log 2>&1 \
      || { tail -20 /tmp/fastdns-easyrsa-ca.log >&2; die "Easy-RSA build-ca failed."; }
    ok "Created OpenVPN CA"
  fi

  if [ ! -s "$pki/issued/server.crt" ] || [ ! -s "$pki/private/server.key" ]; then
    easyrsa_run "$EASYRSA_DIR" build-server-full server nopass >/tmp/fastdns-easyrsa-server.log 2>&1 \
      || { tail -20 /tmp/fastdns-easyrsa-server.log >&2; die "Easy-RSA build-server-full failed (server certificate)."; }
    ok "Created OpenVPN server certificate"
  fi

  if [ ! -s "$pki/issued/client.crt" ] || [ ! -s "$pki/private/client.key" ]; then
    easyrsa_run "$EASYRSA_DIR" build-client-full client nopass >/tmp/fastdns-easyrsa-client.log 2>&1 \
      || { tail -20 /tmp/fastdns-easyrsa-client.log >&2; die "Easy-RSA build-client-full failed (client certificate)."; }
    ok "Created OpenVPN client certificate"
  fi

  mkdir -p "$PKI_DIR"
  chmod 700 "$PKI_DIR"
  install -m 600 "$pki/ca.crt" "$PKI_DIR/ca.crt" || die "Could not install CA certificate."
  install -m 600 "$pki/issued/server.crt" "$PKI_DIR/server.crt" || die "Could not install server certificate."
  install -m 600 "$pki/private/server.key" "$PKI_DIR/server.key" || die "Could not install server key."
  install -m 600 "$pki/issued/client.crt" "$PKI_DIR/client.crt" || die "Could not install client certificate."
  install -m 600 "$pki/private/client.key" "$PKI_DIR/client.key" || die "Could not install client key."

  if [ "$regen" -eq 1 ] || [ ! -s "$TA_KEY" ]; then
    rm -f "$TA_KEY"
    if ! openvpn --genkey secret "$TA_KEY" >/dev/null 2>&1; then
      openvpn --genkey tls-crypt "$TA_KEY" >/dev/null 2>&1 || die "Could not generate OpenVPN tls-crypt key."
    fi
  fi
  [ -s "$TA_KEY" ] || die "Missing OpenVPN tls-crypt key: $TA_KEY"
  chmod 600 "$TA_KEY"
  ok "Exported certificates to $PKI_DIR"
}

write_openvpn_server_config() {
  step "Writing OpenVPN server configuration"
  mkdir -p /etc/openvpn/server /etc/openvpn/fastdns-ccd
  chmod 700 /etc/openvpn/fastdns-ccd
  cat > "$OVPN_CONF" <<'EOF'
local 0.0.0.0
port 1194
proto udp
dev tun
topology subnet
server 10.9.0.0 255.255.255.0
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

script-security 2
up /etc/openvpn/fastdns-up.sh

client-config-dir /etc/openvpn/fastdns-ccd
management 127.0.0.1 7505

persist-key
persist-tun
status /var/log/ovpn-status-fastdns.log 1
verb 3
EOF
  chmod 644 "$OVPN_CONF"
  if [ -x /opt/fastdns-panel/connect-check.sh ]; then
    grep -q '^client-connect ' "$OVPN_CONF" || sed -i '/^client-config-dir /a client-connect /opt/fastdns-panel/connect-check.sh' "$OVPN_CONF"
  fi
  mkdir -p /etc/systemd/system/openvpn-server@fastdns.service.d
  cat > /etc/systemd/system/openvpn-server@fastdns.service.d/10-performance.conf <<'EOF'
[Service]
Nice=-5
EOF
  chmod 644 /etc/systemd/system/openvpn-server@fastdns.service.d/10-performance.conf
  ok "OpenVPN server config: $OVPN_CONF"
}

write_up_script_and_sysctl() {
  step "Configuring routing / NAT"
  cat > "$UP_SCRIPT" <<'EOF'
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
  chmod 755 "$UP_SCRIPT"
  cat > "$SYSCTL_FILE" <<'EOF'
net.ipv4.ip_forward=1
net.core.rmem_default=4194304
net.core.wmem_default=4194304
EOF
  chmod 644 "$SYSCTL_FILE"
  sysctl --system >/dev/null 2>&1 || sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
  iptables -C INPUT -p udp --dport 53 -j ACCEPT 2>/dev/null || iptables -A INPUT -p udp --dport 53 -j ACCEPT 2>/dev/null || true
  iptables -C INPUT -p udp --dport 1194 -j ACCEPT 2>/dev/null || iptables -A INPUT -p udp --dport 1194 -j ACCEPT 2>/dev/null || true
  iptables -C INPUT -p udp --dport 1195 -j ACCEPT 2>/dev/null || iptables -A INPUT -p udp --dport 1195 -j ACCEPT 2>/dev/null || true
  bash "$UP_SCRIPT"
  if [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ]; then
    ok "IPv4 forwarding enabled"
  else
    warn "IPv4 forwarding is not enabled (check provider restrictions)"
  fi
  ok "NAT rule configured for 10.9.0.0/24"
}

write_client_profile() {
  local public_ip="$1"
  step "Generating OpenVPN client profile"
  if [ -z "$public_ip" ]; then
    public_ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
  fi
  if [ -z "$public_ip" ]; then
    public_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  fi
  if [ -z "$public_ip" ]; then
    public_ip="YOUR_VPS_PUBLIC_IP"
    warn "Could not detect public IP; using placeholder in client profile route."
  fi
  cat > "$CLIENT_PROFILE" <<EOF
client
dev tun
proto udp
remote 127.0.0.1 8080
nobind
persist-key
persist-tun
remote-cert-tls server
tun-mtu 1300
mssfix 1320
replay-window 1024 30
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA512
compress lz4-v2
route $public_ip 255.255.255.255 net_gateway
verb 3

<ca>
$(cat "$PKI_DIR/ca.crt")
</ca>

<cert>
$(cat "$PKI_DIR/client.crt")
</cert>

<key>
$(cat "$PKI_DIR/client.key")
</key>

<tls-crypt>
$(cat "$TA_KEY")
</tls-crypt>
EOF
  chmod 600 "$CLIENT_PROFILE"
  ok "Client profile: $CLIENT_PROFILE"
  ok "Client route protected IP: $public_ip"
}

setup_openvpn() {
  local regen="$1"
  ensure_openvpn_packages
  prepare_pki "$regen"
  write_openvpn_server_config
  write_up_script_and_sysctl
  write_client_profile "$PUBLIC_IP_OPT"
}

start_services() {
  local with_ovpn="$1"
  step "Starting services"
  systemctl daemon-reload
  if [ "$with_ovpn" -eq 1 ]; then
    if [ ! -e /dev/net/tun ]; then
      modprobe tun >/dev/null 2>&1 || true
    fi
    if [ ! -e /dev/net/tun ]; then
      die "TUN device /dev/net/tun is not available on this VPS; OpenVPN cannot run here. Use --no-openvpn to install MKGNPC only."
    fi
    if ! systemctl enable openvpn-server@fastdns >/dev/null 2>&1; then
      systemctl enable openvpn-server@fastdns 2>/dev/null || true
    fi
    if ! systemctl restart openvpn-server@fastdns; then
      err "OpenVPN failed to start. Recent logs:"
      journalctl -u openvpn-server@fastdns -n 25 --no-pager >&2 2>/dev/null || true
      return 1
    fi
    ok "openvpn-server@fastdns started"
  fi

  systemctl enable fastdns >/dev/null 2>&1 || true
  if ! systemctl restart fastdns; then
    err "MKGNPC failed to start. Recent logs:"
    journalctl -u fastdns -n 25 --no-pager >&2 2>/dev/null || true
    return 1
  fi
  sleep 2
  if ! systemctl is-active --quiet fastdns; then
    err "MKGNPC service is not active."
    journalctl -u fastdns -n 25 --no-pager >&2 2>/dev/null || true
    return 1
  fi
  ok "fastdns.service running"

  if [ "$with_ovpn" -eq 1 ]; then
    if ! systemctl is-active --quiet openvpn-server@fastdns; then
      err "OpenVPN service is not active."
      journalctl -u openvpn-server@fastdns -n 25 --no-pager >&2 2>/dev/null || true
      return 1
    fi
    ok "openvpn-server@fastdns running"
  fi
  return 0
}

do_install() {
  local listen=":53" upstream="127.0.0.1:1194" idle="24h0m0s" queue="2048"
  local poll_only="0" verbose="0" no_openvpn=0 regen_pki=0 bin="" url="" extra=""
  PUBLIC_IP_OPT=""

  while [ $# -gt 0 ]; do
    case "$1" in
      --listen) listen="${2:-}"; shift 2 ;;
      --listen=*) listen="${1#*=}"; shift ;;
      --upstream) upstream="${2:-}"; shift 2 ;;
      --upstream=*) upstream="${1#*=}"; shift ;;
      --idle) idle="${2:-}"; shift 2 ;;
      --idle=*) idle="${1#*=}"; shift ;;
      --queue) queue="${2:-}"; shift 2 ;;
      --queue=*) queue="${1#*=}"; shift ;;
      --poll-only) poll_only="1"; shift ;;
      --verbose) verbose="1"; shift ;;
      --no-openvpn) no_openvpn=1; shift ;;
      --regen-pki) regen_pki=1; shift ;;
      --public-ip) PUBLIC_IP_OPT="${2:-}"; shift 2 ;;
      --public-ip=*) PUBLIC_IP_OPT="${1#*=}"; shift ;;
      --bin) bin="${2:-}"; shift 2 ;;
      --bin=*) bin="${1#*=}"; shift ;;
      --url) url="${2:-}"; shift 2 ;;
      --url=*) url="${1#*=}"; shift ;;
      -h|--help) print_usage; return 0 ;;
      *) die "Unknown install option: $1 (use --help)" ;;
    esac
  done

  [ -n "$listen" ] || die "--listen cannot be empty"
  [ -n "$upstream" ] || die "--upstream cannot be empty"
  [ -n "$idle" ] || die "--idle cannot be empty"
  case "$queue" in ''|*[!0-9]*) die "--queue must be a number" ;; esac

  local args="-listen $listen -upstream $upstream -idle $idle -queue $queue"
  if [ "$poll_only" = "1" ]; then args="$args -poll-only"; fi
  if [ "$verbose" = "1" ]; then args="$args -verbose"; fi
  local arch; arch="$(get_arch)"
  local bin_url="$BASE/fastdns-server-linux-$arch"
  if [ -n "$url" ]; then bin_url="$url"; fi

  step "MKGNPC installer (English)"
  say "Architecture: $arch"

  local backup; backup="$(backup_configs)"
  ok "Backup: $backup"

  configure_resolver
  install_fastdns_server_binary "$bin" "$url"
  write_fastdns_config "$listen" "$upstream" "$idle" "$queue" "$poll_only" "$verbose" "$args" "$bin_url"

  if [ "$no_openvpn" -eq 1 ]; then
    warn "OpenVPN setup skipped (--no-openvpn)"
  else
    setup_openvpn "$regen_pki" || exit 1
  fi

  if ! start_services "$([ "$no_openvpn" -eq 1 ] && echo 0 || echo 1)"; then
    exit 1
  fi

  step "Install complete"
  ok "MKGNPC listening on UDP ${listen}"
  if [ "$no_openvpn" -eq 0 ]; then
    ok "OpenVPN upstream 127.0.0.1:1194 configured"
    ok "Client profile: $CLIENT_PROFILE"
  fi
  say "Manage with: sudo fastdns"
}

cmd_status() {
  step "MKGNPC status"
  printf '  fastdns:              %s\n' "$(systemctl is-active fastdns 2>/dev/null || echo unknown)"
  printf '  openvpn-server@fastdns: %s\n' "$(systemctl is-active openvpn-server@fastdns 2>/dev/null || echo unknown)"
  printf '  fastdns enabled:      %s\n' "$(systemctl is-enabled fastdns 2>/dev/null || echo unknown)"
  printf '  openvpn enabled:      %s\n' "$(systemctl is-enabled openvpn-server@fastdns 2>/dev/null || echo unknown)"
  echo "  --- process ---"
  ps -eo pid,cmd 2>/dev/null | grep '[f]astdns-server' | sed 's/^/  /' || true
  echo "  --- listeners ---"
  ss -lunp 2>/dev/null | grep -E ':(53|1194)\b' | sed 's/^/  /' || true
  if [ -f /var/log/ovpn-status-fastdns.log ]; then
    echo "  --- active VPN clients ---"
    awk -F, '$1=="CLIENT_LIST"{n++; printf "  %s  %s  %s\n",$2,$3,$4} END{if(n==0) print "  (none)"; else printf "  Total: %d\n",n}' /var/log/ovpn-status-fastdns.log 2>/dev/null || true
  fi
}

cmd_logs() {
  journalctl -u fastdns -u openvpn-server@fastdns -n 100 --no-pager 2>&1
}

cmd_diag() {
  step "MKGNPC diagnostics"
  say "Kernel: $(uname -srm)"
  say "OS: $(grep -s '^PRETTY_NAME=' /etc/os-release | cut -d= -f2- | tr -d '"')"
  say "Arch: $(get_arch)"
  say "Server binary: $([ -x "$SERVER_BIN" ] && echo "$SERVER_BIN" || echo MISSING)"
  say "MKGNPC config: $([ -f "$CONF_FILE" ] && echo "$CONF_FILE" || echo MISSING)"
  say "OpenVPN server config: $([ -f "$OVPN_CONF" ] && echo "$OVPN_CONF" || echo MISSING)"
  say "OpenVPN PKI: $([ -d "$PKI_DIR" ] && echo "$PKI_DIR" || echo MISSING)"
  say "Client profile: $([ -f "$CLIENT_PROFILE" ] && echo "$CLIENT_PROFILE" || echo MISSING)"
  say "/dev/net/tun: $([ -e /dev/net/tun ] && echo OK || echo MISSING)"
  say "ip_forward: $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo unknown)"
  say "openvpn: $(command -v openvpn 2>/dev/null || echo MISSING)"
  say "iptables: $(command -v iptables 2>/dev/null || echo MISSING)"
  echo "  --- NAT rules ---"
  iptables -t nat -S 2>/dev/null | grep -E 'MASQUERADE|10\.9\.0\.0' | sed 's/^/  /' || true
  echo "  --- listeners ---"
  ss -lunp 2>/dev/null | grep -E ':(53|1194)\b' | sed 's/^/  /' || true
  echo "  --- recent OpenVPN log ---"
  journalctl -u openvpn-server@fastdns -n 8 --no-pager 2>/dev/null | sed 's/^/  /' || true
}

cmd_config() {
  [ -f "$CONF_FILE" ] || die "Config not found: $CONF_FILE"
  cat "$CONF_FILE"
}

cmd_ovpn_conf() {
  if [ -f "$OVPN_CONF" ]; then
    echo "=== $OVPN_CONF ==="
    cat "$OVPN_CONF"
  else
    warn "OpenVPN server config not found: $OVPN_CONF"
  fi
  if [ -f "$CLIENT_PROFILE" ]; then
    echo "=== $CLIENT_PROFILE (keys redacted) ==="
    sed -E '/^-----BEGIN/,/^-----END/d; /^[A-Za-z0-9+\/=]{20,}$/d' "$CLIENT_PROFILE"
  fi
}

cmd_client() {
  [ -f "$CLIENT_PROFILE" ] || die "Client profile not found. Run: fastdns install"
  echo "Client profile: $CLIENT_PROFILE"
  echo "Copy it from the VPS with: scp root@YOUR_VPS_IP:$CLIENT_PROFILE ."
}

cmd_start() {
  systemctl start openvpn-server@fastdns 2>/dev/null || true
  systemctl start fastdns || die "Could not start fastdns"
  ok "Services started"
}

cmd_stop() {
  systemctl stop fastdns 2>/dev/null || true
  systemctl stop openvpn-server@fastdns 2>/dev/null || true
  ok "Services stopped"
}

cmd_restart() {
  systemctl restart openvpn-server@fastdns 2>/dev/null || warn "openvpn-server@fastdns restart failed or is not installed"
  systemctl restart fastdns || die "Could not restart fastdns"
  ok "Services restarted"
}

cmd_regen_pki() {
  echo "This will regenerate the OpenVPN CA/server/client certificates and replace the current client profile."
  local ans=""
  read -r -p "Continue? [y/N] " ans || true
  case "$ans" in y|Y|yes|YES) do_install --regen-pki ;; *) say "Cancelled." ;; esac
}

cmd_uninstall() {
  echo "This removes MKGNPC, its OpenVPN config, PKI, and client profile."
  local ans=""
  read -r -p "Continue? [y/N] " ans || true
  case "$ans" in y|Y|yes|YES) ;; *) say "Cancelled."; return 0 ;; esac
  systemctl disable --now fastdns >/dev/null 2>&1 || true
  systemctl disable --now openvpn-server@fastdns >/dev/null 2>&1 || true
  rm -f "$SERVICE_FILE" "$CONF_FILE" "$OVPN_CONF" "$CLIENT_PROFILE" "$UP_SCRIPT" "$SYSCTL_FILE" "$SERVER_BIN"
  rm -rf "$CONF_DIR" "$PKI_DIR" "$EASYRSA_DIR"
  systemctl daemon-reload >/dev/null 2>&1 || true
  iptables -t nat -D POSTROUTING -s 10.9.0.0/24 -o "$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')" -j MASQUERADE 2>/dev/null || true
  ok "MKGNPC and MKGNPC OpenVPN configuration removed"
  say "Backups remain under $BACKUP_DIR"
}

cmd_menu() {
  local choice=""
  while true; do
    local f_raw o_raw f_state o_state
    f_raw="$(systemctl is-active fastdns 2>/dev/null || echo unknown)"
    o_raw="$(systemctl is-active openvpn-server@fastdns 2>/dev/null || echo unknown)"
    f_state="$(state_color "$f_raw")"
    o_state="$(state_color "$o_raw")"
    echo
    printf '  %s⚡  MKGNPC Manager%s  %s·  English%s\n' "$C_BOLD$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
    printf '  %sUDP-over-DNS relay  ·  OpenVPN upstream%s\n' "$C_DIM" "$C_RESET"
    printf '  %s──────────────────────────────────────────────────────────%s\n' "$C_DIM" "$C_RESET"
    printf '  MKGNPC  %s     OpenVPN  %s\n' "$f_state" "$o_state"

    printf '\n   %sCONNECTION%s\n' "$C_BOLD" "$C_RESET"
    printf '     %s1%s  Status & active clients\n' "$C_GREEN" "$C_RESET"
    printf '     %s2%s  Start      %s3%s  Stop      %s4%s  Restart\n' \
      "$C_GREEN" "$C_RESET" "$C_GREEN" "$C_RESET" "$C_GREEN" "$C_RESET"

    printf '\n   %sSETUP & MAINTENANCE%s\n' "$C_BOLD" "$C_RESET"
    printf '     %s5%s  Install / repair (MKGNPC + OpenVPN)\n' "$C_GREEN" "$C_RESET"
    printf '     %s6%s  Diagnostics          %s7%s  MKGNPC config\n' \
      "$C_GREEN" "$C_RESET" "$C_GREEN" "$C_RESET"
    printf '     %s8%s  OpenVPN / client     %s9%s  Regenerate certificates\n' \
      "$C_GREEN" "$C_RESET" "$C_GREEN" "$C_RESET"

    printf '\n   %sSYSTEM%s\n' "$C_BOLD" "$C_RESET"
    printf '    %s10%s  Logs              %s11%s  Uninstall\n' \
      "$C_GREEN" "$C_RESET" "$C_GREEN" "$C_RESET"
    printf '     %s0%s  Exit\n' "$C_GREEN" "$C_RESET"
    printf '\n  %s──────────────────────────────────────────────────────────%s\n' "$C_DIM" "$C_RESET"
    printf '  Select option %s[0-11]%s: ' "$C_DIM" "$C_RESET"
    read -r choice || break
    echo
    case "$choice" in
      1) cmd_status ;;
      2) cmd_start ;;
      3) cmd_stop ;;
      4) cmd_restart ;;
      5) do_install ;;
      6) cmd_diag ;;
      7) cmd_config ;;
      8) cmd_ovpn_conf ;;
      9) cmd_regen_pki ;;
      10) cmd_logs ;;
      11) cmd_uninstall ;;
      0|q|Q) break ;;
      *) warn "Invalid option: $choice" ;;
    esac
  done
}

require_root "$@"

# If launched from the downloaded installer file, install the manager and run "install" by default.
SELF_NAME="$(basename "${BASH_SOURCE[0]:-$0}")"
if [ "$SELF_NAME" = "fastdns.sh" ]; then
  self_install
  if [ $# -eq 0 ]; then set -- install; fi
  case "$1" in
    install|uninstall|start|stop|restart|status|logs|diag|config|ovpn-conf|regen-pki|menu|client|self-install|--help|-h) ;;
    *) set -- install "$@" ;;
  esac
  exec "$SELF_PATH" "$@"
fi

CMD="${1:-menu}"
[ $# -gt 0 ] && shift || true

case "$CMD" in
  install) do_install "$@" ;;
  uninstall) cmd_uninstall "$@" ;;
  start) cmd_start ;;
  stop) cmd_stop ;;
  restart) cmd_restart ;;
  status) cmd_status ;;
  logs) cmd_logs ;;
  diag) cmd_diag ;;
  config) cmd_config ;;
  ovpn-conf) cmd_ovpn_conf ;;
  client) cmd_client ;;
  regen-pki) cmd_regen_pki ;;
  self-install) self_install ;;
  menu) cmd_menu ;;
  -h|--help|help) print_usage ;;
  *) err "Unknown command: $CMD"; print_usage >&2; exit 1 ;;
esac
