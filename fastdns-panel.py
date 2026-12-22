#!/usr/bin/env python3
"""MKGNPC web panel — 3x-UI-style client management (Python 3 stdlib only)."""
import argparse
import asyncio
import base64
import glob
import uuid as uuidlib
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tarfile
import threading
import time
import traceback
import unicodedata
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

PANEL_DIR = "/opt/fastdns-panel"
CONF_DIR = "/etc/fastdns-panel"
CONF_FILE = os.path.join(CONF_DIR, "config.json")
DB_FILE = os.path.join(CONF_DIR, "panel.db")
CCD_DIR = "/etc/openvpn/fastdns-ccd"
EASYRSA_DIR = "/etc/openvpn/easy-rsa-fastdns"
PKI_DIR = "/etc/openvpn/fastdns-pki"
OVPN_STATUS = "/var/log/ovpn-status-fastdns.log"
OVPN_STATUS_AUTH = "/var/log/ovpn-status-fastdns-auth.log"
OVPN_DIRECT_PORT = 1194
OVPN_AUTH_PORT = 1195
MGMT_HOST = "127.0.0.1"
MGMT_PORT = 7505
MGMT_PORT_AUTH = 7506
XUI_DBS = ["/etc/x-ui/x-ui.db", "/usr/local/x-ui/x-ui.db", "/root/x-ui/x-ui.db"]
XUI_XRAY_API_FALLBACK = "127.0.0.1:62789"
XUI_XRAY_CONFIG = "/usr/local/x-ui/bin/config.json"
XUI_AUTO_KEYWORDS = ("SMART FREE", "MKG")
XUI_IMPORT_JOB = {"running": False, "total": 0, "processed": 0, "created": 0, "failed": 0, "remaining": 0, "current": "", "error": "", "started_at": 0, "finished_at": 0}
XUI_IMPORT_JOB_LOCK = threading.Lock()
VLESS_DIR = "/etc/fastdns-panel/vless"
VLESS_SETTINGS_FILE = "/etc/fastdns-panel/vless.json"
VLESS_CONFIG_FILE = os.path.join(VLESS_DIR, "config.json")
VLESS_XRAY_BIN = "/opt/fastdns-panel/bin/xray"
VLESS_SERVICE = "fastdns-vless"
VLESS_UNIT_FILE = "/etc/systemd/system/fastdns-vless.service"
VLESS_DEFAULT_PORT = 8443
VLESS_DEFAULT_SERVICE = "mekong"
VLESS_PREFERRED_DOMAINS = {
    "129.121.128.118": "th.khmer.qzz.io",
    "129.121.146.100": "sg.khmer.qzz.io",
    "175.100.126.183": "kh.khmer.qzz.io",
    "171.244.44.242": "vn.khmer.qzz.io",
}
V2_PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks")
V2_NETWORKS = ("tcp", "ws", "grpc", "httpupgrade")
V2_SECURITIES = ("none", "tls")
V2_SS_METHODS = ("aes-256-gcm", "aes-128-gcm", "chacha20-poly1305", "xchacha20-poly1305")
V2_VLESS_FLOWS = ("", "xtls-rprx-vision")
V2_XRAY_API_PORT = 62890
V2_ACCESS_LOG = "/var/log/mkgnpc-xray-access.log"
V2_ERROR_LOG = "/var/log/mkgnpc-xray-error.log"
V2_IP_WINDOW = 120
V2_IP_COOLDOWN = 60
V2_THROTTLE_BASE_PORT = 32000
V2_ACTIVE_IPS = {}
V2_LOG_STATE = {"pos": None}
V2_STATS_STATE = {"last": 0.0, "err_at": 0.0}
BACKUP_DIR = "/root/app-backups"
RESTORE_ROOT = "/var/lib/fastdns-restore"
BACKUP_RE = re.compile(r"^fastdns-panel-[A-Za-z0-9._-]+\.tar\.gz$")
CN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$")
SESSION_TTL = 12 * 3600
WRITE_LOCK = threading.RLock()
CONFIG_LOCK = threading.RLock()
SESSIONS = {}
SESSIONS_LOCK = threading.Lock()
LOGIN_FAILS = {}
LOGIN_LOCK = threading.Lock()
LAST_SESSIONS = {}
STATS_LOCK = threading.Lock()
_CPU_LAST = {"total": 0, "idle": 0}
_NET_LAST = {"t": 0, "rx": 0, "tx": 0}
_LOCAL_IP_CACHE = {"t": 0, "ips": []}
_XUI_STAT_CACHE = {"t": 0, "clients": 0, "inbounds": 0}
_XUI_ACTIVE_CACHE = {"t": 0, "tags": None}


class PanelError(Exception):
    pass


def log(msg):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


def clean_text(value, max_len=120):
    value = str(value or "").replace("\x00", "")
    value = re.sub(r"[\x00-\x1f\x7f]", "", value).strip()
    return value[:max_len]


def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120000)
    return f"pbkdf2_sha256$120000${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    try:
        algo, iters, salt_hex, digest_hex = str(stored).split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters)
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except Exception:
        return False


def detect_public_ip():
    try:
        out = subprocess.check_output(
            ["ip", "-4", "route", "get", "1.1.1.1"],
            stderr=subprocess.DEVNULL,
            timeout=3,
            text=True,
        )
        tokens = out.split()
        if "src" in tokens:
            idx = tokens.index("src")
            if idx + 1 < len(tokens):
                return tokens[idx + 1]
    except Exception:
        pass
    try:
        out = subprocess.check_output(["hostname", "-I"], timeout=3, text=True)
        return out.split()[0] if out.split() else ""
    except Exception:
        return ""


def default_config(public_ip=""):
    return {
        "host": "0.0.0.0",
        "port": 8073,
        "username": "admin",
        "password_hash": hash_password("admin"),
        "secret": secrets.token_urlsafe(32),
        "public_ip": public_ip or detect_public_ip(),
        "panel_name": "MKGNPC Panel",
    }


def load_config():
    with CONFIG_LOCK:
        if not os.path.isfile(CONF_FILE):
            os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
            cfg = default_config()
            write_config(cfg)
            return cfg
        with open(CONF_FILE, "r", encoding="utf-8") as f:
            return json.load(f)


def write_config(cfg):
    os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
    tmp = CONF_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONF_FILE)


def config():
    if not hasattr(config, "cache"):
        config.cache = load_config()
    return config.cache


@contextmanager
def db():
    conn = sqlite3.connect(DB_FILE, timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        yield conn
        conn.commit()
    finally:
        conn.close()


def ccd_path(cn):
    if not CN_RE.match(cn or ""):
        raise PanelError("Invalid client CN")
    return os.path.join(CCD_DIR, cn)


def ccd_disabled(cn):
    try:
        with open(ccd_path(cn), "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.strip().lower() == "disable":
                    return True
    except Exception:
        pass
    return False


def set_ccd_disabled(cn, disabled):
    os.makedirs(CCD_DIR, mode=0o700, exist_ok=True)
    path = ccd_path(cn)
    if disabled:
        with open(path, "w", encoding="utf-8") as f:
            f.write("disable\n")
        os.chmod(path, 0o600)
    else:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def client_cert_paths(cn):
    if not CN_RE.match(cn or ""):
        return None
    cert = os.path.join(EASYRSA_DIR, "pki", "issued", cn + ".crt")
    key = os.path.join(EASYRSA_DIR, "pki", "private", cn + ".key")
    if os.path.isfile(cert) and os.path.isfile(key):
        return cert, key
    if cn == "client":
        cert2 = os.path.join(PKI_DIR, "client.crt")
        key2 = os.path.join(PKI_DIR, "client.key")
        if os.path.isfile(cert2) and os.path.isfile(key2):
            return cert2, key2
    return None


def init_db():
    os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
    os.makedirs(CCD_DIR, mode=0o700, exist_ok=True)
    with db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS vless_clients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                uuid TEXT NOT NULL UNIQUE,
                remark TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                expires_at INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS clients (
                cn TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                remark TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                tx_bytes INTEGER NOT NULL DEFAULT 0,
                online INTEGER NOT NULL DEFAULT 0,
                real_address TEXT NOT NULL DEFAULT '',
                virtual_address TEXT NOT NULL DEFAULT '',
                last_seen INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                legacy INTEGER NOT NULL DEFAULT 0,
                data_limit_bytes INTEGER NOT NULL DEFAULT 0,
                expires_at INTEGER NOT NULL DEFAULT 0,
                device_limit INTEGER NOT NULL DEFAULT 0,
                stop_reason TEXT NOT NULL DEFAULT '',
                username TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL DEFAULT '',
                group_name TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS v2_inbounds (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                remark TEXT NOT NULL DEFAULT '',
                protocol TEXT NOT NULL DEFAULT 'vless',
                port INTEGER NOT NULL,
                listen TEXT NOT NULL DEFAULT '0.0.0.0',
                network TEXT NOT NULL DEFAULT 'tcp',
                security TEXT NOT NULL DEFAULT 'none',
                service_name TEXT NOT NULL DEFAULT 'mekong',
                path TEXT NOT NULL DEFAULT '/ws',
                host TEXT NOT NULL DEFAULT '',
                sni TEXT NOT NULL DEFAULT '',
                alpn TEXT NOT NULL DEFAULT '',
                cert TEXT NOT NULL DEFAULT '',
                key TEXT NOT NULL DEFAULT '',
                ss_method TEXT NOT NULL DEFAULT 'aes-256-gcm',
                enabled INTEGER NOT NULL DEFAULT 1,
                is_default INTEGER NOT NULL DEFAULT 0,
                self_signed INTEGER NOT NULL DEFAULT 0,
                up INTEGER NOT NULL DEFAULT 0,
                down INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                xui_inbound_id INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS v2_clients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                inbound_id INTEGER NOT NULL,
                email TEXT NOT NULL UNIQUE,
                uuid TEXT NOT NULL DEFAULT '',
                password TEXT NOT NULL DEFAULT '',
                flow TEXT NOT NULL DEFAULT '',
                remark TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                expires_at INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                data_limit_bytes INTEGER NOT NULL DEFAULT 0,
                limit_ip INTEGER NOT NULL DEFAULT 0,
                ip_limit_until INTEGER NOT NULL DEFAULT 0,
                limit_up_mbps REAL NOT NULL DEFAULT 0,
                limit_down_mbps REAL NOT NULL DEFAULT 0,
                up INTEGER NOT NULL DEFAULT 0,
                down INTEGER NOT NULL DEFAULT 0,
                stop_reason TEXT NOT NULL DEFAULT '',
                xui_email TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_v2_clients_inbound ON v2_clients(inbound_id);
            """
        )
        existing = {r[1] for r in conn.execute("PRAGMA table_info(clients)").fetchall()}
        migrations = {
            "data_limit_bytes": "INTEGER NOT NULL DEFAULT 0",
            "expires_at": "INTEGER NOT NULL DEFAULT 0",
            "device_limit": "INTEGER NOT NULL DEFAULT 0",
            "stop_reason": "TEXT NOT NULL DEFAULT ''",
            "username": "TEXT NOT NULL DEFAULT ''",
            "password_hash": "TEXT NOT NULL DEFAULT ''",
            "group_name": "TEXT NOT NULL DEFAULT ''",
        }
        for col, ddl in migrations.items():
            if col not in existing:
                conn.execute(f"ALTER TABLE clients ADD COLUMN {col} {ddl}")
        seed_clients(conn)
        conn.execute("UPDATE clients SET group_name='MKGNPC' WHERE (group_name='' OR group_name='FastDNS') AND remark NOT LIKE '3x-UI%'")
        conn.execute("UPDATE clients SET group_name=remark WHERE group_name='' AND remark LIKE '3x-UI%'")
        v2_migrate_legacy(conn)


def seed_clients(conn):
    now = int(time.time())
    issued_dir = os.path.join(EASYRSA_DIR, "pki", "issued")
    names = []
    if os.path.isdir(issued_dir):
        for name in os.listdir(issued_dir):
            if name.endswith(".crt"):
                cn = name[:-4]
                if cn in ("server", "ca", "serverClient"):
                    continue
                if client_cert_paths(cn):
                    names.append(cn)
    if os.path.isfile(os.path.join(PKI_DIR, "client.crt")) and "client" not in names:
        names.append("client")
    for cn in names:
        legacy = 1 if cn == "client" else 0
        display = "Legacy Shared Client" if legacy else cn
        conn.execute(
            "INSERT OR IGNORE INTO clients(cn,name,remark,enabled,legacy,created_at) VALUES(?,?,?,?,?,?)",
            (cn, display, "", 1, legacy, now),
        )
        conn.execute("UPDATE clients SET enabled=? WHERE cn=?", (0 if ccd_disabled(cn) else 1, cn))


def parse_status_file(path):
    if not os.path.isfile(path):
        return None
    cols = None
    rows = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\r\n").split(",")
                if not parts:
                    continue
                if parts[0] == "HEADER" and len(parts) > 2 and parts[1] == "CLIENT_LIST":
                    cols = {name: idx for idx, name in enumerate(parts[2:])}
                elif parts[0] == "CLIENT_LIST" and cols:
                    vals = parts[1:]

                    def get(name):
                        idx = cols.get(name)
                        return vals[idx] if idx is not None and idx < len(vals) else ""

                    cn = get("Common Name")
                    if not cn:
                        continue
                    try:
                        rx = int(get("Bytes Received") or 0)
                        tx = int(get("Bytes Sent") or 0)
                    except ValueError:
                        rx = tx = 0
                    rows.append(
                        {
                            "cn": cn,
                            "real": get("Real Address"),
                            "virtual": get("Virtual Address"),
                            "rx": max(0, rx),
                            "tx": max(0, tx),
                            "connected": get("Connected Since (time_t)") or get("Connected Since"),
                            "instance": os.path.basename(path),
                        }
                    )
    except Exception:
        return None
    return rows


def parse_status():
    rows = []
    found = False
    for path in (OVPN_STATUS, OVPN_STATUS_AUTH):
        data = parse_status_file(path)
        if data is not None:
            found = True
            rows.extend(data)
    return rows if found else None


def collect_once():
    rows = parse_status()
    now = int(time.time())
    auto_stop = []
    with db() as conn:
        if rows is None:
            conn.execute("UPDATE clients SET online=0")
        else:
            active_keys = set()
            conn.execute("UPDATE clients SET online=0")
            for row in rows:
                cn = row["cn"]
                if not CN_RE.match(cn):
                    continue
                key = (cn, row["real"], row["connected"], row.get("instance", ""))
                active_keys.add(key)
                prev = LAST_SESSIONS.get(key)
                if prev is None:
                    drx, dtx = row["rx"], row["tx"]
                else:
                    drx = max(0, row["rx"] - prev[0])
                    dtx = max(0, row["tx"] - prev[1])
                LAST_SESSIONS[key] = (row["rx"], row["tx"])
                conn.execute(
                    "INSERT OR IGNORE INTO clients(cn,name,remark,enabled,online,created_at,legacy) VALUES(?,?,?,?,?,?,?)",
                    (cn, cn, "", 1, 1, now, 1 if cn == "client" else 0),
                )
                conn.execute(
                    "UPDATE clients SET online=1, real_address=?, virtual_address=?, last_seen=?, "
                    "rx_bytes=rx_bytes+?, tx_bytes=tx_bytes+? WHERE cn=?",
                    (row["real"], row["virtual"], now, drx, dtx, cn),
                )
            for key in list(LAST_SESSIONS.keys()):
                if key not in active_keys:
                    del LAST_SESSIONS[key]

        # Enforce per-client data limit and expiry.
        for row in conn.execute(
            "SELECT cn, rx_bytes, tx_bytes, data_limit_bytes, expires_at FROM clients WHERE enabled=1"
        ).fetchall():
            reason = ""
            if int(row["expires_at"] or 0) > 0 and now >= int(row["expires_at"]):
                reason = "Expired"
            elif int(row["data_limit_bytes"] or 0) > 0 and (
                int(row["rx_bytes"]) + int(row["tx_bytes"])
            ) >= int(row["data_limit_bytes"]):
                reason = "Data limit reached"
            if reason:
                conn.execute(
                    "UPDATE clients SET enabled=0, online=0, stop_reason=? WHERE cn=?",
                    (reason, row["cn"]),
                )
                auto_stop.append(row["cn"])

    for cn in auto_stop:
        with WRITE_LOCK:
            try:
                set_ccd_disabled(cn, True)
            except Exception as exc:
                log(f"auto-stop CCD failed for {cn}: {exc}")
        kill_client_mgmt(cn)
        log(f"auto-stopped {cn}")
    vless_expire_check()


def collector_loop():
    while True:
        try:
            collect_once()
            v2ray_sync_stats()
            v2ray_sync_access_log()
        except Exception as exc:
            log(f"collector error: {exc}")
        time.sleep(1)


def service_active(name):
    try:
        out = subprocess.check_output(
            ["systemctl", "is-active", name], stderr=subprocess.DEVNULL, timeout=2, text=True
        )
        return out.strip() == "active"
    except Exception:
        return False


def read_text(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()


def build_ovpn(cn, mode="fastdns"):
    if not CN_RE.match(cn or ""):
        raise PanelError("Invalid client CN")
    paths = client_cert_paths(cn)
    if not paths:
        raise PanelError("Client certificate is missing")
    cert_path, key_path = paths
    ca_path = os.path.join(PKI_DIR, "ca.crt")
    ta_path = os.path.join(PKI_DIR, "ta.key")
    for p in (ca_path, ta_path, cert_path, key_path):
        if not os.path.isfile(p):
            raise PanelError("Missing certificate material")
    ip = str(config().get("public_ip") or detect_public_ip() or "")
    if not ip:
        raise PanelError("Server public IP is not configured")
    ca = read_text(ca_path).strip()
    ta = read_text(ta_path).strip()
    cert = read_text(cert_path).strip()
    key = read_text(key_path).strip()
    direct = str(mode or "fastdns").lower() in ("openvpn", "ovpn", "app")
    auth_line = ""
    if direct:
        with db() as conn:
            row = conn.execute(
                "SELECT username, password_hash FROM clients WHERE cn=?", (cn,)
            ).fetchone()
        has_auth = bool(row and (row["username"] or "") and (row["password_hash"] or ""))
        remote = f"{ip} {OVPN_AUTH_PORT if has_auth else OVPN_DIRECT_PORT}"
        if has_auth:
            auth_line = "auth-user-pass\n"
    else:
        remote = "127.0.0.1 8080"
    lines = [
        "client",
        "dev tun",
        "proto udp",
        f"remote {remote}",
        "nobind",
        "persist-key",
        "persist-tun",
        "remote-cert-tls server",
        "tun-mtu 1300",
        "mssfix 1320",
        "replay-window 1024 30",
        "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
        "auth SHA512",
        "compress lz4-v2",
        f"route {ip} 255.255.255.255 net_gateway",
    ]
    if auth_line:
        lines.append(auth_line.strip())
    lines.append("verb 3")
    return (
        "\n".join(lines)
        + "\n\n"
        + f"<ca>\n{ca}\n</ca>\n\n"
        + f"<cert>\n{cert}\n</cert>\n\n"
        + f"<key>\n{key}\n</key>\n\n"
        + f"<tls-crypt>\n{ta}\n</tls-crypt>\n"
    )


def online_counts():
    counts = {}
    for r in parse_status() or []:
        cn = r["cn"]
        if CN_RE.match(cn):
            counts[cn] = counts.get(cn, 0) + 1
    return counts


def online_sessions():
    rows = parse_status() or []
    names = {}
    with db() as conn:
        for row in conn.execute("SELECT cn, name FROM clients").fetchall():
            names[row["cn"]] = row["name"]
    counts = {}
    for r in rows:
        cn = r["cn"]
        if CN_RE.match(cn):
            counts[cn] = counts.get(cn, 0) + 1
    sessions = []
    for r in rows:
        cn = r["cn"]
        if not CN_RE.match(cn):
            continue
        sessions.append(
            {
                "cn": cn,
                "name": names.get(cn, cn),
                "real_address": r["real"],
                "virtual_address": r["virtual"],
                "rx_bytes": r["rx"],
                "tx_bytes": r["tx"],
                "connected_since": r["connected"],
                "devices": counts.get(cn, 1),
            }
        )
    return sessions


def row_to_client(row, active_devices=None):
    cn = row["cn"]
    rx = int(row["rx_bytes"])
    tx = int(row["tx_bytes"])
    return {
        "cn": cn,
        "name": row["name"],
        "remark": row["remark"],
        "enabled": bool(row["enabled"]),
        "online": bool(row["online"]),
        "rx_bytes": rx,
        "tx_bytes": tx,
        "used_bytes": rx + tx,
        "data_limit_bytes": int(row["data_limit_bytes"] or 0),
        "expires_at": int(row["expires_at"] or 0),
        "device_limit": int(row["device_limit"] or 0),
        "stop_reason": row["stop_reason"] or "",
        "username": (row["username"] if "username" in row.keys() else "") or "",
        "has_password": bool((row["password_hash"] if "password_hash" in row.keys() else "") or ""),
        "group_name": ((row["group_name"] if "group_name" in row.keys() else "") or "MKGNPC"),
        "active_devices": int(active_devices or 0),
        "real_address": row["real_address"],
        "virtual_address": row["virtual_address"],
        "last_seen": int(row["last_seen"]),
        "created_at": int(row["created_at"]),
        "legacy": bool(row["legacy"]),
        "profile_ready": client_cert_paths(cn) is not None,
    }


def list_clients():
    counts = online_counts()
    with db() as conn:
        rows = conn.execute("SELECT * FROM clients").fetchall()
    clients = []
    for row in rows:
        client = row_to_client(row, counts.get(row["cn"], 0))
        client["online"] = client["active_devices"] > 0
        clients.append(client)
    clients.sort(
        key=lambda c: (0 if c["online"] else 1, 0 if c["legacy"] else 1, c["created_at"])
    )
    return clients


def get_client(cn):
    counts = online_counts()
    with db() as conn:
        row = conn.execute("SELECT * FROM clients WHERE cn=?", (cn,)).fetchone()
    if not row:
        return None
    client = row_to_client(row, counts.get(cn, 0))
    client["online"] = client["active_devices"] > 0
    return client


def cpu_percent():
    try:
        with open("/proc/stat", "r", encoding="utf-8") as fh:
            parts = fh.readline().split()
        vals = [int(x) for x in parts[1:9]]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        total = sum(vals)
        with STATS_LOCK:
            last_total = _CPU_LAST["total"]
            last_idle = _CPU_LAST["idle"]
            _CPU_LAST["total"] = total
            _CPU_LAST["idle"] = idle
        if last_total and total > last_total:
            pct = (1.0 - (idle - last_idle) / float(total - last_total)) * 100.0
        else:
            pct = (1.0 - idle / float(total)) * 100.0 if total else 0.0
        return round(max(0.0, min(100.0, pct)), 1)
    except Exception:
        return 0.0


def meminfo_bytes():
    info = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                key, _, rest = line.partition(":")
                bits = rest.strip().split()
                if bits:
                    info[key] = int(bits[0]) * 1024
    except Exception:
        pass
    return info


def net_speeds():
    try:
        rx = tx = 0
        with open("/proc/net/dev", "r", encoding="utf-8") as fh:
            lines = fh.readlines()[2:]
        for line in lines:
            if ":" not in line:
                continue
            iface, data = line.split(":", 1)
            if iface.strip() == "lo":
                continue
            parts = data.split()
            if len(parts) >= 9:
                rx += int(parts[0])
                tx += int(parts[8])
        now = time.time()
        with STATS_LOCK:
            last = dict(_NET_LAST)
            _NET_LAST.update(t=now, rx=rx, tx=tx)
        if last["t"] and now > last["t"]:
            dt = now - last["t"]
            return max(0, int((tx - last["tx"]) / dt)), max(0, int((rx - last["rx"]) / dt))
    except Exception:
        pass
    return 0, 0


def proc_conn_counts():
    def count_lines(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return max(0, sum(1 for _ in fh) - 1)
        except Exception:
            return 0
    return (
        count_lines("/proc/net/tcp") + count_lines("/proc/net/tcp6"),
        count_lines("/proc/net/udp") + count_lines("/proc/net/udp6"),
    )


def local_ips():
    now = time.time()
    with STATS_LOCK:
        if _LOCAL_IP_CACHE["ips"] and now - _LOCAL_IP_CACHE["t"] < 30:
            return list(_LOCAL_IP_CACHE["ips"])
    ips = []
    try:
        out = subprocess.check_output(["hostname", "-I"], timeout=2, text=True)
        ips = [ip for ip in out.split() if ip and not ip.startswith("127.")]
    except Exception:
        pass
    with STATS_LOCK:
        _LOCAL_IP_CACHE["t"] = now
        _LOCAL_IP_CACHE["ips"] = ips
    return ips


def xui_stats():
    # 3x-UI has been retired — MKGNPC uses its native v2_inbounds/v2_clients tables.
    return 0, 0


def system_stats():
    mem = meminfo_bytes()
    ram_total = int(mem.get("MemTotal", 0))
    ram_avail = int(mem.get("MemAvailable", mem.get("MemFree", 0) + mem.get("Buffers", 0) + mem.get("Cached", 0)))
    ram_used = max(0, ram_total - ram_avail)
    swap_total = int(mem.get("SwapTotal", 0))
    swap_used = max(0, swap_total - int(mem.get("SwapFree", 0)))
    try:
        disk = shutil.disk_usage("/")
        disk_used, disk_total = int(disk.used), int(disk.total)
    except Exception:
        disk_used = disk_total = 0
    try:
        load1, load5, load15 = os.getloadavg()
    except Exception:
        load1 = load5 = load15 = 0.0
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as fh:
            uptime = int(float(fh.read().split()[0]))
    except Exception:
        uptime = 0
    up_speed, down_speed = net_speeds()
    tcp_conns, udp_conns = proc_conn_counts()
    panel_ram = 0
    threads = 0
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    panel_ram = int(line.split()[1]) * 1024
                elif line.startswith("Threads:"):
                    threads = int(line.split()[1])
    except Exception:
        pass
    xui_clients, xui_inbounds = xui_stats()
    return {
        "cpu_percent": cpu_percent(),
        "cpu_cores": os.cpu_count() or 1,
        "ram_percent": round(ram_used * 100.0 / ram_total, 1) if ram_total else 0.0,
        "ram_used": ram_used,
        "ram_total": ram_total,
        "swap_percent": round(swap_used * 100.0 / swap_total, 1) if swap_total else 0.0,
        "swap_used": swap_used,
        "swap_total": swap_total,
        "disk_percent": round(disk_used * 100.0 / disk_total, 1) if disk_total else 0.0,
        "disk_used": disk_used,
        "disk_total": disk_total,
        "load1": round(load1, 2),
        "load5": round(load5, 2),
        "load15": round(load15, 2),
        "uptime": uptime,
        "up_speed": up_speed,
        "down_speed": down_speed,
        "tcp_conns": tcp_conns,
        "udp_conns": udp_conns,
        "local_ips": local_ips(),
        "panel_ram": panel_ram,
        "threads": threads,
        "xui_clients": xui_clients,
        "xui_inbounds": xui_inbounds,
    }


def overview_data(session):
    clients = list_clients()
    sessions = online_sessions()
    unique_online = {s["cn"] for s in sessions}
    total_clients = len(clients)
    online = len(unique_online)
    rx = sum(c["rx_bytes"] for c in clients)
    tx = sum(c["tx_bytes"] for c in clients)
    cfg = config()
    return {
        "ok": True,
        "csrf": session["csrf"],
        "user": session["user"],
        "system": system_stats(),
        "total_inbounds": len({c["group_name"] for c in clients}),
        "auth_clients": sum(1 for c in clients if c["has_password"]),
        "panel_name": "MKGNPC Panel" if cfg.get("panel_name") in (None, "", "FastDNS Panel") else cfg.get("panel_name"),
        "public_ip": cfg.get("public_ip", ""),
        "panel_port": int(cfg.get("port", 8073)),
        "fastdns_active": service_active("fastdns"),
        "openvpn_active": service_active("openvpn-server@fastdns"),
        "openvpn_auth_active": service_active("openvpn-server@fastdns-auth"),
        "total_clients": total_clients,
        "online_clients": online,
        "online_sessions_count": len(sessions),
        "total_rx": rx,
        "total_tx": tx,
        "hostname": socket.gethostname(),
    }


def kill_client_mgmt(cn):
    if not CN_RE.match(cn or ""):
        return False
    killed = False
    for port in (MGMT_PORT, MGMT_PORT_AUTH):
        try:
            sock = socket.create_connection((MGMT_HOST, port), timeout=1.5)
            sock.settimeout(0.6)
            try:
                sock.recv(4096)
            except Exception:
                pass
            sock.sendall(f"kill {cn}\n".encode("utf-8"))
            time.sleep(0.2)
            try:
                sock.recv(4096)
            except Exception:
                pass
            sock.close()
            killed = True
        except Exception as exc:
            log(f"management kill failed for {cn} on {port}: {exc}")
    return killed


def parse_limit_int(value, default, low, high, label):
    try:
        number = int(value if value is not None and value != "" else default)
    except (TypeError, ValueError):
        raise PanelError(f"{label} must be a number")
    if number < low or number > high:
        raise PanelError(f"{label} must be between {low} and {high}")
    return number


def parse_expire_days(value):
    return parse_limit_int(value, 0, 0, 36500, "Expiry days")


def expiry_from_days(days):
    return int(time.time()) + days * 86400 if days > 0 else 0


def create_client(data):
    name = clean_text(data.get("name"), 60)
    cn = clean_text(data.get("cn"), 48)
    remark = clean_text(data.get("remark"), 120)
    group_name = clean_text(data.get("group_name"), 80) or "MKGNPC"
    if not cn:
        cn = "c" + secrets.token_hex(4)
    if not CN_RE.match(cn):
        raise PanelError("Username/CN must be 1-48 chars: letters, numbers, . _ -")
    if cn in ("server", "ca"):
        raise PanelError("Reserved client name")
    if not name:
        name = cn
    data_limit = parse_limit_int(data.get("data_limit_bytes"), 0, 0, 10**15, "Data limit")
    device_limit = parse_limit_int(data.get("device_limit"), 0, 0, 10000, "Device limit")
    if data.get("expires_at") is not None and data.get("expires_at") != "":
        expires_at = parse_limit_int(data.get("expires_at"), 0, 0, 10**12, "Expiry")
    else:
        expires_at = expiry_from_days(parse_expire_days(data.get("expire_days")))
    username = clean_text(data.get("username"), 64)
    password = str(data.get("password") or "")
    password_hash = ""
    if password:
        if len(password) < 4 or len(password) > 128 or any(ch in password for ch in ("\n", "\r", "\x00")):
            raise PanelError("OpenVPN password must be 4-128 characters, no line breaks")
        if not username:
            username = cn
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$", username):
            raise PanelError("OpenVPN username must be 1-64 chars: letters, numbers, . _ - @")
        with db() as conn:
            dup = conn.execute(
                "SELECT cn FROM clients WHERE lower(username)=lower(?) LIMIT 1", (username,)
            ).fetchone()
        if dup:
            raise PanelError("OpenVPN username is already used by another client")
        password_hash = hash_password(password)
    elif username:
        raise PanelError("Enter an OpenVPN password or leave username blank")
    with WRITE_LOCK:
        if get_client(cn) or client_cert_paths(cn):
            raise PanelError("Client already exists")
        env = os.environ.copy()
        env.pop("EASYRSA_REQ_CN", None)
        env.pop("EASYRSA_REQ_CN_ALT", None)
        env["EASYRSA_BATCH"] = "1"
        try:
            proc = subprocess.run(
                ["./easyrsa", "--batch", "build-client-full", cn, "nopass"],
                cwd=EASYRSA_DIR,
                env=env,
                capture_output=True,
                text=True,
                timeout=90,
            )
        except subprocess.TimeoutExpired:
            raise PanelError("Easy-RSA timed out")
        if proc.returncode != 0 or client_cert_paths(cn) is None:
            tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-3:]
            raise PanelError("Certificate creation failed: " + " ".join(tail)[:200])
        set_ccd_disabled(cn, False)
        with db() as conn:
            conn.execute(
                "INSERT INTO clients(cn,name,remark,enabled,online,rx_bytes,tx_bytes,created_at,legacy,"
                "data_limit_bytes,expires_at,device_limit,stop_reason,username,password_hash,group_name) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (cn, name, remark, 1, 0, 0, 0, int(time.time()), 0, data_limit, expires_at, device_limit, "", username, password_hash, group_name),
            )
        return get_client(cn)


def update_client(data):
    cn = clean_text(data.get("cn"), 64)
    if not CN_RE.match(cn):
        raise PanelError("Invalid client CN")
    with WRITE_LOCK:
        row = get_client(cn)
        if not row:
            raise PanelError("Client not found")
        name = clean_text(data.get("name"), 60) or row["name"]
        remark = clean_text(data.get("remark"), 120)
        group_name = clean_text(data.get("group_name"), 80) or row.get("group_name") or "MKGNPC"
        data_limit = parse_limit_int(
            data.get("data_limit_bytes"), row["data_limit_bytes"], 0, 10**15, "Data limit"
        )
        device_limit = parse_limit_int(
            data.get("device_limit"), row["device_limit"], 0, 10000, "Device limit"
        )
        expires_at = row["expires_at"]
        if not data.get("expiry_unchanged"):
            expires_at = expiry_from_days(parse_expire_days(data.get("expire_days")))
        reset_usage = bool(data.get("reset_usage"))
        with db() as conn:
            raw = conn.execute(
                "SELECT username, password_hash FROM clients WHERE cn=?", (cn,)
            ).fetchone()
            cur_username = (raw["username"] if raw else "") or ""
            cur_hash = (raw["password_hash"] if raw else "") or ""
            new_username = clean_text(data.get("username"), 64)
            new_password = str(data.get("password") or "")
            clear_credentials = bool(data.get("clear_credentials"))
            final_username, final_hash = cur_username, cur_hash
            if clear_credentials:
                final_username, final_hash = "", ""
            elif new_password:
                if len(new_password) < 4 or len(new_password) > 128 or any(ch in new_password for ch in ("\n", "\r", "\x00")):
                    raise PanelError("OpenVPN password must be 4-128 characters, no line breaks")
                final_username = new_username or cur_username or cn
                if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$", final_username):
                    raise PanelError("OpenVPN username must be 1-64 chars: letters, numbers, . _ - @")
                final_hash = hash_password(new_password)
            elif new_username != cur_username:
                if new_username:
                    if not cur_hash:
                        raise PanelError("Enter an OpenVPN password for this username")
                    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$", new_username):
                        raise PanelError("OpenVPN username must be 1-64 chars: letters, numbers, . _ - @")
                    final_username = new_username
                else:
                    final_username, final_hash = "", ""
            if final_username:
                dup = conn.execute(
                    "SELECT cn FROM clients WHERE lower(username)=lower(?) AND cn<>? LIMIT 1",
                    (final_username, cn),
                ).fetchone()
                if dup:
                    raise PanelError("OpenVPN username is already used by another client")
            conn.execute(
                "UPDATE clients SET name=?, remark=?, group_name=?, data_limit_bytes=?, expires_at=?, device_limit=?, username=?, password_hash=? WHERE cn=?",
                (name, remark, group_name, data_limit, expires_at, device_limit, final_username, final_hash, cn),
            )
            if reset_usage:
                conn.execute("UPDATE clients SET rx_bytes=0, tx_bytes=0 WHERE cn=?", (cn,))
        return get_client(cn)


def set_client_enabled(cn, enabled):
    cn = clean_text(cn, 64)
    if not CN_RE.match(cn):
        raise PanelError("Invalid client CN")
    with WRITE_LOCK:
        client = get_client(cn)
        if not client:
            raise PanelError("Client not found")
        if enabled:
            now = int(time.time())
            if client["expires_at"] > 0 and now >= client["expires_at"]:
                raise PanelError("Client expired — update expiry before Run")
            if client["data_limit_bytes"] > 0 and client["used_bytes"] >= client["data_limit_bytes"]:
                raise PanelError("Data limit reached — increase limit or reset usage before Run")
        set_ccd_disabled(cn, not enabled)
        with db() as conn:
            conn.execute(
                "UPDATE clients SET enabled=?, stop_reason=?, "
                "online=CASE WHEN ?=0 THEN 0 ELSE online END WHERE cn=?",
                (1 if enabled else 0, "" if enabled else "Stopped", 1 if enabled else 0, cn),
            )
        if not enabled:
            kill_client_mgmt(cn)
        return get_client(cn)


def connect_check(cn):
    """OpenVPN client-connect gate: returns 0 to allow, 1 to reject."""
    if not CN_RE.match(cn or ""):
        return 1
    try:
        if ccd_disabled(cn):
            return 1
        if not os.path.isfile(DB_FILE):
            return 0
        with db() as conn:
            row = conn.execute("SELECT * FROM clients WHERE cn=?", (cn,)).fetchone()
        if not row or not int(row["enabled"]):
            return 1
        now = int(time.time())
        if int(row["expires_at"] or 0) > 0 and now >= int(row["expires_at"]):
            return 1
        if int(row["data_limit_bytes"] or 0) > 0 and (
            int(row["rx_bytes"]) + int(row["tx_bytes"])
        ) >= int(row["data_limit_bytes"]):
            return 1
        device_limit = int(row["device_limit"] or 0)
        if device_limit > 0 and online_counts().get(cn, 0) >= device_limit:
            return 1
        return 0
    except Exception as exc:
        log(f"connect-check error for {cn}: {exc}")
        return 1


def auth_check_file(path):
    """OpenVPN auth-user-pass-verify gate (via-file): 0 allow, 1 reject."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
        username = lines[0].strip() if lines else ""
        password = lines[1] if len(lines) > 1 else ""
        if not username or not password:
            return 1
        if not os.path.isfile(DB_FILE):
            return 1
        with db() as conn:
            row = conn.execute(
                "SELECT * FROM clients WHERE username<>'' AND lower(username)=lower(?) LIMIT 1",
                (username,),
            ).fetchone()
        if not row or not row["password_hash"]:
            log(f"auth-check rejected unknown user {username}")
            return 1
        if not verify_password(password, row["password_hash"]):
            log(f"auth-check rejected wrong password for {username}")
            return 1
        cn = row["cn"]
        if ccd_disabled(cn) or not int(row["enabled"]):
            return 1
        now = int(time.time())
        if int(row["expires_at"] or 0) > 0 and now >= int(row["expires_at"]):
            return 1
        if int(row["data_limit_bytes"] or 0) > 0 and (
            int(row["rx_bytes"]) + int(row["tx_bytes"])
        ) >= int(row["data_limit_bytes"]):
            return 1
        device_limit = int(row["device_limit"] or 0)
        if device_limit > 0 and online_counts().get(cn, 0) >= device_limit:
            return 1
        return 0
    except Exception as exc:
        log(f"auth-check error: {exc}")
        return 1


def xui_db_path():
    for path in XUI_DBS:
        if os.path.isfile(path):
            return path
    return ""


def xui_clean_name(value):
    text = re.sub(r"[\u200b\u200c\u200d\ufeff]", "", str(value or ""))
    return clean_text(text, 120)


def xui_slug(name):
    normalized = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii")
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", normalized)
    slug = re.sub(r"_{2,}", "_", slug).strip("._-")
    if not slug:
        slug = "mkg_" + hashlib.sha1(name.encode("utf-8")).hexdigest()[:10]
    if not re.match(r"^[A-Za-z0-9]", slug):
        slug = "mkg_" + slug
    return (slug[:48].strip("._-") or "mkg_" + secrets.token_hex(4))


def xui_entries():
    db_path = xui_db_path()
    if not db_path:
        return []
    entries = {}
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT id, remark, port, protocol, settings FROM inbounds").fetchall()
        conn.close()
    except Exception as exc:
        log(f"3x-UI read failed: {exc}")
        return []
    for row in rows:
        try:
            settings = json.loads(row["settings"] or "{}")
        except Exception:
            continue
        for client in settings.get("clients") or []:
            if not isinstance(client, dict):
                continue
            name = xui_clean_name(client.get("email") or "")
            if not name or len(name) < 2:
                continue
            if name in entries:
                continue
            expiry = int(client.get("expiryTime") or 0)
            entries[name] = {
                "name": name,
                "inbound": clean_text(row["remark"] or "", 120),
                "port": int(row["port"] or 0),
                "protocol": clean_text(row["protocol"] or "", 20),
                "limit_ip": max(0, int(client.get("limitIp") or 0)),
                "expires_at": max(0, expiry // 1000) if expiry > 0 else 0,
                "data_limit_bytes": max(0, int(client.get("totalGB") or 0)),
                "enabled": bool(client.get("enable", True)),
            }
    result = list(entries.values())
    for entry in result:
        normalized = unicodedata.normalize("NFKC", entry["name"]).upper()
        entry["auto"] = any(word in normalized for word in XUI_AUTO_KEYWORDS)
    return result


def xui_plan():
    entries = xui_entries()
    with db() as conn:
        rows = conn.execute("SELECT cn, name FROM clients").fetchall()
    existing_names = {xui_clean_name(r["name"]): r["cn"] for r in rows}
    used_cns = {r["cn"] for r in rows}
    try:
        for cert in glob.glob(os.path.join(EASYRSA_DIR, "pki", "issued", "*.crt")):
            used_cns.add(os.path.splitext(os.path.basename(cert))[0])
    except Exception:
        pass
    for entry in entries:
        existing_cn = existing_names.get(entry["name"])
        if existing_cn:
            entry["cn"] = existing_cn
            entry["exists"] = True
            continue
        base = xui_slug(entry["name"])
        cn = base
        if cn in used_cns or cn in ("server", "ca") or not CN_RE.match(cn):
            digest = hashlib.sha1(entry["name"].encode("utf-8")).hexdigest()[:6]
            cn = (base[:40] + "_" + digest)[:48]
        while cn in used_cns or cn in ("server", "ca") or not CN_RE.match(cn):
            cn = "mkg_" + hashlib.sha1((entry["name"] + cn).encode("utf-8")).hexdigest()[:12]
        used_cns.add(cn)
        entry["cn"] = cn
        entry["exists"] = False
    return entries


def xui_create_entry(entry):
    group_label = ("3x-UI · " + (entry["inbound"] or entry["protocol"]))[:80]
    client = create_client(
        {
            "name": entry["name"],
            "cn": entry["cn"],
            "remark": group_label,
            "group_name": group_label,
            "data_limit_bytes": entry["data_limit_bytes"],
            "device_limit": entry["limit_ip"],
            "expires_at": entry["expires_at"],
        }
    )
    log(f"3x-UI import created {client['cn']} ({entry['name']})")
    return client


def xui_import(names=None, auto_only=False):
    plan = xui_plan()
    wanted = set(names or [])
    targets = []
    for entry in plan:
        if entry.get("exists"):
            continue
        if auto_only and not entry.get("auto"):
            continue
        if wanted and entry["name"] not in wanted:
            continue
        targets.append(entry)
    if names and len(wanted) > 25:
        raise PanelError("Select at most 25 clients per import")
    created, failed, skipped = [], [], []
    for entry in targets[:25]:
        try:
            client = xui_create_entry(entry)
            created.append({"cn": client["cn"], "name": client["name"]})
        except Exception as exc:
            failed.append({"name": entry["name"], "error": str(exc)})
    if len(targets) > 25:
        skipped = [e["name"] for e in targets[25:]]
    return {
        "ok": True,
        "created": created,
        "failed": failed,
        "skipped": skipped,
        "remaining": max(0, len(targets) - 25),
    }


def xui_import_job_status():
    with XUI_IMPORT_JOB_LOCK:
        return dict(XUI_IMPORT_JOB)


def xui_import_all_worker(targets):
    try:
        for idx, entry in enumerate(targets):
            with XUI_IMPORT_JOB_LOCK:
                XUI_IMPORT_JOB["current"] = entry["name"]
            try:
                xui_create_entry(entry)
                with XUI_IMPORT_JOB_LOCK:
                    XUI_IMPORT_JOB["created"] += 1
            except Exception as exc:
                log(f"3x-UI import-all failed {entry.get('name')}: {exc}")
                with XUI_IMPORT_JOB_LOCK:
                    XUI_IMPORT_JOB["failed"] += 1
            with XUI_IMPORT_JOB_LOCK:
                XUI_IMPORT_JOB["processed"] = idx + 1
                XUI_IMPORT_JOB["remaining"] = max(0, len(targets) - (idx + 1))
    except Exception as exc:
        with XUI_IMPORT_JOB_LOCK:
            XUI_IMPORT_JOB["error"] = str(exc)
    finally:
        with XUI_IMPORT_JOB_LOCK:
            XUI_IMPORT_JOB["running"] = False
            XUI_IMPORT_JOB["remaining"] = 0
            XUI_IMPORT_JOB["current"] = ""
            XUI_IMPORT_JOB["finished_at"] = int(time.time())


def xui_import_all_start():
    plan = xui_plan()
    targets = [e for e in plan if not e.get("exists")]
    with XUI_IMPORT_JOB_LOCK:
        if XUI_IMPORT_JOB.get("running"):
            return {"ok": True, "already": True, "status": dict(XUI_IMPORT_JOB)}
        if not targets:
            XUI_IMPORT_JOB.update({"running": False, "total": 0, "processed": 0, "created": 0, "failed": 0,
                                   "remaining": 0, "current": "", "error": "", "started_at": int(time.time()),
                                   "finished_at": int(time.time())})
            return {"ok": True, "nothing": True, "status": dict(XUI_IMPORT_JOB)}
        XUI_IMPORT_JOB.update({"running": True, "total": len(targets), "processed": 0, "created": 0, "failed": 0,
                               "remaining": len(targets), "current": "", "error": "", "started_at": int(time.time()),
                               "finished_at": 0})
        snapshot = dict(XUI_IMPORT_JOB)
        threading.Thread(target=xui_import_all_worker, args=(targets,), name="xui-import-all", daemon=True).start()
        return {"ok": True, "started": True, "status": snapshot}


def xui_xray_bin():
    for pattern in ("/usr/local/x-ui/bin/xray-*", "/usr/bin/xray", "/usr/local/bin/xray"):
        for path in glob.glob(pattern):
            if os.path.isfile(path) and os.access(path, os.X_OK) and not path.endswith(".dat"):
                return path
    return ""


def xui_xray_api_addr():
    try:
        with open(XUI_XRAY_CONFIG, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
        for inbound in cfg.get("inbounds") or []:
            if inbound.get("tag") == "api" or inbound.get("protocol") == "dokodemo-door":
                listen = inbound.get("listen") or "127.0.0.1"
                port = inbound.get("port")
                if port:
                    return f"{listen}:{port}"
    except Exception:
        pass
    return XUI_XRAY_API_FALLBACK


def xui_web_cert_domain(db_path):
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
        row = conn.execute("SELECT value FROM settings WHERE key='webCertFile'").fetchone()
        conn.close()
        value = str(row[0] or "") if row else ""
        match = re.search(r"/cert/([^/]+)/", value)
        if match:
            return match.group(1)
    except Exception:
        pass
    return ""


def xui_active_tags(force=False):
    now = time.time()
    if not force:
        with STATS_LOCK:
            tags = _XUI_ACTIVE_CACHE.get("tags")
            if tags is not None and now - _XUI_ACTIVE_CACHE.get("t", 0) < 20:
                return set(tags)
    xbin = xui_xray_bin()
    if not xbin:
        return None
    try:
        proc = subprocess.run(
            [xbin, "api", "lsi", "--server=" + xui_xray_api_addr()],
            capture_output=True,
            text=True,
            timeout=8,
        )
        if proc.returncode != 0:
            return None
        data = json.loads(proc.stdout or "{}")
        tags = {str(ib.get("tag")) for ib in (data.get("inbounds") or []) if ib.get("tag")}
        with STATS_LOCK:
            _XUI_ACTIVE_CACHE["t"] = now
            _XUI_ACTIVE_CACHE["tags"] = list(tags)
        return tags
    except Exception:
        return None


def v2ray_meta(row, cert_domain, public_ip):
    try:
        st = json.loads(row["stream_settings"] or "{}")
    except Exception:
        st = {}
    network = str(st.get("network") or "tcp").lower()
    security = str(st.get("security") or "none").lower()
    tls = st.get("tlsSettings") if isinstance(st.get("tlsSettings"), dict) else {}
    grpc = st.get("grpcSettings") if isinstance(st.get("grpcSettings"), dict) else {}
    ws = st.get("wsSettings") if isinstance(st.get("wsSettings"), dict) else {}
    server_name = str(tls.get("serverName") or "").strip()
    sni = server_name or cert_domain or public_ip
    address = ""
    port = int(row["port"] or 0)
    ext = st.get("externalProxy") or []
    if isinstance(ext, list) and ext and isinstance(ext[0], dict):
        address = str(ext[0].get("dest") or "")
        if ext[0].get("port"):
            port = int(ext[0].get("port"))
    if not address:
        if security in ("tls", "reality"):
            address = sni
        elif network == "ws" and ws.get("host"):
            address = str(ws.get("host")).split(",")[0].strip()
        else:
            address = public_ip
    alpn_list = tls.get("alpn") if isinstance(tls.get("alpn"), list) else []
    tls_settings = tls.get("settings") if isinstance(tls.get("settings"), dict) else {}
    return {
        "remark": xui_clean_name(row["remark"] or ""),
        "port": port,
        "protocol": str(row["protocol"] or "").lower(),
        "tag": str(row["tag"] or f"inbound-{row['port']}"),
        "network": network,
        "security": security,
        "sni": sni,
        "address": address,
        "service_name": str(grpc.get("serviceName") or ""),
        "authority": str(grpc.get("authority") or ""),
        "multi_mode": bool(grpc.get("multiMode", False)),
        "path": str(ws.get("path") or ""),
        "host": str(ws.get("host") or ""),
        "alpn": ",".join(str(x) for x in alpn_list) if alpn_list else ("h2,http/1.1" if network == "grpc" else ""),
        "fingerprint": str(tls_settings.get("fingerprint") or ""),
    }


def v2ray_share_link(meta, protocol, client_uuid, name, flow=""):
    address = meta.get("address") or ""
    port = int(meta.get("port") or 0)
    if not address or not port or not client_uuid:
        return ""
    network = meta.get("network") or "tcp"
    security = meta.get("security") or "none"
    remark = meta.get("remark") or ""
    fragment = (remark + " · " + name) if remark and name else (name or remark or "V2Ray")
    params = {"type": network, "security": security}
    if network == "grpc":
        if meta.get("service_name"):
            params["serviceName"] = meta["service_name"]
        params["mode"] = "multi" if meta.get("multi_mode") else "gun"
        if meta.get("authority"):
            params["authority"] = meta["authority"]
    elif network == "ws":
        params["path"] = meta.get("path") or "/"
        if meta.get("host"):
            params["host"] = meta["host"]
    if security in ("tls", "reality"):
        if meta.get("sni"):
            params["sni"] = meta["sni"]
        if meta.get("alpn"):
            params["alpn"] = meta["alpn"]
        if meta.get("fingerprint"):
            params["fp"] = meta["fingerprint"]
    if protocol == "vless":
        params["encryption"] = "none"
        if flow:
            params["flow"] = flow
        query = urlencode(params)
        return f"vless://{quote(client_uuid, safe='')}@{address}:{port}?{query}#{quote(fragment)}"
    if protocol == "trojan":
        query = urlencode(params)
        return f"trojan://{quote(client_uuid, safe='')}@{address}:{port}?{query}#{quote(fragment)}"
    if protocol == "vmess":
        doc = {
            "v": "2",
            "ps": fragment,
            "add": address,
            "port": str(port),
            "id": client_uuid,
            "aid": "0",
            "scy": "auto",
            "net": network,
            "type": "none",
            "host": meta.get("host") if network == "ws" else "",
            "path": (meta.get("path") if network == "ws" else (meta.get("service_name") if network == "grpc" else "")),
            "tls": "tls" if security == "tls" else "",
            "sni": meta.get("sni") if security in ("tls", "reality") else "",
            "alpn": meta.get("alpn") if security in ("tls", "reality") else "",
        }
        raw = json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return "vmess://" + base64.b64encode(raw).decode("ascii")
    return ""


def xui_v2ray_inbounds():
    db_path = xui_db_path()
    if not db_path:
        return []
    cert_domain = xui_web_cert_domain(db_path)
    public_ip = str(config().get("public_ip") or "")
    active_tags = xui_active_tags()
    stats = {}
    norm_stats = {}
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=8)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM inbounds ORDER BY id").fetchall()
        try:
            for tr in conn.execute(
                "SELECT inbound_id, email, up, down, enable, expiry_time, total FROM client_traffics"
            ):
                item = {
                    "up": int(tr["up"] or 0),
                    "down": int(tr["down"] or 0),
                    "enable": bool(tr["enable"]),
                    "expiry_time": int(tr["expiry_time"] or 0),
                    "total": int(tr["total"] or 0),
                }
                stats[(int(tr["inbound_id"]), str(tr["email"] or ""))] = item
                norm_stats[(int(tr["inbound_id"]), xui_clean_name(tr["email"] or "").lower())] = item
        except Exception:
            stats = {}
            norm_stats = {}
        conn.close()
    except Exception as exc:
        log(f"V2Ray DB read failed: {exc}")
        return []
    result = []
    for row in rows:
        protocol = str(row["protocol"] or "").lower()
        try:
            settings = json.loads(row["settings"] or "{}")
        except Exception:
            settings = {}
        meta = v2ray_meta(row, cert_domain, public_ip)
        clients = []
        for client in settings.get("clients") or []:
            if not isinstance(client, dict):
                continue
            raw_email = str(client.get("email") or "")
            name = xui_clean_name(raw_email)
            client_uuid = str(client.get("id") or client.get("password") or "")
            if not name and not client_uuid:
                continue
            tr = stats.get((int(row["id"]), raw_email)) or norm_stats.get((int(row["id"]), name.lower())) or {}
            expiry_ms = int(client.get("expiryTime") or tr.get("expiry_time") or 0)
            total_bytes = int(client.get("totalGB") or tr.get("total") or 0)
            flow = str(client.get("flow") or "")
            link = v2ray_share_link(meta, protocol, client_uuid, name, flow)
            clients.append(
                {
                    "email": raw_email,
                    "name": name,
                    "uuid": client_uuid,
                    "enabled": bool(client.get("enable", tr.get("enable", True))),
                    "expiry_ms": expiry_ms,
                    "total_bytes": total_bytes,
                    "limit_ip": int(client.get("limitIp") or client.get("ipLimit") or 0),
                    "flow": flow,
                    "up": int(tr.get("up") or 0),
                    "down": int(tr.get("down") or 0),
                    "link": link,
                }
            )
        active = True if active_tags is None else (meta["tag"] in active_tags)
        result.append(
            {
                "id": int(row["id"]),
                "remark": meta["remark"],
                "port": meta["port"],
                "protocol": protocol,
                "tag": meta["tag"],
                "network": meta["network"],
                "security": meta["security"],
                "sni": meta["sni"],
                "address": meta["address"],
                "service_name": meta["service_name"],
                "path": meta["path"],
                "host": meta["host"],
                "active": active,
                "clients": clients,
                "client_count": len(clients),
                "up": sum(c["up"] for c in clients),
                "down": sum(c["down"] for c in clients),
            }
        )
    result.sort(key=lambda x: (0 if x["active"] else 1, x["id"]))
    return result


def backup_xui_db(db_path):
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    dst_path = f"{BACKUP_DIR}/x-ui.db.before-v2ray-{stamp}.db"
    try:
        src = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
        dst = sqlite3.connect(dst_path)
        src.backup(dst)
        dst.close()
        src.close()
        os.chmod(dst_path, 0o600)
    except Exception as exc:
        log(f"x-ui backup failed: {exc}")
        return ""
    old = sorted(glob.glob(f"{BACKUP_DIR}/x-ui.db.before-v2ray-*.db"))
    for stale in old[:-10]:
        try:
            os.unlink(stale)
        except OSError:
            pass
    return dst_path


def xui_xray_adu(meta, email, client_uuid, flow):
    xbin = xui_xray_bin()
    if not xbin:
        return False, "Xray binary not found"
    proto = meta["protocol"]
    if proto == "vless":
        settings = {"clients": [{"id": client_uuid, "email": email, "flow": flow}], "decryption": "none"}
    elif proto == "vmess":
        settings = {"clients": [{"id": client_uuid, "email": email}]}
    elif proto == "trojan":
        settings = {"clients": [{"password": client_uuid, "email": email}]}
    else:
        return False, "Unsupported protocol"
    doc = {
        "inbounds": [
            {
                "tag": meta["tag"],
                "protocol": proto,
                "port": int(meta["port"]),
                "listen": "0.0.0.0",
                "settings": settings,
            }
        ]
    }
    tmp = f"/tmp/mkg-v2ray-adu-{secrets.token_hex(6)}.json"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        proc = subprocess.run(
            [xbin, "api", "adu", "--server=" + xui_xray_api_addr(), tmp],
            capture_output=True,
            text=True,
            timeout=12,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        ok = proc.returncode == 0 and ("Added 1 user" in out or "result: ok" in out)
        return ok, out[:400]
    except Exception as exc:
        return False, str(exc)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def xui_v2ray_create(data):
    db_path = xui_db_path()
    if not db_path:
        raise PanelError("3x-UI database not found")
    inbound_id = parse_limit_int(data.get("inbound_id"), 0, 1, 10**9, "Inbound")
    email = clean_text(data.get("email"), 48)
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$", email):
        raise PanelError("Client email must be 1-48 chars: letters, numbers, . _ -")
    protocol_uuid = clean_text(data.get("uuid"), 64) or str(uuidlib.uuid4())
    if not re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", protocol_uuid):
        raise PanelError("UUID format is invalid")
    expiry_days = parse_limit_int(data.get("expire_days"), 0, 0, 36500, "Expiry days")
    expiry_ms = int((time.time() + expiry_days * 86400) * 1000) if expiry_days > 0 else 0
    data_limit = parse_limit_int(data.get("data_limit_bytes"), 0, 0, 10**15, "Data limit")
    device_limit = parse_limit_int(data.get("device_limit"), 0, 0, 10000, "Device limit")
    public_ip = str(config().get("public_ip") or "")
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM inbounds WHERE id=?", (inbound_id,)).fetchone()
        if not row:
            raise PanelError("V2Ray inbound not found")
        protocol = str(row["protocol"] or "").lower()
        if protocol not in ("vless", "vmess", "trojan"):
            raise PanelError("Unsupported V2Ray protocol")
        meta = v2ray_meta(row, xui_web_cert_domain(db_path), public_ip)
    finally:
        conn.close()
    active_tags = xui_active_tags(force=True)
    if active_tags is None:
        raise PanelError("Xray API is not reachable")
    if meta["tag"] not in active_tags:
        raise PanelError("This inbound is not active in Xray (restart x-ui first)")
    backup_xui_db(db_path)
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM inbounds WHERE id=?", (inbound_id,)).fetchone()
        if not row:
            raise PanelError("V2Ray inbound not found")
        try:
            settings = json.loads(row["settings"] or "{}")
        except Exception:
            settings = {}
        clients = settings.get("clients") or []
        wanted = email.lower()
        for existing in clients:
            if isinstance(existing, dict) and xui_clean_name(existing.get("email") or "").lower() == wanted:
                raise PanelError("Client email already exists in this inbound")
        for other in conn.execute("SELECT id, settings FROM inbounds WHERE id<>?", (inbound_id,)):
            try:
                other_clients = json.loads(other["settings"] or "{}").get("clients") or []
            except Exception:
                other_clients = []
            for existing in other_clients:
                if isinstance(existing, dict) and xui_clean_name(existing.get("email") or "").lower() == wanted:
                    raise PanelError("This client email already exists in another inbound")
        sample = next((c for c in clients if isinstance(c, dict)), {})
        new_client = {
            "email": email,
            "enable": True,
            "expiryTime": expiry_ms,
            "limitIp": device_limit,
            "totalGB": data_limit,
            "subId": secrets.token_hex(8),
            "tgId": "",
        }
        if protocol == "trojan":
            new_client["password"] = protocol_uuid
        else:
            new_client["id"] = protocol_uuid
        if protocol == "vless":
            new_client["flow"] = ""
        if "comment" in sample or protocol == "vless":
            new_client["comment"] = ""
        if "reset" in sample or protocol == "vless":
            new_client["reset"] = 0
        clients.append(new_client)
        settings["clients"] = clients
        conn.execute(
            "UPDATE inbounds SET settings=? WHERE id=?",
            (json.dumps(settings, ensure_ascii=False), inbound_id),
        )
        conn.execute(
            "INSERT INTO client_traffics(inbound_id, enable, email, up, down, expiry_time, total, reset) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (inbound_id, 1, email, 0, 0, expiry_ms, data_limit, 0),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        conn.close()
        raise
    conn.close()
    ok, output = xui_xray_adu(meta, email, protocol_uuid, "")
    if not ok:
        rollback = sqlite3.connect(db_path, timeout=10)
        rollback.row_factory = sqlite3.Row
        try:
            rollback.execute("BEGIN IMMEDIATE")
            row = rollback.execute("SELECT settings FROM inbounds WHERE id=?", (inbound_id,)).fetchone()
            if row:
                try:
                    st = json.loads(row["settings"] or "{}")
                except Exception:
                    st = {}
                st["clients"] = [
                    c for c in (st.get("clients") or [])
                    if not (isinstance(c, dict) and str(c.get("email") or "") == email)
                ]
                rollback.execute(
                    "UPDATE inbounds SET settings=? WHERE id=?",
                    (json.dumps(st, ensure_ascii=False), inbound_id),
                )
            rollback.execute(
                "DELETE FROM client_traffics WHERE inbound_id=? AND email=?",
                (inbound_id, email),
            )
            rollback.commit()
        except Exception:
            rollback.rollback()
        finally:
            rollback.close()
        raise PanelError("Xray API add failed: " + (output or "unknown error")[:220])
    link = v2ray_share_link(meta, protocol, protocol_uuid, email, "")
    return {
        "ok": True,
        "inbound_id": inbound_id,
        "inbound": meta["remark"],
        "client": {
            "email": email,
            "name": email,
            "uuid": protocol_uuid,
            "enabled": True,
            "expiry_ms": expiry_ms,
            "total_bytes": data_limit,
            "limit_ip": device_limit,
            "flow": "",
            "up": 0,
            "down": 0,
            "link": link,
        },
    }


def vless_detect_cert():
    public_ip = str(config().get("public_ip") or "")
    domain = ""

    def paths_for(dom):
        base = f"/root/cert/{dom}"
        cert = os.path.join(base, "fullchain.pem")
        key = os.path.join(base, "privkey.pem")
        if os.path.isfile(cert) and os.path.isfile(key):
            return cert, key
        return None

    preferred = VLESS_PREFERRED_DOMAINS.get(public_ip, "")
    if preferred and paths_for(preferred):
        cert, key = paths_for(preferred)
        return preferred, cert, key, False
    db_path = xui_db_path()
    if db_path:
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
            row = conn.execute("SELECT value FROM settings WHERE key='webCertFile'").fetchone()
            conn.close()
            value = str(row[0] or "") if row else ""
            match = re.search(r"/cert/([^/]+)/", value)
            if match and paths_for(match.group(1)):
                cert, key = paths_for(match.group(1))
                return match.group(1), cert, key, False
        except Exception:
            pass
    candidates = []
    for cert in glob.glob("/root/cert/*/fullchain.pem"):
        dom = os.path.basename(os.path.dirname(cert))
        key = os.path.join(os.path.dirname(cert), "privkey.pem")
        if os.path.isfile(key):
            candidates.append(dom)
    if candidates:
        candidates.sort(key=lambda d: (0 if d.endswith(".khmer.qzz.io") else 1, d))
        dom = candidates[0]
        cert, key = paths_for(dom)
        return dom, cert, key, False
    os.makedirs(VLESS_DIR, mode=0o700, exist_ok=True)
    cert = os.path.join(VLESS_DIR, "self.crt")
    key = os.path.join(VLESS_DIR, "self.key")
    if not (os.path.isfile(cert) and os.path.isfile(key)):
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", key, "-out", cert, "-days", "3650",
                "-subj", "/CN=vless.local",
                "-addext", "subjectAltName=DNS:vless.local",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        try:
            os.chmod(key, 0o600)
        except OSError:
            pass
    return "vless.local", cert, key, True


def vless_init_settings(force=False):
    os.makedirs(VLESS_DIR, mode=0o700, exist_ok=True)
    if os.path.isfile(VLESS_SETTINGS_FILE) and not force:
        try:
            with open(VLESS_SETTINGS_FILE, "r", encoding="utf-8") as fh:
                cfg = json.load(fh)
            if isinstance(cfg, dict) and cfg.get("port") and cfg.get("sni") and cfg.get("cert") and cfg.get("key"):
                return cfg
        except Exception:
            pass
    sni, cert, key, self_signed = vless_detect_cert()
    cfg = {
        "port": VLESS_DEFAULT_PORT,
        "service_name": VLESS_DEFAULT_SERVICE,
        "sni": sni,
        "cert": cert,
        "key": key,
        "self_signed": bool(self_signed),
    }
    tmp = VLESS_SETTINGS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, VLESS_SETTINGS_FILE)
    return cfg


def vless_settings():
    try:
        if os.path.isfile(VLESS_SETTINGS_FILE):
            with open(VLESS_SETTINGS_FILE, "r", encoding="utf-8") as fh:
                cfg = json.load(fh)
            if isinstance(cfg, dict) and cfg.get("port") and cfg.get("sni") and cfg.get("cert") and cfg.get("key"):
                if os.path.isfile(str(cfg.get("cert"))) and os.path.isfile(str(cfg.get("key"))):
                    return cfg
    except Exception:
        pass
    return vless_init_settings(force=not os.path.isfile(VLESS_SETTINGS_FILE))


def v2_clean_listen(value):
    value = clean_text(value, 45) or "0.0.0.0"
    if value in ("0.0.0.0", "::"):
        return value
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, value)
            return value
        except OSError:
            pass
    raise PanelError("Listen address must be a valid IP address")


def v2_port_bindable(port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("0.0.0.0", int(port)))
            return True
        finally:
            sock.close()
    except OSError:
        return False


def v2_tls_options():
    options = []
    seen = set()
    try:
        default = vless_settings()
    except Exception:
        default = {}
    default_cert = str(default.get("cert") or "")
    default_key = str(default.get("key") or "")
    default_sni = str(default.get("sni") or "")
    if default_cert and default_key and os.path.isfile(default_cert) and os.path.isfile(default_key):
        options.append({"domain": default_sni or os.path.basename(os.path.dirname(default_cert)), "cert": default_cert, "key": default_key, "default": True})
        seen.add(default_cert)
    candidates = []
    for cert in glob.glob("/root/cert/*/fullchain.pem"):
        key = os.path.join(os.path.dirname(cert), "privkey.pem")
        if os.path.isfile(key):
            candidates.append((os.path.basename(os.path.dirname(cert)), cert, key))
    candidates.sort(key=lambda item: (0 if item[0].endswith(".khmer.qzz.io") else 1, item[0]))
    for dom, cert, key in candidates:
        if cert in seen:
            continue
        options.append({"domain": dom, "cert": cert, "key": key, "default": dom == default_sni})
        seen.add(cert)
    self_cert = os.path.join(VLESS_DIR, "self.crt")
    self_key = os.path.join(VLESS_DIR, "self.key")
    if os.path.isfile(self_cert) and os.path.isfile(self_key) and self_cert not in seen:
        options.append({"domain": "vless.local", "cert": self_cert, "key": self_key, "default": False})
    return options


def v2_row_inbound(row):
    item = dict(row)
    item["id"] = int(item.get("id") or 0)
    item["port"] = int(item.get("port") or 0)
    item["enabled"] = bool(item.get("enabled"))
    item["is_default"] = bool(item.get("is_default"))
    item["self_signed"] = bool(item.get("self_signed"))
    item["up"] = int(item.get("up") or 0)
    item["down"] = int(item.get("down") or 0)
    return item


def v2_client_dict(crow, inrow):
    up = int(crow.get("up") or 0)
    down = int(crow.get("down") or 0)
    item = {
        "id": int(crow.get("id") or 0),
        "inbound_id": int(crow.get("inbound_id") or 0),
        "email": str(crow.get("email") or ""),
        "uuid": str(crow.get("uuid") or ""),
        "password": str(crow.get("password") or ""),
        "flow": str(crow.get("flow") or ""),
        "remark": str(crow.get("remark") or ""),
        "enabled": bool(crow.get("enabled")),
        "expires_at": int(crow.get("expires_at") or 0),
        "created_at": int(crow.get("created_at") or 0),
        "data_limit_bytes": int(crow.get("data_limit_bytes") or 0),
        "limit_ip": int(crow.get("limit_ip") or 0),
        "ip_limit_until": int(crow.get("ip_limit_until") or 0),
        "limit_up_mbps": float(crow.get("limit_up_mbps") or 0),
        "limit_down_mbps": float(crow.get("limit_down_mbps") or 0),
        "active_ips": v2_active_ip_count(str(crow.get("email") or "")),
        "up": up,
        "down": down,
        "used_bytes": up + down,
        "stop_reason": str(crow.get("stop_reason") or ""),
        "protocol": str(inrow.get("protocol") or "vless"),
    }
    item["link"] = v2_build_link(inrow, item)
    return item


def v2_migrate_legacy(conn):
    existing = {r[1] for r in conn.execute("PRAGMA table_info(v2_inbounds)").fetchall()}
    for col, ddl in {
        "service_name": "TEXT NOT NULL DEFAULT 'mekong'",
        "path": "TEXT NOT NULL DEFAULT '/ws'",
        "host": "TEXT NOT NULL DEFAULT ''",
        "sni": "TEXT NOT NULL DEFAULT ''",
        "alpn": "TEXT NOT NULL DEFAULT ''",
        "cert": "TEXT NOT NULL DEFAULT ''",
        "key": "TEXT NOT NULL DEFAULT ''",
        "ss_method": "TEXT NOT NULL DEFAULT 'aes-256-gcm'",
        "is_default": "INTEGER NOT NULL DEFAULT 0",
        "self_signed": "INTEGER NOT NULL DEFAULT 0",
        "xui_inbound_id": "INTEGER NOT NULL DEFAULT 0",
    }.items():
        if col not in existing:
            conn.execute(f"ALTER TABLE v2_inbounds ADD COLUMN {col} {ddl}")
    existing_clients = {r[1] for r in conn.execute("PRAGMA table_info(v2_clients)").fetchall()}
    for col, ddl in {
        "limit_ip": "INTEGER NOT NULL DEFAULT 0",
        "ip_limit_until": "INTEGER NOT NULL DEFAULT 0",
        "limit_up_mbps": "REAL NOT NULL DEFAULT 0",
        "limit_down_mbps": "REAL NOT NULL DEFAULT 0",
        "xui_email": "TEXT NOT NULL DEFAULT ''",
    }.items():
        if col not in existing_clients:
            conn.execute(f"ALTER TABLE v2_clients ADD COLUMN {col} {ddl}")
    row = conn.execute("SELECT * FROM v2_inbounds WHERE is_default=1 ORDER BY id LIMIT 1").fetchone()
    if not row:
        try:
            st = vless_settings()
        except Exception:
            st = {"port": VLESS_DEFAULT_PORT, "service_name": VLESS_DEFAULT_SERVICE, "sni": "", "cert": "", "key": "", "self_signed": False}
        cur = conn.execute(
            "INSERT INTO v2_inbounds(remark,protocol,port,listen,network,security,service_name,path,host,sni,alpn,cert,key,ss_method,enabled,is_default,self_signed,up,down,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "VLESS gRPC TLS", "vless", int(st.get("port") or VLESS_DEFAULT_PORT), "0.0.0.0",
                "grpc", "tls", str(st.get("service_name") or VLESS_DEFAULT_SERVICE), "/ws", "",
                str(st.get("sni") or ""), "h2,http/1.1", str(st.get("cert") or ""), str(st.get("key") or ""),
                "aes-256-gcm", 1, 1, 1 if st.get("self_signed") else 0, 0, 0, int(time.time()),
            ),
        )
        default_id = int(cur.lastrowid)
    else:
        default_id = int(row["id"])
    try:
        old_rows = conn.execute("SELECT * FROM vless_clients ORDER BY id").fetchall()
    except Exception:
        old_rows = []
    for old in old_rows:
        email = str(old["email"] or "").strip()
        if not email:
            continue
        dup = conn.execute("SELECT id FROM v2_clients WHERE lower(email)=lower(?) LIMIT 1", (email,)).fetchone()
        if dup:
            continue
        conn.execute(
            "INSERT INTO v2_clients(inbound_id,email,uuid,remark,enabled,expires_at,created_at) VALUES(?,?,?,?,?,?,?)",
            (
                default_id, email, str(old["uuid"] or ""), str(old["remark"] or ""),
                1 if old["enabled"] else 0, int(old["expires_at"] or 0), int(old["created_at"] or int(time.time())),
            ),
        )


def v2_validate_inbound(data, existing=None):
    base = dict(existing) if existing else {}

    def pick(key, default=""):
        if key in data and data.get(key) is not None:
            return data.get(key)
        return base.get(key, default)

    protocol = str(pick("protocol", "vless")).strip().lower()
    if protocol not in V2_PROTOCOLS:
        raise PanelError("Unsupported protocol — use vless, vmess, trojan or shadowsocks")
    port = parse_limit_int(pick("port", 0), 0, 1, 65535, "Port")
    listen = v2_clean_listen(pick("listen", "0.0.0.0"))
    remark = clean_text(pick("remark", ""), 60) or (protocol.upper() + " inbound")
    enabled = 1 if bool(pick("enabled", True)) else 0
    if protocol == "shadowsocks":
        ss_method = str(pick("ss_method", "aes-256-gcm")).strip().lower()
        if ss_method not in V2_SS_METHODS:
            raise PanelError("Unsupported Shadowsocks method")
        return {
            "remark": remark, "protocol": protocol, "port": port, "listen": listen,
            "network": "tcp", "security": "none", "service_name": "", "path": "", "host": "",
            "sni": "", "alpn": "", "cert": "", "key": "", "ss_method": ss_method,
            "enabled": enabled, "self_signed": 0,
        }
    network = str(pick("network", "tcp")).strip().lower()
    if network == "raw":
        network = "tcp"
    if network not in V2_NETWORKS:
        raise PanelError("Unsupported transport — use tcp, ws, grpc or httpupgrade")
    security = str(pick("security", "none")).strip().lower() or "none"
    if security not in V2_SECURITIES:
        raise PanelError("Unsupported security — use none or tls")
    service_name = clean_text(pick("service_name", "mekong"), 60) or "mekong"
    path = clean_text(pick("path", "/ws"), 120) or "/ws"
    if network in ("ws", "httpupgrade") and not path.startswith("/"):
        path = "/" + path
    host = clean_text(pick("host", ""), 120)
    if security == "tls":
        try:
            defaults = vless_settings()
        except Exception:
            defaults = {}
        cert = clean_text(pick("cert", defaults.get("cert", "")), 240) or str(defaults.get("cert") or "")
        key = clean_text(pick("key", defaults.get("key", "")), 240) or str(defaults.get("key") or "")
        sni = clean_text(pick("sni", defaults.get("sni", "")), 120) or str(defaults.get("sni") or "")
        alpn = clean_text(pick("alpn", "h2,http/1.1" if network == "grpc" else ""), 100)
        if not cert or not os.path.isfile(cert):
            raise PanelError("TLS certificate file not found: " + (cert or "(empty)"))
        if not key or not os.path.isfile(key):
            raise PanelError("TLS private key file not found: " + (key or "(empty)"))
        if not sni:
            raise PanelError("TLS SNI/domain is required")
        self_signed = 1 if (os.path.basename(cert) == "self.crt" or sni.endswith(".local")) else 0
    else:
        cert = key = sni = alpn = ""
        self_signed = 0
    return {
        "remark": remark, "protocol": protocol, "port": port, "listen": listen,
        "network": network, "security": security, "service_name": service_name,
        "path": path, "host": host, "sni": sni, "alpn": alpn, "cert": cert, "key": key,
        "ss_method": "aes-256-gcm", "enabled": enabled, "self_signed": self_signed,
    }


def v2_transport_params(inb):
    network = str(inb.get("network") or "tcp").lower()
    security = str(inb.get("security") or "none").lower()
    params = {}
    if network == "ws":
        params["type"] = "ws"
        params["path"] = inb.get("path") or "/ws"
        if inb.get("host"):
            params["host"] = inb["host"]
    elif network == "grpc":
        params["type"] = "grpc"
        params["serviceName"] = inb.get("service_name") or "mekong"
        params["mode"] = "gun"
    elif network == "httpupgrade":
        params["type"] = "httpupgrade"
        params["path"] = inb.get("path") or "/ws"
        if inb.get("host"):
            params["host"] = inb["host"]
    else:
        params["type"] = "tcp"
    if security == "tls":
        params["security"] = "tls"
        if inb.get("sni"):
            params["sni"] = inb["sni"]
        if inb.get("alpn"):
            params["alpn"] = inb["alpn"]
        if inb.get("self_signed") or os.path.basename(str(inb.get("cert") or "")) == "self.crt":
            params["allowInsecure"] = "1"
    else:
        params["security"] = "none"
    return params


def v2_build_link(inb, client):
    public_ip = str(config().get("public_ip") or detect_public_ip() or "")
    port = int(inb.get("port") or 0)
    protocol = str(inb.get("protocol") or "vless").lower()
    label = str(client.get("remark") or client.get("email") or protocol.upper())
    if protocol == "vless":
        params = v2_transport_params(inb)
        params["encryption"] = "none"
        if client.get("flow"):
            params["flow"] = client["flow"]
        user = quote(str(client.get("uuid") or ""), safe="")
        return f"vless://{user}@{public_ip}:{port}?{urlencode(params)}#{quote(label)}"
    if protocol == "trojan":
        params = v2_transport_params(inb)
        user = quote(str(client.get("password") or ""), safe="")
        return f"trojan://{user}@{public_ip}:{port}?{urlencode(params)}#{quote(label)}"
    if protocol == "shadowsocks":
        method = str(inb.get("ss_method") or "aes-256-gcm")
        password = str(client.get("password") or "")
        userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode("utf-8")).decode("ascii").rstrip("=")
        return f"ss://{userinfo}@{public_ip}:{port}#{quote(label)}"
    network = str(inb.get("network") or "tcp").lower()
    security = str(inb.get("security") or "none").lower()
    host = str(inb.get("host") or "")
    if network == "grpc":
        net_path = str(inb.get("service_name") or "mekong")
        net_type = "gun"
        host = ""
    elif network in ("ws", "httpupgrade"):
        net_path = str(inb.get("path") or "/ws")
        net_type = "none"
    else:
        net_path = ""
        net_type = "none"
        host = ""
    body = {
        "v": "2",
        "ps": label,
        "add": public_ip,
        "port": str(port),
        "id": str(client.get("uuid") or ""),
        "aid": "0",
        "scy": "auto",
        "net": network,
        "type": net_type,
        "host": host if security == "tls" else host,
        "path": net_path,
        "tls": "tls" if security == "tls" else "",
        "sni": str(inb.get("sni") or "") if security == "tls" else "",
        "alpn": str(inb.get("alpn") or "") if security == "tls" else "",
    }
    return "vmess://" + base64.b64encode(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).decode("ascii")


def v2_build_inbound_config(inb, clients, now):
    protocol = str(inb.get("protocol") or "vless").lower()
    config_clients = []
    for client in clients:
        if not int(client.get("enabled") or 0):
            continue
        expires_at = int(client.get("expires_at") or 0)
        if expires_at > 0 and now >= expires_at:
            continue
        if protocol == "vless":
            flow = str(client.get("flow") or "")
            if not (str(inb.get("network") or "") == "tcp" and str(inb.get("security") or "") == "tls"):
                flow = ""
            config_clients.append({"id": str(client["uuid"]), "email": str(client["email"]), "flow": flow})
        elif protocol == "vmess":
            config_clients.append({"id": str(client["uuid"]), "email": str(client["email"]), "alterId": 0})
        else:
            config_clients.append({"password": str(client.get("password") or ""), "email": str(client["email"])})
    if protocol == "vless":
        settings = {"clients": config_clients, "decryption": "none"}
    elif protocol == "vmess":
        settings = {"clients": config_clients}
    elif protocol == "trojan":
        settings = {"clients": config_clients}
    elif protocol == "shadowsocks":
        ss_method = str(inb.get("ss_method") or "aes-256-gcm")
        ss_clients = [dict(c, method=ss_method) for c in config_clients]
        settings = {"method": ss_method, "clients": ss_clients, "network": "tcp,udp"}
    else:
        raise PanelError("Unsupported protocol: " + protocol)
    item = {
        "tag": f"inbound-{int(inb.get('id') or 0)}",
        "listen": str(inb.get("listen") or "0.0.0.0"),
        "port": int(inb.get("port") or 0),
        "protocol": protocol,
        "settings": settings,
    }
    if protocol != "shadowsocks":
        network = str(inb.get("network") or "tcp").lower()
        security = str(inb.get("security") or "none").lower()
        stream = {"network": network, "security": security}
        if network == "ws":
            ws_settings = {"path": str(inb.get("path") or "/ws")}
            if inb.get("host"):
                ws_settings["headers"] = {"Host": str(inb["host"])}
            stream["wsSettings"] = ws_settings
        elif network == "grpc":
            stream["grpcSettings"] = {"serviceName": str(inb.get("service_name") or "mekong"), "multiMode": False}
        elif network == "httpupgrade":
            upgrade_settings = {"path": str(inb.get("path") or "/ws")}
            if inb.get("host"):
                upgrade_settings["host"] = str(inb["host"])
            stream["httpupgradeSettings"] = upgrade_settings
        if security == "tls":
            alpn = [x.strip() for x in str(inb.get("alpn") or "").split(",") if x.strip()]
            tls_settings = {
                "serverName": str(inb.get("sni") or ""),
                "certificates": [{"certificateFile": str(inb.get("cert") or ""), "keyFile": str(inb.get("key") or "")}],
            }
            if alpn:
                tls_settings["alpn"] = alpn
            stream["tlsSettings"] = tls_settings
        item["streamSettings"] = stream
        item["sniffing"] = {"enabled": True, "destOverride": ["http", "tls", "quic"]}
    return item


def parse_speed_mbps(value, label="Speed limit"):
    if value is None or value == "":
        return 0.0
    try:
        val = float(value)
    except Exception:
        raise PanelError(label + " must be a number in Mbps")
    if val < 0 or val > 100000:
        raise PanelError(label + " must be between 0 and 100000 Mbps")
    return round(val, 3)


class V2TokenBucket:
    def __init__(self, mbps=0.0):
        self.lock = None
        self.rate = 0.0
        self.burst = 0.0
        self.tokens = 0.0
        self.last = time.monotonic()
        self.set_rate(mbps)

    def set_rate(self, mbps):
        rate = max(0.0, float(mbps or 0)) * 1000000.0 / 8.0
        self.rate = rate
        self.burst = max(32768.0, rate * 0.25) if rate > 0 else 0.0
        if self.tokens > self.burst:
            self.tokens = self.burst
        self.last = time.monotonic()

    async def consume(self, n):
        rate = self.rate
        if rate <= 0 or n <= 0:
            return
        if self.lock is None:
            self.lock = asyncio.Lock()
        async with self.lock:
            now = time.monotonic()
            elapsed = now - self.last
            if elapsed > 0:
                self.tokens = min(self.burst, self.tokens + elapsed * rate)
                self.last = now
            self.tokens -= n
            if self.tokens < 0:
                await asyncio.sleep((-self.tokens) / rate)


class V2SpeedLimiter:
    def __init__(self):
        self.thread = None
        self.loop = None
        self.clients = {}
        self.ready = threading.Event()
        self.start_lock = threading.Lock()

    def ensure_loop(self):
        if self.thread and self.thread.is_alive() and self.loop:
            return
        with self.start_lock:
            if self.thread and self.thread.is_alive() and self.loop:
                return
            self.ready.clear()

            def runner():
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                self.loop = loop
                self.ready.set()
                loop.run_forever()

            self.thread = threading.Thread(target=runner, name="mkgnpc-speed-limiter", daemon=True)
            self.thread.start()
            self.ready.wait(3)

    def sync(self, rows):
        self.ensure_loop()
        if not self.loop:
            return
        try:
            fut = asyncio.run_coroutine_threadsafe(self._sync_async(rows), self.loop)
            fut.result(timeout=4)
        except Exception as exc:
            log(f"Speed limiter sync error: {exc}")

    async def _sync_async(self, rows):
        wanted = {}
        for r in rows:
            up = float(r.get("limit_up_mbps") or 0)
            down = float(r.get("limit_down_mbps") or 0)
            if up > 0 or down > 0:
                wanted[int(r["id"])] = (str(r.get("email") or ""), up, down)
        for cid in list(self.clients.keys()):
            if cid not in wanted:
                entry = self.clients.pop(cid)
                try:
                    entry["server"].close()
                    await entry["server"].wait_closed()
                except Exception:
                    pass
        for cid, (email, up, down) in wanted.items():
            if cid in self.clients:
                self.clients[cid]["up"].set_rate(up)
                self.clients[cid]["down"].set_rate(down)
                self.clients[cid]["email"] = email
                continue
            port = V2_THROTTLE_BASE_PORT + cid
            up_bucket = V2TokenBucket(up)
            down_bucket = V2TokenBucket(down)
            handler = self._make_handler(cid, up_bucket, down_bucket)
            try:
                server = await asyncio.start_server(handler, "127.0.0.1", port, limit=131072, backlog=256)
            except Exception as exc:
                log(f"Speed limiter bind failed on 127.0.0.1:{port}: {exc}")
                continue
            self.clients[cid] = {"server": server, "up": up_bucket, "down": down_bucket, "email": email}
            log(f"Speed limiter started: client #{cid} 127.0.0.1:{port} up={up}Mbps down={down}Mbps")

    def _make_handler(self, cid, up_bucket, down_bucket):
        async def handler(reader, writer):
            await self._handle(reader, writer, cid, up_bucket, down_bucket)
        return handler

    async def _relay(self, reader, writer, bucket):
        try:
            while True:
                data = await reader.read(16384)
                if not data:
                    try:
                        writer.write_eof()
                    except Exception:
                        pass
                    return
                await bucket.consume(len(data))
                writer.write(data)
                await writer.drain()
        except Exception:
            return

    async def _handle(self, reader, writer, cid, up_bucket, down_bucket):
        target_writer = None
        try:
            ver, nmethods = await asyncio.wait_for(reader.readexactly(2), timeout=10)
            if ver != 5:
                return
            await asyncio.wait_for(reader.readexactly(nmethods), timeout=10)
            writer.write(b"\x05\x00")
            await writer.drain()
            req = await asyncio.wait_for(reader.readexactly(4), timeout=10)
            if req[0] != 5:
                return
            cmd = req[1]
            atyp = req[3]
            if atyp == 1:
                host = socket.inet_ntoa(await reader.readexactly(4))
            elif atyp == 3:
                length = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(length)).decode("utf-8", "ignore")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
            else:
                writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return
            port = int.from_bytes(await reader.readexactly(2), "big")
            if cmd != 1:
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return
            try:
                target_reader, target_writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=15)
            except Exception:
                writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            await asyncio.gather(
                self._relay(reader, target_writer, up_bucket),
                self._relay(target_reader, writer, down_bucket),
                return_exceptions=True,
            )
        except Exception:
            pass
        finally:
            for w in (target_writer, writer):
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass


V2_SPEED_LIMITER = V2SpeedLimiter()


def v2_throttle_sync_rows(rows):
    V2_SPEED_LIMITER.sync(rows)


def v2_throttle_bootstrap():
    try:
        with db() as conn:
            rows = [dict(r) for r in conn.execute("SELECT id, email, limit_up_mbps, limit_down_mbps FROM v2_clients").fetchall()]
        V2_SPEED_LIMITER.sync(rows)
    except Exception as exc:
        log(f"Speed limiter bootstrap error: {exc}")


def v2ray_apply_config(restart=True):
    now = int(time.time())
    limited_users = []
    with db() as conn:
        inbounds = [dict(r) for r in conn.execute("SELECT * FROM v2_inbounds WHERE enabled=1 ORDER BY id").fetchall()]
        config_inbounds = []
        for inb in inbounds:
            if str(inb.get("security") or "none") == "tls":
                if not os.path.isfile(str(inb.get("cert") or "")) or not os.path.isfile(str(inb.get("key") or "")):
                    raise PanelError(f"Inbound #{inb['id']} TLS certificate or key file is missing")
            clients = [dict(r) for r in conn.execute("SELECT * FROM v2_clients WHERE inbound_id=? ORDER BY id", (int(inb["id"]),)).fetchall()]
            for c in clients:
                up_mbps = float(c.get("limit_up_mbps") or 0)
                down_mbps = float(c.get("limit_down_mbps") or 0)
                if not int(c.get("enabled") or 0) or (up_mbps <= 0 and down_mbps <= 0):
                    continue
                exp = int(c.get("expires_at") or 0)
                if exp > 0 and now >= exp:
                    continue
                limited_users.append((int(c["id"]), str(c.get("email") or "")))
            config_inbounds.append(v2_build_inbound_config(inb, clients, now))
        all_limit_rows = [dict(r) for r in conn.execute("SELECT id, email, limit_up_mbps, limit_down_mbps FROM v2_clients").fetchall()]
    v2_throttle_sync_rows(all_limit_rows)
    api_inbound = {
        "tag": "api",
        "listen": "127.0.0.1",
        "port": V2_XRAY_API_PORT,
        "protocol": "dokodemo-door",
        "settings": {"address": "127.0.0.1"},
    }
    outbounds = [{"protocol": "freedom", "tag": "direct"}]
    routing_rules = [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]
    seen_users = set()
    for cid, email in limited_users:
        if not email or email in seen_users:
            continue
        seen_users.add(email)
        tag = f"speed-{cid}"
        outbounds.append({
            "protocol": "socks",
            "tag": tag,
            "settings": {"servers": [{"address": "127.0.0.1", "port": V2_THROTTLE_BASE_PORT + cid}]},
        })
        routing_rules.append({"type": "field", "user": [email], "outboundTag": tag})
    doc = {
        "log": {"loglevel": "warning", "access": V2_ACCESS_LOG, "error": V2_ERROR_LOG},
        "api": {"tag": "api", "services": ["HandlerService", "StatsService"]},
        "stats": {},
        "policy": {
            "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}},
            "system": {
                "statsInboundUplink": True, "statsInboundDownlink": True,
                "statsOutboundUplink": True, "statsOutboundDownlink": True,
            },
        },
        "inbounds": config_inbounds + [api_inbound],
        "outbounds": outbounds,
        "routing": {"rules": routing_rules},
    }
    os.makedirs(VLESS_DIR, mode=0o700, exist_ok=True)
    candidate = os.path.join(VLESS_DIR, "config.candidate.json")
    with open(candidate, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    os.chmod(candidate, 0o600)
    if not os.path.isfile(VLESS_XRAY_BIN):
        try:
            os.unlink(candidate)
        except OSError:
            pass
        raise PanelError("Standalone Xray binary is missing — run the MKGNPC panel installer")
    try:
        test = subprocess.run([VLESS_XRAY_BIN, "run", "-test", "-config", candidate], capture_output=True, text=True, timeout=20)
    except Exception as exc:
        try:
            os.unlink(candidate)
        except OSError:
            pass
        raise PanelError("Xray config test failed: " + str(exc)[:160])
    if test.returncode != 0:
        tail = ((test.stdout or "") + "\n" + (test.stderr or "")).strip()[-320:]
        try:
            os.unlink(candidate)
        except OSError:
            pass
        raise PanelError("Invalid Xray config: " + tail)
    old_config = None
    if os.path.isfile(VLESS_CONFIG_FILE):
        try:
            old_config = read_text(VLESS_CONFIG_FILE)
        except Exception:
            old_config = None
    os.replace(candidate, VLESS_CONFIG_FILE)
    if restart and os.path.isfile(VLESS_UNIT_FILE):
        try:
            subprocess.run(["systemctl", "reset-failed", VLESS_SERVICE], capture_output=True, text=True, timeout=10)
        except Exception:
            pass
        proc = subprocess.run(["systemctl", "restart", VLESS_SERVICE], capture_output=True, text=True, timeout=25)
        if proc.returncode != 0:
            tail = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-240:]
            if old_config is not None:
                with open(VLESS_CONFIG_FILE, "w", encoding="utf-8") as fh:
                    fh.write(old_config)
                try:
                    subprocess.run(["systemctl", "restart", VLESS_SERVICE], capture_output=True, text=True, timeout=25)
                except Exception:
                    pass
            raise PanelError("Xray service restart failed: " + tail)
        time.sleep(0.4)
        if not service_active(VLESS_SERVICE):
            journal = ""
            try:
                j = subprocess.run(["journalctl", "-u", VLESS_SERVICE, "-n", "8", "--no-pager"], capture_output=True, text=True, timeout=8)
                journal = ((j.stdout or "") + "\n" + (j.stderr or "")).strip()[-320:]
            except Exception:
                pass
            if old_config is not None:
                with open(VLESS_CONFIG_FILE, "w", encoding="utf-8") as fh:
                    fh.write(old_config)
                try:
                    subprocess.run(["systemctl", "reset-failed", VLESS_SERVICE], capture_output=True, text=True, timeout=10)
                    subprocess.run(["systemctl", "restart", VLESS_SERVICE], capture_output=True, text=True, timeout=25)
                except Exception:
                    pass
            raise PanelError("Xray service is not active after restart" + (": " + journal if journal else ""))
    return True


V2_APPLY_EVENT = threading.Event()
V2_APPLY_WORKER_LOCK = threading.Lock()
V2_APPLY_WORKER = {"thread": None}


def _v2ray_apply_worker():
    while True:
        V2_APPLY_EVENT.wait()
        time.sleep(1.2)
        V2_APPLY_EVENT.clear()
        try:
            v2ray_apply_config()
        except Exception as exc:
            log("Scheduled Xray apply failed: " + str(exc)[:200])


def v2ray_schedule_apply():
    with V2_APPLY_WORKER_LOCK:
        t = V2_APPLY_WORKER.get("thread")
        if not t or not t.is_alive():
            t = threading.Thread(target=_v2ray_apply_worker, name="mkgnpc-xray-apply", daemon=True)
            V2_APPLY_WORKER["thread"] = t
            t.start()
    V2_APPLY_EVENT.set()


def v2_list_inbounds():
    with db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM v2_inbounds ORDER BY is_default DESC, id ASC").fetchall()]
        result = []
        default_id = 0
        for inb in rows:
            item = v2_row_inbound(inb)
            clients = [dict(r) for r in conn.execute("SELECT * FROM v2_clients WHERE inbound_id=? ORDER BY id DESC", (item["id"],)).fetchall()]
            client_items = [v2_client_dict(c, inb) for c in clients]
            item["clients"] = client_items
            item["client_count"] = len(client_items)
            item["active_clients"] = sum(1 for c in client_items if c["enabled"])
            if item["is_default"]:
                default_id = item["id"]
            result.append(item)
    return result, default_id


def v2_get_inbound(inbound_id):
    with db() as conn:
        row = conn.execute("SELECT * FROM v2_inbounds WHERE id=?", (inbound_id,)).fetchone()
        if not row:
            raise PanelError("Inbound not found")
        inb = dict(row)
        item = v2_row_inbound(inb)
        clients = [dict(r) for r in conn.execute("SELECT * FROM v2_clients WHERE inbound_id=? ORDER BY id DESC", (int(inb["id"]),)).fetchall()]
        item["clients"] = [v2_client_dict(c, inb) for c in clients]
        item["client_count"] = len(item["clients"])
        item["active_clients"] = sum(1 for c in item["clients"] if c["enabled"])
        return item


def v2_suggest_port():
    try:
        with db() as conn:
            used = {int(r["port"]) for r in conn.execute("SELECT port FROM v2_inbounds").fetchall()}
    except Exception:
        used = set()
    for port in (443, 8443, 2053, 2083, 2087, 2096, 2080, 8081, 8444, 9443, 10443, 18443, 28443):
        if port not in used and v2_port_bindable(port):
            return port
    for port in range(20000, 30000):
        if port not in used and v2_port_bindable(port):
            return port
    return VLESS_DEFAULT_PORT


def v2ray_overview():
    inbounds, default_id = v2_list_inbounds()
    return {
        "ok": True,
        "inbounds": inbounds,
        "service_active": service_active(VLESS_SERVICE),
        "public_ip": str(config().get("public_ip") or ""),
        "tls_options": v2_tls_options(),
        "suggested_port": v2_suggest_port(),
        "default_inbound_id": default_id,
    }


def v2_create_inbound(data):
    with WRITE_LOCK:
        fields = v2_validate_inbound(data)
        with db() as conn:
            clash = conn.execute("SELECT id, remark FROM v2_inbounds WHERE port=? LIMIT 1", (fields["port"],)).fetchone()
            if clash:
                raise PanelError(f"Port {fields['port']} is already assigned to inbound #{clash['id']} ({clash['remark']})")
            if not v2_port_bindable(fields["port"]):
                raise PanelError(f"Port {fields['port']} is already in use by another service on this server")
            cur = conn.execute(
                "INSERT INTO v2_inbounds(remark,protocol,port,listen,network,security,service_name,path,host,sni,alpn,cert,key,ss_method,enabled,is_default,self_signed,up,down,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    fields["remark"], fields["protocol"], fields["port"], fields["listen"], fields["network"], fields["security"],
                    fields["service_name"], fields["path"], fields["host"], fields["sni"], fields["alpn"], fields["cert"], fields["key"],
                    fields["ss_method"], fields["enabled"], 0, fields["self_signed"], 0, 0, int(time.time()),
                ),
            )
            inbound_id = int(cur.lastrowid)
        try:
            v2ray_apply_config()
        except Exception:
            with db() as conn:
                conn.execute("DELETE FROM v2_inbounds WHERE id=?", (inbound_id,))
            try:
                v2ray_apply_config()
            except Exception:
                pass
            raise
        return {"ok": True, "inbound": v2_get_inbound(inbound_id)}


def v2_update_inbound(data):
    inbound_id = parse_limit_int(data.get("id"), 0, 1, 10**9, "Inbound ID")
    with WRITE_LOCK:
        with db() as conn:
            row = conn.execute("SELECT * FROM v2_inbounds WHERE id=?", (inbound_id,)).fetchone()
            if not row:
                raise PanelError("Inbound not found")
            old = dict(row)
            fields = v2_validate_inbound(data, existing=old)
            if fields["protocol"] != old["protocol"] and int(old["is_default"] or 0):
                raise PanelError("Default VLESS inbound protocol cannot be changed")
            if fields["protocol"] != old["protocol"]:
                count = conn.execute("SELECT COUNT(*) AS n FROM v2_clients WHERE inbound_id=?", (inbound_id,)).fetchone()["n"]
                if int(count) > 0:
                    raise PanelError("Cannot change protocol while this inbound has clients — delete its clients first")
            clash = conn.execute("SELECT id, remark FROM v2_inbounds WHERE port=? AND id<>? LIMIT 1", (fields["port"], inbound_id)).fetchone()
            if clash:
                raise PanelError(f"Port {fields['port']} is already assigned to inbound #{clash['id']} ({clash['remark']})")
            if int(fields["port"]) != int(old["port"]) and not v2_port_bindable(fields["port"]):
                raise PanelError(f"Port {fields['port']} is already in use by another service on this server")
            conn.execute(
                "UPDATE v2_inbounds SET remark=?,protocol=?,port=?,listen=?,network=?,security=?,service_name=?,path=?,host=?,sni=?,alpn=?,cert=?,key=?,ss_method=?,enabled=?,self_signed=? WHERE id=?",
                (
                    fields["remark"], fields["protocol"], fields["port"], fields["listen"], fields["network"], fields["security"],
                    fields["service_name"], fields["path"], fields["host"], fields["sni"], fields["alpn"], fields["cert"], fields["key"],
                    fields["ss_method"], fields["enabled"], fields["self_signed"], inbound_id,
                ),
            )
        try:
            v2ray_apply_config()
        except Exception:
            with db() as conn:
                conn.execute(
                    "UPDATE v2_inbounds SET remark=?,protocol=?,port=?,listen=?,network=?,security=?,service_name=?,path=?,host=?,sni=?,alpn=?,cert=?,key=?,ss_method=?,enabled=?,self_signed=? WHERE id=?",
                    (
                        old["remark"], old["protocol"], old["port"], old["listen"], old["network"], old["security"],
                        old["service_name"], old["path"], old["host"], old["sni"], old["alpn"], old["cert"], old["key"],
                        old["ss_method"], old["enabled"], old["self_signed"], inbound_id,
                    ),
                )
            try:
                v2ray_apply_config()
            except Exception:
                pass
            raise
        return {"ok": True, "inbound": v2_get_inbound(inbound_id)}


def v2_set_inbound_enabled(data):
    inbound_id = parse_limit_int(data.get("id"), 0, 1, 10**9, "Inbound ID")
    enabled = bool(data.get("enabled"))
    with WRITE_LOCK:
        with db() as conn:
            row = conn.execute("SELECT * FROM v2_inbounds WHERE id=?", (inbound_id,)).fetchone()
            if not row:
                raise PanelError("Inbound not found")
            old_enabled = int(row["enabled"] or 0)
            if enabled and not old_enabled and not v2_port_bindable(int(row["port"])):
                raise PanelError(f"Port {row['port']} is already in use by another service on this server")
            conn.execute("UPDATE v2_inbounds SET enabled=? WHERE id=?", (1 if enabled else 0, inbound_id))
        try:
            v2ray_apply_config()
        except Exception:
            with db() as conn:
                conn.execute("UPDATE v2_inbounds SET enabled=? WHERE id=?", (old_enabled, inbound_id))
            try:
                v2ray_apply_config()
            except Exception:
                pass
            raise
    return {"ok": True, "id": inbound_id, "enabled": enabled}


def v2_delete_inbound(data):
    inbound_id = parse_limit_int(data.get("id"), 0, 1, 10**9, "Inbound ID")
    with WRITE_LOCK:
        with db() as conn:
            row = conn.execute("SELECT * FROM v2_inbounds WHERE id=?", (inbound_id,)).fetchone()
            if not row:
                raise PanelError("Inbound not found")
            if int(row["is_default"] or 0):
                raise PanelError("Default VLESS inbound is protected — edit it instead of deleting")
            old = dict(row)
            old_clients = [dict(r) for r in conn.execute("SELECT * FROM v2_clients WHERE inbound_id=?", (inbound_id,)).fetchall()]
            conn.execute("DELETE FROM v2_clients WHERE inbound_id=?", (inbound_id,))
            conn.execute("DELETE FROM v2_inbounds WHERE id=?", (inbound_id,))
        try:
            v2ray_apply_config()
        except Exception:
            with db() as conn:
                conn.execute(
                    "INSERT INTO v2_inbounds(id,remark,protocol,port,listen,network,security,service_name,path,host,sni,alpn,cert,key,ss_method,enabled,is_default,self_signed,up,down,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        old["id"], old["remark"], old["protocol"], old["port"], old["listen"], old["network"], old["security"],
                        old["service_name"], old["path"], old["host"], old["sni"], old["alpn"], old["cert"], old["key"],
                        old["ss_method"], old["enabled"], old["is_default"], old["self_signed"], old["up"], old["down"], old["created_at"],
                    ),
                )
                for c in old_clients:
                    conn.execute(
                        "INSERT INTO v2_clients(id,inbound_id,email,uuid,password,flow,remark,enabled,expires_at,created_at,data_limit_bytes,up,down,stop_reason) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            c["id"], c["inbound_id"], c["email"], c["uuid"], c["password"], c["flow"], c["remark"], c["enabled"],
                            c["expires_at"], c["created_at"], c["data_limit_bytes"], c["up"], c["down"], c["stop_reason"],
                        ),
                    )
            try:
                v2ray_apply_config()
            except Exception:
                pass
            raise
    return {"ok": True, "id": inbound_id}


def v2_get_client(client_id):
    with db() as conn:
        crow = conn.execute("SELECT * FROM v2_clients WHERE id=?", (client_id,)).fetchone()
        if not crow:
            raise PanelError("Client not found")
        irow = conn.execute("SELECT * FROM v2_inbounds WHERE id=?", (crow["inbound_id"],)).fetchone()
        if not irow:
            raise PanelError("Inbound not found")
        return v2_client_dict(dict(crow), dict(irow))


def v2_clients_create(data):
    inbound_id = parse_limit_int(data.get("inbound_id"), 0, 1, 10**9, "Inbound")
    email = clean_text(data.get("email"), 48)
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$", email):
        raise PanelError("Client email must be 1-48 chars: letters, numbers, . _ -")
    remark = clean_text(data.get("remark"), 80)
    expire_days = parse_limit_int(data.get("expire_days"), 0, 0, 36500, "Expiry days")
    limit_ip = parse_limit_int(data.get("limit_ip"), 0, 0, 10000, "IP limit")
    data_limit_bytes = parse_limit_int(data.get("data_limit_bytes"), 0, 0, 10**15, "Data limit")
    limit_up_mbps = parse_speed_mbps(data.get("limit_up_mbps"), "Upload limit")
    limit_down_mbps = parse_speed_mbps(data.get("limit_down_mbps"), "Download limit")
    client_enabled = 1 if bool(data.get("enabled", True)) else 0
    now = int(time.time())
    expires_at = now + expire_days * 86400 if expire_days > 0 else 0
    with WRITE_LOCK:
        with db() as conn:
            inb = conn.execute("SELECT * FROM v2_inbounds WHERE id=?", (inbound_id,)).fetchone()
            if not inb:
                raise PanelError("Inbound not found")
            protocol = str(inb["protocol"] or "vless").lower()
            client_uuid = ""
            password = ""
            flow = ""
            if protocol in ("vless", "vmess"):
                client_uuid = clean_text(data.get("uuid"), 64) or str(uuidlib.uuid4())
                if not re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", client_uuid):
                    raise PanelError("UUID format is invalid")
                if conn.execute("SELECT id FROM v2_clients WHERE lower(email)=lower(?) OR lower(uuid)=lower(?) LIMIT 1", (email, client_uuid)).fetchone():
                    raise PanelError("Client email or UUID already exists")
                if protocol == "vless":
                    flow = clean_text(data.get("flow"), 30)
                    if flow not in V2_VLESS_FLOWS:
                        raise PanelError("Unsupported VLESS flow")
                    if flow and not (str(inb["network"]) == "tcp" and str(inb["security"]) == "tls"):
                        raise PanelError("VLESS flow xtls-rprx-vision requires a TCP + TLS inbound")
            else:
                password = clean_text(data.get("password"), 128) or secrets.token_urlsafe(12)
                if len(password) < 4 or len(password) > 128 or any(ch in password for ch in ("\n", "\r", "\t", " ")):
                    raise PanelError("Password must be 4-128 characters without spaces")
                if conn.execute("SELECT id FROM v2_clients WHERE lower(email)=lower(?) LIMIT 1", (email,)).fetchone():
                    raise PanelError("Client email already exists")
            cur = conn.execute(
                "INSERT INTO v2_clients(inbound_id,email,uuid,password,flow,remark,enabled,expires_at,created_at,data_limit_bytes,limit_ip,limit_up_mbps,limit_down_mbps) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (inbound_id, email, client_uuid, password, flow, remark, client_enabled, expires_at, now, data_limit_bytes, limit_ip, limit_up_mbps, limit_down_mbps),
            )
            client_id = int(cur.lastrowid)
        try:
            v2ray_apply_config()
        except Exception:
            with db() as conn:
                conn.execute("DELETE FROM v2_clients WHERE id=?", (client_id,))
            try:
                v2ray_apply_config()
            except Exception:
                pass
            raise
        return {"ok": True, "client": v2_get_client(client_id)}


def v2_clients_toggle(data):
    client_id = parse_limit_int(data.get("id"), 0, 1, 10**9, "Client ID")
    enabled = bool(data.get("enabled"))
    with WRITE_LOCK:
        with db() as conn:
            row = conn.execute("SELECT * FROM v2_clients WHERE id=?", (client_id,)).fetchone()
            if not row:
                raise PanelError("Client not found")
            old_enabled = int(row["enabled"] or 0)
            if enabled:
                now_i = int(time.time())
                if int(row["expires_at"] or 0) > 0 and now_i >= int(row["expires_at"] or 0):
                    raise PanelError("Client expiry date has passed — edit expiry first")
                if int(row["data_limit_bytes"] or 0) > 0 and (int(row["up"] or 0) + int(row["down"] or 0)) >= int(row["data_limit_bytes"] or 0):
                    raise PanelError("Data limit reached — reset traffic or raise the limit first")
            conn.execute("UPDATE v2_clients SET enabled=?, stop_reason='', ip_limit_until=0 WHERE id=?", (1 if enabled else 0, client_id))
        try:
            v2ray_apply_config()
        except Exception:
            with db() as conn:
                conn.execute("UPDATE v2_clients SET enabled=? WHERE id=?", (old_enabled, client_id))
            try:
                v2ray_apply_config()
            except Exception:
                pass
            raise
    return {"ok": True, "id": client_id, "enabled": enabled}


def v2_clients_delete(data):
    client_id = parse_limit_int(data.get("id"), 0, 1, 10**9, "Client ID")
    with WRITE_LOCK:
        with db() as conn:
            row = conn.execute("SELECT * FROM v2_clients WHERE id=?", (client_id,)).fetchone()
            if not row:
                raise PanelError("Client not found")
            old = dict(row)
            conn.execute("DELETE FROM v2_clients WHERE id=?", (client_id,))
        try:
            v2ray_apply_config()
        except Exception:
            with db() as conn:
                conn.execute(
                    "INSERT INTO v2_clients(id,inbound_id,email,uuid,password,flow,remark,enabled,expires_at,created_at,data_limit_bytes,limit_ip,ip_limit_until,limit_up_mbps,limit_down_mbps,up,down,stop_reason) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        old["id"], old["inbound_id"], old["email"], old["uuid"], old["password"], old["flow"], old["remark"],
                        old["enabled"], old["expires_at"], old["created_at"], old.get("data_limit_bytes", 0), old.get("limit_ip", 0),
                        old.get("ip_limit_until", 0), old.get("limit_up_mbps", 0), old.get("limit_down_mbps", 0),
                        old["up"], old["down"], old["stop_reason"],
                    ),
                )
            try:
                v2ray_apply_config()
            except Exception:
                pass
            raise
    return {"ok": True, "id": client_id}


def v2_active_ip_count(email):
    now_t = time.time()
    ips = V2_ACTIVE_IPS.get(str(email or "").lower(), {})
    return sum(1 for ts in list(ips.values()) if now_t - float(ts) <= V2_IP_WINDOW)


def v2_clients_update(data):
    client_id = parse_limit_int(data.get("id"), 0, 1, 10**9, "Client ID")
    with WRITE_LOCK:
        with db() as conn:
            row = conn.execute("SELECT * FROM v2_clients WHERE id=?", (client_id,)).fetchone()
            if not row:
                raise PanelError("Client not found")
            old = dict(row)
            inb = conn.execute("SELECT * FROM v2_inbounds WHERE id=?", (old["inbound_id"],)).fetchone()
            if not inb:
                raise PanelError("Inbound not found")
            protocol = str(inb["protocol"] or "vless").lower()
            email = clean_text(data.get("email", old["email"]), 48)
            if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$", email):
                raise PanelError("Client email must be 1-48 chars: letters, numbers, . _ -")
            remark = clean_text(data.get("remark", old["remark"]), 80)
            limit_ip = parse_limit_int(data.get("limit_ip", old["limit_ip"]), int(old["limit_ip"] or 0), 0, 10000, "IP limit")
            data_limit_bytes = parse_limit_int(data.get("data_limit_bytes", old["data_limit_bytes"]), int(old["data_limit_bytes"] or 0), 0, 10**15, "Data limit")
            limit_up_mbps = parse_speed_mbps(data.get("limit_up_mbps", old.get("limit_up_mbps", 0)), "Upload limit")
            limit_down_mbps = parse_speed_mbps(data.get("limit_down_mbps", old.get("limit_down_mbps", 0)), "Download limit")
            now_i = int(time.time())
            old_exp = int(old["expires_at"] or 0)
            if old_exp > 0:
                default_days = max(0, (old_exp - now_i + 86399) // 86400)
            else:
                default_days = 0
            expire_days = parse_limit_int(data.get("expire_days"), default_days, 0, 36500, "Expiry days")
            expires_at = now_i + expire_days * 86400 if expire_days > 0 else 0
            enabled = 1 if bool(data.get("enabled", bool(old["enabled"]))) else 0
            client_uuid = str(old["uuid"] or "")
            password = str(old["password"] or "")
            flow = str(old["flow"] or "")
            if protocol in ("vless", "vmess"):
                candidate_uuid = clean_text(data.get("uuid"), 64)
                if candidate_uuid:
                    client_uuid = candidate_uuid
                if not re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", client_uuid):
                    raise PanelError("UUID format is invalid")
                dup = conn.execute(
                    "SELECT id FROM v2_clients WHERE id<>? AND (lower(email)=lower(?) OR lower(uuid)=lower(?)) LIMIT 1",
                    (client_id, email, client_uuid),
                ).fetchone()
                if dup:
                    raise PanelError("Client email or UUID already exists")
                if protocol == "vless":
                    if data.get("flow") is not None:
                        flow = clean_text(data.get("flow"), 30)
                    if flow not in V2_VLESS_FLOWS:
                        raise PanelError("Unsupported VLESS flow")
                    if flow and not (str(inb["network"]) == "tcp" and str(inb["security"]) == "tls"):
                        raise PanelError("VLESS flow xtls-rprx-vision requires a TCP + TLS inbound")
                else:
                    flow = ""
                password = ""
            else:
                candidate_pw = clean_text(data.get("password"), 128)
                if candidate_pw:
                    password = candidate_pw
                if len(password) < 4 or len(password) > 128 or any(ch in password for ch in ("\n", "\r", "\t", " ")):
                    raise PanelError("Password must be 4-128 characters without spaces")
                dup = conn.execute("SELECT id FROM v2_clients WHERE id<>? AND lower(email)=lower(?) LIMIT 1", (client_id, email)).fetchone()
                if dup:
                    raise PanelError("Client email already exists")
                client_uuid = ""
                flow = ""
            if enabled:
                if expires_at > 0 and now_i >= expires_at:
                    raise PanelError("Expiry days must be 0 (never) or a future duration")
                if data_limit_bytes > 0 and (int(old["up"] or 0) + int(old["down"] or 0)) >= data_limit_bytes:
                    raise PanelError("Current usage already reaches the new data limit — reset traffic or set a larger limit")
            stop_reason = "" if enabled else str(old["stop_reason"] or "")
            ip_limit_until = 0 if enabled else int(old["ip_limit_until"] or 0)
            conn.execute(
                "UPDATE v2_clients SET email=?, uuid=?, password=?, flow=?, remark=?, enabled=?, expires_at=?, data_limit_bytes=?, limit_ip=?, stop_reason=?, ip_limit_until=?, limit_up_mbps=?, limit_down_mbps=? WHERE id=?",
                (email, client_uuid, password, flow, remark, enabled, expires_at, data_limit_bytes, limit_ip, stop_reason, ip_limit_until, limit_up_mbps, limit_down_mbps, client_id),
            )
        try:
            v2ray_apply_config()
        except Exception:
            with db() as conn:
                conn.execute(
                    "UPDATE v2_clients SET email=?, uuid=?, password=?, flow=?, remark=?, enabled=?, expires_at=?, data_limit_bytes=?, limit_ip=?, stop_reason=?, ip_limit_until=?, limit_up_mbps=?, limit_down_mbps=? WHERE id=?",
                    (
                        old["email"], old["uuid"], old["password"], old["flow"], old["remark"], old["enabled"],
                        old["expires_at"], old["data_limit_bytes"], old.get("limit_ip", 0), old["stop_reason"],
                        old.get("ip_limit_until", 0), old.get("limit_up_mbps", 0), old.get("limit_down_mbps", 0), client_id,
                    ),
                )
            try:
                v2ray_apply_config()
            except Exception:
                pass
            raise
        if email.lower() != str(old["email"]).lower():
            V2_ACTIVE_IPS.pop(str(old["email"]).lower(), None)
            V2_ACTIVE_IPS.pop(email.lower(), None)
        return {"ok": True, "client": v2_get_client(client_id)}


def v2_clients_reset_traffic(data):
    client_id = parse_limit_int(data.get("id"), 0, 1, 10**9, "Client ID")
    email = ""
    with WRITE_LOCK:
        with db() as conn:
            row = conn.execute("SELECT * FROM v2_clients WHERE id=?", (client_id,)).fetchone()
            if not row:
                raise PanelError("Client not found")
            email = str(row["email"] or "").lower()
            reason = str(row["stop_reason"] or "")
            new_reason = "" if reason in ("Data limit reached", "IP limit exceeded") else reason
            conn.execute("UPDATE v2_clients SET up=0, down=0, stop_reason=?, ip_limit_until=0 WHERE id=?", (new_reason, client_id))
    V2_ACTIVE_IPS.pop(email, None)
    return {"ok": True, "client": v2_get_client(client_id)}


def v2ray_stats_query():
    if not service_active(VLESS_SERVICE):
        return []
    try:
        proc = subprocess.run(
            [VLESS_XRAY_BIN, "api", "statsquery", "--server=127.0.0.1:%d" % V2_XRAY_API_PORT, "-pattern", "", "-reset=true"],
            capture_output=True, text=True, timeout=5,
        )
        if proc.returncode != 0:
            now_t = time.time()
            if now_t - float(V2_STATS_STATE.get("err_at") or 0) > 60:
                V2_STATS_STATE["err_at"] = now_t
                log("Xray statsquery error: " + ((proc.stderr or proc.stdout or "").strip()[:180]))
            return []
        data = json.loads(proc.stdout or "{}")
        return data.get("stat") or []
    except Exception as exc:
        now_t = time.time()
        if now_t - float(V2_STATS_STATE.get("err_at") or 0) > 60:
            V2_STATS_STATE["err_at"] = now_t
            log(f"Xray statsquery failed: {exc}")
        return []


def v2ray_sync_stats(force=False):
    now_t = time.time()
    if not force and now_t - float(V2_STATS_STATE.get("last") or 0) < 2.0:
        return
    V2_STATS_STATE["last"] = now_t
    stats = v2ray_stats_query()
    if not stats:
        return
    user_delta = {}
    inbound_delta = {}
    for entry in stats:
        name = str(entry.get("name") or "")
        try:
            value = int(entry.get("value") or 0)
        except Exception:
            value = 0
        if value <= 0:
            continue
        parts = name.split(">>>")
        if len(parts) < 4:
            continue
        if parts[0] == "user" and parts[2] == "traffic":
            email = parts[1]
            item = user_delta.setdefault(email, {"up": 0, "down": 0})
            if parts[3] == "uplink":
                item["up"] += value
            elif parts[3] == "downlink":
                item["down"] += value
        elif parts[0] == "inbound" and parts[2] == "traffic" and parts[1].startswith("inbound-"):
            try:
                inbound_id = int(parts[1].split("-", 1)[1])
            except Exception:
                continue
            item = inbound_delta.setdefault(inbound_id, {"up": 0, "down": 0})
            if parts[3] == "uplink":
                item["up"] += value
            elif parts[3] == "downlink":
                item["down"] += value
    if not user_delta and not inbound_delta:
        return
    now_i = int(time.time())
    disabled = []
    with WRITE_LOCK:
        with db() as conn:
            for email, delta in user_delta.items():
                conn.execute("UPDATE v2_clients SET up=up+?, down=down+? WHERE lower(email)=lower(?)", (delta["up"], delta["down"], email))
            for inbound_id, delta in inbound_delta.items():
                conn.execute("UPDATE v2_inbounds SET up=up+?, down=down+? WHERE id=?", (delta["up"], delta["down"], inbound_id))
            rows = conn.execute("SELECT id, expires_at, data_limit_bytes, up, down FROM v2_clients WHERE enabled=1").fetchall()
            for r in rows:
                reason = ""
                if int(r["expires_at"] or 0) > 0 and now_i >= int(r["expires_at"] or 0):
                    reason = "Expired"
                elif int(r["data_limit_bytes"] or 0) > 0 and (int(r["up"] or 0) + int(r["down"] or 0)) >= int(r["data_limit_bytes"] or 0):
                    reason = "Data limit reached"
                if reason:
                    conn.execute("UPDATE v2_clients SET enabled=0, stop_reason=? WHERE id=?", (reason, r["id"]))
                    disabled.append(int(r["id"]))
        if disabled:
            v2ray_schedule_apply()
    if disabled:
        log(f"Xray client(s) auto-disabled by limits: {len(disabled)}")


def v2ray_sync_access_log():
    now_t = time.time()
    try:
        if not os.path.isfile(V2_ACCESS_LOG):
            V2_LOG_STATE["pos"] = None
            return
        size = os.path.getsize(V2_ACCESS_LOG)
        pos = V2_LOG_STATE.get("pos")
        if pos is None:
            V2_LOG_STATE["pos"] = size
            return
        if size < pos:
            pos = 0
        if size == pos:
            return
        with open(V2_ACCESS_LOG, "rb") as fh:
            fh.seek(pos)
            chunk = fh.read(512 * 1024)
            V2_LOG_STATE["pos"] = fh.tell()
        for line in chunk.decode("utf-8", "ignore").splitlines():
            match = re.search(r"from (\[?[0-9a-fA-F:.]+\]?):\d+ accepted .*? email: (\S+)\s*$", line)
            if not match:
                continue
            ip = match.group(1).strip("[]")
            email = match.group(2).strip().lower()
            if not ip or not email:
                continue
            V2_ACTIVE_IPS.setdefault(email, {})[ip] = now_t
        cutoff = now_t - V2_IP_WINDOW
        for email in list(V2_ACTIVE_IPS.keys()):
            ips = V2_ACTIVE_IPS.get(email) or {}
            for ip in [k for k, ts in ips.items() if float(ts) < cutoff]:
                ips.pop(ip, None)
            if not ips:
                V2_ACTIVE_IPS.pop(email, None)
        # Active IPs are recorded above for status/API visibility. Auto-banning clients
        # from the shared access log was retired: subscriber devices roam between IPs
        # and each change forced an Xray config reload/restart for every client.
        # Device slots are enforced by the subscription HWID layer and quotaSync.
        if size > 8 * 1024 * 1024:
            try:
                with open(V2_ACCESS_LOG, "w", encoding="utf-8") as fh:
                    fh.write("")
                V2_LOG_STATE["pos"] = 0
            except Exception:
                pass
    except Exception as exc:
        log(f"Xray access log scan error: {exc}")


def v2_import_from_xui():
    db_path = xui_db_path()
    if not db_path:
        raise PanelError("3x-UI database not found on this server")
    traffic_map = {}
    try:
        xconn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=6)
        xconn.row_factory = sqlite3.Row
        in_rows = xconn.execute("SELECT * FROM inbounds ORDER BY id").fetchall()
        try:
            for tr in xconn.execute("SELECT inbound_id, email, up, down FROM client_traffics").fetchall():
                key = (int(tr["inbound_id"] or 0), xui_clean_name(tr["email"] or "").lower())
                traffic_map[key] = (max(0, int(tr["up"] or 0)), max(0, int(tr["down"] or 0)))
        except Exception:
            traffic_map = {}
        xconn.close()
    except Exception as exc:
        raise PanelError("Could not read 3x-UI database: " + str(exc))
    now = int(time.time())
    uuid_re = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    imported_inbounds = []
    existing_inbounds = []
    skipped_inbounds = []
    disabled_ports = []
    errors = []
    imported_clients = 0
    skipped_clients = 0
    new_inbound_ids = []
    any_enabled_imported = False
    with WRITE_LOCK:
        with db() as conn:
            used_emails = {str(r["email"] or "").lower() for r in conn.execute("SELECT email FROM v2_clients").fetchall()}
            for row in in_rows:
                src = dict(row)
                xid = int(src.get("id") or 0)
                proto = str(src.get("protocol") or "").strip().lower()
                port = int(src.get("port") or 0)
                remark = clean_text(src.get("remark") or ("3x-UI " + proto + " :" + str(port)), 60) or ("3x-UI " + proto)
                if proto not in V2_PROTOCOLS:
                    skipped_inbounds.append({"id": xid, "remark": remark, "reason": "unsupported protocol " + proto})
                    errors.append(f"#{xid} {remark}: unsupported protocol {proto}")
                    continue
                if port < 1 or port > 65535:
                    skipped_inbounds.append({"id": xid, "remark": remark, "reason": "invalid port"})
                    continue
                try:
                    settings = json.loads(src.get("settings") or "{}")
                except Exception:
                    settings = {}
                try:
                    stream = json.loads(src.get("stream_settings") or "{}")
                except Exception:
                    stream = {}
                if not isinstance(settings, dict):
                    settings = {}
                if not isinstance(stream, dict):
                    stream = {}
                if proto == "shadowsocks":
                    network = "tcp"
                    security = "none"
                    service_name = ""
                    path = ""
                    host = ""
                    sni = ""
                    alpn = ""
                    cert = ""
                    key = ""
                    ss_method = str(settings.get("method") or "aes-256-gcm").strip().lower()
                    if ss_method not in V2_SS_METHODS:
                        skipped_inbounds.append({"id": xid, "remark": remark, "reason": "unsupported Shadowsocks method " + ss_method})
                        errors.append(f"#{xid} {remark}: unsupported Shadowsocks method {ss_method}")
                        continue
                else:
                    network = str(stream.get("network") or "tcp").strip().lower()
                    if network == "raw":
                        network = "tcp"
                    if network not in V2_NETWORKS:
                        skipped_inbounds.append({"id": xid, "remark": remark, "reason": "unsupported network " + network})
                        errors.append(f"#{xid} {remark}: unsupported network {network}")
                        continue
                    security = str(stream.get("security") or "none").strip().lower()
                    if security not in V2_SECURITIES:
                        skipped_inbounds.append({"id": xid, "remark": remark, "reason": "unsupported security " + security})
                        errors.append(f"#{xid} {remark}: unsupported security {security}")
                        continue
                    service_name = "mekong"
                    path = "/ws"
                    host = ""
                    sni = ""
                    alpn = ""
                    cert = ""
                    key = ""
                    if network == "ws":
                        ws = stream.get("wsSettings") if isinstance(stream.get("wsSettings"), dict) else {}
                        path = str(ws.get("path") or "/ws")
                        host = str(ws.get("host") or "")
                        headers = ws.get("headers") if isinstance(ws.get("headers"), dict) else {}
                        if not host:
                            hval = headers.get("Host") or headers.get("host") or ""
                            if isinstance(hval, list):
                                hval = hval[0] if hval else ""
                            host = str(hval or "")
                    elif network == "grpc":
                        gr = stream.get("grpcSettings") if isinstance(stream.get("grpcSettings"), dict) else {}
                        service_name = str(gr.get("serviceName") or "mekong")
                    elif network == "httpupgrade":
                        hu = stream.get("httpupgradeSettings") if isinstance(stream.get("httpupgradeSettings"), dict) else {}
                        path = str(hu.get("path") or "/ws")
                        host = str(hu.get("host") or "")
                    path = clean_text(path, 120) or "/ws"
                    if network in ("ws", "httpupgrade") and not path.startswith("/"):
                        path = "/" + path
                    host = clean_text(host, 120)
                    service_name = clean_text(service_name, 60) or "mekong"
                    if security == "tls":
                        tls = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
                        sni = clean_text(tls.get("serverName") or "", 120)
                        alpn_val = tls.get("alpn") or []
                        if isinstance(alpn_val, list):
                            alpn = ",".join([str(a).strip() for a in alpn_val if str(a).strip()])
                        else:
                            alpn = clean_text(alpn_val, 100)
                        certs = tls.get("certificates") if isinstance(tls.get("certificates"), list) else []
                        c0 = certs[0] if certs and isinstance(certs[0], dict) else {}
                        cfile = str(c0.get("certificateFile") or "").strip()
                        kfile = str(c0.get("keyFile") or "").strip()
                        if cfile and kfile and os.path.isfile(cfile) and os.path.isfile(kfile):
                            cert, key = cfile, kfile
                        else:
                            inline_cert = str(c0.get("certificate") or "").strip()
                            inline_key = str(c0.get("key") or "").strip()
                            if inline_cert and inline_key:
                                imp_dir = os.path.join(VLESS_DIR, "imported")
                                os.makedirs(imp_dir, mode=0o700, exist_ok=True)
                                fname = "xui-" + str(xid) + "-" + hashlib.sha1(inline_cert.encode("utf-8")).hexdigest()[:10]
                                cert = os.path.join(imp_dir, fname + ".crt")
                                key = os.path.join(imp_dir, fname + ".key")
                                if not os.path.isfile(cert):
                                    with open(cert, "w", encoding="utf-8") as fh:
                                        fh.write(inline_cert + "\n")
                                    os.chmod(cert, 0o600)
                                if not os.path.isfile(key):
                                    with open(key, "w", encoding="utf-8") as fh:
                                        fh.write(inline_key + "\n")
                                    os.chmod(key, 0o600)
                            else:
                                skipped_inbounds.append({"id": xid, "remark": remark, "reason": "TLS certificate missing"})
                                errors.append(f"#{xid} {remark}: TLS certificate/key not found")
                                continue
                        if not sni:
                            match = re.search(r"/root/cert/([^/]+)/", cert)
                            if match:
                                sni = clean_text(match.group(1), 120)
                        if not sni:
                            try:
                                sni = clean_text(vless_settings().get("sni") or "", 120)
                            except Exception:
                                sni = ""
                        if not sni:
                            skipped_inbounds.append({"id": xid, "remark": remark, "reason": "TLS SNI missing"})
                            errors.append(f"#{xid} {remark}: TLS SNI missing")
                            continue
                        if not alpn and network == "grpc":
                            alpn = "h2,http/1.1"
                        alpn = clean_text(alpn, 100)
                    ss_method = "aes-256-gcm"
                existing_inb = conn.execute("SELECT * FROM v2_inbounds WHERE xui_inbound_id=? LIMIT 1", (xid,)).fetchone()
                if not existing_inb:
                    existing_inb = conn.execute(
                        "SELECT * FROM v2_inbounds WHERE port=? AND protocol=? AND network=? AND security=? AND remark=? LIMIT 1",
                        (port, proto, network, security, remark),
                    ).fetchone()
                    if existing_inb:
                        conn.execute("UPDATE v2_inbounds SET xui_inbound_id=? WHERE id=?", (xid, int(existing_inb["id"])))
                if existing_inb:
                    inb_id = int(existing_inb["id"])
                    existing_inbounds.append({"id": xid, "mk_id": inb_id, "remark": remark})
                else:
                    clash = conn.execute("SELECT id, remark FROM v2_inbounds WHERE port=? LIMIT 1", (port,)).fetchone()
                    if clash:
                        skipped_inbounds.append({"id": xid, "remark": remark, "reason": f"port {port} already used by MKGNPC inbound #{clash['id']}"})
                        errors.append(f"#{xid} {remark}: port {port} already used by inbound #{clash['id']}")
                        continue
                    external_busy = not v2_port_bindable(port)
                    enabled_flag = 1 if (int(src.get("enable") if src.get("enable") is not None else 1) and not external_busy) else 0
                    if external_busy:
                        disabled_ports.append(port)
                    try:
                        src_up = max(0, int(src.get("up") or 0))
                        src_down = max(0, int(src.get("down") or 0))
                    except Exception:
                        src_up = 0
                        src_down = 0
                    cur = conn.execute(
                        "INSERT INTO v2_inbounds(remark,protocol,port,listen,network,security,service_name,path,host,sni,alpn,cert,key,ss_method,enabled,is_default,self_signed,up,down,created_at,xui_inbound_id) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (remark, proto, port, "0.0.0.0", network, security, service_name, path, host, sni, alpn, cert, key,
                         ss_method, enabled_flag, 0, 1 if (security == "tls" and (sni or "").endswith(".local")) else 0,
                         src_up, src_down, now, xid),
                    )
                    inb_id = int(cur.lastrowid)
                    imported_inbounds.append({"id": xid, "mk_id": inb_id, "remark": remark, "port": port, "protocol": proto, "network": network, "security": security, "enabled": bool(enabled_flag)})
                    new_inbound_ids.append(inb_id)
                    if enabled_flag:
                        any_enabled_imported = True
                src_clients = settings.get("clients") if isinstance(settings.get("clients"), list) else []
                if proto == "shadowsocks" and not src_clients:
                    pw = str(settings.get("password") or "")
                    if pw:
                        src_clients = [{"email": remark, "password": pw, "enable": True}]
                for ci, c in enumerate(src_clients):
                    if not isinstance(c, dict):
                        continue
                    orig_email = xui_clean_name(c.get("email") or "") or (remark + "-" + str(ci + 1))
                    c_uuid = ""
                    password = ""
                    flow = ""
                    if proto in ("vless", "vmess"):
                        c_uuid = str(c.get("id") or c.get("uuid") or "").strip()
                        if not uuid_re.match(c_uuid):
                            skipped_clients += 1
                            errors.append(f"#{xid} client {orig_email}: invalid UUID")
                            continue
                        if proto == "vless":
                            flow = str(c.get("flow") or "").strip()
                            if flow not in V2_VLESS_FLOWS:
                                flow = ""
                            if flow and not (network == "tcp" and security == "tls"):
                                flow = ""
                        existing_c = conn.execute(
                            "SELECT id FROM v2_clients WHERE inbound_id=? AND lower(xui_email)=lower(?) AND lower(uuid)=lower(?) LIMIT 1",
                            (inb_id, orig_email, c_uuid),
                        ).fetchone()
                    else:
                        password = str(c.get("password") or settings.get("password") or "").strip()
                        if not password:
                            skipped_clients += 1
                            errors.append(f"#{xid} client {orig_email}: missing password")
                            continue
                        existing_c = conn.execute(
                            "SELECT id FROM v2_clients WHERE inbound_id=? AND lower(xui_email)=lower(?) AND password=? LIMIT 1",
                            (inb_id, orig_email, password),
                        ).fetchone()
                    if existing_c:
                        skipped_clients += 1
                        continue
                    base_slug = xui_slug(orig_email)
                    cand = base_slug
                    uniq = 0
                    while cand.lower() in used_emails:
                        suffix = "_" + str(xid) + (("_" + str(uniq)) if uniq else "")
                        cand = (base_slug[:max(1, 48 - len(suffix))].rstrip("._-") + suffix)
                        uniq += 1
                    used_emails.add(cand.lower())
                    comment = clean_text(c.get("comment") or "", 80)
                    c_remark = comment or (orig_email if orig_email.lower() != cand.lower() else "")
                    try:
                        raw_exp = int(c.get("expiryTime") or 0)
                    except Exception:
                        raw_exp = 0
                    if raw_exp > 0:
                        expires_at = raw_exp // 1000 if raw_exp > 10**11 else raw_exp
                        if expires_at < 946684800:
                            expires_at = 0
                    else:
                        expires_at = 0
                    try:
                        total_gb = max(0, int(float(c.get("totalGB") or 0)))
                    except Exception:
                        total_gb = 0
                    try:
                        limit_ip_val = max(0, int(c.get("limitIp") or 0))
                    except Exception:
                        limit_ip_val = 0
                    enabled_c = 1 if bool(c.get("enable", True)) else 0
                    t_up, t_down = traffic_map.get((xid, orig_email.lower()), (0, 0))
                    conn.execute(
                        "INSERT INTO v2_clients(inbound_id,email,uuid,password,flow,remark,enabled,expires_at,created_at,data_limit_bytes,limit_ip,up,down,stop_reason,xui_email) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (inb_id, cand, c_uuid, password, flow, c_remark, enabled_c, expires_at, now, total_gb,
                         limit_ip_val, t_up, t_down, "", orig_email),
                    )
                    imported_clients += 1
        if any_enabled_imported:
            try:
                v2ray_apply_config()
            except Exception as exc:
                errors.append("Xray apply failed; newly imported inbounds kept disabled: " + str(exc)[:200])
                with db() as conn:
                    for iid in new_inbound_ids:
                        conn.execute("UPDATE v2_inbounds SET enabled=0 WHERE id=?", (iid,))
                for item in imported_inbounds:
                    item["enabled"] = False
                try:
                    v2ray_apply_config()
                except Exception:
                    pass
    return {
        "ok": True,
        "inbounds_imported": len(imported_inbounds),
        "inbounds_existing": len(existing_inbounds),
        "inbounds_skipped": len(skipped_inbounds),
        "clients_imported": imported_clients,
        "clients_skipped": skipped_clients,
        "disabled_ports": sorted(set(disabled_ports)),
        "imported_inbounds": imported_inbounds,
        "skipped_inbounds": skipped_inbounds,
        "errors": errors[:40],
        "xui_db": db_path,
    }


def vless_default_context():
    with db() as conn:
        row = conn.execute("SELECT * FROM v2_inbounds WHERE is_default=1 ORDER BY id LIMIT 1").fetchone()
        if not row:
            v2_migrate_legacy(conn)
            row = conn.execute("SELECT * FROM v2_inbounds WHERE is_default=1 ORDER BY id LIMIT 1").fetchone()
        if not row:
            raise PanelError("Default VLESS inbound is missing")
        inb = dict(row)
        rows = [dict(r) for r in conn.execute("SELECT * FROM v2_clients WHERE inbound_id=? ORDER BY id DESC", (int(inb["id"]),)).fetchall()]
        clients = [v2_client_dict(c, inb) for c in rows]
    cfg = {
        "port": int(inb["port"] or VLESS_DEFAULT_PORT),
        "service_name": inb["service_name"] or VLESS_DEFAULT_SERVICE,
        "sni": inb["sni"] or "",
        "self_signed": bool(inb["self_signed"]),
        "cert": inb["cert"] or "",
        "key": inb["key"] or "",
        "network": inb["network"] or "grpc",
        "security": inb["security"] or "tls",
    }
    return clients, cfg, inb


def vless_apply_config(restart=True):
    return v2ray_apply_config(restart=restart)


def vless_build_config(cfg, clients):
    return {"log": {"loglevel": "warning"}, "inbounds": [], "outbounds": [{"protocol": "freedom", "tag": "direct"}]}


def vless_link(client, cfg=None):
    _, default_cfg, inb = vless_default_context()
    return v2_build_link(inb, client)


def vless_list_clients():
    clients, cfg, _ = vless_default_context()
    return clients, cfg


def vless_create(data):
    _, _, inb = vless_default_context()
    payload = dict(data)
    payload["inbound_id"] = int(inb["id"])
    return v2_clients_create(payload)


def vless_set_enabled(data):
    client_id = parse_limit_int(data.get("id"), 0, 1, 10**9, "Client ID")
    _, _, inb = vless_default_context()
    with db() as conn:
        row = conn.execute("SELECT id FROM v2_clients WHERE id=? AND inbound_id=?", (client_id, int(inb["id"]))).fetchone()
    if not row:
        raise PanelError("VLESS client not found")
    return v2_clients_toggle({"id": client_id, "enabled": bool(data.get("enabled"))})


def vless_delete(data):
    client_id = parse_limit_int(data.get("id"), 0, 1, 10**9, "Client ID")
    _, _, inb = vless_default_context()
    with db() as conn:
        row = conn.execute("SELECT id FROM v2_clients WHERE id=? AND inbound_id=?", (client_id, int(inb["id"]))).fetchone()
    if not row:
        raise PanelError("VLESS client not found")
    return v2_clients_delete({"id": client_id})


def vless_expire_check():
    now = int(time.time())
    try:
        with WRITE_LOCK:
            with db() as conn:
                rows = conn.execute(
                    "SELECT id FROM v2_clients WHERE enabled=1 AND expires_at>0 AND expires_at<=?",
                    (now,),
                ).fetchall()
                if not rows:
                    return
                conn.execute(
                    "UPDATE v2_clients SET enabled=0, stop_reason='Expired' WHERE enabled=1 AND expires_at>0 AND expires_at<=?",
                    (now,),
                )
            v2ray_apply_config()
        log(f"Xray expired client(s) disabled: {len(rows)}")
    except Exception as exc:
        log(f"Xray expiry check error: {exc}")


def backup_now():
    os.makedirs(BACKUP_DIR, exist_ok=True)
    host = socket.gethostname().split(".")[0]
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = f"{BACKUP_DIR}/fastdns-panel-{host}-{stamp}.tar.gz"
    xui_copy = ""
    xui_db = xui_db_path()
    if xui_db:
        try:
            xui_copy = f"/tmp/xui-backup-{stamp}.db"
            src = sqlite3.connect(f"file:{xui_db}?mode=ro", uri=True, timeout=10)
            dst = sqlite3.connect(xui_copy)
            src.backup(dst)
            dst.close(); src.close()
        except Exception as exc:
            log(f"3x-UI backup skipped: {exc}")
            xui_copy = ""
    try:
        with tarfile.open(path, "w:gz") as tar:
            for src, arc in [
                (CONF_DIR, "etc-fastdns-panel"),
                (CCD_DIR, "etc-openvpn-fastdns-ccd"),
                (os.path.join(EASYRSA_DIR, "pki"), "etc-openvpn-easy-rsa-fastdns-pki"),
                ("/etc/openvpn/server/fastdns.conf", "etc-openvpn-server-fastdns.conf"),
                ("/etc/openvpn/server/fastdns-auth.conf", "etc-openvpn-server-fastdns-auth.conf"),
                ("/etc/openvpn/fastdns-up.sh", "etc-openvpn-fastdns-up.sh"),
                (xui_copy, "etc-x-ui-x-ui.db"),
            ]:
                if src and os.path.exists(src):
                    tar.add(src, arcname=arc, recursive=True)
    finally:
        if xui_copy:
            try:
                os.unlink(xui_copy)
            except OSError:
                pass
    os.chmod(path, 0o600)
    old = sorted(glob.glob(f"{BACKUP_DIR}/fastdns-panel-*.tar.gz"))
    for stale in old[:-14]:
        try:
            os.unlink(stale)
        except OSError:
            pass
    return path


def list_backups():
    items = []
    for path in glob.glob(f"{BACKUP_DIR}/fastdns-panel-*.tar.gz"):
        name = os.path.basename(path)
        if not BACKUP_RE.match(name):
            continue
        try:
            st = os.stat(path)
        except OSError:
            continue
        items.append(
            {
                "name": name,
                "size": int(st.st_size),
                "mtime": int(st.st_mtime),
                "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
            }
        )
    items.sort(key=lambda x: x["mtime"], reverse=True)
    return items


def backup_path(name):
    name = str(name or "")
    if os.path.basename(name) != name or not BACKUP_RE.match(name):
        raise PanelError("Invalid backup name")
    path = os.path.join(BACKUP_DIR, name)
    if not os.path.isfile(path):
        raise PanelError("Backup not found")
    return path


def restore_archive(archive_path, source_name, restore_xui=False):
    if not os.path.isfile(archive_path):
        raise PanelError("Backup archive not found")
    os.makedirs(RESTORE_ROOT, mode=0o700, exist_ok=True)
    os.chmod(RESTORE_ROOT, 0o700)
    stamp = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    stage = os.path.join(RESTORE_ROOT, f"files-{stamp}")
    script = os.path.join(RESTORE_ROOT, f"restore-{stamp}.sh")
    lock_path = os.path.join(RESTORE_ROOT, "restore.lock")
    if os.path.exists(lock_path):
        try:
            if time.time() - os.path.getmtime(lock_path) < 900:
                raise PanelError("A restore is already in progress — wait for it to finish")
            os.unlink(lock_path)
        except OSError:
            raise PanelError("A restore is already in progress — wait for it to finish")
    os.makedirs(stage, mode=0o700)
    prefixes = (
        "etc-fastdns-panel/",
        "etc-openvpn-fastdns-ccd/",
        "etc-openvpn-easy-rsa-fastdns-pki/",
    )
    exacts = {
        "etc-openvpn-server-fastdns.conf",
        "etc-openvpn-server-fastdns-auth.conf",
        "etc-openvpn-fastdns-up.sh",
        "etc-x-ui-x-ui.db",
    }
    safe = []
    try:
        with tarfile.open(archive_path, "r:gz") as tar:
            for member in tar.getmembers():
                name = member.name[2:] if member.name.startswith("./") else member.name
                if name in ("", "."):
                    continue
                if name.startswith("/") or ".." in name.split("/"):
                    raise PanelError("Unsafe path inside backup archive")
                if not (name.startswith(prefixes) or name in exacts):
                    continue
                if member.issym() or member.islnk() or member.isdev():
                    continue
                if member.isfile() or member.isdir():
                    member.name = name
                    safe.append(member)
            names = {m.name for m in safe}
            if "etc-fastdns-panel/panel.db" not in names or "etc-fastdns-panel/config.json" not in names:
                raise PanelError("Invalid MKGNPC backup: missing panel.db or config.json")
            if sum(m.size for m in safe if m.isfile()) > 512 * 1024 * 1024:
                raise PanelError("Backup archive is too large")
            for member in safe:
                tar.extract(member, stage, set_attrs=True)
    except PanelError:
        os.rmdir(stage) if not os.listdir(stage) else None
        raise
    except Exception as exc:
        try:
            for root_dir, dirs, files in os.walk(stage, topdown=False):
                for fn in files:
                    os.unlink(os.path.join(root_dir, fn))
                for dn in dirs:
                    os.rmdir(os.path.join(root_dir, dn))
            os.rmdir(stage)
        except OSError:
            pass
        raise PanelError("Invalid or corrupted backup archive: " + str(exc)[:120])

    safety = backup_now()
    xui_flag = "1" if restore_xui else "0"
    safe_source = re.sub(r"[^A-Za-z0-9._-]", "_", clean_text(source_name, 120)) or "upload"
    try:
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.write(lock_fd, f"{stamp} {safe_source}\n".encode("utf-8"))
        os.close(lock_fd)
    except FileExistsError:
        raise PanelError("A restore is already in progress — wait for it to finish")
    except OSError:
        raise PanelError("Could not create restore lock")
    script_body = f"""#!/bin/bash
set -u
STAGE='{stage}'
LOCK='{lock_path}'
LOG=/var/log/fastdns-restore.log
exec >>"$LOG" 2>&1
echo "[$(date '+%Y-%m-%d %H:%M:%S')] MKGNPC restore from {safe_source} (3x-UI={xui_flag})"
sleep 3
systemctl stop fastdns-panel >/dev/null 2>&1 || true
systemctl stop openvpn-server@fastdns >/dev/null 2>&1 || true
systemctl stop openvpn-server@fastdns-auth >/dev/null 2>&1 || true
OK=1
if [ -d "$STAGE/etc-fastdns-panel" ]; then
  rm -rf /etc/fastdns-panel
  mkdir -p /etc/fastdns-panel
  cp -a "$STAGE/etc-fastdns-panel/." /etc/fastdns-panel/ || OK=0
fi
if [ -d "$STAGE/etc-openvpn-fastdns-ccd" ]; then
  rm -rf /etc/openvpn/fastdns-ccd
  mkdir -p /etc/openvpn/fastdns-ccd
  cp -a "$STAGE/etc-openvpn-fastdns-ccd/." /etc/openvpn/fastdns-ccd/ || OK=0
else
  mkdir -p /etc/openvpn/fastdns-ccd
fi
if [ -d "$STAGE/etc-openvpn-easy-rsa-fastdns-pki" ]; then
  mkdir -p /etc/openvpn/easy-rsa-fastdns
  rm -rf /etc/openvpn/easy-rsa-fastdns/pki
  mkdir -p /etc/openvpn/easy-rsa-fastdns/pki
  cp -a "$STAGE/etc-openvpn-easy-rsa-fastdns-pki/." /etc/openvpn/easy-rsa-fastdns/pki/ || OK=0
fi
if [ -f "$STAGE/etc-openvpn-server-fastdns.conf" ]; then
  cp -a "$STAGE/etc-openvpn-server-fastdns.conf" /etc/openvpn/server/fastdns.conf || OK=0
fi
if [ -f "$STAGE/etc-openvpn-server-fastdns-auth.conf" ]; then
  cp -a "$STAGE/etc-openvpn-server-fastdns-auth.conf" /etc/openvpn/server/fastdns-auth.conf || OK=0
fi
if [ -f "$STAGE/etc-openvpn-fastdns-up.sh" ]; then
  cp -a "$STAGE/etc-openvpn-fastdns-up.sh" /etc/openvpn/fastdns-up.sh || OK=0
  chmod 755 /etc/openvpn/fastdns-up.sh 2>/dev/null || true
fi
rm -f /etc/fastdns-panel/panel.db-wal /etc/fastdns-panel/panel.db-shm
chmod 700 /etc/fastdns-panel /etc/openvpn/fastdns-ccd /etc/openvpn/easy-rsa-fastdns/pki 2>/dev/null || true
chmod 600 /etc/fastdns-panel/panel.db /etc/fastdns-panel/config.json 2>/dev/null || true
chown -R root:root /etc/fastdns-panel /etc/openvpn/fastdns-ccd /etc/openvpn/easy-rsa-fastdns/pki 2>/dev/null || true
if [ "$OK" = "1" ]; then
  echo "MKGNPC files restored"
else
  echo "MKGNPC restore finished with copy errors"
fi
if [ "{xui_flag}" = "1" ] && [ -f "$STAGE/etc-x-ui-x-ui.db" ]; then
  echo "Restoring 3x-UI DB"
  systemctl stop x-ui >/dev/null 2>&1 || true
  mkdir -p /etc/x-ui
  if cp -a "$STAGE/etc-x-ui-x-ui.db" /etc/x-ui/x-ui.db; then
    rm -f /etc/x-ui/x-ui.db-wal /etc/x-ui/x-ui.db-shm
    chmod 600 /etc/x-ui/x-ui.db 2>/dev/null || true
    echo "3x-UI DB restored"
  else
    echo "3x-UI DB restore failed"
  fi
  systemctl start x-ui >/dev/null 2>&1 || true
fi
rm -rf "$STAGE"
rm -f "$LOCK"
systemctl start openvpn-server@fastdns >/dev/null 2>&1 || true
systemctl start openvpn-server@fastdns-auth >/dev/null 2>&1 || true
systemctl start fastdns-panel >/dev/null 2>&1 || true
systemctl try-restart fastdns >/dev/null 2>&1 || true
echo "[$(date '+%Y-%m-%d %H:%M:%S')] MKGNPC services restarted"
"""
    with open(script, "w", encoding="utf-8") as fh:
        fh.write(script_body)
    os.chmod(script, 0o700)
    for old_script in sorted(glob.glob(f"{RESTORE_ROOT}/restore-*.sh"))[:-50]:
        try:
            os.unlink(old_script)
        except OSError:
            pass
    try:
        subprocess.run(
            ["systemd-run", f"--unit=fastdns-restore-{stamp}", "--collect", "--quiet", "/bin/bash", script],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception:
        try:
            subprocess.Popen(
                ["/bin/bash", script],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except Exception:
            try:
                os.unlink(lock_path)
            except OSError:
                pass
            raise
    return {
        "ok": True,
        "scheduled": True,
        "source": safe_source,
        "safety_backup": os.path.basename(safety),
        "restore_xui": bool(restore_xui),
        "message": "Restore scheduled — services will restart in a few seconds.",
    }


def change_password(current_password, new_password):
    if len(new_password) < 4:
        raise PanelError("New password must be at least 4 characters")
    with CONFIG_LOCK:
        cfg = config()
        if not verify_password(current_password, cfg.get("password_hash", "")):
            raise PanelError("Current password is incorrect")
        cfg["password_hash"] = hash_password(new_password)
        write_config(cfg)
        config.cache = cfg


def new_session(username):
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    with SESSIONS_LOCK:
        SESSIONS[token] = {"user": username, "csrf": csrf, "expires": time.time() + SESSION_TTL}
    return token, csrf


def get_session(handler):
    cookie = SimpleCookie()
    try:
        cookie.load(handler.headers.get("Cookie", ""))
    except Exception:
        return None
    morsel = cookie.get("fdp_session")
    if not morsel:
        return None
    token = morsel.value
    with SESSIONS_LOCK:
        session = SESSIONS.get(token)
        if not session:
            return None
        if session["expires"] < time.time():
            del SESSIONS[token]
            return None
        return token, session


def login_allowed(ip):
    now = time.time()
    with LOGIN_LOCK:
        history = [t for t in LOGIN_FAILS.get(ip, []) if now - t < 300]
        LOGIN_FAILS[ip] = history
        return len(history) < 8


def record_login_fail(ip):
    with LOGIN_LOCK:
        LOGIN_FAILS.setdefault(ip, []).append(time.time())


def clear_login_fails(ip):
    with LOGIN_LOCK:
        LOGIN_FAILS.pop(ip, None)


HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="theme-color" content="#070b14">
<title>MKGNPC Panel · Mekong Technology</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Kantumruy+Pro:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<script>try{if(localStorage.getItem('mkgnpc_theme')==='light')document.documentElement.setAttribute('data-theme','light');}catch(e){}</script>
<style>
:root{
  --bg:#070b14;--bg2:#0b1120;--panel:rgba(15,23,42,.78);--panel-solid:#0f172a;--panel2:#131d33;--panel-hover:rgba(30,41,59,.68);
  --line:rgba(148,163,184,.14);--line-strong:rgba(148,163,184,.24);
  --text:#f1f5f9;--ink:#f8fafc;--ink2:#cbd5e1;--muted:#8899b2;
  --accent:#38bdf8;--accent-strong:#0284c7;--accent2:#6366f1;--accent-soft:rgba(56,189,248,.12);
  --blue:#38bdf8;--blue2:#60a5fa;--blue-soft:rgba(56,189,248,.12);
  --teal:#2dd4bf;--teal-soft:rgba(45,212,191,.12);
  --green:#34d399;--green-ink:#34d399;--green-bg:rgba(16,185,129,.12);--green-bd:rgba(16,185,129,.28);
  --red:#fb7185;--red-ink:#fb7185;--red-bg:rgba(244,63,94,.12);--red-bd:rgba(244,63,94,.28);
  --amber:#fbbf24;--amber-bg:rgba(245,158,11,.12);--amber-bd:rgba(245,158,11,.28);
  --purple:#a78bfa;--purple-bg:rgba(139,92,246,.14);--purple-bd:rgba(139,92,246,.28);
  --track:rgba(148,163,184,.14);--input-bg:rgba(7,11,20,.62);--input-focus:rgba(15,23,42,.95);
  --topbar-bg:rgba(7,11,20,.78);--modal-bg:rgba(13,20,36,.97);--toast-bg:#111a2e;
  --shadow:0 1px 0 rgba(255,255,255,.04) inset,0 18px 42px rgba(2,6,23,.48);
  --shadow-sm:0 1px 0 rgba(255,255,255,.03) inset,0 8px 22px rgba(2,6,23,.28);
  --radius:20px;--radius-sm:14px;
  --font:'Inter','Kantumruy Pro',system-ui,-apple-system,'Segoe UI',sans-serif;
  --mono:'JetBrains Mono',ui-monospace,Consolas,monospace;
}
html[data-theme="light"]{
  --bg:#f2f5fa;--bg2:#ffffff;--panel:rgba(255,255,255,.92);--panel-solid:#ffffff;--panel2:#f8fafc;--panel-hover:#f1f5fb;
  --line:#e2e8f0;--line-strong:#cbd5e1;
  --text:#0f172a;--ink:#0b1220;--ink2:#334155;--muted:#64748b;
  --accent:#0284c7;--accent-strong:#0369a1;--accent2:#4f46e5;--accent-soft:rgba(2,132,199,.1);
  --blue:#2563eb;--blue2:#3b82f6;--blue-soft:#eff6ff;
  --teal:#0d9488;--teal-soft:#f0fdfa;
  --green:#16a34a;--green-ink:#15803d;--green-bg:#f0fdf4;--green-bd:#bbf7d0;
  --red:#e11d48;--red-ink:#be123c;--red-bg:#fff1f2;--red-bd:#fecdd3;
  --amber:#d97706;--amber-bg:#fffbeb;--amber-bd:#fde68a;
  --purple:#7c3aed;--purple-bg:#f5f3ff;--purple-bd:#ddd6fe;
  --track:#e2e8f0;--input-bg:#f8fafc;--input-focus:#ffffff;
  --topbar-bg:rgba(242,245,250,.85);--modal-bg:#ffffff;--toast-bg:#ffffff;
  --shadow:0 1px 2px rgba(15,23,42,.04),0 14px 34px rgba(15,23,42,.07);
  --shadow-sm:0 1px 2px rgba(15,23,42,.04),0 6px 16px rgba(15,23,42,.05);
}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html{scroll-behavior:smooth}
body{
  margin:0;font-family:var(--font);color:var(--text);line-height:1.5;-webkit-font-smoothing:antialiased;min-height:100vh;
  background:
    radial-gradient(960px 520px at 88% -8%,rgba(56,189,248,.16),transparent 62%),
    radial-gradient(760px 460px at 8% 12%,rgba(99,102,241,.13),transparent 58%),
    var(--bg);
}
html[data-theme="light"] body{
  background:
    radial-gradient(900px 460px at 90% -8%,rgba(56,189,248,.15),transparent 60%),
    radial-gradient(700px 420px at 5% 8%,rgba(99,102,241,.08),transparent 58%),
    var(--bg);
}
button,input,textarea,select{font:inherit}
button{cursor:pointer}
a{color:inherit;text-decoration:none}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.hidden{display:none!important}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.mono{font-family:var(--mono);font-size:12px}
.muted{color:var(--muted)}
.empty{padding:38px 18px;text-align:center;color:var(--muted);font-size:13.5px}

/* Scrollbars */
::-webkit-scrollbar{width:8px;height:8px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:var(--line-strong);border-radius:99px}
::-webkit-scrollbar-thumb:hover{background:var(--muted)}

/* Usage bars */
.usage-bar,.mini{height:6px;background:var(--track);border-radius:99px;overflow:hidden;margin-top:6px;max-width:150px}
.usage-bar i,.mini i{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,var(--teal),var(--accent));transition:width .4s ease}
.usage-bar.over i,.mini.over i{background:linear-gradient(90deg,#fb7185,#e11d48)}
.mini{width:124px;margin:5px 0 4px}

/* Login Screen */
.login-wrap{
  min-height:100vh;display:grid;place-items:center;padding:24px 16px;position:relative;overflow:hidden;
  background:
    radial-gradient(880px 500px at 80% -10%,rgba(56,189,248,.22),transparent 62%),
    radial-gradient(760px 480px at 12% 100%,rgba(99,102,241,.2),transparent 60%),
    var(--bg);
}
.login-wrap::before{
  content:'';position:absolute;inset:0;pointer-events:none;
  background-image:linear-gradient(var(--line) 1px,transparent 1px),linear-gradient(90deg,var(--line) 1px,transparent 1px);
  background-size:48px 48px;opacity:.45;
  mask-image:radial-gradient(ellipse at 50% 42%,#000 18%,transparent 72%);
  -webkit-mask-image:radial-gradient(ellipse at 50% 42%,#000 18%,transparent 72%);
}
.login-card{
  position:relative;width:100%;max-width:420px;background:var(--panel);backdrop-filter:blur(22px);-webkit-backdrop-filter:blur(22px);
  border:1px solid var(--line-strong);border-radius:26px;padding:34px 30px 28px;
  box-shadow:0 32px 80px rgba(2,6,23,.55),0 1px 0 rgba(255,255,255,.08) inset;
  animation:fade .35s cubic-bezier(.2,.8,.2,1);
}
html[data-theme="light"] .login-card{box-shadow:0 30px 70px rgba(15,23,42,.12)}
.login-badge{
  display:inline-flex;align-items:center;gap:7px;padding:4px 11px;border-radius:999px;font-size:11px;font-weight:600;
  color:var(--accent);background:var(--accent-soft);border:1px solid rgba(56,189,248,.22);margin:0 auto 18px;letter-spacing:.04em;
}
.login-badge-wrap{display:flex;justify-content:center}
.login-badge .pulse{width:6px;height:6px;border-radius:50%;background:var(--green);box-shadow:0 0 0 3px rgba(52,211,153,.22)}
.brand{display:flex;align-items:center;justify-content:center;gap:12px;margin-bottom:10px;text-align:left}
.logo{
  width:44px;height:44px;flex:none;border-radius:14px;
  background:linear-gradient(135deg,#0284c7,#38bdf8 48%,#6366f1);
  display:grid;place-items:center;box-shadow:0 8px 22px rgba(56,189,248,.32),0 1px 0 rgba(255,255,255,.3) inset;
}
.logo svg{width:23px;height:23px;stroke:#fff;fill:none;stroke-width:2.1;stroke-linecap:round;stroke-linejoin:round}
.brand h1{margin:0;font:800 19px var(--font);letter-spacing:-.025em;color:var(--ink)}
.brand small{display:block;color:var(--accent);font:700 10.5px var(--font);letter-spacing:.16em;text-transform:uppercase;margin-top:2px}
.login-sub{text-align:center;color:var(--muted);font-size:13px;margin:0 0 22px}
.pass-wrap{position:relative}
.pass-wrap input{padding-right:44px}
.pass-eye{
  position:absolute;right:8px;top:50%;transform:translateY(-50%);border:0;background:transparent;
  color:var(--muted);width:32px;height:32px;border-radius:9px;display:grid;place-items:center;
}
.pass-eye:hover{color:var(--ink);background:var(--panel-hover)}
.pass-eye svg{width:17px;height:17px;stroke:currentColor;fill:none;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}
.login-foot{margin-top:18px;text-align:center;font-size:11.5px;color:var(--muted)}

/* Forms & Inputs */
label{display:block;font-size:12.5px;color:var(--ink2);margin:14px 0 6px;font-weight:600;letter-spacing:.01em}
input,textarea,select{
  width:100%;background:var(--input-bg);border:1px solid var(--line-strong);color:var(--text);
  border-radius:12px;padding:11px 14px;font-size:14px;outline:none;
  transition:border-color .16s,box-shadow .16s,background .16s;
}
input::placeholder,textarea::placeholder{color:var(--muted);opacity:.72}
input:focus,textarea:focus,select:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(56,189,248,.16);background:var(--input-focus)}
input[type=checkbox]{width:auto;accent-color:var(--accent)}
select{cursor:pointer}
textarea{min-height:80px;resize:vertical}

/* Buttons */
.btn{
  border:0;border-radius:12px;padding:10px 18px;font-weight:600;font-size:13.5px;
  display:inline-flex;align-items:center;justify-content:center;gap:7px;white-space:nowrap;
  transition:transform .12s,box-shadow .2s,background .18s,border-color .18s,color .18s;
}
.btn:active{transform:scale(.97)}
.btn:disabled{opacity:.5;cursor:not-allowed;transform:none}
.btn-primary{
  background:linear-gradient(135deg,#0284c7,#2563eb);color:#fff;
  box-shadow:0 8px 22px rgba(37,99,235,.32),0 1px 0 rgba(255,255,255,.22) inset;
}
.btn-primary:hover{background:linear-gradient(135deg,#0ea5e9,#3b82f6);box-shadow:0 10px 26px rgba(56,189,248,.38);transform:translateY(-1px)}
.btn-teal{
  background:linear-gradient(135deg,#0d9488,#0284c7);color:#fff;
  box-shadow:0 8px 20px rgba(13,148,136,.28),0 1px 0 rgba(255,255,255,.2) inset;
}
.btn-teal:hover{background:linear-gradient(135deg,#14b8a6,#0ea5e9);transform:translateY(-1px)}
.btn-ghost{background:var(--panel2);color:var(--ink2);border:1px solid var(--line-strong)}
.btn-ghost:hover{background:var(--panel-hover);border-color:var(--accent);color:var(--ink)}
.btn-green{background:var(--green-bg);color:var(--green-ink);border:1px solid var(--green-bd)}
.btn-green:hover{filter:brightness(1.08)}
.btn-red{background:var(--red-bg);color:var(--red-ink);border:1px solid var(--red-bd)}
.btn-red:hover{filter:brightness(1.08)}
.btn-sm{padding:8px 14px;font-size:13px;border-radius:10px}
.full{width:100%}
.icon-only{padding:8px 10px;font-size:15px;line-height:1;min-width:36px;min-height:36px}
.err{background:var(--red-bg);border:1px solid var(--red-bd);color:var(--red-ink);padding:10px 13px;border-radius:12px;font-size:13px;margin-bottom:12px}

/* App Shell */
.shell{display:grid;grid-template-columns:258px minmax(0,1fr);min-height:100vh;width:100%}
.mbar{display:none}
.nav-ov{display:none}

/* Sidebar */
.sidebar{
  background:var(--panel);backdrop-filter:blur(20px);-webkit-backdrop-filter:blur(20px);
  border-right:1px solid var(--line);display:flex;flex-direction:column;
  position:sticky;top:0;height:100vh;overflow-y:auto;padding:16px 12px 14px;z-index:30;
}
.side-brand{display:flex;align-items:center;gap:11px;padding:6px 10px 18px;margin-bottom:8px;border-bottom:1px solid var(--line)}
.side-brand .logo{width:38px;height:38px;border-radius:12px}
.side-brand .logo svg{width:20px;height:20px}
.side-brand h1{margin:0;font:800 15.5px var(--font);letter-spacing:-.02em;color:var(--ink)}
.side-brand small{display:block;color:var(--accent);font:700 10px var(--font);letter-spacing:.15em;text-transform:uppercase;margin-top:1px}
.nav-label{padding:14px 12px 6px;font:700 10.5px var(--font);letter-spacing:.13em;text-transform:uppercase;color:var(--muted)}
.nav{
  position:relative;display:flex;align-items:center;gap:11px;width:100%;padding:10px 12px;margin:1px 0;
  border:0;background:transparent;text-align:left;font:500 14px var(--font);color:var(--ink2);
  border-radius:11px;transition:background .15s,color .15s,transform .12s;
}
.nav svg{width:18px;height:18px;flex:none;stroke:currentColor;fill:none;stroke-width:1.85;stroke-linecap:round;stroke-linejoin:round;opacity:.85}
.nav:hover{background:var(--panel-hover);color:var(--ink)}
.nav:hover svg{opacity:1}
.nav.active{
  background:linear-gradient(90deg,var(--accent-soft),rgba(99,102,241,.08));
  color:var(--accent);font-weight:600;box-shadow:0 0 0 1px rgba(56,189,248,.18) inset;
}
.nav.active svg{opacity:1;color:var(--accent)}
.nav.active::before{content:'';position:absolute;left:0;top:8px;bottom:8px;width:3px;border-radius:0 4px 4px 0;background:var(--accent)}
.side-bottom{margin-top:auto;border-top:1px solid var(--line);padding:14px 6px 2px}
.side-user{
  display:flex;align-items:center;gap:10px;padding:10px;border-radius:13px;
  background:var(--panel2);border:1px solid var(--line);margin-bottom:10px;
}
.side-user b{display:block;color:var(--ink);font-size:13.5px;line-height:1.25}
.side-user .mono{display:block;color:var(--muted);font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:150px}
.avatar{
  width:36px;height:36px;flex:none;border-radius:11px;
  background:linear-gradient(135deg,#0284c7,#6366f1);display:grid;place-items:center;
  font:800 14px var(--font);color:#fff;box-shadow:0 4px 12px rgba(56,189,248,.28);
}
.side-actions{display:grid;grid-template-columns:1fr 1fr;gap:7px}

/* Main & Topbar */
.main{min-width:0;display:flex;flex-direction:column;padding:0 28px 48px}
.topbar{
  position:sticky;top:0;z-index:20;display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;
  margin:0 -28px 22px;padding:16px 28px;background:var(--topbar-bg);
  backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);border-bottom:1px solid var(--line);
}
.topbar h2{margin:0;font-size:clamp(20px,2.2vw,26px);line-height:1.2;letter-spacing:-.025em;font-weight:800;color:var(--ink)}
.topbar small{display:block;color:var(--muted);font-size:12.5px;margin-top:2px}
.top-right{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.pill{
  display:inline-flex;align-items:center;gap:6px;padding:6px 11px;border-radius:999px;font-size:11.5px;font-weight:600;
  border:1px solid var(--line-strong);background:var(--panel2);color:var(--ink2);font-variant-numeric:tabular-nums;
}
.dot{width:7px;height:7px;border-radius:50%;background:#64748b}
.pill.ok{color:var(--green-ink);border-color:var(--green-bd);background:var(--green-bg)}
.pill.ok .dot{background:var(--green);box-shadow:0 0 0 3px rgba(52,211,153,.2)}
.pill.bad{color:var(--red-ink);border-color:var(--red-bd);background:var(--red-bg)}
.pill.bad .dot{background:var(--red)}
.theme-btn{
  width:36px;height:36px;border-radius:10px;border:1px solid var(--line-strong);background:var(--panel2);
  color:var(--ink2);display:inline-grid;place-items:center;transition:border-color .15s,color .15s,background .15s;
}
.theme-btn:hover{border-color:var(--accent);color:var(--accent);background:var(--panel-hover)}
.theme-btn svg{width:17px;height:17px;stroke:currentColor;fill:none;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}

.content{display:flex;flex-direction:column;gap:18px;width:100%;max-width:1380px;margin-inline:auto}
.view{display:flex;flex-direction:column;gap:18px;animation:fade .22s ease}
.view.hidden{display:none!important}

/* KPI Summary Strip */
.ov-summary{
  background:var(--panel);backdrop-filter:blur(16px);border:1px solid var(--line);border-radius:var(--radius);
  box-shadow:var(--shadow-sm);padding:20px 22px;display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:18px;align-items:center;
}
.ov-sum-item{position:relative;min-width:0;padding-left:16px}
.ov-sum-item:first-child{padding-left:0}
.ov-sum-item + .ov-sum-item::before{content:'';position:absolute;left:0;top:4px;bottom:4px;width:1px;background:var(--line)}
.ov-sum-item span{display:block;color:var(--muted);font-size:11.5px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;margin-bottom:5px}
.ov-sum-item b{font:700 18px/1.25 var(--font);color:var(--ink);letter-spacing:-.02em;display:block;font-variant-numeric:tabular-nums}
.ov-pills{display:flex;gap:5px;flex-wrap:wrap;margin-top:4px}
.ov-pills .pill{padding:3px 9px;font-size:11px;box-shadow:none}

/* Radial Resource Gauges */
.ring-card{
  background:var(--panel);backdrop-filter:blur(16px);border:1px solid var(--line);border-radius:var(--radius);
  box-shadow:var(--shadow);padding:24px 20px;display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:20px;
}
.ring-item{
  display:flex;flex-direction:column;align-items:center;text-align:center;gap:10px;min-width:0;
  padding:14px 10px;border-radius:16px;background:var(--panel2);border:1px solid var(--line);
  transition:border-color .18s,transform .18s;
}
.ring-item:hover{border-color:var(--line-strong);transform:translateY(-2px)}
.ring{position:relative;width:120px;height:120px;flex:none}
.ring svg{width:100%;height:100%;transform:rotate(-90deg)}
.ring circle{fill:none;stroke-width:9.5}
.ring .bg{stroke:var(--track)}
.ring .fg{stroke:var(--accent);stroke-linecap:round;transition:stroke-dashoffset .65s cubic-bezier(.2,.8,.2,1);filter:drop-shadow(0 0 6px rgba(56,189,248,.35))}
.ring-item:nth-child(2) .fg{stroke:#818cf8;filter:drop-shadow(0 0 6px rgba(129,140,248,.35))}
.ring-item:nth-child(3) .fg{stroke:#2dd4bf;filter:drop-shadow(0 0 6px rgba(45,212,191,.35))}
.ring-item:nth-child(4) .fg{stroke:#fbbf24;filter:drop-shadow(0 0 6px rgba(251,191,36,.3))}
.ring > div{position:absolute;inset:0;display:grid;place-items:center}
.ring b{font:800 18px var(--font);color:var(--ink);font-variant-numeric:tabular-nums;letter-spacing:-.02em}
.ring-item > span{font-size:13px;color:var(--ink);font-weight:700;max-width:100%;line-height:1.35}
.ring-item > span small{display:block;color:var(--muted);font-weight:500;font-size:11.5px;margin-top:2px;font-variant-numeric:tabular-nums}

/* Bento Telemetry Cards */
.ov-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
.ov-card{
  background:var(--panel);backdrop-filter:blur(16px);border:1px solid var(--line);border-radius:var(--radius);
  box-shadow:var(--shadow-sm);overflow:hidden;min-width:0;transition:border-color .18s;
}
.ov-card:hover{border-color:var(--line-strong)}
.ov-card-h{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:15px 20px}
.ov-card-h h3{margin:0;font-size:14.5px;font-weight:700;color:var(--ink);letter-spacing:-.01em;display:flex;align-items:center;gap:8px}
.ov-card-b{border-top:1px solid var(--line);padding:16px 20px;min-height:60px;background:rgba(255,255,255,.01)}
.ov-tags{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.ov-two{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.ov-two small{display:block;color:var(--muted);font-size:11.5px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;margin-bottom:5px}
.ov-two b{font:700 18px/1.25 var(--font);color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;display:block;font-variant-numeric:tabular-nums}
.ov-row{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.ov-row small{display:block;color:var(--muted);font-size:11.5px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;margin-bottom:4px}
.ov-row b{font:600 13.5px var(--mono);color:var(--ink2)}
.ov-manage{display:grid;grid-template-columns:repeat(3,1fr);gap:8px}
.ov-mbtn{
  border:1px solid var(--line);background:var(--panel2);padding:10px 8px;border-radius:12px;
  font:600 13px var(--font);color:var(--ink2);display:flex;align-items:center;justify-content:center;gap:6px;
  transition:border-color .15s,background .15s,color .15s,transform .12s;
}
.ov-mbtn:hover{border-color:var(--accent);background:var(--accent-soft);color:var(--accent);transform:translateY(-1px)}

/* Generic Card & Tables */
.card{
  background:var(--panel);backdrop-filter:blur(16px);border:1px solid var(--line);border-radius:var(--radius);
  box-shadow:var(--shadow);overflow:hidden;min-width:0;
}
.card-head{
  display:flex;align-items:center;justify-content:space-between;gap:12px;padding:20px 22px 16px;
  border-bottom:1px solid var(--line);flex-wrap:wrap;
}
.card-head h3{margin:0;font-size:17px;font-weight:800;display:flex;align-items:center;gap:9px;color:var(--ink)}
.card-head p{margin:4px 0 0;font-size:13px;color:var(--muted);max-width:780px;line-height:1.5}
.table-wrap{overflow:auto}
table{width:100%;border-collapse:collapse;min-width:920px}
td:nth-child(3),th:nth-child(3){min-width:140px}
th{
  font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);font-weight:700;
  text-align:left;padding:12px 16px;border-bottom:1px solid var(--line);background:var(--panel2);white-space:nowrap;
}
td{padding:13px 16px;border-top:1px solid var(--line);font-size:13.5px;vertical-align:middle;color:var(--ink2)}
tbody tr:first-child td{border-top:0}
tbody tr{transition:background .12s}
tbody tr:hover{background:var(--panel-hover)}
.cname{font-weight:600;color:var(--ink);font-size:14px}
.cmeta{font-size:11.5px;color:var(--muted);margin-top:2px;font-family:var(--mono)}
.actions{display:flex;gap:6px;flex-wrap:nowrap}
.cell-tags{display:flex;gap:5px;flex-wrap:wrap;align-items:center}

/* Tags / Badges */
.tag{
  display:inline-flex;align-items:center;gap:5px;padding:3px 10px;border-radius:999px;
  font-size:11.5px;font-weight:600;border:1px solid var(--line-strong);background:var(--panel2);
  color:var(--ink2);white-space:nowrap;font-variant-numeric:tabular-nums;
}
.tag.on,.tag.ok{color:var(--green-ink);border-color:var(--green-bd);background:var(--green-bg)}
.tag.off{color:var(--red-ink);border-color:var(--red-bd);background:var(--red-bg)}
.tag.legacy{color:var(--amber);border-color:var(--amber-bd);background:var(--amber-bg)}
.tag.run,.tag.blue{color:var(--accent);border-color:rgba(56,189,248,.28);background:var(--accent-soft)}
.tag.violet{color:var(--purple);border-color:var(--purple-bd);background:var(--purple-bg)}
.tag.teal{color:var(--teal);border-color:rgba(45,212,191,.28);background:var(--teal-soft)}

/* Toolbars & Menus */
.in-topbar{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:15px 20px;border-bottom:1px solid var(--line);flex-wrap:wrap;background:rgba(255,255,255,.01)}
.gen-wrap{position:relative}
.gen-menu{
  position:absolute;left:0;top:calc(100% + 8px);min-width:210px;background:var(--modal-bg);
  border:1px solid var(--line-strong);border-radius:14px;box-shadow:0 20px 50px rgba(2,6,23,.5);padding:6px;z-index:40;
}
.gen-menu button{display:block;width:100%;text-align:left;border:0;background:none;padding:9px 12px;border-radius:9px;font:500 13px var(--font);color:var(--ink2)}
.gen-menu button:hover{background:var(--accent-soft);color:var(--accent)}
.in-toolbar{display:flex;align-items:center;gap:10px;padding:12px 20px;border-bottom:1px solid var(--line);flex-wrap:wrap}
.in-toolbar input{max-width:340px;padding:9px 13px;border-radius:11px;font-size:13.5px}

/* Toggle Switch */
.switch{position:relative;display:inline-block;width:42px;height:24px;flex:none;margin:0}
.switch input{opacity:0;width:0;height:0;position:absolute}
.switch span{position:absolute;inset:0;background:var(--line-strong);border-radius:999px;transition:background .2s;cursor:pointer}
.switch span::after{content:'';position:absolute;width:18px;height:18px;left:3px;top:3px;border-radius:50%;background:#fff;box-shadow:0 1px 4px rgba(0,0,0,.3);transition:transform .2s cubic-bezier(.2,.8,.2,1)}
.switch input:checked + span{background:linear-gradient(135deg,var(--teal),var(--accent))}
.switch input:checked + span::after{transform:translateX(18px)}
.switch.sm{width:36px;height:20px}
.switch.sm span::after{width:14px;height:14px}
.switch.sm input:checked + span::after{transform:translateX(16px)}

/* Inbounds Accordion */
.inbounds-body{padding:0}
.inbound-table-head{
  display:grid;grid-template-columns:50px 42px 58px minmax(150px,1.4fr) 62px minmax(110px,1fr) minmax(120px,1fr) minmax(130px,1fr) 74px 86px;
  gap:8px;align-items:center;padding:11px 20px;background:var(--panel2);border-bottom:1px solid var(--line);
  font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);font-weight:700;
}
.inbound-group{border-top:1px solid var(--line)}
.inbound-group:first-of-type{border-top:0}
.inbound-head{
  display:grid;grid-template-columns:50px 42px 58px minmax(150px,1.4fr) 62px minmax(110px,1fr) minmax(120px,1fr) minmax(130px,1fr) 74px 86px;
  gap:8px;align-items:center;padding:13px 20px;cursor:pointer;transition:background .14s;
}
.inbound-head:hover{background:var(--panel-hover)}
.inbound-id{
  width:28px;height:28px;border-radius:9px;background:var(--panel2);border:1px solid var(--line-strong);
  display:grid;place-items:center;color:var(--muted);font:700 11.5px var(--mono);flex:none;
}
.inbound-name{min-width:0}
.inbound-name b{display:block;font-size:14px;font-weight:700;color:var(--ink);word-break:break-word;line-height:1.35}
.inbound-name small{display:block;color:var(--muted);font-size:11.5px;margin-top:2px}
.inbound-menu-btn{border:0;background:transparent;width:30px;height:30px;border-radius:8px;color:var(--muted);font-size:18px;line-height:1;display:grid;place-items:center}
.inbound-menu-btn:hover{background:var(--panel-hover);color:var(--ink)}
.inbound-port{font-family:var(--mono);font-size:12.5px;color:var(--accent)}
.inbound-action .btn{padding:7px 12px;font-size:12.5px}
.inbound-clients{border-top:1px solid var(--line);background:var(--bg2)}
.inbound-clients .table-wrap{padding:0 12px 8px}
.inbound-clients table{min-width:780px}
.inbound-clients th{background:transparent}
.ibtn{
  border:1px solid var(--line-strong);background:var(--panel2);width:33px;height:33px;border-radius:9px;
  display:inline-grid;place-items:center;color:var(--ink2);transition:border-color .14s,color .14s,background .14s;
}
.ibtn:hover{border-color:var(--accent);color:var(--accent);background:var(--accent-soft)}
.ibtn.danger:hover{border-color:var(--red-bd);color:var(--red-ink);background:var(--red-bg)}
.ibtn svg{width:16px;height:16px;stroke:currentColor;fill:none;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}
.client-cell{display:flex;align-items:flex-start;gap:10px;min-width:0}
.cdot{width:8px;height:8px;border-radius:50%;background:#64748b;margin-top:6px;flex:none}
.cdot.on{background:var(--green);box-shadow:0 0 0 3px rgba(52,211,153,.2)}
.client-cell b{display:block;font-weight:600;color:var(--ink);font-size:13.5px;word-break:break-word}
.client-cell small{display:block;color:var(--muted);font-size:11px;font-family:var(--mono);margin-top:2px;word-break:break-word}
.traffic-cell{min-width:0;max-width:185px}
.traffic-cell b{font:600 12.5px var(--font);color:var(--ink);display:block;font-variant-numeric:tabular-nums}
.traffic-cell small{display:block;color:var(--muted);font-size:11px;font-family:var(--mono)}
.inbound-empty{padding:42px 18px;text-align:center;color:var(--muted);font-size:13.5px}

/* V2Ray & VLESS Lists */
.v2-table-head{
  display:grid;grid-template-columns:44px minmax(170px,1.4fr) 58px minmax(150px,1.1fr) minmax(120px,1fr) minmax(120px,1fr) 96px;
  gap:8px;align-items:center;padding:11px 18px;background:var(--panel2);border-bottom:1px solid var(--line);
  font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);font-weight:700;
}
.v2-group{border-top:1px solid var(--line)}
.v2-group:first-of-type{border-top:0}
.v2-head{
  display:grid;grid-template-columns:44px minmax(170px,1.4fr) 58px minmax(150px,1.1fr) minmax(120px,1fr) minmax(120px,1fr) 96px;
  gap:8px;align-items:center;padding:13px 18px;cursor:pointer;transition:background .14s;
}
.v2-head:hover{background:var(--panel-hover)}
.v2-traffic b{display:block;font:600 12.5px var(--font);color:var(--ink)}
.v2-traffic small{display:block;font-size:11px;color:var(--muted);margin-top:2px}
.v2-clients{border-top:1px solid var(--line);background:var(--bg2)}
.v2-clients .table-wrap{padding:0 12px 8px}
.v2-clients table{min-width:780px}
.v2-clients th{background:transparent}
.v2-more{padding:10px 18px;font-size:12px;color:var(--muted);border-top:1px solid var(--line)}
.v2-inactive{opacity:.65}
.vl-table-head{
  display:grid;grid-template-columns:44px minmax(150px,1.3fr) minmax(210px,1.7fr) 84px 62px 96px 56px;
  gap:8px;align-items:center;padding:11px 18px;background:var(--panel2);border-bottom:1px solid var(--line);
  font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);font-weight:700;
}
.vl-row{
  display:grid;grid-template-columns:44px minmax(150px,1.3fr) minmax(210px,1.7fr) 84px 62px 96px 56px;
  gap:8px;align-items:center;padding:13px 18px;border-top:1px solid var(--line);transition:background .14s;
}
.vl-row:first-of-type{border-top:0}
.vl-row:hover{background:var(--panel-hover)}
.vl-id{font:600 12px var(--mono);color:var(--muted)}
.vl-client b{display:block;font:600 14px var(--font);color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.vl-client small{display:block;font-size:11.5px;color:var(--muted);margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.vl-uuid{font-family:var(--mono);font-size:11.5px;color:var(--ink2);word-break:break-all}
.vl-enabled{display:flex;align-items:center}
.vl-actions{display:flex;justify-content:flex-end;gap:6px}
.vl-actions .btn{padding:7px 11px;font-size:12.5px}
.vl-actions .btn-red{padding:7px 10px}
.vl-service-line{display:flex;flex-wrap:wrap;gap:6px;margin-top:5px}
.vl-service-line .tag{font-size:11px;padding:2px 8px}

/* Standalone V2Ray inbounds */
.v3-table-head{
  display:grid;grid-template-columns:40px minmax(180px,1.5fr) 64px minmax(190px,1.5fr) minmax(100px,.8fr) 64px 230px;
  gap:8px;align-items:center;padding:11px 18px;background:var(--panel2);border-bottom:1px solid var(--line);
  font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);font-weight:700;
}
.v3-group{border-top:1px solid var(--line)}
.v3-group:first-of-type{border-top:0}
.v3-head{
  display:grid;grid-template-columns:40px minmax(180px,1.5fr) 64px minmax(190px,1.5fr) minmax(100px,.8fr) 64px 230px;
  gap:8px;align-items:center;padding:13px 18px;cursor:pointer;transition:background .14s;
}
.v3-head:hover{background:var(--panel-hover)}
.v3-head.is-off{opacity:.62}
.v3-id{font:600 12px var(--mono);color:var(--muted)}
.v3-name b{display:block;font:600 14px var(--font);color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.v3-name small{display:block;font-size:11.5px;color:var(--muted);margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.v3-port{font:600 13px var(--mono);color:var(--ink2)}
.v3-actions{display:flex;gap:5px;justify-content:flex-end;flex-wrap:wrap}
.v3-actions .btn{padding:7px 10px;font-size:12px;border-radius:10px}
.v3-clients{border-top:1px solid var(--line);background:var(--bg2)}
.v3-clients .table-wrap{padding:0 12px 8px;overflow-x:auto}
.v3-clients table{min-width:820px}
.v3-clients th{background:transparent}
.v3-cred{font-family:var(--mono);font-size:11.5px;color:var(--ink2);max-width:230px;word-break:break-all}
.v3-clients .actions{justify-content:flex-end}
.v3-clients .actions .btn{padding:7px 10px;font-size:12px}
.v3-empty-hint{font-size:12px;color:var(--muted);padding:10px 4px 4px}

/* MKGNPC V2Ray workspace */
.xui-stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}
.xui-stat{
  display:flex;align-items:flex-start;gap:12px;min-width:0;padding:18px;
  background:var(--panel);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);
  border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow-sm);
}
.xui-stat-ico{
  width:40px;height:40px;flex:none;border-radius:12px;display:grid;place-items:center;
  background:var(--teal-soft);color:var(--teal);border:1px solid var(--line);
}
.xui-stat-ico svg{width:20px;height:20px;stroke:currentColor;fill:none;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}
.xui-stat > div:last-child{min-width:0;flex:1}
.xui-stat span{display:block;font-size:12px;color:var(--muted);font-weight:600;line-height:1.3}
.xui-stat b{display:block;font:800 23px/1.25 var(--font);color:var(--ink);letter-spacing:-.02em;margin-top:3px;font-variant-numeric:tabular-nums;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.xui-stat small{display:block;font-size:11.5px;color:var(--muted);margin-top:3px;line-height:1.35;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.xui-stat .vl-service-line{margin-top:6px}
.xui-stat .vl-service-line .tag{font-size:10.5px;padding:2px 8px}
#v2SumServer{font-size:18px;letter-spacing:0;overflow:visible;text-overflow:clip}
.v2ray-view #topAddClientBtn{display:none!important}
.xui-card{overflow:hidden}
.xui-toolbar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:16px 18px 12px}
.xui-tool-left,.xui-tool-right{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.xui-round{
  width:42px;height:42px;flex:none;border-radius:50%;border:1px solid var(--line-strong);
  background:var(--panel2);color:var(--ink2);display:grid;place-items:center;padding:0;
  transition:transform .15s,border-color .15s,background .15s,color .15s;
}
.xui-round:hover{border-color:var(--teal);color:var(--teal);background:var(--teal-soft)}
.xui-round:active{transform:scale(.94)}
.xui-round svg{width:20px;height:20px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.xui-pull-btn{
  display:inline-flex;align-items:center;gap:6px;height:42px;padding:0 14px;border-radius:999px;
  border:1px solid var(--line-strong);background:var(--panel2);color:var(--ink2);
  font:600 12.5px var(--font);white-space:nowrap;transition:border-color .15s,color .15s,background .15s;
}
.xui-pull-btn:hover{border-color:var(--teal);color:var(--teal);background:var(--teal-soft)}
.xui-pull-btn:disabled{opacity:.55;cursor:wait}
.xui-pull-btn svg{width:16px;height:16px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.xui-round-primary{background:var(--teal);border-color:var(--teal);color:#fff;box-shadow:0 8px 20px rgba(13,148,136,.28)}
.xui-round-primary:hover{background:var(--teal);color:#fff;filter:brightness(1.06)}
html:not([data-theme="light"]) .xui-round-primary{color:#04212a}
.xui-filter{display:inline-flex;align-items:center;gap:8px;margin:0;font-size:12.5px;color:var(--muted);font-weight:600;cursor:pointer}
.xui-filter .switch{margin:0}
.xui-searchbar{position:relative;display:flex;align-items:center;padding:0 18px 14px}
.xui-searchbar svg{position:absolute;left:32px;width:17px;height:17px;stroke:var(--muted);fill:none;stroke-width:2;stroke-linecap:round;pointer-events:none}
.xui-searchbar input{
  width:100%;padding:11px 16px 11px 40px;border-radius:999px;background:var(--input-bg);
  border:1.5px solid var(--line);color:var(--text);font-size:14px;outline:none;
}
.xui-searchbar input:focus{background:var(--input-focus);border-color:var(--teal);box-shadow:0 0 0 4px var(--teal-soft)}
.xui-table-head{
  display:grid;grid-template-columns:46px 58px minmax(180px,1.7fr) 74px minmax(190px,1.3fr) 128px 52px;
  gap:8px;align-items:center;padding:11px 18px;background:var(--panel2);
  border-top:1px solid var(--line);border-bottom:1px solid var(--line);
  font-size:11px;text-transform:uppercase;letter-spacing:.07em;color:var(--muted);font-weight:700;
}
.xui-inb{border-bottom:1px solid var(--line)}
.xui-inb:last-child{border-bottom:0}
.xui-inb-head{
  display:grid;grid-template-columns:46px 58px minmax(180px,1.7fr) 74px minmax(190px,1.3fr) 128px 52px;
  gap:8px;align-items:center;padding:14px 18px;cursor:pointer;transition:background .15s;
}
.xui-inb-head:hover{background:var(--panel-hover)}
.xui-inb-head.is-open{background:var(--teal-soft)}
.xui-inb-head.is-off .xui-remark b,.xui-inb-head.is-off .xui-port{opacity:.6}
.xui-expand{
  width:34px;height:34px;border-radius:10px;border:1px solid var(--line-strong);
  background:var(--panel2);color:var(--teal);display:grid;place-items:center;padding:0;
  font:500 22px/1 var(--font);transition:background .15s,border-color .15s,color .15s;
}
.xui-expand:hover{border-color:var(--teal);background:var(--teal-soft)}
.xui-inb-head.is-open .xui-expand{background:var(--teal);border-color:var(--teal);color:#fff}
html:not([data-theme="light"]) .xui-inb-head.is-open .xui-expand{color:#04212a}
.xui-id{font:600 12.5px var(--mono);color:var(--muted)}
.xui-remark{min-width:0}
.xui-remark b{display:block;font:700 14.5px/1.35 var(--font);color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.xui-remark small{display:none;font-size:12px;color:var(--muted);margin-top:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.xui-tags{display:flex;gap:5px;flex-wrap:wrap;margin-top:5px}
.xui-tags .tag{font-size:10.5px;padding:2px 8px}
.xui-port{font:600 13px var(--mono);color:var(--ink2)}
.xui-clients-cell{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.xui-kebab{
  width:36px;height:36px;border-radius:10px;border:1px solid transparent;background:transparent;
  color:var(--muted);display:grid;place-items:center;padding:0;
  transition:background .15s,border-color .15s,color .15s;
}
.xui-kebab:hover{background:var(--panel2);border-color:var(--line-strong);color:var(--ink)}
.xui-kebab svg{width:19px;height:19px;stroke:currentColor;fill:currentColor;stroke-width:0}
.xui-kebab.sm{width:30px;height:30px;border-radius:8px}
.xui-clients-panel{background:var(--bg2);border-top:1px solid var(--line);padding:4px 12px 12px}
.xui-chead{
  display:grid;grid-template-columns:38px minmax(170px,1.5fr) minmax(130px,1fr) minmax(160px,1.2fr) 104px;
  gap:8px;align-items:center;padding:10px 12px 8px;font-size:10.5px;
  text-transform:uppercase;letter-spacing:.07em;color:var(--muted);font-weight:700;
}
.xui-cl{display:grid;grid-template-columns:38px minmax(170px,1.5fr) minmax(130px,1fr) minmax(160px,1.2fr) 104px;gap:8px;align-items:center;padding:10px 12px;border-radius:14px;transition:background .15s}
.xui-cl:hover{background:var(--panel-hover)}
.xui-cl.is-off .xui-cl-main b,.xui-cl.is-off .xui-cred,.xui-cl.is-off .xui-usage b{opacity:.58}
.xui-cl-main{display:flex;align-items:flex-start;gap:9px;min-width:0}
.xui-cl-main b{display:block;font:600 13.5px/1.35 var(--font);color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.xui-cl-main small{display:block;font-size:11.5px;color:var(--muted);margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.xui-usage{min-width:0}
.xui-usage b{display:block;font:600 12.5px/1.3 var(--font);color:var(--ink);font-variant-numeric:tabular-nums;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.xui-usage small{display:block;font-size:10.5px;color:var(--muted);margin-top:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.xui-bar{height:4px;border-radius:99px;background:var(--track);overflow:hidden;margin-top:4px;max-width:130px}
.xui-bar i{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,var(--teal),#2dd4bf)}
.xui-bar.over i{background:linear-gradient(90deg,#f87171,var(--red))}
.xui-cred{font-family:var(--mono);font-size:11.5px;color:var(--ink2);word-break:break-all;max-height:34px;overflow:hidden}
.xui-copy{
  justify-self:end;padding:8px 13px;border-radius:10px;border:1px solid var(--line-strong);
  background:var(--panel2);color:var(--ink2);font:600 12.5px var(--font);white-space:nowrap;
  transition:border-color .15s,color .15s,background .15s;
}
.xui-copy:hover{border-color:var(--teal);color:var(--teal);background:var(--teal-soft)}
.xui-empty{display:flex;align-items:center;justify-content:center;min-height:190px;text-align:center;color:var(--muted);font-size:14px;padding:26px 18px;line-height:1.6}
.xui-panel-empty{padding:18px 12px;color:var(--muted);font-size:13px;text-align:center}
.xui-empty-btn{margin-top:12px}
.xui-menu{
  position:fixed;z-index:85;min-width:218px;max-width:calc(100vw - 16px);padding:8px;
  background:var(--modal-bg);border:1px solid var(--line-strong);border-radius:16px;
  box-shadow:0 20px 55px rgba(2,6,23,.5);animation:fade .14s ease;
}
.xui-menu-item{
  display:flex;align-items:center;gap:12px;width:100%;border:0;background:transparent;
  color:var(--ink2);font:500 13.5px var(--font);padding:11px 12px;border-radius:11px;text-align:left;
  transition:background .13s,color .13s;
}
.xui-menu-item:hover{background:var(--panel2);color:var(--ink)}
.xui-menu-item.danger{color:var(--red-ink)}
.xui-menu-item.danger:hover{background:var(--red-bg)}
.xui-menu-item svg{width:17px;height:17px;flex:none;stroke:currentColor;fill:none;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}
.xui-menu-sep{height:1px;background:var(--line);margin:6px 4px}
.xui-menu-toggle{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:9px 12px;font:500 13.5px var(--font);color:var(--ink2)}
.xui-menu-toggle .switch{margin:0}

/* MKGNPC modal */
.modal.xui-modal{
  width:min(580px,100%);max-height:92vh;padding:0;display:flex;flex-direction:column;
  overflow:hidden;background:var(--modal-bg);border-radius:24px;
}
.xui-modal-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:20px 22px 16px;border-bottom:1px solid var(--line);flex:none}
.xui-modal-head h3{margin:0;font-size:20px;font-weight:800;color:var(--ink);letter-spacing:-.01em}
.xui-close{width:36px;height:36px;flex:none;border-radius:50%;border:0;background:transparent;color:var(--muted);font:400 26px/1 var(--font);display:grid;place-items:center;padding:0;transition:background .15s,color .15s}
.xui-close:hover{background:var(--panel2);color:var(--ink)}
.xui-modal-body{padding:18px 22px 6px;overflow-y:auto;flex:1;min-height:0}
.xui-modal-foot{display:flex;justify-content:flex-end;gap:10px;padding:14px 22px calc(16px + env(safe-area-inset-bottom));border-top:1px solid var(--line);background:var(--modal-bg);flex:none}
.xui-modal-foot .btn{border-radius:999px;padding:11px 22px;min-width:98px}
.xui-btn-primary{background:var(--teal);color:#fff;box-shadow:0 8px 20px rgba(13,148,136,.25)}
.xui-btn-primary:hover{filter:brightness(1.06)}
html:not([data-theme="light"]) .xui-btn-primary{color:#04212a}
.xui-field{margin-bottom:14px}
.xui-field label{display:block;margin:0 0 7px;font-size:13px;font-weight:600;color:var(--ink2)}
.xui-field input,.xui-field select{
  width:100%;border-radius:14px;padding:12px 14px;background:var(--input-bg);
  border:1.5px solid var(--line);color:var(--text);font-size:14.5px;outline:none;
}
.xui-field input:focus,.xui-field select:focus{border-color:var(--teal);box-shadow:0 0 0 4px var(--teal-soft);background:var(--input-focus)}
.xui-grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.xui-switch-row{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:2px 0 12px;border-bottom:1px solid var(--line);margin-bottom:16px}
.xui-switch-row label:first-child{display:block;margin:0;font-size:14px;font-weight:700;color:var(--ink)}
.xui-switch-row .switch{margin:0}
.xui-section{border:1px solid var(--line);border-radius:16px;padding:14px;margin:2px 0 14px;background:var(--panel2)}
.xui-section-title{font-size:11.5px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:var(--muted);margin-bottom:11px}
.xui-input-row{display:flex;gap:8px;align-items:stretch}
.xui-input-row input{flex:1;min-width:0}
.xui-mini-btn{
  width:46px;flex:none;border-radius:14px;border:1.5px solid var(--line-strong);background:var(--panel2);
  color:var(--ink2);font-size:18px;display:grid;place-items:center;padding:0;
  transition:border-color .15s,color .15s,background .15s;
}
.xui-mini-btn:hover{border-color:var(--teal);color:var(--teal);background:var(--teal-soft)}
.xui-modal-hint{font-size:12.5px;color:var(--muted);line-height:1.55;margin:0 0 14px}
.xui-error-inline{font-size:12px;color:var(--muted);margin:-6px 0 10px;line-height:1.45}

@media(max-width:1080px){
  .xui-stats{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media(max-width:860px){
  .xui-stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
  .xui-stat{padding:14px 13px;gap:10px;border-radius:18px}
  .xui-stat-ico{width:34px;height:34px;border-radius:10px}
  .xui-stat-ico svg{width:17px;height:17px}
  .xui-stat span{font-size:11px}
  .xui-stat b{font-size:19px;margin-top:2px}
  .xui-stat b#v2SumServer{font-size:13px;white-space:normal;word-break:break-all}
  .xui-stat small{font-size:10.5px}
  .xui-card{border-radius:20px}
  .xui-toolbar{padding:14px 14px 10px}
  .xui-round{width:40px;height:40px}
  .xui-pull-btn{height:40px;padding:0 11px;font-size:11.5px}
  .xui-searchbar{padding:0 14px 12px}
  .xui-searchbar svg{left:28px}
  .xui-table-head{display:none}
  .xui-inb-head{display:flex;align-items:center;gap:10px;padding:13px 12px}
  .xui-inb-head .xui-expand{order:0;width:32px;height:32px;border-radius:9px;font-size:20px}
  .xui-inb-head .xui-id{order:1;min-width:22px;font-size:12px}
  .xui-inb-head .xui-remark{order:2;flex:1 1 auto;min-width:0}
  .xui-inb-head .xui-remark b{font-size:15px;white-space:normal;overflow:visible;text-overflow:clip;word-break:break-word}
  .xui-inb-head .xui-remark small{display:block;white-space:normal;overflow:visible;text-overflow:clip}
  .xui-inb-head .xui-tags,.xui-inb-head .xui-port,.xui-inb-head .xui-clients-cell{display:none}
  .xui-inb-head .xui-kebab{order:3;margin-left:auto;flex:none}
  .xui-clients-panel{padding:2px 6px 10px}
  .xui-chead{display:none}
  .xui-cl{display:flex;align-items:center;gap:8px;padding:11px 6px;border-radius:0;border-bottom:1px solid var(--line)}
  .xui-cl:last-child{border-bottom:0}
  .xui-cl .xui-kebab{order:0;flex:none;width:30px;height:30px}
  .xui-cl .xui-cl-main{order:1;flex:1 1 auto;min-width:0}
  .xui-cl .xui-cl-main b{font-size:14px}
  .xui-cl .xui-cl-main small{white-space:normal;overflow:visible;text-overflow:clip}
  .xui-cl .xui-cred,.xui-cl .xui-usage{display:none}
  .xui-cl .xui-copy{order:2;flex:none;padding:7px 11px;font-size:12px;border-radius:9px}
  .xui-panel-empty{padding:16px 8px}
  .modal.xui-modal{width:100%;max-height:94vh;border-radius:22px}
  .xui-modal-head{padding:17px 18px 14px}
  .xui-modal-head h3{font-size:18px}
  .xui-modal-body{padding:14px 18px 4px}
  .xui-modal-foot{padding:12px 18px calc(14px + env(safe-area-inset-bottom))}
  .xui-modal-foot .btn{flex:1;min-width:0}
  .xui-grid2{grid-template-columns:1fr;gap:0}
  .xui-field{margin-bottom:13px}
  .xui-field input,.xui-field select{font-size:16px;padding:12px 14px}
  .xui-section{padding:13px}
  .xui-filter span{font-size:12px}
}
@media(max-width:600px){
  .modal-bg{padding:10px 8px}
  .xui-stats{gap:8px}
  .xui-stat{padding:12px 11px;gap:9px}
  .xui-stat-ico{width:30px;height:30px;border-radius:9px}
  .xui-stat-ico svg{width:15px;height:15px}
  .xui-stat b{font-size:18px}
  .xui-stat .vl-service-line .tag{font-size:9.5px;padding:2px 6px}
  .xui-toolbar{gap:8px}
  .xui-tool-left,.xui-tool-right{gap:8px}
}

/* Settings Grid */
.set-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
.set-row{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 0;border-top:1px solid var(--line);font-size:13.5px}
.set-row:first-child{border-top:0;padding-top:0}
.set-row span{color:var(--muted)}
.set-row b{color:var(--ink);font-weight:600;text-align:right;word-break:break-word;font-family:var(--mono);font-size:12.5px}

/* Modals */
.modal-bg{position:fixed;inset:0;background:rgba(2,6,23,.68);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);display:grid;place-items:center;padding:18px;z-index:60}
.modal{
  width:min(560px,100%);max-height:92vh;overflow:auto;background:var(--modal-bg);
  border:1px solid var(--line-strong);border-radius:22px;padding:24px;
  box-shadow:0 36px 90px rgba(2,6,23,.6);animation:fade .2s cubic-bezier(.2,.8,.2,1);
}
.modal h3{margin:0 0 6px;font-size:19px;font-weight:800;color:var(--ink);letter-spacing:-.02em}
.modal p.hint{margin:0 0 14px;color:var(--muted);font-size:13px;line-height:1.55}
.modal-actions{display:flex;justify-content:flex-end;gap:8px;margin-top:18px;padding-top:14px;border-top:1px solid var(--line)}

/* Toasts */
.toast-wrap{position:fixed;right:18px;bottom:18px;display:flex;flex-direction:column;gap:8px;z-index:90}
.toast{
  background:var(--toast-bg);border:1px solid var(--line-strong);border-left:3px solid var(--accent);
  padding:12px 16px;border-radius:12px;font-size:13px;font-weight:500;color:var(--ink);min-width:220px;
  box-shadow:0 16px 40px rgba(2,6,23,.45);animation:in .18s ease;
}
.toast.ok{border-left-color:var(--green)}
.toast.err{border-left-color:var(--red)}

@keyframes in{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
@keyframes fade{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}

/* Responsive */
@media(max-width:1080px){
  .shell{grid-template-columns:232px minmax(0,1fr)}
  .main{padding:0 18px 40px}
  .topbar{margin:0 -18px 18px;padding:14px 18px}
}
@media(max-width:860px){
  body.nav-open{overflow:hidden}
  .shell{display:block;min-height:100vh}
  .mbar{
    display:flex;align-items:center;justify-content:space-between;gap:10px;
    position:sticky;top:0;z-index:45;padding:10px 14px;background:var(--topbar-bg);
    backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);border-bottom:1px solid var(--line);
  }
  .mbar-left{display:flex;align-items:center;gap:10px;min-width:0}
  .mbar-btn{
    width:40px;height:40px;flex:none;border-radius:11px;border:1px solid var(--line-strong);
    background:var(--panel2);display:grid;place-items:center;color:var(--ink);
  }
  .mbar-btn svg{width:20px;height:20px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
  .mbar-brand{display:flex;align-items:center;gap:9px;min-width:0}
  .mbar-brand .logo{width:34px;height:34px;border-radius:10px}
  .mbar-brand .logo svg{width:18px;height:18px}
  .mbar-brand b{display:block;font:800 13.5px var(--font);color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .mbar-brand small{display:block;color:var(--accent);font:700 9.5px var(--font);letter-spacing:.14em;text-transform:uppercase}
  .nav-ov{display:block;position:fixed;inset:0;z-index:65;background:rgba(2,6,23,.58);backdrop-filter:blur(3px);opacity:0;pointer-events:none;transition:opacity .2s ease}
  .nav-ov.show{opacity:1;pointer-events:auto}
  .sidebar{
    position:fixed;top:0;left:0;bottom:0;width:min(288px,84vw);height:100%;z-index:70;
    transform:translateX(-105%);transition:transform .24s cubic-bezier(.2,.8,.2,1);box-shadow:24px 0 60px rgba(2,6,23,.5);
  }
  .sidebar.open{transform:translateX(0)}
  .main{padding:14px 12px 44px}
  .topbar{position:static;margin:0 0 14px;padding:0;background:none;border:0;backdrop-filter:none}
  .top-right{width:100%;gap:6px}
  .top-right .btn-primary{flex:1;min-height:40px}
  .ov-summary{grid-template-columns:1fr 1fr;padding:14px;gap:14px}
  .ov-sum-item{padding-left:0}
  .ov-sum-item + .ov-sum-item::before{display:none}
  .ov-sum-item b{font-size:15.5px}
  .ring-card{grid-template-columns:1fr 1fr;padding:14px;gap:12px}
  .ring-item{padding:12px 8px}
  .ring{width:98px;height:98px}
  .ring b{font-size:15px}
  .ov-grid,.set-grid{grid-template-columns:1fr;gap:12px}
  .card table{min-width:0;width:100%}
  .card table thead{display:none}
  .card table tbody,.card table tr,.card table td{display:block;width:100%}
  .card table tr{padding:13px 14px;border-top:1px solid var(--line)}
  .card table tr:first-child{border-top:0}
  .card table td{border:0;min-width:0;padding:4px 0;display:flex;align-items:flex-start;justify-content:space-between;gap:12px;text-align:right;font-size:13px}
  .card table td::before{content:attr(data-label);flex:0 0 auto;color:var(--muted);font-size:11.5px;font-weight:600;text-align:left}
  .card table td:first-child{display:block;text-align:left;padding:0 0 6px}
  .card table td:first-child::before{display:none}
  .card table td.empty{display:block;text-align:center;padding:24px 0}
  .card table td.empty::before{display:none}
  .card table td .traffic-cell{max-width:100%;text-align:right}
  .card table td .traffic-cell .mini{margin-left:auto}
  .inbound-table-head,.v2-table-head,.vl-table-head{display:none}
  .inbound-head,.v2-head,.vl-row{display:flex;flex-wrap:wrap;align-items:center;gap:8px;padding:13px 14px}
  .inbound-name{flex:1 1 100%;order:3}
  .inbound-enabled{order:2;margin-left:auto}
  .inbound-port,.inbound-protocol,.inbound-clients-cell,.inbound-duration{order:4}
  .inbound-traffic{order:4;flex:1 1 100%}
  .inbound-action{order:5;margin-left:auto}
  .v2-head .inbound-name{flex:1 1 100%;order:1}
  .v2-head .v2-traffic{order:3;margin-left:auto;text-align:right}
  .v2-head .inbound-action{order:4;margin-left:auto}
  .vl-row .vl-client{flex:1 1 calc(100% - 44px);min-width:0}
  .vl-row .vl-uuid{flex:1 1 100%}
  .vl-row .vl-enabled{margin-left:auto}
  .vl-row .vl-actions{flex:1 1 100%;justify-content:flex-end}
  .v3-table-head{display:none}
  .v3-head{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:13px 14px}
  .v3-head .v3-id{order:0}
  .v3-head .v3-name{order:1;flex:1 1 calc(100% - 36px);min-width:0}
  .v3-head .v3-port{order:2}
  .v3-head .v3-proto{order:3;flex:1 1 100%}
  .v3-head .v3-clients-cell{order:4}
  .v3-head .v3-enabled{order:4;margin-left:auto}
  .v3-head .v3-actions{order:5;flex:1 1 100%;justify-content:flex-end}
  .v3-clients .table-wrap{padding:0}
  .v3-clients table{min-width:0}
  .grid2{grid-template-columns:1fr}
  .modal{padding:20px 16px;border-radius:18px}
  .modal-actions .btn{flex:1}
}
@media(max-width:600px){
  input,textarea,select{font-size:16px}
  .login-card{padding:28px 20px 24px;border-radius:22px}
}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important;scroll-behavior:auto!important}}
</style>
</head>
<body>
<div id="loginView" class="login-wrap">
  <form id="loginForm" class="login-card" autocomplete="off">
    <div class="login-badge-wrap"><span class="login-badge"><span class="pulse"></span> Secure Control Center</span></div>
    <div class="brand">
      <div class="logo"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 4.6-3.2 8-8 9-4.8-1-8-4.4-8-9V6z"/><path d="M9 12l2 2 4-4"/></svg></div>
      <div><h1>Mekong Technology</h1><small>MKGNPC Panel</small></div>
    </div>
    <p class="login-sub">Sign in to manage tunnels, clients &amp; servers</p>
    <div id="loginError" class="err hidden"></div>
    <label for="loginUser">Username</label>
    <input id="loginUser" autocomplete="username" placeholder="admin" required>
    <label for="loginPass">Password</label>
    <div class="pass-wrap">
      <input id="loginPass" type="password" autocomplete="current-password" placeholder="••••••••" required>
      <button type="button" class="pass-eye" onclick="togglePassEye()" aria-label="Toggle password visibility">
        <svg viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg>
      </button>
    </div>
    <div style="height:18px"></div>
    <button id="loginBtn" class="btn btn-primary full" type="submit">Sign in to Panel</button>
    <div class="login-foot">MKGNPC · UDP-over-DNS &amp; OpenVPN Management</div>
  </form>
</div>

<div id="appView" class="shell hidden">
  <div class="mbar">
    <div class="mbar-left">
      <button class="mbar-btn" id="navToggle" type="button" onclick="toggleNav()" aria-label="Open menu" aria-expanded="false" aria-controls="sidebar"><svg viewBox="0 0 24 24"><path d="M4 7h16M4 12h16M4 17h16"/></svg></button>
      <div class="mbar-brand"><div class="logo"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 4.6-3.2 8-8 9-4.8-1-8-4.4-8-9V6z"/><path d="M9 12l2 2 4-4"/></svg></div><div><b>Mekong Technology</b><small>MKGNPC Panel</small></div></div>
    </div>
    <button class="theme-btn" type="button" onclick="toggleTheme()" title="Toggle theme" aria-label="Toggle theme"><svg viewBox="0 0 24 24"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg></button>
  </div>
  <div id="navOverlay" class="nav-ov" onclick="closeNav()"></div>
  <aside class="sidebar" id="sidebar">
    <div class="side-brand"><div class="logo"><svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 4.6-3.2 8-8 9-4.8-1-8-4.4-8-9V6z"/><path d="M9 12l2 2 4-4"/></svg></div><div><h1>Mekong Technology</h1><small>MKGNPC Panel</small></div></div>
    <div class="nav-label">Dashboard</div>
    <button class="nav active" id="nav-overview" type="button" onclick="showView('overview', this)"><svg viewBox="0 0 24 24"><path d="M4 19a8 8 0 1 1 16 0"/><path d="M12 19l4-6"/><circle cx="12" cy="19" r="1.5"/></svg>Overview</button>
    <button class="nav" id="nav-online" type="button" onclick="showView('online', this)"><svg viewBox="0 0 24 24"><path d="M3 12h4l3-8 4 16 3-8h4"/></svg>Online Users</button>
    <div class="nav-label">Services</div>
    <button class="nav" id="nav-inbounds" type="button" onclick="showView('inbounds', this)"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="14" rx="3"/><path d="M8 21h8M12 18v3"/></svg>Inbounds</button>
    <button class="nav" id="nav-v2ray" type="button" onclick="showView('v2ray', this)"><svg viewBox="0 0 24 24"><path d="M13 2 4 14h7l-1 8 9-12h-7z"/></svg>V2Ray</button>
    <div class="nav-label">System</div>
    <button class="nav" type="button" onclick="closeNav();openBackup()"><svg viewBox="0 0 24 24"><path d="M21 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v3M3 16v3a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-3M7 12h10M12 8v8"/></svg>Backup / Restore</button>
    <button class="nav" id="nav-settings" type="button" onclick="showView('settings', this)"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.9.3h.1a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.9v.1a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></svg>Panel Settings</button>
    <div class="side-bottom">
      <div class="side-user"><div class="avatar" id="avatarLetter">A</div><div><b id="sideUser">admin</b><div id="sideHost" class="mono"></div></div></div>
      <div class="side-actions">
        <button class="btn btn-ghost btn-sm" type="button" onclick="openPassword()">Password</button>
        <button class="btn btn-red btn-sm" type="button" onclick="doLogout()">Logout</button>
      </div>
    </div>
  </aside>
  <main class="main">
    <header class="topbar">
      <div><h2 id="pageTitle">Overview</h2><small id="subTitle">System status and real-time usage</small></div>
      <div class="top-right">
        <span class="pill mono" id="pillAddr">IP:8073</span>
        <span class="pill" id="pillFastdns"><span class="dot"></span> MKGNPC</span>
        <span class="pill" id="pillOpenvpn"><span class="dot"></span> OpenVPN</span>
        <button class="theme-btn" type="button" onclick="toggleTheme()" title="Toggle dark/light theme" aria-label="Toggle dark/light theme"><svg viewBox="0 0 24 24"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg></button>
        <button class="btn btn-ghost btn-sm" type="button" onclick="refreshAll()">Refresh</button>
        <button class="btn btn-primary btn-sm" id="topAddClientBtn" type="button" onclick="openCreate()">+ Add Client</button>
      </div>
    </header>
    <div class="content">
      <div id="view-overview" class="view">
        <section class="ov-summary">
          <div class="ov-sum-item"><span>Total Sent / Received</span><b id="ovSentRecv">—</b></div>
          <div class="ov-sum-item"><span>Total Usage</span><b id="ovUsage">—</b></div>
          <div class="ov-sum-item"><span>Total Inbounds</span><b id="ovInbounds">—</b></div>
          <div class="ov-sum-item"><span>Clients</span><div class="ov-pills"><span class="pill" id="ovClientTotal">0</span><span class="pill ok" id="ovClientOnline">0</span><span class="pill bad" id="ovClientOffline">0</span><span class="pill" id="ovClientAuth">0</span></div></div>
        </section>
        <section class="ring-card">
          <div class="ring-item">
            <div class="ring"><svg viewBox="0 0 120 120"><circle class="bg" cx="60" cy="60" r="48"/><circle class="fg" id="ringCpu" cx="60" cy="60" r="48" stroke-dasharray="301.593" stroke-dashoffset="301.593"/></svg><div><b id="ringCpuTxt">0%</b></div></div>
            <span>CPU <small id="ringCpuSub">—</small></span>
          </div>
          <div class="ring-item">
            <div class="ring"><svg viewBox="0 0 120 120"><circle class="bg" cx="60" cy="60" r="48"/><circle class="fg" id="ringRam" cx="60" cy="60" r="48" stroke-dasharray="301.593" stroke-dashoffset="301.593"/></svg><div><b id="ringRamTxt">0%</b></div></div>
            <span>RAM <small id="ringRamSub">—</small></span>
          </div>
          <div class="ring-item">
            <div class="ring"><svg viewBox="0 0 120 120"><circle class="bg" cx="60" cy="60" r="48"/><circle class="fg" id="ringSwap" cx="60" cy="60" r="48" stroke-dasharray="301.593" stroke-dashoffset="301.593"/></svg><div><b id="ringSwapTxt">0%</b></div></div>
            <span>Swap <small id="ringSwapSub">—</small></span>
          </div>
          <div class="ring-item">
            <div class="ring"><svg viewBox="0 0 120 120"><circle class="bg" cx="60" cy="60" r="48"/><circle class="fg" id="ringDisk" cx="60" cy="60" r="48" stroke-dasharray="301.593" stroke-dashoffset="301.593"/></svg><div><b id="ringDiskTxt">0%</b></div></div>
            <span>Storage <small id="ringDiskSub">—</small></span>
          </div>
        </section>
        <div class="ov-grid">
          <div class="ov-card">
            <div class="ov-card-h"><h3>OpenVPN</h3><span class="tag on" id="ovOpenvpnTag">—</span></div>
            <div class="ov-card-b ov-row">
              <div><small>Client endpoint</small><b id="ovOpenvpnInfo">UDP 1194 cert · 1195 user+pass</b></div>
              <button class="btn btn-ghost btn-sm" type="button" onclick="restartService('openvpn', this)">Restart</button>
            </div>
          </div>
          <div class="ov-card">
            <div class="ov-card-h"><h3>Manage</h3></div>
            <div class="ov-card-b ov-manage">
              <button class="ov-mbtn" type="button" onclick="openBackup()">Backup</button>
              <button class="ov-mbtn" type="button" onclick="refreshAll()">Refresh</button>
              <button class="ov-mbtn" type="button" onclick="openPassword()">Password</button>
            </div>
          </div>
          <div class="ov-card">
            <div class="ov-card-h"><h3>Uptime</h3></div>
            <div class="ov-card-b"><div class="ov-tags"><span class="tag run" id="ovOsUptime">—</span><span class="tag" id="ovPanelStatus">—</span></div></div>
          </div>
          <div class="ov-card">
            <div class="ov-card-h"><h3>System Load</h3></div>
            <div class="ov-card-b"><div class="ov-tags"><span class="tag run" id="ovLoad1">—</span><span class="tag run" id="ovLoad5">—</span><span class="tag run" id="ovLoad15">—</span></div></div>
          </div>
          <div class="ov-card">
            <div class="ov-card-h"><h3>Usage</h3></div>
            <div class="ov-card-b"><div class="ov-tags"><span class="tag run" id="ovPanelRam">—</span><span class="tag run" id="ovThreads">—</span></div></div>
          </div>
          <div class="ov-card">
            <div class="ov-card-h"><h3>Overall Speed</h3></div>
            <div class="ov-card-b ov-two">
              <div><small>Upload</small><b id="ovUpSpeed">—</b></div>
              <div><small>Download</small><b id="ovDownSpeed">—</b></div>
            </div>
          </div>
          <div class="ov-card">
            <div class="ov-card-h"><h3>Total Data</h3></div>
            <div class="ov-card-b ov-two">
              <div><small>Sent</small><b id="ovSent">—</b></div>
              <div><small>Received</small><b id="ovReceived">—</b></div>
            </div>
          </div>
          <div class="ov-card">
            <div class="ov-card-h"><h3>IP Addresses</h3></div>
            <div class="ov-card-b"><div class="ov-tags"><span class="tag run" id="ovPublicIp">—</span><span class="tag" id="ovLocalIps">—</span></div></div>
          </div>
          <div class="ov-card">
            <div class="ov-card-h"><h3>Connection Stats</h3></div>
            <div class="ov-card-b ov-two">
              <div><small>TCP</small><b id="ovTcp">—</b></div>
              <div><small>UDP</small><b id="ovUdp">—</b></div>
            </div>
          </div>
        </div>
      </div>

      <div id="view-inbounds" class="view hidden">
        <section class="ov-summary">
          <div class="ov-sum-item"><span>Total Sent / Received</span><b id="inSentRecv">—</b></div>
          <div class="ov-sum-item"><span>Total Usage</span><b id="inUsage">—</b></div>
          <div class="ov-sum-item"><span>Total Inbounds</span><b id="inInbounds">—</b></div>
          <div class="ov-sum-item"><span>Clients</span><div class="ov-pills"><span class="pill" id="inClientTotal">0</span><span class="pill ok" id="inClientOnline">0</span><span class="pill bad" id="inClientOffline">0</span><span class="pill" id="inClientAuth">0</span></div></div>
        </section>
        <section class="card">
          <div class="in-topbar">
            <div class="actions">
              <button class="btn btn-teal btn-sm" type="button" onclick="openCreate('', true)">+ Add Inbound</button>
              <div class="gen-wrap">
                <button class="btn btn-teal btn-sm" type="button" onclick="toggleGenActions(event)">☰ General Actions</button>
                <div id="genActionsMenu" class="gen-menu hidden">
                  <button type="button" onclick="hideGenActions();openBackup()">Backup / Restore</button>
                  <button type="button" onclick="hideGenActions();toggleAllGroups()">Expand / Collapse all</button>
                  <button type="button" onclick="hideGenActions();refreshAll()">Refresh</button>
                </div>
              </div>
            </div>
            <button class="btn btn-ghost btn-sm icon-only" type="button" onclick="refreshAll()" title="Refresh" aria-label="Refresh">↻</button>
          </div>
          <div class="in-toolbar">
            <label class="switch sm" title="Show enabled inbounds only"><input type="checkbox" id="inEnabledFilter" onchange="renderInbounds()"><span></span></label>
            <input id="inboundSearch" placeholder="Search" oninput="renderInbounds()">
          </div>
          <div id="inboundsBody" class="inbounds-body"><div class="inbound-empty">Loading...</div></div>
        </section>
      </div>

            <div id="view-v2ray" class="view hidden">
        <section class="xui-stats">
          <div class="xui-stat">
            <div class="xui-stat-ico"><svg viewBox="0 0 24 24"><path d="M13 2 4 14h7l-1 8 9-12h-7z"/></svg></div>
            <div><span>Xray Service</span><b id="v2SumService">—</b><div class="vl-service-line" id="v2SumEndpoint"></div></div>
          </div>
          <div class="xui-stat">
            <div class="xui-stat-ico"><svg viewBox="0 0 24 24"><path d="M4 6h16M4 12h16M4 18h16"/></svg></div>
            <div><span>Inbounds</span><b id="v2SumInbounds">—</b><small id="v2SumActiveLabel">—</small></div>
          </div>
          <div class="xui-stat">
            <div class="xui-stat-ico"><svg viewBox="0 0 24 24"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/></svg></div>
            <div><span>Clients</span><b id="v2SumClients">—</b><small id="v2SumClientsSub">—</small></div>
          </div>
          <div class="xui-stat">
            <div class="xui-stat-ico"><svg viewBox="0 0 24 24"><rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><path d="M6 7h.01M6 17h.01"/></svg></div>
            <div><span>Public IP</span><b id="v2SumServer">—</b><small>Standalone Xray · MKGNPC</small></div>
          </div>
        </section>
        <section class="card xui-card">
          <div class="xui-toolbar">
            <div class="xui-tool-left">
              <button class="xui-round xui-round-primary" type="button" onclick="openV2InboundCreate()" title="Add Inbound" aria-label="Add Inbound"><svg viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg></button>
              <button class="xui-round" type="button" onclick="toggleAllV2()" id="v2ToggleAllBtn" title="Expand / collapse all" aria-label="Expand or collapse all inbounds"><svg viewBox="0 0 24 24"><path d="M4 6h16M4 12h16M4 18h16"/></svg></button>
              <div class="xui-filter" title="Show enabled inbounds only"><label class="switch sm"><input type="checkbox" id="v2EnabledFilter" onchange="renderV2ray()"><span></span></label><span>Enabled</span></div>
            </div>
            <div class="xui-tool-right">
              <button class="xui-round" type="button" onclick="openV2ClientCreate()" title="Add Client" aria-label="Add Client"><svg viewBox="0 0 24 24"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M19 8v6M16 11h6"/></svg></button>
              <button class="xui-round" type="button" onclick="loadV2ray()" title="Refresh" aria-label="Refresh"><svg viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-2.64-6.36M21 3v6h-6"/></svg></button>
            </div>
          </div>
          <div class="xui-searchbar">
            <svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>
            <input id="v2Search" placeholder="Search inbounds or clients..." oninput="renderV2ray()">
          </div>
          <div id="v2rayBody" class="xui-list"><div class="xui-empty">Loading...</div></div>
        </section>
      </div>

      <div id="view-online" class="view hidden">
        <section class="card" id="onlineCard">
          <div class="card-head">
            <div><h3>Online Users <span class="tag on" id="onlineBadge">0</span></h3><p>Live OpenVPN / MKGNPC sessions read from status files every second. Devices on the shared legacy profile appear as Legacy Shared Client.</p></div>
            <button class="btn btn-ghost btn-sm" type="button" onclick="refreshAll()">Refresh</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>User</th><th>Real Address</th><th>Virtual IP</th><th>Devices</th><th>Session Upload</th><th>Session Download</th><th>Connected Since</th></tr></thead>
              <tbody id="onlineBody"><tr><td colspan="7" class="empty">No users online.</td></tr></tbody>
            </table>
          </div>
        </section>
      </div>

      <div id="view-settings" class="view hidden">
        <div class="set-grid">
          <div class="ov-card">
            <div class="ov-card-h"><h3>Panel</h3></div>
            <div class="ov-card-b">
              <div class="set-row"><span>Panel URL</span><b id="setPanelUrl">—</b></div>
              <div class="set-row"><span>Public IP</span><b id="setPublicIp">—</b></div>
              <div class="set-row"><span>MKGNPC relay</span><b>UDP 53</b></div>
              <div class="set-row"><span>OpenVPN direct</span><b>UDP 1194 cert / 1195 user+pass</b></div>
              <div class="actions" style="margin-top:14px;flex-wrap:wrap">
                <button class="btn btn-ghost btn-sm" type="button" onclick="openPassword()">Change Password</button>
                <button class="btn btn-ghost btn-sm" type="button" onclick="openBackup()">Backup / Restore</button>
              </div>
            </div>
          </div>
          <div class="ov-card">
            <div class="ov-card-h"><h3>Server</h3></div>
            <div class="ov-card-b">
              <div class="set-row"><span>Hostname</span><b id="setHost">—</b></div>
              <div class="set-row"><span>OpenVPN</span><b id="setVpn">—</b></div>
              <div class="set-row"><span>Clients</span><b id="setClients">—</b></div>
              <div class="set-row"><span>Inbounds</span><b id="setInbounds">—</b></div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </main>
</div>

<div id="createModal" class="modal-bg hidden">
  <form id="createForm" class="modal" autocomplete="off">
    <h3 id="clientModalTitle">Add OVPN Client</h3>
    <p id="clientModalHint" class="hint">Creates a unique Easy-RSA certificate and .ovpn profiles for MKGNPC and the OpenVPN app. Username/password is optional; leave password blank for certificate-only.</p>
    <div id="createError" class="err hidden"></div>
    <label>Client name (display)</label>
    <input id="newName" maxlength="60" placeholder="Sokha Phone">
    <label>Client CN (ASCII, unique)</label>
    <input id="newCn" maxlength="48" placeholder="sokha-phone" required>
    <label>Note (optional)</label>
    <input id="newRemark" maxlength="120" placeholder="Customer or device note">
    <label>Inbound / Category (remark)</label>
    <input id="newGroup" list="groupList" maxlength="80" placeholder="MKGNPC">
    <datalist id="groupList"></datalist>
    <div class="grid2">
      <div>
        <label>OpenVPN username (optional)</label>
        <input id="newUsername" maxlength="64" autocomplete="off" spellcheck="false" placeholder="Default = CN">
      </div>
      <div>
        <label>OpenVPN password (optional)</label>
        <input id="newPassword" type="password" maxlength="128" autocomplete="new-password" placeholder="Blank = certificate only">
      </div>
    </div>
    <label id="clearCredWrap" class="hidden" style="display:flex;align-items:center;gap:7px;text-transform:none;font-size:12px;margin-top:10px;color:var(--ink2)"><input type="checkbox" id="clearCred"> Clear username/password (certificate only)</label>
    <div class="grid2">
      <div>
        <label>Data limit</label>
        <div style="display:flex;gap:6px">
          <input id="newDataLimit" type="number" min="0" step="0.01" placeholder="Unlimited" disabled>
          <select id="newDataUnit" style="width:92px"><option value="gb">GB</option><option value="mb">MB</option></select>
        </div>
      </div>
      <div>
        <label>Expiry days (0 = never)</label>
        <input id="newExpireDays" type="number" min="0" max="36500" step="1" value="0" placeholder="0 = never">
      </div>
    </div>
    <label style="display:flex;align-items:center;gap:7px;text-transform:none;font-size:12px;margin-top:12px;color:var(--ink2)"><input type="checkbox" id="newUnlimited" checked> Unlimited data</label>
    <div class="grid2" style="margin-top:2px">
      <div>
        <label>Device limit (0 = unlimited)</label>
        <input id="newDeviceLimit" type="number" min="0" max="10000" step="1" value="0" placeholder="0 = unlimited">
      </div>
      <div id="resetUsageWrap" class="hidden" style="display:flex;align-items:flex-end;padding-bottom:10px">
        <label style="display:flex;align-items:center;gap:7px;text-transform:none;font-size:12px;margin:0;color:var(--ink2)"><input type="checkbox" id="editResetUsage"> Reset data usage</label>
      </div>
    </div>
    <div class="modal-actions">
      <button class="btn btn-ghost" type="button" onclick="closeModal('createModal')">Cancel</button>
      <button id="createBtn" class="btn btn-primary" type="submit">Create Client</button>
    </div>
  </form>
</div>

<div id="backupModal" class="modal-bg hidden">
  <div class="modal" style="width:min(760px,100%)">
    <h3>Backup / Restore</h3>
    <p class="hint">Automatic backup runs daily at 03:20. Restoring stops OpenVPN + panel briefly, replaces the panel DB/config, CCD, Easy-RSA PKI and OpenVPN config, then restarts services. A safety backup is always created first.</p>
    <div id="backupError" class="err hidden"></div>
    <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center">
      <button id="backupNowBtn" class="btn btn-primary btn-sm" type="button" onclick="backupNow(this)">Backup Now</button>
      <button class="btn btn-ghost btn-sm" type="button" onclick="openBackup()">Refresh</button>
      <label class="btn btn-ghost btn-sm" style="margin:0;text-transform:none;letter-spacing:0;cursor:pointer">Upload &amp; Restore<input id="restoreFile" type="file" accept=".gz,.tar.gz,.tgz" onchange="uploadRestore(this)" style="display:none"></label>
    </div>
    <div id="backupMsg" style="font-size:11px;color:var(--muted);margin-top:8px;min-height:16px"></div>
    <div style="max-height:46vh;overflow:auto;border:1px solid var(--line);border-radius:14px;margin-top:8px">
      <table>
        <thead><tr><th>Backup</th><th>Time</th><th>Size</th><th>Actions</th></tr></thead>
        <tbody id="backupBody"><tr><td colspan="4" class="empty">Loading…</td></tr></tbody>
      </table>
    </div>
    <div class="modal-actions">
      <button class="btn btn-ghost" type="button" onclick="closeModal('backupModal')">Close</button>
    </div>
  </div>
</div>

<div id="v2InboundModal" class="modal-bg hidden">
  <form id="v2InboundForm" class="modal xui-modal" autocomplete="off">
    <div class="xui-modal-head">
      <h3 id="v2InboundTitle">Add Inbound</h3>
      <button class="xui-close" type="button" aria-label="Close" onclick="closeModal('v2InboundModal')">×</button>
    </div>
    <div class="xui-modal-body">
      <div id="v2InboundError" class="err hidden"></div>
      <input type="hidden" id="v2InboundId">
      <div class="xui-switch-row">
        <label for="v2InEnabled">Enabled</label>
        <label class="switch"><input type="checkbox" id="v2InEnabled" checked><span></span></label>
      </div>
      <div class="xui-field">
        <label for="v2InRemark">Remark</label>
        <input id="v2InRemark" maxlength="60" placeholder="e.g. VLESS WS TLS" required>
      </div>
      <div class="xui-field">
        <label for="v2InProtocol">Protocol</label>
        <select id="v2InProtocol" onchange="v2InboundFormSync()">
          <option value="vless">VLESS</option>
          <option value="vmess">VMess</option>
          <option value="trojan">Trojan</option>
          <option value="shadowsocks">Shadowsocks</option>
        </select>
      </div>
      <div class="xui-grid2">
        <div class="xui-field"><label for="v2InListen">Listen IP</label><input id="v2InListen" maxlength="45" value="0.0.0.0" placeholder="0.0.0.0"></div>
        <div class="xui-field"><label for="v2InPort">Port</label><input id="v2InPort" type="number" min="1" max="65535" required></div>
      </div>
      <div class="xui-grid2" id="v2InNetRow">
        <div class="xui-field">
          <label for="v2InNetwork">Transmission</label>
          <select id="v2InNetwork" onchange="v2InboundFormSync()">
            <option value="tcp">TCP (RAW)</option>
            <option value="ws">WebSocket</option>
            <option value="grpc">gRPC</option>
            <option value="httpupgrade">HTTPUpgrade</option>
          </select>
        </div>
        <div class="xui-field">
          <label for="v2InSecurity">Security</label>
          <select id="v2InSecurity" onchange="v2InboundFormSync()">
            <option value="none">None</option>
            <option value="tls">TLS</option>
          </select>
        </div>
      </div>
      <div id="v2InSsRow" class="xui-field hidden">
        <label for="v2InSsMethod">Shadowsocks method</label>
        <select id="v2InSsMethod">
          <option value="aes-256-gcm">aes-256-gcm</option>
          <option value="aes-128-gcm">aes-128-gcm</option>
          <option value="chacha20-poly1305">chacha20-poly1305</option>
          <option value="xchacha20-poly1305">xchacha20-poly1305</option>
        </select>
      </div>
      <div id="v2InGrpcRow" class="xui-field hidden">
        <label for="v2InServiceName">gRPC serviceName</label>
        <input id="v2InServiceName" maxlength="60" value="mekong" placeholder="mekong">
      </div>
      <div id="v2InPathRow" class="xui-grid2 hidden">
        <div class="xui-field"><label for="v2InPath">Path</label><input id="v2InPath" maxlength="120" value="/ws" placeholder="/ws"></div>
        <div class="xui-field"><label for="v2InHost">Host header (optional)</label><input id="v2InHost" maxlength="120" placeholder="cdn.example.com"></div>
      </div>
      <div id="v2InTlsBox" class="xui-section hidden">
        <div class="xui-section-title">TLS Settings</div>
        <div class="xui-field">
          <label for="v2InCertPick">Certificate (detected on server)</label>
          <select id="v2InCertPick" onchange="v2PickCert()"><option value="">Choose a detected certificate…</option></select>
        </div>
        <div class="xui-grid2">
          <div class="xui-field"><label for="v2InSni">SNI / Domain</label><input id="v2InSni" maxlength="120" placeholder="th.khmer.qzz.io"></div>
          <div class="xui-field"><label for="v2InAlpn">ALPN</label><input id="v2InAlpn" maxlength="100" placeholder="h2,http/1.1"></div>
        </div>
        <div class="xui-field"><label for="v2InCert">Certificate file</label><input id="v2InCert" maxlength="240" placeholder="/root/cert/.../fullchain.pem"></div>
        <div class="xui-field" style="margin-bottom:2px"><label for="v2InKey">Private key file</label><input id="v2InKey" maxlength="240" placeholder="/root/cert/.../privkey.pem"></div>
      </div>
    </div>
    <div class="xui-modal-foot">
      <button class="btn btn-ghost" type="button" onclick="closeModal('v2InboundModal')">Close</button>
      <button id="v2InSaveBtn" class="btn xui-btn-primary" type="submit">Create</button>
    </div>
  </form>
</div>

<div id="v2ClientModal" class="modal-bg hidden">
  <form id="v2ClientForm" class="modal xui-modal" autocomplete="off">
    <div class="xui-modal-head">
      <h3 id="v2ClientTitle">Add Client</h3>
      <button class="xui-close" type="button" aria-label="Close" onclick="closeModal('v2ClientModal')">×</button>
    </div>
    <div class="xui-modal-body">
      <div id="v2ClientError" class="err hidden"></div>
      <div class="xui-switch-row">
        <label for="v2ClEnabled">Enabled</label>
        <label class="switch"><input type="checkbox" id="v2ClEnabled" checked><span></span></label>
      </div>
      <div class="xui-field">
        <label for="v2ClInbound">Inbound</label>
        <select id="v2ClInbound" onchange="v2ClientFormSync()"></select>
      </div>
      <div class="xui-field">
        <label for="v2ClEmail">Email</label>
        <div class="xui-input-row">
          <input id="v2ClEmail" maxlength="48" placeholder="client-name" required>
          <button class="xui-mini-btn" type="button" onclick="v2GenEmail()" title="Generate random email" aria-label="Generate random email">⟳</button>
        </div>
      </div>
      <div class="xui-field">
        <label for="v2ClCred" id="v2ClCredLabel">ID</label>
        <div class="xui-input-row">
          <input id="v2ClCred" maxlength="128" placeholder="Auto generate">
          <button class="xui-mini-btn" type="button" onclick="v2GenCred()" title="Generate" aria-label="Generate credential">⟳</button>
        </div>
      </div>
      <div class="xui-field">
        <label for="v2ClRemark">Comment</label>
        <input id="v2ClRemark" maxlength="80" placeholder="Optional comment">
      </div>
      <div class="xui-grid2">
        <div class="xui-field" id="v2ClFlowWrap">
          <label for="v2ClFlow">Flow</label>
          <select id="v2ClFlow">
            <option value="">None</option>
            <option value="xtls-rprx-vision">xtls-rprx-vision</option>
          </select>
        </div>
        <div class="xui-field">
          <label for="v2ClExpireDays">Expiry (days)</label>
          <input id="v2ClExpireDays" type="number" min="0" max="36500" value="0" placeholder="0 = never">
        </div>
      </div>
      <div class="xui-grid2">
        <div class="xui-field">
          <label for="v2ClLimitIp">Limit IP / Limit Device</label>
          <input id="v2ClLimitIp" type="number" min="0" max="10000" value="0" placeholder="0 = unlimited">
        </div>
        <div class="xui-field">
          <label for="v2ClTotalGb">Total GB</label>
          <input id="v2ClTotalGb" type="number" min="0" step="0.01" value="0" placeholder="0 = unlimited">
        </div>
      </div>
      <div class="xui-grid2">
        <div class="xui-field">
          <label for="v2ClUpMbps">Upload Limit (Mbps)</label>
          <input id="v2ClUpMbps" type="number" min="0" step="0.1" value="0" placeholder="0 = unlimited">
        </div>
        <div class="xui-field">
          <label for="v2ClDownMbps">Download Limit (Mbps)</label>
          <input id="v2ClDownMbps" type="number" min="0" step="0.1" value="0" placeholder="0 = unlimited">
        </div>
      </div>
      <p class="xui-modal-hint" style="margin-top:-4px">0 = unlimited. Traffic is counted live from Xray stats; IP limit counts active source IPs; Upload/Download speed limits are enforced in Mbps per client.</p>
    </div>
    <div class="xui-modal-foot">
      <button class="btn btn-ghost" type="button" onclick="closeModal('v2ClientModal')">Close</button>
      <button id="v2ClientBtn" class="btn xui-btn-primary" type="submit">Add Client</button>
    </div>
  </form>
</div>
<div id="v2Menu" class="xui-menu hidden"></div>

<div id="copyModal" class="modal-bg hidden">
  <div class="modal" style="width:min(620px,100%)">
    <h3 id="copyModalTitle">Copy Link</h3>
    <p class="hint">Tap <b>Copy</b>, or long-press the link below to copy it manually.</p>
    <textarea id="copyLinkText" readonly rows="3" onclick="this.focus();this.select();" style="width:100%;font-family:var(--mono);font-size:12.5px;line-height:1.55;word-break:break-all;resize:none"></textarea>
    <div class="modal-actions" style="flex-wrap:wrap">
      <button id="copyShareBtn" class="btn btn-ghost hidden" type="button" onclick="shareCopyLink()">Share</button>
      <button class="btn btn-ghost" type="button" onclick="closeModal('copyModal')">Close</button>
      <button class="btn btn-teal" type="button" onclick="copyFromModal()">Copy</button>
    </div>
  </div>
</div>

<div id="passwordModal" class="modal-bg hidden">
  <form id="passwordForm" class="modal" autocomplete="off">
    <h3>Change Admin Password</h3>
    <p class="hint">Default login is admin / admin. Change it after first login.</p>
    <div id="passwordError" class="err hidden"></div>
    <label>Current password</label>
    <input id="curPass" type="password" required>
    <label>New password</label>
    <input id="newPass" type="password" minlength="4" required>
    <div class="modal-actions">
      <button class="btn btn-ghost" type="button" onclick="closeModal('passwordModal')">Cancel</button>
      <button class="btn btn-primary" type="submit">Save Password</button>
    </div>
  </form>
</div>

<div id="toasts" class="toast-wrap"></div>

<script>
function toggleTheme(){
  const cur = document.documentElement.getAttribute('data-theme');
  const next = cur === 'light' ? 'dark' : 'light';
  if (next === 'light') document.documentElement.setAttribute('data-theme', 'light');
  else document.documentElement.removeAttribute('data-theme');
  try { localStorage.setItem('mkgnpc_theme', next); } catch(e) {}
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', next === 'light' ? '#f2f5fa' : '#070b14');
}
function togglePassEye(){
  const inp = document.getElementById('loginPass');
  if (!inp) return;
  inp.type = inp.type === 'password' ? 'text' : 'password';
}
let csrf = '';
let clients = [];
let timer = null;
let editCn = '';
let editExpireInitial = '0';
let editHasPassword = false;
let xuiClients = [];
let xuiSelected = new Set();
let backups = [];
let currentView = 'overview';
let expandedGroup = '';
let allGroupsExpanded = false;
let v2Inbounds = [];
let v2Open = {};
let v2TlsOptions = [];
let v2SuggestedPort = 0;
let v2ServiceActive = false;
let v2DefaultInbound = 0;
let v2PublicIp = '';
let v2EditClientId = 0;

function esc(v){return String(v == null ? '' : v).replace(/[&<>"']/g, function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function toast(msg, type){
  const el = document.createElement('div');
  el.className = 'toast ' + (type === 'ok' ? 'ok' : (type === 'err' ? 'err' : ''));
  el.textContent = msg;
  document.getElementById('toasts').appendChild(el);
  setTimeout(function(){ el.remove(); }, 3600);
}
function fmtBytes(n){
  n = Number(n || 0);
  if (n < 1024) return n + ' B';
  const units = ['KB','MB','GB','TB'];
  let i = -1;
  do { n = n / 1024; i++; } while (n >= 1024 && i < units.length - 1);
  return n.toFixed(n >= 100 ? 0 : (n >= 10 ? 1 : 2)) + ' ' + units[i];
}
function fmtTime(ts){
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  const diff = Math.max(0, Math.floor(Date.now()/1000) - ts);
  if (diff < 60) return diff + 's ago';
  if (diff < 3600) return Math.floor(diff/60) + 'm ago';
  if (diff < 86400) return Math.floor(diff/3600) + 'h ago';
  return d.toLocaleString();
}
async function api(path, opts){
  opts = opts || {};
  const o = {method: opts.method || 'GET', credentials: 'same-origin', headers: {}};
  if (opts.body !== undefined){
    o.headers['Content-Type'] = 'application/json';
    o.body = typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body);
  }
  if (o.method !== 'GET' && csrf) o.headers['X-CSRF-Token'] = csrf;
  const res = await fetch(path, o);
  let data = null;
  try { data = await res.json(); } catch(e) {}
  if (res.status === 401) { showLogin(); throw new Error((data && data.error) || 'Please sign in'); }
  if (!res.ok || (data && data.ok === false)) throw new Error((data && data.error) || ('Request failed (' + res.status + ')'));
  return data;
}
function showLogin(){
  csrf = '';
  closeNav();
  if (timer) { clearInterval(timer); timer = null; }
  document.getElementById('appView').classList.add('hidden');
  document.getElementById('loginView').classList.remove('hidden');
  document.getElementById('loginPass').value = '';
  setTimeout(function(){ const el=document.getElementById('loginUser'); if(el) el.focus(); }, 50);
}
function showApp(data){
  document.getElementById('loginView').classList.add('hidden');
  document.getElementById('appView').classList.remove('hidden');
  csrf = data.csrf || csrf;
  document.getElementById('sideUser').textContent = data.user || 'admin';
  document.getElementById('avatarLetter').textContent = (data.user || 'A').charAt(0).toUpperCase();
  document.getElementById('sideHost').textContent = data.hostname || '';
  if (timer) clearInterval(timer);
  timer = setInterval(function(){ if (!document.hidden) refreshAll(true); }, 2000);
}
async function boot(){
  try {
    const data = await api('/api/overview');
    showApp(data);
    applyOverview(data);
    await Promise.all([loadOnline(), loadClients()]);
    showView(currentView || 'overview');
  } catch(e) {
    showLogin();
  }
}
const VIEW_META = {
  overview: ['Overview', 'System status and real-time usage'],
  inbounds: ['Inbounds', 'Clients grouped by category / remark'],
    v2ray: ['V2Ray', 'Standalone Xray · VLESS / VMess / Trojan / Shadowsocks — MKGNPC'],
  online: ['Online Users', 'Live OpenVPN / MKGNPC sessions'],
  settings: ['Panel Settings', 'Panel and connection settings']
};
function showView(name, btn){
  if (!VIEW_META[name]) name = 'overview';
  currentView = name;
  document.body.classList.toggle('v2ray-view', name === 'v2ray');
  document.querySelectorAll('.content .view').forEach(function(el){
    el.classList.toggle('hidden', el.id !== 'view-' + name);
  });
  setTxt('pageTitle', VIEW_META[name][0]);
  setTxt('subTitle', VIEW_META[name][1]);
  document.querySelectorAll('.sidebar .nav').forEach(function(el){ el.classList.remove('active'); });
  if (btn) btn.classList.add('active');
  else { const nb = document.getElementById('nav-' + name); if (nb) nb.classList.add('active'); }
  closeNav();
  if (name === 'inbounds') renderInbounds();
  if (name === 'v2ray') loadV2ray();
  if (name === 'online') loadOnline();
}
function toggleNav(){
  const sb = document.getElementById('sidebar');
  const ov = document.getElementById('navOverlay');
  const btn = document.getElementById('navToggle');
  if (!sb) return;
  const open = !sb.classList.contains('open');
  sb.classList.toggle('open', open);
  if (ov) ov.classList.toggle('show', open);
  document.body.classList.toggle('nav-open', open);
  if (btn) btn.setAttribute('aria-expanded', open ? 'true' : 'false');
}
function closeNav(){
  const sb = document.getElementById('sidebar');
  const ov = document.getElementById('navOverlay');
  const btn = document.getElementById('navToggle');
  if (sb) sb.classList.remove('open');
  if (ov) ov.classList.remove('show');
  document.body.classList.remove('nav-open');
  if (btn) btn.setAttribute('aria-expanded', 'false');
}
function activateNav(btn){
  document.querySelectorAll('.sidebar .nav').forEach(function(el){ el.classList.remove('active'); });
  if (btn) btn.classList.add('active');
  closeNav();
}
document.addEventListener('keydown', function(e){ if (e.key === 'Escape') closeNav(); });
function jumpOnline(){
  showView('online', document.getElementById('nav-online'));
  refreshAll(true);
}
function setPill(id, active, label){
  const el = document.getElementById(id);
  el.className = 'pill ' + (active ? 'ok' : 'bad');
  el.innerHTML = '<span class="dot"></span> ' + esc(label);
}
function fmtUptime(sec){
  sec = Math.max(0, Math.floor(Number(sec) || 0));
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  if (d) return d + 'd ' + h + 'h';
  if (h) return h + 'h ' + m + 'm';
  return m + 'm';
}
function setRing(ringId, txtId, subId, pct, subText){
  pct = Math.max(0, Math.min(100, Number(pct) || 0));
  const ring = document.getElementById(ringId);
  if (ring) ring.style.strokeDashoffset = String(301.593 * (1 - pct / 100));
  const txt = document.getElementById(txtId);
  if (txt) txt.textContent = (Math.round(pct * 100) / 100) + '%';
  const sub = document.getElementById(subId);
  if (sub) sub.textContent = subText || '—';
}
function setTxt(id, val){ const el = document.getElementById(id); if (el) el.textContent = val; }
function applyOverview(d){
  const sys = d.system || {};
  const ovpnAll = !!d.openvpn_active && d.openvpn_auth_active !== false;
  setPill('pillFastdns', d.fastdns_active, 'MKGNPC');
  setPill('pillOpenvpn', ovpnAll, 'OpenVPN');
  setTxt('pillAddr', (d.public_ip || 'server') + ':' + d.panel_port);
  setTxt('sideHost', d.hostname || '');
  const total = Number(d.total_clients || 0), online = Number(d.online_clients || 0);
  const offline = Math.max(0, total - online), auth = Number(d.auth_clients || 0);
  const sentRecv = fmtBytes(d.total_rx) + ' / ' + fmtBytes(d.total_tx);
  const usage = fmtBytes(Number(d.total_rx || 0) + Number(d.total_tx || 0));
  setTxt('ovSentRecv', sentRecv); setTxt('inSentRecv', sentRecv);
  setTxt('ovUsage', usage); setTxt('inUsage', usage);
  setTxt('ovInbounds', d.total_inbounds || 0); setTxt('inInbounds', d.total_inbounds || 0);
  [['ov', 'ovClient'], ['in', 'inClient']].forEach(function(p){
    setTxt(p[1] + 'Total', total + ' total');
    setTxt(p[1] + 'Online', online + ' online');
    setTxt(p[1] + 'Offline', offline + ' offline');
    setTxt(p[1] + 'Auth', auth + ' user/pass');
  });
  setRing('ringCpu', 'ringCpuTxt', 'ringCpuSub', sys.cpu_percent, (sys.cpu_cores || 1) + ' core' + ((sys.cpu_cores || 1) > 1 ? 's' : ''));
  setRing('ringRam', 'ringRamTxt', 'ringRamSub', sys.ram_percent, fmtBytes(sys.ram_used || 0) + ' / ' + fmtBytes(sys.ram_total || 0));
  setRing('ringSwap', 'ringSwapTxt', 'ringSwapSub', sys.swap_percent, Number(sys.swap_total || 0) > 0 ? (fmtBytes(sys.swap_used || 0) + ' / ' + fmtBytes(sys.swap_total)) : 'Not configured');
  setRing('ringDisk', 'ringDiskTxt', 'ringDiskSub', sys.disk_percent, fmtBytes(sys.disk_used || 0) + ' / ' + fmtBytes(sys.disk_total || 0));
  const vpnTag = document.getElementById('ovOpenvpnTag');
  if (vpnTag){ vpnTag.className = 'tag ' + (ovpnAll ? 'on' : 'off'); vpnTag.textContent = ovpnAll ? 'Running' : (d.openvpn_active ? 'Partial' : 'Stopped'); }
  setTxt('ovXuiClients', (sys.xui_clients || 0) + ' clients');
  setTxt('ovXuiInbounds', (sys.xui_inbounds || 0) + ' inbounds');
  setTxt('ovOsUptime', 'OS: ' + fmtUptime(sys.uptime));
  setTxt('ovPanelStatus', 'Panel: ' + (d.fastdns_active ? 'Active' : 'Stopped'));
  setTxt('ovLoad1', Number(sys.load1 || 0).toFixed(2));
  setTxt('ovLoad5', Number(sys.load5 || 0).toFixed(2));
  setTxt('ovLoad15', Number(sys.load15 || 0).toFixed(2));
  setTxt('ovPanelRam', 'RAM: ' + fmtBytes(sys.panel_ram || 0));
  setTxt('ovThreads', 'Threads: ' + Number(sys.threads || 0));
  setTxt('ovUpSpeed', fmtBytes(sys.up_speed || 0) + '/s');
  setTxt('ovDownSpeed', fmtBytes(sys.down_speed || 0) + '/s');
  setTxt('ovSent', fmtBytes(d.total_rx));
  setTxt('ovReceived', fmtBytes(d.total_tx));
  setTxt('ovPublicIp', d.public_ip || '—');
  const localIps = (sys.local_ips || []).filter(function(ip){ return ip !== d.public_ip; });
  setTxt('ovLocalIps', localIps.join(', ') || '—');
  setTxt('ovTcp', String(sys.tcp_conns || 0));
  setTxt('ovUdp', String(sys.udp_conns || 0));
  setTxt('setPanelUrl', 'http://' + (d.public_ip || 'server') + ':' + d.panel_port);
  setTxt('setPublicIp', d.public_ip || '—');
  setTxt('setHost', d.hostname || '—');
  setTxt('setVpn', ovpnAll ? 'Running (1194 / 1195)' : (d.openvpn_active ? 'Partial' : 'Stopped'));
  setTxt('setClients', String(total));
  setTxt('setInbounds', String(d.total_inbounds || 0));
}
async function refreshAll(silent){
  try {
    const data = await api('/api/overview');
    if (csrf !== (data.csrf || csrf)) { csrf = data.csrf || csrf; }
    document.getElementById('appView').classList.remove('hidden');
    document.getElementById('loginView').classList.add('hidden');
    applyOverview(data);
    await Promise.all([loadOnline(), loadClients()]);
    if (!timer) showApp(data);
  } catch(e) {
    if (!silent) toast(e.message || 'Refresh failed', 'err');
  }
}
async function loadOnline(){
  try {
    const d = await api('/api/online');
    renderOnline(d.sessions || [], d.online_users || 0);
  } catch(e) {
    if (e.message !== 'Please sign in') toast(e.message || 'Online load failed', 'err');
  }
}
function renderOnline(sessions, users){
  const badge = document.getElementById('onlineBadge');
  if (badge) badge.textContent = users;
  const body = document.getElementById('onlineBody');
  if (!body) return;
  if (!sessions.length){
    body.innerHTML = '<tr><td colspan="7" class="empty">No users online.</td></tr>';
    return;
  }
  body.innerHTML = sessions.map(function(s){
    let connected = s.connected_since || '—';
    const ts = parseInt(connected, 10);
    if (!isNaN(ts) && ts > 1000000000) connected = fmtTime(ts);
    return '<tr>' +
      '<td><div class="cname">' + esc(s.name || s.cn) + '</div><div class="cmeta">CN: ' + esc(s.cn) + '</div></td>' +
      '<td data-label="Real Address" class="mono muted">' + esc(s.real_address || '—') + '</td>' +
      '<td data-label="Virtual IP" class="mono muted">' + esc(s.virtual_address || '—') + '</td>' +
      '<td data-label="Devices"><span class="tag on">' + esc(s.devices || 1) + ' device(s)</span></td>' +
      '<td data-label="Session Upload" class="mono" style="color:var(--blue)">' + fmtBytes(s.rx_bytes) + '</td>' +
      '<td data-label="Session Download" class="mono" style="color:var(--purple)">' + fmtBytes(s.tx_bytes) + '</td>' +
      '<td data-label="Connected Since" class="muted">' + esc(connected) + '</td>' +
      '</tr>';
  }).join('');
}
async function loadClients(){
  try {
    const d = await api('/api/clients');
    clients = d.clients || [];
    renderClients();
  } catch(e) {
    if (e.message !== 'Please sign in') toast(e.message || 'Load failed', 'err');
  }
}
function expiryInfo(ts){
  if (!ts) return { text: 'Never', cls: 'muted' };
  const now = Math.floor(Date.now() / 1000);
  const date = new Date(ts * 1000).toLocaleDateString();
  if (ts <= now) return { text: date + ' · Expired', cls: 'tag off' };
  const days = Math.ceil((ts - now) / 86400);
  return { text: date + ' · ' + days + 'd left', cls: days <= 3 ? 'tag legacy' : 'muted' };
}
function groupOf(c){ return String((c && c.group_name) || 'MKGNPC').trim() || 'MKGNPC'; }
function groupNames(){
  const seen = {};
  clients.forEach(function(c){ seen[groupOf(c)] = true; });
  return Object.keys(seen).sort(function(a, b){ return a.localeCompare(b); });
}
function updateGroupDatalist(){
  const dl = document.getElementById('groupList');
  if (!dl) return;
  dl.innerHTML = groupNames().map(function(g){ return '<option value="' + esc(g) + '"></option>'; }).join('');
}
function durationInfo(ts){
  ts = Number(ts || 0);
  if (!ts) return { text: '∞', cls: 'tag violet' };
  const now = Math.floor(Date.now() / 1000);
  if (ts <= now) return { text: 'Expired', cls: 'tag off' };
  const left = ts - now, d = Math.floor(left / 86400), h = Math.floor((left % 86400) / 3600);
  return { text: (d > 0 ? d + 'd ' : '') + h + 'h', cls: 'tag on' };
}
function groupDurationInfo(list){
  const exps = list.map(function(c){ return Number(c.expires_at || 0); }).filter(Boolean);
  if (!exps.length) return { text: '∞', cls: 'tag violet' };
  return durationInfo(Math.min.apply(null, exps));
}
function groupMeta(g){
  const s = String(g || '');
  if (/(^|[^0-9])443([^0-9]|$)/.test(s) || /grpc/i.test(s) || /tls/i.test(s)) return { port: '443', tags: ['vless', 'grpc', 'TLS'] };
  if (/8080|ws|metfone|kingdom/i.test(s)) return { port: '8080', tags: ['vless', 'ws'] };
  return { port: '1194', tags: ['openvpn', 'udp'] };
}
function protoTagClass(t){
  if (t === 'vless') return 'violet';
  if (t === 'grpc' || t === 'ws') return 'teal';
  if (t === 'TLS') return 'blue';
  return '';
}
function clientRowHtml(c){
  const dur = durationInfo(c.expires_at);
  const limit = Number(c.data_limit_bytes || 0);
  const used = Number(c.used_bytes || 0);
  const pct = limit > 0 ? Math.min(100, Math.round(used * 100 / limit)) : 0;
  const over = limit > 0 && used >= limit;
  const note = (c.remark && c.remark !== groupOf(c)) ? '<small>' + esc(c.remark) + '</small>' : '';
  const iconDown = '<svg viewBox="0 0 24 24"><path d="M12 3v12M7 10l5 5 5-5M5 21h14"/></svg>';
  const iconGlobe = '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>';
  const iconEdit = '<svg viewBox="0 0 24 24"><path d="M4 20h4L19 9l-4-4L4 16v4zM14 6l4 4"/></svg>';
  const download = c.profile_ready
    ? '<button class="ibtn" type="button" title="Download OpenVPN .ovpn" onclick="downloadClient(\'' + esc(c.cn) + '\',\'openvpn\')">' + iconDown + '</button>' +
      '<button class="ibtn" type="button" title="Download MKGNPC .ovpn" onclick="downloadClient(\'' + esc(c.cn) + '\',\'fastdns\')">' + iconGlobe + '</button>'
    : '';
  const edit = '<button class="ibtn" type="button" title="Edit client" onclick="openEdit(\'' + esc(c.cn) + '\')">' + iconEdit + '</button>';
  const traffic = '<div class="traffic-cell"><b>' + fmtBytes(used) + ' / ' + (limit > 0 ? fmtBytes(limit) : '∞') + '</b>' +
    '<div class="mini' + (over ? ' over' : '') + '"><i style="width:' + pct + '%"></i></div>' +
    '<small>↑ ' + fmtBytes(c.rx_bytes) + ' · ↓ ' + fmtBytes(c.tx_bytes) + '</small></div>';
  return '<tr>' +
    '<td data-label="Menu"><div class="actions">' + download + edit + '</div></td>' +
    '<td data-label="Enabled"><label class="switch sm" title="Enable / disable client"><input type="checkbox" data-cn="' + esc(c.cn) + '" onchange="clientSwitch(this)"' + (c.enabled ? ' checked' : '') + '><span></span></label></td>' +
    '<td data-label="Online">' + (c.online ? '<span class="tag on">Online</span>' : '<span class="tag off">Offline</span>') + '</td>' +
    '<td data-label="Client"><div class="client-cell"><span class="cdot' + (c.online ? ' on' : '') + '"></span><div><b>' + esc(c.name || c.cn) + '</b><small>' + esc(c.cn) + ' · ' + (c.has_password ? 'user: ' + esc(c.username || c.cn) : 'certificate only') + '</small>' + note + (c.stop_reason && !c.enabled ? '<small>' + esc(c.stop_reason) + '</small>' : '') + '</div></div></td>' +
    '<td data-label="Traffic">' + traffic + '</td>' +
    '<td data-label="Duration"><span class="' + dur.cls + '">' + esc(dur.text) + '</span></td>' +
    '</tr>';
}
function renderInbounds(){
  const body = document.getElementById('inboundsBody');
  if (!body) return;
  updateGroupDatalist();
  const groups = {};
  clients.forEach(function(c){ const g = groupOf(c); if (!groups[g]) groups[g] = []; groups[g].push(c); });
  let names = Object.keys(groups).sort(function(a, b){ return a.localeCompare(b); });
  const searchEl = document.getElementById('inboundSearch');
  const filterEl = document.getElementById('inEnabledFilter');
  const q = String(searchEl ? searchEl.value : '').trim().toLowerCase();
  if (q) names = names.filter(function(g){
    return g.toLowerCase().includes(q) || groups[g].some(function(c){ return ((c.name || '') + ' ' + c.cn + ' ' + (c.username || '')).toLowerCase().includes(q); });
  });
  if (filterEl && filterEl.checked) names = names.filter(function(g){ return groups[g].some(function(c){ return c.enabled; }); });
  if (!names.length){
    body.innerHTML = '<div class="inbound-empty">' + (clients.length ? 'No matching inbound. Clear the search or filter to see all.' : 'No inbounds yet. Click “+ Add Inbound” to create one with its first client.') + '</div>';
    return;
  }
  if (!allGroupsExpanded && !groups[expandedGroup]) expandedGroup = names[0];
  const head = '<div class="inbound-table-head"><span>ID</span><span>Menu</span><span>Enabled</span><span>Remark</span><span>Port</span><span>Protocol</span><span>Clients</span><span>Traffic</span><span>Duration</span><span>Action</span></div>';
  body.innerHTML = head + names.map(function(g, idx){
    const list = groups[g];
    const onlineCount = list.filter(function(c){ return c.online; }).length;
    const used = list.reduce(function(sum, c){ return sum + Number(c.used_bytes || 0); }, 0);
    const totalLimit = list.reduce(function(sum, c){ return sum + Number(c.data_limit_bytes || 0); }, 0);
    const pct = totalLimit > 0 ? Math.min(100, Math.round(used * 100 / totalLimit)) : 0;
    const over = totalLimit > 0 && used >= totalLimit;
    const open = allGroupsExpanded || expandedGroup === g;
    const anyEnabled = list.some(function(c){ return c.enabled; });
    const meta = groupMeta(g);
    const dur = groupDurationInfo(list);
    const protoHtml = meta.tags.map(function(t){ return '<span class="tag ' + protoTagClass(t) + '">' + esc(t) + '</span>'; }).join(' ');
    const rows = open ? '<div class="inbound-clients"><div class="table-wrap"><table><thead><tr><th>Menu</th><th>Enabled</th><th>Online</th><th>Client</th><th>Traffic</th><th>Duration</th></tr></thead><tbody>' + list.map(clientRowHtml).join('') + '</tbody></table></div></div>' : '';
    return '<div class="inbound-group">' +
      '<div class="inbound-head" data-group="' + esc(g) + '" onclick="toggleGroup(this)">' +
        '<div class="inbound-id">' + (idx + 1) + '</div>' +
        '<button class="inbound-menu-btn" type="button" title="Expand / collapse" onclick="event.stopPropagation();toggleGroup(this.closest(\'.inbound-head\'))">⋮</button>' +
        '<div class="inbound-enabled"><label class="switch sm" title="Enable / disable all clients"><input type="checkbox" data-group="' + esc(g) + '" onchange="groupSwitch(this)" onclick="event.stopPropagation()"' + (anyEnabled ? ' checked' : '') + '><span></span></label></div>' +
        '<div class="inbound-name"><b>' + esc(g) + '</b><small>' + list.length + ' client(s) · ' + onlineCount + ' online</small></div>' +
        '<div class="inbound-port">' + esc(meta.port) + '</div>' +
        '<div class="inbound-protocol"><div class="cell-tags">' + protoHtml + '</div></div>' +
        '<div class="inbound-clients-cell"><div class="cell-tags"><span class="tag on">' + list.length + '</span><span class="tag run">' + onlineCount + '</span><span class="tag off">' + (list.length - onlineCount) + '</span></div></div>' +
        '<div class="inbound-traffic"><div class="traffic-cell"><b>' + fmtBytes(used) + ' / ' + (totalLimit > 0 ? fmtBytes(totalLimit) : '∞') + '</b><div class="mini' + (over ? ' over' : '') + '"><i style="width:' + pct + '%"></i></div></div></div>' +
        '<div class="inbound-duration"><span class="' + dur.cls + '">' + esc(dur.text) + '</span></div>' +
        '<div class="inbound-action"><button class="btn btn-teal btn-sm" type="button" onclick="event.stopPropagation();openCreate(this.getAttribute(\'data-group\'))" data-group="' + esc(g) + '">+ Client</button></div>' +
      '</div>' + rows +
    '</div>';
  }).join('');
}
async function clientSwitch(el){
  const cn = el.getAttribute('data-cn') || '';
  const enabled = !!el.checked;
  el.disabled = true;
  try {
    await api('/api/clients/toggle', {method: 'POST', body: {cn: cn, enabled: enabled}});
    toast((enabled ? 'Client enabled: ' : 'Client disabled: ') + cn, 'ok');
    await refreshAll(true);
  } catch(e) {
    el.checked = !enabled; el.disabled = false;
    toast(e.message || 'Action failed', 'err');
  }
}
async function groupSwitch(el){
  const g = el.getAttribute('data-group') || '';
  const enabled = !!el.checked;
  el.disabled = true;
  try {
    const d = await api('/api/groups/toggle', {method: 'POST', body: {group_name: g, enabled: enabled}});
    const failed = (d.failed || []).length;
    toast('Updated ' + (d.updated || 0) + ' client(s)' + (failed ? ' · ' + failed + ' failed' : ''), failed ? 'err' : 'ok');
    await refreshAll(true);
  } catch(e) {
    el.checked = !enabled; el.disabled = false;
    toast(e.message || 'Action failed', 'err');
  }
}
function toggleGenActions(ev){
  if (ev) ev.stopPropagation();
  const m = document.getElementById('genActionsMenu');
  if (m) m.classList.toggle('hidden');
}
function hideGenActions(){
  const m = document.getElementById('genActionsMenu');
  if (m) m.classList.add('hidden');
}
document.addEventListener('click', function(e){
  if (!e.target || !e.target.closest || !e.target.closest('.gen-wrap')) hideGenActions();
});
function toggleGroup(el){
  const g = el && el.getAttribute ? (el.getAttribute('data-group') || '') : '';
  if (!g) return;
  if (allGroupsExpanded){ allGroupsExpanded = false; expandedGroup = g; }
  else { expandedGroup = (expandedGroup === g) ? '' : g; }
  renderInbounds();
}
function toggleAllGroups(){
  allGroupsExpanded = !allGroupsExpanded;
  if (allGroupsExpanded) expandedGroup = '';
  renderInbounds();
}
function renderClients(){ updateGroupDatalist(); renderInbounds(); }
const xuiIcons = {
  dots: '<svg viewBox="0 0 24 24"><circle cx="12" cy="5" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="12" cy="19" r="1.8"/></svg>',
  edit: '<svg viewBox="0 0 24 24"><path d="M4 20h4L19 9l-4-4L4 16v4zM14 6l4 4"/></svg>',
  userplus: '<svg viewBox="0 0 24 24"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M19 8v6M16 11h6"/></svg>',
  reset: '<svg viewBox="0 0 24 24"><path d="M3 12a9 9 0 1 0 3-6.7M3 4v5h5"/></svg>',
  trash: '<svg viewBox="0 0 24 24"><path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14M10 11v5M14 11v5"/></svg>',
  copy: '<svg viewBox="0 0 24 24"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>'
};
async function loadV2ray(){
  const body = document.getElementById('v2rayBody');
  if (body && !v2Inbounds.length) body.innerHTML = '<div class="xui-empty">Loading V2Ray inbounds...</div>';
  try {
    const d = await api('/api/v2ray/inbounds');
    v2Inbounds = d.inbounds || [];
    v2TlsOptions = d.tls_options || [];
    v2SuggestedPort = Number(d.suggested_port || 0);
    v2ServiceActive = !!d.service_active;
    v2DefaultInbound = Number(d.default_inbound_id || 0);
    v2PublicIp = d.public_ip || '';
    const ids = {};
    v2Inbounds.forEach(function(i){ ids[String(i.id)] = true; });
    Object.keys(v2Open).forEach(function(k){ if (!ids[k]) delete v2Open[k]; });
    if (!Object.keys(v2Open).length && v2Inbounds.length) v2Open[String(v2Inbounds[0].id)] = true;
    renderV2ray();
  } catch(e) {
    if (body) body.innerHTML = '<div class="xui-empty">Could not load V2Ray inbounds: ' + esc(e.message || 'error') + '</div>';
  }
}
function v2ProtoTags(inb){
  const out = [];
  out.push('<span class="tag violet">' + esc(String(inb.protocol || 'vless').toUpperCase()) + '</span>');
  if (inb.protocol === 'shadowsocks') {
    out.push('<span class="tag teal">' + esc(inb.ss_method || 'aes-256-gcm') + '</span>');
  } else {
    out.push('<span class="tag teal">' + esc(String(inb.network || 'tcp').toUpperCase()) + '</span>');
    out.push('<span class="tag ' + (inb.security === 'tls' ? 'blue' : '') + '">' + esc(String(inb.security || 'none').toUpperCase()) + '</span>');
    if (inb.network === 'grpc') out.push('<span class="tag">' + esc(inb.service_name || 'mekong') + '</span>');
    else if (inb.network === 'ws' || inb.network === 'httpupgrade') out.push('<span class="tag">' + esc(inb.path || '/ws') + '</span>');
  }
  if (inb.is_default) out.push('<span class="tag on">Default</span>');
  if (inb.xui_inbound_id) out.push('<span class="tag legacy">Imported</span>');
  return out.join(' ');
}
function v2InboundSub(inb){
  const proto = String(inb.protocol || 'vless').toUpperCase();
  const network = inb.protocol === 'shadowsocks'
    ? String(inb.ss_method || 'aes-256-gcm')
    : (String(inb.network || 'tcp').toUpperCase() + ' / ' + String(inb.security || 'none').toUpperCase());
  const n = Number(inb.client_count || 0);
  let s = proto + ' · ' + network + ' · Port ' + Number(inb.port || 0) + ' · ' + n + ' client' + (n === 1 ? '' : 's');
  if (!inb.enabled) s += ' · Disabled';
  return s;
}
function v2ExpiryText(c){
  const ts = Number(c.expires_at || 0);
  if (!ts) return 'Never expires';
  const dur = durationInfo(ts);
  if (dur.text === 'Expired') return 'Expired';
  return 'Expires in ' + dur.text;
}
function renderV2ray(){
  const body = document.getElementById('v2rayBody');
  if (!body) return;
  const searchEl = document.getElementById('v2Search');
  const q = String(searchEl ? searchEl.value : '').trim().toLowerCase();
  const onlyEnabled = !!(document.getElementById('v2EnabledFilter') && document.getElementById('v2EnabledFilter').checked);
  const enabledInbounds = v2Inbounds.filter(function(i){ return i.enabled; }).length;
  let totalClients = 0, enabledClients = 0;
  v2Inbounds.forEach(function(i){ totalClients += Number(i.client_count || 0); enabledClients += Number(i.active_clients || 0); });
  setTxt('v2SumService', v2ServiceActive ? 'Online' : 'Offline');
  setTxt('v2SumInbounds', String(v2Inbounds.length));
  setTxt('v2SumActiveLabel', enabledInbounds + ' active · ' + v2Inbounds.length + ' total');
  setTxt('v2SumClients', String(totalClients));
  setTxt('v2SumClientsSub', enabledClients + ' enabled');
  setTxt('v2SumServer', v2PublicIp || '—');
  const ep = document.getElementById('v2SumEndpoint');
  if (ep) ep.innerHTML = '<span class="tag ' + (v2ServiceActive ? 'run' : 'off') + '">Xray ' + (v2ServiceActive ? 'running' : 'stopped') + '</span>';
  if (!v2Inbounds.length){
    body.innerHTML = '<div class="xui-empty"><div>No V2Ray inbounds yet.<br>Create VLESS, VMess, Trojan or Shadowsocks directly — MKGNPC native.<div class="xui-empty-btn"><button class="btn xui-btn-primary" type="button" onclick="openV2InboundCreate()">+ Add Inbound</button></div></div></div>';
    return;
  }
  const list = [];
  v2Inbounds.forEach(function(inb){
    if (onlyEnabled && !inb.enabled) return;
    const all = inb.clients || [];
    const matched = q ? all.filter(function(c){
      return ((c.email || '') + ' ' + (c.remark || '') + ' ' + (c.uuid || '') + ' ' + (c.password || '')).toLowerCase().includes(q);
    }) : all;
    const headText = ((inb.remark || '') + ' ' + (inb.protocol || '') + ' ' + (inb.network || '') + ' ' + (inb.security || '') + ' ' + (inb.port || '') + ' ' + (inb.service_name || '') + ' ' + (inb.path || '') + ' ' + (inb.ss_method || '')).toLowerCase();
    if (q && !headText.includes(q) && !matched.length) return;
    list.push({ inb: inb, clients: matched, open: q ? true : !!v2Open[String(inb.id)] });
  });
  if (!list.length){
    body.innerHTML = '<div class="xui-empty">' + (q || onlyEnabled ? 'No inbound or client matches your filter.' : 'No V2Ray inbounds yet.') + '</div>';
    return;
  }
  let html = '<div class="xui-table-head"><span></span><span>ID</span><span>Remark</span><span>Port</span><span>Protocol</span><span>Clients</span><span></span></div>';
  list.forEach(function(entry){
    const inb = entry.inb;
    const clients = entry.clients || [];
    const proto = String(inb.protocol || 'vless');
    const count = Number(inb.client_count || 0);
    html += '<div class="xui-inb">' +
      '<div class="xui-inb-head' + (entry.open ? ' is-open' : '') + (inb.enabled ? '' : ' is-off') + '" onclick="toggleV2(' + Number(inb.id) + ')">' +
        '<button class="xui-expand" type="button" tabindex="-1" aria-label="' + (entry.open ? 'Collapse' : 'Expand') + '">' + (entry.open ? '−' : '+') + '</button>' +
        '<div class="xui-id">#' + Number(inb.id) + '</div>' +
        '<div class="xui-remark"><b>' + esc(inb.remark || (String(proto).toUpperCase() + ' inbound')) + '</b><small>' + esc(v2InboundSub(inb)) + '</small></div>' +
        '<div class="xui-port">' + esc(String(inb.port || '')) + '</div>' +
        '<div class="xui-proto"><div class="xui-tags">' + v2ProtoTags(inb) + '</div></div>' +
        '<div class="xui-clients-cell"><span class="tag ' + (inb.enabled ? 'on' : 'off') + '">' + count + ' client' + (count === 1 ? '' : 's') + '</span><span class="tag ' + (inb.enabled ? 'run' : 'off') + '">' + (inb.enabled ? 'On' : 'Off') + '</span></div>' +
        '<button class="xui-kebab" type="button" aria-label="Inbound actions" onclick="event.stopPropagation();openV2InboundMenu(event,' + Number(inb.id) + ')">' + xuiIcons.dots + '</button>' +
      '</div>';
    if (entry.open){
      html += '<div class="xui-clients-panel">';
      if (clients.length){
        html += '<div class="xui-chead"><span></span><span>Client</span><span>Usage</span><span>Credential</span><span></span></div>';
        clients.forEach(function(c){
          const cred = (proto === 'vless' || proto === 'vmess') ? (c.uuid || '—') : (c.password || '—');
          const used = Number(c.used_bytes || 0), limit = Number(c.data_limit_bytes || 0);
          const usedText = fmtBytes(used) + (limit > 0 ? ' / ' + fmtBytes(limit) : ' / ∞');
          const pct = limit > 0 ? Math.min(100, Math.round(used * 100 / limit)) : 0;
          const over = limit > 0 && used >= limit;
          const limitIp = Number(c.limit_ip || 0);
          const activeIps = Number(c.active_ips || 0);
          const ipText = limitIp > 0 ? ('IP ' + activeIps + '/' + limitIp) : 'IP ∞';
          const upMbps = Number(c.limit_up_mbps || 0), downMbps = Number(c.limit_down_mbps || 0);
          const speedParts = [];
          if (upMbps > 0) speedParts.push('↑ ' + upMbps + ' Mbps');
          if (downMbps > 0) speedParts.push('↓ ' + downMbps + ' Mbps');
          const speedText = speedParts.length ? speedParts.join(' / ') : 'Speed ∞';
          const meta = [];
          if (c.remark) meta.push(c.remark);
          if (!c.enabled) meta.push('Disabled' + (c.stop_reason ? ' · ' + c.stop_reason : ''));
          meta.push(usedText);
          meta.push(ipText);
          meta.push(speedText);
          meta.push(v2ExpiryText(c));
          html += '<div class="xui-cl' + (c.enabled ? '' : ' is-off') + '">' +
            '<button class="xui-kebab sm" type="button" aria-label="Client actions" onclick="openV2ClientMenu(event,' + Number(c.id) + ')">' + xuiIcons.dots + '</button>' +
            '<div class="xui-cl-main"><span class="cdot' + (c.enabled ? ' on' : '') + '"></span><div><b>' + esc(c.email) + '</b><small>' + esc(meta.join(' · ')) + '</small></div></div>' +
            '<div class="xui-usage"><b>' + esc(usedText) + '</b><div class="xui-bar' + (over ? ' over' : '') + '"><i style="width:' + pct + '%"></i></div><small>' + esc(ipText) + '</small></div>' +
            '<div class="xui-cred">' + esc(cred) + '</div>' +
            '<button class="xui-copy" type="button" onclick="copyV2ClientLink(' + Number(c.id) + ')">Copy Link</button>' +
          '</div>';
        });
      } else {
        html += '<div class="xui-panel-empty">No clients in this inbound yet — open the ⋮ menu and choose <b>Add Client</b>.</div>';
      }
      html += '</div>';
    }
    html += '</div>';
  });
  body.innerHTML = html;
}
function toggleV2(id){
  const key = String(id);
  if (v2Open[key]) delete v2Open[key];
  else v2Open[key] = true;
  renderV2ray();
}
function toggleAllV2(){
  const allOpen = v2Inbounds.length > 0 && v2Inbounds.every(function(i){ return !!v2Open[String(i.id)]; });
  if (allOpen) v2Open = {};
  else v2Inbounds.forEach(function(i){ v2Open[String(i.id)] = true; });
  renderV2ray();
}
function closeV2Menu(){
  const menu = document.getElementById('v2Menu');
  if (menu){ menu.classList.add('hidden'); menu.innerHTML = ''; }
}
function placeV2Menu(menu, btn){
  const r = btn.getBoundingClientRect();
  const mw = menu.offsetWidth, mh = menu.offsetHeight;
  let left = r.right - mw;
  if (left < 8) left = 8;
  if (left + mw > window.innerWidth - 8) left = window.innerWidth - 8 - mw;
  let top = r.bottom + 6;
  if (top + mh > window.innerHeight - 8) top = r.top - mh - 6;
  if (top < 8) top = 8;
  menu.style.left = Math.round(left) + 'px';
  menu.style.top = Math.round(top) + 'px';
}
function openV2InboundMenu(ev, id){
  ev.preventDefault();
  ev.stopPropagation();
  const inb = v2Inbounds.find(function(x){ return Number(x.id) === Number(id); });
  const menu = document.getElementById('v2Menu');
  if (!inb || !menu) return;
  menu.innerHTML =
    '<button class="xui-menu-item" type="button" onclick="closeV2Menu();openV2InboundEdit(' + Number(id) + ')">' + xuiIcons.edit + '<span>Edit</span></button>' +
    '<button class="xui-menu-item" type="button" onclick="closeV2Menu();openV2ClientCreate(' + Number(id) + ')">' + xuiIcons.userplus + '<span>Add Client</span></button>' +
    '<div class="xui-menu-sep"></div>' +
    '<div class="xui-menu-toggle"><span>Enabled</span><label class="switch sm"><input type="checkbox" onchange="v2InboundSwitch(this,' + Number(id) + ')"' + (inb.enabled ? ' checked' : '') + '><span></span></label></div>' +
    (!inb.is_default ? '<div class="xui-menu-sep"></div><button class="xui-menu-item danger" type="button" onclick="closeV2Menu();v2InboundDelete(null,' + Number(id) + ')">' + xuiIcons.trash + '<span>Delete</span></button>' : '');
  menu.classList.remove('hidden');
  placeV2Menu(menu, ev.currentTarget);
}
function openV2ClientMenu(ev, id){
  ev.preventDefault();
  ev.stopPropagation();
  const c = v2FindClient(id);
  const menu = document.getElementById('v2Menu');
  if (!c || !menu) return;
  menu.innerHTML =
    '<button class="xui-menu-item" type="button" onclick="closeV2Menu();copyV2ClientLink(' + Number(id) + ')">' + xuiIcons.copy + '<span>Copy Link</span></button>' +
    '<button class="xui-menu-item" type="button" onclick="closeV2Menu();openV2ClientEdit(' + Number(id) + ')">' + xuiIcons.edit + '<span>Edit Client</span></button>' +
    '<button class="xui-menu-item" type="button" onclick="closeV2Menu();resetV2ClientTraffic(' + Number(id) + ')">' + xuiIcons.reset + '<span>Reset Traffic</span></button>' +
    '<div class="xui-menu-sep"></div>' +
    '<div class="xui-menu-toggle"><span>Enabled</span><label class="switch sm"><input type="checkbox" onchange="v2ClientSwitch(this,' + Number(id) + ')"' + (c.enabled ? ' checked' : '') + '><span></span></label></div>' +
    '<div class="xui-menu-sep"></div>' +
    '<button class="xui-menu-item danger" type="button" onclick="closeV2Menu();v2ClientDelete(null,' + Number(id) + ')">' + xuiIcons.trash + '<span>Delete</span></button>';
  menu.classList.remove('hidden');
  placeV2Menu(menu, ev.currentTarget);
}
document.addEventListener('click', function(e){
  if (e.target && e.target.closest && (e.target.closest('#v2Menu') || e.target.closest('.xui-kebab'))) return;
  closeV2Menu();
});
window.addEventListener('scroll', function(){ closeV2Menu(); }, true);
window.addEventListener('resize', function(){ closeV2Menu(); });
document.addEventListener('keydown', function(e){ if (e.key === 'Escape') closeV2Menu(); });
function v2FindClient(id){
  for (let i = 0; i < v2Inbounds.length; i++){
    const c = (v2Inbounds[i].clients || []).find(function(x){ return Number(x.id) === Number(id); });
    if (c) return c;
  }
  return null;
}
function copyText(text, label){
  if (!text) return;
  if (navigator.clipboard && window.isSecureContext){
    navigator.clipboard.writeText(text).then(function(){
      toast('Link copied', 'ok');
    }).catch(function(){
      openCopyDialog(text, label, false);
    });
    return;
  }
  openCopyDialog(text, label, true);
}
function openCopyDialog(text, label, tryAuto){
  const ta = document.getElementById('copyLinkText');
  if (!ta) return;
  ta.value = text;
  document.getElementById('copyModalTitle').textContent = label ? ('Copy ' + label) : 'Copy Link';
  const shareBtn = document.getElementById('copyShareBtn');
  if (shareBtn) shareBtn.classList.toggle('hidden', !(navigator.share && window.isSecureContext));
  openModal('copyModal');
  try {
    ta.focus();
    ta.select();
    ta.setSelectionRange(0, ta.value.length);
  } catch(e) {}
  if (tryAuto){
    let ok = false;
    try { ok = !!document.execCommand('copy'); } catch(e) { ok = false; }
    if (ok){
      toast('Link copied', 'ok');
      closeModal('copyModal');
    }
  }
}
function copyFromModal(){
  const ta = document.getElementById('copyLinkText');
  if (!ta) return;
  let ok = false;
  try {
    ta.focus();
    ta.select();
    ta.setSelectionRange(0, ta.value.length);
    ok = !!document.execCommand('copy');
  } catch(e) { ok = false; }
  if (ok){
    toast('Link copied', 'ok');
    closeModal('copyModal');
    return;
  }
  if (navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(ta.value).then(function(){
      toast('Link copied', 'ok');
      closeModal('copyModal');
    }).catch(function(){
      toast('Long-press the link to copy it manually', 'err');
    });
    return;
  }
  toast('Long-press the link to copy it manually', 'err');
}
function shareCopyLink(){
  const ta = document.getElementById('copyLinkText');
  if (!ta || !navigator.share) return;
  navigator.share({title: document.getElementById('copyModalTitle').textContent, text: ta.value}).catch(function(){});
}
function copyV2ClientLink(id){
  const c = v2FindClient(id);
  if (c && c.link) copyText(c.link, 'V2Ray link');
  else toast('Share link is not available', 'err');
}
async function v2InboundSwitch(el, id){
  const enabled = !!el.checked;
  el.disabled = true;
  closeV2Menu();
  try {
    await api('/api/v2ray/inbounds/toggle', {method: 'POST', body: {id: Number(id), enabled: enabled}});
    toast('Inbound ' + (enabled ? 'enabled' : 'disabled'), 'ok');
    await loadV2ray();
  } catch(e) {
    el.checked = !enabled; el.disabled = false;
    toast(e.message || 'Update failed', 'err');
  }
}
async function v2InboundDelete(btn, id){
  const inb = v2Inbounds.find(function(x){ return Number(x.id) === Number(id); });
  if (!inb) return;
  if (!confirm('Delete inbound #' + id + ' "' + (inb.remark || inb.protocol) + '" and all its clients?\n\nThis cannot be undone.')) return;
  if (btn) btn.disabled = true;
  try {
    await api('/api/v2ray/inbounds/delete', {method: 'POST', body: {id: Number(id)}});
    toast('Inbound deleted', 'ok');
    delete v2Open[String(id)];
    await loadV2ray();
  } catch(e) {
    if (btn) btn.disabled = false;
    toast(e.message || 'Delete failed', 'err');
  }
}
async function v2ClientSwitch(el, id){
  const enabled = !!el.checked;
  el.disabled = true;
  closeV2Menu();
  try {
    await api('/api/v2ray/clients/toggle', {method: 'POST', body: {id: Number(id), enabled: enabled}});
    toast('Client ' + (enabled ? 'enabled' : 'disabled'), 'ok');
    await loadV2ray();
  } catch(e) {
    el.checked = !enabled; el.disabled = false;
    toast(e.message || 'Update failed', 'err');
  }
}
async function v2ClientDelete(btn, id){
  const c = v2FindClient(id);
  if (!c) return;
  if (!confirm('Delete client "' + c.email + '"?\n\nIts share link will stop working immediately.')) return;
  if (btn) btn.disabled = true;
  try {
    await api('/api/v2ray/clients/delete', {method: 'POST', body: {id: Number(id)}});
    toast('Client deleted: ' + c.email, 'ok');
    await loadV2ray();
  } catch(e) {
    if (btn) btn.disabled = false;
    toast(e.message || 'Delete failed', 'err');
  }
}
async function v2PullFromXui(){
  const btn = document.getElementById('v2PullBtn');
  if (!confirm('Pull ALL inbounds and clients from local 3x-UI into MKGNPC?\n\n• Existing imported items are skipped\n• Ports currently used by 3x-UI are imported as Disabled (stop 3x-UI, then enable the imported inbound in MKGNPC)\n• Clients keep UUID/password, limits, expiry and traffic')) return;
  const old = btn ? btn.innerHTML : '';
  if (btn){ btn.disabled = true; btn.innerHTML = 'Pulling…'; }
  try {
    const d = await api('/api/v2ray/import-xui', {method: 'POST', body: {}});
    await loadV2ray();
    const lines = [];
    lines.push('3x-UI import complete');
    lines.push('Inbounds imported: ' + Number(d.inbounds_imported || 0));
    lines.push('Inbounds already present: ' + Number(d.inbounds_existing || 0));
    lines.push('Clients imported: ' + Number(d.clients_imported || 0));
    lines.push('Clients skipped (already imported): ' + Number(d.clients_skipped || 0));
    if (d.disabled_ports && d.disabled_ports.length) lines.push('Imported disabled (port still used by 3x-UI): ' + d.disabled_ports.join(', '));
    if (Number(d.inbounds_skipped || 0) > 0) lines.push('Inbounds skipped: ' + Number(d.inbounds_skipped || 0));
    if (d.errors && d.errors.length) lines.push('Notes:\n - ' + d.errors.slice(0, 8).join('\n - '));
    toast('3x-UI import: ' + Number(d.clients_imported || 0) + ' clients · ' + Number(d.inbounds_imported || 0) + ' inbounds', (d.errors && d.errors.length) ? 'err' : 'ok');
    alert(lines.join('\n'));
  } catch(e) {
    toast(e.message || 'Import failed', 'err');
    alert('Import failed: ' + (e.message || 'error'));
  }
  if (btn){ btn.disabled = false; btn.innerHTML = old; }
}
async function resetV2ClientTraffic(id){
  const c = v2FindClient(id);
  if (!c) return;
  if (!confirm('Reset traffic usage for "' + c.email + '"?\n\nUsed traffic will be set to 0. Enabled state is not changed.')) return;
  try {
    await api('/api/v2ray/clients/reset', {method: 'POST', body: {id: Number(id)}});
    toast('Traffic reset: ' + c.email, 'ok');
    await loadV2ray();
  } catch(e) {
    toast(e.message || 'Reset failed', 'err');
  }
}
function v2FillCertPicker(){
  const sel = document.getElementById('v2InCertPick');
  if (!sel) return;
  sel.innerHTML = '<option value="">Choose a detected certificate…</option>' + v2TlsOptions.map(function(o, idx){
    return '<option value="' + idx + '">' + esc(o.domain) + ' — ' + esc(o.cert) + '</option>';
  }).join('');
}
function v2PickCert(){
  const sel = document.getElementById('v2InCertPick');
  const idx = sel ? parseInt(sel.value, 10) : -1;
  if (!(idx >= 0) || !v2TlsOptions[idx]) return;
  const o = v2TlsOptions[idx];
  document.getElementById('v2InSni').value = o.domain || '';
  document.getElementById('v2InCert').value = o.cert || '';
  document.getElementById('v2InKey').value = o.key || '';
  const net = document.getElementById('v2InNetwork').value;
  if (!document.getElementById('v2InAlpn').value) document.getElementById('v2InAlpn').value = (net === 'grpc' ? 'h2,http/1.1' : '');
}
function v2InboundFormSync(){
  const proto = document.getElementById('v2InProtocol').value;
  const ss = proto === 'shadowsocks';
  const net = document.getElementById('v2InNetwork').value;
  const sec = document.getElementById('v2InSecurity').value;
  document.getElementById('v2InNetRow').classList.toggle('hidden', ss);
  document.getElementById('v2InSsRow').classList.toggle('hidden', !ss);
  document.getElementById('v2InGrpcRow').classList.toggle('hidden', ss || net !== 'grpc');
  document.getElementById('v2InPathRow').classList.toggle('hidden', ss || !(net === 'ws' || net === 'httpupgrade'));
  document.getElementById('v2InTlsBox').classList.toggle('hidden', ss || sec !== 'tls');
  if (!ss && net === 'grpc' && !document.getElementById('v2InAlpn').value) document.getElementById('v2InAlpn').value = 'h2,http/1.1';
}
function openV2InboundCreate(){
  document.getElementById('v2InboundForm').reset();
  document.getElementById('v2InboundId').value = '';
  document.getElementById('v2InboundTitle').textContent = 'Add Inbound';
  document.getElementById('v2InSaveBtn').textContent = 'Create';
  document.getElementById('v2InProtocol').value = 'vless';
  document.getElementById('v2InNetwork').value = 'grpc';
  document.getElementById('v2InSecurity').value = 'tls';
  document.getElementById('v2InListen').value = '0.0.0.0';
  document.getElementById('v2InPort').value = v2SuggestedPort || '';
  document.getElementById('v2InServiceName').value = 'mekong';
  document.getElementById('v2InPath').value = '/ws';
  document.getElementById('v2InHost').value = '';
  document.getElementById('v2InSni').value = '';
  document.getElementById('v2InAlpn').value = 'h2,http/1.1';
  document.getElementById('v2InCert').value = '';
  document.getElementById('v2InKey').value = '';
  document.getElementById('v2InSsMethod').value = 'aes-256-gcm';
  document.getElementById('v2InEnabled').checked = true;
  v2FillCertPicker();
  const defaultOpt = v2TlsOptions.find(function(o){ return o.default; }) || v2TlsOptions[0];
  if (defaultOpt){
    document.getElementById('v2InSni').value = defaultOpt.domain || '';
    document.getElementById('v2InCert').value = defaultOpt.cert || '';
    document.getElementById('v2InKey').value = defaultOpt.key || '';
  }
  showFormError('v2InboundError', '');
  v2InboundFormSync();
  openModal('v2InboundModal');
  setTimeout(function(){ document.getElementById('v2InRemark').focus(); }, 80);
}
function openV2InboundEdit(id){
  const inb = v2Inbounds.find(function(x){ return Number(x.id) === Number(id); });
  if (!inb){ toast('Inbound not found', 'err'); return; }
  document.getElementById('v2InboundForm').reset();
  document.getElementById('v2InboundId').value = String(inb.id);
  document.getElementById('v2InboundTitle').textContent = 'Edit Inbound';
  document.getElementById('v2InSaveBtn').textContent = 'Save Changes';
  document.getElementById('v2InRemark').value = inb.remark || '';
  document.getElementById('v2InPort').value = inb.port || '';
  document.getElementById('v2InProtocol').value = inb.protocol || 'vless';
  document.getElementById('v2InListen').value = inb.listen || '0.0.0.0';
  document.getElementById('v2InNetwork').value = inb.network || 'tcp';
  document.getElementById('v2InSecurity').value = inb.security || 'none';
  document.getElementById('v2InServiceName').value = inb.service_name || 'mekong';
  document.getElementById('v2InPath').value = inb.path || '/ws';
  document.getElementById('v2InHost').value = inb.host || '';
  document.getElementById('v2InSni').value = inb.sni || '';
  document.getElementById('v2InAlpn').value = inb.alpn || '';
  document.getElementById('v2InCert').value = inb.cert || '';
  document.getElementById('v2InKey').value = inb.key || '';
  document.getElementById('v2InSsMethod').value = inb.ss_method || 'aes-256-gcm';
  document.getElementById('v2InEnabled').checked = !!inb.enabled;
  v2FillCertPicker();
  const matchIdx = v2TlsOptions.findIndex(function(o){ return o.cert === inb.cert; });
  document.getElementById('v2InCertPick').value = matchIdx >= 0 ? String(matchIdx) : '';
  showFormError('v2InboundError', '');
  v2InboundFormSync();
  openModal('v2InboundModal');
  setTimeout(function(){ document.getElementById('v2InRemark').focus(); }, 80);
}
function v2ClientFormSync(){
  const sel = document.getElementById('v2ClInbound');
  const inb = v2Inbounds.find(function(x){ return Number(x.id) === Number(sel.value); });
  const proto = inb ? String(inb.protocol || 'vless') : 'vless';
  const isUuid = (proto === 'vless' || proto === 'vmess');
  document.getElementById('v2ClCredLabel').textContent = isUuid ? 'ID' : 'Password';
  document.getElementById('v2ClCred').placeholder = 'Auto generate';
  document.getElementById('v2ClCred').maxLength = isUuid ? 64 : 128;
  const showFlow = !!inb && proto === 'vless' && String(inb.network || '') === 'tcp' && String(inb.security || '') === 'tls';
  document.getElementById('v2ClFlowWrap').classList.toggle('hidden', !showFlow);
  if (!showFlow) document.getElementById('v2ClFlow').value = '';
}
function v2RandomHex(n){
  const chars = '0123456789abcdef';
  let s = '';
  for (let i = 0; i < n; i++) s += chars[Math.floor(Math.random() * 16)];
  return s;
}
function v2GenEmail(){
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let s = 'client-';
  for (let i = 0; i < 8; i++) s += chars[Math.floor(Math.random() * chars.length)];
  document.getElementById('v2ClEmail').value = s;
}
function v2GenCred(){
  const sel = document.getElementById('v2ClInbound');
  const inb = v2Inbounds.find(function(x){ return Number(x.id) === Number(sel.value); });
  const proto = inb ? String(inb.protocol || 'vless') : 'vless';
  const input = document.getElementById('v2ClCred');
  if (proto === 'vless' || proto === 'vmess'){
    let u = '';
    try { if (window.crypto && typeof window.crypto.randomUUID === 'function') u = window.crypto.randomUUID(); } catch(e) {}
    if (!u) u = v2RandomHex(8) + '-' + v2RandomHex(4) + '-4' + v2RandomHex(3) + '-a' + v2RandomHex(3) + '-' + v2RandomHex(12);
    input.value = u;
  } else {
    input.value = 'p-' + v2RandomHex(18);
  }
}
function v2ClientInboundOptions(){
  return v2Inbounds.map(function(i){
    return '<option value="' + Number(i.id) + '">#' + Number(i.id) + ' · ' + esc(i.remark || i.protocol) + ' · ' + esc(String(i.protocol || '').toUpperCase()) + ' ' + esc(String(i.network || '')) + '/' + esc(String(i.security || '')) + ' :' + Number(i.port) + (i.enabled ? '' : ' (disabled)') + '</option>';
  }).join('');
}
function openV2ClientCreate(inboundId){
  if (!v2Inbounds.length){ toast('Create a V2Ray inbound first', 'err'); return; }
  v2EditClientId = 0;
  document.getElementById('v2ClientForm').reset();
  document.getElementById('v2ClientTitle').textContent = 'Add Client';
  document.getElementById('v2ClientBtn').textContent = 'Add Client';
  const sel = document.getElementById('v2ClInbound');
  sel.disabled = false;
  sel.innerHTML = v2ClientInboundOptions();
  if (inboundId && v2Inbounds.some(function(i){ return Number(i.id) === Number(inboundId); })) sel.value = String(inboundId);
  document.getElementById('v2ClEnabled').checked = true;
  document.getElementById('v2ClExpireDays').value = '0';
  document.getElementById('v2ClFlow').value = '';
  document.getElementById('v2ClLimitIp').value = '0';
  document.getElementById('v2ClTotalGb').value = '0';
  document.getElementById('v2ClUpMbps').value = '0';
  document.getElementById('v2ClDownMbps').value = '0';
  showFormError('v2ClientError', '');
  v2ClientFormSync();
  openModal('v2ClientModal');
  setTimeout(function(){ document.getElementById('v2ClEmail').focus(); }, 80);
}
function openV2ClientEdit(id){
  let c = null, inb = null;
  for (let i = 0; i < v2Inbounds.length; i++){
    const found = (v2Inbounds[i].clients || []).find(function(x){ return Number(x.id) === Number(id); });
    if (found){ c = found; inb = v2Inbounds[i]; break; }
  }
  if (!c || !inb){ toast('Client not found', 'err'); return; }
  v2EditClientId = Number(id);
  document.getElementById('v2ClientForm').reset();
  document.getElementById('v2ClientTitle').textContent = 'Edit Client';
  document.getElementById('v2ClientBtn').textContent = 'Save Changes';
  const sel = document.getElementById('v2ClInbound');
  sel.innerHTML = v2ClientInboundOptions();
  sel.value = String(Number(inb.id));
  sel.disabled = true;
  const proto = String(inb.protocol || 'vless');
  document.getElementById('v2ClEnabled').checked = !!c.enabled;
  document.getElementById('v2ClEmail').value = c.email || '';
  document.getElementById('v2ClCred').value = (proto === 'vless' || proto === 'vmess') ? (c.uuid || '') : (c.password || '');
  document.getElementById('v2ClRemark').value = c.remark || '';
  const now = Math.floor(Date.now() / 1000);
  const exp = Number(c.expires_at || 0);
  document.getElementById('v2ClExpireDays').value = String(exp > now ? Math.ceil((exp - now) / 86400) : 0);
  document.getElementById('v2ClFlow').value = c.flow || '';
  document.getElementById('v2ClLimitIp').value = String(Number(c.limit_ip || 0));
  const limit = Number(c.data_limit_bytes || 0);
  document.getElementById('v2ClTotalGb').value = limit > 0 ? String(Math.round(limit / 1073741824 * 100) / 100) : '0';
  document.getElementById('v2ClUpMbps').value = String(Number(c.limit_up_mbps || 0));
  document.getElementById('v2ClDownMbps').value = String(Number(c.limit_down_mbps || 0));
  showFormError('v2ClientError', '');
  v2ClientFormSync();
  openModal('v2ClientModal');
  setTimeout(function(){ document.getElementById('v2ClEmail').focus(); }, 80);
}

async function downloadClient(cn, mode){
  const direct = mode === 'openvpn';
  try {
    const url = '/api/clients/download?cn=' + encodeURIComponent(cn) + (direct ? '&mode=openvpn' : '');
    const res = await fetch(url, {credentials: 'same-origin'});
    if (res.status === 401){ showLogin(); return; }
    if (!res.ok){
      let msg = 'Download failed';
      try { const j = await res.json(); msg = j.error || msg; } catch(e) {}
      throw new Error(msg);
    }
    const blob = await res.blob();
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const filename = (direct ? 'openvpn-' : 'mkgnpc-') + cn + '.ovpn';
    a.href = objUrl; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function(){ URL.revokeObjectURL(objUrl); }, 2500);
    toast('Downloaded ' + filename, 'ok');
  } catch(e) { toast(e.message || 'Download failed', 'err'); }
}
async function toggleClient(cn, enabled){
  let msg = enabled ? ('Run client "' + cn + '" again?') : ('Stop client "' + cn + '"?\n\nThe active session will be disconnected and reconnects blocked until Run.');
  if (cn === 'client') msg += '\n\nWARNING: this is the legacy shared profile used by the current app catalogue. Stopping it blocks those MKGNPC entries too.';
  if (!confirm(msg)) return;
  try {
    const d = await api('/api/clients/toggle', {method: 'POST', body: {cn: cn, enabled: !!enabled}});
    toast((enabled ? 'Client running: ' : 'Client stopped: ') + cn, 'ok');
    await refreshAll(true);
  } catch(e) { toast(e.message || 'Action failed', 'err'); }
}
function openModal(id){ document.getElementById(id).classList.remove('hidden'); }
function closeModal(id){ document.getElementById(id).classList.add('hidden'); }
function syncUnlimited(){
  const cb = document.getElementById('newUnlimited');
  const input = document.getElementById('newDataLimit');
  input.disabled = cb.checked;
  if (cb.checked) input.value = '';
}
function openCreate(group, focusGroup){
  editCn = ''; editExpireInitial = '0'; editHasPassword = false;
  document.getElementById('clientModalTitle').textContent = 'Add OVPN Client';
  document.getElementById('clientModalHint').textContent = 'Creates a unique Easy-RSA certificate and .ovpn profiles for MKGNPC and the OpenVPN app. Username/password is optional; leave password blank for certificate-only.';
  document.getElementById('createBtn').textContent = 'Create Client';
  document.getElementById('createForm').reset();
  updateGroupDatalist();
  document.getElementById('newGroup').value = group || 'MKGNPC';
  document.getElementById('newCn').disabled = false;
  document.getElementById('newUnlimited').checked = true;
  document.getElementById('newDataUnit').value = 'gb';
  document.getElementById('newExpireDays').value = '0';
  document.getElementById('newDeviceLimit').value = '0';
  document.getElementById('newUsername').placeholder = 'Default = CN';
  document.getElementById('newPassword').placeholder = 'Blank = certificate only';
  document.getElementById('clearCredWrap').classList.add('hidden');
  document.getElementById('clearCred').checked = false;
  document.getElementById('resetUsageWrap').classList.add('hidden');
  document.getElementById('editResetUsage').checked = false;
  syncUnlimited();
  showFormError('createError', '');
  openModal('createModal');
  setTimeout(function(){
    const target = focusGroup ? document.getElementById('newGroup') : document.getElementById('newName');
    if (target) target.focus();
  }, 50);
}
function openEdit(cn){
  const c = clients.find(function(x){ return x.cn === cn; });
  if (!c){ toast('Client not found', 'err'); return; }
  editCn = cn;
  editHasPassword = !!c.has_password;
  document.getElementById('clientModalTitle').textContent = 'Edit Client';
  document.getElementById('clientModalHint').textContent = 'Update name, OpenVPN login, data limit, expiry, device limit or reset data usage.';
  document.getElementById('createBtn').textContent = 'Save Changes';
  document.getElementById('createForm').reset();
  document.getElementById('newName').value = c.name || '';
  document.getElementById('newCn').value = c.cn;
  document.getElementById('newCn').disabled = true;
  document.getElementById('newRemark').value = c.remark || '';
  updateGroupDatalist();
  document.getElementById('newGroup').value = c.group_name || 'MKGNPC';
  document.getElementById('newUsername').value = c.username || '';
  document.getElementById('newUsername').placeholder = 'Default = CN';
  document.getElementById('newPassword').value = '';
  document.getElementById('newPassword').placeholder = c.has_password ? 'Leave blank to keep current password' : 'Blank = certificate only';
  document.getElementById('clearCredWrap').classList.remove('hidden');
  document.getElementById('clearCred').checked = false;
  const bytes = Number(c.data_limit_bytes || 0);
  if (bytes > 0){
    document.getElementById('newUnlimited').checked = false;
    if (bytes >= 1073741824){
      document.getElementById('newDataUnit').value = 'gb';
      document.getElementById('newDataLimit').value = Math.round(bytes / 1073741824 * 1000) / 1000;
    } else {
      document.getElementById('newDataUnit').value = 'mb';
      document.getElementById('newDataLimit').value = Math.round(bytes / 1048576 * 100) / 100;
    }
  } else {
    document.getElementById('newUnlimited').checked = true;
    document.getElementById('newDataUnit').value = 'gb';
    document.getElementById('newDataLimit').value = '';
  }
  syncUnlimited();
  const now = Math.floor(Date.now() / 1000);
  const exp = Number(c.expires_at || 0);
  const days = exp > now ? Math.ceil((exp - now) / 86400) : 0;
  document.getElementById('newExpireDays').value = String(days);
  editExpireInitial = String(days);
  document.getElementById('newDeviceLimit').value = String(c.device_limit || 0);
  document.getElementById('resetUsageWrap').classList.remove('hidden');
  document.getElementById('editResetUsage').checked = false;
  showFormError('createError', '');
  openModal('createModal');
}
async function openXui(){
  xuiSelected = new Set();
  document.getElementById('xuiError').classList.add('hidden');
  document.getElementById('xuiStatus').textContent = 'Loading 3x-UI clients…';
  document.getElementById('xuiBody').innerHTML = '<tr><td colspan="7" class="empty">Loading…</td></tr>';
  document.getElementById('xuiSearch').value = '';
  openModal('xuiModal');
  try {
    const d = await api('/api/xui/clients');
    xuiClients = d.clients || [];
    renderXui();
    await xuiResumeIfRunning();
  } catch(e) {
    showFormError('xuiError', e.message || 'Could not read 3x-UI');
    document.getElementById('xuiStatus').textContent = '';
  }
}
let xuiAllPoll = null;
function xuiAllSetBusy(busy){
  const allBtn = document.getElementById('xuiAllBtn');
  const selBtn = document.getElementById('xuiBtn');
  if (allBtn){ allBtn.disabled = !!busy; allBtn.textContent = busy ? 'Importing…' : 'Import All from 3x-UI'; }
  if (selBtn) selBtn.disabled = !!busy;
}
function xuiAllPaint(st){
  const total = Number(st.total || 0), done = Number(st.processed || 0);
  const pct = total > 0 ? Math.min(100, Math.round(done * 100 / total)) : 0;
  document.getElementById('xuiStatus').textContent = 'Importing all 3x-UI clients — ' + pct + '% (' + done + '/' + total + ') · Created ' + Number(st.created || 0) + ' · Failed ' + Number(st.failed || 0) + (st.current ? ' · ' + st.current : '');
}
async function xuiAllLiveTick(){
  try {
    const st = await api('/api/xui/import-all/status');
    xuiAllPaint(st);
    if (!st.running){
      if (xuiAllPoll){ clearInterval(xuiAllPoll); xuiAllPoll = null; }
      xuiAllSetBusy(false);
      try { const d2 = await api('/api/xui/clients'); xuiClients = d2.clients || []; renderXui(); } catch(e) {}
      document.getElementById('xuiStatus').textContent = 'Import all finished — 100% · Created ' + Number(st.created || 0) + ' · Failed ' + Number(st.failed || 0) + ' · Total 3x-UI: ' + xuiClients.length + (st.error ? ' · ' + st.error : '');
      toast('3x-UI import all: ' + Number(st.created || 0) + ' created' + (st.failed ? ', ' + Number(st.failed || 0) + ' failed' : ''), st.failed ? 'err' : 'ok');
      await refreshAll(true);
    }
  } catch(e) {
    if (xuiAllPoll){ clearInterval(xuiAllPoll); xuiAllPoll = null; }
    xuiAllSetBusy(false);
    showFormError('xuiError', e.message || 'Status check failed');
  }
}
async function xuiResumeIfRunning(){
  try {
    const st = await api('/api/xui/import-all/status');
    if (st.running){
      xuiAllSetBusy(true);
      xuiAllPaint(st);
      if (xuiAllPoll) clearInterval(xuiAllPoll);
      xuiAllPoll = setInterval(xuiAllLiveTick, 1500);
    }
  } catch(e) {}
}
async function importXuiAll(){
  showFormError('xuiError', '');
  if (!confirm('Import ALL 3x-UI clients into MKGNPC/OVPN?\n\nEach 3x-UI client is created once; existing ones are skipped. Large lists continue in the background with live progress.')) return;
  xuiAllSetBusy(true);
  document.getElementById('xuiStatus').textContent = 'Starting import-all job…';
  try {
    const d = await api('/api/xui/import-all', {method: 'POST', body: {}});
    if (d.nothing){
      xuiAllSetBusy(false);
      document.getElementById('xuiStatus').textContent = 'All 3x-UI clients are already imported.';
      toast('All 3x-UI clients already imported', 'ok');
      return;
    }
    if (d.status) xuiAllPaint(d.status);
    if (xuiAllPoll) clearInterval(xuiAllPoll);
    xuiAllPoll = setInterval(xuiAllLiveTick, 1500);
  } catch(e) {
    xuiAllSetBusy(false);
    showFormError('xuiError', e.message || 'Import all failed');
    document.getElementById('xuiStatus').textContent = '';
  }
}
function renderXui(){
  const body = document.getElementById('xuiBody');
  const q = String(document.getElementById('xuiSearch').value || '').trim().toLowerCase();
  const list = xuiClients.filter(function(c){
    return !q || (c.name || '').toLowerCase().includes(q) || (c.inbound || '').toLowerCase().includes(q);
  });
  const shown = list.slice(0, 600);
  const missingTotal = xuiClients.filter(function(c){ return !c.exists; }).length;
  document.getElementById('xuiStatus').textContent = list.length + ' match(es) · ' + xuiSelected.size + ' selected · ' + missingTotal + ' not yet imported' + (list.length > shown.length ? ' · showing first ' + shown.length + ' — search to narrow' : '');
  if (!shown.length){
    body.innerHTML = '<tr><td colspan="7" class="empty">No matching 3x-UI clients.</td></tr>';
    return;
  }
  body.innerHTML = shown.map(function(c){
    const exp = expiryInfo(c.expires_at || 0);
    const checked = xuiSelected.has(c.name) ? ' checked' : '';
    const box = c.exists
      ? '<span class="tag ok">Exists</span>'
      : '<input type="checkbox" data-name="' + esc(c.name) + '" onchange="xuiToggle(this)"' + checked + '>';
    const status = c.exists
      ? '<span class="tag on">OVPN: ' + esc(c.cn) + '</span>'
      : (c.auto ? '<span class="tag legacy">AUTO</span> <span class="tag run">NEW</span>' : '<span class="tag run">NEW</span>');
    return '<tr>' +
      '<td>' + box + '</td>' +
      '<td><div class="cname">' + esc(c.name) + '</div><div class="cmeta">CN: ' + esc(c.cn) + '</div></td>' +
      '<td class="muted">' + esc(c.inbound || c.protocol) + '</td>' +
      '<td class="muted">' + esc(exp.text) + '</td>' +
      '<td class="mono">' + (Number(c.data_limit || 0) > 0 ? fmtBytes(c.data_limit) : 'Unlimited') + '</td>' +
      '<td class="mono">' + (Number(c.limit_ip || 0) > 0 ? esc(c.limit_ip) : '∞') + '</td>' +
      '<td>' + status + '</td>' +
      '</tr>';
  }).join('');
}
function xuiToggle(el){
  const name = el.getAttribute('data-name') || '';
  if (!name) return;
  if (el.checked) xuiSelected.add(name); else xuiSelected.delete(name);
  const missingTotal = xuiClients.filter(function(c){ return !c.exists; }).length;
  document.getElementById('xuiStatus').textContent = xuiClients.length + ' total · ' + xuiSelected.size + ' selected · ' + missingTotal + ' not yet imported';
}
async function importXui(){
  const btn = document.getElementById('xuiBtn');
  showFormError('xuiError', '');
  const names = Array.from(xuiSelected);
  if (!names.length){ showFormError('xuiError', 'Select at least one 3x-UI client'); return; }
  if (names.length > 25){ showFormError('xuiError', 'Select at most 25 clients per import'); return; }
  btn.disabled = true;
  document.getElementById('xuiStatus').textContent = 'Creating ' + names.length + ' OVPN client(s)… this can take a few seconds each.';
  try {
    const d = await api('/api/xui/import', {method: 'POST', body: {names: names}});
    const created = d.created || [], failed = d.failed || [];
    document.getElementById('xuiStatus').textContent = 'Created ' + created.length + ' · Failed ' + failed.length;
    if (failed.length) showFormError('xuiError', failed.map(function(f){ return f.name + ': ' + f.error; }).join(' · ').slice(0, 500));
    toast('3x-UI import: ' + created.length + ' created' + (failed.length ? ', ' + failed.length + ' failed' : ''), failed.length ? 'err' : 'ok');
    xuiSelected = new Set();
    await refreshAll(true);
    await openXui();
  } catch(e) {
    showFormError('xuiError', e.message || 'Import failed');
    document.getElementById('xuiStatus').textContent = '';
  }
  btn.disabled = false;
}
async function openBackup(){
  showFormError('backupError', '');
  document.getElementById('backupMsg').textContent = '';
  document.getElementById('restoreFile').value = '';
  openModal('backupModal');
  await loadBackupList();
}
async function loadBackupList(){
  const body = document.getElementById('backupBody');
  body.innerHTML = '<tr><td colspan="4" class="empty">Loading…</td></tr>';
  try {
    const d = await api('/api/backups');
    backups = d.backups || [];
    renderBackups();
  } catch(e) {
    backups = [];
    body.innerHTML = '<tr><td colspan="4" class="empty">Could not load backups.</td></tr>';
    showFormError('backupError', e.message || 'Backup list failed');
  }
}
function renderBackups(){
  const body = document.getElementById('backupBody');
  if (!backups.length){
    body.innerHTML = '<tr><td colspan="4" class="empty">No backups yet — click Backup Now.</td></tr>';
    return;
  }
  body.innerHTML = backups.map(function(b){
    const dl = '/api/backup/download?name=' + encodeURIComponent(b.name);
    return '<tr>' +
      '<td><div class="mono" style="font-size:10px;word-break:break-all">' + esc(b.name) + '</div></td>' +
      '<td class="muted">' + esc(b.time) + '</td>' +
      '<td class="mono">' + fmtBytes(b.size) + '</td>' +
      '<td><div class="actions">' +
        '<a class="btn btn-ghost btn-sm" href="' + dl + '" download>Download</a>' +
        '<button class="btn btn-red btn-sm" type="button" data-name="' + esc(b.name) + '" onclick="restoreBackup(this)">Restore</button>' +
      '</div></td>' +
      '</tr>';
  }).join('');
}
async function restartService(target, btn){
  if (!confirm('Restart ' + target + ' service? Active connections will reconnect.')) return;
  if (btn) btn.disabled = true;
  try {
    await api('/api/service/restart', {method: 'POST', body: {target: target}});
    toast('Service restarted: ' + target, 'ok');
    await refreshAll(true);
  } catch(e) {
    toast(e.message || 'Restart failed', 'err');
  }
  if (btn) btn.disabled = false;
}
async function backupNow(btn){
  if (btn) btn.disabled = true;
  showFormError('backupError', '');
  try {
    const d = await api('/api/backup', {method: 'POST', body: {}});
    toast('Backup created: ' + d.path, 'ok');
    if (!document.getElementById('backupModal').classList.contains('hidden')) await loadBackupList();
  } catch(e) {
    toast(e.message || 'Backup failed', 'err');
    if (!document.getElementById('backupModal').classList.contains('hidden')) showFormError('backupError', e.message || 'Backup failed');
  }
  if (btn) btn.disabled = false;
}
async function restoreBackup(btn){
  const name = btn.getAttribute('data-name') || '';
  if (!name) return;
  const xui = false;
  if (!confirm('Restore backup "' + name + '" ?\n\nOpenVPN + panel will restart briefly. Current state will be saved as a safety backup first.' + (xui ? '\n\n3x-UI DB snapshot will ALSO be restored (x-ui restarts).' : ''))) return;
  showFormError('backupError', '');
  btn.disabled = true;
  document.getElementById('backupMsg').textContent = 'Scheduling restore…';
  try {
    const d = await api('/api/backup/restore', {method: 'POST', body: {name: name, restore_xui: xui}});
    document.getElementById('backupMsg').textContent = (d.message || 'Restore scheduled.') + ' Safety backup: ' + (d.safety_backup || '');
    toast('Restore scheduled — panel will restart', 'ok');
    setTimeout(function(){ location.reload(); }, 15000);
  } catch(e) {
    btn.disabled = false;
    document.getElementById('backupMsg').textContent = '';
    showFormError('backupError', e.message || 'Restore failed');
  }
}
async function uploadRestore(input){
  const file = input.files && input.files[0];
  if (!file) return;
  const xui = false;
  if (!/\.(tar\.gz|tgz|gz)$/i.test(file.name)){ showFormError('backupError', 'Choose a .tar.gz or .tgz backup file'); input.value = ''; return; }
  if (file.size <= 0 || file.size > 50 * 1024 * 1024){ showFormError('backupError', 'Backup file must be 1 byte – 50 MB'); input.value = ''; return; }
  if (!confirm('Upload and restore "' + file.name + '" ?\n\nOpenVPN + panel will restart briefly. Current state will be saved as a safety backup first.' + (xui ? '\n\n3x-UI DB snapshot will ALSO be restored (x-ui restarts).' : ''))) { input.value = ''; return; }
  showFormError('backupError', '');
  document.getElementById('backupMsg').textContent = 'Uploading and scheduling restore…';
  try {
    const res = await fetch('/api/backup/restore-upload?xui=' + (xui ? '1' : '0'), {
      method: 'POST', credentials: 'same-origin', body: file,
      headers: {'Content-Type': 'application/octet-stream', 'X-CSRF-Token': csrf, 'X-Filename': encodeURIComponent(file.name)}
    });
    let d = null; try { d = await res.json(); } catch(e) {}
    if (res.status === 401){ showLogin(); return; }
    if (!res.ok || !d || d.ok === false) throw new Error((d && d.error) || ('Restore failed (' + res.status + ')'));
    document.getElementById('backupMsg').textContent = (d.message || 'Restore scheduled.') + ' Safety backup: ' + (d.safety_backup || '');
    toast('Restore scheduled — panel will restart', 'ok');
    setTimeout(function(){ location.reload(); }, 15000);
  } catch(e) {
    document.getElementById('backupMsg').textContent = '';
    showFormError('backupError', e.message || 'Upload restore failed');
    input.value = '';
  }
}
function openPassword(){
  document.getElementById('passwordError').classList.add('hidden');
  document.getElementById('passwordForm').reset();
  openModal('passwordModal');
}
function showFormError(id, msg){
  const el = document.getElementById(id);
  el.textContent = msg || '';
  el.classList.toggle('hidden', !msg);
}
document.getElementById('loginForm').addEventListener('submit', async function(ev){
  ev.preventDefault();
  const btn = document.getElementById('loginBtn');
  btn.disabled = true; showFormError('loginError', '');
  try {
    const d = await api('/api/login', {method: 'POST', body: {
      username: document.getElementById('loginUser').value.trim(),
      password: document.getElementById('loginPass').value
    }});
    csrf = d.csrf || '';
    showApp(d);
    await refreshAll();
    toast('Welcome back', 'ok');
  } catch(e) { showFormError('loginError', e.message || 'Login failed'); }
  btn.disabled = false;
});
document.getElementById('createForm').addEventListener('submit', async function(ev){
  ev.preventDefault();
  const btn = document.getElementById('createBtn');
  btn.disabled = true; showFormError('createError', '');
  try {
    const name = document.getElementById('newName').value.trim();
    const cn = document.getElementById('newCn').value.trim();
    const remark = document.getElementById('newRemark').value.trim();
    const groupName = (document.getElementById('newGroup').value || '').trim() || 'MKGNPC';
    const unlimited = document.getElementById('newUnlimited').checked;
    let limitBytes = 0;
    if (!unlimited){
      const raw = parseFloat(document.getElementById('newDataLimit').value);
      if (!(raw > 0)) throw new Error('Enter a data limit or select Unlimited');
      const mult = document.getElementById('newDataUnit').value === 'gb' ? 1073741824 : 1048576;
      limitBytes = Math.round(raw * mult);
    }
    const expireDays = parseInt(document.getElementById('newExpireDays').value || '0', 10);
    if (!(expireDays >= 0)) throw new Error('Expiry days must be 0 or more');
    const deviceLimit = parseInt(document.getElementById('newDeviceLimit').value || '0', 10);
    if (!(deviceLimit >= 0)) throw new Error('Device limit must be 0 or more');
    const ovpnUsername = document.getElementById('newUsername').value.trim();
    const ovpnPassword = document.getElementById('newPassword').value;
    const ovpnClear = editCn ? document.getElementById('clearCred').checked : false;
    if (!ovpnClear && ovpnPassword && ovpnPassword.length < 4) throw new Error('OpenVPN password must be at least 4 characters');
    if (ovpnUsername && !ovpnPassword && !(editCn && editHasPassword)) throw new Error('Enter an OpenVPN password or leave username blank');
    let d;
    if (editCn){
      const expText = String(document.getElementById('newExpireDays').value || '0').trim() || '0';
      d = await api('/api/clients/update', {method: 'POST', body: {
        cn: editCn, name: name, remark: remark, group_name: groupName, data_limit_bytes: limitBytes,
        device_limit: deviceLimit, expire_days: expireDays,
        expiry_unchanged: expText === editExpireInitial,
        reset_usage: document.getElementById('editResetUsage').checked,
        username: ovpnUsername, password: ovpnPassword, clear_credentials: ovpnClear
      }});
      closeModal('createModal');
      toast('Client updated: ' + d.client.cn, 'ok');
      await refreshAll(true);
    } else {
      d = await api('/api/clients/create', {method: 'POST', body: {
        name: name, cn: cn, remark: remark, group_name: groupName, data_limit_bytes: limitBytes,
        expire_days: expireDays, device_limit: deviceLimit,
        username: ovpnUsername, password: ovpnPassword
      }});
      closeModal('createModal');
      toast('Client created: ' + d.client.cn, 'ok');
      await refreshAll(true);
      if (d.client && d.client.cn) downloadClient(d.client.cn, 'openvpn');
    }
  } catch(e) { showFormError('createError', e.message || 'Save failed'); }
  btn.disabled = false;
});
document.getElementById('newUnlimited').addEventListener('change', syncUnlimited);
document.getElementById('v2InboundForm').addEventListener('submit', async function(ev){
  ev.preventDefault();
  const btn = document.getElementById('v2InSaveBtn');
  btn.disabled = true; showFormError('v2InboundError', '');
  try {
    const id = parseInt(document.getElementById('v2InboundId').value || '0', 10);
    const payload = {
      remark: document.getElementById('v2InRemark').value.trim(),
      port: parseInt(document.getElementById('v2InPort').value || '0', 10),
      protocol: document.getElementById('v2InProtocol').value,
      listen: document.getElementById('v2InListen').value.trim() || '0.0.0.0',
      enabled: document.getElementById('v2InEnabled').checked,
      network: document.getElementById('v2InNetwork').value,
      security: document.getElementById('v2InSecurity').value,
      service_name: document.getElementById('v2InServiceName').value.trim() || 'mekong',
      path: document.getElementById('v2InPath').value.trim() || '/ws',
      host: document.getElementById('v2InHost').value.trim(),
      sni: document.getElementById('v2InSni').value.trim(),
      alpn: document.getElementById('v2InAlpn').value.trim(),
      cert: document.getElementById('v2InCert').value.trim(),
      key: document.getElementById('v2InKey').value.trim(),
      ss_method: document.getElementById('v2InSsMethod').value
    };
    if (!payload.remark) throw new Error('Enter a remark');
    if (!(payload.port >= 1 && payload.port <= 65535)) throw new Error('Port must be 1-65535');
    if (payload.protocol !== 'shadowsocks' && payload.security === 'tls'){
      if (!payload.sni) throw new Error('SNI / TLS domain is required');
      if (!payload.cert || !payload.key) throw new Error('Certificate and private key paths are required');
    }
    let d;
    if (id){
      payload.id = id;
      d = await api('/api/v2ray/inbounds/update', {method: 'POST', body: payload});
      toast('Inbound updated: ' + d.inbound.remark, 'ok');
    } else {
      d = await api('/api/v2ray/inbounds/create', {method: 'POST', body: payload});
      toast('Inbound created: ' + d.inbound.remark, 'ok');
    }
    closeModal('v2InboundModal');
    v2Open[String(d.inbound.id)] = true;
    await loadV2ray();
  } catch(e) { showFormError('v2InboundError', e.message || 'Save failed'); }
  btn.disabled = false;
});
document.getElementById('v2ClientForm').addEventListener('submit', async function(ev){
  ev.preventDefault();
  const btn = document.getElementById('v2ClientBtn');
  btn.disabled = true; showFormError('v2ClientError', '');
  try {
    const inboundId = parseInt(document.getElementById('v2ClInbound').value || '0', 10);
    const inb = v2Inbounds.find(function(i){ return Number(i.id) === Number(inboundId); });
    if (!inb) throw new Error('Choose an inbound');
    const proto = String(inb.protocol || 'vless');
    const email = document.getElementById('v2ClEmail').value.trim();
    const cred = document.getElementById('v2ClCred').value.trim();
    const remark = document.getElementById('v2ClRemark').value.trim();
    const expireDays = parseInt(document.getElementById('v2ClExpireDays').value || '0', 10);
    const limitIp = parseInt(document.getElementById('v2ClLimitIp').value || '0', 10);
    const totalGb = parseFloat(document.getElementById('v2ClTotalGb').value || '0');
    const upMbps = parseFloat(document.getElementById('v2ClUpMbps').value || '0');
    const downMbps = parseFloat(document.getElementById('v2ClDownMbps').value || '0');
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$/.test(email)) throw new Error('Email must be 1-48 chars: letters, numbers, . _ -');
    if (!(expireDays >= 0)) throw new Error('Expiry days must be 0 or more');
    if (!(limitIp >= 0)) throw new Error('Limit IP must be 0 or more');
    if (!(totalGb >= 0)) throw new Error('Total GB must be 0 or more');
    if (!(upMbps >= 0)) throw new Error('Upload limit must be 0 or more Mbps');
    if (!(downMbps >= 0)) throw new Error('Download limit must be 0 or more Mbps');
    const payload = {
      inbound_id: inboundId,
      email: email,
      remark: remark,
      expire_days: expireDays,
      enabled: document.getElementById('v2ClEnabled').checked,
      limit_ip: limitIp,
      data_limit_bytes: Math.round(totalGb * 1073741824),
      limit_up_mbps: upMbps,
      limit_down_mbps: downMbps
    };
    if (proto === 'vless' || proto === 'vmess'){
      payload.uuid = cred;
      if (proto === 'vless' && inb.network === 'tcp' && inb.security === 'tls') payload.flow = document.getElementById('v2ClFlow').value;
    } else {
      payload.password = cred;
    }
    if (v2EditClientId){
      payload.id = v2EditClientId;
      const edited = await api('/api/v2ray/clients/update', {method: 'POST', body: payload});
      closeModal('v2ClientModal');
      v2Open[String(inboundId)] = true;
      toast('Client updated: ' + edited.client.email, 'ok');
      await loadV2ray();
    } else {
      const d = await api('/api/v2ray/clients/create', {method: 'POST', body: payload});
      closeModal('v2ClientModal');
      v2Open[String(inboundId)] = true;
      toast('Client created: ' + d.client.email, 'ok');
      await loadV2ray();
      if (d.client && d.client.link && navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(d.client.link).catch(function(){});
    }
  } catch(e) { showFormError('v2ClientError', e.message || 'Create failed'); }
  btn.disabled = false;
});
document.getElementById('passwordForm').addEventListener('submit', async function(ev){
  ev.preventDefault();
  showFormError('passwordError', '');
  try {
    await api('/api/password', {method: 'POST', body: {
      current_password: document.getElementById('curPass').value,
      new_password: document.getElementById('newPass').value
    }});
    closeModal('passwordModal');
    toast('Password updated', 'ok');
  } catch(e) { showFormError('passwordError', e.message || 'Update failed'); }
});
async function doLogout(){
  try { await api('/api/logout', {method: 'POST', body: {}}); } catch(e) {}
  showLogin();
  toast('Signed out', 'ok');
}
boot();
</script>
</body>
</html>
"""


# =====================================================================
# MKGNPC compatibility API (client provisioning / quota / sub)
# Implements the panel API used by the main website, backed directly by
# MKGNPC's native v2_inbounds / v2_clients tables (no 3x-UI required).
# =====================================================================

def _compat_clean_email(value):
    e = str(value or "").replace("\x00", "").strip()
    e = re.sub(r"[\r\n\t]", "", e)
    return e[:120] or ("user-" + secrets.token_hex(4))


def _compat_uuid_ok(value):
    return bool(re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", str(value or "")))


def _compat_ms_to_sec(value):
    try:
        n = int(float(value or 0))
    except Exception:
        n = 0
    if n <= 0:
        return 0
    if n > 10 ** 11:
        n = n // 1000
    if n < 946684800:
        return 0
    return n


def _compat_event_enabled(value, default=True):
    if value is None:
        return 1 if default else 0
    if isinstance(value, str):
        return 1 if value.strip().lower() in ("1", "true", "yes", "on") else 0
    return 1 if bool(value) else 0


def _compat_client_obj(crow, inbound):
    proto = str(inbound.get("protocol") or "vless").lower()
    exp = int(crow.get("expires_at") or 0)
    obj = {
        "email": str(crow.get("email") or ""),
        "enable": bool(int(crow.get("enabled") or 0)),
        "expiryTime": exp * 1000 if exp > 0 else 0,
        "totalGB": int(crow.get("data_limit_bytes") or 0),
        "limitIp": int(crow.get("limit_ip") or 0),
        "flow": str(crow.get("flow") or ""),
        "tgId": "",
        "subId": "",
        "comment": str(crow.get("remark") or ""),
        "reset": 0,
        "activeIps": v2_active_ip_count(str(crow.get("email") or "")),
    }
    if proto in ("vless", "vmess"):
        obj["id"] = str(crow.get("uuid") or "")
        if proto == "vmess":
            obj["security"] = "auto"
    else:
        obj["password"] = str(crow.get("password") or "")
        if proto == "shadowsocks":
            obj["method"] = str(inbound.get("ss_method") or "aes-256-gcm")
    return obj


def _compat_inbound_obj(conn, inb):
    in_id = int(inb["id"])
    rows = [dict(r) for r in conn.execute("SELECT * FROM v2_clients WHERE inbound_id=? ORDER BY id", (in_id,)).fetchall()]
    clients = []
    stats = []
    for c in rows:
        clients.append(_compat_client_obj(c, inb))
        exp = int(c.get("expires_at") or 0)
        stats.append({
            "id": int(c["id"]),
            "inboundId": in_id,
            "enable": bool(int(c.get("enabled") or 0)),
            "email": str(c.get("email") or ""),
            "up": int(c.get("up") or 0),
            "down": int(c.get("down") or 0),
            "expiryTime": exp * 1000 if exp > 0 else 0,
            "total": int(c.get("data_limit_bytes") or 0),
            "reset": 0,
        })
    proto = str(inb.get("protocol") or "vless").lower()
    net = str(inb.get("network") or "tcp").lower()
    sec = str(inb.get("security") or "none").lower()
    stream = {"network": net, "security": sec}
    if net == "ws":
        ws = {"path": str(inb.get("path") or "/ws")}
        if inb.get("host"):
            ws["headers"] = {"Host": str(inb["host"])}
        stream["wsSettings"] = ws
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": str(inb.get("service_name") or "mekong"), "authority": "", "multiMode": False}
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": str(inb.get("path") or "/ws"), "host": str(inb.get("host") or "")}
    elif net == "tcp":
        stream["tcpSettings"] = {"header": {"type": "none"}}
    if sec == "tls":
        tls = {
            "serverName": str(inb.get("sni") or ""),
            "certificates": [{"certificateFile": str(inb.get("cert") or ""), "keyFile": str(inb.get("key") or "")}],
        }
        alpn = [a.strip() for a in str(inb.get("alpn") or "").split(",") if a.strip()]
        if alpn:
            tls["alpn"] = alpn
        stream["tlsSettings"] = tls
    settings = {"clients": clients, "decryption": "none"}
    if proto == "shadowsocks":
        settings["method"] = str(inb.get("ss_method") or "aes-256-gcm")
    return {
        "id": in_id,
        "up": int(inb.get("up") or 0),
        "down": int(inb.get("down") or 0),
        "total": 0,
        "remark": str(inb.get("remark") or ""),
        "listen": str(inb.get("listen") or ""),
        "port": int(inb.get("port") or 0),
        "protocol": proto,
        "tag": "inbound-" + str(in_id),
        "enable": bool(int(inb.get("enabled") or 0)),
        "expiryTime": 0,
        "settings": json.dumps(settings, ensure_ascii=False),
        "streamSettings": json.dumps(stream, ensure_ascii=False),
        "sniffing": json.dumps({"enabled": True, "destOverride": ["http", "tls", "quic"], "metadataOnly": False, "routeOnly": False}),
        "clientStats": stats,
    }


def compat_inbounds_list():
    with db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM v2_inbounds ORDER BY id").fetchall()]
        return [_compat_inbound_obj(conn, r) for r in rows]


def _compat_find_client(conn, ident, inbound_id=None):
    ident_l = unquote(str(ident or "")).strip().lower()
    ident_clean = re.sub(r"[\u200b-\u200d\ufeff]", "", ident_l)
    if inbound_id:
        rows = [dict(r) for r in conn.execute("SELECT * FROM v2_clients WHERE inbound_id=? ORDER BY id", (int(inbound_id),)).fetchall()]
    else:
        rows = [dict(r) for r in conn.execute("SELECT * FROM v2_clients ORDER BY id").fetchall()]
    for r in rows:
        if str(r.get("uuid") or "").lower() == ident_l:
            return r
    for r in rows:
        em = str(r.get("email") or "").lower()
        if em == ident_l or re.sub(r"[\u200b-\u200d\ufeff]", "", em) == ident_clean:
            return r
    if inbound_id:
        return _compat_find_client(conn, ident, None)
    return None


def _compat_rollback_client_restore(conn, old):
    conn.execute(
        "INSERT OR REPLACE INTO v2_clients(id,inbound_id,email,uuid,password,flow,remark,enabled,expires_at,created_at,data_limit_bytes,limit_ip,ip_limit_until,limit_up_mbps,limit_down_mbps,up,down,stop_reason,xui_email) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            old.get("id"), old.get("inbound_id"), old.get("email"), old.get("uuid"), old.get("password"),
            old.get("flow"), old.get("remark"), old.get("enabled"), old.get("expires_at"), old.get("created_at"),
            old.get("data_limit_bytes", 0), old.get("limit_ip", 0), old.get("ip_limit_until", 0),
            old.get("limit_up_mbps", 0), old.get("limit_down_mbps", 0), old.get("up", 0), old.get("down", 0),
            old.get("stop_reason", ""), old.get("xui_email", ""),
        ),
    )


def compat_add_client(inbound_id, data):
    inbound_id = int(inbound_id or 0)
    if inbound_id <= 0:
        raise PanelError("Inbound is required")
    with WRITE_LOCK:
        with db() as conn:
            inb = conn.execute("SELECT * FROM v2_inbounds WHERE id=?", (inbound_id,)).fetchone()
            if not inb:
                raise PanelError("Inbound not found")
            inb_d = dict(inb)
            proto = str(inb_d.get("protocol") or "vless").lower()
            email = _compat_clean_email(data.get("email"))
            if conn.execute("SELECT id FROM v2_clients WHERE lower(email)=lower(?) LIMIT 1", (email,)).fetchone():
                raise PanelError("Client email already in use (email already in use)")
            client_uuid = ""
            password = ""
            if proto in ("vless", "vmess"):
                client_uuid = str(data.get("id") or data.get("uuid") or "").strip()
                if not _compat_uuid_ok(client_uuid):
                    raise PanelError("Client UUID format is invalid")
                if conn.execute("SELECT id FROM v2_clients WHERE inbound_id=? AND lower(uuid)=lower(?) LIMIT 1", (inbound_id, client_uuid)).fetchone():
                    raise PanelError("Client UUID already exists in this inbound")
            else:
                password = str(data.get("password") or "").strip() or secrets.token_urlsafe(12)
            flow = str(data.get("flow") or "").strip()
            if proto != "vless":
                flow = ""
            elif flow not in V2_VLESS_FLOWS or not (str(inb_d.get("network") or "") == "tcp" and str(inb_d.get("security") or "") == "tls"):
                flow = ""
            enabled = _compat_event_enabled(data.get("enable", data.get("enabled", True)), True)
            expires_at = _compat_ms_to_sec(data.get("expiryTime"))
            try:
                total = max(0, int(float(data.get("totalGB") or 0)))
            except Exception:
                total = 0
            try:
                limit_ip = max(0, int(data.get("limitIp", data.get("ipLimit", 0)) or 0))
            except Exception:
                limit_ip = 0
            remark = clean_text(data.get("comment") or data.get("remark") or "", 80)
            cur = conn.execute(
                "INSERT INTO v2_clients(inbound_id,email,uuid,password,flow,remark,enabled,expires_at,created_at,data_limit_bytes,limit_ip,stop_reason) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (inbound_id, email, client_uuid, password, flow, remark, enabled, expires_at, int(time.time()), total, limit_ip, ""),
            )
            client_id = int(cur.lastrowid)
        v2ray_schedule_apply()
    row = _compat_row_by_id(client_id)
    return {"ok": True, "client": _compat_client_obj(row, inb_d)}


def _compat_row_by_id(client_id):
    with db() as conn:
        r = conn.execute("SELECT * FROM v2_clients WHERE id=?", (int(client_id),)).fetchone()
        if not r:
            raise PanelError("Client not found")
        return dict(r)


def compat_update_client(ident, data, inbound_id=None):
    with WRITE_LOCK:
        with db() as conn:
            row = _compat_find_client(conn, ident, inbound_id)
            if not row:
                raise PanelError("Client not found")
            old = dict(row)
            inb = conn.execute("SELECT * FROM v2_inbounds WHERE id=?", (int(old["inbound_id"]),)).fetchone()
            if not inb:
                raise PanelError("Inbound not found")
            inb_d = dict(inb)
            proto = str(inb_d.get("protocol") or "vless").lower()
            email = old.get("email") or ""
            if "email" in data and str(data.get("email") or "").strip() != "":
                email = _compat_clean_email(data.get("email"))
                if email.lower() != str(old.get("email") or "").lower():
                    if conn.execute("SELECT id FROM v2_clients WHERE id<>? AND lower(email)=lower(?) LIMIT 1", (int(old["id"]), email)).fetchone():
                        raise PanelError("Client email already in use (email already in use)")
            expires_at = int(old.get("expires_at") or 0)
            if "expiryTime" in data:
                expires_at = _compat_ms_to_sec(data.get("expiryTime"))
            total = int(old.get("data_limit_bytes") or 0)
            if "totalGB" in data:
                try:
                    total = max(0, int(float(data.get("totalGB") or 0)))
                except Exception:
                    total = 0
            limit_ip = int(old.get("limit_ip") or 0)
            if "limitIp" in data or "ipLimit" in data:
                try:
                    limit_ip = max(0, int(data.get("limitIp", data.get("ipLimit", 0)) or 0))
                except Exception:
                    limit_ip = 0
            enabled = int(old.get("enabled") or 0)
            if "enable" in data or "enabled" in data:
                enabled = _compat_event_enabled(data.get("enable", data.get("enabled")), True)
            flow = str(old.get("flow") or "")
            if proto == "vless" and "flow" in data:
                flow = str(data.get("flow") or "").strip()
                if flow not in V2_VLESS_FLOWS or not (str(inb_d.get("network") or "") == "tcp" and str(inb_d.get("security") or "") == "tls"):
                    flow = ""
            remark = str(old.get("remark") or "")
            if "comment" in data or "remark" in data:
                remark = clean_text(data.get("comment", data.get("remark", "")), 80)
            password = str(old.get("password") or "")
            if proto not in ("vless", "vmess") and "password" in data:
                candidate = str(data.get("password") or "").strip()
                if candidate:
                    password = candidate
            conn.execute(
                "UPDATE v2_clients SET email=?, flow=?, remark=?, enabled=?, expires_at=?, data_limit_bytes=?, limit_ip=?, password=?, stop_reason=?, ip_limit_until=? WHERE id=?",
                (email, flow, remark, enabled, expires_at, total, limit_ip, password,
                 "" if enabled else str(old.get("stop_reason") or ""), 0 if enabled else int(old.get("ip_limit_until") or 0), int(old["id"])),
            )
            updated = dict(conn.execute("SELECT * FROM v2_clients WHERE id=?", (int(old["id"]),)).fetchone())
        v2ray_schedule_apply()
        if str(email).lower() != str(old.get("email") or "").lower():
            V2_ACTIVE_IPS.pop(str(old.get("email") or "").lower(), None)
            V2_ACTIVE_IPS.pop(str(email).lower(), None)
    return {"ok": True, "client": _compat_client_obj(updated, inb_d)}


def compat_delete_client(ident, inbound_id=None):
    with WRITE_LOCK:
        with db() as conn:
            row = _compat_find_client(conn, ident, inbound_id)
            if not row:
                raise PanelError("Client not found")
            old = dict(row)
            conn.execute("DELETE FROM v2_clients WHERE id=?", (int(old["id"]),))
        v2ray_schedule_apply()
    V2_ACTIVE_IPS.pop(str(old.get("email") or "").lower(), None)
    return {"ok": True, "id": int(old["id"])}


def compat_reset_client_traffic(ident, inbound_id=None):
    with WRITE_LOCK:
        with db() as conn:
            row = _compat_find_client(conn, ident, inbound_id)
            if not row:
                raise PanelError("Client not found")
            conn.execute("UPDATE v2_clients SET up=0, down=0, stop_reason='', ip_limit_until=0 WHERE id=?", (int(row["id"]),))
    V2_ACTIVE_IPS.pop(str(row.get("email") or "").lower(), None)
    return {"ok": True, "id": int(row["id"])}


def _compat_json_obj(v, default=None):
    if isinstance(v, dict):
        return v
    if isinstance(v, str) and v.strip():
        try:
            d = json.loads(v)
            return d if isinstance(d, dict) else (default if default is not None else {})
        except Exception:
            return default if default is not None else {}
    return default if default is not None else {}


def _compat_inbound_fields(data, existing=None):
    base = dict(existing) if existing else {}
    settings = _compat_json_obj(data.get("settings"), {})
    stream = _compat_json_obj(data.get("streamSettings"), {})
    protocol = str(data.get("protocol", base.get("protocol") or "vless")).strip().lower()
    network = str(stream.get("network", base.get("network") or "tcp")).strip().lower()
    if network == "raw":
        network = "tcp"
    if network not in V2_NETWORKS:
        raise PanelError("Unsupported transport for MKGNPC: " + network)
    security = str(stream.get("security", base.get("security") or "none")).strip().lower() or "none"
    if security not in ("none", "tls"):
        raise PanelError("Unsupported security for MKGNPC: " + security)
    remark = clean_text(data.get("remark", base.get("remark") or ""), 60) or (protocol.upper() + " inbound")
    try:
        port = int(data.get("port", base.get("port") or 0) or 0)
    except Exception:
        port = 0
    listen = v2_clean_listen(data.get("listen", base.get("listen") or "0.0.0.0"))
    service_name = str(base.get("service_name") or "mekong")
    path = str(base.get("path") or "/ws")
    host = str(base.get("host") or "")
    sni = str(base.get("sni") or "")
    alpn = str(base.get("alpn") or "")
    cert = str(base.get("cert") or "")
    key = str(base.get("key") or "")
    if network == "grpc":
        gr = stream.get("grpcSettings") if isinstance(stream.get("grpcSettings"), dict) else {}
        service_name = str(gr.get("serviceName") or service_name or "mekong")
    elif network == "ws":
        ws = stream.get("wsSettings") if isinstance(stream.get("wsSettings"), dict) else {}
        path = str(ws.get("path") or path or "/ws")
        if not path.startswith("/"):
            path = "/" + path
        hdr = ws.get("headers") if isinstance(ws.get("headers"), dict) else {}
        host = str(ws.get("host") or hdr.get("Host") or hdr.get("host") or host or "")
    elif network == "httpupgrade":
        hu = stream.get("httpupgradeSettings") if isinstance(stream.get("httpupgradeSettings"), dict) else {}
        path = str(hu.get("path") or path or "/ws")
        if not path.startswith("/"):
            path = "/" + path
        host = str(hu.get("host") or host or "")
    if security == "tls":
        tls = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
        sni = str(tls.get("serverName") or sni or "")
        alpn_v = tls.get("alpn")
        if isinstance(alpn_v, list):
            alpn = ",".join(str(a).strip() for a in alpn_v if str(a).strip())
        elif isinstance(alpn_v, str) and alpn_v.strip():
            alpn = alpn_v.strip()
        certs = tls.get("certificates") if isinstance(tls.get("certificates"), list) else []
        c0 = certs[0] if certs and isinstance(certs[0], dict) else {}
        cf = str(c0.get("certificateFile") or "").strip()
        kf = str(c0.get("keyFile") or "").strip()
        if cf and kf:
            cert, key = cf, kf
        if not cert or not key:
            # Keep existing paths when only updating metadata.
            cert = str(base.get("cert") or cert)
            key = str(base.get("key") or key)
    else:
        cert = key = sni = alpn = ""
    enabled = _compat_event_enabled(data.get("enable", data.get("enabled", base.get("enabled", 1))), True)
    return {
        "remark": remark, "protocol": protocol, "port": port, "listen": listen,
        "network": network, "security": security, "service_name": clean_text(service_name, 60) or "mekong",
        "path": clean_text(path, 120) or "/ws", "host": clean_text(host, 120),
        "sni": clean_text(sni, 120), "alpn": clean_text(alpn, 100),
        "cert": cert, "key": key, "ss_method": str(base.get("ss_method") or "aes-256-gcm"),
        "enabled": enabled,
    }


def compat_add_inbound(data):
    mapped = _compat_inbound_fields(data)
    res = v2_create_inbound(mapped)
    inb = res.get("inbound") or {}
    return {"success": True, "msg": "Inbound added", "obj": {"id": int(inb.get("id") or 0)}}


def compat_update_inbound(inbound_id, data):
    inbound_id = int(inbound_id or 0)
    with db() as conn:
        row = conn.execute("SELECT * FROM v2_inbounds WHERE id=?", (inbound_id,)).fetchone()
        if not row:
            raise PanelError("Inbound not found")
        existing = dict(row)
    mapped = _compat_inbound_fields(data, existing)
    mapped["id"] = inbound_id
    v2_update_inbound(mapped)
    return {"success": True, "msg": "Inbound updated", "obj": {"id": inbound_id}}


def compat_delete_inbound(inbound_id):
    v2_delete_inbound({"id": int(inbound_id or 0)})
    return {"success": True, "msg": "Inbound deleted"}


def compat_client_ips(email):
    key = unquote(str(email or "")).strip().lower()
    ips = V2_ACTIVE_IPS.get(key) or {}
    now_t = time.time()
    return [ip for ip, ts in list(ips.items()) if now_t - float(ts) <= V2_IP_WINDOW]


def compat_read_body(handler):
    try:
        length = int(handler.headers.get("Content-Length", "0") or "0")
    except ValueError:
        length = 0
    if length <= 0:
        return {}
    if length > 2 * 1024 * 1024:
        raise PanelError("Request too large")
    raw = handler.rfile.read(length)
    txt = raw.decode("utf-8", "ignore").strip()
    if not txt:
        return {}
    try:
        data = json.loads(txt)
        return data if isinstance(data, dict) else {"_raw": data}
    except Exception:
        try:
            q = parse_qs(txt)
            return {k: (v[0] if len(v) == 1 else v) for k, v in q.items()}
        except Exception:
            return {}


def compat_handle_login(handler):
    ip = handler.client_address[0]
    if not login_allowed(ip):
        handler.send_json(200, {"success": False, "msg": "Too many login attempts. Wait a few minutes."})
        return
    data = compat_read_body(handler)
    username = clean_text(data.get("username"), 80)
    password = str(data.get("password") or "")
    cfg = config()
    ok = hmac.compare_digest(username, str(cfg.get("username", "admin"))) and verify_password(password, str(cfg.get("password_hash", "")))
    if not ok:
        record_login_fail(ip)
        handler.send_json(200, {"success": False, "msg": "Wrong username or password"})
        return
    clear_login_fails(ip)
    token, _csrf = new_session(username)
    cookie = "fdp_session=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d" % (token, SESSION_TTL)
    handler.send_json(200, {"success": True, "ok": True, "msg": "Login Successfully", "obj": username}, {"Set-Cookie": cookie})


def compat_handle_get(handler, path):
    try:
        if path == "/panel/api/inbounds/list":
            handler.send_json(200, {"success": True, "obj": compat_inbounds_list()})
            return
        m = re.match(r"^/panel/api/inbounds/clientIps/(.+)$", path)
        if m:
            handler.send_json(200, {"success": True, "obj": compat_client_ips(unquote(m.group(1)))})
            return
        handler.send_json(404, {"success": False, "msg": "Not found"})
    except PanelError as exc:
        handler.send_json(200, {"success": False, "msg": str(exc)})
    except Exception:
        log("Compat GET error: " + traceback.format_exc())
        handler.send_json(200, {"success": False, "msg": "Internal error"})


def compat_handle_post(handler, path):
    try:
        data = compat_read_body(handler)
        if path == "/panel/api/clients/add":
            client = data.get("client") if isinstance(data.get("client"), dict) else data
            ids = data.get("inboundIds") if isinstance(data.get("inboundIds"), list) else []
            if not ids and data.get("inboundId") is not None:
                ids = [data.get("inboundId")]
            if not ids:
                raise PanelError("Inbound is required")
            last = None
            for raw_id in ids:
                last = compat_add_client(int(raw_id), client)
            handler.send_json(200, {"success": True, "msg": "Client added", "obj": (last or {}).get("client")})
            return
        if path == "/panel/api/inbounds/addClient":
            in_id = int(data.get("id") or 0)
            st = _compat_json_obj(data.get("settings"), {})
            clients = st.get("clients") if isinstance(st.get("clients"), list) else []
            if not clients:
                raise PanelError("Client is required")
            last = None
            for cl in clients:
                if isinstance(cl, dict):
                    last = compat_add_client(in_id, cl)
            handler.send_json(200, {"success": True, "msg": "Client added", "obj": (last or {}).get("client")})
            return
        if path == "/panel/api/inbounds/updateClient" or path.startswith("/panel/api/inbounds/updateClient/"):
            cred = unquote(path.split("/panel/api/inbounds/updateClient/", 1)[1]) if "/updateClient/" in path else str(data.get("id") or "")
            in_id = int(data.get("id") or 0) if data.get("settings") is not None else None
            st = _compat_json_obj(data.get("settings"), {}) if data.get("settings") is not None else data
            clients = st.get("clients") if isinstance(st.get("clients"), list) else ([st] if st else [])
            last = None
            for cl in clients:
                if isinstance(cl, dict):
                    last = compat_update_client(cred, cl, in_id)
            if last is None:
                raise PanelError("Client is required")
            handler.send_json(200, {"success": True, "msg": "Client updated", "obj": last.get("client")})
            return
        if path.startswith("/panel/api/clients/update/"):
            ident = unquote(path.split("/panel/api/clients/update/", 1)[1])
            cl = data.get("client") if isinstance(data.get("client"), dict) else data
            res = compat_update_client(ident, cl, None)
            handler.send_json(200, {"success": True, "msg": "Client updated", "obj": res.get("client")})
            return
        m = re.match(r"^/panel/api/inbounds/(\d+)/resetClientTraffic/(.+)$", path)
        if m:
            compat_reset_client_traffic(unquote(m.group(2)), int(m.group(1)))
            handler.send_json(200, {"success": True, "msg": "Traffic reset"})
            return
        m = re.match(r"^/panel/api/inbounds/(\d+)/delClient/(.+)$", path)
        if m:
            compat_delete_client(unquote(m.group(2)), int(m.group(1)))
            handler.send_json(200, {"success": True, "msg": "Client deleted"})
            return
        if path == "/panel/api/inbounds/add":
            res = compat_add_inbound(data)
            handler.send_json(200, res)
            return
        if path.startswith("/panel/api/inbounds/update/"):
            iid = int(path.split("/panel/api/inbounds/update/", 1)[1].split("/")[0])
            res = compat_update_inbound(iid, data)
            handler.send_json(200, res)
            return
        if path.startswith("/panel/api/inbounds/del/"):
            iid = int(path.split("/panel/api/inbounds/del/", 1)[1].split("/")[0])
            res = compat_delete_inbound(iid)
            handler.send_json(200, res)
            return
        handler.send_json(404, {"success": False, "msg": "Not found"})
    except PanelError as exc:
        handler.send_json(200, {"success": False, "msg": str(exc)})
    except Exception:
        log("Compat POST error: " + traceback.format_exc())
        handler.send_json(200, {"success": False, "msg": "Internal error"})


class PanelHandler(BaseHTTPRequestHandler):
    server_version = "MKGNPC-Panel/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def send_raw(self, status, content_type, body, extra_headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def send_json(self, status, obj, extra_headers=None):
        self.send_raw(
            status,
            "application/json; charset=utf-8",
            json.dumps(obj, ensure_ascii=False).encode("utf-8"),
            extra_headers,
        )

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        if length < 0 or length > 65536:
            raise PanelError("Request too large")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            raise PanelError("Invalid JSON body")
        if not isinstance(data, dict):
            raise PanelError("JSON body must be an object")
        return data

    def require_session(self):
        found = get_session(self)
        if not found:
            self.send_json(401, {"ok": False, "error": "Please sign in"})
            return None, None
        return found

    def require_csrf(self, session):
        header = self.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(header, session.get("csrf", "")):
            self.send_json(403, {"ok": False, "error": "Invalid CSRF token"})
            return False
        return True

    def do_GET(self):
        try:
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/csrf-token":
                self.send_json(200, {"success": True, "obj": "mkgnpc"})
                return
            if path.startswith("/panel/api/"):
                if not get_session(self):
                    self.send_json(401, {"success": False, "msg": "not logged in"})
                    return
                compat_handle_get(self, path)
                return
            if path == "/" or path == "/index.html":
                self.send_raw(200, "text/html; charset=utf-8", HTML)
                return
            if path == "/api/overview":
                token, session = self.require_session()
                if not session:
                    return
                self.send_json(200, overview_data(session))
                return
            if path == "/api/clients":
                token, session = self.require_session()
                if not session:
                    return
                self.send_json(200, {"ok": True, "clients": list_clients()})
                return
            if path == "/api/online":
                token, session = self.require_session()
                if not session:
                    return
                sessions = online_sessions()
                self.send_json(
                    200,
                    {
                        "ok": True,
                        "sessions": sessions,
                        "online_users": len({s["cn"] for s in sessions}),
                        "online_devices": len(sessions),
                    },
                )
                return
            if path == "/api/v2ray/inbounds":
                token, session = self.require_session()
                if not session:
                    return
                self.send_json(200, v2ray_overview())
                return
            if path == "/api/vless":
                token, session = self.require_session()
                if not session:
                    return
                clients, cfg = vless_list_clients()
                self.send_json(
                    200,
                    {
                        "ok": True,
                        "clients": clients,
                        "service_active": service_active(VLESS_SERVICE),
                        "settings": {
                            "port": int(cfg.get("port") or VLESS_DEFAULT_PORT),
                            "service_name": cfg.get("service_name") or VLESS_DEFAULT_SERVICE,
                            "sni": cfg.get("sni") or "",
                            "self_signed": bool(cfg.get("self_signed")),
                            "address": str(config().get("public_ip") or ""),
                        },
                    },
                )
                return
            if path == "/api/backups":
                token, session = self.require_session()
                if not session:
                    return
                self.send_json(200, {"ok": True, "backups": list_backups()})
                return
            if path == "/api/backup/download":
                token, session = self.require_session()
                if not session:
                    return
                query = parse_qs(parsed.query)
                name = (query.get("name") or [""])[0]
                backup_file = backup_path(name)
                with open(backup_file, "rb") as fh:
                    data = fh.read()
                self.send_raw(
                    200,
                    "application/gzip",
                    data,
                    {
                        "Content-Disposition": 'attachment; filename="' + os.path.basename(backup_file) + '"'
                    },
                )
                return
            if path == "/api/clients/download":
                token, session = self.require_session()
                if not session:
                    return
                query = parse_qs(parsed.query)
                cn = (query.get("cn") or [""])[0]
                mode = (query.get("mode") or ["fastdns"])[0]
                if not CN_RE.match(cn):
                    raise PanelError("Invalid client CN")
                direct = str(mode).lower() in ("openvpn", "ovpn", "app")
                profile = build_ovpn(cn, "openvpn" if direct else "fastdns")
                filename = ("openvpn-" if direct else "mkgnpc-") + cn + ".ovpn"
                self.send_raw(
                    200,
                    "application/x-openvpn-profile; charset=utf-8",
                    profile,
                    {
                        "Content-Disposition": 'attachment; filename="' + filename + '"'
                    },
                )
                return
            self.send_json(404, {"ok": False, "error": "Not found"})
        except PanelError as exc:
            self.send_json(400, {"ok": False, "error": str(exc)})
        except Exception:
            log("GET error: " + traceback.format_exc())
            self.send_json(500, {"ok": False, "error": "Internal server error"})

    def do_POST(self):
        try:
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/api/login":
                ip = self.client_address[0]
                if not login_allowed(ip):
                    self.send_json(429, {"ok": False, "error": "Too many login attempts. Wait a few minutes."})
                    return
                data = self.read_json()
                username = clean_text(data.get("username"), 80)
                password = str(data.get("password") or "")
                cfg = config()
                ok = hmac.compare_digest(username, str(cfg.get("username", "admin"))) and verify_password(
                    password, str(cfg.get("password_hash", ""))
                )
                if not ok:
                    record_login_fail(ip)
                    self.send_json(401, {"ok": False, "error": "Wrong username or password"})
                    return
                clear_login_fails(ip)
                token, csrf = new_session(username)
                cookie = f"fdp_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL}"
                self.send_json(200, {"ok": True, "csrf": csrf, "user": username}, {"Set-Cookie": cookie})
                return

            if path == "/login":
                compat_handle_login(self)
                return
            if path.startswith("/panel/api/"):
                if not get_session(self):
                    self.send_json(401, {"success": False, "msg": "not logged in"})
                    return
                compat_handle_post(self, path)
                return

            token, session = self.require_session()
            if not session:
                return
            if not self.require_csrf(session):
                return
            if path == "/api/logout":
                with SESSIONS_LOCK:
                    SESSIONS.pop(token, None)
                self.send_json(200, {"ok": True}, {"Set-Cookie": "fdp_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"})
                return
            if path == "/api/backup/restore":
                data = self.read_json()
                name = clean_text(data.get("name"), 255)
                archive = backup_path(name)
                result = restore_archive(archive, name, bool(data.get("restore_xui")))
                self.send_json(200, result)
                return
            if path == "/api/backup/restore-upload":
                try:
                    length = int(self.headers.get("Content-Length", "0") or "0")
                except ValueError:
                    length = 0
                max_len = 50 * 1024 * 1024
                if length <= 0 or length > max_len:
                    raise PanelError("Backup file must be between 1 byte and 50 MB")
                raw = self.rfile.read(length)
                if not raw or len(raw) != length:
                    raise PanelError("Upload interrupted or empty")
                os.makedirs(RESTORE_ROOT, mode=0o700, exist_ok=True)
                os.chmod(RESTORE_ROOT, 0o700)
                stamp = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
                upload = os.path.join(RESTORE_ROOT, f"upload-{stamp}.tar.gz")
                with open(upload, "wb") as fh:
                    fh.write(raw)
                os.chmod(upload, 0o600)
                query = parse_qs(parsed.query)
                restore_xui = (query.get("xui") or ["0"])[0] == "1"
                source_name = clean_text(self.headers.get("X-Filename", "uploaded-backup.tar.gz"), 120) or "uploaded-backup.tar.gz"
                try:
                    result = restore_archive(upload, source_name, restore_xui)
                finally:
                    try:
                        os.unlink(upload)
                    except OSError:
                        pass
                self.send_json(200, result)
                return
            if path == "/api/clients/create":
                data = self.read_json()
                client = create_client(data)
                self.send_json(200, {"ok": True, "client": client})
                return
            if path == "/api/clients/update":
                data = self.read_json()
                client = update_client(data)
                self.send_json(200, {"ok": True, "client": client})
                return
            if path == "/api/clients/toggle":
                data = self.read_json()
                cn = clean_text(data.get("cn"), 64)
                client = set_client_enabled(cn, bool(data.get("enabled")))
                self.send_json(200, {"ok": True, "client": client})
                return
            if path == "/api/groups/toggle":
                data = self.read_json()
                group_name = clean_text(data.get("group_name"), 80)
                enabled = bool(data.get("enabled"))
                if not group_name:
                    raise PanelError("Invalid inbound")
                with db() as conn:
                    rows = conn.execute(
                        "SELECT cn FROM clients WHERE group_name=?", (group_name,)
                    ).fetchall()
                if not rows:
                    raise PanelError("Inbound not found")
                updated = 0
                failed = []
                for row in rows:
                    try:
                        set_client_enabled(row["cn"], enabled)
                        updated += 1
                    except Exception as exc:
                        failed.append({"cn": row["cn"], "error": str(exc)})
                self.send_json(200, {"ok": True, "updated": updated, "failed": failed})
                return
            if path == "/api/v2ray/inbounds/create":
                data = self.read_json()
                self.send_json(200, v2_create_inbound(data))
                return
            if path == "/api/v2ray/inbounds/update":
                data = self.read_json()
                self.send_json(200, v2_update_inbound(data))
                return
            if path == "/api/v2ray/inbounds/toggle":
                data = self.read_json()
                self.send_json(200, v2_set_inbound_enabled(data))
                return
            if path == "/api/v2ray/inbounds/delete":
                data = self.read_json()
                self.send_json(200, v2_delete_inbound(data))
                return
            if path == "/api/v2ray/clients/create":
                data = self.read_json()
                self.send_json(200, v2_clients_create(data))
                return
            if path == "/api/v2ray/clients/toggle":
                data = self.read_json()
                self.send_json(200, v2_clients_toggle(data))
                return
            if path == "/api/v2ray/clients/delete":
                data = self.read_json()
                self.send_json(200, v2_clients_delete(data))
                return
            if path == "/api/v2ray/clients/update":
                data = self.read_json()
                self.send_json(200, v2_clients_update(data))
                return
            if path == "/api/v2ray/clients/reset":
                data = self.read_json()
                self.send_json(200, v2_clients_reset(data))
                return
            if path == "/api/vless/clients/create":
                data = self.read_json()
                self.send_json(200, vless_create(data))
                return
            if path == "/api/vless/clients/toggle":
                data = self.read_json()
                self.send_json(200, vless_set_enabled(data))
                return
            if path == "/api/vless/clients/delete":
                data = self.read_json()
                self.send_json(200, vless_delete(data))
                return
            if path == "/api/backup":
                path = backup_now()
                self.send_json(200, {"ok": True, "path": path})
                return
            if path == "/api/service/restart":
                data = self.read_json()
                target = clean_text(data.get("target"), 30)
                services = {
                    "openvpn": "openvpn-server@fastdns",
                    "openvpn-auth": "openvpn-server@fastdns-auth",
                    "fastdns": "fastdns",
                }
                if target not in services:
                    raise PanelError("Unsupported service")
                proc = subprocess.run(
                    ["systemctl", "restart", services[target]],
                    capture_output=True,
                    text=True,
                    timeout=25,
                )
                if proc.returncode != 0:
                    raise PanelError((proc.stderr or "Restart failed").strip()[:200])
                self.send_json(200, {"ok": True, "target": target})
                return
            if path == "/api/password":
                data = self.read_json()
                change_password(str(data.get("current_password") or ""), str(data.get("new_password") or ""))
                self.send_json(200, {"ok": True})
                return
            self.send_json(404, {"ok": False, "error": "Not found"})
        except PanelError as exc:
            self.send_json(400, {"ok": False, "error": str(exc)})
        except Exception:
            log("POST error: " + traceback.format_exc())
            self.send_json(500, {"ok": False, "error": "Internal server error"})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--init-config", action="store_true")
    parser.add_argument("--public-ip", default="")
    parser.add_argument("--connect-check", default="")
    parser.add_argument("--auth-check-file", default="")
    parser.add_argument("--backup", action="store_true")
    parser.add_argument("--init-vless", action="store_true")
    args = parser.parse_args()
    if args.connect_check:
        sys.exit(connect_check(args.connect_check))
    if args.auth_check_file:
        sys.exit(auth_check_file(args.auth_check_file))
    if args.backup:
        print(backup_now())
        sys.exit(0)
    if args.init_vless:
        os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
        os.makedirs(CCD_DIR, mode=0o700, exist_ok=True)
        config.cache = load_config()
        init_db()
        vcfg = vless_init_settings()
        vless_apply_config(restart=False)
        print(json.dumps(vcfg, ensure_ascii=False))
        sys.exit(0)
    os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
    os.makedirs(CCD_DIR, mode=0o700, exist_ok=True)
    if os.path.isdir(CONF_DIR):
        os.chmod(CONF_DIR, 0o700)
    if os.path.isdir(CCD_DIR):
        os.chmod(CCD_DIR, 0o700)
    if args.init_config:
        with CONFIG_LOCK:
            if not os.path.isfile(CONF_FILE):
                cfg = default_config(args.public_ip)
                write_config(cfg)
                log(f"created config {CONF_FILE} (admin/admin, port 8073)")
            else:
                cfg = load_config()
                if args.public_ip and not cfg.get("public_ip"):
                    cfg["public_ip"] = args.public_ip
                    write_config(cfg)
                log(f"config exists {CONF_FILE}")
        return
    cfg = load_config()
    config.cache = cfg
    init_db()
    v2_throttle_bootstrap()
    threading.Thread(target=collector_loop, name="fastdns-collector", daemon=True).start()
    host = str(cfg.get("host", "0.0.0.0"))
    port = int(cfg.get("port", 8073))
    httpd = ThreadingHTTPServer((host, port), PanelHandler)
    httpd.daemon_threads = True
    log(f"MKGNPC Panel listening on http://{host}:{port} (public {cfg.get('public_ip', '')}:{port})")
    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
