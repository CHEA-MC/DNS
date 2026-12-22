# MKGNPC Server — VPS Installer (English)

UDP-over-DNS relay + OpenVPN in a single command. Supports **amd64 / arm64** and Ubuntu 22.04 / 24.04.

Traffic flow:

```
device → local proxy 127.0.0.1:8080 → DNS to VPS:53 (relay) → OpenVPN 127.0.0.1:1194 → internet
```

---

## Install

```bash
sudo apt update && sudo apt install -y wget curl ca-certificates && \
wget -O fastdns.sh https://raw.githubusercontent.com/CHEA-MC/DNS/refs/heads/main/fastdns.sh && \
sudo bash fastdns.sh
```

The installer sets up:

- `/usr/local/bin/fastdns-server` (MKGNPC relay)
- `/etc/fastdns/fastdns.conf` and `fastdns.service`
- OpenVPN server (`openvpn-server@fastdns`) on `127.0.0.1:1194`
- OpenVPN PKI / server config / NAT / IPv4 forwarding
- Client profile at `/root/fastdns-client.ovpn`

It defaults to `-idle 24h0m0s` and OpenVPN `duplicate-cn` + `keepalive 10 60` so idle or reconnecting clients do not stall the tunnel.

## Client profile

Copy the generated OpenVPN profile from the VPS:

```bash
scp root@YOUR_SERVER_IP:/root/fastdns-client.ovpn .
```

## Web panel (port 8073)

Install the 3x-UI-style MKGNPC panel:

```bash
sudo bash fastdns-panel-install.sh
```

Open `http://SERVER_IP:8073` — default login `admin` / `admin` (change it inside the panel).

Features:
- **Overview** page with real host stats: CPU/RAM/Swap/Storage rings, Total Sent/Received, Total Usage, Total Inbounds, client pills, OpenVPN/3X-UI/Uptime/System Load/Usage/Overall Speed/Total Data/IP Addresses/Connection Stats cards
- **Inbounds** page: clients grouped by `group_name` (category / remark), expandable client tables, search, and **+ Client** per inbound (new clients inherit that category). "+ Add Inbound" opens the client form with a new category field
- **V2Ray (Xray)** page: reads local 3x-UI inbounds (`/etc/x-ui/x-ui.db`) + Xray API, shows real VLESS/VMess/Trojan inbounds and clients with share links (Copy Link). **+ V2Ray Client** writes the client into the 3x-UI DB (with `/root/app-backups/x-ui.db.before-v2ray-*.db` backup) and hot-adds it to live Xray via API (`xray api adu`), so no restart / no disconnect of existing 3x-UI users
- Create / Edit multiple OVPN clients (unique Easy-RSA certificate per client, downloadable `.ovpn`)
- **OpenVPN App support**: panel **OpenVPN** button downloads a direct `.ovpn` for the official OpenVPN app. Optional per-client username/password; clients with credentials use **UDP 1195** (`auth-user-pass`), certificate-only clients use **UDP 1194**. **MKGNPC** button keeps the `127.0.0.1:8080` relay profile for MKG TUNNEL
- Per-client `username` + hashed password (PBKDF2) in `panel.db`; OpenVPN `auth-user-pass-verify` via `/opt/fastdns-panel/auth-check.sh`
- **Online Users** view with live sessions, real address, virtual IP, device count and session traffic
- Per-client **Data limit** (MB/GB) or **Unlimited**, **Expiry days**, and **Device limit** (concurrent sessions; 0 = unlimited)
- Auto-stop when data limit is reached or expiry passes; Run is rejected until limit/expiry is updated or usage reset
- Device limit enforced at OpenVPN connect time through `client-connect` gate (`connect-check.sh`)
- **3x-UI Sync** — read local 3x-UI clients and create matching OVPN clients (display name, expiry, data limit, device limit copied). Auto-sync every 5 minutes for names containing `SMART FREE` or `MKG`
- **Auto backup** every day at 03:20 to `/root/app-backups/fastdns-panel-<host>-<timestamp>.tar.gz` (panel DB/config, CCD, Easy-RSA PKI, OpenVPN config, 3x-UI DB snapshot; keeps 14)
- **Backup / Restore** in the panel: list backups, download backup, restore from an automatic backup, or upload a `.tar.gz` backup. Restore creates a safety backup first, uses a lock to prevent overlapping restores, and restarts services; optional checkbox restores the 3x-UI DB snapshot too
- Stop / Run each client (OpenVPN CCD `disable` + management kill)
- MKGNPC / OpenVPN service status and server IP in the dashboard
- Per-client Upload / Download totals tracked from `/var/log/ovpn-status-fastdns.log` every 1 second in `/etc/fastdns-panel/panel.db`; Online/Devices are read live from the status file on every request
- Legacy shared profile connections appear under **Legacy Shared Client**; named clients show Online only when connected with their own per-user MKGNPC/OVPN profile
- Legacy profiles using the shared `client` certificate appear as `Legacy Shared Client`

Files: `/opt/fastdns-panel/panel.py`, `/opt/fastdns-panel/connect-check.sh`, `/etc/fastdns-panel/config.json`, `/etc/openvpn/fastdns-ccd/`.

## Manage

```bash
sudo fastdns              # interactive menu
sudo fastdns status
sudo fastdns diag
sudo fastdns logs
sudo fastdns config
sudo fastdns start | stop | restart
sudo fastdns install      # reinstall / repair
sudo fastdns regen-pki    # regenerate OpenVPN certificates
```

## Install flags

| Flag | Description |
|------|-------------|
| `--listen ADDR:PORT` | MKGNPC listen address (default `:53`) |
| `--upstream ADDR:PORT` | OpenVPN upstream address (default `127.0.0.1:1194`) |
| `--idle DURATION` | Tunnel session idle timeout (default `24h0m0s`) |
| `--queue N` | Downstream queue size (default `2048`) |
| `--poll-only` | Queue downstream packets until client polls |
| `--verbose` | Log every packet |
| `--no-openvpn` | Relay only (no OpenVPN setup) |
| `--regen-pki` | Regenerate CA/server/client certs and client profile |
| `--public-ip IP` | Public IP used in the client `route` line |
| `--bin PATH` | Use a local `fastdns-server` binary |
| `--url URL` | Download `fastdns-server` from a custom URL |

## Why installs failed before (fixed)

- **Easy-RSA 3.1.7 (Ubuntu 24.04)** rejects `build-server-full` when an external `EASYRSA_REQ_CN` is set. The new installer unsets it for server/client certs and sets the CN only for `build-ca`.
- The old binary download URL returned 404. The new installer downloads from `CHEA-MC/DNS`, or uses the existing/local binary.
- If OpenVPN setup fails, the installer now stops with a clear error instead of leaving MKGNPC running without OpenVPN.
