# CyberTrace Intelligence — Open-Source Threat Intelligence & Network Monitoring Platform

**A self-hosted SOC dashboard for real-time network monitoring, cyber threat intelligence, IP geolocation, C2 beaconing detection and network forensics — built with Rust, Python and React. Runs on Linux and Windows.**

![Rust](https://img.shields.io/badge/core-Rust-orange?logo=rust)
![Python](https://img.shields.io/badge/analytics-Python%203-blue?logo=python)
![React](https://img.shields.io/badge/UI-React%2018%20%2B%20TypeScript-61dafb?logo=react)
![PostgreSQL](https://img.shields.io/badge/DB-PostgreSQL%2016%20%7C%20SQLite-336791?logo=postgresql)
![Platforms](https://img.shields.io/badge/runs%20on-Linux%20%7C%20Windows%20(Docker%2FWSL2)-success)
![License: MIT](https://img.shields.io/badge/license-MIT-yellow)
![No paid APIs](https://img.shields.io/badge/paid%20APIs-none-brightgreen)

CyberTrace watches the connections on your machine, matches every remote IP against free public threat feeds (abuse.ch, Spamhaus, Emerging Threats, CINS, blocklist.de, FireHOL), geolocates it to a country and ASN, detects suspicious *behaviour* such as port scans, brute force and command-and-control beaconing, and explains every finding in plain language. It also shows a live worldwide view of BGP routing changes and attack reports.

![Global Threat Map](docs/screenshots/global-threat-map.png)

---

## Features

| Area | What you get |
| :--- | :--- |
| **Live network monitoring** | Every connection on the host with the owning program (PID, name, user), bytes, RTT, retransmits. Unprivileged Linux kernel `sock_diag` telemetry by default; raw `AF_PACKET` wire capture + DNS parsing with `CAP_NET_RAW`. |
| **Threat intelligence feeds** | Abuse.ch Feodo Tracker / SSLBL (+ URLhaus, MalwareBazaar with a free key), Spamhaus DROP v4/v6, Proofpoint Emerging Threats, CINSscore, blocklist.de, FireHOL Level 1 — auto-synced with ETag / Retry-After compliance and SHA-256 verification. |
| **Behavioural detection** | Port scans and network sweeps, SSH/RDP/SMB/DB brute force, TCP stealth scans (NULL/FIN/Xmas), DNS NXDOMAIN bursts (DGA), and **C2 beaconing detection** (fixed and jittered check-in intervals, MITRE ATT&CK T1071 / T1029). |
| **IP, country & ASN intelligence** | DB-IP Lite GeoIP + ASN with hot reload, verified ISO-3166 flags, explainable 0–100 risk score, reverse DNS, per-IP investigation dossier, per-country and per-ASN drill-down. |
| **Global live view** | RIPE RIS live BGP updates, blocklist.de live attacker reports, SANS ISC DShield top sources and sensor packets, BGP AS-path traces per country. |
| **Network forensics** | This-PC identity (interfaces, gateway, DNS), in-memory PCAP/PCAPNG import & analysis, controlled Nmap scans (audit-logged). |
| **Statistical analytics** | Python engine: Shannon entropy, HHI concentration, MAD modified Z-score anomalies, 10 interactive Apache ECharts graphs. |
| **Reports & security** | SHA-256 verified HTML / Markdown / JSON reports, Argon2id + RBAC (admin / analyst / viewer), AES-256-GCM secret vault, hash-chained tamper-evident audit log, verified backups. |

Reputation is never overstated: `unknown`, `local_scope`, `observed_no_indicators`, `allowlisted`, `suspicious`, `feed_matched` and `confirmed_blocklisted` stay distinct, and private / unmapped IPs are never given a fake location.

---

## Screenshots

| Global Internet — live BGP & attacks | Country intelligence |
| :---: | :---: |
| ![Global live](docs/screenshots/global-live-bgp-attacks.png) | ![Country intelligence](docs/screenshots/country-intelligence.png) |
| **Threat intelligence feeds** | **Synchronization center** |
| ![Threat feeds](docs/screenshots/threat-intel-feeds.png) | ![Sync center](docs/screenshots/sync-center.png) |

---

## Quick start

| Your system | Recommended way | Live monitoring of *this PC's* traffic |
| :--- | :--- | :--- |
| **Linux** (Ubuntu, Debian, Fedora, Arch…) | [Native](#linux-native) | ✅ Full |
| **Windows 10 / 11** | [Docker Desktop](#windows-option-a--docker-desktop-easiest) or [WSL2](#windows-option-b--wsl2-native-linux-build) | ⚠️ Sees the Docker / WSL virtual machine's connections, not Windows programs |
| **macOS** | Docker Desktop (same as Windows option A) | ⚠️ Same as Windows |

Threat feeds, GeoIP, the global live view, country / ASN / IP intelligence, PCAP import, reports and analytics work fully everywhere. Per-program live monitoring uses Linux kernel APIs, so it is only complete on a native Linux run (a native Windows monitor is on the roadmap).

### Linux (native)

Requirements: [Rust](https://rustup.rs) (stable), [Node.js 20+](https://nodejs.org), Python 3.

```bash
git clone https://github.com/frozpandey-lang/cybertrace-intelligence.git
cd cybertrace-intelligence
./scripts/start-platform.sh --release      # builds the UI if needed, then the optimized Rust core
```

Open **http://127.0.0.1:8080** and sign in as `admin`. The password is generated on first start:

```bash
cat data/initial-admin-password.txt
```

Optional — raw packet capture and DNS wire parsing without running as root:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip backend-rust/target/release/cybertrace-core
```

Tip: on slower machines build with fewer cores: `CARGO_BUILD_JOBS=2 ./scripts/start-platform.sh --release`.

### Linux (Docker, full stack: PostgreSQL 16 + Redis 7 + Python + Rust + React)

```bash
cp .env.example .env
sed -i "s/^POSTGRES_PASSWORD=$/POSTGRES_PASSWORD=$(openssl rand -hex 24)/" .env
docker compose up --build -d
docker compose exec core-rust cat /var/lib/cybertrace/data/initial-admin-password.txt
```

### Windows option A — Docker Desktop (easiest)

1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) and start it (wait for *Engine running*).
2. Install [Git for Windows](https://git-scm.com/download/win), then in **PowerShell**:

   ```powershell
   git clone https://github.com/frozpandey-lang/cybertrace-intelligence.git
   cd cybertrace-intelligence
   powershell -ExecutionPolicy Bypass -File .\scripts\start-platform.ps1
   ```

   The script creates `.env` with a random database password, builds and starts all four containers (first build: 5–15 min) and opens **http://127.0.0.1:8080**.
3. Show the admin password:

   ```powershell
   docker compose exec core-rust cat /var/lib/cybertrace/data/initial-admin-password.txt
   ```

Stop everything with `.\scripts\start-platform.ps1 -Stop` (data is kept in Docker volumes).

### Windows option B — WSL2 (native Linux build)

1. In an **administrator PowerShell**: `wsl --install -d Ubuntu`, then restart and open *Ubuntu* from the Start menu.
2. Inside Ubuntu:

   ```bash
   sudo apt update && sudo apt install -y build-essential pkg-config python3 git curl
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y && source ~/.cargo/env
   curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - && sudo apt install -y nodejs
   git clone https://github.com/frozpandey-lang/cybertrace-intelligence.git
   cd cybertrace-intelligence
   ./scripts/start-platform.sh --release
   ```

3. Open **http://127.0.0.1:8080** in your Windows browser (WSL2 forwards localhost automatically). Password: `cat data/initial-admin-password.txt`.

---

## Configuration

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `CYBERTRACE_BIND_ADDR` | `0.0.0.0:8080` (launcher) | Listen address. Use `127.0.0.1:8080` to keep the UI on this machine only. |
| `DATABASE_URL` | *(unset → SQLite WAL in `data/`)* | PostgreSQL 16 connection string. |
| `REDIS_URL` | *(unset → in-memory cache)* | Optional Redis cache. |
| `CYBERTRACE_ADMIN_PASSWORD` | *(random, written to `data/initial-admin-password.txt`)* | Initial admin password. |
| `CYBERTRACE_JWT_SECRET`, `CYBERTRACE_VAULT_KEY` | *(random, persisted in `data/secrets/`)* | Session signing and vault keys (≥ 32 chars if set). |
| `CYBERTRACE_MONITOR_POLL_MS` | `1000` | Live monitor poll interval. |
| `CYBERTRACE_AUTH_DISABLED=1` | off | Password-less admin session, **only** when bound to loopback (local development). |
| `CYBERTRACE_GLOBAL_LIVE=0`, `CYBERTRACE_NMAP=0` | on | Disable the worldwide live view / Nmap scanning. |

There are no default passwords. Never commit `.env` or the `data/` folder.

---

## Architecture

```text
 Network (sock_diag / AF_PACKET)        Public feeds, DB-IP MMDB, RIPE RIS, DShield
              │                                         │
              ▼                                         ▼
   monitor.rs ──bounded queue──► correlator.rs ◄── feeds.rs · geoip.rs · intel.rs
                                     │   ▲
                       detection/ ───┘   └── python_bridge.rs ──► analytics-python (entropy, MAD, reports)
                       (scan, brute force, DNS, beaconing)
                                     │
                         db.rs (PostgreSQL | SQLite) · cache.rs (Redis | memory)
                                     │
                     api.rs  REST /api/v1 + SSE live stream ──► React 18 + ECharts SOC UI (15 pages)
```

| Folder | Contents |
| :--- | :--- |
| `backend-rust/` | Rust core: capture, collectors, GeoIP, feeds, detection, correlation, scheduler, security, REST + SSE API |
| `analytics-python/` | Statistical engine (CLI worker + HTTP service on :8090), report generator |
| `frontend-react/` | React + TypeScript + Vite + Apache ECharts SOC dashboard |
| `migrations/` | PostgreSQL and SQLite schemas |
| `scripts/` | `start-platform.sh` (Linux / WSL), `start-platform.ps1` (Windows / Docker Desktop) |

Full API reference and engineering guardrails: [`CLAUDE.md`](CLAUDE.md) · build history: [`STEPS_AND_WORKFLOW.md`](STEPS_AND_WORKFLOW.md).

---

## Running tests

```bash
cargo test --manifest-path backend-rust/Cargo.toml                          # Rust unit + end-to-end API tests
python3 -m unittest discover -v -s analytics-python/tests -t analytics-python  # Python analytics tests
npm ci --prefix frontend-react && npm run build --prefix frontend-react      # TypeScript strict check + build
```

---

## Roadmap

- [x] C2 beaconing detection (fixed + jittered intervals)
- [ ] DNS threat analytics: DGA scoring, DNS tunnelling, newly seen domains
- [ ] MITRE ATT&CK mapping and heatmap for every finding
- [ ] Alert routing: webhook, Slack, Telegram, syslog
- [ ] Native Windows live monitor (per-program connections without WSL)
- [ ] JA4 / TLS SNI fingerprinting, Sigma-style YAML rules, STIX 2.1 / TAXII export

---

## Responsible use

Use CyberTrace only on networks and systems you own or are authorized to monitor. A public feed match or a GeoIP country is **evidence, not proof**: feeds report past or alleged activity, and a country is where an IP block is registered, not who is behind it. Nmap scans of public IPs require explicit confirmation that you are authorized.

Data sources keep their own licences and attribution: [DB-IP Lite](https://db-ip.com/db/lite.php) (CC BY 4.0), [abuse.ch](https://abuse.ch), [Spamhaus DROP](https://www.spamhaus.org/drop/), [Proofpoint ET](https://rules.emergingthreats.net), [CINS Army](https://cinsscore.com), [blocklist.de](https://www.blocklist.de), [FireHOL](https://iplists.firehol.org), [RIPE RIS](https://ris-live.ripe.net), [SANS ISC DShield](https://isc.sans.edu).

## License

[MIT](LICENSE) © 2026 frozpandey-lang. Third-party data sources above keep their own licences.

**Keywords:** threat intelligence platform, network monitoring tool, SOC dashboard, open-source SIEM alternative, network forensics, PCAP analyzer, IP geolocation, IP reputation lookup, ASN lookup, C2 beacon detection, port scan detection, brute force detection, BGP monitoring, cybersecurity tool for Linux and Windows, Rust security tool.
