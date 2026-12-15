# CyberTrace Intelligence v2.0

**Automated Global Cyber Threat Intelligence & Network Forensics Platform**

CyberTrace Intelligence is an online, automatically synchronizing Security Operations Center (SOC) platform built with **Rust** (`tokio`, `axum`, `sqlx`, `etherparse`, `maxminddb`), **Python** (statistical entropy, MAD anomaly detection, forensic report generation), **React + TypeScript + Apache ECharts** (15 enterprise SOC views + interactive Natural Earth Global Threat Map), **PostgreSQL** (with automatic embedded WAL-mode SQLite fallback), and optional **Redis** caching.

---

## Core Capabilities

1. **Automated Online Data Collection (`backend-rust/src/collector.rs`)**:
   - Zero paid third-party APIs required.
   - Exponential backoff with jitter, HTTP `ETag` / `Last-Modified` conditional requests, `Retry-After` rate-limit compliance, SHA-256 digest & sidecar verification, GZIP decompression safety caps, and atomic file replacement.
2. **Automated GeoIP & ASN MMDB Synchronization (`backend-rust/src/geoip.rs`)**:
   - Automatically downloads, verifies, persists, and lock-free hot-swaps official **DB-IP Lite Country & ASN MMDB** monthly datasets without blocking packet capture or API queries.
   - Full IPv4 & IPv6 support with exact routing CIDR prefix extraction (`network_range`).
3. **Automatic Country Flag System (`frontend-react/src/components/CountryFlag.tsx`)**:
   - Strictly derived from verified GeoIP ISO 3166-1 alpha-2 codes (`US`, `DE`, `NP`, `JP`, etc.) with deterministic fallback badges (`LOCAL` / `UNVERIFIED`) for private RFC scopes or unmapped prefixes. Never fabricates locations.
4. **Public Threat Intelligence Feeds (`backend-rust/src/feeds.rs`)**:
   - Out-of-the-box integration for **Abuse.ch Feodo Tracker**, **SSLBL**, **URLhaus**, **MalwareBazaar**, **Spamhaus DROP v4 & DROP v6** (indexed in an O(1)-bucketed CIDR prefix matcher), **Proofpoint Emerging Threats**, **CINSscore CI Army**, plus custom public HTTPS feeds.
5. **Dual-Mode Rust Network Monitoring (`backend-rust/src/monitor.rs`)**:
   - **Privileged Wire Mode**: Raw Linux `AF_PACKET` socket capture + `etherparse` decoding IPv4/IPv6, TCP flags/window/seq, UDP, ICMP type/code, and RFC 1035 DNS wire metadata (`QNAME`, `QTYPE`, `RCODE`) when granted `CAP_NET_RAW`.
   - **Unprivileged Fallback Mode**: Automatic live Linux `/proc/net/{tcp,tcp6,udp,udp6,icmp,icmp6,dev}` socket and interface telemetry when unprivileged.
   - Bounded Tokio MPSC queues with deterministic backpressure drop accounting.
6. **Explainable IP Correlation & Python Statistical Analytics (`correlator.rs` & `analytics-python/`)**:
   - Distinguishes `local_scope`, `unknown`, `observed_no_indicators`, `allowlisted`, `suspicious`, `feed_matched`, and `confirmed_blocklisted`.
   - Python statistical engine computes Shannon protocol/port entropy, HHI concentration, MAD modified Z-score outliers, and SHA-256 checksummed HTML/Markdown/JSON forensic reports.
7. **Enterprise Security (`backend-rust/src/security.rs`)**:
   - Argon2id password hashing, HMAC-SHA256 RBAC session tokens (`Admin`, `Analyst`, `Viewer`), AES-256-GCM encrypted secret vault, SHA-256 hash-chained tamper-evident audit logs, and verified database backups.

---

## Quick Start

### 1. Native Single-Command Launch (PostgreSQL or Embedded SQLite Fallback)

```bash
./scripts/start-platform.sh
```

Open `http://127.0.0.1:8080` to access all 15 SOC pages and live SSE telemetry.

Optional: Enable raw wire-level packet capture without running as `root`:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip backend-rust/target/release/cybertrace-core
```

### 2. Full Containerized Stack (PostgreSQL 16 + Redis 7 + Python Service + Rust Core + React UI)

```bash
docker compose up --build -d
```

---

## Running Tests

```bash
# Rust unit & end-to-end API integration tests
cargo test --manifest-path backend-rust/Cargo.toml

# Python statistical analytics, MAD anomaly & forensic report tests
python3 -m unittest discover -v -s analytics-python/tests -t analytics-python

# React TypeScript strict typecheck & production build
npm run build --prefix frontend-react
```
