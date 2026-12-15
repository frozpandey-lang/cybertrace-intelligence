# CLAUDE.md — CyberTrace Intelligence Master Workflow & Architecture Guide

> Single-file operational reference for Claude Code and developers working on **CyberTrace Intelligence v2.0** (Automated Global Cyber Threat Intelligence & Network Forensics Platform).

---

## 1. Platform Overview & Stack

CyberTrace Intelligence is a fully online, automatically updating SOC platform located in `/home/saroj/Documents/tools`:

| Layer | Technology | Path | Responsibility |
| :--- | :--- | :--- | :--- |
| **Core Engine & API** | Rust (`tokio`, `axum`, `sqlx`, `reqwest`, `maxminddb`, `etherparse`) | `backend-rust/` | Network monitoring (`AF_PACKET` + `/proc/net`), automated data collection, GeoIP/ASN MMDB hot-reload, threat feed parsers, CIDR radix correlation, background scheduler, RBAC/AES-GCM/Audit security, REST + SSE API, static SPA serving |
| **Statistical & Forensic Engine** | Python 3 (stdlib-compatible, zero fragile wheels) | `analytics-python/` | Shannon entropy, HHI concentration, Iglewicz-Hoaglin MAD anomaly detection, cross-source correlation, SHA-256 verified HTML/Markdown/JSON report generation (CLI worker + HTTP microservice) |
| **Enterprise SOC UI** | React 18 + TypeScript + Vite + Apache ECharts + Natural Earth `world-atlas` | `frontend-react/` | 15 SOC pages, verified ISO-3166-1 country flags, interactive World Threat Map, 10 ECharts visualizations, real-time SSE stream, RBAC login & modal investigation dossier |
| **Persistence & Cache** | PostgreSQL 16 (primary) + SQLite 3 WAL (auto-fallback) + Redis 7 (optional) | `migrations/` | Dual-engine migrations (`migrations/postgres/001_initial_schema.sql`, `migrations/sqlite/001_initial_schema.sql`), automatic in-memory fallback when Redis is unset |
| **Deployment** | Native launcher + Docker Compose | `scripts/start-platform.sh`, `docker-compose.yml` | Single-command native run or full 4-container stack |

---

## 2. Workspace Toolchain Shortcuts

This workspace contains self-contained user-space toolchains in `.toolchains/` (gitignored). Use them if system `cargo`/`npm` are not in `$PATH`:

```bash
# Workspace toolchains (if system cargo/npm are not installed globally)
CARGO="./.toolchains/bin/cargo"
NPM="./.toolchains/bin/npm"
```

---

## 3. Daily Developer & Agent Workflow (All Commands in One Place)

### A. Verify Entire Platform (Run After Any Edit)

```bash
# 1. Rust unit tests (52) + End-to-End API integration tests (1)
./.toolchains/bin/cargo test --offline --manifest-path backend-rust/Cargo.toml

# 2. Python statistical analytics, MAD anomaly & report generator tests (2)
python3 -m unittest discover -v -s analytics-python/tests -t analytics-python

# 3. React TypeScript strict type-check & production Vite bundle
./.toolchains/bin/npm run build --prefix frontend-react
```

### B. Run Locally (Native Mode — Serves API + React UI at `http://127.0.0.1:8080`)

```bash
# Fast debug launch (recommended during active development)
# Prefix with CYBERTRACE_AUTH_DISABLED=1 to skip the login form (loopback only)
./.toolchains/bin/cargo run --manifest-path backend-rust/Cargo.toml

# Or production single-command launcher (builds React dist if missing, runs release binary)
./scripts/start-platform.sh

# Optional: hot-reload React dev server on :5173 proxying /api -> :8080
./.toolchains/bin/npm run dev --prefix frontend-react
```

### C. Enable Raw Wire Packet Capture (Optional, No Root Required)

Without `CAP_NET_RAW`, the Rust monitor automatically falls back to live Linux `/proc/net/{tcp,tcp6,udp,udp6,icmp,icmp6,dev}` socket & interface telemetry. To enable wire-speed `AF_PACKET` + DNS wire metadata capture:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip backend-rust/target/release/cybertrace-core
```

### D. Run Full Containerized Stack (PostgreSQL 16 + Redis 7 + Python + Rust + React)

```bash
cp .env.example .env   # set POSTGRES_PASSWORD (required); JWT/vault secrets auto-generate when empty
docker compose up --build -d
docker compose logs -f core-rust
```

Windows (Docker Desktop): `powershell -ExecutionPolicy Bypass -File .\scripts\start-platform.ps1` (creates `.env`, starts the stack, opens the UI). WSL2 runs `scripts/start-platform.sh` natively.

---

## 4. Complete Codebase Map

```text
/home/saroj/Documents/tools/
├── CLAUDE.md                                     # This master workflow file for Claude
├── STEPS_AND_WORKFLOW.md                         # Full 10-phase completion record & verification report
├── README.md                                     # Quick-start overview
├── docker-compose.yml                            # PostgreSQL 16 + Redis 7 + Python + Rust/React stack
├── scripts/start-platform.sh                     # Single-command native launcher
├── migrations/
│   ├── postgres/001_initial_schema.sql           # 15 PostgreSQL tables + indexes
│   └── sqlite/001_initial_schema.sql             # 15 SQLite WAL fallback tables + indexes
├── backend-rust/
│   ├── Cargo.toml & Dockerfile
│   ├── src/
│   │   ├── main.rs                               # Server bootstrap, SSE telemetry, scheduler & monitor wiring
│   │   ├── lib.rs                                # Crate module exports
│   │   ├── config.rs                             # Env configuration & key derivation
│   │   ├── models.rs                             # All strongly-typed domain & API structs
│   │   ├── db.rs                                 # Dual PostgreSQL/SQLite repository, dedup upserts, audit chain, backups
│   │   ├── cache.rs                              # Optional Redis + automatic in-memory TTL cache
│   │   ├── collector.rs                          # Backoff+jitter HTTPS fetcher, ETag/304, Retry-After, SHA-256, GZIP, atomic swap
│   │   ├── geoip.rs                              # DB-IP Lite Country/ASN MMDB sync, hot-reload, RFC scope & ISO-3166-1 validation
│   │   ├── feeds.rs                              # Abuse.ch (Feodo/SSLBL + optional-key URLhaus/MalwareBazaar), Spamhaus DROP v4/v6, ET, CINSscore, Blocklist.de, FireHOL + CIDR trie
│   │   ├── intel.rs                              # IPv4/IPv6 intelligence aggregator, nuanced reputation state machine, 0-100 explainable risk
│   │   ├── process_map.rs                        # Socket inode -> owning program (PID, name, exe, user) via /proc/<pid>/fd
│   │   ├── global_live.rs                        # Worldwide live view: RIPE RIS BGP stream, blocklist.de + SANS ISC DShield (real, viewer-gated)
│   │   ├── attackers.rs                          # Attacker index: every feed-reported IP merged per IP, geolocated, scored; live RIPEstat BGP route trace
│   │   ├── ip_journey.rs                         # Per-IP DShield packet log (target ports, flags, per-service history) + packet scan/intent classifier
│   │   ├── forensics.rs                          # This-PC identity (getifaddrs, gateway, DNS), on-demand public IP (RIPEstat), observed-traffic aggregate, in-memory PCAP/PCAPNG import & analysis
│   │   ├── nmap_scan.rs                          # Controlled Nmap: one IP, fixed safe profiles, unprivileged, cooldown, XML parser, audit-logged
│   │   ├── rdns.rs                               # Cached non-blocking reverse DNS (PTR) + well-known port service names
│   │   ├── country_activity.rs                   # Per-country observed-traffic dossier (remote hosts, local targets, programs, flows)
│   │   ├── monitor.rs                            # Tokio bounded-queue AF_PACKET raw capture + /proc/net fallback + DNS wire parser + behavioral anomalies
│   │   ├── detection/{mod,portscan,bruteforce,dns,tcp_flags,beacon}.rs # Behavioural detectors on the correlator task; beacon.rs = C2 beaconing (median interval + MAD jitter, T1071/T1029)
│   │   ├── correlator.rs                         # Real-time correlation pipeline generating explainable SecurityEvents & playbooks
│   │   ├── scheduler.rs                          # Non-blocking background scheduler with exponential retry & live SSE updates
│   │   ├── python_bridge.rs                      # Async Python CLI IPC / HTTP microservice bridge
│   │   ├── security.rs                           # Argon2id auth, HMAC-SHA256 RBAC tokens, AES-256-GCM credential vault
│   │   └── api.rs                                # All REST endpoints + SSE live stream + SPA fallback
│   └── tests/api_integration.rs                  # End-to-end RBAC, IP intel, analytics, reports, backup & audit chain test
├── analytics-python/
│   ├── Dockerfile
│   ├── cybertrace_analytics/
│   │   ├── stats.py                              # Shannon entropy, HHI concentration, historical traffic trends
│   │   ├── anomaly.py                            # Modified Z-score (MAD) multi-feature anomaly detection
│   │   ├── correlate.py                          # Cross-source intelligence & confidence calibration
│   │   ├── reports.py                            # SHA-256 verified HTML, Markdown, and JSON forensic reports
│   │   ├── cli.py                                # Subprocess JSON stdin/stdout worker for Rust
│   │   └── server.py                             # Standalone HTTP microservice (:8090) for Docker Compose
│   └── tests/test_analytics.py                   # Unit tests for stats, MAD anomalies & report checksums
└── frontend-react/
    ├── index.html, package.json, tsconfig.json, vite.config.ts
    └── src/
        ├── App.tsx, main.tsx, styles.css, api.ts, types.ts
        ├── utils/isoCountries.ts                 # ISO-3166-1 alpha-2/numeric registry, centroids, formatters
        ├── components/
        │   ├── CountryFlag.tsx                   # Verified GeoIP ISO flag renderer + LOCAL/UNVERIFIED fallback
        │   ├── EChartBox.tsx                     # ResizeObserver Apache ECharts wrapper
        │   ├── WorldThreatMap.tsx                # Natural Earth 110m vector world map + incoming/outgoing flow arcs
        │   ├── IpInvestigationModal.tsx          # Tabbed IP dossier: described fields, local programs, flow log, intel, events, Rust engine trace
        │   ├── CountryDossierModal.tsx           # Country dossier: remote hosts + PTR names, inbound targets, programs, ASNs, events, flows
        │   └── UiPrimitives.tsx                  # Native <dialog closedby="any">, accessible sortable tables, time bar, badges
        └── pages/
            ├── OverviewAndLivePages.tsx          # Page 1 (Global Overview)
            ├── LiveNetworkMonitoringPage.tsx     # Page 2 (1-second polling, per-flow program attribution, throughput, flow detail)
            ├── MapIpCountryAsnPages.tsx          # Pages 3, 4, 5, 6 (Global Map, IP Intel, Country Intel, ASN Intel)
            ├── PacketFeedsEventsForensicsPages.tsx # Pages 7, 8, 9 (Packet Analyzer, Threat Feeds, Security Events)
            ├── NetworkForensicsPage.tsx          # Page 10 shell: This PC / World / PCAP Import tabs, Live vs Historical
            ├── forensics/{ThisPcTab,WorldTab,PcapTab,shared}.tsx # Tabs + Provenance labels (observed / estimated / third-party / imported)
            ├── HistoricalAnalyticsPage.tsx       # Page 11 (All 10 interactive Apache ECharts graphs + Python stats)
            └── SyncReportsAuditSettingsPages.tsx # Pages 12, 13, 14, 15 (Sync Center, Reports, Audit Logs, System Settings)
```

---

## 5. REST API & Real-Time Stream Quick Reference

Base prefix: `/api/v1`

- **System & Live Stream**: `GET /health`, `GET /overview?range=24h`, `GET /stream/live` (SSE), `GET /monitor/status`
- **Auth & RBAC**: `POST /auth/login`, `GET /auth/me`
  - No default passwords: on first start the server creates `admin` with a random password written to `data/initial-admin-password.txt` (or uses `CYBERTRACE_ADMIN_PASSWORD`). Old published defaults are rotated on startup into the same file.
  - `GET /auth/local-session`: password-less admin session, only when `CYBERTRACE_AUTH_DISABLED=1` **and** the bind address is loopback (404 otherwise). The UI uses it to skip the sign-in form during local development.
  - Roles: `admin` (users, vault, sync config, backups), `analyst` (sync triggers, feeds, policies, triage, reports), `viewer` (read-only; `403` on writes). 5 failed sign-ins lock a username for 15 minutes.
- **Global Live**: `GET /global/trace?iso=&after=` (where a country's IP ranges travel: live RIPE RIS BGP AS-path traces per country), `GET /global/live?after_bgp=&after_attack=` (RIPE RIS BGP updates worldwide + blocklist.de live attacker IPs + DShield top sources/ports; env `CYBERTRACE_GLOBAL_LIVE=0` disables)
- **Worldwide drill-down**: `GET /global/countries` (every country's worldwide activity), `GET /global/country/{iso}` (every IP tied to a country + live attacks/BGP/DShield), `GET /global/ip/{ip}` (packet journey from DShield), `GET /global/asn/{asn}` (announced prefixes + attacker IPs inside, neighbours, live routes it originates/carries), `GET /global/packets?after=` (worldwide suspicious packets from DShield sensors for live attackers, 1 lookup / 15 s, viewer-gated)
- **Attackers & Active Recon**: `GET /attackers?search=&country=&category=&source=&asn=&only_seen=&sort=&limit=&offset=` (all feed-reported attacker IPs + facets), `GET /attackers/{ip}`, `GET /attackers/{ip}/trace` (live RIPEstat prefix/origin/AS paths; honors 429 Retry-After, 30-min cache), `GET /scan/nmap/status`, `GET|POST /scan/nmap` (Analyst role; public IPs require `authorized: true`; audit `NMAP_SCAN_STARTED`; env `CYBERTRACE_NMAP=0` disables), `GET /scan/nmap/{id}`
- **Intelligence & Forensics**: `GET /ips`, `GET /ips/{ip}` (includes `local_processes`, `reverse_dns`, `analysis_trace`), `GET /countries`, `GET /countries/{iso}/activity?range=`, `GET /monitor/throughput?seconds=`, `GET /map/global`, `GET /asns`, `GET /connections`, `GET /packets`
- **Network Forensics**: `GET /forensics/host` (interfaces, local IPs, gateway, resolvers), `GET /forensics/host/traffic?range=` (observed-flow aggregate for This PC), `POST /forensics/public-ip` (user-triggered RIPEstat lookup, 10-min cache, audit `PUBLIC_IP_LOOKUP`), `GET|POST /forensics/pcap` (POST raw bytes ≤ 64 MiB, Analyst role, audit `PCAP_IMPORTED`; kept in memory, newest 8, never mixed into live data), `GET /forensics/pcap/{id}`
- **Feeds, Policies & Events**: `GET /feeds/indicators`, `POST /feeds/sources`, `GET|POST /policies`, `DELETE /policies/{id}`, `GET /events`, `PATCH /events/{id}`
- **Analytics & Scheduler**: `GET /analytics/charts?range=15m|1h|24h|7d|30d|custom`, `POST /analytics/run`, `GET /sync/sources`, `PATCH /sync/sources/{id}`, `GET /sync/runs`, `POST /sync/trigger/{id}`, `POST /sync/trigger-all`
- **Reports, Audit & Settings**: `GET|POST /reports`, `GET /reports/{id}/download`, `GET /audit`, `GET /audit/verify`, `GET|POST /settings`, `GET|POST /users`, `GET|POST /backups`

---

## 6. Non-Negotiable Engineering & Security Guardrails (Read Before Editing)

1. **Never fabricate intelligence**: Never assign fake GeoIP locations, city coordinates, ASNs, or flags to unmapped or RFC1918/loopback/link-local IPs. Always return `local_scope` or `unknown`.
2. **Preserve nuance in reputation & attribution**:
   - Keep `unknown`, `local_scope`, `observed_no_indicators`, `allowlisted`, `suspicious`, `feed_matched`, and `confirmed_blocklisted` strictly distinct.
   - Never treat a public feed match as definitive proof of active malice; always keep the geolocation attribution disclaimer on maps and reports.
3. **Never bypass upstream auth or rate limits**: Always honor `401/403`, `429 Retry-After`, `ETag`/`If-None-Match`, and `Last-Modified`/`If-Modified-Since` in `collector.rs`.
4. **Never block the capture/API hot path**: Keep `GeoIpEngine` behind `Arc<RwLock<...>>` hot-swaps, keep `monitor.rs` on bounded `mpsc::channel` with `try_send` backpressure accounting, and run sync jobs in spawned Tokio tasks.
5. **Protect secrets & audit integrity**: Encrypt optional API keys via `SecurityService::encrypt_secret` (AES-256-GCM), mask them in GET responses, and record every privileged mutation via `db.append_audit_log(...)`.
6. **Keep Postgres + SQLite compatibility**: Every SQL query in `db.rs` must use `$1, $2, ...` placeholders and standard `ON CONFLICT(...) DO UPDATE` so both PostgreSQL 16 and SQLite 3 WAL pass identically.
7. **Frontend UI standards**: Use native `<dialog closedby="any">` (with coordinate fallback), semantic `<table role="region">` with `<button>` inside `<th scope="col" aria-sort>`, and `:root { color-scheme: dark; }`.
