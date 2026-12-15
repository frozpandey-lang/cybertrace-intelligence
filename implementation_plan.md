# CyberTrace Intelligence — Architecture & 10-Phase Implementation Plan

> [!IMPORTANT]
> **Data Integrity & Forensic Accuracy Principles**
> - **Zero Fabricated Intelligence**: All GeoIP, ASN, and threat indicators originate exclusively from verified downloadable public datasets and live host/interface telemetry. Private, loopback, and unmapped addresses are explicitly labeled `LOCAL_SCOPE` or `UNKNOWN` rather than assigned synthetic locations.
> - **Nuanced Attribution & Reputation**: Geolocation identifies registered network infrastructure allocation, never threat actor identity. Threat feed matches represent historical/reported indicator associations (`suspicious` / `feed_matched`) and are strictly distinguished from `unknown`, `observed_no_indicators`, and `confirmed_blocklisted`.

---

## 1. Workspace Inspection & Baseline Assessment

Inspection of `/home/saroj/Documents/tools` confirmed an empty greenfield workspace on Ubuntu 26.04.1 LTS (`x86_64`, Python 3.14.4, GCC, OpenSSL headers, SQLite3). Per architectural alignment:
1. **Full Platform Construction**: Build the complete multi-language stack (`backend-rust`, `analytics-python`, `frontend-react`, database migrations, and `docker-compose.yml`) inside `/home/saroj/Documents/tools`.
2. **Dual-Database & Cache Resilience**: PostgreSQL 16 primary schema + automatic embedded SQLite fallback via unified Rust storage repository so automated tests and local native execution run immediately without external daemon setup, alongside optional Redis caching/queuing with lock-free in-memory fallback.
3. **Dual-Mode Linux Network Capture**: Raw wire capture via Linux `AF_PACKET` sockets + `etherparse` (Ethernet/SLL, IPv4, IPv6, TCP, UDP, ICMP, DNS wire metadata) when granted `CAP_NET_RAW`, with automatic fallback to real-time Linux `/proc/net/{tcp,tcp6,udp,udp6,icmp,icmp6,dev}` socket and interface telemetry when unprivileged.

---

## 2. System Architecture

```mermaid
flowchart TD
    subgraph Sources["Public Intelligence Datasets (Zero Paid APIs)"]
        DBIP["DB-IP Lite MMDB (Country + ASN + Optional GeoLite2)"]
        ABUSE["Abuse.ch (Feodo C2, URLhaus, SSLBL, MalwareBazaar)"]
        SPAM["Spamhaus DROP v4 / v6 Netblocks"]
        ET["Emerging Threats & CINSscore Public Feeds"]
    end

    subgraph RustCore["Rust Core Platform (Tokio + Axum)"]
        SCHED["Non-Blocking Background Scheduler (Backoff + ETag + SHA-256)"]
        COLL["Automated Data Collector & Validator"]
        GEO["Lock-Free MMDB Reader (Country + ASN + CIDR Prefix)"]
        MON["Network Monitor (AF_PACKET Raw Wire + /proc/net Live Telemetry)"]
        QUEUE["Bounded MPSC Backpressure Pipeline"]
        CORR["IP Intelligence & CIDR Radix Correlation Engine"]
        SEC["RBAC Auth, Encrypted Vault, Hash-Chained Audit & Backups"]
        API["REST API + Real-Time SSE/WebSocket Stream"]
    end

    subgraph PythonEngine["Python Statistical & Forensic Engine"]
        STAT["Traffic Entropy, Asymmetry & Historical Drift Analysis"]
        ANOM["Robust MAD Z-Score Behavioral Anomaly Detection"]
        REP["Executive & Forensic HTML / Markdown / JSON Reports"]
    end

    subgraph Storage["Persistence & Caching"]
        PG["PostgreSQL 16 / Embedded SQLite Fallback"]
        REDIS["Optional Redis Cache + In-Memory DashMap"]
    end

    subgraph ReactSOC["React Enterprise SOC Dashboard (15 Pages)"]
        UI["Apache ECharts + Interactive World Map + Verified ISO Flags"]
    end

    Sources -->|HTTPS + Checksum/Conditional Fetch| COLL
    SCHED --> COLL
    SCHED --> PythonEngine
    COLL --> GEO
    COLL --> Storage
    MON --> QUEUE --> CORR
    GEO --> CORR
    CORR --> Storage
    Storage <--> PythonEngine
    Storage <--> API
    REDIS <--> API
    API <-->|REST + Live Stream| UI
    SEC --> API
```

---

## 3. Repository Structure

- `backend-rust/` — Rust core service (`cybertrace-core`)
  - `src/config.rs` — Environment, intervals, authorized interfaces, DB/Redis URLs
  - `src/db/` — Unified PostgreSQL / SQLite schema migrations & async repository layer
  - `src/collector/` — HTTP client with exponential backoff, jitter, `ETag`/`Last-Modified`, gzip streaming, SHA-256 & header integrity checks
  - `src/geoip/` — Automated DB-IP Lite / GeoLite2 MMDB downloader, verifier, atomic `Arc<RwLock<...>>` hot-swapper, IPv4/IPv6 + prefix CIDR extractor
  - `src/feeds/` — Parsers & validators for Abuse.ch Feodo JSON, SSLBL CSV, URLhaus CSV, MalwareBazaar, Spamhaus DROP v4/v6 JSON/text, Emerging Threats, CINSscore, plus custom feeds
  - `src/intel/` — IPv4/IPv6 scope classifier, reputation state machine, transparent 0–100 risk calculator, historical profile aggregator
  - `src/monitor/` — Tokio bounded-queue network monitor (`AF_PACKET` raw packet parser + `/proc/net` live kernel socket/interface collector + DNS wire metadata parser + behavioral anomaly detector)
  - `src/correlator/` — Exact IP + CIDR prefix-tree correlation engine producing explainable findings & recommended SOC playbooks
  - `src/scheduler/` — Background job orchestrator tracking sync runs, record metrics, retries, and health notifications
  - `src/security/` — RBAC (`Admin`, `Analyst`, `Viewer`), Argon2/PBKDF2 password & API key auth, AES-256-GCM credential encryption, SHA-256 hash-chained audit logs, verified backups
  - `src/api/` — Axum REST endpoints + SSE/WebSocket live event streaming
- `analytics-python/` — Python statistical & forensic package (`cybertrace_analytics`)
  - `stats.py`, `anomaly.py`, `correlate.py`, `reports.py`, `cli.py`, `server.py`, `tests/`
- `frontend-react/` — React + TypeScript + Vite + Apache ECharts SOC UI
  - `src/components/CountryFlag.tsx` — Verified GeoIP ISO-3166-1 alpha-2 SVG/badge renderer with graceful `LOCAL`/`UNKNOWN` fallback
  - `src/pages/` — All 15 SOC operational pages
- `migrations/postgres/` — Production PostgreSQL DDL migrations
- `docker-compose.yml` — Full-stack containerized orchestration (PostgreSQL, Redis, Rust Core, Python Analytics, React UI)

---

## 4. Incremental 10-Phase Delivery & Verification Plan

| Phase | Scope | Verification Gate |
| :--- | :--- | :--- |
| **Phase 1** | Automated data collection engine, backoff/retry HTTP fetcher, SHA-256/magic-byte verifier, PostgreSQL + SQLite dual persistence schema | Unit tests for retry backoff, checksum validation, deduplication, and DB migrations |
| **Phase 2** | GeoIP Country & ASN automated MMDB synchronization, atomic hot-reload, IPv4/IPv6 + CIDR network range lookup | Automated MMDB build/parse tests + live DB-IP Lite download verification |
| **Phase 3** | Public threat feed integrations (Feodo, URLhaus, SSLBL, MalwareBazaar, Spamhaus DROP v4/v6, ET, CINSscore) | Parser unit tests across every feed format + deduplication & attribution checks |
| **Phase 4** | IP Intelligence Engine (IPv4/IPv6 scope, GeoIP/ASN enrichment, protocol & traffic stats, nuanced reputation, explainable risk score) | Unit tests verifying private vs unknown vs clean vs feed-matched IPs |
| **Phase 5** | Rust Tokio Network Monitoring Engine (`AF_PACKET` raw wire + `/proc/net` fallback, DNS metadata, bounded queues & backpressure) | Packet parser tests (IPv4/IPv6/TCP/UDP/ICMP/DNS) + live host interface telemetry test |
| **Phase 6** | IP Correlation Engine + Python Statistical Analytics, Anomaly Detection & Report Generator | CIDR & exact correlation tests + Python `unittest` suite for anomaly & report generation |
| **Phase 7** | Automatic Country Flag System & Interactive Global Threat Map (Natural Earth World GeoJSON + ECharts flows + attribution disclaimer) | Component & ISO validation tests ensuring zero fabricated flags |
| **Phase 8** | Advanced Analytics & Graphs (all 10 Apache ECharts visualizations + `15m`/`1h`/`24h`/`7d`/`30d`/`Custom` filters) | Build & data-binding verification across all 10 chart series |
| **Phase 9** | Real-Time Enterprise SOC Dashboard Integration (all 15 pages wired to live REST + SSE stream + Synchronization Center) | TypeScript strict typecheck + production Vite bundle + live API integration checks |
| **Phase 10** | RBAC security, encrypted credentials, hash-chained audit verification, secure backup/restore, end-to-end integration tests & Docker Compose | Full `cargo test`, Python test suite, `npm run build`, live server health & sync test |
