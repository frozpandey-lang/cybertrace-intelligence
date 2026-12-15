use crate::collector::compute_sha256_hex;
use crate::models::*;
use anyhow::{Context, Result};
use chrono::Utc;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{PgPool, Row, SqlitePool};
use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{info, warn};
use uuid::Uuid;

const PG_SCHEMA: &str = include_str!("../../migrations/postgres/001_initial_schema.sql");
/// abuse.ch bulk exports (since 21 Oct 2026) carry the Auth-Key inside the URL path. The
/// placeholder is substituted only in memory at fetch time and never persisted or logged.
pub const ABUSECH_KEY_PLACEHOLDER: &str = "{ABUSECH_AUTH_KEY}";
pub const URLHAUS_EXPORT_URL: &str =
    "https://urlhaus-api.abuse.ch/v2/files/exports/{ABUSECH_AUTH_KEY}/recent.csv";
pub const MALWAREBAZAAR_EXPORT_URL: &str =
    "https://mb-api.abuse.ch/v2/files/exports/{ABUSECH_AUTH_KEY}/recent.csv";
const SSLBL_DISCONTINUED_NAME: &str =
    "Abuse.ch SSLBL Botnet C2 IP List (discontinued upstream, frozen since 2025-01-03)";

const SQLITE_SCHEMA: &str = include_str!("../../migrations/sqlite/001_initial_schema.sql");

#[derive(Clone)]
pub enum DbPool {
    Postgres(PgPool),
    Sqlite(SqlitePool),
}

#[derive(Clone)]
pub struct Database {
    pub pool: DbPool,
    pub sqlite_path: Option<std::path::PathBuf>,
    sqlite_write_lock: Arc<Mutex<()>>,
}

#[derive(Debug, Default, Clone)]
pub struct UpsertFeedStats {
    pub processed: i64,
    pub inserted_or_updated: i64,
    pub unchanged_duplicates: i64,
}

impl Database {
    /// Connects to PostgreSQL when `database_url` is configured and reachable;
    /// automatically falls back to embedded WAL-mode SQLite when unconfigured or unreachable.
    pub async fn connect(database_url: Option<&str>, sqlite_path: &Path) -> Result<Self> {
        if let Some(pg_url) = database_url {
            match PgPoolOptions::new()
                .max_connections(16)
                .acquire_timeout(Duration::from_secs(5))
                .connect(pg_url)
                .await
            {
                Ok(pg_pool) => {
                    info!("Connected to primary PostgreSQL database");
                    let db = Self {
                        pool: DbPool::Postgres(pg_pool),
                        sqlite_path: None,
                        sqlite_write_lock: Arc::new(Mutex::new(())),
                    };
                    db.run_migrations().await?;
                    return Ok(db);
                }
                Err(err) => {
                    warn!(
                        "PostgreSQL unavailable ({err}); engaging embedded SQLite fallback at {}",
                        sqlite_path.display()
                    );
                }
            }
        }

        Self::connect_sqlite(sqlite_path).await
    }

    pub async fn connect_sqlite(sqlite_path: &Path) -> Result<Self> {
        if let Some(parent) = sqlite_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let url = format!("sqlite://{}", sqlite_path.display());
        let opts = SqliteConnectOptions::from_str(&url)?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(30))
            .foreign_keys(true);

        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await
            .context("Failed to open embedded SQLite database")?;

        info!("Connected to embedded SQLite database at {}", sqlite_path.display());
        let db = Self {
            pool: DbPool::Sqlite(pool),
            sqlite_path: Some(sqlite_path.to_path_buf()),
            sqlite_write_lock: Arc::new(Mutex::new(())),
        };
        db.run_migrations().await?;
        Ok(db)
    }

    pub async fn connect_sqlite_in_memory() -> Result<Self> {
        let opts = SqliteConnectOptions::from_str("sqlite::memory:")?
            .create_if_missing(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;
        let db = Self {
            pool: DbPool::Sqlite(pool),
            sqlite_path: None,
            sqlite_write_lock: Arc::new(Mutex::new(())),
        };
        db.run_migrations().await?;
        Ok(db)
    }

    pub fn engine_name(&self) -> &'static str {
        match &self.pool {
            DbPool::Postgres(_) => "postgresql",
            DbPool::Sqlite(_) => "sqlite-wal",
        }
    }

    async fn run_migrations(&self) -> Result<()> {
        let ddl = match &self.pool {
            DbPool::Postgres(_) => PG_SCHEMA,
            DbPool::Sqlite(_) => SQLITE_SCHEMA,
        };
        for stmt in ddl.split(';') {
            let trimmed = stmt
                .lines()
                .filter(|line| !line.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n");
            let trimmed = trimmed.trim();
            if trimmed.is_empty() {
                continue;
            }
            self.execute_raw(trimmed).await?;
        }
        self.ensure_process_columns().await?;
        self.seed_default_sync_sources().await?;
        self.migrate_upstream_source_changes().await?;
        Ok(())
    }

    /// Adds local process attribution columns to `connection_records` in databases created by
    /// earlier releases (idempotent on both engines).
    async fn ensure_process_columns(&self) -> Result<()> {
        let cols = [
            ("process_pid", "BIGINT"),
            ("process_name", "TEXT"),
            ("process_exe", "TEXT"),
            ("process_cmdline", "TEXT"),
            ("process_user", "TEXT"),
        ];
        match &self.pool {
            DbPool::Postgres(_) => {
                for (c, ty) in cols {
                    self.execute_raw(&format!("ALTER TABLE connection_records ADD COLUMN IF NOT EXISTS {c} {ty}"))
                        .await?;
                }
            }
            DbPool::Sqlite(p) => {
                let existing: Vec<String> =
                    sqlx::query_scalar("SELECT name FROM pragma_table_info('connection_records')")
                        .fetch_all(p)
                        .await?;
                for (c, ty) in cols {
                    if !existing.iter().any(|e| e == c) {
                        let ty = if ty == "BIGINT" { "INTEGER" } else { ty };
                        self.execute_raw(&format!("ALTER TABLE connection_records ADD COLUMN {c} {ty}"))
                            .await?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Brings sync sources created by older releases in line with real upstream changes:
    /// abuse.ch retired its unauthenticated export URLs (HTTP 410 since 2026-10-21) and froze the
    /// SSLBL IP blacklist (last update 2025-01-03).
    async fn migrate_upstream_source_changes(&self) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let moves: [(&str, &str, &str, &str); 2] = [
            ("feed-urlhaus", "Abuse.ch URLhaus Recent Malware URLs", URLHAUS_EXPORT_URL, "urlhaus_csv"),
            (
                "feed-malwarebazaar",
                "Abuse.ch MalwareBazaar Recent Samples (48h)",
                MALWAREBAZAAR_EXPORT_URL,
                "malwarebazaar_csv",
            ),
        ];
        let sql = "UPDATE sync_sources SET name = $1, url = $2, format = $3, enabled = $4,
            current_status = 'idle', consecutive_failures = 0, last_error = NULL,
            etag = NULL, last_modified_header = NULL, next_scheduled_at = $5, updated_at = $5,
            license_notes = 'CC0 1.0 — requires a free abuse.ch Auth-Key (https://auth.abuse.ch/)'
            WHERE id = $6 AND url <> $2";
        for (id, name, url, fmt) in moves {
            match &self.pool {
                DbPool::Postgres(p) => {
                    sqlx::query(sql).bind(name).bind(url).bind(fmt).bind(true).bind(&now).bind(id).execute(p).await?;
                }
                DbPool::Sqlite(p) => {
                    sqlx::query(sql).bind(name).bind(url).bind(fmt).bind(true).bind(&now).bind(id).execute(p).await?;
                }
            }
        }
        let ssl_sql = "UPDATE sync_sources SET name = $1, enabled = $2, updated_at = $3 WHERE id = 'feed-sslbl' AND name <> $1";
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(ssl_sql).bind(SSLBL_DISCONTINUED_NAME).bind(false).bind(&now).execute(p).await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(ssl_sql).bind(SSLBL_DISCONTINUED_NAME).bind(false).bind(&now).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn execute_raw(&self, sql: &str) -> Result<u64> {
        match &self.pool {
            DbPool::Postgres(p) => {
                let res = sqlx::query(sql).execute(p).await?;
                Ok(res.rows_affected())
            }
            DbPool::Sqlite(p) => {
                let res = sqlx::query(sql).execute(p).await?;
                Ok(res.rows_affected())
            }
        }
    }

    /// Seeds official public datasets and scheduled maintenance jobs without inserting any synthetic intelligence.
    pub async fn seed_default_sync_sources(&self) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let ym = Utc::now().format("%Y-%m").to_string();

        let defaults: Vec<(&str, &str, &str, String, &str, bool, i64, &str, &str)> = vec![
            (
                "geoip-dbip-country",
                "DB-IP Lite Country (MMDB)",
                "geoip",
                format!("https://download.db-ip.com/free/dbip-country-lite-{ym}.mmdb.gz"),
                "mmdb_country_gz",
                true,
                86400,
                "IP Geolocation by DB-IP (https://db-ip.com)",
                "Creative Commons Attribution 4.0 International (CC BY 4.0)",
            ),
            (
                "geoip-dbip-asn",
                "DB-IP Lite ASN (MMDB)",
                "asn",
                format!("https://download.db-ip.com/free/dbip-asn-lite-{ym}.mmdb.gz"),
                "mmdb_asn_gz",
                true,
                86400,
                "IP ASN allocation by DB-IP (https://db-ip.com)",
                "Creative Commons Attribution 4.0 International (CC BY 4.0)",
            ),
            (
                "geoip-dbip-city",
                "DB-IP Lite City (MMDB: region, city, coordinates)",
                "geoip",
                format!("https://download.db-ip.com/free/dbip-city-lite-{ym}.mmdb.gz"),
                "mmdb_city_gz",
                true,
                86400,
                "IP Geolocation by DB-IP (https://db-ip.com)",
                "Creative Commons Attribution 4.0 International (CC BY 4.0)",
            ),
            (
                "feed-feodo-tracker",
                "Abuse.ch Feodo Tracker Botnet C2",
                "threat_feed",
                "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json".to_string(),
                "feodo_json",
                true,
                1800,
                "abuse.ch Feodo Tracker (https://feodotracker.abuse.ch)",
                "CC0 1.0 Universal Public Domain Dedication",
            ),
            (
                "feed-sslbl",
                SSLBL_DISCONTINUED_NAME,
                "threat_feed",
                "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv".to_string(),
                "sslbl_csv",
                false,
                1800,
                "abuse.ch SSL Blacklist (https://sslbl.abuse.ch)",
                "CC0 1.0 Universal Public Domain Dedication",
            ),
            (
                "feed-spamhaus-drop-v4",
                "Spamhaus DROP IPv4 Netblocks",
                "threat_feed",
                "https://www.spamhaus.org/drop/drop_v4.json".to_string(),
                "spamhaus_drop_json",
                true,
                43200,
                "The Spamhaus Project DROP List (https://www.spamhaus.org/drop/)",
                "Spamhaus Public DROP Non-Commercial / Authorized Operational Use Terms",
            ),
            (
                "feed-spamhaus-drop-v6",
                "Spamhaus DROP IPv6 Netblocks",
                "threat_feed",
                "https://www.spamhaus.org/drop/drop_v6.json".to_string(),
                "spamhaus_drop_json",
                true,
                43200,
                "The Spamhaus Project DROPv6 List (https://www.spamhaus.org/drop/)",
                "Spamhaus Public DROP Non-Commercial / Authorized Operational Use Terms",
            ),
            (
                "feed-emerging-threats",
                "Proofpoint Emerging Threats Compromised IPs",
                "threat_feed",
                "https://rules.emergingthreats.net/blockrules/compromised-ips.txt".to_string(),
                "ip_list_txt",
                true,
                3600,
                "Proofpoint Emerging Threats Open Ruleset",
                "BSD / Public Operational Threat Intelligence Feed",
            ),
            (
                "feed-cinsscore",
                "CINSscore CI Army Malicious IP List",
                "threat_feed",
                "https://cinsscore.com/list/ci-badguys.txt".to_string(),
                "ip_list_txt",
                true,
                3600,
                "Collective Intelligence Network Security (https://cinsscore.com)",
                "Public Security Community Intelligence Feed",
            ),
            (
                "feed-blocklist-de",
                "Blocklist.de Public Attackers Feed",
                "threat_feed",
                "https://lists.blocklist.de/lists/all.txt".to_string(),
                "ip_list_txt",
                true,
                3600,
                "Blocklist.de Fail2Ban Security Community (https://www.blocklist.de)",
                "Public Community Threat Intelligence Feed",
            ),
            (
                "feed-firehol-level1",
                "FireHOL Level 1 Public Netset",
                "threat_feed",
                "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset".to_string(),
                "ip_list_txt",
                true,
                21600,
                "FireHOL IP Lists (https://iplists.firehol.org)",
                "Public Aggregated Threat Netset",
            ),
            (
                "feed-urlhaus",
                "Abuse.ch URLhaus Recent Malware URLs",
                "threat_feed",
                URLHAUS_EXPORT_URL.to_string(),
                "urlhaus_csv",
                true,
                1800,
                "abuse.ch URLhaus (https://urlhaus.abuse.ch)",
                "CC0 1.0 — requires a free abuse.ch Auth-Key (https://auth.abuse.ch/)",
            ),
            (
                "feed-malwarebazaar",
                "Abuse.ch MalwareBazaar Recent Samples (48h)",
                "threat_feed",
                MALWAREBAZAAR_EXPORT_URL.to_string(),
                "malwarebazaar_csv",
                true,
                3600,
                "abuse.ch MalwareBazaar (https://bazaar.abuse.ch)",
                "CC0 1.0 — requires a free abuse.ch Auth-Key (https://auth.abuse.ch/)",
            ),
            (
                "analytics-python-engine",
                "Python Statistical & Anomaly Correlation Engine",
                "analytics",
                "internal://python-statistical-analytics".to_string(),
                "internal_job",
                true,
                300,
                "CyberTrace Internal Python Analytics Engine",
                "Internal Platform Service",
            ),
            (
                "maint-db-optimize",
                "Database Maintenance & Historical Rollup",
                "maintenance",
                "internal://database-maintenance".to_string(),
                "internal_job",
                true,
                21600,
                "CyberTrace Automated Storage Maintenance",
                "Internal Platform Service",
            ),
        ];

        let sql = "INSERT INTO sync_sources (
            id, name, category, url, format, enabled, interval_seconds,
            current_status, next_scheduled_at, attribution, license_notes, created_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'idle', $8, $9, $10, $11, $12)
        ON CONFLICT(id) DO NOTHING";

        for (id, name, cat, url, fmt, enabled, interval, attr, lic) in defaults {
            match &self.pool {
                DbPool::Postgres(p) => {
                    sqlx::query(sql)
                        .bind(id)
                        .bind(name)
                        .bind(cat)
                        .bind(&url)
                        .bind(fmt)
                        .bind(enabled)
                        .bind(interval)
                        .bind(&now)
                        .bind(attr)
                        .bind(lic)
                        .bind(&now)
                        .bind(&now)
                        .execute(p)
                        .await?;
                }
                DbPool::Sqlite(p) => {
                    sqlx::query(sql)
                        .bind(id)
                        .bind(name)
                        .bind(cat)
                        .bind(&url)
                        .bind(fmt)
                        .bind(enabled)
                        .bind(interval)
                        .bind(&now)
                        .bind(attr)
                        .bind(lic)
                        .bind(&now)
                        .bind(&now)
                        .execute(p)
                        .await?;
                }
            }
        }
        Ok(())
    }

    pub async fn list_sync_sources(&self) -> Result<Vec<SyncSource>> {
        let sql = "SELECT id, name, category, url, format, enabled, interval_seconds, etag,
            last_modified_header, dataset_version, checksum_sha256, current_status,
            last_success_at, last_attempt_at, next_scheduled_at, records_downloaded,
            records_processed, records_failed, consecutive_failures, last_error,
            attribution, license_notes, created_at, updated_at
            FROM sync_sources ORDER BY category ASC, name ASC";

        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_sync_source_pg(&r)).collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_sync_source_sq(&r)).collect())
            }
        }
    }

    pub async fn get_sync_source(&self, id: &str) -> Result<Option<SyncSource>> {
        let sql = "SELECT id, name, category, url, format, enabled, interval_seconds, etag,
            last_modified_header, dataset_version, checksum_sha256, current_status,
            last_success_at, last_attempt_at, next_scheduled_at, records_downloaded,
            records_processed, records_failed, consecutive_failures, last_error,
            attribution, license_notes, created_at, updated_at
            FROM sync_sources WHERE id = $1";
        match &self.pool {
            DbPool::Postgres(p) => {
                let row = sqlx::query(sql).bind(id).fetch_optional(p).await?;
                Ok(row.map(|r| decode_sync_source_pg(&r)))
            }
            DbPool::Sqlite(p) => {
                let row = sqlx::query(sql).bind(id).fetch_optional(p).await?;
                Ok(row.map(|r| decode_sync_source_sq(&r)))
            }
        }
    }

    pub async fn add_custom_sync_source(&self, src: &SyncSource) -> Result<()> {
        let sql = "INSERT INTO sync_sources (
            id, name, category, url, format, enabled, interval_seconds,
            current_status, next_scheduled_at, attribution, license_notes, created_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)";
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(&src.id)
                    .bind(&src.name)
                    .bind(&src.category)
                    .bind(&src.url)
                    .bind(&src.format)
                    .bind(src.enabled)
                    .bind(src.interval_seconds)
                    .bind(&src.current_status)
                    .bind(&src.next_scheduled_at)
                    .bind(&src.attribution)
                    .bind(&src.license_notes)
                    .bind(&src.created_at)
                    .bind(&src.updated_at)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&src.id)
                    .bind(&src.name)
                    .bind(&src.category)
                    .bind(&src.url)
                    .bind(&src.format)
                    .bind(src.enabled)
                    .bind(src.interval_seconds)
                    .bind(&src.current_status)
                    .bind(&src.next_scheduled_at)
                    .bind(&src.attribution)
                    .bind(&src.license_notes)
                    .bind(&src.created_at)
                    .bind(&src.updated_at)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn update_sync_source_config(
        &self,
        id: &str,
        enabled: bool,
        interval_seconds: i64,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let sql =
            "UPDATE sync_sources SET enabled = $1, interval_seconds = $2, updated_at = $3 WHERE id = $4";
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(enabled)
                    .bind(interval_seconds.max(60))
                    .bind(&now)
                    .bind(id)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(enabled)
                    .bind(interval_seconds.max(60))
                    .bind(&now)
                    .bind(id)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn mark_sync_started(&self, source_id: &str) -> Result<String> {
        let run_id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let upd = "UPDATE sync_sources SET current_status = 'running', last_attempt_at = $1, updated_at = $1 WHERE id = $2";
        let ins = "INSERT INTO sync_runs (id, source_id, started_at, status) VALUES ($1, $2, $3, 'running')";
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(upd).bind(&now).bind(source_id).execute(p).await?;
                sqlx::query(ins)
                    .bind(&run_id)
                    .bind(source_id)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(upd).bind(&now).bind(source_id).execute(p).await?;
                sqlx::query(ins)
                    .bind(&run_id)
                    .bind(source_id)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
        }
        Ok(run_id)
    }

    /// Records that a source cannot run until the operator supplies credentials. This is neither a
    /// success nor a failure, so failure counters and backoff are left untouched.
    pub async fn mark_sync_awaiting_credentials(
        &self,
        source_id: &str,
        message: &str,
        next_scheduled_at: &str,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let sql = "UPDATE sync_sources SET current_status = 'awaiting_credentials', last_error = $1,
            last_attempt_at = $2, next_scheduled_at = $3, updated_at = $2 WHERE id = $4";
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql).bind(message).bind(&now).bind(next_scheduled_at).bind(source_id).execute(p).await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(message).bind(&now).bind(next_scheduled_at).bind(source_id).execute(p).await?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn mark_sync_finished(
        &self,
        run_id: &str,
        source_id: &str,
        url_override: Option<&str>,
        status: &str,
        records_downloaded: i64,
        records_processed: i64,
        records_duplicate: i64,
        records_failed: i64,
        etag: Option<&str>,
        last_modified: Option<&str>,
        checksum_sha256: Option<&str>,
        dataset_version: Option<&str>,
        http_status: Option<i32>,
        duration_ms: i64,
        next_scheduled_at: &str,
        error_details: Option<&str>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let is_ok = status == "succeeded" || status == "up_to_date";

        let run_sql = "UPDATE sync_runs SET
            finished_at = $1, status = $2, records_downloaded = $3, records_processed = $4,
            records_duplicate = $5, records_failed = $6, checksum_sha256 = $7,
            dataset_version = $8, http_status = $9, duration_ms = $10, error_details = $11
            WHERE id = $12";

        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(run_sql)
                    .bind(&now)
                    .bind(status)
                    .bind(records_downloaded)
                    .bind(records_processed)
                    .bind(records_duplicate)
                    .bind(records_failed)
                    .bind(checksum_sha256)
                    .bind(dataset_version)
                    .bind(http_status)
                    .bind(duration_ms)
                    .bind(error_details)
                    .bind(run_id)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(run_sql)
                    .bind(&now)
                    .bind(status)
                    .bind(records_downloaded)
                    .bind(records_processed)
                    .bind(records_duplicate)
                    .bind(records_failed)
                    .bind(checksum_sha256)
                    .bind(dataset_version)
                    .bind(http_status)
                    .bind(duration_ms)
                    .bind(error_details)
                    .bind(run_id)
                    .execute(p)
                    .await?;
            }
        }

        if is_ok {
            let src_sql = "UPDATE sync_sources SET
                url = COALESCE($1, url),
                current_status = $2,
                last_success_at = $3,
                next_scheduled_at = $4,
                records_downloaded = CASE WHEN $5 > 0 THEN $5 ELSE records_downloaded END,
                records_processed = CASE WHEN $6 > 0 THEN $6 ELSE records_processed END,
                records_failed = $7,
                consecutive_failures = 0,
                last_error = NULL,
                etag = COALESCE($8, etag),
                last_modified_header = COALESCE($9, last_modified_header),
                checksum_sha256 = COALESCE($10, checksum_sha256),
                dataset_version = COALESCE($11, dataset_version),
                updated_at = $3
                WHERE id = $12";
            match &self.pool {
                DbPool::Postgres(p) => {
                    sqlx::query(src_sql)
                        .bind(url_override)
                        .bind(status)
                        .bind(&now)
                        .bind(next_scheduled_at)
                        .bind(records_downloaded)
                        .bind(records_processed)
                        .bind(records_failed)
                        .bind(etag)
                        .bind(last_modified)
                        .bind(checksum_sha256)
                        .bind(dataset_version)
                        .bind(source_id)
                        .execute(p)
                        .await?;
                }
                DbPool::Sqlite(p) => {
                    sqlx::query(src_sql)
                        .bind(url_override)
                        .bind(status)
                        .bind(&now)
                        .bind(next_scheduled_at)
                        .bind(records_downloaded)
                        .bind(records_processed)
                        .bind(records_failed)
                        .bind(etag)
                        .bind(last_modified)
                        .bind(checksum_sha256)
                        .bind(dataset_version)
                        .bind(source_id)
                        .execute(p)
                        .await?;
                }
            }
        } else {
            let src_sql = "UPDATE sync_sources SET
                current_status = $1,
                next_scheduled_at = $2,
                records_failed = records_failed + $3,
                consecutive_failures = consecutive_failures + 1,
                last_error = $4,
                updated_at = $5
                WHERE id = $6";
            match &self.pool {
                DbPool::Postgres(p) => {
                    sqlx::query(src_sql)
                        .bind(status)
                        .bind(next_scheduled_at)
                        .bind(records_failed.max(1))
                        .bind(error_details)
                        .bind(&now)
                        .bind(source_id)
                        .execute(p)
                        .await?;
                }
                DbPool::Sqlite(p) => {
                    sqlx::query(src_sql)
                        .bind(status)
                        .bind(next_scheduled_at)
                        .bind(records_failed.max(1))
                        .bind(error_details)
                        .bind(&now)
                        .bind(source_id)
                        .execute(p)
                        .await?;
                }
            }
        }
        Ok(())
    }

    pub async fn list_recent_sync_runs(&self, limit: i64) -> Result<Vec<SyncRun>> {
        let sql = "SELECT id, source_id, started_at, finished_at, status, records_downloaded,
            records_processed, records_duplicate, records_failed, checksum_sha256,
            dataset_version, http_status, duration_ms, error_details
            FROM sync_runs ORDER BY started_at DESC LIMIT $1";
        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql).bind(limit).fetch_all(p).await?;
                Ok(rows
                    .into_iter()
                    .map(|r| SyncRun {
                        id: r.get("id"),
                        source_id: r.get("source_id"),
                        started_at: r.get("started_at"),
                        finished_at: r.get("finished_at"),
                        status: r.get("status"),
                        records_downloaded: r.get("records_downloaded"),
                        records_processed: r.get("records_processed"),
                        records_duplicate: r.get("records_duplicate"),
                        records_failed: r.get("records_failed"),
                        checksum_sha256: r.get("checksum_sha256"),
                        dataset_version: r.get("dataset_version"),
                        http_status: r.get("http_status"),
                        duration_ms: r.get("duration_ms"),
                        error_details: r.get("error_details"),
                    })
                    .collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).bind(limit).fetch_all(p).await?;
                Ok(rows
                    .into_iter()
                    .map(|r| SyncRun {
                        id: r.get("id"),
                        source_id: r.get("source_id"),
                        started_at: r.get("started_at"),
                        finished_at: r.get("finished_at"),
                        status: r.get("status"),
                        records_downloaded: r.get("records_downloaded"),
                        records_processed: r.get("records_processed"),
                        records_duplicate: r.get("records_duplicate"),
                        records_failed: r.get("records_failed"),
                        checksum_sha256: r.get("checksum_sha256"),
                        dataset_version: r.get("dataset_version"),
                        http_status: r.get("http_status"),
                        duration_ms: r.get("duration_ms"),
                        error_details: r.get("error_details"),
                    })
                    .collect())
            }
        }
    }

    /// Deduplicates and upserts validated threat intelligence records in batches while preserving
    /// `first_seen` history and recording state transitions in `threat_indicator_history`.
    pub async fn upsert_threat_indicators(
        &self,
        records: &[ThreatIndicator],
    ) -> Result<UpsertFeedStats> {
        let mut stats = UpsertFeedStats::default();
        if records.is_empty() {
            return Ok(stats);
        }

        let check_sql = "SELECT record_hash, is_active FROM threat_indicators WHERE indicator = $1 AND source_id = $2 AND indicator_type = $3";
        let upsert_sql = "INSERT INTO threat_indicators (
            id, indicator, indicator_type, ip_version, source_id, source_name,
            threat_category, malware_family, confidence, severity, first_seen, last_seen,
            source_reported_at, sighting_count, tags_json, reference_url, raw_attribution,
            record_hash, is_active
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
        ON CONFLICT(indicator, source_id, indicator_type) DO UPDATE SET
            last_seen = excluded.last_seen,
            confidence = excluded.confidence,
            severity = excluded.severity,
            malware_family = COALESCE(excluded.malware_family, threat_indicators.malware_family),
            tags_json = excluded.tags_json,
            record_hash = excluded.record_hash,
            sighting_count = threat_indicators.sighting_count + 1,
            is_active = excluded.is_active";

        let hist_sql = "INSERT INTO threat_indicator_history (id, indicator, source_id, event_type, observed_at, snapshot_json)
            VALUES ($1, $2, $3, $4, $5, $6)";

        match &self.pool {
            DbPool::Postgres(p) => {
                let mut tx = p.begin().await?;
                for rec in records {
                    stats.processed += 1;
                    let existing: Option<(String, bool)> = sqlx::query_as(check_sql)
                        .bind(&rec.indicator)
                        .bind(&rec.source_id)
                        .bind(&rec.indicator_type)
                        .fetch_optional(&mut *tx)
                        .await?;

                    if matches!(&existing, Some((h, true)) if h == &rec.record_hash) {
                        stats.unchanged_duplicates += 1;
                        continue;
                    }
                    let evt = match &existing {
                        Some((_, false)) => "relisted",
                        Some(_) => "updated",
                        None => "added",
                    };
                    let tags_json = serde_json::to_string(&rec.tags).unwrap_or_else(|_| "[]".into());
                    sqlx::query(upsert_sql)
                        .bind(&rec.id)
                        .bind(&rec.indicator)
                        .bind(&rec.indicator_type)
                        .bind(&rec.ip_version)
                        .bind(&rec.source_id)
                        .bind(&rec.source_name)
                        .bind(&rec.threat_category)
                        .bind(&rec.malware_family)
                        .bind(rec.confidence)
                        .bind(&rec.severity)
                        .bind(&rec.first_seen)
                        .bind(&rec.last_seen)
                        .bind(&rec.source_reported_at)
                        .bind(rec.sighting_count)
                        .bind(&tags_json)
                        .bind(&rec.reference_url)
                        .bind(&rec.raw_attribution)
                        .bind(&rec.record_hash)
                        .bind(rec.is_active)
                        .execute(&mut *tx)
                        .await?;

                    let snap = serde_json::to_string(rec).unwrap_or_else(|_| "{}".into());
                    sqlx::query(hist_sql)
                        .bind(Uuid::new_v4().to_string())
                        .bind(&rec.indicator)
                        .bind(&rec.source_id)
                        .bind(evt)
                        .bind(&rec.last_seen)
                        .bind(snap)
                        .execute(&mut *tx)
                        .await?;
                    stats.inserted_or_updated += 1;
                }
                tx.commit().await?;
            }
            DbPool::Sqlite(p) => {
                // Chunk into 250-row micro-transactions so SQLite writers never starve live monitoring or API queries
                for chunk in records.chunks(250) {
                    {
                        let _guard = self.sqlite_write_lock.lock().await;
                        // IMMEDIATE acquires the RESERVED lock up-front so the read-then-write
                        // pattern below can never hit SQLITE_BUSY_SNAPSHOT ("database is locked").
                        let mut tx = p.begin_with("BEGIN IMMEDIATE").await?;
                        for rec in chunk {
                            stats.processed += 1;
                            let existing: Option<(String, bool)> = sqlx::query_as(check_sql)
                                .bind(&rec.indicator)
                                .bind(&rec.source_id)
                                .bind(&rec.indicator_type)
                                .fetch_optional(&mut *tx)
                                .await?;

                            if matches!(&existing, Some((h, true)) if h == &rec.record_hash) {
                                stats.unchanged_duplicates += 1;
                                continue;
                            }
                            let evt = match &existing {
                        Some((_, false)) => "relisted",
                        Some(_) => "updated",
                        None => "added",
                    };
                            let tags_json = serde_json::to_string(&rec.tags).unwrap_or_else(|_| "[]".into());
                            sqlx::query(upsert_sql)
                                .bind(&rec.id)
                                .bind(&rec.indicator)
                                .bind(&rec.indicator_type)
                                .bind(&rec.ip_version)
                                .bind(&rec.source_id)
                                .bind(&rec.source_name)
                                .bind(&rec.threat_category)
                                .bind(&rec.malware_family)
                                .bind(rec.confidence)
                                .bind(&rec.severity)
                                .bind(&rec.first_seen)
                                .bind(&rec.last_seen)
                                .bind(&rec.source_reported_at)
                                .bind(rec.sighting_count)
                                .bind(&tags_json)
                                .bind(&rec.reference_url)
                                .bind(&rec.raw_attribution)
                                .bind(&rec.record_hash)
                                .bind(rec.is_active)
                                .execute(&mut *tx)
                                .await?;

                            let snap = serde_json::to_string(rec).unwrap_or_else(|_| "{}".into());
                            sqlx::query(hist_sql)
                                .bind(Uuid::new_v4().to_string())
                                .bind(&rec.indicator)
                                .bind(&rec.source_id)
                                .bind(evt)
                                .bind(&rec.last_seen)
                                .bind(snap)
                                .execute(&mut *tx)
                                .await?;
                            stats.inserted_or_updated += 1;
                        }
                        tx.commit().await?;
                    }
                    tokio::task::yield_now().await;
                }
            }
        }
        Ok(stats)
    }

    /// Reconciles a full-snapshot feed against the indicators it currently publishes:
    /// indicators the provider has delisted are marked inactive (with a `delisted` history entry)
    /// so they stop producing alerts, and `last_seen` is refreshed for indicators still listed when
    /// the provider publishes no per-entry timestamp. Returns the number of delisted indicators.
    pub async fn reconcile_feed_snapshot(
        &self,
        source_id: &str,
        present: &[(String, String)],
        touch_last_seen: bool,
    ) -> Result<i64> {
        if present.is_empty() {
            // An empty snapshot is far more likely an upstream outage than a real mass delisting.
            return Ok(0);
        }
        let now = Utc::now().to_rfc3339();
        let stale_sql = "SELECT indicator, indicator_type FROM threat_indicators t
            WHERE t.source_id = $1 AND t.is_active = $2 AND NOT EXISTS (
                SELECT 1 FROM feed_snapshot_present f
                WHERE f.indicator = t.indicator AND f.indicator_type = t.indicator_type)";
        let deactivate_sql = "UPDATE threat_indicators SET is_active = $1
            WHERE source_id = $2 AND indicator = $3 AND indicator_type = $4";
        let hist_sql = "INSERT INTO threat_indicator_history (id, indicator, source_id, event_type, observed_at, snapshot_json)
            VALUES ($1, $2, $3, 'delisted', $4, $5)";
        let touch_sql = "UPDATE threat_indicators SET last_seen = $1 WHERE source_id = $2 AND is_active = $3
            AND EXISTS (SELECT 1 FROM feed_snapshot_present f
                WHERE f.indicator = threat_indicators.indicator AND f.indicator_type = threat_indicators.indicator_type)";

        macro_rules! reconcile_body {
            ($tx:expr) => {{
                for chunk in present.chunks(400) {
                    let mut sql = String::from(
                        "INSERT INTO feed_snapshot_present (indicator, indicator_type) VALUES ",
                    );
                    for i in 0..chunk.len() {
                        if i > 0 {
                            sql.push(',');
                        }
                        sql.push_str(&format!("(${}, ${})", i * 2 + 1, i * 2 + 2));
                    }
                    sql.push_str(" ON CONFLICT (indicator, indicator_type) DO NOTHING");
                    let mut q = sqlx::query(&sql);
                    for (ind, ty) in chunk {
                        q = q.bind(ind).bind(ty);
                    }
                    // Feeds may list an indicator twice; the primary key keeps lookups indexed.
                    q.execute(&mut *$tx).await?;
                }
                let stale: Vec<(String, String)> = sqlx::query_as(stale_sql)
                    .bind(source_id)
                    .bind(true)
                    .fetch_all(&mut *$tx)
                    .await?;
                for (ind, ty) in &stale {
                    sqlx::query(deactivate_sql)
                        .bind(false)
                        .bind(source_id)
                        .bind(ind)
                        .bind(ty)
                        .execute(&mut *$tx)
                        .await?;
                    sqlx::query(hist_sql)
                        .bind(Uuid::new_v4().to_string())
                        .bind(ind)
                        .bind(source_id)
                        .bind(&now)
                        .bind(json!({ "indicator_type": ty, "reason": "no longer published by provider" }).to_string())
                        .execute(&mut *$tx)
                        .await?;
                }
                if touch_last_seen {
                    sqlx::query(touch_sql)
                        .bind(&now)
                        .bind(source_id)
                        .bind(true)
                        .execute(&mut *$tx)
                        .await?;
                }
                stale.len() as i64
            }};
        }

        let delisted = match &self.pool {
            DbPool::Postgres(p) => {
                let mut tx = p.begin().await?;
                sqlx::query("CREATE TEMP TABLE feed_snapshot_present (indicator TEXT NOT NULL, indicator_type TEXT NOT NULL, PRIMARY KEY (indicator, indicator_type)) ON COMMIT DROP")
                    .execute(&mut *tx)
                    .await?;
                let n = reconcile_body!(tx);
                tx.commit().await?;
                n
            }
            DbPool::Sqlite(p) => {
                let _guard = self.sqlite_write_lock.lock().await;
                let mut tx = p.begin_with("BEGIN IMMEDIATE").await?;
                // Recreate each time: a table left by an older build may lack the primary key.
                sqlx::query("DROP TABLE IF EXISTS temp.feed_snapshot_present")
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("CREATE TEMP TABLE feed_snapshot_present (indicator TEXT NOT NULL, indicator_type TEXT NOT NULL, PRIMARY KEY (indicator, indicator_type))")
                    .execute(&mut *tx)
                    .await?;
                let n = reconcile_body!(tx);
                sqlx::query("DELETE FROM feed_snapshot_present").execute(&mut *tx).await?;
                tx.commit().await?;
                n
            }
        };
        Ok(delisted)
    }

    pub async fn find_exact_threat_indicators(&self, indicator: &str) -> Result<Vec<ThreatIndicator>> {
        let sql = "SELECT id, indicator, indicator_type, ip_version, source_id, source_name,
            threat_category, malware_family, confidence, severity, first_seen, last_seen,
            source_reported_at, sighting_count, tags_json, reference_url, raw_attribution,
            record_hash, is_active
            FROM threat_indicators WHERE indicator = $1 AND is_active = $2 ORDER BY confidence DESC";
        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql).bind(indicator).bind(true).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_threat_pg(&r)).collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).bind(indicator).bind(true).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_threat_sq(&r)).collect())
            }
        }
    }

    pub async fn load_active_cidr_indicators(&self) -> Result<Vec<ThreatIndicator>> {
        let sql = "SELECT id, indicator, indicator_type, ip_version, source_id, source_name,
            threat_category, malware_family, confidence, severity, first_seen, last_seen,
            source_reported_at, sighting_count, tags_json, reference_url, raw_attribution,
            record_hash, is_active
            FROM threat_indicators WHERE indicator_type = 'cidr' AND is_active = $1";
        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql).bind(true).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_threat_pg(&r)).collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).bind(true).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_threat_sq(&r)).collect())
            }
        }
    }

    pub async fn load_active_indicators_of_type(&self, indicator_type: &str) -> Result<Vec<ThreatIndicator>> {
        let sql = "SELECT id, indicator, indicator_type, ip_version, source_id, source_name,
            threat_category, malware_family, confidence, severity, first_seen, last_seen,
            source_reported_at, sighting_count, tags_json, reference_url, raw_attribution,
            record_hash, is_active
            FROM threat_indicators WHERE indicator_type = $2 AND is_active = $1";
        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql).bind(true).bind(indicator_type).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_threat_pg(&r)).collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).bind(true).bind(indicator_type).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_threat_sq(&r)).collect())
            }
        }
    }

    /// Every active single-IP threat indicator (all sources), for the attacker index.
    pub async fn list_active_ip_indicators(&self) -> Result<Vec<ThreatIndicator>> {
        let sql = "SELECT id, indicator, indicator_type, ip_version, source_id, source_name,
            threat_category, malware_family, confidence, severity, first_seen, last_seen,
            source_reported_at, sighting_count, tags_json, reference_url, raw_attribution,
            record_hash, is_active
            FROM threat_indicators
            WHERE indicator_type = $1 AND is_active = $2";
        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql).bind("ip").bind(true).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_threat_pg(&r)).collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).bind("ip").bind(true).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_threat_sq(&r)).collect())
            }
        }
    }

    /// Every IP this sensor has itself observed (ip_records), to flag attackers that touched us.
    pub async fn list_observed_ip_set(&self) -> Result<std::collections::HashSet<String>> {
        // Only IPs with real flows: an analyst merely investigating an IP also creates a row.
        let sql = "SELECT ip FROM ip_records WHERE total_connections > $1";
        let ips: Vec<String> = match &self.pool {
            DbPool::Postgres(p) => sqlx::query_scalar(sql).bind(0i64).fetch_all(p).await?,
            DbPool::Sqlite(p) => sqlx::query_scalar(sql).bind(0i64).fetch_all(p).await?,
        };
        Ok(ips.into_iter().collect())
    }

    /// Every active indicator row for one IP (all sources), for the attacker dossier.
    pub async fn indicators_for_ip(&self, ip: &str) -> Result<Vec<ThreatIndicator>> {
        let sql = "SELECT id, indicator, indicator_type, ip_version, source_id, source_name,
            threat_category, malware_family, confidence, severity, first_seen, last_seen,
            source_reported_at, sighting_count, tags_json, reference_url, raw_attribution,
            record_hash, is_active
            FROM threat_indicators WHERE indicator = $1 ORDER BY last_seen DESC";
        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql).bind(ip).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_threat_pg(&r)).collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).bind(ip).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_threat_sq(&r)).collect())
            }
        }
    }

    pub async fn search_threat_indicators(
        &self,
        query: Option<&str>,
        category: Option<&str>,
        source_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<ThreatIndicator>> {
        let q_pat = format!("%{}%", query.unwrap_or("").trim());
        let cat = category.unwrap_or("").trim().to_string();
        let src = source_id.unwrap_or("").trim().to_string();

        let sql = "SELECT id, indicator, indicator_type, ip_version, source_id, source_name,
            threat_category, malware_family, confidence, severity, first_seen, last_seen,
            source_reported_at, sighting_count, tags_json, reference_url, raw_attribution,
            record_hash, is_active
            FROM threat_indicators
            WHERE ($1 = '%%' OR indicator LIKE $1 OR COALESCE(malware_family, '') LIKE $1)
              AND ($2 = '' OR threat_category = $2)
              AND ($3 = '' OR source_id = $3)
            ORDER BY last_seen DESC LIMIT $4";

        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql)
                    .bind(&q_pat)
                    .bind(&cat)
                    .bind(&src)
                    .bind(limit)
                    .fetch_all(p)
                    .await?;
                Ok(rows.into_iter().map(|r| decode_threat_pg(&r)).collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql)
                    .bind(&q_pat)
                    .bind(&cat)
                    .bind(&src)
                    .bind(limit)
                    .fetch_all(p)
                    .await?;
                Ok(rows.into_iter().map(|r| decode_threat_sq(&r)).collect())
            }
        }
    }

    pub async fn upsert_ip_record(&self, rec: &IpRecord) -> Result<()> {
        let proto_json = serde_json::to_string(&rec.protocol_distribution).unwrap_or_else(|_| "{}".into());
        let factors_json = serde_json::to_string(&rec.risk_factors).unwrap_or_else(|_| "[]".into());
        let sources_json = serde_json::to_string(&rec.data_sources).unwrap_or_else(|_| "[]".into());

        let sql = "INSERT INTO ip_records (
            ip, ip_version, scope, country_iso, country_name, region, city,
            latitude, longitude, asn, asn_str, isp, organization, network_range,
            first_observed, last_observed, total_connections, inbound_connections,
            outbound_connections, inbound_bytes, outbound_bytes, total_bytes,
            protocol_distribution_json, reputation_status, risk_score, risk_factors_json,
            threat_match_count, data_sources_json, geo_dataset_version, last_updated
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
            $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26,
            $27, $28, $29, $30
        ) ON CONFLICT(ip) DO UPDATE SET
            country_iso = COALESCE(excluded.country_iso, ip_records.country_iso),
            country_name = COALESCE(excluded.country_name, ip_records.country_name),
            region = COALESCE(excluded.region, ip_records.region),
            city = COALESCE(excluded.city, ip_records.city),
            latitude = COALESCE(excluded.latitude, ip_records.latitude),
            longitude = COALESCE(excluded.longitude, ip_records.longitude),
            asn = COALESCE(excluded.asn, ip_records.asn),
            asn_str = COALESCE(excluded.asn_str, ip_records.asn_str),
            isp = COALESCE(excluded.isp, ip_records.isp),
            organization = COALESCE(excluded.organization, ip_records.organization),
            network_range = COALESCE(excluded.network_range, ip_records.network_range),
            last_observed = excluded.last_observed,
            total_connections = excluded.total_connections,
            inbound_connections = excluded.inbound_connections,
            outbound_connections = excluded.outbound_connections,
            inbound_bytes = excluded.inbound_bytes,
            outbound_bytes = excluded.outbound_bytes,
            total_bytes = excluded.total_bytes,
            protocol_distribution_json = excluded.protocol_distribution_json,
            reputation_status = excluded.reputation_status,
            risk_score = excluded.risk_score,
            risk_factors_json = excluded.risk_factors_json,
            threat_match_count = excluded.threat_match_count,
            data_sources_json = excluded.data_sources_json,
            geo_dataset_version = COALESCE(excluded.geo_dataset_version, ip_records.geo_dataset_version),
            last_updated = excluded.last_updated";

        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(&rec.ip)
                    .bind(&rec.ip_version)
                    .bind(&rec.scope)
                    .bind(&rec.country_iso)
                    .bind(&rec.country_name)
                    .bind(&rec.region)
                    .bind(&rec.city)
                    .bind(rec.latitude)
                    .bind(rec.longitude)
                    .bind(rec.asn)
                    .bind(&rec.asn_str)
                    .bind(&rec.isp)
                    .bind(&rec.organization)
                    .bind(&rec.network_range)
                    .bind(&rec.first_observed)
                    .bind(&rec.last_observed)
                    .bind(rec.total_connections)
                    .bind(rec.inbound_connections)
                    .bind(rec.outbound_connections)
                    .bind(rec.inbound_bytes)
                    .bind(rec.outbound_bytes)
                    .bind(rec.total_bytes)
                    .bind(&proto_json)
                    .bind(&rec.reputation_status)
                    .bind(rec.risk_score)
                    .bind(&factors_json)
                    .bind(rec.threat_match_count)
                    .bind(&sources_json)
                    .bind(&rec.geo_dataset_version)
                    .bind(&rec.last_updated)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&rec.ip)
                    .bind(&rec.ip_version)
                    .bind(&rec.scope)
                    .bind(&rec.country_iso)
                    .bind(&rec.country_name)
                    .bind(&rec.region)
                    .bind(&rec.city)
                    .bind(rec.latitude)
                    .bind(rec.longitude)
                    .bind(rec.asn)
                    .bind(&rec.asn_str)
                    .bind(&rec.isp)
                    .bind(&rec.organization)
                    .bind(&rec.network_range)
                    .bind(&rec.first_observed)
                    .bind(&rec.last_observed)
                    .bind(rec.total_connections)
                    .bind(rec.inbound_connections)
                    .bind(rec.outbound_connections)
                    .bind(rec.inbound_bytes)
                    .bind(rec.outbound_bytes)
                    .bind(rec.total_bytes)
                    .bind(&proto_json)
                    .bind(&rec.reputation_status)
                    .bind(rec.risk_score)
                    .bind(&factors_json)
                    .bind(rec.threat_match_count)
                    .bind(&sources_json)
                    .bind(&rec.geo_dataset_version)
                    .bind(&rec.last_updated)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn get_ip_record(&self, ip: &str) -> Result<Option<IpRecord>> {
        let sql = "SELECT * FROM ip_records WHERE ip = $1";
        match &self.pool {
            DbPool::Postgres(p) => {
                let row = sqlx::query(sql).bind(ip).fetch_optional(p).await?;
                Ok(row.map(|r| decode_ip_record_pg(&r)))
            }
            DbPool::Sqlite(p) => {
                let row = sqlx::query(sql).bind(ip).fetch_optional(p).await?;
                Ok(row.map(|r| decode_ip_record_sq(&r)))
            }
        }
    }

    pub async fn list_ip_records(
        &self,
        search: Option<&str>,
        country_iso: Option<&str>,
        reputation: Option<&str>,
        limit: i64,
    ) -> Result<Vec<IpRecord>> {
        let q = format!("%{}%", search.unwrap_or("").trim());
        let c = country_iso.unwrap_or("").trim().to_ascii_uppercase();
        let rep = reputation.unwrap_or("").trim().to_string();

        let sql = "SELECT * FROM ip_records
            WHERE ($1 = '%%' OR ip LIKE $1 OR COALESCE(organization, '') LIKE $1 OR COALESCE(asn_str, '') LIKE $1)
              AND ($2 = '' OR COALESCE(country_iso, '') = $2)
              AND ($3 = '' OR reputation_status = $3)
            ORDER BY risk_score DESC, last_observed DESC LIMIT $4";

        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql)
                    .bind(&q)
                    .bind(&c)
                    .bind(&rep)
                    .bind(limit)
                    .fetch_all(p)
                    .await?;
                Ok(rows.into_iter().map(|r| decode_ip_record_pg(&r)).collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql)
                    .bind(&q)
                    .bind(&c)
                    .bind(&rep)
                    .bind(limit)
                    .fetch_all(p)
                    .await?;
                Ok(rows.into_iter().map(|r| decode_ip_record_sq(&r)).collect())
            }
        }
    }

    pub async fn list_ip_policies(&self) -> Result<Vec<IpPolicy>> {
        let sql = "SELECT id, target, list_type, reason, created_by, expires_at, created_at FROM ip_policies ORDER BY created_at DESC";
        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql).fetch_all(p).await?;
                Ok(rows
                    .into_iter()
                    .map(|r| IpPolicy {
                        id: r.get("id"),
                        target: r.get("target"),
                        list_type: r.get("list_type"),
                        reason: r.get("reason"),
                        created_by: r.get("created_by"),
                        expires_at: r.get("expires_at"),
                        created_at: r.get("created_at"),
                    })
                    .collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).fetch_all(p).await?;
                Ok(rows
                    .into_iter()
                    .map(|r| IpPolicy {
                        id: r.get("id"),
                        target: r.get("target"),
                        list_type: r.get("list_type"),
                        reason: r.get("reason"),
                        created_by: r.get("created_by"),
                        expires_at: r.get("expires_at"),
                        created_at: r.get("created_at"),
                    })
                    .collect())
            }
        }
    }

    pub async fn upsert_ip_policy(&self, policy: &IpPolicy) -> Result<()> {
        let sql = "INSERT INTO ip_policies (id, target, list_type, reason, created_by, expires_at, created_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT(target) DO UPDATE SET
            list_type = excluded.list_type,
            reason = excluded.reason,
            created_by = excluded.created_by,
            expires_at = excluded.expires_at";
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(&policy.id)
                    .bind(&policy.target)
                    .bind(&policy.list_type)
                    .bind(&policy.reason)
                    .bind(&policy.created_by)
                    .bind(&policy.expires_at)
                    .bind(&policy.created_at)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&policy.id)
                    .bind(&policy.target)
                    .bind(&policy.list_type)
                    .bind(&policy.reason)
                    .bind(&policy.created_by)
                    .bind(&policy.expires_at)
                    .bind(&policy.created_at)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn delete_ip_policy(&self, id: &str) -> Result<()> {
        let sql = "DELETE FROM ip_policies WHERE id = $1";
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql).bind(id).execute(p).await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql).bind(id).execute(p).await?;
            }
        }
        Ok(())
    }

    pub async fn insert_connection_record(&self, conn: &ConnectionRecord) -> Result<()> {
        let sql = "INSERT INTO connection_records (
            id, observed_at, interface_name, capture_mode, src_ip, src_port,
            src_country_iso, src_asn, dst_ip, dst_port, dst_country_iso, dst_asn,
            ip_version, protocol, direction, tcp_flags, icmp_type, icmp_code,
            dns_qname, dns_qtype, dns_rcode, packet_count, byte_count,
            connection_state, risk_score, is_suspicious,
            process_pid, process_name, process_exe, process_cmdline, process_user
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
            $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26,
            $27, $28, $29, $30, $31
        )";

        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(&conn.id)
                    .bind(&conn.observed_at)
                    .bind(&conn.interface_name)
                    .bind(&conn.capture_mode)
                    .bind(&conn.src_ip)
                    .bind(conn.src_port as i32)
                    .bind(&conn.src_country_iso)
                    .bind(&conn.src_asn)
                    .bind(&conn.dst_ip)
                    .bind(conn.dst_port as i32)
                    .bind(&conn.dst_country_iso)
                    .bind(&conn.dst_asn)
                    .bind(&conn.ip_version)
                    .bind(&conn.protocol)
                    .bind(&conn.direction)
                    .bind(&conn.tcp_flags)
                    .bind(conn.icmp_type.map(|v| v as i32))
                    .bind(conn.icmp_code.map(|v| v as i32))
                    .bind(&conn.dns_qname)
                    .bind(&conn.dns_qtype)
                    .bind(&conn.dns_rcode)
                    .bind(conn.packet_count)
                    .bind(conn.byte_count)
                    .bind(&conn.connection_state)
                    .bind(conn.risk_score)
                    .bind(conn.is_suspicious)
                    .bind(conn.process_pid)
                    .bind(&conn.process_name)
                    .bind(&conn.process_exe)
                    .bind(&conn.process_cmdline)
                    .bind(&conn.process_user)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&conn.id)
                    .bind(&conn.observed_at)
                    .bind(&conn.interface_name)
                    .bind(&conn.capture_mode)
                    .bind(&conn.src_ip)
                    .bind(conn.src_port as i32)
                    .bind(&conn.src_country_iso)
                    .bind(&conn.src_asn)
                    .bind(&conn.dst_ip)
                    .bind(conn.dst_port as i32)
                    .bind(&conn.dst_country_iso)
                    .bind(&conn.dst_asn)
                    .bind(&conn.ip_version)
                    .bind(&conn.protocol)
                    .bind(&conn.direction)
                    .bind(&conn.tcp_flags)
                    .bind(conn.icmp_type.map(|v| v as i32))
                    .bind(conn.icmp_code.map(|v| v as i32))
                    .bind(&conn.dns_qname)
                    .bind(&conn.dns_qtype)
                    .bind(&conn.dns_rcode)
                    .bind(conn.packet_count)
                    .bind(conn.byte_count)
                    .bind(&conn.connection_state)
                    .bind(conn.risk_score)
                    .bind(conn.is_suspicious)
                    .bind(conn.process_pid)
                    .bind(&conn.process_name)
                    .bind(&conn.process_exe)
                    .bind(&conn.process_cmdline)
                    .bind(&conn.process_user)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn list_connections(
        &self,
        ip_filter: Option<&str>,
        protocol: Option<&str>,
        country_iso: Option<&str>,
        since_iso: Option<&str>,
        until_iso: Option<&str>,
        limit: i64,
    ) -> Result<Vec<ConnectionRecord>> {
        let ipf = ip_filter.unwrap_or("").trim().to_string();
        let proto = protocol.unwrap_or("").trim().to_ascii_uppercase();
        let country = country_iso.unwrap_or("").trim().to_ascii_uppercase();
        let since = since_iso.unwrap_or("").trim().to_string();
        let until = until_iso.unwrap_or("").trim().to_string();

        let sql = "SELECT * FROM connection_records
            WHERE ($1 = '' OR src_ip = $1 OR dst_ip = $1)
              AND ($2 = '' OR protocol = $2)
              AND ($3 = '' OR COALESCE(src_country_iso, '') = $3 OR COALESCE(dst_country_iso, '') = $3)
              AND ($4 = '' OR observed_at >= $4)
              AND ($5 = '' OR observed_at <= $5)
            ORDER BY observed_at DESC LIMIT $6";

        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql)
                    .bind(&ipf)
                    .bind(&proto)
                    .bind(&country)
                    .bind(&since)
                    .bind(&until)
                    .bind(limit)
                    .fetch_all(p)
                    .await?;
                Ok(rows.into_iter().map(|r| decode_conn_pg(&r)).collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql)
                    .bind(&ipf)
                    .bind(&proto)
                    .bind(&country)
                    .bind(&since)
                    .bind(&until)
                    .bind(limit)
                    .fetch_all(p)
                    .await?;
                Ok(rows.into_iter().map(|r| decode_conn_sq(&r)).collect())
            }
        }
    }

    pub async fn insert_packet_sample(&self, pkt: &PacketSample) -> Result<()> {
        let headers_json = serde_json::to_string(&pkt.headers).unwrap_or_else(|_| "{}".into());
        let sql = "INSERT INTO packet_samples (
            id, captured_at, interface_name, capture_mode, ip_version, protocol,
            src_ip, src_port, dst_ip, dst_port, frame_len, ttl_hop_limit,
            tcp_flags, tcp_seq, tcp_window, icmp_type, icmp_code,
            dns_query, dns_qtype, dns_is_response, dns_rcode, headers_json
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
            $13, $14, $15, $16, $17, $18, $19, $20, $21, $22
        )";
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(&pkt.id)
                    .bind(&pkt.captured_at)
                    .bind(&pkt.interface_name)
                    .bind(&pkt.capture_mode)
                    .bind(&pkt.ip_version)
                    .bind(&pkt.protocol)
                    .bind(&pkt.src_ip)
                    .bind(pkt.src_port as i32)
                    .bind(&pkt.dst_ip)
                    .bind(pkt.dst_port as i32)
                    .bind(pkt.frame_len as i32)
                    .bind(pkt.ttl_hop_limit.map(|v| v as i32))
                    .bind(&pkt.tcp_flags)
                    .bind(pkt.tcp_seq.map(|v| v as i64))
                    .bind(pkt.tcp_window.map(|v| v as i32))
                    .bind(pkt.icmp_type.map(|v| v as i32))
                    .bind(pkt.icmp_code.map(|v| v as i32))
                    .bind(&pkt.dns_query)
                    .bind(&pkt.dns_qtype)
                    .bind(pkt.dns_is_response)
                    .bind(&pkt.dns_rcode)
                    .bind(&headers_json)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&pkt.id)
                    .bind(&pkt.captured_at)
                    .bind(&pkt.interface_name)
                    .bind(&pkt.capture_mode)
                    .bind(&pkt.ip_version)
                    .bind(&pkt.protocol)
                    .bind(&pkt.src_ip)
                    .bind(pkt.src_port as i32)
                    .bind(&pkt.dst_ip)
                    .bind(pkt.dst_port as i32)
                    .bind(pkt.frame_len as i32)
                    .bind(pkt.ttl_hop_limit.map(|v| v as i32))
                    .bind(&pkt.tcp_flags)
                    .bind(pkt.tcp_seq.map(|v| v as i64))
                    .bind(pkt.tcp_window.map(|v| v as i32))
                    .bind(pkt.icmp_type.map(|v| v as i32))
                    .bind(pkt.icmp_code.map(|v| v as i32))
                    .bind(&pkt.dns_query)
                    .bind(&pkt.dns_qtype)
                    .bind(pkt.dns_is_response)
                    .bind(&pkt.dns_rcode)
                    .bind(&headers_json)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn list_packet_samples(
        &self,
        protocol: Option<&str>,
        ip_filter: Option<&str>,
        limit: i64,
    ) -> Result<Vec<PacketSample>> {
        let proto = protocol.unwrap_or("").trim().to_ascii_uppercase();
        let ipf = ip_filter.unwrap_or("").trim().to_string();
        let sql = "SELECT * FROM packet_samples
            WHERE ($1 = '' OR protocol = $1)
              AND ($2 = '' OR src_ip = $2 OR dst_ip = $2)
            ORDER BY captured_at DESC LIMIT $3";
        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql).bind(&proto).bind(&ipf).bind(limit).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_pkt_pg(&r)).collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).bind(&proto).bind(&ipf).bind(limit).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_pkt_sq(&r)).collect())
            }
        }
    }

    pub async fn insert_security_event(&self, ev: &SecurityEvent) -> Result<()> {
        let sources = serde_json::to_string(&ev.matched_sources).unwrap_or_else(|_| "[]".into());
        let ts = serde_json::to_string(&ev.match_timestamps).unwrap_or_else(|_| "[]".into());
        let rel = serde_json::to_string(&ev.related_event_ids).unwrap_or_else(|_| "[]".into());
        let steps = serde_json::to_string(&ev.recommended_steps).unwrap_or_else(|_| "[]".into());

        let sql = "INSERT INTO security_events (
            id, created_at, updated_at, event_type, severity, confidence_level,
            confidence_score, primary_ip, peer_ip, country_iso, asn_str, protocol,
            dst_port, direction, title, detection_reason, matched_sources_json,
            match_timestamps_json, related_event_ids_json, recommended_steps_json,
            status, assigned_to, resolution_notes
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
            $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23
        )";

        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(&ev.id)
                    .bind(&ev.created_at)
                    .bind(&ev.updated_at)
                    .bind(&ev.event_type)
                    .bind(&ev.severity)
                    .bind(&ev.confidence_level)
                    .bind(ev.confidence_score)
                    .bind(&ev.primary_ip)
                    .bind(&ev.peer_ip)
                    .bind(&ev.country_iso)
                    .bind(&ev.asn_str)
                    .bind(&ev.protocol)
                    .bind(ev.dst_port.map(|v| v as i32))
                    .bind(&ev.direction)
                    .bind(&ev.title)
                    .bind(&ev.detection_reason)
                    .bind(&sources)
                    .bind(&ts)
                    .bind(&rel)
                    .bind(&steps)
                    .bind(&ev.status)
                    .bind(&ev.assigned_to)
                    .bind(&ev.resolution_notes)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&ev.id)
                    .bind(&ev.created_at)
                    .bind(&ev.updated_at)
                    .bind(&ev.event_type)
                    .bind(&ev.severity)
                    .bind(&ev.confidence_level)
                    .bind(ev.confidence_score)
                    .bind(&ev.primary_ip)
                    .bind(&ev.peer_ip)
                    .bind(&ev.country_iso)
                    .bind(&ev.asn_str)
                    .bind(&ev.protocol)
                    .bind(ev.dst_port.map(|v| v as i32))
                    .bind(&ev.direction)
                    .bind(&ev.title)
                    .bind(&ev.detection_reason)
                    .bind(&sources)
                    .bind(&ts)
                    .bind(&rel)
                    .bind(&steps)
                    .bind(&ev.status)
                    .bind(&ev.assigned_to)
                    .bind(&ev.resolution_notes)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn has_recent_open_event(
        &self,
        primary_ip: &str,
        event_type: &str,
        since_iso: &str,
    ) -> Result<bool> {
        let sql = "SELECT COUNT(*) FROM security_events
            WHERE primary_ip = $1 AND event_type = $2 AND status = 'open' AND created_at >= $3";
        let cnt: i64 = match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query_scalar(sql)
                    .bind(primary_ip)
                    .bind(event_type)
                    .bind(since_iso)
                    .fetch_one(p)
                    .await?
            }
            DbPool::Sqlite(p) => {
                sqlx::query_scalar(sql)
                    .bind(primary_ip)
                    .bind(event_type)
                    .bind(since_iso)
                    .fetch_one(p)
                    .await?
            }
        };
        Ok(cnt > 0)
    }

    pub async fn list_security_events(
        &self,
        primary_ip: Option<&str>,
        severity: Option<&str>,
        status: Option<&str>,
        since_iso: Option<&str>,
        limit: i64,
    ) -> Result<Vec<SecurityEvent>> {
        let ip = primary_ip.unwrap_or("").trim().to_string();
        let sev = severity.unwrap_or("").trim().to_ascii_lowercase();
        let st = status.unwrap_or("").trim().to_ascii_lowercase();
        let since = since_iso.unwrap_or("").trim().to_string();

        let sql = "SELECT * FROM security_events
            WHERE ($1 = '' OR primary_ip = $1 OR COALESCE(peer_ip, '') = $1)
              AND ($2 = '' OR severity = $2)
              AND ($3 = '' OR status = $3)
              AND ($4 = '' OR created_at >= $4)
            ORDER BY created_at DESC LIMIT $5";
        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql)
                    .bind(&ip)
                    .bind(&sev)
                    .bind(&st)
                    .bind(&since)
                    .bind(limit)
                    .fetch_all(p)
                    .await?;
                Ok(rows.into_iter().map(|r| decode_event_pg(&r)).collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql)
                    .bind(&ip)
                    .bind(&sev)
                    .bind(&st)
                    .bind(&since)
                    .bind(limit)
                    .fetch_all(p)
                    .await?;
                Ok(rows.into_iter().map(|r| decode_event_sq(&r)).collect())
            }
        }
    }

    pub async fn update_security_event_status(
        &self,
        id: &str,
        status: &str,
        assigned_to: Option<&str>,
        notes: Option<&str>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let sql = "UPDATE security_events SET status = $1, assigned_to = COALESCE($2, assigned_to),
            resolution_notes = COALESCE($3, resolution_notes), updated_at = $4 WHERE id = $5";
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(status)
                    .bind(assigned_to)
                    .bind(notes)
                    .bind(&now)
                    .bind(id)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(status)
                    .bind(assigned_to)
                    .bind(notes)
                    .bind(&now)
                    .bind(id)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    /// Appends a tamper-evident SHA-256 hash-chained entry into `audit_logs`.
    pub async fn append_audit_log(
        &self,
        actor: &str,
        actor_role: &str,
        action: &str,
        resource_type: &str,
        resource_id: Option<&str>,
        ip_address: Option<&str>,
        details: serde_json::Value,
    ) -> Result<AuditLogEntry> {
        let last_sql = "SELECT entry_hash FROM audit_logs ORDER BY created_at DESC LIMIT 1";
        let prev_hash: String = match &self.pool {
            DbPool::Postgres(p) => sqlx::query_scalar(last_sql)
                .fetch_optional(p)
                .await?
                .unwrap_or_else(|| "GENESIS_00000000000000000000000000000000".to_string()),
            DbPool::Sqlite(p) => sqlx::query_scalar(last_sql)
                .fetch_optional(p)
                .await?
                .unwrap_or_else(|| "GENESIS_00000000000000000000000000000000".to_string()),
        };

        let id = Uuid::new_v4().to_string();
        let created_at = Utc::now().to_rfc3339();
        let details_str = serde_json::to_string(&details).unwrap_or_else(|_| "{}".into());

        let canonical = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            prev_hash,
            id,
            created_at,
            actor,
            actor_role,
            action,
            resource_type,
            details_str
        );
        let entry_hash = compute_sha256_hex(canonical.as_bytes());

        let ins = "INSERT INTO audit_logs (
            id, created_at, actor, actor_role, action, resource_type,
            resource_id, ip_address, details_json, prev_hash, entry_hash
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)";

        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(ins)
                    .bind(&id)
                    .bind(&created_at)
                    .bind(actor)
                    .bind(actor_role)
                    .bind(action)
                    .bind(resource_type)
                    .bind(resource_id)
                    .bind(ip_address)
                    .bind(&details_str)
                    .bind(&prev_hash)
                    .bind(&entry_hash)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(ins)
                    .bind(&id)
                    .bind(&created_at)
                    .bind(actor)
                    .bind(actor_role)
                    .bind(action)
                    .bind(resource_type)
                    .bind(resource_id)
                    .bind(ip_address)
                    .bind(&details_str)
                    .bind(&prev_hash)
                    .bind(&entry_hash)
                    .execute(p)
                    .await?;
            }
        }

        Ok(AuditLogEntry {
            id,
            created_at,
            actor: actor.to_string(),
            actor_role: actor_role.to_string(),
            action: action.to_string(),
            resource_type: resource_type.to_string(),
            resource_id: resource_id.map(|s| s.to_string()),
            ip_address: ip_address.map(|s| s.to_string()),
            details,
            prev_hash,
            entry_hash,
        })
    }

    pub async fn list_audit_logs(&self, limit: i64) -> Result<Vec<AuditLogEntry>> {
        let sql = "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT $1";
        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql).bind(limit).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_audit_pg(&r)).collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).bind(limit).fetch_all(p).await?;
                Ok(rows.into_iter().map(|r| decode_audit_sq(&r)).collect())
            }
        }
    }

    pub async fn verify_audit_chain(&self) -> Result<(bool, usize)> {
        let sql = "SELECT * FROM audit_logs ORDER BY created_at ASC";
        let entries: Vec<AuditLogEntry> = match &self.pool {
            DbPool::Postgres(p) => sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| decode_audit_pg(&r))
                .collect(),
            DbPool::Sqlite(p) => sqlx::query(sql)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| decode_audit_sq(&r))
                .collect(),
        };

        let mut expected_prev = "GENESIS_00000000000000000000000000000000".to_string();
        for entry in &entries {
            if entry.prev_hash != expected_prev {
                return Ok((false, entries.len()));
            }
            let details_str = serde_json::to_string(&entry.details).unwrap_or_else(|_| "{}".into());
            let canonical = format!(
                "{}|{}|{}|{}|{}|{}|{}|{}",
                entry.prev_hash,
                entry.id,
                entry.created_at,
                entry.actor,
                entry.actor_role,
                entry.action,
                entry.resource_type,
                details_str
            );
            let computed = compute_sha256_hex(canonical.as_bytes());
            if computed != entry.entry_hash {
                return Ok((false, entries.len()));
            }
            expected_prev = entry.entry_hash.clone();
        }
        Ok((true, entries.len()))
    }

    pub async fn save_analytics_snapshot(&self, snap: &AnalyticsSnapshot) -> Result<()> {
        let s = serde_json::to_string(&snap.summary)?;
        let a = serde_json::to_string(&snap.anomalies)?;
        let r = serde_json::to_string(&snap.risk_trend)?;
        let sql = "INSERT INTO analytics_snapshots (id, computed_at, window_label, summary_json, anomalies_json, risk_trend_json)
            VALUES ($1, $2, $3, $4, $5, $6)";
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(&snap.id)
                    .bind(&snap.computed_at)
                    .bind(&snap.window_label)
                    .bind(&s)
                    .bind(&a)
                    .bind(&r)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&snap.id)
                    .bind(&snap.computed_at)
                    .bind(&snap.window_label)
                    .bind(&s)
                    .bind(&a)
                    .bind(&r)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn latest_analytics_snapshot(&self) -> Result<Option<AnalyticsSnapshot>> {
        let sql = "SELECT * FROM analytics_snapshots ORDER BY computed_at DESC LIMIT 1";
        match &self.pool {
            DbPool::Postgres(p) => {
                let row = sqlx::query(sql).fetch_optional(p).await?;
                Ok(row.map(|r| AnalyticsSnapshot {
                    id: r.get("id"),
                    computed_at: r.get("computed_at"),
                    window_label: r.get("window_label"),
                    summary: serde_json::from_str(r.get::<&str, _>("summary_json"))
                        .unwrap_or_else(|_| json!({})),
                    anomalies: serde_json::from_str(r.get::<&str, _>("anomalies_json"))
                        .unwrap_or_else(|_| json!([])),
                    risk_trend: serde_json::from_str(r.get::<&str, _>("risk_trend_json"))
                        .unwrap_or_else(|_| json!([])),
                }))
            }
            DbPool::Sqlite(p) => {
                let row = sqlx::query(sql).fetch_optional(p).await?;
                Ok(row.map(|r| AnalyticsSnapshot {
                    id: r.get("id"),
                    computed_at: r.get("computed_at"),
                    window_label: r.get("window_label"),
                    summary: serde_json::from_str(r.get::<&str, _>("summary_json"))
                        .unwrap_or_else(|_| json!({})),
                    anomalies: serde_json::from_str(r.get::<&str, _>("anomalies_json"))
                        .unwrap_or_else(|_| json!([])),
                    risk_trend: serde_json::from_str(r.get::<&str, _>("risk_trend_json"))
                        .unwrap_or_else(|_| json!([])),
                }))
            }
        }
    }

    pub async fn insert_report(&self, rep: &GeneratedReport) -> Result<()> {
        let sql = "INSERT INTO generated_reports (
            id, title, report_type, time_range, format, file_path,
            checksum_sha256, summary, created_by, created_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)";
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(&rep.id)
                    .bind(&rep.title)
                    .bind(&rep.report_type)
                    .bind(&rep.time_range)
                    .bind(&rep.format)
                    .bind(&rep.file_path)
                    .bind(&rep.checksum_sha256)
                    .bind(&rep.summary)
                    .bind(&rep.created_by)
                    .bind(&rep.created_at)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&rep.id)
                    .bind(&rep.title)
                    .bind(&rep.report_type)
                    .bind(&rep.time_range)
                    .bind(&rep.format)
                    .bind(&rep.file_path)
                    .bind(&rep.checksum_sha256)
                    .bind(&rep.summary)
                    .bind(&rep.created_by)
                    .bind(&rep.created_at)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn list_reports(&self) -> Result<Vec<GeneratedReport>> {
        let sql = "SELECT * FROM generated_reports ORDER BY created_at DESC LIMIT 100";
        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql).fetch_all(p).await?;
                Ok(rows
                    .into_iter()
                    .map(|r| GeneratedReport {
                        id: r.get("id"),
                        title: r.get("title"),
                        report_type: r.get("report_type"),
                        time_range: r.get("time_range"),
                        format: r.get("format"),
                        file_path: r.get("file_path"),
                        checksum_sha256: r.get("checksum_sha256"),
                        summary: r.get("summary"),
                        created_by: r.get("created_by"),
                        created_at: r.get("created_at"),
                    })
                    .collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).fetch_all(p).await?;
                Ok(rows
                    .into_iter()
                    .map(|r| GeneratedReport {
                        id: r.get("id"),
                        title: r.get("title"),
                        report_type: r.get("report_type"),
                        time_range: r.get("time_range"),
                        format: r.get("format"),
                        file_path: r.get("file_path"),
                        checksum_sha256: r.get("checksum_sha256"),
                        summary: r.get("summary"),
                        created_by: r.get("created_by"),
                        created_at: r.get("created_at"),
                    })
                    .collect())
            }
        }
    }

    pub async fn set_setting(
        &self,
        key: &str,
        value_text: &str,
        is_secret: bool,
        updated_by: &str,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let sql = "INSERT INTO system_settings (key, value_text, is_secret, updated_by, updated_at)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT(key) DO UPDATE SET
            value_text = excluded.value_text,
            is_secret = excluded.is_secret,
            updated_by = excluded.updated_by,
            updated_at = excluded.updated_at";
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(key)
                    .bind(value_text)
                    .bind(is_secret)
                    .bind(updated_by)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(key)
                    .bind(value_text)
                    .bind(is_secret)
                    .bind(updated_by)
                    .bind(&now)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn get_setting(&self, key: &str) -> Result<Option<(String, bool)>> {
        let sql = "SELECT value_text, is_secret FROM system_settings WHERE key = $1";
        match &self.pool {
            DbPool::Postgres(p) => {
                let row = sqlx::query(sql).bind(key).fetch_optional(p).await?;
                Ok(row.map(|r| (r.get("value_text"), r.get("is_secret"))))
            }
            DbPool::Sqlite(p) => {
                let row = sqlx::query(sql).bind(key).fetch_optional(p).await?;
                Ok(row.map(|r| (r.get("value_text"), r.get("is_secret"))))
            }
        }
    }

    pub async fn list_public_settings(&self) -> Result<Vec<serde_json::Value>> {
        let sql = "SELECT key, value_text, is_secret, updated_by, updated_at FROM system_settings ORDER BY key ASC";
        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql).fetch_all(p).await?;
                Ok(rows
                    .into_iter()
                    .map(|r| {
                        let secret: bool = r.get("is_secret");
                        let val: String = r.get("value_text");
                        json!({
                            "key": r.get::<String, _>("key"),
                            "value": if secret { "•••••••• (encrypted)" } else { val.as_str() },
                            "is_secret": secret,
                            "updated_by": r.get::<String, _>("updated_by"),
                            "updated_at": r.get::<String, _>("updated_at"),
                        })
                    })
                    .collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).fetch_all(p).await?;
                Ok(rows
                    .into_iter()
                    .map(|r| {
                        let secret: bool = r.get("is_secret");
                        let val: String = r.get("value_text");
                        json!({
                            "key": r.get::<String, _>("key"),
                            "value": if secret { "•••••••• (encrypted)" } else { val.as_str() },
                            "is_secret": secret,
                            "updated_by": r.get::<String, _>("updated_by"),
                            "updated_at": r.get::<String, _>("updated_at"),
                        })
                    })
                    .collect())
            }
        }
    }

    pub async fn run_maintenance(&self) -> Result<i64> {
        // Prune excess packet_samples older than latest 10,000 rows while keeping forensic connection_records & ip_records intact
        let prune_sql = "DELETE FROM packet_samples WHERE id NOT IN (
            SELECT id FROM packet_samples ORDER BY captured_at DESC LIMIT 10000
        )";
        let mut pruned = self.execute_raw(prune_sql).await? as i64;

        // Time-based retention for high-volume telemetry (security events, IP profiles, threat
        // indicators and audit logs are kept indefinitely as forensic records).
        let retention_days: i64 = std::env::var("CYBERTRACE_RETENTION_DAYS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|d: &i64| *d > 0)
            .unwrap_or(30);
        let cutoff = (Utc::now() - chrono::Duration::days(retention_days)).to_rfc3339();
        for sql in [
            "DELETE FROM connection_records WHERE observed_at < $1",
            "DELETE FROM packet_samples WHERE captured_at < $1",
            "DELETE FROM sync_runs WHERE started_at < $1",
        ] {
            let affected = match &self.pool {
                DbPool::Postgres(p) => sqlx::query(sql).bind(&cutoff).execute(p).await?.rows_affected(),
                DbPool::Sqlite(p) => sqlx::query(sql).bind(&cutoff).execute(p).await?.rows_affected(),
            };
            pruned += affected as i64;
        }
        match &self.pool {
            DbPool::Postgres(_) => {
                let _ = self.execute_raw("ANALYZE").await;
            }
            DbPool::Sqlite(_) => {
                let _ = self.execute_raw("PRAGMA optimize").await;
            }
        }
        Ok(pruned)
    }

    /// Creates a verified, SHA-256 checksummed JSON+SQLite/snapshot backup bundle.
    pub async fn create_verified_backup(
        &self,
        backup_dir: &Path,
        created_by: &str,
    ) -> Result<BackupRecord> {
        std::fs::create_dir_all(backup_dir)?;
        let ts = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let id = Uuid::new_v4().to_string();
        let file_path = backup_dir.join(format!("cybertrace-backup-{ts}.json"));

        let ips = self.list_ip_records(None, None, None, 50_000).await?;
        let policies = self.list_ip_policies().await?;
        let events = self.list_security_events(None, None, None, None, 20_000).await?;
        let sources = self.list_sync_sources().await?;
        let audits = self.list_audit_logs(20_000).await?;

        let payload = serde_json::to_vec_pretty(&json!({
            "backup_id": id,
            "created_at": Utc::now().to_rfc3339(),
            "created_by": created_by,
            "engine": self.engine_name(),
            "counts": {
                "ip_records": ips.len(),
                "ip_policies": policies.len(),
                "security_events": events.len(),
                "sync_sources": sources.len(),
                "audit_logs": audits.len(),
            },
            "sync_sources": sources,
            "ip_policies": policies,
            "ip_records": ips,
            "security_events": events,
            "audit_logs": audits,
        }))?;

        let checksum = compute_sha256_hex(&payload);
        crate::collector::atomic_write_file(&file_path, &payload)?;

        // Re-read from disk to verify integrity
        let disk_bytes = std::fs::read(&file_path)?;
        crate::collector::verify_sha256_digest(&disk_bytes, &checksum)?;

        let rec = BackupRecord {
            id,
            created_at: Utc::now().to_rfc3339(),
            file_path: file_path.display().to_string(),
            size_bytes: disk_bytes.len() as i64,
            checksum_sha256: checksum,
            created_by: created_by.to_string(),
            verified_status: "verified_sha256".to_string(),
        };

        let sql = "INSERT INTO backup_records (id, created_at, file_path, size_bytes, checksum_sha256, created_by, verified_status)
            VALUES ($1, $2, $3, $4, $5, $6, $7)";
        match &self.pool {
            DbPool::Postgres(p) => {
                sqlx::query(sql)
                    .bind(&rec.id)
                    .bind(&rec.created_at)
                    .bind(&rec.file_path)
                    .bind(rec.size_bytes)
                    .bind(&rec.checksum_sha256)
                    .bind(&rec.created_by)
                    .bind(&rec.verified_status)
                    .execute(p)
                    .await?;
            }
            DbPool::Sqlite(p) => {
                sqlx::query(sql)
                    .bind(&rec.id)
                    .bind(&rec.created_at)
                    .bind(&rec.file_path)
                    .bind(rec.size_bytes)
                    .bind(&rec.checksum_sha256)
                    .bind(&rec.created_by)
                    .bind(&rec.verified_status)
                    .execute(p)
                    .await?;
            }
        }

        Ok(rec)
    }

    pub async fn list_backups(&self) -> Result<Vec<BackupRecord>> {
        let sql = "SELECT * FROM backup_records ORDER BY created_at DESC LIMIT 50";
        match &self.pool {
            DbPool::Postgres(p) => {
                let rows = sqlx::query(sql).fetch_all(p).await?;
                Ok(rows
                    .into_iter()
                    .map(|r| BackupRecord {
                        id: r.get("id"),
                        created_at: r.get("created_at"),
                        file_path: r.get("file_path"),
                        size_bytes: r.get("size_bytes"),
                        checksum_sha256: r.get("checksum_sha256"),
                        created_by: r.get("created_by"),
                        verified_status: r.get("verified_status"),
                    })
                    .collect())
            }
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(sql).fetch_all(p).await?;
                Ok(rows
                    .into_iter()
                    .map(|r| BackupRecord {
                        id: r.get("id"),
                        created_at: r.get("created_at"),
                        file_path: r.get("file_path"),
                        size_bytes: r.get("size_bytes"),
                        checksum_sha256: r.get("checksum_sha256"),
                        created_by: r.get("created_by"),
                        verified_status: r.get("verified_status"),
                    })
                    .collect())
            }
        }
    }
}

fn decode_sync_source_pg(r: &sqlx::postgres::PgRow) -> SyncSource {
    SyncSource {
        id: r.get("id"),
        name: r.get("name"),
        category: r.get("category"),
        url: r.get("url"),
        format: r.get("format"),
        enabled: r.get("enabled"),
        interval_seconds: r.get("interval_seconds"),
        etag: r.get("etag"),
        last_modified_header: r.get("last_modified_header"),
        dataset_version: r.get("dataset_version"),
        checksum_sha256: r.get("checksum_sha256"),
        current_status: r.get("current_status"),
        last_success_at: r.get("last_success_at"),
        last_attempt_at: r.get("last_attempt_at"),
        next_scheduled_at: r.get("next_scheduled_at"),
        records_downloaded: r.get("records_downloaded"),
        records_processed: r.get("records_processed"),
        records_failed: r.get("records_failed"),
        consecutive_failures: r.get("consecutive_failures"),
        last_error: r.get("last_error"),
        attribution: r.get("attribution"),
        license_notes: r.get("license_notes"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

fn decode_sync_source_sq(r: &sqlx::sqlite::SqliteRow) -> SyncSource {
    SyncSource {
        id: r.get("id"),
        name: r.get("name"),
        category: r.get("category"),
        url: r.get("url"),
        format: r.get("format"),
        enabled: r.get("enabled"),
        interval_seconds: r.get("interval_seconds"),
        etag: r.get("etag"),
        last_modified_header: r.get("last_modified_header"),
        dataset_version: r.get("dataset_version"),
        checksum_sha256: r.get("checksum_sha256"),
        current_status: r.get("current_status"),
        last_success_at: r.get("last_success_at"),
        last_attempt_at: r.get("last_attempt_at"),
        next_scheduled_at: r.get("next_scheduled_at"),
        records_downloaded: r.get("records_downloaded"),
        records_processed: r.get("records_processed"),
        records_failed: r.get("records_failed"),
        consecutive_failures: r.get("consecutive_failures"),
        last_error: r.get("last_error"),
        attribution: r.get("attribution"),
        license_notes: r.get("license_notes"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

fn decode_threat_pg(r: &sqlx::postgres::PgRow) -> ThreatIndicator {
    let tags_raw: String = r.get("tags_json");
    ThreatIndicator {
        id: r.get("id"),
        indicator: r.get("indicator"),
        indicator_type: r.get("indicator_type"),
        ip_version: r.get("ip_version"),
        source_id: r.get("source_id"),
        source_name: r.get("source_name"),
        threat_category: r.get("threat_category"),
        malware_family: r.get("malware_family"),
        confidence: r.get("confidence"),
        severity: r.get("severity"),
        first_seen: r.get("first_seen"),
        last_seen: r.get("last_seen"),
        source_reported_at: r.get("source_reported_at"),
        sighting_count: r.get("sighting_count"),
        tags: serde_json::from_str(&tags_raw).unwrap_or_default(),
        reference_url: r.get("reference_url"),
        raw_attribution: r.get("raw_attribution"),
        record_hash: r.get("record_hash"),
        is_active: r.get("is_active"),
    }
}

fn decode_threat_sq(r: &sqlx::sqlite::SqliteRow) -> ThreatIndicator {
    let tags_raw: String = r.get("tags_json");
    ThreatIndicator {
        id: r.get("id"),
        indicator: r.get("indicator"),
        indicator_type: r.get("indicator_type"),
        ip_version: r.get("ip_version"),
        source_id: r.get("source_id"),
        source_name: r.get("source_name"),
        threat_category: r.get("threat_category"),
        malware_family: r.get("malware_family"),
        confidence: r.get("confidence"),
        severity: r.get("severity"),
        first_seen: r.get("first_seen"),
        last_seen: r.get("last_seen"),
        source_reported_at: r.get("source_reported_at"),
        sighting_count: r.get("sighting_count"),
        tags: serde_json::from_str(&tags_raw).unwrap_or_default(),
        reference_url: r.get("reference_url"),
        raw_attribution: r.get("raw_attribution"),
        record_hash: r.get("record_hash"),
        is_active: r.get("is_active"),
    }
}

fn decode_ip_record_pg(r: &sqlx::postgres::PgRow) -> IpRecord {
    let proto_raw: String = r.get("protocol_distribution_json");
    let factors_raw: String = r.get("risk_factors_json");
    let sources_raw: String = r.get("data_sources_json");
    IpRecord {
        ip: r.get("ip"),
        ip_version: r.get("ip_version"),
        scope: r.get("scope"),
        country_iso: r.get("country_iso"),
        country_name: r.get("country_name"),
        region: r.get("region"),
        city: r.get("city"),
        latitude: r.get("latitude"),
        longitude: r.get("longitude"),
        asn: r.get("asn"),
        asn_str: r.get("asn_str"),
        isp: r.get("isp"),
        organization: r.get("organization"),
        network_range: r.get("network_range"),
        first_observed: r.get("first_observed"),
        last_observed: r.get("last_observed"),
        total_connections: r.get("total_connections"),
        inbound_connections: r.get("inbound_connections"),
        outbound_connections: r.get("outbound_connections"),
        inbound_bytes: r.get("inbound_bytes"),
        outbound_bytes: r.get("outbound_bytes"),
        total_bytes: r.get("total_bytes"),
        protocol_distribution: serde_json::from_str::<BTreeMap<String, i64>>(&proto_raw)
            .unwrap_or_default(),
        reputation_status: r.get("reputation_status"),
        risk_score: r.get("risk_score"),
        risk_factors: serde_json::from_str(&factors_raw).unwrap_or_default(),
        threat_match_count: r.get("threat_match_count"),
        data_sources: serde_json::from_str(&sources_raw).unwrap_or_default(),
        geo_dataset_version: r.get("geo_dataset_version"),
        last_updated: r.get("last_updated"),
    }
}

fn decode_ip_record_sq(r: &sqlx::sqlite::SqliteRow) -> IpRecord {
    let proto_raw: String = r.get("protocol_distribution_json");
    let factors_raw: String = r.get("risk_factors_json");
    let sources_raw: String = r.get("data_sources_json");
    IpRecord {
        ip: r.get("ip"),
        ip_version: r.get("ip_version"),
        scope: r.get("scope"),
        country_iso: r.get("country_iso"),
        country_name: r.get("country_name"),
        region: r.get("region"),
        city: r.get("city"),
        latitude: r.get("latitude"),
        longitude: r.get("longitude"),
        asn: r.get("asn"),
        asn_str: r.get("asn_str"),
        isp: r.get("isp"),
        organization: r.get("organization"),
        network_range: r.get("network_range"),
        first_observed: r.get("first_observed"),
        last_observed: r.get("last_observed"),
        total_connections: r.get("total_connections"),
        inbound_connections: r.get("inbound_connections"),
        outbound_connections: r.get("outbound_connections"),
        inbound_bytes: r.get("inbound_bytes"),
        outbound_bytes: r.get("outbound_bytes"),
        total_bytes: r.get("total_bytes"),
        protocol_distribution: serde_json::from_str::<BTreeMap<String, i64>>(&proto_raw)
            .unwrap_or_default(),
        reputation_status: r.get("reputation_status"),
        risk_score: r.get("risk_score"),
        risk_factors: serde_json::from_str(&factors_raw).unwrap_or_default(),
        threat_match_count: r.get("threat_match_count"),
        data_sources: serde_json::from_str(&sources_raw).unwrap_or_default(),
        geo_dataset_version: r.get("geo_dataset_version"),
        last_updated: r.get("last_updated"),
    }
}

fn decode_conn_pg(r: &sqlx::postgres::PgRow) -> ConnectionRecord {
    ConnectionRecord {
        id: r.get("id"),
        observed_at: r.get("observed_at"),
        interface_name: r.get("interface_name"),
        capture_mode: r.get("capture_mode"),
        src_ip: r.get("src_ip"),
        src_port: r.get::<i32, _>("src_port") as u16,
        src_country_iso: r.get("src_country_iso"),
        src_asn: r.get("src_asn"),
        dst_ip: r.get("dst_ip"),
        dst_port: r.get::<i32, _>("dst_port") as u16,
        dst_country_iso: r.get("dst_country_iso"),
        dst_asn: r.get("dst_asn"),
        ip_version: r.get("ip_version"),
        protocol: r.get("protocol"),
        direction: r.get("direction"),
        tcp_flags: r.get("tcp_flags"),
        icmp_type: r.get::<Option<i32>, _>("icmp_type").map(|v| v as u8),
        icmp_code: r.get::<Option<i32>, _>("icmp_code").map(|v| v as u8),
        dns_qname: r.get("dns_qname"),
        dns_qtype: r.get("dns_qtype"),
        dns_rcode: r.get("dns_rcode"),
        packet_count: r.get("packet_count"),
        byte_count: r.get("byte_count"),
        connection_state: r.get("connection_state"),
        risk_score: r.get("risk_score"),
        is_suspicious: r.get("is_suspicious"),
        process_pid: r.try_get("process_pid").ok().flatten(),
        process_name: r.try_get("process_name").ok().flatten(),
        process_exe: r.try_get("process_exe").ok().flatten(),
        process_cmdline: r.try_get("process_cmdline").ok().flatten(),
        process_user: r.try_get("process_user").ok().flatten(),
    }
}

fn decode_conn_sq(r: &sqlx::sqlite::SqliteRow) -> ConnectionRecord {
    ConnectionRecord {
        id: r.get("id"),
        observed_at: r.get("observed_at"),
        interface_name: r.get("interface_name"),
        capture_mode: r.get("capture_mode"),
        src_ip: r.get("src_ip"),
        src_port: r.get::<i32, _>("src_port") as u16,
        src_country_iso: r.get("src_country_iso"),
        src_asn: r.get("src_asn"),
        dst_ip: r.get("dst_ip"),
        dst_port: r.get::<i32, _>("dst_port") as u16,
        dst_country_iso: r.get("dst_country_iso"),
        dst_asn: r.get("dst_asn"),
        ip_version: r.get("ip_version"),
        protocol: r.get("protocol"),
        direction: r.get("direction"),
        tcp_flags: r.get("tcp_flags"),
        icmp_type: r.get::<Option<i32>, _>("icmp_type").map(|v| v as u8),
        icmp_code: r.get::<Option<i32>, _>("icmp_code").map(|v| v as u8),
        dns_qname: r.get("dns_qname"),
        dns_qtype: r.get("dns_qtype"),
        dns_rcode: r.get("dns_rcode"),
        packet_count: r.get("packet_count"),
        byte_count: r.get("byte_count"),
        connection_state: r.get("connection_state"),
        risk_score: r.get("risk_score"),
        is_suspicious: r.get("is_suspicious"),
        process_pid: r.try_get("process_pid").ok().flatten(),
        process_name: r.try_get("process_name").ok().flatten(),
        process_exe: r.try_get("process_exe").ok().flatten(),
        process_cmdline: r.try_get("process_cmdline").ok().flatten(),
        process_user: r.try_get("process_user").ok().flatten(),
    }
}

fn decode_pkt_pg(r: &sqlx::postgres::PgRow) -> PacketSample {
    let hdr_raw: String = r.get("headers_json");
    PacketSample {
        id: r.get("id"),
        captured_at: r.get("captured_at"),
        interface_name: r.get("interface_name"),
        capture_mode: r.get("capture_mode"),
        ip_version: r.get("ip_version"),
        protocol: r.get("protocol"),
        src_ip: r.get("src_ip"),
        src_port: r.get::<i32, _>("src_port") as u16,
        dst_ip: r.get("dst_ip"),
        dst_port: r.get::<i32, _>("dst_port") as u16,
        frame_len: r.get::<i32, _>("frame_len") as u32,
        ttl_hop_limit: r.get::<Option<i32>, _>("ttl_hop_limit").map(|v| v as u8),
        tcp_flags: r.get("tcp_flags"),
        tcp_seq: r.get::<Option<i64>, _>("tcp_seq").map(|v| v as u64),
        tcp_window: r.get::<Option<i32>, _>("tcp_window").map(|v| v as u16),
        icmp_type: r.get::<Option<i32>, _>("icmp_type").map(|v| v as u8),
        icmp_code: r.get::<Option<i32>, _>("icmp_code").map(|v| v as u8),
        dns_query: r.get("dns_query"),
        dns_qtype: r.get("dns_qtype"),
        dns_is_response: r.get("dns_is_response"),
        dns_rcode: r.get("dns_rcode"),
        headers: serde_json::from_str(&hdr_raw).unwrap_or_else(|_| json!({})),
    }
}

fn decode_pkt_sq(r: &sqlx::sqlite::SqliteRow) -> PacketSample {
    let hdr_raw: String = r.get("headers_json");
    PacketSample {
        id: r.get("id"),
        captured_at: r.get("captured_at"),
        interface_name: r.get("interface_name"),
        capture_mode: r.get("capture_mode"),
        ip_version: r.get("ip_version"),
        protocol: r.get("protocol"),
        src_ip: r.get("src_ip"),
        src_port: r.get::<i32, _>("src_port") as u16,
        dst_ip: r.get("dst_ip"),
        dst_port: r.get::<i32, _>("dst_port") as u16,
        frame_len: r.get::<i32, _>("frame_len") as u32,
        ttl_hop_limit: r.get::<Option<i32>, _>("ttl_hop_limit").map(|v| v as u8),
        tcp_flags: r.get("tcp_flags"),
        tcp_seq: r.get::<Option<i64>, _>("tcp_seq").map(|v| v as u64),
        tcp_window: r.get::<Option<i32>, _>("tcp_window").map(|v| v as u16),
        icmp_type: r.get::<Option<i32>, _>("icmp_type").map(|v| v as u8),
        icmp_code: r.get::<Option<i32>, _>("icmp_code").map(|v| v as u8),
        dns_query: r.get("dns_query"),
        dns_qtype: r.get("dns_qtype"),
        dns_is_response: r.get("dns_is_response"),
        dns_rcode: r.get("dns_rcode"),
        headers: serde_json::from_str(&hdr_raw).unwrap_or_else(|_| json!({})),
    }
}

fn decode_event_pg(r: &sqlx::postgres::PgRow) -> SecurityEvent {
    let src_raw: String = r.get("matched_sources_json");
    let ts_raw: String = r.get("match_timestamps_json");
    let rel_raw: String = r.get("related_event_ids_json");
    let stp_raw: String = r.get("recommended_steps_json");
    SecurityEvent {
        id: r.get("id"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
        event_type: r.get("event_type"),
        severity: r.get("severity"),
        confidence_level: r.get("confidence_level"),
        confidence_score: r.get("confidence_score"),
        primary_ip: r.get("primary_ip"),
        peer_ip: r.get("peer_ip"),
        country_iso: r.get("country_iso"),
        asn_str: r.get("asn_str"),
        protocol: r.get("protocol"),
        dst_port: r.get::<Option<i32>, _>("dst_port").map(|v| v as u16),
        direction: r.get("direction"),
        title: r.get("title"),
        detection_reason: r.get("detection_reason"),
        matched_sources: serde_json::from_str(&src_raw).unwrap_or_default(),
        match_timestamps: serde_json::from_str(&ts_raw).unwrap_or_default(),
        related_event_ids: serde_json::from_str(&rel_raw).unwrap_or_default(),
        recommended_steps: serde_json::from_str(&stp_raw).unwrap_or_default(),
        status: r.get("status"),
        assigned_to: r.get("assigned_to"),
        resolution_notes: r.get("resolution_notes"),
    }
}

fn decode_event_sq(r: &sqlx::sqlite::SqliteRow) -> SecurityEvent {
    let src_raw: String = r.get("matched_sources_json");
    let ts_raw: String = r.get("match_timestamps_json");
    let rel_raw: String = r.get("related_event_ids_json");
    let stp_raw: String = r.get("recommended_steps_json");
    SecurityEvent {
        id: r.get("id"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
        event_type: r.get("event_type"),
        severity: r.get("severity"),
        confidence_level: r.get("confidence_level"),
        confidence_score: r.get("confidence_score"),
        primary_ip: r.get("primary_ip"),
        peer_ip: r.get("peer_ip"),
        country_iso: r.get("country_iso"),
        asn_str: r.get("asn_str"),
        protocol: r.get("protocol"),
        dst_port: r.get::<Option<i32>, _>("dst_port").map(|v| v as u16),
        direction: r.get("direction"),
        title: r.get("title"),
        detection_reason: r.get("detection_reason"),
        matched_sources: serde_json::from_str(&src_raw).unwrap_or_default(),
        match_timestamps: serde_json::from_str(&ts_raw).unwrap_or_default(),
        related_event_ids: serde_json::from_str(&rel_raw).unwrap_or_default(),
        recommended_steps: serde_json::from_str(&stp_raw).unwrap_or_default(),
        status: r.get("status"),
        assigned_to: r.get("assigned_to"),
        resolution_notes: r.get("resolution_notes"),
    }
}

fn decode_audit_pg(r: &sqlx::postgres::PgRow) -> AuditLogEntry {
    let det_raw: String = r.get("details_json");
    AuditLogEntry {
        id: r.get("id"),
        created_at: r.get("created_at"),
        actor: r.get("actor"),
        actor_role: r.get("actor_role"),
        action: r.get("action"),
        resource_type: r.get("resource_type"),
        resource_id: r.get("resource_id"),
        ip_address: r.get("ip_address"),
        details: serde_json::from_str(&det_raw).unwrap_or_else(|_| json!({})),
        prev_hash: r.get("prev_hash"),
        entry_hash: r.get("entry_hash"),
    }
}

fn decode_audit_sq(r: &sqlx::sqlite::SqliteRow) -> AuditLogEntry {
    let det_raw: String = r.get("details_json");
    AuditLogEntry {
        id: r.get("id"),
        created_at: r.get("created_at"),
        actor: r.get("actor"),
        actor_role: r.get("actor_role"),
        action: r.get("action"),
        resource_type: r.get("resource_type"),
        resource_id: r.get("resource_id"),
        ip_address: r.get("ip_address"),
        details: serde_json::from_str(&det_raw).unwrap_or_else(|_| json!({})),
        prev_hash: r.get("prev_hash"),
        entry_hash: r.get("entry_hash"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_migrations_deduplication_and_audit_chain() {
        let db = Database::connect_sqlite_in_memory().await.unwrap();
        let sources = db.list_sync_sources().await.unwrap();
        assert!(sources.len() >= 10, "Default public sync sources should be seeded");

        let ind = ThreatIndicator {
            id: Uuid::new_v4().to_string(),
            indicator: "198.51.100.42".to_string(),
            indicator_type: "ip".to_string(),
            ip_version: Some("IPv4".to_string()),
            source_id: "feed-feodo-tracker".to_string(),
            source_name: "Abuse.ch Feodo Tracker Botnet C2".to_string(),
            threat_category: "botnet_c2".to_string(),
            malware_family: Some("QakBot".to_string()),
            confidence: 90,
            severity: "high".to_string(),
            first_seen: "2026-12-01T00:00:00Z".to_string(),
            last_seen: "2026-12-14T00:00:00Z".to_string(),
            source_reported_at: Some("2026-12-14T00:00:00Z".to_string()),
            sighting_count: 1,
            tags: vec!["c2".to_string(), "qakbot".to_string()],
            reference_url: Some("https://feodotracker.abuse.ch".to_string()),
            raw_attribution: "abuse.ch Feodo Tracker".to_string(),
            record_hash: "hash-v1".to_string(),
            is_active: true,
        };

        let s1 = db.upsert_threat_indicators(std::slice::from_ref(&ind)).await.unwrap();
        assert_eq!(s1.inserted_or_updated, 1);
        assert_eq!(s1.unchanged_duplicates, 0);

        // Exact duplicate hash should be detected as unchanged duplicate
        let s2 = db.upsert_threat_indicators(std::slice::from_ref(&ind)).await.unwrap();
        assert_eq!(s2.inserted_or_updated, 0);
        assert_eq!(s2.unchanged_duplicates, 1);

        // Updated hash should increment sighting_count while preserving first_seen
        let mut ind_v2 = ind.clone();
        ind_v2.last_seen = "2026-12-14T06:00:00Z".to_string();
        ind_v2.record_hash = "hash-v2".to_string();
        let s3 = db.upsert_threat_indicators(&[ind_v2]).await.unwrap();
        assert_eq!(s3.inserted_or_updated, 1);

        let found = db.find_exact_threat_indicators("198.51.100.42").await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].first_seen, "2026-12-01T00:00:00Z");
        assert_eq!(found[0].sighting_count, 2);

        // Verify tamper-evident hash-chained audit logs
        db.append_audit_log("admin", "admin", "SYNC_TRIGGER", "sync_source", Some("feed-feodo-tracker"), Some("127.0.0.1"), json!({"manual": true})).await.unwrap();
        db.append_audit_log("analyst1", "analyst", "POLICY_ADD", "ip_policy", Some("198.51.100.42"), Some("127.0.0.1"), json!({"type": "blocklist"})).await.unwrap();
        let (valid, count) = db.verify_audit_chain().await.unwrap();
        assert!(valid);
        assert_eq!(count, 2);
    }
}
