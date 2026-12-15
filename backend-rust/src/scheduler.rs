use crate::cache::CacheService;
use crate::collector::{DataCollector, PermanentFetchError};
use crate::db::{Database, ABUSECH_KEY_PLACEHOLDER};
use crate::feeds::{sync_threat_feed, CidrThreatIndex};
use crate::geoip::GeoIpEngine;
use crate::models::{LiveStreamEvent, SyncSource};
use crate::python_bridge::PythonAnalyticsBridge;
use crate::security::SecurityService;
use anyhow::Result;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, RwLock, Semaphore};
use tracing::{error, info, warn};

#[derive(Clone)]
pub struct SchedulerService {
    pub db: Database,
    pub collector: DataCollector,
    pub geoip: GeoIpEngine,
    pub cidr_index: CidrThreatIndex,
    pub python: PythonAnalyticsBridge,
    pub security: SecurityService,
    pub cache: CacheService,
    pub live_tx: broadcast::Sender<LiveStreamEvent>,
    running_ids: Arc<RwLock<HashSet<String>>>,
    sync_semaphore: Arc<Semaphore>,
}

impl SchedulerService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: Database,
        collector: DataCollector,
        geoip: GeoIpEngine,
        cidr_index: CidrThreatIndex,
        python: PythonAnalyticsBridge,
        security: SecurityService,
        cache: CacheService,
        live_tx: broadcast::Sender<LiveStreamEvent>,
    ) -> Self {
        Self {
            db,
            collector,
            geoip,
            cidr_index,
            python,
            security,
            cache,
            live_tx,
            running_ids: Arc::new(RwLock::new(HashSet::new())),
            sync_semaphore: Arc::new(Semaphore::new(2)),
        }
    }

    /// Spawns the non-blocking background scheduler loop.
    pub fn spawn_background_loop(&self, auto_sync_on_startup: bool) {
        let svc = self.clone();
        tokio::spawn(async move {
            if auto_sync_on_startup {
                // Brief startup delay so HTTP listener binds immediately without waiting on downloads
                tokio::time::sleep(Duration::from_secs(2)).await;
                svc.check_and_dispatch_due_jobs(true).await;
            }
            let mut ticker = tokio::time::interval(Duration::from_secs(30));
            loop {
                ticker.tick().await;
                svc.check_and_dispatch_due_jobs(false).await;
            }
        });
    }

    async fn check_and_dispatch_due_jobs(&self, startup_pass: bool) {
        let Ok(sources) = self.db.list_sync_sources().await else {
            return;
        };
        let now = Utc::now();

        for src in sources {
            if !src.enabled {
                continue;
            }
            let is_due = if startup_pass && src.last_success_at.is_none() {
                true
            } else if let Some(next_str) = &src.next_scheduled_at {
                DateTime::parse_from_rfc3339(next_str)
                    .map(|dt| dt.with_timezone(&Utc) <= now)
                    .unwrap_or(true)
            } else {
                true
            };

            if is_due {
                let _ = self.trigger_source_async(src.id.clone()).await;
            }
        }
    }

    /// Triggers an asynchronous, non-blocking synchronization job for a specific source ID.
    pub async fn trigger_source_async(&self, source_id: String) -> Result<bool> {
        {
            let mut running = self.running_ids.write().await;
            if running.contains(&source_id) {
                return Ok(false);
            }
            running.insert(source_id.clone());
        }

        let svc = self.clone();
        tokio::spawn(async move {
            let _permit = svc.sync_semaphore.acquire().await;
            if let Ok(Some(src)) = svc.db.get_sync_source(&source_id).await {
                svc.execute_source_job(src).await;
            }
            svc.running_ids.write().await.remove(&source_id);
        });
        Ok(true)
    }

    pub async fn trigger_all_enabled(&self) -> Result<usize> {
        let sources = self.db.list_sync_sources().await?;
        let mut count = 0usize;
        for src in sources {
            if src.enabled && self.trigger_source_async(src.id).await? {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Resolves the free abuse.ch Auth-Key: `ABUSECH_AUTH_KEY` environment variable first, then the
    /// AES-256-GCM encrypted `abusech_auth_key` system setting. Keys are validated so they can be
    /// embedded safely in a URL path.
    pub async fn resolve_abusech_auth_key(&self) -> Option<String> {
        let from_env = std::env::var("ABUSECH_AUTH_KEY").ok().map(|v| v.trim().to_string());
        let candidate = match from_env.filter(|v| !v.is_empty()) {
            Some(v) => Some(v),
            None => match self.db.get_setting("abusech_auth_key").await {
                Ok(Some((val, is_secret))) => {
                    let plain = if is_secret {
                        self.security.decrypt_secret(&val).ok()?
                    } else {
                        val
                    };
                    Some(plain.trim().to_string()).filter(|v| !v.is_empty())
                }
                _ => None,
            },
        }?;
        let valid = (16..=128).contains(&candidate.len())
            && candidate.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !valid {
            warn!("Configured abuse.ch Auth-Key has an invalid format and was ignored");
            return None;
        }
        Some(candidate)
    }

    async fn execute_source_job(&self, src: SyncSource) {
        let started = Instant::now();

        // Resolve credential placeholders in memory only; the stored URL never contains secrets.
        let mut fetch_url = src.url.clone();
        let mut redact_secret: Option<String> = None;
        if src.url.contains(ABUSECH_KEY_PLACEHOLDER) {
            match self.resolve_abusech_auth_key().await {
                Some(key) => {
                    fetch_url = src.url.replace(ABUSECH_KEY_PLACEHOLDER, &key);
                    redact_secret = Some(key);
                }
                None => {
                    let next = (Utc::now() + ChronoDuration::seconds(src.interval_seconds.max(300))).to_rfc3339();
                    let _ = self
                        .db
                        .mark_sync_awaiting_credentials(
                            &src.id,
                            "Requires a free abuse.ch Auth-Key (https://auth.abuse.ch/). Set ABUSECH_AUTH_KEY or save 'abusech_auth_key' as a secret in System Settings.",
                            &next,
                        )
                        .await;
                    let _ = self.live_tx.send(LiveStreamEvent::SyncStatus {
                        source_id: src.id.clone(),
                        source_name: src.name.clone(),
                        status: "awaiting_credentials".to_string(),
                        records_processed: 0,
                        timestamp: Utc::now().to_rfc3339(),
                    });
                    return;
                }
            }
        }

        let Ok(run_id) = self.db.mark_sync_started(&src.id).await else {
            return;
        };

        let _ = self.live_tx.send(LiveStreamEvent::SyncStatus {
            source_id: src.id.clone(),
            source_name: src.name.clone(),
            status: "running".to_string(),
            records_processed: src.records_processed,
            timestamp: Utc::now().to_rfc3339(),
        });

        let normal_next =
            (Utc::now() + ChronoDuration::seconds(src.interval_seconds.max(60))).to_rfc3339();

        let outcome_res: Result<(
            Option<String>,
            String,
            i64,
            i64,
            i64,
            i64,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<i32>,
        )> = match src.format.as_str() {
            "mmdb_country_gz" | "mmdb_asn_gz" | "mmdb_city_gz" => {
                let kind = match src.format.as_str() {
                    "mmdb_country_gz" => "country",
                    "mmdb_city_gz" => "city",
                    _ => "asn",
                };
                self.geoip
                    .sync_mmdb(
                        &self.collector,
                        kind,
                        &src.url,
                        src.etag.clone(),
                        src.last_modified_header.clone(),
                    )
                    .await
                    .map(|r| {
                        (
                            Some(r.resolved_url),
                            r.status,
                            r.node_count,
                            r.node_count,
                            0,
                            0,
                            r.etag,
                            r.last_modified,
                            Some(r.sha256_hex),
                            Some(r.dataset_version),
                            Some(r.http_status),
                        )
                    })
            }
            "internal_job" if src.id == "analytics-python-engine" => self
                .python
                .run_scheduled_analysis(&self.db, "24h")
                .await
                .map(|snap| {
                    let flows = snap
                        .summary
                        .get("total_flows_analyzed")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    (
                        None,
                        "succeeded".to_string(),
                        flows,
                        flows,
                        0,
                        0,
                        None,
                        None,
                        None,
                        Some("Python MAD v2.0".to_string()),
                        Some(200),
                    )
                }),
            "internal_job" if src.id == "maint-db-optimize" => {
                self.db.run_maintenance().await.map(|pruned| {
                    (
                        None,
                        "succeeded".to_string(),
                        pruned,
                        pruned,
                        0,
                        0,
                        None,
                        None,
                        None,
                        Some(self.db.engine_name().to_string()),
                        Some(200),
                    )
                })
            }
            _ => {
                sync_threat_feed(
                    &src,
                    &self.collector,
                    &self.db,
                    &self.cidr_index,
                    &fetch_url,
                    redact_secret.clone(),
                )
                    .await
                    .map(|f| {
                        (
                            None,
                            f.status,
                            f.records_downloaded,
                            f.records_processed,
                            f.records_duplicate,
                            f.records_failed,
                            f.etag,
                            f.last_modified,
                            f.sha256_hex,
                            Some(Utc::now().format("%Y-%m-%d %H:%M UTC").to_string()),
                            Some(f.http_status),
                        )
                    })
            }
        };

        let duration_ms = started.elapsed().as_millis() as i64;

        match outcome_res {
            Ok((
                url_override,
                status,
                downloaded,
                processed,
                dup,
                failed,
                etag,
                lm,
                sha,
                ver,
                http_code,
            )) => {
                let _ = self
                    .db
                    .mark_sync_finished(
                        &run_id,
                        &src.id,
                        url_override.as_deref(),
                        &status,
                        downloaded,
                        processed,
                        dup,
                        failed,
                        etag.as_deref(),
                        lm.as_deref(),
                        sha.as_deref(),
                        ver.as_deref(),
                        http_code,
                        duration_ms,
                        &normal_next,
                        None,
                    )
                    .await;
                self.cache.invalidate_prefix("analytics:").await;
                info!(
                    source = %src.id,
                    status = %status,
                    processed,
                    duration_ms,
                    "Scheduled synchronization job completed"
                );
                let _ = self.live_tx.send(LiveStreamEvent::SyncStatus {
                    source_id: src.id,
                    source_name: src.name,
                    status,
                    records_processed: processed,
                    timestamp: Utc::now().to_rfc3339(),
                });
            }
            Err(err) => {
                let mut err_msg = format!("{err:#}");
                if let Some(sec) = &redact_secret {
                    err_msg = err_msg.replace(sec.as_str(), "***");
                }
                let permanent = err.downcast_ref::<PermanentFetchError>().is_some();
                // Transient failures: exponential backoff 2m, 4m, 8m... capped at the normal interval.
                // Permanent failures (bad key, removed endpoint): wait a full interval (>= 1h) instead
                // of hammering the provider.
                let retry_secs = if permanent {
                    src.interval_seconds.max(3600)
                } else {
                    (120i64.saturating_mul(1i64 << (src.consecutive_failures.min(6) as u32)))
                        .min(src.interval_seconds.max(300))
                };
                let retry_next = (Utc::now() + ChronoDuration::seconds(retry_secs)).to_rfc3339();

                warn!(
                    source = %src.id,
                    retry_in_secs = retry_secs,
                    error = %err_msg,
                    "Synchronization job failed; scheduled exponential backoff retry"
                );

                if let Err(db_err) = self
                    .db
                    .mark_sync_finished(
                        &run_id,
                        &src.id,
                        None,
                        "failed",
                        0,
                        0,
                        0,
                        1,
                        None,
                        None,
                        None,
                        None,
                        None,
                        duration_ms,
                        &retry_next,
                        Some(&err_msg),
                    )
                    .await
                {
                    error!("Failed recording sync failure state: {db_err}");
                }

                let _ = self.live_tx.send(LiveStreamEvent::SyncStatus {
                    source_id: src.id,
                    source_name: src.name,
                    status: "failed".to_string(),
                    records_processed: 0,
                    timestamp: Utc::now().to_rfc3339(),
                });
            }
        }
    }
}
