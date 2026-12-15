use anyhow::Result;
use cybertrace_core::api::{build_router, AppState};
use cybertrace_core::cache::CacheService;
use cybertrace_core::collector::DataCollector;
use cybertrace_core::config::AppConfig;
use cybertrace_core::correlator::CorrelationEngine;
use cybertrace_core::db::Database;
use cybertrace_core::feeds::CidrThreatIndex;
use cybertrace_core::geoip::GeoIpEngine;
use cybertrace_core::intel::IpIntelligenceEngine;
use cybertrace_core::models::LiveStreamEvent;
use cybertrace_core::monitor::{spawn_network_monitor, MonitorMetrics};
use cybertrace_core::python_bridge::PythonAnalyticsBridge;
use cybertrace_core::scheduler::SchedulerService;
use cybertrace_core::security::SecurityService;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,cybertrace_core=info")),
        )
        .init();

    let config = AppConfig::from_env();
    config.ensure_dirs()?;

    let db = Database::connect(config.database_url.as_deref(), &config.sqlite_path).await?;
    let cache = CacheService::new(config.redis_url.as_deref()).await;
    let security = SecurityService::new(&config.jwt_secret, config.vault_master_key);
    security.ensure_bootstrap_admin(&db, &config.data_dir).await?;

    let collector = DataCollector::new()?;
    let geoip = GeoIpEngine::new(&config.mmdb_dir);
    let cidr_index = CidrThreatIndex::new();
    let loaded_cidrs = cidr_index.reload_from_db(&db).await.unwrap_or(0);
    info!(loaded_cidrs, "Initialized in-memory CIDR threat radix index");

    let intel = IpIntelligenceEngine::new(db.clone(), geoip.clone(), cidr_index.clone());
    let global_live = cybertrace_core::global_live::GlobalLive::new(geoip.clone(), cidr_index.clone(), db.clone());
    global_live.spawn();
    global_live.attackers.spawn_refresher();
    {
        // Pre-build the Nepal profile once the GeoIP datasets are loaded, so the Nepal view opens fast.
        let (db_w, geo_w) = (db.clone(), geoip.clone());
        tokio::spawn(async move {
            for _ in 0..20 {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                if cybertrace_core::country_profile::cached_country_profile(&db_w, &geo_w, "NP").await.is_ok() {
                    break;
                }
            }
        });
    }
    let python = PythonAnalyticsBridge::from_config(&config);

    let (live_tx, _) = broadcast::channel::<LiveStreamEvent>(1024);
    let (monitor_tx, monitor_rx) = mpsc::channel(config.monitor_queue_capacity);
    let monitor_metrics = Arc::new(MonitorMetrics::new(config.monitor_queue_capacity));

    // Spawn non-blocking IP correlation consumer pipeline
    let correlator = CorrelationEngine::new(db.clone(), intel.clone(), live_tx.clone());
    correlator.spawn_pipeline(monitor_rx, monitor_metrics.clone());

    // Spawn authorized interface network monitoring engine (AF_PACKET raw + /proc/net fallback)
    spawn_network_monitor(
        config.monitor_interfaces.clone(),
        config.monitor_poll_ms,
        monitor_metrics.clone(),
        monitor_tx.clone(),
    );

    // Periodic monitor health telemetry broadcast for live dashboard gauges
    {
        let tx = live_tx.clone();
        let metrics = monitor_metrics.clone();
        let m_tx = monitor_tx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                interval.tick().await;
                let depth = metrics.queue_capacity.saturating_sub(m_tx.capacity());
                let snap = metrics.snapshot(depth).await;
                let _ = tx.send(LiveStreamEvent::MonitorTelemetry(snap));
            }
        });
    }

    // Spawn non-blocking background scheduler for GeoIP, ASN, Threat Feeds, DB Maintenance & Python Analytics
    let scheduler = SchedulerService::new(
        db.clone(),
        collector,
        geoip.clone(),
        cidr_index,
        python.clone(),
        security.clone(),
        cache.clone(),
        live_tx.clone(),
    );
    scheduler.spawn_background_loop(config.auto_sync_on_startup);

    if config.local_auth_bypass() {
        tracing::warn!("CYBERTRACE_AUTH_DISABLED: the UI signs in as admin without a password (loopback only)");
    } else if config.auth_disabled {
        tracing::warn!(bind_addr = %config.bind_addr, "CYBERTRACE_AUTH_DISABLED ignored: only allowed on a loopback bind address");
    }
    let bind_addr = config.bind_addr.clone();
    let state = AppState {
        config,
        db,
        cache,
        geoip,
        intel,
        scheduler,
        python,
        security,
        monitor_metrics,
        monitor_tx,
        live_tx,
        global_live,
    };

    let app = build_router(state);
    let listener = TcpListener::bind(&bind_addr).await?;
    info!(
        bind_addr = %bind_addr,
        "CyberTrace Intelligence Core API & Real-Time Telemetry Server online"
    );

    axum::serve(listener, app).await?;
    Ok(())
}
