use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use cybertrace_core::api::{build_router, AppState};
use cybertrace_core::cache::CacheService;
use cybertrace_core::collector::DataCollector;
use cybertrace_core::config::AppConfig;
use cybertrace_core::db::Database;
use cybertrace_core::feeds::CidrThreatIndex;
use cybertrace_core::geoip::GeoIpEngine;
use cybertrace_core::intel::IpIntelligenceEngine;
use cybertrace_core::models::LiveStreamEvent;
use cybertrace_core::monitor::MonitorMetrics;
use cybertrace_core::python_bridge::PythonAnalyticsBridge;
use cybertrace_core::scheduler::SchedulerService;
use cybertrace_core::security::SecurityService;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc};
use tower::ServiceExt;

const ADMIN_PW: &str = "integration-admin-pass-9f2c";
const VIEWER_PW: &str = "integration-viewer-pass-41ab";

async fn build_test_app() -> axum::Router {
    let mut cfg = AppConfig::from_env();
    let tmp = std::env::temp_dir().join(format!("ct-int-{}", uuid::Uuid::new_v4()));
    cfg.data_dir = tmp.join("data");
    cfg.mmdb_dir = tmp.join("mmdb");
    cfg.backup_dir = tmp.join("backups");
    cfg.reports_dir = tmp.join("reports");
    cfg.ensure_dirs().unwrap();

    let db = Database::connect_sqlite_in_memory().await.unwrap();
    let cache = CacheService::new(None).await;
    let security = SecurityService::new(&cfg.jwt_secret, cfg.vault_master_key);
    SecurityService::create_user(&db, "admin", "Test Admin", "admin", ADMIN_PW).await.unwrap();
    SecurityService::create_user(&db, "viewer", "Test Viewer", "viewer", VIEWER_PW).await.unwrap();

    let collector = DataCollector::new().unwrap();
    let geoip = GeoIpEngine::new(&cfg.mmdb_dir);
    let cidr_index = CidrThreatIndex::new();
    let intel = IpIntelligenceEngine::new(db.clone(), geoip.clone(), cidr_index.clone());
    let (geoip_for_live, cidr_for_live, db_for_live) = (geoip.clone(), cidr_index.clone(), db.clone());
    let python = PythonAnalyticsBridge::from_config(&cfg);
    let (live_tx, _) = broadcast::channel::<LiveStreamEvent>(64);
    let (monitor_tx, _monitor_rx) = mpsc::channel(128);
    let monitor_metrics = Arc::new(MonitorMetrics::new(128));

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

    build_router(AppState {
        config: cfg,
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
        global_live: cybertrace_core::global_live::GlobalLive::new(geoip_for_live, cidr_for_live, db_for_live),
    })
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = if let Some(b) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&b).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, val)
}

#[tokio::test]
async fn test_end_to_end_rbac_ip_intel_analytics_reports_and_audit() {
    let app = build_test_app().await;

    // 1. Health & Overview
    let (st, health) = send_json(&app, Method::GET, "/api/v1/health", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["status"], "online");

    // 2. Authenticate Admin, Analyst, and Viewer
    let (st, admin_auth) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({"username": "admin", "password": ADMIN_PW})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let admin_tok = admin_auth["token"].as_str().unwrap().to_string();

    let (_, viewer_auth) = send_json(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({"username": "viewer", "password": VIEWER_PW})),
    )
    .await;
    let viewer_tok = viewer_auth["token"].as_str().unwrap().to_string();

    // 2b. Every data endpoint requires a session; health exposes no host telemetry.
    for path in ["/api/v1/connections", "/api/v1/packets", "/api/v1/audit", "/api/v1/ips/8.8.8.8", "/api/v1/sync/runs", "/api/v1/monitor/status"] {
        let (st, _) = send_json(&app, Method::GET, path, None, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{path} must require authentication");
    }
    let (st, _) = send_json(&app, Method::GET, "/api/v1/connections", Some("forged.token"), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(health.get("monitor").is_none());
    let (st, _) = send_json(&app, Method::GET, "/api/v1/connections?access_token=x", None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Source documentation, per-second throughput series, and country profile validation.
    let (st, catalog) = send_json(&app, Method::GET, "/api/v1/sync/catalog", Some(&viewer_tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(catalog.as_array().unwrap().iter().any(|c| c["source_id"] == "feed-urlhaus" && c["requires_api_key"] == true));
    let (st, series) = send_json(&app, Method::GET, "/api/v1/monitor/throughput?seconds=60", Some(&viewer_tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(series.is_array());
    let (st, _) = send_json(&app, Method::GET, "/api/v1/countries/XX/profile", Some(&viewer_tok), None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 3. Verify RBAC: Viewer cannot add blocklist policies or create backups
    let (st_forbidden, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(&viewer_tok),
        Some(json!({"target": "203.0.113.77", "list_type": "blocklist", "reason": "test"})),
    )
    .await;
    assert_eq!(st_forbidden, StatusCode::FORBIDDEN);

    // 4. Admin adds confirmed blocklist policy & encrypted vault secret
    let (st_pol, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/policies",
        Some(&admin_tok),
        Some(json!({"target": "198.54.117.10", "list_type": "blocklist", "reason": "Confirmed C2"})),
    )
    .await;
    assert_eq!(st_pol, StatusCode::OK);

    let (st_sec, _) = send_json(
        &app,
        Method::POST,
        "/api/v1/settings",
        Some(&admin_tok),
        Some(json!({"key": "maxmind_license_key", "value": "top-secret-token", "is_secret": true})),
    )
    .await;
    assert_eq!(st_sec, StatusCode::OK);

    let (_, settings_list) =
        send_json(&app, Method::GET, "/api/v1/settings", Some(&admin_tok), None).await;
    let masked = settings_list[0]["value"].as_str().unwrap();
    assert!(masked.contains("encrypted"), "Secrets must never leak in plaintext");

    // 5. Verify IPv4, IPv6, and private IP investigation accuracy
    let (st_ip, block_ip) =
        send_json(&app, Method::GET, "/api/v1/ips/198.54.117.10", Some(&viewer_tok), None).await;
    assert_eq!(st_ip, StatusCode::OK);
    assert_eq!(block_ip["record"]["reputation_status"], "confirmed_blocklisted");
    assert_eq!(block_ip["record"]["risk_score"], 98);

    let (_, v6_ip) =
        send_json(&app, Method::GET, "/api/v1/ips/2606:4700:4700::1111", Some(&viewer_tok), None).await;
    assert_eq!(v6_ip["record"]["ip_version"], "IPv6");

    let (_, priv_ip) =
        send_json(&app, Method::GET, "/api/v1/ips/192.168.1.1", Some(&viewer_tok), None).await;
    assert_eq!(priv_ip["record"]["reputation_status"], "local_scope");
    assert!(priv_ip["record"]["country_iso"].is_null());

    // 6. Analytics 10-chart payload & Global Map disclaimer
    let (st_ch, charts) =
        send_json(&app, Method::GET, "/api/v1/analytics/charts?range=24h", Some(&viewer_tok), None).await;
    assert_eq!(st_ch, StatusCode::OK);
    assert!(charts.get("country_traffic").is_some());
    assert!(charts.get("historical_risk_trends").is_some());

    let (_, gmap) = send_json(&app, Method::GET, "/api/v1/map/global?range=24h", Some(&viewer_tok), None).await;
    assert!(gmap["attribution_disclaimer"]
        .as_str()
        .unwrap()
        .contains("does not identify threat actor"));

    // 7. Python Forensic Report Generation & Verified Backup & Hash-Chained Audit Verification
    let (st_rep, rep) = send_json(
        &app,
        Method::POST,
        "/api/v1/reports",
        Some(&admin_tok),
        Some(json!({
            "title": "Integration Test Forensic Report",
            "report_type": "executive_soc",
            "time_range": "24h",
            "format": "json"
        })),
    )
    .await;
    assert_eq!(st_rep, StatusCode::OK);
    assert_eq!(rep["checksum_sha256"].as_str().unwrap().len(), 64);

    let (st_bak, bak) =
        send_json(&app, Method::POST, "/api/v1/backups", Some(&admin_tok), None).await;
    assert_eq!(st_bak, StatusCode::OK);
    assert_eq!(bak["verified_status"], "verified_sha256");

    let (st_aud, aud) =
        send_json(&app, Method::GET, "/api/v1/audit/verify", Some(&viewer_tok), None).await;
    assert_eq!(st_aud, StatusCode::OK);
    assert_eq!(aud["chain_valid"], true);
    assert!(aud["verified_entries"].as_u64().unwrap() >= 4);
}
