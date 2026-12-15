use crate::cache::CacheService;
use crate::config::AppConfig;
use crate::db::Database;
use crate::geoip::{iso_country_name, GeoIpEngine};
use crate::intel::IpIntelligenceEngine;
use crate::models::*;
use crate::monitor::MonitorMetrics;
use crate::python_bridge::PythonAnalyticsBridge;
use crate::scheduler::SchedulerService;
use crate::security::{AuthClaims, Role, SecurityService};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use chrono::{Duration as ChronoDuration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub config: AppConfig,
    pub db: Database,
    pub cache: CacheService,
    pub geoip: GeoIpEngine,
    pub intel: IpIntelligenceEngine,
    pub scheduler: SchedulerService,
    pub python: PythonAnalyticsBridge,
    pub security: SecurityService,
    pub monitor_metrics: Arc<MonitorMetrics>,
    pub monitor_tx: mpsc::Sender<ObservedPacketEventAlias>,
    pub live_tx: broadcast::Sender<LiveStreamEvent>,
    pub global_live: crate::global_live::GlobalLive,
}

type ObservedPacketEventAlias = crate::monitor::ObservedPacketEvent;

pub struct ApiError(pub StatusCode, pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

pub fn build_router(state: AppState) -> Router {
    // The dashboard is served from the same origin, so cross-origin access is off unless the
    // operator lists trusted origins in CYBERTRACE_CORS_ORIGINS (comma separated).
    let allowed_origins: Vec<header::HeaderValue> = std::env::var("CYBERTRACE_CORS_ORIGINS")
        .unwrap_or_default()
        .split(',')
        .filter_map(|o| header::HeaderValue::from_str(o.trim()).ok().filter(|_| !o.trim().is_empty()))
        .collect();
    let cors = CorsLayer::new()
        .allow_origin(allowed_origins)
        .allow_methods(Any)
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);

    let public = Router::new()
        .route("/health", get(get_health))
        .route("/auth/login", post(post_login))
        .route("/auth/local-session", get(get_local_session));

    // Every other endpoint exposes host network telemetry or SOC data and requires a valid
    // session token (Authorization: Bearer, or ?access_token= for EventSource / downloads).
    let protected = Router::new()
        .route("/auth/me", get(get_me))
        .route("/overview", get(get_overview))
        .route("/stream/live", get(sse_live_stream))
        .route("/monitor/status", get(get_monitor_status))
        .route("/monitor/throughput", get(get_monitor_throughput))
        .route("/global/live", get(get_global_live))
        .route("/global/trace", get(get_global_trace))
        .route("/global/country/{iso}", get(get_global_country))
        .route("/global/ip/{ip}", get(get_global_ip))
        .route("/global/asn/{asn}", get(get_global_asn))
        .route("/global/packets", get(get_global_packets))
        .route("/global/countries", get(get_global_countries))
        .route("/global/attack-types", get(get_global_attack_types))
        .route("/global/ddos", get(get_global_ddos))
        .route("/live/country/{iso}", get(get_live_country))
        .route("/lan/devices", get(get_lan_devices))
        .route("/lan/scan", post(post_lan_scan))
        .route("/attackers", get(get_attackers))
        .route("/attackers/{ip}", get(get_attacker_detail))
        .route("/attackers/{ip}/trace", get(get_attacker_trace))
        .route("/scan/nmap/status", get(get_nmap_status))
        .route("/scan/nmap", get(list_nmap_scans).post(start_nmap_scan))
        .route("/scan/nmap/{id}", get(get_nmap_scan))
        .route("/ips", get(list_ips))
        .route("/ips/{ip}", get(investigate_ip_handler))
        .route("/countries", get(get_countries))
        .route("/countries/{iso}/profile", get(get_country_profile))
        .route("/countries/{iso}/ips", get(get_country_ips))
        .route("/countries/{iso}/activity", get(get_country_activity))
        .route("/sync/catalog", get(get_source_catalog))
        .route("/map/global", get(get_global_map))
        .route("/asns", get(get_asns))
        .route("/connections", get(get_connections))
        .route("/packets", get(get_packets))
        .route("/forensics/host", get(get_forensics_host))
        .route("/forensics/host/traffic", get(get_forensics_host_traffic))
        .route("/forensics/public-ip", post(post_forensics_public_ip))
        .route(
            "/forensics/pcap",
            get(list_pcap_imports)
                .post(import_pcap)
                .layer(axum::extract::DefaultBodyLimit::max(crate::forensics::MAX_PCAP_BYTES + 4096)),
        )
        .route("/forensics/pcap/{id}", get(get_pcap_import))
        .route("/investigate/site", get(investigate_site))
        .route("/feeds/indicators", get(get_feed_indicators))
        .route("/feeds/sources", post(create_custom_feed))
        .route("/policies", get(get_policies).post(upsert_policy))
        .route("/policies/{id}", delete(remove_policy))
        .route("/events", get(get_security_events))
        .route("/events/{id}", patch(triage_security_event))
        .route("/analytics/charts", get(get_analytics_charts))
        .route("/analytics/run", post(trigger_python_analytics))
        .route("/sync/sources", get(get_sync_sources))
        .route("/sync/sources/{id}", patch(patch_sync_source))
        .route("/sync/runs", get(get_sync_runs))
        .route("/sync/trigger/{id}", post(trigger_single_sync))
        .route("/sync/trigger-all", post(trigger_all_syncs))
        .route("/reports", get(get_reports).post(create_report))
        .route("/reports/{id}/download", get(download_report))
        .route("/audit", get(get_audit_logs))
        .route("/audit/verify", get(verify_audit_logs))
        .route("/settings", get(get_settings).post(save_setting))
        .route("/users", get(get_users).post(create_user_handler))
        .route("/backups", get(get_backups).post(create_backup_handler))
        .route_layer(axum::middleware::from_fn_with_state(state.clone(), require_session));

    let api = public.merge(protected);

    let dist = state.config.frontend_dist_dir.clone();
    let index_html = dist.join("index.html");
    let app = Router::new().nest("/api/v1", api);

    let app = if index_html.exists() {
        app.fallback_service(ServeDir::new(dist).not_found_service(ServeFile::new(index_html)))
    } else {
        app
    };

    app.layer(cors).with_state(state)
}

/// Session gate for all protected API routes.
async fn require_session(
    State(st): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let header_token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|v| v.trim().to_string());
    // EventSource and <a download> cannot set headers, so GET requests may carry the token in
    // the query string instead.
    let query_token = if req.method() == axum::http::Method::GET {
        req.uri().query().and_then(|q| {
            q.split('&')
                .filter_map(|kv| kv.split_once('='))
                .find(|(k, _)| *k == "access_token")
                .map(|(_, v)| v.to_string())
        })
    } else {
        None
    };
    match header_token.or(query_token) {
        Some(tok) if st.security.verify_token(&tok).is_ok() => next.run(req).await,
        Some(_) => ApiError(StatusCode::UNAUTHORIZED, "Session expired or invalid; sign in again".to_string()).into_response(),
        None => ApiError(StatusCode::UNAUTHORIZED, "Authentication required".to_string()).into_response(),
    }
}

/// Brute-force protection: 5 failed sign-ins for one username lock it for 15 minutes.
fn login_lockout() -> &'static std::sync::Mutex<std::collections::HashMap<String, (u32, std::time::Instant)>> {
    static LOCKS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, (u32, std::time::Instant)>>> =
        std::sync::OnceLock::new();
    LOCKS.get_or_init(Default::default)
}
const LOGIN_MAX_FAILURES: u32 = 5;
const LOGIN_LOCK_WINDOW: Duration = Duration::from_secs(15 * 60);

fn extract_claims(headers: &HeaderMap, security: &SecurityService) -> Result<AuthClaims, ApiError> {
    let auth_val = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError(
                StatusCode::UNAUTHORIZED,
                "Authentication required (Bearer token missing)".to_string(),
            )
        })?;
    let token = auth_val
        .strip_prefix("Bearer ")
        .unwrap_or(auth_val)
        .trim();
    security
        .verify_token(token)
        .map_err(|e| ApiError(StatusCode::UNAUTHORIZED, e.to_string()))
}

fn require_analyst(headers: &HeaderMap, security: &SecurityService) -> Result<AuthClaims, ApiError> {
    let claims = extract_claims(headers, security)?;
    if !Role::from_str_role(&claims.role).can_write_analysis() {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "Insufficient RBAC privileges: Analyst or Admin role required".to_string(),
        ));
    }
    Ok(claims)
}

fn require_admin(headers: &HeaderMap, security: &SecurityService) -> Result<AuthClaims, ApiError> {
    let claims = extract_claims(headers, security)?;
    if !Role::from_str_role(&claims.role).is_admin() {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "Insufficient RBAC privileges: Admin role required".to_string(),
        ));
    }
    Ok(claims)
}

#[derive(Debug, Default, Deserialize)]
pub struct TimeRangeQuery {
    pub range: Option<String>, // "15m" | "1h" | "24h" | "7d" | "30d" | "custom"
    pub since: Option<String>,
    pub until: Option<String>,
}

impl TimeRangeQuery {
    pub fn resolve_bounds(&self) -> (Option<String>, Option<String>, String) {
        let label = self.range.as_deref().unwrap_or("24h").to_string();
        if label == "custom" {
            return (self.since.clone(), self.until.clone(), label);
        }
        let now = Utc::now();
        let since_dt = match label.as_str() {
            "15m" => now - ChronoDuration::minutes(15),
            "1h" => now - ChronoDuration::hours(1),
            "24h" => now - ChronoDuration::hours(24),
            "7d" => now - ChronoDuration::days(7),
            "30d" => now - ChronoDuration::days(30),
            _ => now - ChronoDuration::hours(24),
        };
        (Some(since_dt.to_rfc3339()), None, label)
    }
}

async fn get_health(State(st): State<AppState>) -> ApiResult<Value> {
    // Unauthenticated liveness probe: deliberately exposes no host or network details.
    Ok(Json(json!({
        "status": "online",
        "version": env!("CARGO_PKG_VERSION"),
        "database_engine": st.db.engine_name(),
        "cache_backend": st.cache.backend_name(),
        "timestamp": Utc::now().to_rfc3339(),
    })))
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

async fn post_login(
    State(st): State<AppState>,
    Json(req): Json<LoginReq>,
) -> ApiResult<Value> {
    let lock_key = req.username.trim().to_ascii_lowercase();
    {
        let mut locks = login_lockout().lock().unwrap_or_else(|e| e.into_inner());
        locks.retain(|_, (_, t)| t.elapsed() < LOGIN_LOCK_WINDOW);
        if let Some((fails, _)) = locks.get(&lock_key) {
            if *fails >= LOGIN_MAX_FAILURES {
                return Err(ApiError(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many failed sign-in attempts; try again in 15 minutes".to_string(),
                ));
            }
        }
    }
    let outcome = st
        .security
        .authenticate(&st.db, req.username.trim(), &req.password)
        .await;
    {
        let mut locks = login_lockout().lock().unwrap_or_else(|e| e.into_inner());
        if outcome.is_ok() {
            locks.remove(&lock_key);
        } else {
            let entry = locks.entry(lock_key).or_insert((0, std::time::Instant::now()));
            entry.0 += 1;
            entry.1 = std::time::Instant::now();
        }
    }
    match outcome {
        Ok((user, token)) => {
            let _ = st
                .db
                .append_audit_log(
                    &user.username,
                    &user.role,
                    "AUTH_LOGIN_SUCCESS",
                    "session",
                    Some(&user.id),
                    None,
                    json!({ "role": user.role }),
                )
                .await;
            Ok(Json(json!({ "user": user, "token": token })))
        }
        Err(err) => {
            let _ = st
                .db
                .append_audit_log(
                    req.username.trim(),
                    "unauthenticated",
                    "AUTH_LOGIN_FAILED",
                    "session",
                    None,
                    None,
                    json!({ "reason": err.to_string() }),
                )
                .await;
            Err(ApiError(StatusCode::UNAUTHORIZED, err.to_string()))
        }
    }
}

/// Issues an admin session without a password when `CYBERTRACE_AUTH_DISABLED=1` and the server
/// is bound to loopback. Otherwise 404, so the UI falls back to the normal sign-in form.
async fn get_local_session(State(st): State<AppState>) -> ApiResult<Value> {
    if !st.config.local_auth_bypass() {
        return Err(ApiError(StatusCode::NOT_FOUND, "Local password-less sign-in is disabled".to_string()));
    }
    let users = SecurityService::list_users(&st.db).await?;
    let user = users
        .into_iter()
        .find(|u| u.is_active && u.role == "admin")
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "No active admin account".to_string()))?;
    let token = st.security.issue_token(&user)?;
    let _ = st
        .db
        .append_audit_log(
            &user.username,
            &user.role,
            "AUTH_LOCAL_SESSION",
            "session",
            Some(&user.id),
            None,
            json!({ "reason": "CYBERTRACE_AUTH_DISABLED on loopback" }),
        )
        .await;
    Ok(Json(json!({ "user": user, "token": token })))
}

async fn get_me(headers: HeaderMap, State(st): State<AppState>) -> ApiResult<AuthClaims> {
    let claims = extract_claims(&headers, &st.security)?;
    Ok(Json(claims))
}

async fn sse_live_stream(
    State(st): State<AppState>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let rx = st.live_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) => {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
            Some(Ok(Event::default().event("telemetry").data(data)))
        }
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(10))
            .text("keepalive"),
    )
}

async fn get_monitor_status(State(st): State<AppState>) -> ApiResult<MonitorHealthSnapshot> {
    let q_depth = st
        .monitor_metrics
        .queue_capacity
        .saturating_sub(st.monitor_tx.capacity());
    Ok(Json(st.monitor_metrics.snapshot(q_depth).await))
}

async fn get_overview(
    Query(tr): Query<TimeRangeQuery>,
    State(st): State<AppState>,
) -> ApiResult<Value> {
    let (since, until, label) = tr.resolve_bounds();
    let ips = st.db.list_ip_records(None, None, None, 2000).await?;
    let conns = st
        .db
        .list_connections(None, None, None, since.as_deref(), until.as_deref(), 1500)
        .await?;
    let events = st
        .db
        .list_security_events(None, None, None, since.as_deref(), 200)
        .await?;
    let sources = st.db.list_sync_sources().await?;
    let indicators = st.db.search_threat_indicators(None, None, None, 2000).await?;

    let high_risk_ips = ips.iter().filter(|r| r.risk_score >= 60).count();
    let open_events = events.iter().filter(|e| e.status == "open").count();
    let inbound_bytes: i64 = conns
        .iter()
        .filter(|c| c.direction == "inbound")
        .map(|c| c.byte_count)
        .sum();
    let outbound_bytes: i64 = conns
        .iter()
        .filter(|c| c.direction != "inbound")
        .map(|c| c.byte_count)
        .sum();

    let synced_sources = sources
        .iter()
        .filter(|s| s.current_status == "succeeded" || s.current_status == "up_to_date")
        .count();

    let q_depth = st
        .monitor_metrics
        .queue_capacity
        .saturating_sub(st.monitor_tx.capacity());
    let mon = st.monitor_metrics.snapshot(q_depth).await;
    let geo = st.geoip.status_summary().await;

    Ok(Json(json!({
        "range": label,
        "kpis": {
            "observed_ips": ips.len(),
            "high_risk_ips": high_risk_ips,
            "connections_in_window": conns.len(),
            "inbound_bytes": inbound_bytes,
            "outbound_bytes": outbound_bytes,
            "open_security_events": open_events,
            "total_security_events": events.len(),
            "active_threat_indicators": indicators.len(),
            "healthy_sync_sources": synced_sources,
            "total_sync_sources": sources.len(),
        },
        "geoip": geo,
        "monitor": mon,
        "recent_events": events.into_iter().take(12).collect::<Vec<_>>(),
        "recent_connections": conns.into_iter().take(20).collect::<Vec<_>>(),
        "top_risk_ips": ips.into_iter().take(12).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
struct IpListQuery {
    search: Option<String>,
    country: Option<String>,
    reputation: Option<String>,
    limit: Option<i64>,
}

async fn list_ips(
    Query(q): Query<IpListQuery>,
    State(st): State<AppState>,
) -> ApiResult<Vec<IpRecord>> {
    let rows = st
        .db
        .list_ip_records(
            q.search.as_deref(),
            q.country.as_deref(),
            q.reputation.as_deref(),
            q.limit.unwrap_or(250).clamp(1, 2000),
        )
        .await?;
    Ok(Json(rows))
}

async fn investigate_ip_handler(
    Path(ip): Path<String>,
    State(st): State<AppState>,
) -> ApiResult<IpInvestigationDetail> {
    let detail = st
        .intel
        .investigate_ip(&ip)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(detail))
}

async fn get_countries(
    Query(tr): Query<TimeRangeQuery>,
    State(st): State<AppState>,
) -> ApiResult<Vec<CountryAnalyticsRow>> {
    let rows = compute_country_analytics(&st, &tr).await?;
    Ok(Json(rows))
}

async fn get_global_map(
    Query(tr): Query<TimeRangeQuery>,
    State(st): State<AppState>,
) -> ApiResult<Value> {
    let (_, _, label) = tr.resolve_bounds();
    let countries = compute_country_analytics(&st, &tr).await?;
    Ok(Json(json!({
        "range": label,
        "attribution_disclaimer": "Geolocation reflects registered GeoIP/ASN network infrastructure allocation for observed IP endpoints (including CDNs, cloud providers, VPNs, proxies, or compromised hosts) and does not identify threat actor attribution.",
        "countries": countries,
    })))
}

async fn compute_country_analytics(
    st: &AppState,
    tr: &TimeRangeQuery,
) -> anyhow::Result<Vec<CountryAnalyticsRow>> {
    let (since, until, _) = tr.resolve_bounds();
    let ips = st.db.list_ip_records(None, None, None, 10_000).await?;
    let events = st
        .db
        .list_security_events(None, None, None, since.as_deref(), 2000)
        .await?;
    let conns = st
        .db
        .list_connections(None, None, None, since.as_deref(), until.as_deref(), 5000)
        .await?;

    let mut event_counts: BTreeMap<String, i64> = BTreeMap::new();
    for ev in events {
        if let Some(iso) = ev.country_iso {
            *event_counts.entry(iso).or_insert(0) += 1;
        }
    }

    let mut conn_stats: BTreeMap<String, (i64, i64, i64, i64)> = BTreeMap::new();
    for c in conns {
        let iso_opt = if c.direction == "inbound" {
            c.src_country_iso.or(c.dst_country_iso)
        } else {
            c.dst_country_iso.or(c.src_country_iso)
        };
        if let Some(iso) = iso_opt {
            let entry = conn_stats.entry(iso).or_insert((0, 0, 0, 0));
            if c.direction == "inbound" {
                entry.0 += 1;
                entry.2 += c.byte_count;
            } else {
                entry.1 += 1;
                entry.3 += c.byte_count;
            }
        }
    }

    let mut map: BTreeMap<String, (Vec<&IpRecord>, BTreeSet<String>)> = BTreeMap::new();
    for rec in &ips {
        if let Some(iso) = &rec.country_iso {
            let entry = map.entry(iso.clone()).or_default();
            entry.0.push(rec);
            if let Some(asn) = &rec.asn_str {
                entry.1.insert(asn.clone());
            }
        }
    }

    let mut out = Vec::new();
    for (iso, (recs, asns)) in map {
        let unique_ips = recs.len() as i64;
        let suspicious_ips = recs
            .iter()
            .filter(|r| {
                matches!(
                    r.reputation_status.as_str(),
                    "suspicious" | "feed_matched" | "confirmed_blocklisted"
                )
            })
            .count() as i64;
        let risk_sum: i64 = recs.iter().map(|r| r.risk_score as i64).sum();
        let avg_risk = if unique_ips > 0 {
            ((risk_sum as f64 / unique_ips as f64) * 10.0).round() / 10.0
        } else {
            0.0
        };

        let (in_c, out_c, in_b, out_b) = conn_stats.get(&iso).copied().unwrap_or_else(|| {
            (
                recs.iter().map(|r| r.inbound_connections).sum(),
                recs.iter().map(|r| r.outbound_connections).sum(),
                recs.iter().map(|r| r.inbound_bytes).sum(),
                recs.iter().map(|r| r.outbound_bytes).sum(),
            )
        });

        let cname = recs
            .iter()
            .find_map(|r| r.country_name.clone())
            .or_else(|| iso_country_name(&iso).map(|s| s.to_string()))
            .unwrap_or_else(|| iso.clone());

        out.push(CountryAnalyticsRow {
            country_iso: iso.clone(),
            country_name: cname,
            unique_ips,
            total_connections: in_c + out_c,
            inbound_connections: in_c,
            outbound_connections: out_c,
            inbound_bytes: in_b,
            outbound_bytes: out_b,
            total_bytes: in_b + out_b,
            suspicious_ips,
            security_events: event_counts.get(&iso).copied().unwrap_or(0),
            avg_risk_score: avg_risk,
            top_asns: asns.into_iter().take(5).collect(),
        });
    }

    out.sort_by(|a, b| {
        b.total_connections
            .cmp(&a.total_connections)
            .then_with(|| b.unique_ips.cmp(&a.unique_ips))
    });
    Ok(out)
}

async fn get_asns(State(st): State<AppState>) -> ApiResult<Vec<AsnAnalyticsRow>> {
    let ips = st.db.list_ip_records(None, None, None, 10_000).await?;
    let mut groups: BTreeMap<i64, Vec<&IpRecord>> = BTreeMap::new();
    for rec in &ips {
        if let Some(asn) = rec.asn {
            groups.entry(asn).or_default().push(rec);
        }
    }

    let mut rows = Vec::new();
    for (asn, recs) in groups {
        let org = recs
            .iter()
            .find_map(|r| r.organization.clone())
            .unwrap_or_else(|| "Unverified Organization".to_string());
        let country_iso = recs.iter().find_map(|r| r.country_iso.clone());
        let ranges: BTreeSet<String> = recs
            .iter()
            .filter_map(|r| r.network_range.clone())
            .collect();
        let total_connections: i64 = recs.iter().map(|r| r.total_connections).sum();
        let total_bytes: i64 = recs.iter().map(|r| r.total_bytes).sum();
        let suspicious_ips = recs.iter().filter(|r| r.risk_score >= 30).count() as i64;
        let max_risk = recs.iter().map(|r| r.risk_score).max().unwrap_or(0);

        rows.push(AsnAnalyticsRow {
            asn,
            asn_str: format!("AS{asn}"),
            organization: org,
            country_iso,
            network_ranges: ranges.into_iter().take(6).collect(),
            unique_ips: recs.len() as i64,
            total_connections,
            total_bytes,
            suspicious_ips,
            max_risk_score: max_risk,
        });
    }
    rows.sort_by(|a, b| {
        b.total_connections
            .cmp(&a.total_connections)
            .then_with(|| b.unique_ips.cmp(&a.unique_ips))
    });
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct ConnQuery {
    ip: Option<String>,
    protocol: Option<String>,
    country: Option<String>,
    direction: Option<String>,
    min_bytes: Option<i64>,
    suspicious_only: Option<bool>,
    range: Option<String>,
    since: Option<String>,
    until: Option<String>,
    limit: Option<i64>,
}

async fn get_connections(
    Query(q): Query<ConnQuery>,
    State(st): State<AppState>,
) -> ApiResult<Vec<ConnectionRecord>> {
    let tr = TimeRangeQuery {
        range: q.range,
        since: q.since,
        until: q.until,
    };
    let (since, until, _) = tr.resolve_bounds();
    let mut rows = st
        .db
        .list_connections(
            q.ip.as_deref(),
            q.protocol.as_deref(),
            q.country.as_deref(),
            since.as_deref(),
            until.as_deref(),
            q.limit.unwrap_or(300).clamp(1, 2500),
        )
        .await?;

    if let Some(dir) = &q.direction {
        if !dir.is_empty() {
            rows.retain(|r| r.direction.eq_ignore_ascii_case(dir));
        }
    }
    if let Some(min_b) = q.min_bytes {
        rows.retain(|r| r.byte_count >= min_b);
    }
    if q.suspicious_only == Some(true) {
        rows.retain(|r| r.is_suspicious);
    }

    Ok(Json(rows))
}

#[derive(Deserialize)]
struct PacketQuery {
    protocol: Option<String>,
    ip: Option<String>,
    limit: Option<i64>,
}

async fn get_packets(
    Query(q): Query<PacketQuery>,
    State(st): State<AppState>,
) -> ApiResult<Vec<PacketSample>> {
    let rows = st
        .db
        .list_packet_samples(
            q.protocol.as_deref(),
            q.ip.as_deref(),
            q.limit.unwrap_or(200).clamp(1, 1000),
        )
        .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct FeedSearchQuery {
    query: Option<String>,
    category: Option<String>,
    source_id: Option<String>,
    limit: Option<i64>,
}

async fn get_feed_indicators(
    Query(q): Query<FeedSearchQuery>,
    State(st): State<AppState>,
) -> ApiResult<Vec<ThreatIndicator>> {
    let rows = st
        .db
        .search_threat_indicators(
            q.query.as_deref(),
            q.category.as_deref(),
            q.source_id.as_deref(),
            q.limit.unwrap_or(250).clamp(1, 2000),
        )
        .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct CreateFeedReq {
    name: String,
    url: String,
    format: String,
    interval_seconds: i64,
    attribution: String,
    license_notes: String,
}

async fn create_custom_feed(
    headers: HeaderMap,
    State(st): State<AppState>,
    Json(req): Json<CreateFeedReq>,
) -> ApiResult<SyncSource> {
    let claims = require_analyst(&headers, &st.security)?;
    if !req.url.starts_with("https://") && !req.url.starts_with("http://") {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Feed URL must use HTTP or HTTPS".to_string(),
        ));
    }
    let now = Utc::now().to_rfc3339();
    let src = SyncSource {
        id: format!("feed-custom-{}", &Uuid::new_v4().simple().to_string()[..8]),
        name: req.name.trim().to_string(),
        category: "threat_feed".to_string(),
        url: req.url.trim().to_string(),
        format: req.format.trim().to_string(),
        enabled: true,
        interval_seconds: req.interval_seconds.max(300),
        etag: None,
        last_modified_header: None,
        dataset_version: None,
        checksum_sha256: None,
        current_status: "idle".to_string(),
        last_success_at: None,
        last_attempt_at: None,
        next_scheduled_at: Some(now.clone()),
        records_downloaded: 0,
        records_processed: 0,
        records_failed: 0,
        consecutive_failures: 0,
        last_error: None,
        attribution: req.attribution.trim().to_string(),
        license_notes: req.license_notes.trim().to_string(),
        created_at: now.clone(),
        updated_at: now,
    };
    st.db.add_custom_sync_source(&src).await?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "FEED_SOURCE_ADDED",
            "sync_source",
            Some(&src.id),
            None,
            json!({ "name": src.name, "url": src.url }),
        )
        .await;
    let _ = st.scheduler.trigger_source_async(src.id.clone()).await;
    Ok(Json(src))
}

async fn get_policies(State(st): State<AppState>) -> ApiResult<Vec<IpPolicy>> {
    Ok(Json(st.db.list_ip_policies().await?))
}

#[derive(Deserialize)]
struct PolicyReq {
    target: String,
    list_type: String,
    reason: String,
}

async fn upsert_policy(
    headers: HeaderMap,
    State(st): State<AppState>,
    Json(req): Json<PolicyReq>,
) -> ApiResult<IpPolicy> {
    let claims = require_analyst(&headers, &st.security)?;
    let t = req.target.trim();
    if t.parse::<std::net::IpAddr>().is_err() && t.parse::<ipnet::IpNet>().is_err() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Target must be a valid IPv4/IPv6 address or CIDR netblock".to_string(),
        ));
    }
    if req.list_type != "allowlist" && req.list_type != "blocklist" {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "list_type must be 'allowlist' or 'blocklist'".to_string(),
        ));
    }
    let pol = IpPolicy {
        id: Uuid::new_v4().to_string(),
        target: t.to_string(),
        list_type: req.list_type,
        reason: req.reason.trim().to_string(),
        created_by: claims.username.clone(),
        expires_at: None,
        created_at: Utc::now().to_rfc3339(),
    };
    st.db.upsert_ip_policy(&pol).await?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "IP_POLICY_UPSERT",
            "ip_policy",
            Some(&pol.target),
            None,
            json!({ "list_type": pol.list_type, "reason": pol.reason }),
        )
        .await;
    Ok(Json(pol))
}

async fn remove_policy(
    headers: HeaderMap,
    Path(id): Path<String>,
    State(st): State<AppState>,
) -> ApiResult<Value> {
    let claims = require_analyst(&headers, &st.security)?;
    st.db.delete_ip_policy(&id).await?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "IP_POLICY_DELETED",
            "ip_policy",
            Some(&id),
            None,
            json!({}),
        )
        .await;
    Ok(Json(json!({ "deleted": id })))
}

#[derive(Deserialize)]
struct EventsQuery {
    ip: Option<String>,
    severity: Option<String>,
    status: Option<String>,
    range: Option<String>,
    since: Option<String>,
    until: Option<String>,
    limit: Option<i64>,
}

async fn get_security_events(
    Query(q): Query<EventsQuery>,
    State(st): State<AppState>,
) -> ApiResult<Vec<SecurityEvent>> {
    let tr = TimeRangeQuery {
        range: q.range,
        since: q.since,
        until: q.until,
    };
    let (since, _, _) = tr.resolve_bounds();
    let rows = st
        .db
        .list_security_events(
            q.ip.as_deref(),
            q.severity.as_deref(),
            q.status.as_deref(),
            since.as_deref(),
            q.limit.unwrap_or(200).clamp(1, 1000),
        )
        .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct TriageReq {
    status: String,
    assigned_to: Option<String>,
    resolution_notes: Option<String>,
}

async fn triage_security_event(
    headers: HeaderMap,
    Path(id): Path<String>,
    State(st): State<AppState>,
    Json(req): Json<TriageReq>,
) -> ApiResult<Value> {
    let claims = require_analyst(&headers, &st.security)?;
    st.db
        .update_security_event_status(
            &id,
            &req.status,
            req.assigned_to.as_deref(),
            req.resolution_notes.as_deref(),
        )
        .await?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "SECURITY_EVENT_TRIAGED",
            "security_event",
            Some(&id),
            None,
            json!({ "status": req.status, "notes": req.resolution_notes }),
        )
        .await;
    Ok(Json(json!({ "ok": true, "id": id, "status": req.status })))
}

/// Computes all 10 required Apache ECharts analytical datasets for the active date/time range.
async fn get_analytics_charts(
    Query(tr): Query<TimeRangeQuery>,
    State(st): State<AppState>,
) -> ApiResult<Value> {
    let (since, until, label) = tr.resolve_bounds();
    let cache_key = format!("analytics:{label}:{since:?}:{until:?}");
    if let Some(cached) = st.cache.get(&cache_key).await {
        if let Ok(val) = serde_json::from_str::<Value>(&cached) {
            return Ok(Json(val));
        }
    }

    let conns = st
        .db
        .list_connections(None, None, None, since.as_deref(), until.as_deref(), 5000)
        .await?;
    let events = st
        .db
        .list_security_events(None, None, None, since.as_deref(), 1000)
        .await?;
    let indicators = st
        .db
        .search_threat_indicators(None, None, None, 3000)
        .await?;
    let countries = compute_country_analytics(&st, &tr).await?;
    let asns = get_asns(State(st.clone())).await?.0;
    let python_snap = st.db.latest_analytics_snapshot().await?;

    // 1. Country-wise traffic graph
    let country_traffic: Vec<Value> = countries
        .iter()
        .take(15)
        .map(|c| {
            json!({
                "country_iso": c.country_iso,
                "country_name": c.country_name,
                "connections": c.total_connections,
                "inbound_bytes": c.inbound_bytes,
                "outbound_bytes": c.outbound_bytes,
                "total_bytes": c.total_bytes,
            })
        })
        .collect();

    // 2. IP activity timeline & 8. Incoming vs outgoing traffic & 10. Historical risk trends
    let bucket_len = match label.as_str() {
        "15m" | "1h" => 16, // YYYY-MM-DDTHH:MM
        "24h" => 13,        // YYYY-MM-DDTHH
        _ => 10,            // YYYY-MM-DD
    };

    let mut timeline_map: BTreeMap<String, (i64, i64, i64, i64, i64)> = BTreeMap::new();
    for c in &conns {
        let b = if c.observed_at.len() >= bucket_len {
            c.observed_at[..bucket_len].to_string()
        } else {
            c.observed_at.clone()
        };
        let entry = timeline_map.entry(b).or_insert((0, 0, 0, 0, 0));
        entry.0 += 1;
        if c.direction == "inbound" {
            entry.1 += c.byte_count;
        } else {
            entry.2 += c.byte_count;
        }
        entry.3 += c.risk_score as i64;
        if c.is_suspicious {
            entry.4 += 1;
        }
    }

    let mut ip_activity_timeline = Vec::new();
    let mut incoming_vs_outgoing = Vec::new();
    let mut historical_risk_trends = Vec::new();

    for (bucket, (flows, in_b, out_b, risk_sum, susp_cnt)) in &timeline_map {
        ip_activity_timeline.push(json!({
            "bucket": bucket,
            "connections": flows,
            "suspicious_connections": susp_cnt,
        }));
        incoming_vs_outgoing.push(json!({
            "bucket": bucket,
            "inbound_bytes": in_b,
            "outbound_bytes": out_b,
        }));
        let avg_risk = if *flows > 0 {
            ((*risk_sum as f64 / *flows as f64) * 10.0).round() / 10.0
        } else {
            0.0
        };
        historical_risk_trends.push(json!({
            "bucket": bucket,
            "avg_risk_score": avg_risk,
            "suspicious_flows": susp_cnt,
        }));
    }

    // 3. Protocol distribution
    let mut proto_map: BTreeMap<String, i64> = BTreeMap::new();
    let mut src_ip_map: BTreeMap<String, i64> = BTreeMap::new();
    let mut dst_ip_map: BTreeMap<String, i64> = BTreeMap::new();

    for c in &conns {
        *proto_map.entry(c.protocol.clone()).or_insert(0) += 1;
        *src_ip_map.entry(c.src_ip.clone()).or_insert(0) += 1;
        *dst_ip_map.entry(c.dst_ip.clone()).or_insert(0) += 1;
    }
    let protocol_distribution: Vec<Value> = proto_map
        .into_iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect();

    // 4. Top source IPs & 5. Top destination IPs
    let mut src_vec: Vec<(String, i64)> = src_ip_map.into_iter().collect();
    src_vec.sort_by(|a, b| b.1.cmp(&a.1));
    let top_source_ips: Vec<Value> = src_vec
        .into_iter()
        .take(10)
        .map(|(ip, count)| json!({ "ip": ip, "connections": count }))
        .collect();

    let mut dst_vec: Vec<(String, i64)> = dst_ip_map.into_iter().collect();
    dst_vec.sort_by(|a, b| b.1.cmp(&a.1));
    let top_destination_ips: Vec<Value> = dst_vec
        .into_iter()
        .take(10)
        .map(|(ip, count)| json!({ "ip": ip, "connections": count }))
        .collect();

    // 6. Threat category chart
    let mut cat_map: BTreeMap<String, i64> = BTreeMap::new();
    for ind in &indicators {
        *cat_map.entry(ind.threat_category.clone()).or_insert(0) += 1;
    }
    for ev in &events {
        *cat_map.entry(ev.event_type.clone()).or_insert(0) += 1;
    }
    let threat_categories: Vec<Value> = cat_map
        .into_iter()
        .map(|(category, count)| json!({ "category": category, "count": count }))
        .collect();

    // 7. Daily / bucketed security event chart
    let mut ev_buckets: BTreeMap<String, (i64, i64, i64)> = BTreeMap::new();
    for ev in &events {
        let day = if ev.created_at.len() >= 10 {
            ev.created_at[..10].to_string()
        } else {
            ev.created_at.clone()
        };
        let entry = ev_buckets.entry(day).or_insert((0, 0, 0));
        match ev.severity.as_str() {
            "critical" | "high" => entry.0 += 1,
            "medium" => entry.1 += 1,
            _ => entry.2 += 1,
        }
    }
    let daily_security_events: Vec<Value> = ev_buckets
        .into_iter()
        .map(|(date, (high, medium, low))| {
            json!({ "date": date, "high_critical": high, "medium": medium, "low": low })
        })
        .collect();

    // 9. ASN distribution
    let asn_distribution: Vec<Value> = asns
        .into_iter()
        .take(12)
        .map(|a| {
            json!({
                "asn_str": a.asn_str,
                "organization": a.organization,
                "unique_ips": a.unique_ips,
                "connections": a.total_connections,
                "total_bytes": a.total_bytes,
            })
        })
        .collect();

    let payload = json!({
        "range": label,
        "country_traffic": country_traffic,
        "ip_activity_timeline": ip_activity_timeline,
        "protocol_distribution": protocol_distribution,
        "top_source_ips": top_source_ips,
        "top_destination_ips": top_destination_ips,
        "threat_categories": threat_categories,
        "daily_security_events": daily_security_events,
        "incoming_vs_outgoing": incoming_vs_outgoing,
        "asn_distribution": asn_distribution,
        "historical_risk_trends": historical_risk_trends,
        "python_statistical_snapshot": python_snap,
    });

    if let Ok(s) = serde_json::to_string(&payload) {
        st.cache.set(&cache_key, &s, Duration::from_secs(10)).await;
    }

    Ok(Json(payload))
}

async fn trigger_python_analytics(
    headers: HeaderMap,
    State(st): State<AppState>,
) -> ApiResult<AnalyticsSnapshot> {
    let claims = require_analyst(&headers, &st.security)?;
    let snap = st.python.run_scheduled_analysis(&st.db, "24h").await?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "PYTHON_ANALYTICS_EXECUTED",
            "analytics",
            Some(&snap.id),
            None,
            json!({}),
        )
        .await;
    Ok(Json(snap))
}

async fn get_sync_sources(State(st): State<AppState>) -> ApiResult<Vec<SyncSource>> {
    Ok(Json(st.db.list_sync_sources().await?))
}

#[derive(Deserialize)]
struct PatchSyncReq {
    enabled: bool,
    interval_seconds: i64,
}

async fn patch_sync_source(
    headers: HeaderMap,
    Path(id): Path<String>,
    State(st): State<AppState>,
    Json(req): Json<PatchSyncReq>,
) -> ApiResult<Value> {
    let claims = require_admin(&headers, &st.security)?;
    st.db
        .update_sync_source_config(&id, req.enabled, req.interval_seconds)
        .await?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "SYNC_CONFIG_UPDATED",
            "sync_source",
            Some(&id),
            None,
            json!({ "enabled": req.enabled, "interval_seconds": req.interval_seconds }),
        )
        .await;
    Ok(Json(json!({ "ok": true })))
}

async fn get_sync_runs(State(st): State<AppState>) -> ApiResult<Vec<SyncRun>> {
    Ok(Json(st.db.list_recent_sync_runs(100).await?))
}

async fn trigger_single_sync(
    headers: HeaderMap,
    Path(id): Path<String>,
    State(st): State<AppState>,
) -> ApiResult<Value> {
    let claims = require_analyst(&headers, &st.security)?;
    let started = st.scheduler.trigger_source_async(id.clone()).await?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "SYNC_MANUAL_TRIGGER",
            "sync_source",
            Some(&id),
            None,
            json!({ "dispatched": started }),
        )
        .await;
    Ok(Json(json!({ "dispatched": started, "source_id": id })))
}

async fn trigger_all_syncs(
    headers: HeaderMap,
    State(st): State<AppState>,
) -> ApiResult<Value> {
    let claims = require_analyst(&headers, &st.security)?;
    let count = st.scheduler.trigger_all_enabled().await?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "SYNC_TRIGGER_ALL",
            "sync_source",
            None,
            None,
            json!({ "dispatched_count": count }),
        )
        .await;
    Ok(Json(json!({ "dispatched_count": count })))
}

async fn get_reports(State(st): State<AppState>) -> ApiResult<Vec<GeneratedReport>> {
    Ok(Json(st.db.list_reports().await?))
}

#[derive(Deserialize)]
struct CreateReportReq {
    title: String,
    report_type: String,
    time_range: String,
    format: String,
}

async fn create_report(
    headers: HeaderMap,
    State(st): State<AppState>,
    Json(req): Json<CreateReportReq>,
) -> ApiResult<GeneratedReport> {
    let claims = require_analyst(&headers, &st.security)?;
    let rep = st
        .python
        .generate_forensic_report(
            &st.db,
            req.title.trim(),
            req.report_type.trim(),
            req.time_range.trim(),
            req.format.trim(),
            &claims.username,
        )
        .await?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "REPORT_GENERATED",
            "report",
            Some(&rep.id),
            None,
            json!({ "title": rep.title, "format": rep.format, "sha256": rep.checksum_sha256 }),
        )
        .await;
    Ok(Json(rep))
}

async fn download_report(
    Path(id): Path<String>,
    State(st): State<AppState>,
) -> Result<Response, ApiError> {
    let reports = st.db.list_reports().await?;
    let rep = reports
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "Report not found".to_string()))?;

    let bytes = std::fs::read(&rep.file_path)
        .map_err(|e| ApiError(StatusCode::NOT_FOUND, format!("Report file missing: {e}")))?;
    let content_type = match rep.format.as_str() {
        "json" => "application/json; charset=utf-8",
        "markdown" => "text/markdown; charset=utf-8",
        _ => "text/html; charset=utf-8",
    };

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (
                header::HeaderName::from_static("x-checksum-sha256"),
                rep.checksum_sha256,
            ),
        ],
        bytes,
    )
        .into_response())
}

async fn get_audit_logs(State(st): State<AppState>) -> ApiResult<Value> {
    let entries = st.db.list_audit_logs(300).await?;
    let (chain_valid, total_verified) = st.db.verify_audit_chain().await?;
    Ok(Json(json!({
        "chain_valid": chain_valid,
        "total_verified": total_verified,
        "entries": entries,
    })))
}

async fn verify_audit_logs(State(st): State<AppState>) -> ApiResult<Value> {
    let (valid, count) = st.db.verify_audit_chain().await?;
    Ok(Json(json!({
        "chain_valid": valid,
        "verified_entries": count,
        "verified_at": Utc::now().to_rfc3339(),
    })))
}

async fn get_settings(
    headers: HeaderMap,
    State(st): State<AppState>,
) -> ApiResult<Vec<Value>> {
    let _ = extract_claims(&headers, &st.security)?;
    Ok(Json(st.db.list_public_settings().await?))
}

#[derive(Deserialize)]
struct SaveSettingReq {
    key: String,
    value: String,
    is_secret: bool,
}

async fn save_setting(
    headers: HeaderMap,
    State(st): State<AppState>,
    Json(req): Json<SaveSettingReq>,
) -> ApiResult<Value> {
    let claims = require_admin(&headers, &st.security)?;
    let stored = if req.is_secret {
        st.security.encrypt_secret(&req.value)?
    } else {
        req.value
    };
    st.db
        .set_setting(req.key.trim(), &stored, req.is_secret, &claims.username)
        .await?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "SETTING_UPDATED",
            "system_setting",
            Some(req.key.trim()),
            None,
            json!({ "is_secret": req.is_secret }),
        )
        .await;
    if req.key.trim() == "abusech_auth_key" {
        // Pick up the new credential immediately instead of waiting for the next cycle.
        for id in ["feed-urlhaus", "feed-malwarebazaar"] {
            let _ = st.scheduler.trigger_source_async(id.to_string()).await;
        }
    }
    Ok(Json(json!({ "ok": true, "key": req.key })))
}

async fn get_users(
    headers: HeaderMap,
    State(st): State<AppState>,
) -> ApiResult<Vec<UserAccount>> {
    let _ = extract_claims(&headers, &st.security)?;
    Ok(Json(SecurityService::list_users(&st.db).await?))
}

#[derive(Deserialize)]
struct CreateUserReq {
    username: String,
    display_name: String,
    role: String,
    password: String,
}

async fn create_user_handler(
    headers: HeaderMap,
    State(st): State<AppState>,
    Json(req): Json<CreateUserReq>,
) -> ApiResult<UserAccount> {
    let claims = require_admin(&headers, &st.security)?;
    if req.password.len() < 10 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Password must be at least 10 characters".to_string(),
        ));
    }
    let user = SecurityService::create_user(
        &st.db,
        req.username.trim(),
        req.display_name.trim(),
        req.role.trim(),
        &req.password,
    )
    .await?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "USER_CREATED",
            "user",
            Some(&user.id),
            None,
            json!({ "username": user.username, "role": user.role }),
        )
        .await;
    Ok(Json(user))
}

async fn get_backups(
    headers: HeaderMap,
    State(st): State<AppState>,
) -> ApiResult<Vec<BackupRecord>> {
    let _ = extract_claims(&headers, &st.security)?;
    Ok(Json(st.db.list_backups().await?))
}

async fn create_backup_handler(
    headers: HeaderMap,
    State(st): State<AppState>,
) -> ApiResult<BackupRecord> {
    let claims = require_admin(&headers, &st.security)?;
    let rec = st
        .db
        .create_verified_backup(&st.config.backup_dir, &claims.username)
        .await?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "BACKUP_CREATED",
            "backup",
            Some(&rec.id),
            None,
            json!({ "file_path": rec.file_path, "sha256": rec.checksum_sha256 }),
        )
        .await;
    Ok(Json(rec))
}


#[derive(Deserialize)]
struct CountryIpsQuery {
    cidr: String,
    page: Option<u64>,
    page_size: Option<u64>,
    only_reported: Option<bool>,
    rdns: Option<bool>,
}

/// IP explorer: every address of one of the country's prefixes, with all evidence per address.
async fn get_country_ips(
    headers: HeaderMap,
    Path(iso): Path<String>,
    Query(q): Query<CountryIpsQuery>,
    State(st): State<AppState>,
) -> ApiResult<crate::country_ips::IpExplorerPage> {
    let _ = extract_claims(&headers, &st.security)?;
    let req = crate::country_ips::ExplorerRequest {
        iso,
        cidr: q.cidr,
        page: q.page.unwrap_or(0),
        page_size: q.page_size.unwrap_or(256),
        only_reported: q.only_reported.unwrap_or(false),
        rdns: q.rdns.unwrap_or(false),
    };
    crate::country_ips::explore_prefix(&st.db, &st.geoip, &st.global_live, req)
        .await
        .map(Json)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))
}

async fn get_country_profile(
    Path(iso): Path<String>,
    State(st): State<AppState>,
) -> ApiResult<crate::country_profile::CountryProfile> {
    let profile = crate::country_profile::cached_country_profile(&st.db, &st.geoip, &iso)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(profile.as_ref().clone()))
}

/// Observed traffic with one country: remote hosts (with reverse DNS), local targets,
/// programs, ASNs, events and the flow log.
async fn get_country_activity(
    Path(iso): Path<String>,
    Query(tr): Query<TimeRangeQuery>,
    State(st): State<AppState>,
) -> ApiResult<crate::country_activity::CountryActivity> {
    let (since, until, label) = tr.resolve_bounds();
    let activity = crate::country_activity::build_country_activity(
        &st.db,
        &iso,
        &label,
        since.as_deref(),
        until.as_deref(),
    )
    .await
    .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(activity))
}

#[derive(Deserialize)]
struct GlobalLiveQuery {
    after_bgp: Option<u64>,
    after_attack: Option<u64>,
    after_packet: Option<u64>,
}

/// Global Internet live view (RIPE RIS BGP updates, blocklist.de attack reports, DShield).
/// Polling this endpoint keeps the upstream streams running.
async fn get_global_live(
    Query(q): Query<GlobalLiveQuery>,
    State(st): State<AppState>,
) -> ApiResult<crate::global_live::GlobalLiveSnapshot> {
    Ok(Json(st.global_live.snapshot(q.after_bgp.unwrap_or(0), q.after_attack.unwrap_or(0), q.after_packet.unwrap_or(0)).await))
}

#[derive(Deserialize)]
struct GlobalTraceQuery {
    iso: Option<String>,
    after: Option<u64>,
}

/// Where a country's IP ranges travel across the Internet (live BGP AS-path traces).
async fn get_global_trace(
    Query(q): Query<GlobalTraceQuery>,
    State(st): State<AppState>,
) -> ApiResult<crate::global_live::TraceSnapshot> {
    Ok(Json(st.global_live.trace_snapshot(q.iso, q.after.unwrap_or(0)).await))
}

#[derive(Deserialize)]
struct AttackerListQuery {
    search: Option<String>,
    country: Option<String>,
    category: Option<String>,
    source: Option<String>,
    asn: Option<i64>,
    only_seen: Option<bool>,
    sort: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

/// Every attacker IP collected from public threat feeds, merged per IP, geolocated, scored.
async fn get_attackers(
    Query(q): Query<AttackerListQuery>,
    State(st): State<AppState>,
) -> ApiResult<crate::attackers::AttackerListResponse> {
    let res = st
        .global_live
        .attackers
        .list(crate::attackers::AttackerQuery {
            search: q.search,
            country: q.country,
            category: q.category,
            source: q.source,
            asn: q.asn,
            only_seen: q.only_seen.unwrap_or(false),
            sort: q.sort,
            limit: q.limit.unwrap_or(100),
            offset: q.offset.unwrap_or(0),
        })
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(res))
}

async fn get_attacker_detail(
    Path(ip): Path<String>,
    State(st): State<AppState>,
) -> ApiResult<crate::attackers::AttackerDetail> {
    let d = st
        .global_live
        .attackers
        .detail(&ip)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(d))
}

/// Live BGP route trace for the network an attacker IP lives in (RIPEstat).
async fn get_attacker_trace(
    Path(ip): Path<String>,
    State(st): State<AppState>,
) -> ApiResult<crate::attackers::RouteTrace> {
    let t = st
        .global_live
        .attackers
        .trace(&ip)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    Ok(Json(t))
}

async fn get_nmap_status(State(st): State<AppState>) -> ApiResult<crate::nmap_scan::NmapStatus> {
    Ok(Json(st.global_live.nmap.status()))
}

#[derive(Deserialize)]
struct NmapListQuery {
    ip: Option<String>,
}

async fn list_nmap_scans(
    Query(q): Query<NmapListQuery>,
    State(st): State<AppState>,
) -> ApiResult<Vec<crate::nmap_scan::ScanJob>> {
    Ok(Json(st.global_live.nmap.jobs_for(q.ip.as_deref()).await))
}

async fn get_nmap_scan(Path(id): Path<String>, State(st): State<AppState>) -> ApiResult<crate::nmap_scan::ScanJob> {
    st.global_live
        .nmap
        .job(&id)
        .await
        .map(Json)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "scan not found".into()))
}

#[derive(Deserialize)]
struct StartNmapReq {
    target: String,
    profile: String,
    /// The requester confirms they own the host or have written permission to scan it.
    #[serde(default)]
    authorized: bool,
}

/// Starts a controlled Nmap scan of ONE IP. Analyst role; public IPs need an explicit
/// authorization acknowledgment; every scan is written to the hash-chained audit log.
async fn start_nmap_scan(
    headers: HeaderMap,
    State(st): State<AppState>,
    Json(req): Json<StartNmapReq>,
) -> ApiResult<crate::nmap_scan::ScanJob> {
    let claims = require_analyst(&headers, &st.security)?;
    let target: std::net::IpAddr = req.target.trim().parse().map_err(|_| {
        ApiError(StatusCode::BAD_REQUEST, "target must be a single IPv4 or IPv6 address (no ranges or hostnames)".into())
    })?;
    let scope = st.geoip.lookup(target).await;
    if scope.is_global_routable && !req.authorized {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Scanning a public IP requires confirming you own it or have written permission to test it".into(),
        ));
    }
    let job = st
        .global_live
        .nmap
        .start(target, &req.profile, &claims.username)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "NMAP_SCAN_STARTED",
            "ip",
            Some(&job.target),
            None,
            json!({
                "scan_id": job.id,
                "profile": job.profile,
                "command": job.command,
                "scope": scope.scope,
                "authorization_acknowledged": req.authorized,
            }),
        )
        .await;
    Ok(Json(job))
}

/// Every IP tied to a country in the live worldwide view, plus its live BGP activity.
async fn get_global_country(
    Path(iso): Path<String>,
    State(st): State<AppState>,
) -> ApiResult<crate::global_live::CountryLiveView> {
    st.global_live
        .country_view(&iso)
        .await
        .map(Json)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))
}

#[derive(Deserialize)]
struct GlobalPacketsQuery {
    after: Option<u64>,
    country: Option<String>,
    intent: Option<String>,
}

/// Worldwide suspicious packets (DShield sensors) from live attackers, classified.
/// Where each attack type (DDoS, brute force, web, mail, bot, malware, scan) comes from, per country.
/// Cloudflare Radar token: `CLOUDFLARE_RADAR_TOKEN` env first, then the AES-256-GCM encrypted
/// `cloudflare_radar_token` setting. Malformed tokens are ignored (never sent in a header).
async fn resolve_radar_token(st: &AppState) -> Option<String> {
    let env = std::env::var("CLOUDFLARE_RADAR_TOKEN").ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let tok = match env {
        Some(v) => v,
        None => {
            let (val, is_secret) = st.db.get_setting("cloudflare_radar_token").await.ok()??;
            let plain = if is_secret { st.security.decrypt_secret(&val).ok()? } else { val };
            plain.trim().to_string()
        }
    };
    crate::ddos_radar::valid_token(&tok).then_some(tok)
}

async fn get_global_ddos(headers: HeaderMap, State(st): State<AppState>) -> ApiResult<crate::global_live::DdosSnapshot> {
    let _ = extract_claims(&headers, &st.security)?;
    let token = resolve_radar_token(&st).await;
    Ok(Json(st.global_live.ddos_snapshot(token).await))
}

async fn get_lan_devices(headers: HeaderMap, State(st): State<AppState>) -> ApiResult<crate::lan_discovery::LanSnapshot> {
    let _ = extract_claims(&headers, &st.security)?;
    Ok(Json(st.global_live.lan.snapshot().await))
}

#[derive(Deserialize, Default)]
struct LanScanReq {
    cidr: Option<String>,
}

/// Starts a ping + TCP sweep of one private subnet attached to this PC (Analyst role, audited).
async fn post_lan_scan(
    headers: HeaderMap,
    State(st): State<AppState>,
    body: Option<Json<LanScanReq>>,
) -> ApiResult<Value> {
    let claims = require_analyst(&headers, &st.security)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let sn = st
        .global_live
        .lan
        .start_scan(req.cidr, &claims.username)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "LAN_SCAN_STARTED",
            "subnet",
            Some(&sn.cidr),
            None,
            json!({ "interface": sn.interface, "addresses": sn.addresses, "method": "icmp-echo + tcp-connect (common ports)" }),
        )
        .await;
    Ok(Json(json!({ "ok": true, "subnet": sn })))
}

#[derive(Deserialize)]
struct LiveCountryQuery {
    window: Option<i64>,
    after_attack: Option<u64>,
    after_packet: Option<u64>,
    after_bgp: Option<u64>,
}

/// Live per-country monitor (UI polls it every second): this PC's flows/packets with the country
/// plus worldwide third-party data about it.
async fn get_live_country(
    headers: HeaderMap,
    Path(iso): Path<String>,
    Query(q): Query<LiveCountryQuery>,
    State(st): State<AppState>,
) -> ApiResult<crate::country_live::CountryLiveMonitor> {
    let _ = extract_claims(&headers, &st.security)?;
    let req = crate::country_live::CountryLiveRequest {
        iso,
        window_secs: q.window.unwrap_or(900),
        after_attack: q.after_attack.unwrap_or(0),
        after_packet: q.after_packet.unwrap_or(0),
        after_bgp: q.after_bgp.unwrap_or(0),
    };
    crate::country_live::build_country_live(&st.db, &st.geoip, &st.global_live, req)
        .await
        .map(Json)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))
}

async fn get_global_attack_types(State(st): State<AppState>) -> ApiResult<crate::global_live::AttackTypesSnapshot> {
    Ok(Json(st.global_live.attack_types_snapshot().await))
}

async fn get_global_packets(
    Query(q): Query<GlobalPacketsQuery>,
    State(st): State<AppState>,
) -> ApiResult<crate::global_live::PacketCaptureSnapshot> {
    Ok(Json(st.global_live.packet_snapshot(q.after.unwrap_or(0), q.country, q.intent).await))
}

/// Every country's worldwide activity (not this PC's traffic).
async fn get_global_countries(State(st): State<AppState>) -> ApiResult<crate::global_live::GlobalCountriesSnapshot> {
    st.global_live
        .countries_snapshot()
        .await
        .map(Json)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

/// One network (AS): announced routes, IPs inside them, neighbours, live routes it carries.
async fn get_global_asn(Path(asn): Path<String>, State(st): State<AppState>) -> ApiResult<crate::global_live::AsnLiveView> {
    let n: u32 = asn
        .trim()
        .trim_start_matches(['A', 'S', 'a', 's'])
        .parse()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "ASN must look like 23752 or AS23752".into()))?;
    st.global_live.asn_view(n).await.map(Json).map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))
}

/// One IP: GeoIP, feed evidence, live reports and the DShield packet log (where its packets went).
async fn get_global_ip(Path(ip): Path<String>, State(st): State<AppState>) -> ApiResult<crate::global_live::IpLiveView> {
    let addr: std::net::IpAddr =
        ip.trim().parse().map_err(|_| ApiError(StatusCode::BAD_REQUEST, "not an IPv4/IPv6 address".into()))?;
    st.global_live
        .ip_view(addr)
        .await
        .map(Json)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn get_source_catalog() -> ApiResult<Vec<crate::source_catalog::SourceDescription>> {
    Ok(Json(crate::source_catalog::catalog()))
}

#[derive(Deserialize)]
struct ThroughputQuery {
    seconds: Option<usize>,
}

/// Per-second interface throughput time series (up to the last 15 minutes).
async fn get_monitor_throughput(
    Query(q): Query<ThroughputQuery>,
    State(st): State<AppState>,
) -> ApiResult<Vec<ThroughputPoint>> {
    let secs = q.seconds.unwrap_or(300).clamp(10, crate::monitor::THROUGHPUT_HISTORY_LEN);
    Ok(Json(st.monitor_metrics.throughput_history(secs).await))
}


// ---------------------------------------------------------------------------------------------
// Network Forensics: This PC identity, observed traffic summary, public IP, PCAP import
// ---------------------------------------------------------------------------------------------

async fn get_forensics_host() -> ApiResult<crate::forensics::HostIdentity> {
    let ident = tokio::task::spawn_blocking(crate::forensics::host_identity)
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(ident))
}

async fn get_forensics_host_traffic(
    Query(tr): Query<TimeRangeQuery>,
    State(st): State<AppState>,
) -> ApiResult<crate::forensics::HostTrafficSummary> {
    const LIMIT: i64 = 20_000;
    let (since, until, label) = tr.resolve_bounds();
    let conns = st
        .db
        .list_connections(None, None, None, since.as_deref(), until.as_deref(), LIMIT)
        .await?;
    let records = st.db.list_ip_records(None, None, None, 5000).await?;
    let by_ip: std::collections::HashMap<String, IpRecord> =
        records.into_iter().map(|r| (r.ip.clone(), r)).collect();
    Ok(Json(crate::forensics::summarise_host_traffic(
        &conns,
        &by_ip,
        &label,
        since,
        until,
        LIMIT as usize,
    )))
}

/// Explicit, user-triggered lookup of this network's public address via RIPEstat.
async fn post_forensics_public_ip(
    headers: HeaderMap,
    State(st): State<AppState>,
) -> ApiResult<crate::forensics::PublicIpInfo> {
    let claims = extract_claims(&headers, &st.security)?;
    let info = crate::forensics::lookup_public_ip(&st.geoip)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e.to_string()))?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "PUBLIC_IP_LOOKUP",
            "forensics",
            None,
            None,
            json!({ "source": "stat.ripe.net whats-my-ip" }),
        )
        .await;
    Ok(Json(info))
}

async fn list_pcap_imports() -> ApiResult<Vec<crate::forensics::PcapSummary>> {
    Ok(Json(crate::forensics::list_imports()))
}

async fn get_pcap_import(Path(id): Path<String>) -> ApiResult<crate::forensics::PcapAnalysis> {
    crate::forensics::get_import(&id)
        .map(Json)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "No such PCAP import (imports are kept in memory, newest 8)".into()))
}

#[derive(Deserialize)]
struct PcapImportQuery {
    filename: Option<String>,
}

/// Raw capture bytes in the request body (`application/octet-stream`). Analyst role.
async fn import_pcap(
    headers: HeaderMap,
    Query(q): Query<PcapImportQuery>,
    State(st): State<AppState>,
    body: axum::body::Bytes,
) -> ApiResult<crate::forensics::PcapAnalysis> {
    let claims = require_analyst(&headers, &st.security)?;
    let name: String = q
        .filename
        .unwrap_or_else(|| "upload.pcap".into())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "._- ".contains(*c))
        .take(120)
        .collect();
    let name = if name.trim().is_empty() { "upload.pcap".to_string() } else { name };
    let analysis = crate::forensics::analyse_pcap(
        &body,
        &name,
        &claims.username,
        &st.db,
        &st.geoip,
        &st.intel.cidr_index,
    )
    .await
    .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "PCAP_IMPORTED",
            "forensics",
            Some(&analysis.summary.id),
            None,
            json!({
                "file_name": analysis.summary.file_name,
                "sha256": analysis.summary.file_sha256,
                "bytes": analysis.summary.file_size,
                "packets": analysis.summary.total_packets,
            }),
        )
        .await;
    Ok(Json(analysis))
}


#[derive(Deserialize)]
struct SiteQuery {
    target: String,
}

/// Passive website / URL investigation (DNS, RDAP, hosting, tech stack, security headers, TLS,
/// OSV known-vulnerable libraries, popularity, this host's traffic with the site).
async fn investigate_site(
    headers: HeaderMap,
    Query(q): Query<SiteQuery>,
    State(st): State<AppState>,
) -> ApiResult<crate::site_intel::SiteInvestigation> {
    let claims = extract_claims(&headers, &st.security)?;
    static LAST: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>> =
        std::sync::OnceLock::new();
    {
        let mut last = LAST.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
        if let Some(t) = last.get(&claims.username) {
            if t.elapsed() < Duration::from_secs(3) {
                return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "One website investigation every 3 seconds".into()));
            }
        }
        last.insert(claims.username.clone(), std::time::Instant::now());
    }
    let res = crate::site_intel::investigate(&q.target, &st.db, &st.geoip, &st.intel.cidr_index)
        .await
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _ = st
        .db
        .append_audit_log(
            &claims.username,
            &claims.role,
            "WEBSITE_INVESTIGATED",
            "site",
            Some(&res.host),
            None,
            json!({ "url": res.url, "risk": res.risk_score }),
        )
        .await;
    Ok(Json(res))
}
