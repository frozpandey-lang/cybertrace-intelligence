//! Worldwide DDoS attack data from **Cloudflare Radar** (`api.cloudflare.com/client/v4/radar/attacks`).
//!
//! Cloudflare mitigates a large share of the world's DDoS traffic and publishes aggregates of it:
//! which countries layer-3/4 floods and layer-7 (HTTP) DDoS attacks come from and which they hit,
//! plus the protocol and attack-vector mix (SYN flood, UDP flood, ...). Values are **percentages of
//! all attacks Cloudflare saw**, never counts, and Radar publishes no attacker IPs.
//!
//! The API needs a free Cloudflare API token (`CLOUDFLARE_RADAR_TOKEN` or the encrypted
//! `cloudflare_radar_token` system setting). Without one this module reports
//! `awaiting_credentials` and returns nothing: no data is invented. Responses are cached for
//! 15 minutes; `401/403` stops polling until the token changes and `429 Retry-After` is honored.

use chrono::Utc;
use serde::Serialize;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

const RADAR_BASE: &str = "https://api.cloudflare.com/client/v4/radar/attacks";
const CACHE_SECS: i64 = 900;
const DATE_RANGE: &str = "1d";

#[derive(Debug, Clone, Serialize)]
pub struct RadarLocation {
    pub iso: String,
    pub name: Option<String>,
    pub rank: Option<u32>,
    /// Share of all attacks of this layer, in percent.
    pub pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RadarShare {
    pub name: String,
    pub pct: f64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct RadarDdos {
    /// "awaiting_credentials" | "ok" | "partial" | "error" | "auth_failed" | "rate_limited"
    pub state: String,
    pub detail: Option<String>,
    pub fetched_at: Option<String>,
    pub date_range: String,
    pub l3_origin: Vec<RadarLocation>,
    pub l3_target: Vec<RadarLocation>,
    pub l7_origin: Vec<RadarLocation>,
    pub l7_target: Vec<RadarLocation>,
    pub l3_protocol: Vec<RadarShare>,
    pub l3_vector: Vec<RadarShare>,
}

#[derive(Default)]
struct Cache {
    data: Option<RadarDdos>,
    fetched_unix: i64,
    token_hash: Option<String>,
    blocked_until: i64,
    auth_failed_for: Option<String>,
}

#[derive(Clone)]
pub struct DdosRadar {
    client: reqwest::Client,
    cache: Arc<Mutex<Cache>>,
}

enum Fetch {
    Ok(Value),
    Auth(u16),
    RateLimited(i64),
    Err(String),
}

fn token_fingerprint(t: &str) -> String {
    crate::collector::compute_sha256_hex(t.as_bytes())
}

/// Valid Cloudflare API tokens are URL-safe ASCII; reject anything else before it reaches a header.
pub fn valid_token(t: &str) -> bool {
    (20..=200).contains(&t.len()) && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn parse_locations(v: &Value, prefix: &str) -> Vec<RadarLocation> {
    let iso_key = format!("{prefix}CountryAlpha2");
    let name_key = format!("{prefix}CountryName");
    v.pointer("/result/top_0")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|r| {
                    let iso = r.get(&iso_key)?.as_str()?.trim().to_ascii_uppercase();
                    // Only real ISO-3166-1 alpha-2 codes; never guess a location.
                    if iso.len() != 2 || !iso.chars().all(|c| c.is_ascii_uppercase()) {
                        return None;
                    }
                    Some(RadarLocation {
                        iso,
                        name: r.get(&name_key).and_then(Value::as_str).map(str::to_string),
                        rank: r.get("rank").and_then(Value::as_u64).map(|n| n as u32),
                        pct: num(r.get("value"))?,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn num(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn parse_summary(v: &Value) -> Vec<RadarShare> {
    let mut out: Vec<RadarShare> = v
        .pointer("/result/summary_0")
        .and_then(Value::as_object)
        .map(|m| m.iter().filter_map(|(k, val)| Some(RadarShare { name: k.clone(), pct: num(Some(val))? })).collect())
        .unwrap_or_default();
    out.sort_by(|a, b| b.pct.partial_cmp(&a.pct).unwrap_or(std::cmp::Ordering::Equal));
    out
}

impl Default for DdosRadar {
    fn default() -> Self {
        Self::new()
    }
}

impl DdosRadar {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .user_agent(crate::global_live::USER_AGENT)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .build()
            .expect("reqwest client");
        Self { client, cache: Arc::new(Mutex::new(Cache::default())) }
    }

    async fn get(&self, token: &str, path: &str) -> Fetch {
        let url = format!("{RADAR_BASE}{path}");
        let resp = match self.client.get(&url).bearer_auth(token).send().await {
            Ok(r) => r,
            Err(e) => return Fetch::Err(format!("{path}: {e}")),
        };
        let code = resp.status().as_u16();
        if code == 401 || code == 403 {
            return Fetch::Auth(code);
        }
        if code == 429 {
            let wait = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|h| h.to_str().ok())
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(300)
                .clamp(30, 3600);
            return Fetch::RateLimited(wait);
        }
        if !resp.status().is_success() {
            return Fetch::Err(format!("{path}: HTTP {code}"));
        }
        match resp.json::<Value>().await {
            Ok(v) if v.get("success").and_then(Value::as_bool) == Some(false) => Fetch::Err(format!(
                "{path}: {}",
                v.pointer("/errors/0/message").and_then(Value::as_str).unwrap_or("API error")
            )),
            Ok(v) => Fetch::Ok(v),
            Err(e) => Fetch::Err(format!("{path}: bad JSON ({e})")),
        }
    }

    /// Current Radar DDoS view. `token` is `None` when no credential is configured.
    pub async fn snapshot(&self, token: Option<String>) -> RadarDdos {
        let Some(token) = token else {
            return RadarDdos {
                state: "awaiting_credentials".into(),
                detail: Some(
                    "Needs a free Cloudflare API token (dash.cloudflare.com → My Profile → API Tokens). Set CLOUDFLARE_RADAR_TOKEN or save 'cloudflare_radar_token' as a secret in System Settings.".into(),
                ),
                date_range: DATE_RANGE.into(),
                ..Default::default()
            };
        };
        let fp = token_fingerprint(&token);
        let now = Utc::now().timestamp();
        let mut c = self.cache.lock().await;
        if c.auth_failed_for.as_deref() == Some(fp.as_str()) {
            return c.data.clone().unwrap_or_default();
        }
        let fresh = c.token_hash.as_deref() == Some(fp.as_str()) && now - c.fetched_unix < CACHE_SECS;
        if fresh || now < c.blocked_until {
            if let Some(d) = &c.data {
                return d.clone();
            }
        }
        if now < c.blocked_until {
            return RadarDdos { state: "rate_limited".into(), detail: Some("Cloudflare asked us to wait (429)".into()), date_range: DATE_RANGE.into(), ..Default::default() };
        }

        let q = format!("dateRange={DATE_RANGE}&limit=20&format=json");
        let paths = [
            format!("/layer3/top/locations/origin?{q}"),
            format!("/layer3/top/locations/target?{q}"),
            format!("/layer7/top/locations/origin?{q}"),
            format!("/layer7/top/locations/target?{q}"),
            format!("/layer3/summary/protocol?dateRange={DATE_RANGE}&format=json"),
            format!("/layer3/summary/vector?dateRange={DATE_RANGE}&format=json"),
        ];
        let mut out = RadarDdos { date_range: DATE_RANGE.into(), ..Default::default() };
        let mut errors = Vec::new();
        let mut ok = 0;
        for (i, p) in paths.iter().enumerate() {
            match self.get(&token, p).await {
                Fetch::Ok(v) => {
                    ok += 1;
                    match i {
                        0 => out.l3_origin = parse_locations(&v, "origin"),
                        1 => out.l3_target = parse_locations(&v, "target"),
                        2 => out.l7_origin = parse_locations(&v, "origin"),
                        3 => out.l7_target = parse_locations(&v, "target"),
                        4 => out.l3_protocol = parse_summary(&v),
                        _ => out.l3_vector = parse_summary(&v),
                    }
                }
                Fetch::Auth(code) => {
                    c.auth_failed_for = Some(fp.clone());
                    let d = RadarDdos {
                        state: "auth_failed".into(),
                        detail: Some(format!("Cloudflare rejected the token (HTTP {code}). Create a token with Radar read access and save it again.")),
                        date_range: DATE_RANGE.into(),
                        ..Default::default()
                    };
                    c.data = Some(d.clone());
                    return d;
                }
                Fetch::RateLimited(wait) => {
                    c.blocked_until = now + wait;
                    errors.push(format!("rate limited, retry in {wait}s"));
                    break;
                }
                Fetch::Err(e) => errors.push(e),
            }
        }
        out.state = if ok == paths.len() { "ok" } else if ok > 0 { "partial" } else { "error" }.into();
        out.detail = if errors.is_empty() { None } else { Some(errors.join("; ")) };
        out.fetched_at = Some(Utc::now().to_rfc3339());
        if ok == 0 {
            // Keep serving the last good data, but say the refresh failed.
            if let Some(prev) = c.data.clone().filter(|d| d.state == "ok" || d.state == "partial") {
                return RadarDdos { state: "error".into(), detail: out.detail, ..prev };
            }
        }
        c.data = Some(out.clone());
        c.fetched_unix = now;
        c.token_hash = Some(fp);
        c.auth_failed_for = None;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_radar_top_locations_and_summary() {
        let v = json!({"success": true, "result": {"top_0": [
            {"originCountryAlpha2": "US", "originCountryName": "United States", "rank": 1, "value": "12.5"},
            {"originCountryAlpha2": "XX?", "originCountryName": "bad", "rank": 2, "value": "1"},
            {"originCountryAlpha2": "np", "originCountryName": "Nepal", "rank": 3, "value": 0.4}
        ]}});
        let l = parse_locations(&v, "origin");
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].iso, "US");
        assert!((l[0].pct - 12.5).abs() < 1e-9);
        assert_eq!(l[1].iso, "NP");
        let s = parse_summary(&json!({"result": {"summary_0": {"UDP": "20.1", "TCP": "75.3", "GRE": "x"}}}));
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].name, "TCP");
        assert!(valid_token("abcdefghij_klmnopqrst-123"));
        assert!(!valid_token("short"));
        assert!(!valid_token("has spaces in it but long enough"));
    }
}
