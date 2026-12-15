use crate::collector::{compute_sha256_hex, decode_feed_container, DataCollector, FetchOutcome, FetchRequest};
use crate::db::{Database, UpsertFeedStats};
use crate::geoip::classify_ip_scope;
use crate::models::{SyncSource, ThreatIndicator};
use anyhow::{bail, Result};
use chrono::Utc;
use ipnet::IpNet;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

#[derive(Debug, Default, Clone)]
pub struct ParsedFeedBatch {
    pub downloaded_count: i64,
    pub valid_indicators: Vec<ThreatIndicator>,
    pub invalid_or_skipped: i64,
}

#[derive(Debug, Clone)]
pub struct FeedSyncOutcome {
    pub status: String,
    pub http_status: i32,
    pub sha256_hex: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub records_downloaded: i64,
    pub records_processed: i64,
    pub records_duplicate: i64,
    pub records_failed: i64,
}

/// Fast bucketed CIDR prefix matcher for IPv4 (indexed by first octet + broad prefixes)
/// and IPv6 (indexed by first 16-bit segment + broad prefixes).
#[derive(Clone, Default)]
pub struct CidrThreatIndex {
    v4_buckets: Arc<RwLock<HashMap<u8, Vec<(ipnet::Ipv4Net, ThreatIndicator)>>>>,
    v4_broad: Arc<RwLock<Vec<(ipnet::Ipv4Net, ThreatIndicator)>>>,
    v6_buckets: Arc<RwLock<HashMap<u16, Vec<(ipnet::Ipv6Net, ThreatIndicator)>>>>,
    v6_broad: Arc<RwLock<Vec<(ipnet::Ipv6Net, ThreatIndicator)>>>,
}

impl CidrThreatIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn reload_from_db(&self, db: &Database) -> Result<usize> {
        let cidrs = db.load_active_cidr_indicators().await?;
        self.rebuild(&cidrs).await;
        Ok(cidrs.len())
    }

    pub async fn rebuild(&self, indicators: &[ThreatIndicator]) {
        let mut v4_map: HashMap<u8, Vec<(ipnet::Ipv4Net, ThreatIndicator)>> = HashMap::new();
        let mut v4_br = Vec::new();
        let mut v6_map: HashMap<u16, Vec<(ipnet::Ipv6Net, ThreatIndicator)>> = HashMap::new();
        let mut v6_br = Vec::new();

        for ind in indicators {
            if ind.indicator_type != "cidr" || !ind.is_active {
                continue;
            }
            if let Ok(net) = IpNet::from_str(&ind.indicator) {
                match net {
                    IpNet::V4(n4) => {
                        if n4.prefix_len() >= 8 {
                            let first_oct = n4.addr().octets()[0];
                            v4_map.entry(first_oct).or_default().push((n4, ind.clone()));
                        } else {
                            v4_br.push((n4, ind.clone()));
                        }
                    }
                    IpNet::V6(n6) => {
                        if n6.prefix_len() >= 16 {
                            let first_seg = n6.addr().segments()[0];
                            v6_map.entry(first_seg).or_default().push((n6, ind.clone()));
                        } else {
                            v6_br.push((n6, ind.clone()));
                        }
                    }
                }
            }
        }

        *self.v4_buckets.write().await = v4_map;
        *self.v4_broad.write().await = v4_br;
        *self.v6_buckets.write().await = v6_map;
        *self.v6_broad.write().await = v6_br;
    }

    pub async fn match_ip(&self, ip: IpAddr) -> Vec<ThreatIndicator> {
        let mut matches = Vec::new();
        match ip {
            IpAddr::V4(v4) => {
                let first = v4.octets()[0];
                if let Some(bucket) = self.v4_buckets.read().await.get(&first) {
                    for (net, ind) in bucket {
                        if net.contains(&v4) {
                            matches.push(ind.clone());
                        }
                    }
                }
                for (net, ind) in self.v4_broad.read().await.iter() {
                    if net.contains(&v4) {
                        matches.push(ind.clone());
                    }
                }
            }
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return Box::pin(self.match_ip(IpAddr::V4(mapped))).await;
                }
                let first = v6.segments()[0];
                if let Some(bucket) = self.v6_buckets.read().await.get(&first) {
                    for (net, ind) in bucket {
                        if net.contains(&v6) {
                            matches.push(ind.clone());
                        }
                    }
                }
                for (net, ind) in self.v6_broad.read().await.iter() {
                    if net.contains(&v6) {
                        matches.push(ind.clone());
                    }
                }
            }
        }
        matches
    }
}

pub async fn sync_threat_feed(
    source: &SyncSource,
    collector: &DataCollector,
    db: &Database,
    cidr_index: &CidrThreatIndex,
    fetch_url: &str,
    redact_secret: Option<String>,
) -> Result<FeedSyncOutcome> {
    let mut req = FetchRequest::new(fetch_url);
    req.etag = source.etag.clone();
    req.last_modified = source.last_modified_header.clone();
    req.redact_secret = redact_secret;
    req.timeout_secs = 120;

    match collector.fetch(&req).await? {
        FetchOutcome::NotModified { http_status } => Ok(FeedSyncOutcome {
            status: "up_to_date".to_string(),
            http_status: http_status as i32,
            sha256_hex: source.checksum_sha256.clone(),
            etag: source.etag.clone(),
            last_modified: source.last_modified_header.clone(),
            records_downloaded: 0,
            records_processed: 0,
            records_duplicate: 0,
            records_failed: 0,
        }),
        FetchOutcome::Downloaded {
            bytes,
            sha256_hex,
            etag,
            last_modified,
            http_status,
            ..
        } => {
            let decoded = decode_feed_container(bytes)?;
            let text = String::from_utf8_lossy(&decoded);
            let parsed = parse_feed_payload(source, &text)?;
            if parsed.downloaded_count > 0 && parsed.valid_indicators.is_empty() {
                bail!(
                    "Feed payload contained {} entries but none could be validated; upstream format may have changed",
                    parsed.downloaded_count
                );
            }

            // Deduplicate within the same downloaded payload before DB transaction
            let mut dedup_map: HashMap<(String, String), ThreatIndicator> = HashMap::new();
            for ind in parsed.valid_indicators {
                dedup_map.insert((ind.indicator.clone(), ind.indicator_type.clone()), ind);
            }
            let unique_batch: Vec<ThreatIndicator> = dedup_map.into_values().collect();
            let in_batch_dups =
                (parsed.downloaded_count - parsed.invalid_or_skipped - unique_batch.len() as i64)
                    .max(0);

            let db_stats: UpsertFeedStats = db.upsert_threat_indicators(&unique_batch).await?;

            // Full-snapshot feeds publish the complete current list, so anything missing has been
            // delisted by the provider. "Recent additions" exports (URLhaus, MalwareBazaar) are
            // deltas and must never be reconciled this way.
            let mut delisted = 0;
            if is_snapshot_feed(&source.format) {
                let present: Vec<(String, String)> = unique_batch
                    .iter()
                    .map(|i| (i.indicator.clone(), i.indicator_type.clone()))
                    .collect();
                let touch = matches!(source.format.as_str(), "ip_list_txt" | "spamhaus_drop_json");
                delisted = db.reconcile_feed_snapshot(&source.id, &present, touch).await?;
                if delisted > 0 {
                    tracing::info!(source = %source.id, delisted, "Deactivated indicators delisted by provider");
                }
            }

            if delisted > 0 || unique_batch.iter().any(|i| i.indicator_type == "cidr") {
                let _ = cidr_index.reload_from_db(db).await;
            }

            Ok(FeedSyncOutcome {
                status: "succeeded".to_string(),
                http_status: http_status as i32,
                sha256_hex: Some(sha256_hex),
                etag,
                last_modified,
                records_downloaded: parsed.downloaded_count,
                records_processed: db_stats.processed,
                records_duplicate: db_stats.unchanged_duplicates + in_batch_dups,
                records_failed: parsed.invalid_or_skipped,
            })
        }
    }
}

pub fn parse_feed_payload(source: &SyncSource, payload: &str) -> Result<ParsedFeedBatch> {
    match source.format.as_str() {
        "feodo_json" => parse_feodo_json(source, payload),
        "sslbl_csv" => parse_sslbl_csv(source, payload),
        "urlhaus_csv" => parse_urlhaus_csv(source, payload),
        "malwarebazaar_sha256" | "malwarebazaar_csv" => parse_malwarebazaar(source, payload),
        "spamhaus_drop_json" => parse_spamhaus_drop(source, payload),
        "ip_list_txt" => parse_ip_or_cidr_list(source, payload),
        other => bail!("Unsupported threat feed format: {other}"),
    }
}

/// Feeds that republish their complete current list on every download.
pub fn is_snapshot_feed(format: &str) -> bool {
    matches!(format, "feodo_json" | "sslbl_csv" | "spamhaus_drop_json" | "ip_list_txt")
}

/// Upper bound on entries read from one plain-text list (blocklist.de "all" is ~30-60k lines).
const MAX_LIST_ENTRIES: usize = 2_000_000;
/// Upper bound on rows read from one "recent" CSV export.
const MAX_CSV_ROWS: usize = 500_000;

/// Honest per-provider classification for plain IP/CIDR lists: what the provider actually
/// asserts about a listed address (category, confidence 0-100, severity).
fn list_feed_profile(source_id: &str) -> (&'static str, i32, &'static str) {
    match source_id {
        "feed-emerging-threats" => ("compromised_host", 80, "medium"),
        "feed-cinsscore" => ("malicious_scanner", 70, "medium"),
        "feed-blocklist-de" => ("brute_force_attacker", 75, "medium"),
        "feed-firehol-level1" => ("aggregated_blocklist", 85, "high"),
        _ => ("reported_malicious", 65, "medium"),
    }
}

fn validate_global_ip(raw: &str) -> Option<(String, String)> {
    let ip = IpAddr::from_str(raw.trim()).ok()?;
    let (ver, _scope, is_global) = classify_ip_scope(ip);
    if !is_global {
        return None;
    }
    Some((ip.to_string(), ver))
}

fn validate_safe_cidr(raw: &str) -> Option<(String, String)> {
    let net = IpNet::from_str(raw.trim()).ok()?.trunc();
    let (ver, _scope, is_global) = classify_ip_scope(net.addr());
    if !is_global {
        return None;
    }
    match net {
        IpNet::V4(n4) if n4.prefix_len() < 8 => return None,
        IpNet::V6(n6) if n6.prefix_len() < 16 => return None,
        _ => {}
    }
    Some((net.to_string(), ver))
}

#[derive(Debug, Deserialize)]
struct FeodoEntry {
    ip_address: String,
    port: Option<u16>,
    status: Option<String>,
    as_number: Option<i64>,
    first_seen: Option<String>,
    last_online: Option<String>,
    malware: Option<String>,
}

fn parse_feodo_json(source: &SyncSource, payload: &str) -> Result<ParsedFeedBatch> {
    let now = Utc::now().to_rfc3339();
    let entries: Vec<FeodoEntry> = if payload.trim_start().starts_with('[') {
        serde_json::from_str(payload)?
    } else if let Ok(val) = serde_json::from_str::<serde_json::Value>(payload) {
        if let Some(arr) = val.get("data").and_then(|d| d.as_array()) {
            serde_json::from_value(serde_json::Value::Array(arr.clone()))?
        } else {
            Vec::new()
        }
    } else {
        return parse_ip_or_cidr_list(source, payload);
    };

    let mut batch = ParsedFeedBatch {
        downloaded_count: entries.len() as i64,
        ..Default::default()
    };

    for e in entries {
        let Some((clean_ip, ip_ver)) = validate_global_ip(&e.ip_address) else {
            batch.invalid_or_skipped += 1;
            continue;
        };
        let mut tags = vec!["botnet_c2".to_string(), "feodo".to_string()];
        if let Some(p) = e.port {
            tags.push(format!("port:{p}"));
        }
        if let Some(st) = &e.status {
            tags.push(format!("status:{st}"));
        }
        if let Some(asn) = e.as_number {
            tags.push(format!("AS{asn}"));
        }
        if let Some(mw) = &e.malware {
            tags.push(mw.to_ascii_lowercase());
        }

        let confidence = if e.status.as_deref() == Some("online") {
            92
        } else {
            78
        };
        let severity = if confidence >= 90 { "high" } else { "medium" }.to_string();
        let first_seen = e.first_seen.clone().unwrap_or_else(|| now.clone());
        let last_seen = e.last_online.clone().unwrap_or_else(|| now.clone());
        let hash_input = format!(
            "{}|{}|{:?}|{:?}|{}",
            clean_ip, source.id, e.malware, e.status, last_seen
        );

        batch.valid_indicators.push(ThreatIndicator {
            id: Uuid::new_v4().to_string(),
            indicator: clean_ip,
            indicator_type: "ip".to_string(),
            ip_version: Some(ip_ver),
            source_id: source.id.clone(),
            source_name: source.name.clone(),
            threat_category: "botnet_c2".to_string(),
            malware_family: e.malware,
            confidence,
            severity,
            first_seen,
            last_seen,
            source_reported_at: Some(now.clone()),
            sighting_count: 1,
            tags,
            reference_url: Some("https://feodotracker.abuse.ch/browse/".to_string()),
            raw_attribution: source.attribution.clone(),
            record_hash: compute_sha256_hex(hash_input.as_bytes()),
            is_active: true,
        });
    }

    Ok(batch)
}

fn parse_sslbl_csv(source: &SyncSource, payload: &str) -> Result<ParsedFeedBatch> {
    let now = Utc::now().to_rfc3339();
    let mut batch = ParsedFeedBatch::default();

    let clean_lines: Vec<&str> = payload
        .lines()
        .map(|l| l.trim())
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with('#')
                && !l.to_ascii_lowercase().starts_with("firstseen")
                && !l.to_ascii_lowercase().starts_with("listingdate")
        })
        .collect();

    batch.downloaded_count = clean_lines.len() as i64;
    let joined = clean_lines.join("\n");
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(joined.as_bytes());

    for rec in rdr.records() {
        let Ok(row) = rec else {
            batch.invalid_or_skipped += 1;
            continue;
        };
        if row.len() < 2 {
            batch.invalid_or_skipped += 1;
            continue;
        }
        let first_seen = row.get(0).unwrap_or("").trim();
        let ip_raw = row.get(1).unwrap_or("").trim();
        let port_raw = row.get(2).unwrap_or("").trim();
        let reason_raw = row.get(3).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

        let Some((clean_ip, ip_ver)) = validate_global_ip(ip_raw) else {
            batch.invalid_or_skipped += 1;
            continue;
        };

        let mut tags = vec!["ssl_c2".to_string(), "sslbl".to_string()];
        if !port_raw.is_empty() {
            tags.push(format!("port:{port_raw}"));
        }
        let fs = if first_seen.is_empty() {
            now.clone()
        } else {
            first_seen.to_string()
        };
        let hash_input = format!("{}|{}|{}|{:?}", clean_ip, source.id, fs, reason_raw);

        batch.valid_indicators.push(ThreatIndicator {
            id: Uuid::new_v4().to_string(),
            indicator: clean_ip,
            indicator_type: "ip".to_string(),
            ip_version: Some(ip_ver),
            source_id: source.id.clone(),
            source_name: source.name.clone(),
            threat_category: "ssl_c2".to_string(),
            malware_family: reason_raw,
            confidence: 85,
            severity: "high".to_string(),
            first_seen: fs,
            last_seen: now.clone(),
            source_reported_at: Some(now.clone()),
            sighting_count: 1,
            tags,
            reference_url: Some("https://sslbl.abuse.ch/ssl-certificates/".to_string()),
            raw_attribution: source.attribution.clone(),
            record_hash: compute_sha256_hex(hash_input.as_bytes()),
            is_active: true,
        });
    }

    Ok(batch)
}

/// Locates a CSV header (commented with `#` as abuse.ch does, or plain) that contains `marker`
/// and maps lower-cased column names to positions.
fn csv_header_map(payload: &str, marker: &str) -> Option<HashMap<String, usize>> {
    for line in payload.lines().take(64) {
        let normalized = normalize_csv_line(line.trim().trim_start_matches('#').trim());
        let candidate = normalized.as_str();
        if !candidate.to_ascii_lowercase().contains(marker) {
            continue;
        }
        let mut rdr = csv::ReaderBuilder::new()
            .has_headers(false)
            .from_reader(candidate.as_bytes());
        if let Some(Ok(rec)) = rdr.records().next() {
            return Some(
                rec.iter()
                    .enumerate()
                    .map(|(i, name)| (name.trim().to_ascii_lowercase(), i))
                    .collect(),
            );
        }
    }
    None
}

/// Returns data rows only: drops comments, blank lines and an un-commented header row.
/// abuse.ch CSV exports separate quoted fields with `", "`; a space before the opening quote
/// breaks RFC 4180 quoting, so it is normalised first.
fn normalize_csv_line(line: &str) -> String {
    line.replace("\", \"", "\",\"")
}

fn csv_data_rows(payload: &str, header_marker: &str, limit: usize) -> Vec<String> {
    payload
        .lines()
        .map(|l| normalize_csv_line(l.trim()))
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with('#')
                && !l.to_ascii_lowercase().contains(header_marker)
        })
        .take(limit)
        .collect()
}

fn col<'r>(row: &'r csv::StringRecord, map: &HashMap<String, usize>, name: &str, fallback: usize) -> &'r str {
    let idx = map.get(name).copied().unwrap_or(fallback);
    row.get(idx).map(|v| v.trim()).unwrap_or("")
}

fn parse_urlhaus_csv(source: &SyncSource, payload: &str) -> Result<ParsedFeedBatch> {
    let now = Utc::now().to_rfc3339();
    let mut batch = ParsedFeedBatch::default();
    // Legacy and v2 exports: id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
    let header = csv_header_map(payload, "dateadded").unwrap_or_default();
    let rows = csv_data_rows(payload, "dateadded", MAX_CSV_ROWS);
    batch.downloaded_count = rows.len() as i64;
    let joined = rows.join("\n");

    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(joined.as_bytes());

    for rec in rdr.records() {
        let Ok(row) = rec else {
            batch.invalid_or_skipped += 1;
            continue;
        };
        let date_added = col(&row, &header, "dateadded", 1);
        let url_str = col(&row, &header, "url", 2);
        let url_status = col(&row, &header, "url_status", 3);
        let last_online = col(&row, &header, "last_online", 4);
        let threat = {
            let t = col(&row, &header, "threat", 5);
            if t.is_empty() { "malware_download" } else { t }
        };
        let tags_str = col(&row, &header, "tags", 6);
        let ref_link = {
            let r = col(&row, &header, "urlhaus_link", 7);
            if r.starts_with("https://") { r } else { "https://urlhaus.abuse.ch/browse/" }
        };

        if !url_str.starts_with("http://") && !url_str.starts_with("https://") {
            batch.invalid_or_skipped += 1;
            continue;
        }

        let mut tags: Vec<String> = tags_str
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty() && t != "None")
            .collect();
        tags.push(threat.to_string());
        if !url_status.is_empty() {
            tags.push(format!("status:{url_status}"));
        }

        let malware_family = tags.first().cloned().filter(|t| t != threat);
        let fs = if date_added.is_empty() { now.clone() } else { date_added.to_string() };
        let ls = if last_online.is_empty() || last_online == "None" { fs.clone() } else { last_online.to_string() };
        let online = url_status == "online";
        let conf = if online { 88 } else { 70 };
        let sev = if online { "high" } else { "medium" }.to_string();

        let mk = |indicator: String, itype: &str, ver: Option<String>, hash: String| ThreatIndicator {
            id: Uuid::new_v4().to_string(),
            indicator,
            indicator_type: itype.to_string(),
            ip_version: ver,
            source_id: source.id.clone(),
            source_name: source.name.clone(),
            threat_category: "malware_distribution".to_string(),
            malware_family: malware_family.clone(),
            confidence: conf,
            severity: sev.clone(),
            first_seen: fs.clone(),
            last_seen: ls.clone(),
            source_reported_at: Some(now.clone()),
            sighting_count: 1,
            tags: tags.clone(),
            reference_url: Some(ref_link.to_string()),
            raw_attribution: source.attribution.clone(),
            record_hash: hash,
            is_active: true,
        };

        // URL indicator (always), plus the literal host IP when the URL is IP-based so live
        // network flows correlate against it.
        let url_hash = compute_sha256_hex(format!("{url_str}|{}|{url_status}|{ls}", source.id).as_bytes());
        batch.valid_indicators.push(mk(url_str.to_string(), "url", None, url_hash));
        if let Some(host_ip) = extract_ip_host_from_url(url_str) {
            if let Some((clean_ip, ip_ver)) = validate_global_ip(&host_ip) {
                let ip_hash = compute_sha256_hex(format!("{clean_ip}|{}|{url_status}|{ls}", source.id).as_bytes());
                batch.valid_indicators.push(mk(clean_ip, "ip", Some(ip_ver), ip_hash));
            }
        }
    }

    Ok(batch)
}

fn extract_ip_host_from_url(url_str: &str) -> Option<String> {
    let after_scheme = url_str
        .strip_prefix("http://")
        .or_else(|| url_str.strip_prefix("https://"))?;
    let authority = after_scheme.split('/').next()?;
    let host_port = authority.rsplit('@').next()?;
    if let Some(v6_inside) = host_port.strip_prefix('[') {
        let end = v6_inside.find(']')?;
        return Some(v6_inside[..end].to_string());
    }
    let host = host_port.split(':').next()?;
    if IpAddr::from_str(host).is_ok() {
        Some(host.to_string())
    } else {
        None
    }
}

/// MalwareBazaar exports: current `recent.csv` (first_seen_utc, sha256_hash, md5_hash, sha1_hash,
/// reporter, file_name, file_type_guess, mime_type, signature, ...) or the legacy SHA-256 text list.
fn parse_malwarebazaar(source: &SyncSource, payload: &str) -> Result<ParsedFeedBatch> {
    let now = Utc::now().to_rfc3339();
    let mut batch = ParsedFeedBatch::default();
    let header = csv_header_map(payload, "sha256_hash");
    let rows = csv_data_rows(payload, "sha256_hash", MAX_CSV_ROWS);
    batch.downloaded_count = rows.len() as i64;

    let is_hex64 = |v: &str| v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit());
    let joined = rows.join("\n");
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(joined.as_bytes());

    for rec in rdr.records() {
        let Ok(row) = rec else {
            batch.invalid_or_skipped += 1;
            continue;
        };
        let (sha_raw, first_seen, file_type, signature, reporter) = match &header {
            Some(map) => (
                col(&row, map, "sha256_hash", 1),
                col(&row, map, "first_seen_utc", 0),
                col(&row, map, "file_type_guess", 6),
                col(&row, map, "signature", 8),
                col(&row, map, "reporter", 4),
            ),
            None => (row.get(0).unwrap_or("").trim(), "", "", "", ""),
        };
        if !is_hex64(sha_raw) {
            batch.invalid_or_skipped += 1;
            continue;
        }
        let sha = sha_raw.to_ascii_lowercase();
        let clean = |v: &str| Some(v.to_string()).filter(|x| !x.is_empty() && x != "n/a" && x != "None");
        let family = clean(signature);
        let mut tags = vec!["malwarebazaar".to_string(), "sha256".to_string()];
        if let Some(ft) = clean(file_type) {
            tags.push(format!("filetype:{ft}"));
        }
        if let Some(r) = clean(reporter) {
            tags.push(format!("reporter:{r}"));
        }
        let fs = clean(first_seen).unwrap_or_else(|| now.clone());
        batch.valid_indicators.push(ThreatIndicator {
            id: Uuid::new_v4().to_string(),
            indicator: sha.clone(),
            indicator_type: "sha256".to_string(),
            ip_version: None,
            source_id: source.id.clone(),
            source_name: source.name.clone(),
            threat_category: "malware_sample".to_string(),
            malware_family: family.clone(),
            confidence: 90,
            severity: "high".to_string(),
            first_seen: fs.clone(),
            last_seen: fs,
            source_reported_at: Some(now.clone()),
            sighting_count: 1,
            tags,
            reference_url: Some(format!("https://bazaar.abuse.ch/sample/{sha}/")),
            raw_attribution: source.attribution.clone(),
            record_hash: compute_sha256_hex(format!("{sha}|{}|{:?}", source.id, family).as_bytes()),
            is_active: true,
        });
    }

    Ok(batch)
}

#[derive(Debug, Deserialize)]
struct SpamhausDropLine {
    cidr: Option<String>,
    sblid: Option<String>,
    rir: Option<String>,
    #[serde(rename = "type")]
    line_type: Option<String>,
}

fn parse_spamhaus_drop(source: &SyncSource, payload: &str) -> Result<ParsedFeedBatch> {
    let now = Utc::now().to_rfc3339();
    let mut batch = ParsedFeedBatch::default();

    for raw_line in payload.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }

        if line.starts_with('{') {
            if let Ok(parsed) = serde_json::from_str::<SpamhausDropLine>(line) {
                if parsed.line_type.as_deref() == Some("metadata") {
                    continue;
                }
                batch.downloaded_count += 1;
                let Some(cidr_raw) = parsed.cidr else {
                    batch.invalid_or_skipped += 1;
                    continue;
                };
                let Some((clean_cidr, ip_ver)) = validate_safe_cidr(&cidr_raw) else {
                    batch.invalid_or_skipped += 1;
                    continue;
                };
                let mut tags = vec!["spamhaus_drop".to_string(), "hijacked_netblock".to_string()];
                if let Some(sbl) = &parsed.sblid {
                    tags.push(sbl.clone());
                }
                if let Some(rir) = &parsed.rir {
                    tags.push(format!("rir:{rir}"));
                }
                let ref_url = parsed
                    .sblid
                    .as_ref()
                    .map(|s| format!("https://www.spamhaus.org/sbl/query/{s}"))
                    .or_else(|| Some("https://www.spamhaus.org/drop/".to_string()));
                let rec_hash = compute_sha256_hex(
                    format!("{}|{}|{:?}", clean_cidr, source.id, parsed.sblid).as_bytes(),
                );
                batch.valid_indicators.push(ThreatIndicator {
                    id: Uuid::new_v4().to_string(),
                    indicator: clean_cidr,
                    indicator_type: "cidr".to_string(),
                    ip_version: Some(ip_ver),
                    source_id: source.id.clone(),
                    source_name: source.name.clone(),
                    threat_category: "hijacked_netblock".to_string(),
                    malware_family: parsed.sblid,
                    confidence: 95,
                    severity: "critical".to_string(),
                    first_seen: now.clone(),
                    last_seen: now.clone(),
                    source_reported_at: Some(now.clone()),
                    sighting_count: 1,
                    tags,
                    reference_url: ref_url,
                    raw_attribution: source.attribution.clone(),
                    record_hash: rec_hash,
                    is_active: true,
                });
            } else {
                batch.downloaded_count += 1;
                batch.invalid_or_skipped += 1;
            }
        } else {
            // Classic Spamhaus text format: "1.10.16.0/20 ; SBL256894"
            batch.downloaded_count += 1;
            let mut parts = line.split(';');
            let cidr_part = parts.next().unwrap_or("").trim();
            let sbl_part = parts
                .next()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let Some((clean_cidr, ip_ver)) = validate_safe_cidr(cidr_part) else {
                batch.invalid_or_skipped += 1;
                continue;
            };
            let mut tags = vec!["spamhaus_drop".to_string()];
            if let Some(sbl) = &sbl_part {
                tags.push(sbl.clone());
            }
            let rec_hash = compute_sha256_hex(
                format!("{}|{}|{:?}", clean_cidr, source.id, sbl_part).as_bytes(),
            );
            batch.valid_indicators.push(ThreatIndicator {
                id: Uuid::new_v4().to_string(),
                indicator: clean_cidr,
                indicator_type: "cidr".to_string(),
                ip_version: Some(ip_ver),
                source_id: source.id.clone(),
                source_name: source.name.clone(),
                threat_category: "hijacked_netblock".to_string(),
                malware_family: sbl_part,
                confidence: 95,
                severity: "critical".to_string(),
                first_seen: now.clone(),
                last_seen: now.clone(),
                source_reported_at: Some(now.clone()),
                sighting_count: 1,
                tags,
                reference_url: Some("https://www.spamhaus.org/drop/".to_string()),
                raw_attribution: source.attribution.clone(),
                record_hash: rec_hash,
                is_active: true,
            });
        }
    }

    Ok(batch)
}

fn parse_ip_or_cidr_list(source: &SyncSource, payload: &str) -> Result<ParsedFeedBatch> {
    let now = Utc::now().to_rfc3339();
    let mut batch = ParsedFeedBatch::default();

    let (category, confidence, severity) = list_feed_profile(&source.id);
    for raw_line in payload.lines().take(MAX_LIST_ENTRIES) {
        let stripped = raw_line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if stripped.is_empty() {
            continue;
        }
        batch.downloaded_count += 1;
        let token = stripped.split_whitespace().next().unwrap_or("");

        if token.contains('/') {
            if let Some((clean_cidr, ip_ver)) = validate_safe_cidr(token) {
                let rec_hash =
                    compute_sha256_hex(format!("{}|{}", clean_cidr, source.id).as_bytes());
                batch.valid_indicators.push(ThreatIndicator {
                    id: Uuid::new_v4().to_string(),
                    indicator: clean_cidr,
                    indicator_type: "cidr".to_string(),
                    ip_version: Some(ip_ver),
                    source_id: source.id.clone(),
                    source_name: source.name.clone(),
                    threat_category: category.to_string(),
                    malware_family: None,
                    confidence,
                    severity: severity.to_string(),
                    first_seen: now.clone(),
                    last_seen: now.clone(),
                    source_reported_at: Some(now.clone()),
                    sighting_count: 1,
                    tags: vec![source.id.clone(), category.to_string()],
                    reference_url: Some(source.url.clone()),
                    raw_attribution: source.attribution.clone(),
                    record_hash: rec_hash,
                    is_active: true,
                });
                continue;
            }
        } else if let Some((clean_ip, ip_ver)) = validate_global_ip(token) {
            let rec_hash = compute_sha256_hex(format!("{}|{}", clean_ip, source.id).as_bytes());
            batch.valid_indicators.push(ThreatIndicator {
                id: Uuid::new_v4().to_string(),
                indicator: clean_ip,
                indicator_type: "ip".to_string(),
                ip_version: Some(ip_ver),
                source_id: source.id.clone(),
                source_name: source.name.clone(),
                threat_category: category.to_string(),
                malware_family: None,
                confidence,
                severity: severity.to_string(),
                first_seen: now.clone(),
                last_seen: now.clone(),
                source_reported_at: Some(now.clone()),
                sighting_count: 1,
                tags: vec![source.id.clone(), category.to_string()],
                reference_url: Some(source.url.clone()),
                raw_attribution: source.attribution.clone(),
                record_hash: rec_hash,
                is_active: true,
            });
            continue;
        }

        batch.invalid_or_skipped += 1;
    }

    Ok(batch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_source(id: &str, fmt: &str) -> SyncSource {
        SyncSource {
            id: id.to_string(),
            name: format!("Test {id}"),
            category: "threat_feed".to_string(),
            url: "https://example.org/feed".to_string(),
            format: fmt.to_string(),
            enabled: true,
            interval_seconds: 3600,
            etag: None,
            last_modified_header: None,
            dataset_version: None,
            checksum_sha256: None,
            current_status: "idle".to_string(),
            last_success_at: None,
            last_attempt_at: None,
            next_scheduled_at: None,
            records_downloaded: 0,
            records_processed: 0,
            records_failed: 0,
            consecutive_failures: 0,
            last_error: None,
            attribution: "Test Public Feed Attribution".to_string(),
            license_notes: "CC0".to_string(),
            created_at: "2026-12-14T00:00:00Z".to_string(),
            updated_at: "2026-12-14T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn test_parse_feodo_and_reject_private_ips() {
        let src = dummy_source("feed-feodo", "feodo_json");
        let json = r#"[
            {"ip_address":"8.8.4.4","port":443,"status":"online","as_number":15169,"first_seen":"2026-12-01","last_online":"2026-12-14","malware":"Pikabot"},
            {"ip_address":"192.168.1.10","port":443,"status":"online","malware":"BogusPrivate"}
        ]"#;
        let res = parse_feed_payload(&src, json).unwrap();
        assert_eq!(res.downloaded_count, 2);
        assert_eq!(res.valid_indicators.len(), 1);
        assert_eq!(res.invalid_or_skipped, 1);
        assert_eq!(res.valid_indicators[0].indicator, "8.8.4.4");
        assert_eq!(res.valid_indicators[0].malware_family.as_deref(), Some("Pikabot"));
    }

    #[test]
    fn test_parse_spamhaus_drop_ndjson_and_cidr_matching() {
        let src = dummy_source("feed-spamhaus", "spamhaus_drop_json");
        let ndjson = r#"{"cidr":"45.148.10.0/24","sblid":"SBL500123","rir":"ripencc"}
{"cidr":"2a0e:dc0::/29","sblid":"SBL600999","rir":"ripencc"}
{"type":"metadata","timestamp":1765680000}"#;

        let res = parse_feed_payload(&src, ndjson).unwrap();
        assert_eq!(res.valid_indicators.len(), 2);

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let idx = CidrThreatIndex::new();
            idx.rebuild(&res.valid_indicators).await;

            let m4 = idx.match_ip("45.148.10.77".parse().unwrap()).await;
            assert_eq!(m4.len(), 1);
            assert_eq!(m4[0].malware_family.as_deref(), Some("SBL500123"));

            let m6 = idx.match_ip("2a0e:dc0:1234::1".parse().unwrap()).await;
            assert_eq!(m6.len(), 1);

            let clean = idx.match_ip("1.1.1.1".parse().unwrap()).await;
            assert!(clean.is_empty());
        });
    }

    #[test]
    fn test_parse_urlhaus_extracts_ip_host() {
        let src = dummy_source("feed-urlhaus", "urlhaus_csv");
        let csv_data = "# comment\n\"29101\",\"2026-12-14 04:10:00\",\"http://91.92.240.15:8080/bin.sh\",\"online\",\"2026-12-14\",\"malware_download\",\"mirai,elf\",\"https://urlhaus.abuse.ch/url/29101/\",\"researcher\"\n";
        let res = parse_feed_payload(&src, csv_data).unwrap();
        // The malicious URL itself plus its literal host IP for live traffic correlation.
        assert_eq!(res.valid_indicators.len(), 2);
        let ip = res.valid_indicators.iter().find(|i| i.indicator_type == "ip").unwrap();
        assert_eq!(ip.indicator, "91.92.240.15");
        assert_eq!(ip.malware_family.as_deref(), Some("mirai"));
        let url = res.valid_indicators.iter().find(|i| i.indicator_type == "url").unwrap();
        assert_eq!(url.indicator, "http://91.92.240.15:8080/bin.sh");
    }

    #[test]
    fn test_parse_urlhaus_v2_export_with_commented_header() {
        let src = dummy_source("feed-urlhaus", "urlhaus_csv");
        let csv_data = "################\n# abuse.ch URLhaus\n# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n\"3500001\",\"2026-12-14 07:00:01\",\"https://evil.example.net/a.exe\",\"online\",\"2026-12-14 07:00:01\",\"malware_download\",\"exe,AsyncRAT\",\"https://urlhaus.abuse.ch/url/3500001/\",\"anonymous\"\n";
        let res = parse_feed_payload(&src, csv_data).unwrap();
        assert_eq!(res.downloaded_count, 1);
        assert_eq!(res.valid_indicators.len(), 1);
        assert_eq!(res.valid_indicators[0].indicator_type, "url");
        assert_eq!(res.valid_indicators[0].severity, "high");
    }

    #[test]
    fn test_parse_malwarebazaar_recent_csv() {
        let src = dummy_source("feed-malwarebazaar", "malwarebazaar_csv");
        let csv_data = "# MalwareBazaar recent\n# \"first_seen_utc\",\"sha256_hash\",\"md5_hash\",\"sha1_hash\",\"reporter\",\"file_name\",\"file_type_guess\",\"mime_type\",\"signature\",\"clamav\",\"vtpercent\",\"imphash\",\"ssdeep\",\"tlsh\"\n\"2026-12-14 06:59:12\", \"0f3c8f4b2a1e5d6c7b8a9f0e1d2c3b4a5f6e7d8c9b0a1f2e3d4c5b6a7f8e9d0c\", \"d41d8cd98f00b204e9800998ecf8427e\", \"da39a3ee5e6b4b0d3255bfef95601890afd80709\", \"abuse_ch\", \"invoice.exe\", \"exe\", \"application/x-dosexec\", \"AgentTesla\", \"n/a\", \"n/a\", \"n/a\", \"n/a\", \"n/a\"\nnot,a,valid,row\n";
        let res = parse_feed_payload(&src, csv_data).unwrap();
        assert_eq!(res.valid_indicators.len(), 1);
        assert_eq!(res.invalid_or_skipped, 1);
        let ind = &res.valid_indicators[0];
        assert_eq!(ind.indicator_type, "sha256");
        assert_eq!(ind.malware_family.as_deref(), Some("AgentTesla"));
        assert_eq!(ind.first_seen, "2026-12-14 06:59:12");
    }

    #[test]
    fn test_ip_list_is_not_truncated_and_uses_provider_category() {
        let src = dummy_source("feed-blocklist-de", "ip_list_txt");
        let payload: String = (0..20_000u32)
            .map(|i| format!("45.{}.{}.{}\n", (i >> 16) & 255, (i >> 8) & 255, i & 255))
            .collect();
        let res = parse_feed_payload(&src, &payload).unwrap();
        assert_eq!(res.valid_indicators.len(), 20_000);
        assert_eq!(res.valid_indicators[0].threat_category, "brute_force_attacker");
    }
}
