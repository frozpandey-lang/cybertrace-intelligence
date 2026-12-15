//! Attacker intelligence: every public attacker IP the platform has collected from threat
//! feeds (blocklist.de, CINSscore, Emerging Threats, Feodo, ...), merged per IP across
//! sources, geolocated, scored, and traceable through the global routing table.
//!
//! The route trace is fetched live from RIPE NCC's public RIPEstat API: the announced
//! prefix that contains the IP, its origin network, and the full BGP AS path to that
//! prefix as seen by RIPE's route collectors around the world. Nothing here is fabricated:
//! fields that a source does not provide stay empty.

use crate::db::Database;
use crate::geoip::GeoIpEngine;
use crate::global_live::CountCell;
use crate::models::ThreatIndicator;
use chrono::Utc;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, RwLock};
use tracing::{info, warn};

const INDEX_TTL_SECS: i64 = 900;
const INDEX_REFRESH_SECS: u64 = 300;
const TRACE_TTL_SECS: i64 = 1800;
const TRACE_CACHE_CAP: usize = 500;
const ASN_NAME_TTL_SECS: i64 = 86_400;
const MAX_NAMED_ASNS: usize = 18;
const RIPESTAT: &str = "https://stat.ripe.net/data";
const SOURCE_APP: &str = "cybertrace-intel";

#[derive(Debug, Clone, Serialize)]
pub struct AttackerRow {
    pub ip: String,
    pub ip_version: String,
    pub risk_score: u8,
    pub severity: String,
    pub categories: Vec<String>,
    pub sources: Vec<String>,
    pub malware_families: Vec<String>,
    pub confidence: i32,
    pub first_seen: String,
    pub last_seen: String,
    pub sightings: i64,
    pub reference_urls: Vec<String>,
    pub country_iso: Option<String>,
    pub country_name: Option<String>,
    pub city: Option<String>,
    pub asn: Option<i64>,
    pub asn_str: Option<String>,
    pub organization: Option<String>,
    pub network_range: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    /// This sensor has itself exchanged traffic with the IP.
    pub seen_by_sensor: bool,
}

struct AttackerIndex {
    built_at: String,
    built_unix: i64,
    rows: Vec<AttackerRow>,
    /// Blocklisted CIDR ranges (Spamhaus DROP, FireHOL, ...), merged per range across feeds.
    ranges: Vec<IndexedRange>,
}

struct IndexedRange {
    net: ipnet::IpNet,
    cidr: String,
    sources: Vec<String>,
    categories: Vec<String>,
    families: Vec<String>,
    severity: String,
    first_seen: String,
    last_seen: String,
    refs: Vec<String>,
}

/// Inclusive numeric span of a prefix, IPv4 mapped into the low u128 range.
fn net_span(n: &ipnet::IpNet) -> (bool, u128, u128) {
    match n {
        ipnet::IpNet::V4(n) => (false, u32::from(n.network()) as u128, u32::from(n.broadcast()) as u128),
        ipnet::IpNet::V6(n) => (true, u128::from(n.network()), u128::from(n.broadcast())),
    }
}

/// Sorted, merged spans of a set of prefixes, for O(log n) "is this IP inside any of them".
struct SpanSet {
    v4: Vec<(u128, u128)>,
    v6: Vec<(u128, u128)>,
}

impl SpanSet {
    fn new<'a>(nets: impl Iterator<Item = &'a ipnet::IpNet>) -> Self {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for n in nets {
            let (is6, a, b) = net_span(n);
            if is6 { v6.push((a, b)) } else { v4.push((a, b)) }
        }
        fn merge(mut v: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
            v.sort_unstable();
            let mut out: Vec<(u128, u128)> = Vec::with_capacity(v.len());
            for (a, b) in v {
                match out.last_mut() {
                    Some(l) if a <= l.1.saturating_add(1) => l.1 = l.1.max(b),
                    _ => out.push((a, b)),
                }
            }
            out
        }
        Self { v4: merge(v4), v6: merge(v6) }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let (v, x) = match ip {
            IpAddr::V4(a) => (&self.v4, u32::from(a) as u128),
            IpAddr::V6(a) => (&self.v6, u128::from(a)),
        };
        let i = v.partition_point(|s| s.0 <= x);
        i > 0 && v[i - 1].1 >= x
    }
}

#[derive(Debug, Clone, Default)]
pub struct AttackerQuery {
    pub search: Option<String>,
    pub country: Option<String>,
    pub category: Option<String>,
    pub source: Option<String>,
    pub asn: Option<i64>,
    pub only_seen: bool,
    pub sort: Option<String>,
    pub limit: usize,
    pub offset: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttackerFacets {
    pub countries: Vec<CountCell>,
    pub categories: Vec<CountCell>,
    pub sources: Vec<CountCell>,
    pub asns: Vec<CountCell>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttackerListResponse {
    pub index_built_at: String,
    pub total_attackers: usize,
    pub matched: usize,
    pub seen_by_sensor: usize,
    pub multi_source: usize,
    pub offset: usize,
    pub limit: usize,
    pub items: Vec<AttackerRow>,
    pub facets: AttackerFacets,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryRollup {
    pub iso: String,
    pub name: Option<String>,
    pub attacker_ips: usize,
    pub multi_source: usize,
    pub high_risk: usize,
    pub seen_by_sensor: usize,
    pub networks: usize,
    pub top_network: Option<CountCell>,
    pub top_category: Option<CountCell>,
    pub last_reported: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttackerDetail {
    pub attacker: Option<AttackerRow>,
    pub indicators: Vec<ThreatIndicator>,
    pub geo: crate::geoip::GeoAsnLookup,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerPath {
    pub peer_ip: String,
    pub as_path: Vec<u32>,
    pub last_updated: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CollectorPaths {
    pub rrc: String,
    pub location: String,
    pub paths: Vec<PeerPath>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UniquePath {
    pub as_path: Vec<u32>,
    pub seen_count: usize,
    pub locations: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RouteTrace {
    pub ip: String,
    pub fetched_at: String,
    pub prefix: Option<String>,
    pub origin_asns: Vec<u32>,
    pub asn_names: HashMap<u32, String>,
    pub routing_first_seen: Option<String>,
    pub routing_last_seen: Option<String>,
    pub ris_peers_seeing: Option<u64>,
    pub total_ris_peers: Option<u64>,
    pub route_objects: Vec<String>,
    pub more_specifics: usize,
    pub collectors: Vec<CollectorPaths>,
    pub unique_paths: Vec<UniquePath>,
    pub upstreams: Vec<CountCell>,
    pub transit: Vec<CountCell>,
    pub total_paths: usize,
    pub avg_path_len: f64,
    pub errors: Vec<String>,
    pub cached: bool,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnnouncedPrefix {
    pub prefix: String,
    pub ip_version: String,
    /// Number of addresses in the block (IPv6 blocks are given as a power of two).
    pub addresses: String,
    pub announced_since: Option<String>,
    pub announced_until: Option<String>,
    pub country_iso: Option<String>,
    pub city: Option<String>,
    /// Feed-reported attacker IPs that sit inside this block.
    pub attacker_ips: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AsnAttacker {
    #[serde(flatten)]
    pub row: AttackerRow,
    /// "asn_record+route" | "asn_record" | "route": why this IP is listed under the network.
    pub matched_by: String,
    /// The announced route (prefix) of this AS that contains the IP, if any.
    pub route: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlocklistedRange {
    pub cidr: String,
    pub addresses: String,
    /// The announced route of this AS the range overlaps.
    pub route: String,
    /// "inside_route" (range is part of the route) | "covers_route" (range spans the whole route)
    pub relation: String,
    pub sources: Vec<String>,
    pub categories: Vec<String>,
    pub malware_families: Vec<String>,
    pub severity: String,
    pub first_seen: String,
    pub last_seen: String,
    pub reference_urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AsnNeighbour {
    pub asn: u32,
    pub name: Option<String>,
    /// "upstream" (left of this AS in paths) | "downstream" (right) | "uncertain"
    pub relation: String,
    pub power: i64,
    pub v4_peers: i64,
    pub v6_peers: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AsnProfile {
    pub asn: u32,
    pub holder: Option<String>,
    pub announced: Option<bool>,
    pub registry_block: Option<String>,
    pub fetched_at: String,
    pub prefixes: Vec<AnnouncedPrefix>,
    pub v4_prefixes: usize,
    pub v6_prefixes: usize,
    pub ipv4_addresses: u64,
    pub neighbours: Vec<AsnNeighbour>,
    pub upstream_count: usize,
    pub downstream_count: usize,
    pub attacker_ips_total: usize,
    /// Attackers whose GeoIP ASN record is this AS.
    pub attackers_by_asn_record: usize,
    /// Attackers that sit inside a route this AS announces (counted even when GeoIP names another AS).
    pub attackers_by_route: usize,
    pub attackers: Vec<AsnAttacker>,
    /// Blocklisted CIDR ranges that overlap a route this AS announces.
    pub blocklisted_ranges: Vec<BlocklistedRange>,
    pub countries: Vec<CountCell>,
    pub errors: Vec<String>,
    pub cached: bool,
    pub source: String,
}

#[derive(Clone)]
pub struct AttackerIntel {
    geoip: GeoIpEngine,
    db: Database,
    client: reqwest::Client,
    index: Arc<RwLock<Option<Arc<AttackerIndex>>>>,
    rebuild: Arc<Mutex<()>>,
    traces: Arc<RwLock<HashMap<String, (i64, RouteTrace)>>>,
    asn_names: Arc<RwLock<HashMap<u32, (i64, Option<String>)>>>,
    asn_profiles: Arc<RwLock<HashMap<u32, (i64, AsnProfile)>>>,
    backoff_until: Arc<AtomicI64>,
}

fn now_unix() -> i64 {
    Utc::now().timestamp()
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn category_weight(c: &str) -> u32 {
    match c {
        "hijacked" => 72,
        "botnet_c2" | "ssl_c2" => 68,
        "malware" | "malware_distribution" => 62,
        "brute_force_attacker" => 50,
        "compromised_host" => 48,
        "malicious_scanner" => 44,
        _ => 42,
    }
}

/// Feed-derived 0–96 score: worst category, +14 per extra independent source, +10 if this
/// sensor saw it. A feed listing is evidence, not proof, so the score never reaches 100.
fn score(categories: &[String], sources: usize, seen: bool) -> u8 {
    let base = categories.iter().map(|c| category_weight(c)).max().unwrap_or(40);
    let extra = (sources.saturating_sub(1) as u32 * 14).min(28);
    let seen_bonus = if seen { 10 } else { 0 };
    (base + extra + seen_bonus).min(96) as u8
}

fn count_top<I: Iterator<Item = (String, Option<String>)>>(it: I, n: usize) -> Vec<CountCell> {
    let mut m: HashMap<String, (Option<String>, u64)> = HashMap::new();
    for (k, label) in it {
        let e = m.entry(k).or_insert((label, 0));
        e.1 += 1;
    }
    let mut v: Vec<CountCell> = m
        .into_iter()
        .map(|(key, (label, count))| CountCell { key, label, count })
        .collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then(a.key.cmp(&b.key)));
    v.truncate(n);
    v
}

impl AttackerIntel {
    pub fn new(geoip: GeoIpEngine, db: Database) -> Self {
        let client = reqwest::Client::builder()
            .user_agent("CyberTrace-Intelligence/2.0 (attacker route trace)")
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(45))
            .build()
            .expect("reqwest client");
        Self {
            geoip,
            db,
            client,
            index: Arc::new(RwLock::new(None)),
            rebuild: Arc::new(Mutex::new(())),
            traces: Arc::new(RwLock::new(HashMap::new())),
            asn_names: Arc::new(RwLock::new(HashMap::new())),
            asn_profiles: Arc::new(RwLock::new(HashMap::new())),
            backoff_until: Arc::new(AtomicI64::new(0)),
        }
    }

    async fn index(&self) -> anyhow::Result<Arc<AttackerIndex>> {
        self.index_with(false).await
    }

    /// `force` rebuilds even when the cached index is fresh (used by the background refresher,
    /// so user requests never pay for a rebuild).
    async fn index_with(&self, force: bool) -> anyhow::Result<Arc<AttackerIndex>> {
        if !force {
            if let Some(ix) = self.index.read().await.as_ref() {
                if now_unix() - ix.built_unix < INDEX_TTL_SECS {
                    return Ok(ix.clone());
                }
            }
        }
        let _guard = self.rebuild.lock().await;
        // Another caller may have rebuilt it while we waited.
        if let Some(ix) = self.index.read().await.as_ref() {
            let age = now_unix() - ix.built_unix;
            if (force && age < 30) || (!force && age < INDEX_TTL_SECS) {
                return Ok(ix.clone());
            }
        }
        let started = std::time::Instant::now();
        let indicators = self.db.list_active_ip_indicators().await?;
        let observed = self.db.list_observed_ip_set().await.unwrap_or_default();

        struct Acc {
            ip_version: Option<String>,
            categories: BTreeSet<String>,
            sources: BTreeSet<String>,
            families: BTreeSet<String>,
            refs: BTreeSet<String>,
            confidence: i32,
            severity: String,
            first_seen: String,
            last_seen: String,
            sightings: i64,
        }
        let mut by_ip: HashMap<String, Acc> = HashMap::new();
        for t in indicators {
            let e = by_ip.entry(t.indicator.clone()).or_insert_with(|| Acc {
                ip_version: t.ip_version.clone(),
                categories: BTreeSet::new(),
                sources: BTreeSet::new(),
                families: BTreeSet::new(),
                refs: BTreeSet::new(),
                confidence: 0,
                severity: String::new(),
                first_seen: t.first_seen.clone(),
                last_seen: t.last_seen.clone(),
                sightings: 0,
            });
            e.categories.insert(t.threat_category.clone());
            e.sources.insert(t.source_name.clone());
            if let Some(f) = t.malware_family.filter(|f| !f.is_empty()) {
                e.families.insert(f);
            }
            if let Some(r) = t.reference_url.filter(|r| !r.is_empty()) {
                e.refs.insert(r);
            }
            e.confidence = e.confidence.max(t.confidence);
            if severity_rank(&t.severity) > severity_rank(&e.severity) {
                e.severity = t.severity.clone();
            }
            if t.first_seen < e.first_seen {
                e.first_seen = t.first_seen.clone();
            }
            if t.last_seen > e.last_seen {
                e.last_seen = t.last_seen.clone();
            }
            e.sightings += t.sighting_count.max(1);
        }

        let mut rows = Vec::with_capacity(by_ip.len());
        for (ip, a) in by_ip {
            let Ok(addr) = ip.parse::<IpAddr>() else { continue };
            let g = self.geoip.lookup(addr).await;
            let seen = observed.contains(&ip);
            let categories: Vec<String> = a.categories.into_iter().collect();
            let sources: Vec<String> = a.sources.into_iter().collect();
            rows.push(AttackerRow {
                risk_score: score(&categories, sources.len(), seen),
                ip_version: a.ip_version.unwrap_or_else(|| g.ip_version.clone()),
                ip,
                severity: a.severity,
                categories,
                sources,
                malware_families: a.families.into_iter().collect(),
                confidence: a.confidence,
                first_seen: a.first_seen,
                last_seen: a.last_seen,
                sightings: a.sightings,
                reference_urls: a.refs.into_iter().take(4).collect(),
                country_iso: g.country_iso,
                country_name: g.country_name,
                city: g.city,
                asn: g.asn,
                asn_str: g.asn_str,
                organization: g.organization.or(g.isp),
                network_range: g.network_range,
                latitude: g.latitude,
                longitude: g.longitude,
                seen_by_sensor: seen,
            });
        }
        rows.sort_by(|a, b| b.risk_score.cmp(&a.risk_score).then(b.last_seen.cmp(&a.last_seen)));

        // Blocklisted ranges, merged per CIDR across feeds.
        let mut by_cidr: HashMap<String, IndexedRange> = HashMap::new();
        for t in self.db.load_active_cidr_indicators().await.unwrap_or_default() {
            let Ok(net) = t.indicator.parse::<ipnet::IpNet>() else { continue };
            let e = by_cidr.entry(t.indicator.clone()).or_insert_with(|| IndexedRange {
                net,
                cidr: t.indicator.clone(),
                sources: Vec::new(),
                categories: Vec::new(),
                families: Vec::new(),
                severity: String::new(),
                first_seen: t.first_seen.clone(),
                last_seen: t.last_seen.clone(),
                refs: Vec::new(),
            });
            for (v, x) in [(&mut e.sources, Some(t.source_name.clone())), (&mut e.categories, Some(t.threat_category.clone()))] {
                if let Some(x) = x.filter(|x| !x.is_empty() && !v.contains(x)) {
                    v.push(x);
                }
            }
            if let Some(f) = t.malware_family.filter(|f| !f.is_empty() && !e.families.contains(f)) {
                e.families.push(f);
            }
            if let Some(r) = t.reference_url.filter(|r| !r.is_empty() && !e.refs.contains(r) && e.refs.len() < 4) {
                e.refs.push(r);
            }
            if severity_rank(&t.severity) > severity_rank(&e.severity) {
                e.severity = t.severity.clone();
            }
            if t.first_seen < e.first_seen {
                e.first_seen = t.first_seen.clone();
            }
            if t.last_seen > e.last_seen {
                e.last_seen = t.last_seen.clone();
            }
        }
        let ranges: Vec<IndexedRange> = by_cidr.into_values().collect();
        info!(attackers = rows.len(), ranges = ranges.len(), ms = started.elapsed().as_millis() as u64, "attacker index rebuilt");
        let ix = Arc::new(AttackerIndex {
            built_at: Utc::now().to_rfc3339(),
            built_unix: now_unix(),
            rows,
            ranges,
        });
        *self.index.write().await = Some(ix.clone());
        Ok(ix)
    }

    /// Keeps the index fresh in the background so API requests never wait on a rebuild.
    pub fn spawn_refresher(&self) {
        let this = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(15)).await;
            loop {
                if let Err(e) = this.index_with(true).await {
                    warn!(error = %e, "attacker index refresh failed");
                }
                tokio::time::sleep(Duration::from_secs(INDEX_REFRESH_SECS)).await;
            }
        });
    }

    pub async fn list(&self, q: AttackerQuery) -> anyhow::Result<AttackerListResponse> {
        let ix = self.index().await?;
        let search = q.search.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let country = q.country.as_deref().map(|s| s.trim().to_ascii_uppercase()).filter(|s| !s.is_empty());
        let category = q.category.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let source = q.source.as_deref().map(str::trim).filter(|s| !s.is_empty());

        let matched: Vec<&AttackerRow> = ix
            .rows
            .iter()
            .filter(|r| country.as_deref().is_none_or(|c| r.country_iso.as_deref() == Some(c)))
            .filter(|r| category.is_none_or(|c| r.categories.iter().any(|x| x == c)))
            .filter(|r| source.is_none_or(|s| r.sources.iter().any(|x| x == s)))
            .filter(|r| q.asn.is_none_or(|a| r.asn == Some(a)))
            .filter(|r| !q.only_seen || r.seen_by_sensor)
            .filter(|r| {
                search.as_deref().is_none_or(|s| {
                    r.ip.contains(s)
                        || r.organization.as_deref().is_some_and(|o| o.to_ascii_lowercase().contains(s))
                        || r.asn_str.as_deref().is_some_and(|o| o.to_ascii_lowercase().contains(s))
                        || r.country_name.as_deref().is_some_and(|o| o.to_ascii_lowercase().contains(s))
                        || r.malware_families.iter().any(|f| f.to_ascii_lowercase().contains(s))
                })
            })
            .collect();

        let facets = AttackerFacets {
            countries: count_top(
                matched.iter().filter_map(|r| r.country_iso.clone().map(|c| (c, r.country_name.clone()))),
                40,
            ),
            categories: count_top(matched.iter().flat_map(|r| r.categories.iter().map(|c| (c.clone(), None))), 20),
            sources: count_top(matched.iter().flat_map(|r| r.sources.iter().map(|c| (c.clone(), None))), 20),
            asns: count_top(
                matched.iter().filter_map(|r| r.asn.map(|a| (format!("AS{a}"), r.organization.clone()))),
                25,
            ),
        };

        let mut sorted = matched.clone();
        match q.sort.as_deref() {
            Some("last_seen") => sorted.sort_by(|a, b| b.last_seen.cmp(&a.last_seen)),
            Some("sightings") => sorted.sort_by(|a, b| b.sightings.cmp(&a.sightings)),
            Some("sources") => sorted.sort_by(|a, b| b.sources.len().cmp(&a.sources.len()).then(b.risk_score.cmp(&a.risk_score))),
            Some("first_seen") => sorted.sort_by(|a, b| a.first_seen.cmp(&b.first_seen)),
            _ => {} // index is already ordered by risk, then recency
        }
        let limit = q.limit.clamp(1, 500);
        let items = sorted.iter().skip(q.offset).take(limit).map(|r| (*r).clone()).collect();

        Ok(AttackerListResponse {
            index_built_at: ix.built_at.clone(),
            total_attackers: ix.rows.len(),
            matched: matched.len(),
            seen_by_sensor: matched.iter().filter(|r| r.seen_by_sensor).count(),
            multi_source: matched.iter().filter(|r| r.sources.len() > 1).count(),
            offset: q.offset,
            limit,
            items,
            facets,
            note: "Attacker IPs reported by public threat feeds. A feed listing is evidence of observed abuse, not proof of identity; the country is the GeoIP registration of the IP block, not the person behind it. Risk is a feed-derived score (max 96).".into(),
        })
    }

    /// Per-country roll-up of the whole attacker index (every country, not a top-N).
    pub async fn country_rollup(&self) -> anyhow::Result<Vec<CountryRollup>> {
        let ix = self.index().await?;
        let mut m: HashMap<String, CountryRollup> = HashMap::new();
        let mut asns: HashMap<String, HashMap<String, (Option<String>, u64)>> = HashMap::new();
        let mut cats: HashMap<String, HashMap<String, u64>> = HashMap::new();
        for r in &ix.rows {
            let Some(c) = r.country_iso.clone() else { continue };
            let e = m.entry(c.clone()).or_insert_with(|| CountryRollup {
                iso: c.clone(),
                name: r.country_name.clone(),
                attacker_ips: 0,
                multi_source: 0,
                high_risk: 0,
                seen_by_sensor: 0,
                networks: 0,
                top_network: None,
                top_category: None,
                last_reported: None,
            });
            e.attacker_ips += 1;
            if r.sources.len() > 1 {
                e.multi_source += 1;
            }
            if r.risk_score >= 60 {
                e.high_risk += 1;
            }
            if r.seen_by_sensor {
                e.seen_by_sensor += 1;
            }
            if e.last_reported.as_deref().is_none_or(|t| r.last_seen.as_str() > t) {
                e.last_reported = Some(r.last_seen.clone());
            }
            if let Some(a) = &r.asn_str {
                asns.entry(c.clone()).or_default().entry(a.clone()).or_insert((r.organization.clone(), 0)).1 += 1;
            }
            for k in &r.categories {
                *cats.entry(c.clone()).or_default().entry(k.clone()).or_default() += 1;
            }
        }
        for (c, e) in m.iter_mut() {
            if let Some(a) = asns.get(c) {
                e.networks = a.len();
                e.top_network = a
                    .iter()
                    .max_by_key(|(_, (_, n))| *n)
                    .map(|(k, (label, n))| CountCell { key: k.clone(), label: label.clone(), count: *n });
            }
            e.top_category = cats.get(c).and_then(|m| m.iter().max_by_key(|(_, n)| **n)).map(|(k, n)| CountCell { key: k.clone(), label: None, count: *n });
        }
        let mut v: Vec<CountryRollup> = m.into_values().collect();
        v.sort_by(|a, b| b.attacker_ips.cmp(&a.attacker_ips));
        Ok(v)
    }

    pub async fn detail(&self, ip: &str) -> anyhow::Result<AttackerDetail> {
        let addr: IpAddr = ip.parse()?;
        let ix = self.index().await?;
        let ip = addr.to_string();
        Ok(AttackerDetail {
            attacker: ix.rows.iter().find(|r| r.ip == ip).cloned(),
            indicators: self.db.indicators_for_ip(&ip).await?,
            geo: self.geoip.lookup(addr).await,
        })
    }

    async fn ripestat(&self, endpoint: &str, resource: &str) -> Result<Value, String> {
        let wait = self.backoff_until.load(Ordering::Relaxed) - now_unix();
        if wait > 0 {
            return Err(format!("RIPEstat asked us to slow down; retrying in {wait}s"));
        }
        let url = format!("{RIPESTAT}/{endpoint}/data.json?resource={resource}&sourceapp={SOURCE_APP}");
        let resp = self.client.get(&url).send().await.map_err(|e| format!("{endpoint}: {e}"))?;
        let status = resp.status();
        if status.as_u16() == 429 || status.as_u16() == 403 {
            let retry = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<i64>().ok())
                .unwrap_or(120)
                .clamp(30, 3600);
            self.backoff_until.store(now_unix() + retry, Ordering::Relaxed);
            warn!(endpoint, status = status.as_u16(), retry, "RIPEstat rate limit honored");
            return Err(format!("{endpoint}: HTTP {} (backing off {retry}s)", status.as_u16()));
        }
        if !status.is_success() {
            return Err(format!("{endpoint}: HTTP {}", status.as_u16()));
        }
        let v: Value = resp.json().await.map_err(|e| format!("{endpoint}: {e}"))?;
        Ok(v.get("data").cloned().unwrap_or(Value::Null))
    }

    pub async fn asn_name(&self, asn: u32) -> Option<String> {
        if let Some((at, name)) = self.asn_names.read().await.get(&asn) {
            if now_unix() - at < ASN_NAME_TTL_SECS {
                return name.clone();
            }
        }
        let name = match self.ripestat("as-overview", &format!("AS{asn}")).await {
            Ok(d) => d.get("holder").and_then(Value::as_str).map(str::to_string).filter(|s| !s.is_empty()),
            Err(_) => return None, // do not cache failures
        };
        self.asn_names.write().await.insert(asn, (now_unix(), name.clone()));
        name
    }

    /// Full profile of one network (AS): every prefix it announces, the attacker IPs inside
    /// each, its upstream/downstream neighbours, from RIPEstat plus the local attacker index.
    pub async fn asn_profile(&self, asn: u32) -> Result<AsnProfile, String> {
        if let Some((at, p)) = self.asn_profiles.read().await.get(&asn) {
            if now_unix() - at < TRACE_TTL_SECS {
                let mut p = p.clone();
                p.cached = true;
                return Ok(p);
            }
        }
        let res = format!("AS{asn}");
        let (ov, ap, nb) = tokio::join!(
            self.ripestat("as-overview", &res),
            self.ripestat("announced-prefixes", &res),
            self.ripestat("asn-neighbours", &res),
        );
        let mut errors = Vec::new();
        let mut take = |r: Result<Value, String>| {
            r.unwrap_or_else(|e| {
                errors.push(e);
                Value::Null
            })
        };
        let (ov, ap, nb) = (take(ov), take(ap), take(nb));
        if ov.is_null() && ap.is_null() && nb.is_null() {
            return Err(errors.join("; "));
        }
        let holder = ov.get("holder").and_then(Value::as_str).map(str::to_string).filter(|s| !s.is_empty());
        if holder.is_some() {
            self.asn_names.write().await.insert(asn, (now_unix(), holder.clone()));
        }

        let announced: Vec<(&Value, &str, ipnet::IpNet)> = ap
            .get("prefixes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|p| {
                let s = p.get("prefix").and_then(Value::as_str)?;
                Some((p, s, s.parse::<ipnet::IpNet>().ok()?))
            })
            .collect();

        // Attacker IPs of this AS: those GeoIP registers to it, plus every one inside a route it
        // announces (the live routing table is the authority on who serves an address).
        let ix = self.index().await.map_err(|e| e.to_string())?;
        let spans = SpanSet::new(announced.iter().map(|(_, _, n)| n));
        let route_of = |ip: IpAddr| -> Option<String> {
            announced
                .iter()
                .filter(|(_, _, n)| n.contains(&ip))
                .max_by_key(|(_, _, n)| n.prefix_len())
                .map(|(_, s, _)| s.to_string())
        };
        let (mut by_record, mut by_route) = (0usize, 0usize);
        let mut matched: Vec<(IpAddr, AsnAttacker)> = Vec::new();
        for r in &ix.rows {
            let Ok(addr) = r.ip.parse::<IpAddr>() else { continue };
            let rec = r.asn == Some(asn as i64);
            let inside = spans.contains(addr);
            if !rec && !inside {
                continue;
            }
            by_record += rec as usize;
            by_route += inside as usize;
            matched.push((
                addr,
                AsnAttacker {
                    row: r.clone(),
                    matched_by: match (rec, inside) {
                        (true, true) => "asn_record+route",
                        (true, false) => "asn_record",
                        _ => "route",
                    }
                    .into(),
                    route: if inside { route_of(addr) } else { None },
                },
            ));
        }
        let attackers_total = matched.len();

        let mut blocklisted_ranges = Vec::new();
        for r in &ix.ranges {
            let hit = announced.iter().find(|(_, _, n)| n.contains(&r.net.network()) || r.net.contains(&n.network()));
            let Some((_, route, n)) = hit else { continue };
            blocklisted_ranges.push(BlocklistedRange {
                cidr: r.cidr.clone(),
                addresses: match r.net {
                    ipnet::IpNet::V4(x) => (1u64 << (32 - u32::from(x.prefix_len()))).to_string(),
                    ipnet::IpNet::V6(x) => format!("2^{}", 128 - u32::from(x.prefix_len())),
                },
                route: route.to_string(),
                relation: if n.contains(&r.net.network()) && n.prefix_len() <= r.net.prefix_len() { "inside_route" } else { "covers_route" }.into(),
                sources: r.sources.clone(),
                categories: r.categories.clone(),
                malware_families: r.families.clone(),
                severity: r.severity.clone(),
                first_seen: r.first_seen.clone(),
                last_seen: r.last_seen.clone(),
                reference_urls: r.refs.clone(),
            });
        }
        blocklisted_ranges.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));

        let mut prefixes = Vec::new();
        let (mut v4, mut v6, mut v4_addrs) = (0usize, 0usize, 0u64);
        let mut country_cells = Vec::new();
        for &(p, prefix, net) in &announced {
            let (ver, addresses) = match net {
                ipnet::IpNet::V4(n) => {
                    v4 += 1;
                    let c = 1u64 << (32 - u32::from(n.prefix_len()));
                    v4_addrs += c;
                    ("IPv4", c.to_string())
                }
                ipnet::IpNet::V6(n) => {
                    v6 += 1;
                    ("IPv6", format!("2^{}", 128 - u32::from(n.prefix_len())))
                }
            };
            let g = self.geoip.lookup(net.network()).await;
            if let Some(c) = &g.country_iso {
                country_cells.push((c.clone(), g.country_name.clone()));
            }
            let timelines = p.get("timelines").and_then(Value::as_array);
            prefixes.push(AnnouncedPrefix {
                prefix: prefix.to_string(),
                ip_version: ver.into(),
                addresses,
                announced_since: timelines
                    .and_then(|t| t.first())
                    .and_then(|t| t.get("starttime"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
                announced_until: timelines
                    .and_then(|t| t.last())
                    .and_then(|t| t.get("endtime"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
                country_iso: g.country_iso,
                city: g.city,
                attacker_ips: matched.iter().filter(|(a, _)| net.contains(a)).map(|(_, m)| m.row.ip.clone()).collect(),
            });
        }
        prefixes.sort_by(|a, b| {
            b.attacker_ips.len().cmp(&a.attacker_ips.len()).then(a.ip_version.cmp(&b.ip_version)).then(a.prefix.cmp(&b.prefix))
        });

        let mut neighbours: Vec<AsnNeighbour> = nb
            .get("neighbours")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|n| {
                Some(AsnNeighbour {
                    asn: n.get("asn").and_then(Value::as_u64)? as u32,
                    name: None,
                    relation: match n.get("type").and_then(Value::as_str) {
                        Some("left") => "upstream",
                        Some("right") => "downstream",
                        _ => "uncertain",
                    }
                    .into(),
                    power: n.get("power").and_then(Value::as_i64).unwrap_or(0),
                    v4_peers: n.get("v4_peers").and_then(Value::as_i64).unwrap_or(0),
                    v6_peers: n.get("v6_peers").and_then(Value::as_i64).unwrap_or(0),
                })
            })
            .collect();
        neighbours.sort_by(|a, b| a.relation.cmp(&b.relation).reverse().then(b.power.cmp(&a.power)));
        for chunk in neighbours.chunks_mut(6).take(4) {
            let names = futures_util::future::join_all(chunk.iter().map(|n| self.asn_name(n.asn))).await;
            for (n, name) in chunk.iter_mut().zip(names) {
                n.name = name;
            }
        }

        let profile = AsnProfile {
            asn,
            holder,
            announced: ov.get("announced").and_then(Value::as_bool),
            registry_block: ov.pointer("/block/desc").and_then(Value::as_str).map(str::to_string),
            fetched_at: Utc::now().to_rfc3339(),
            v4_prefixes: v4,
            v6_prefixes: v6,
            ipv4_addresses: v4_addrs,
            upstream_count: neighbours.iter().filter(|n| n.relation == "upstream").count(),
            downstream_count: neighbours.iter().filter(|n| n.relation == "downstream").count(),
            neighbours,
            prefixes,
            attacker_ips_total: attackers_total,
            attackers_by_asn_record: by_record,
            attackers_by_route: by_route,
            attackers: matched.into_iter().take(500).map(|(_, m)| m).collect(),
            blocklisted_ranges,
            countries: count_top(country_cells.into_iter(), 10),
            errors,
            cached: false,
            source: "RIPE NCC RIPEstat (as-overview, announced-prefixes, asn-neighbours) + local threat-feed attacker index".into(),
        };
        let mut cache = self.asn_profiles.write().await;
        if cache.len() > 300 {
            cache.clear();
        }
        cache.insert(asn, (now_unix(), profile.clone()));
        Ok(profile)
    }

    /// Live route trace of the network an attacker IP lives in, from RIPE's global collectors.
    pub async fn trace(&self, ip: &str) -> Result<RouteTrace, String> {
        let addr: IpAddr = ip.parse().map_err(|_| "not an IP address".to_string())?;
        let ip = addr.to_string();
        let g = self.geoip.lookup(addr).await;
        if !g.is_global_routable {
            return Err(format!("{ip} is {} scope and is not routed on the public Internet", g.scope));
        }
        if let Some((at, t)) = self.traces.read().await.get(&ip) {
            if now_unix() - at < TRACE_TTL_SECS {
                let mut t = t.clone();
                t.cached = true;
                return Ok(t);
            }
        }

        let (ni, lg, rs) = tokio::join!(
            self.ripestat("network-info", &ip),
            self.ripestat("looking-glass", &ip),
            self.ripestat("routing-status", &ip),
        );
        let mut errors = Vec::new();
        let ni = ni.unwrap_or_else(|e| {
            errors.push(e);
            Value::Null
        });
        let lg = lg.unwrap_or_else(|e| {
            errors.push(e);
            Value::Null
        });
        let rs = rs.unwrap_or_else(|e| {
            errors.push(e);
            Value::Null
        });
        if ni.is_null() && lg.is_null() {
            return Err(errors.join("; "));
        }

        let mut prefix = ni.get("prefix").and_then(Value::as_str).map(str::to_string);
        let mut origin_asns: Vec<u32> = ni
            .get("asns")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_str().and_then(|s| s.parse().ok()).or(x.as_u64().map(|n| n as u32))).collect())
            .unwrap_or_default();

        let mut collectors = Vec::new();
        let mut uniq: HashMap<Vec<u32>, (usize, BTreeSet<String>)> = HashMap::new();
        let mut total_paths = 0usize;
        let mut hop_sum = 0usize;
        for rrc in lg.get("rrcs").and_then(Value::as_array).into_iter().flatten() {
            let name = rrc.get("rrc").and_then(Value::as_str).unwrap_or_default().to_string();
            let location = rrc.get("location").and_then(Value::as_str).unwrap_or_default().to_string();
            let mut paths = Vec::new();
            for p in rrc.get("peers").and_then(Value::as_array).into_iter().flatten() {
                let as_path: Vec<u32> = p
                    .get("as_path")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .split_whitespace()
                    .filter_map(|s| s.trim_matches(|c| c == '{' || c == '}').parse().ok())
                    .collect();
                if as_path.is_empty() {
                    continue;
                }
                if prefix.is_none() {
                    prefix = p.get("prefix").and_then(Value::as_str).map(str::to_string);
                }
                // Collapse AS-path prepending (the same AS repeated) for the unique view.
                let mut dedup = as_path.clone();
                dedup.dedup();
                let e = uniq.entry(dedup.clone()).or_insert((0, BTreeSet::new()));
                e.0 += 1;
                if !location.is_empty() {
                    e.1.insert(location.clone());
                }
                total_paths += 1;
                hop_sum += dedup.len();
                paths.push(PeerPath {
                    peer_ip: p.get("peer").and_then(Value::as_str).unwrap_or_default().to_string(),
                    as_path,
                    last_updated: p.get("last_updated").and_then(Value::as_str).map(str::to_string),
                });
            }
            if !paths.is_empty() {
                collectors.push(CollectorPaths { rrc: name, location, paths });
            }
        }
        if origin_asns.is_empty() {
            let mut o: BTreeSet<u32> = BTreeSet::new();
            for k in uniq.keys() {
                if let Some(last) = k.last() {
                    o.insert(*last);
                }
            }
            origin_asns = o.into_iter().collect();
        }

        let mut unique_paths: Vec<UniquePath> = uniq
            .into_iter()
            .map(|(as_path, (seen_count, locs))| UniquePath { as_path, seen_count, locations: locs.into_iter().collect() })
            .collect();
        unique_paths.sort_by(|a, b| b.seen_count.cmp(&a.seen_count).then(a.as_path.len().cmp(&b.as_path.len())));

        let origin_set: HashSet<u32> = origin_asns.iter().copied().collect();
        // Upstream = the AS directly before the origin; transit = every non-origin AS.
        let upstreams = count_top(
            unique_paths.iter().flat_map(|u| {
                let n = u.as_path.len();
                let up = if n >= 2 { Some(u.as_path[n - 2]) } else { None };
                std::iter::repeat_n(up, u.seen_count).flatten().map(|a| (format!("AS{a}"), None))
            }),
            10,
        );
        let transit = count_top(
            unique_paths.iter().flat_map(|u| {
                u.as_path
                    .iter()
                    .filter(|a| !origin_set.contains(a))
                    .flat_map(move |a| std::iter::repeat_n(format!("AS{a}"), u.seen_count))
                    .map(|k| (k, None))
                    .collect::<Vec<_>>()
            }),
            15,
        );

        // Name the networks that matter most: origins, then the most frequent transit ASNs.
        let mut to_name: Vec<u32> = origin_asns.clone();
        for c in upstreams.iter().chain(transit.iter()) {
            if let Ok(a) = c.key.trim_start_matches("AS").parse::<u32>() {
                if !to_name.contains(&a) {
                    to_name.push(a);
                }
            }
        }
        to_name.truncate(MAX_NAMED_ASNS);
        let mut asn_names = HashMap::new();
        for chunk in to_name.chunks(6) {
            let names = futures_util::future::join_all(chunk.iter().map(|a| self.asn_name(*a))).await;
            for (a, n) in chunk.iter().zip(names) {
                if let Some(n) = n {
                    asn_names.insert(*a, n);
                }
            }
        }
        let label = |c: CountCell| CountCell {
            label: c.key.trim_start_matches("AS").parse::<u32>().ok().and_then(|a| asn_names.get(&a).cloned()),
            ..c
        };
        let upstreams = upstreams.into_iter().map(label).collect();
        let transit = transit.into_iter().map(label).collect();

        let visibility = rs.get("visibility").and_then(|v| v.get(if addr.is_ipv4() { "v4" } else { "v6" }));
        unique_paths.truncate(30);
        let trace = RouteTrace {
            ip: ip.clone(),
            fetched_at: Utc::now().to_rfc3339(),
            prefix,
            origin_asns,
            asn_names,
            routing_first_seen: rs.pointer("/first_seen/time").and_then(Value::as_str).map(str::to_string),
            routing_last_seen: rs.pointer("/last_seen/time").and_then(Value::as_str).map(str::to_string),
            ris_peers_seeing: visibility.and_then(|v| v.get("ris_peers_seeing")).and_then(Value::as_u64),
            total_ris_peers: visibility.and_then(|v| v.get("total_ris_peers")).and_then(Value::as_u64),
            route_objects: rs
                .get("origins")
                .and_then(Value::as_array)
                .map(|o| {
                    o.iter()
                        .flat_map(|x| x.get("route_objects").and_then(Value::as_array).cloned().unwrap_or_default())
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect()
                })
                .unwrap_or_default(),
            more_specifics: rs.get("more_specifics").and_then(Value::as_array).map(Vec::len).unwrap_or(0),
            collectors,
            unique_paths,
            upstreams,
            transit,
            total_paths,
            avg_path_len: if total_paths > 0 { hop_sum as f64 / total_paths as f64 } else { 0.0 },
            errors,
            cached: false,
            source: "RIPE NCC RIPEstat (network-info, looking-glass, routing-status, as-overview) — live global BGP table from RIPE RIS route collectors".into(),
        };

        let mut cache = self.traces.write().await;
        if cache.len() >= TRACE_CACHE_CAP {
            let cutoff = now_unix() - TRACE_TTL_SECS;
            cache.retain(|_, (at, _)| *at >= cutoff);
            if cache.len() >= TRACE_CACHE_CAP {
                cache.clear();
            }
        }
        cache.insert(ip, (now_unix(), trace.clone()));
        Ok(trace)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_is_explainable_and_capped() {
        let one = score(&["brute_force_attacker".into()], 1, false);
        assert_eq!(one, 50);
        let multi = score(&["brute_force_attacker".into()], 3, false);
        assert_eq!(multi, 78);
        let all = score(&["hijacked".into()], 5, true);
        assert_eq!(all, 96, "a feed match never reaches 100");
    }

    #[test]
    fn count_top_orders_by_frequency() {
        let v = count_top(
            vec![("a".to_string(), None), ("b".to_string(), None), ("b".to_string(), None)].into_iter(),
            5,
        );
        assert_eq!(v[0].key, "b");
        assert_eq!(v[0].count, 2);
    }
}
