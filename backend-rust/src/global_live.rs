//! Global Internet live view, built only from real public data:
//!
//! * **RIPE RIS Live** (`ris-live.ripe.net`): every BGP UPDATE seen by RIPE's route collectors,
//!   i.e. networks worldwide announcing or withdrawing IP prefixes, in real time. All messages are
//!   counted per second; a bounded sample per second is geolocated and kept for display.
//! * **blocklist.de `getlast` API**: attacker IPs reported in the last seconds by servers
//!   running fail2ban & co. (SSH, mail, web brute force), polled once a minute.
//! * **blocklist.de per-service lists** (`lists.blocklist.de/lists/<service>.txt`): every IP
//!   reported in the last 48 hours, split by the attacked service (SSH, mail, web, FTP, IMAP,
//!   SIP, web logins, bots). Fetched every 30 minutes with ETag / If-Modified-Since; this is
//!   what gives each attacker IP its attack type (brute force, web attack, mail abuse, bot).
//! * **SANS ISC / DShield API**: top attacking sources and most-targeted ports, every 30 minutes.
//!   Per-attacker sensor packets are classified too: spoofed-source flood backscatter and UDP
//!   amplification-reflector probes are the "DDoS" evidence.
//!
//! The RIS stream costs roughly 1-2 Mbit/s, so it runs only while someone is viewing the page
//! (and stops 90 s after the last request). Nothing here is simulated: when a source is
//! unreachable its status says so and its series stays empty.

use crate::db::Database;
use crate::feeds::CidrThreatIndex;
use crate::geoip::GeoIpEngine;
use chrono::{TimeZone, Utc};
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{info, warn};

const RIS_URL: &str = "https://ris-live.ripe.net/v1/stream/?format=json&client=cybertrace-intelligence";
const BLOCKLIST_URL: &str = "https://api.blocklist.de/getlast.php";
const ISC_TOP_IPS_URL: &str = "https://isc.sans.edu/api/topips/records/25?json";
const ISC_TOP_PORTS_URL: &str = "https://isc.sans.edu/api/topports/records/10";
pub const USER_AGENT: &str = "CyberTrace-Intelligence/2.0 (+local SOC dashboard)";

const VIEWER_GRACE_SECS: i64 = 90;
const BGP_SAMPLES_PER_SEC: usize = 24;
const BGP_EVENT_CAP: usize = 600;
const BGP_SECONDS_CAP: usize = 300;
const ATTACK_CAP: usize = 4000;
const FOCUS_TRACE_CAP: usize = 400;
const PACKET_LOG_CAP: usize = 6000;
const PACKET_QUEUE_CAP: usize = 400;
const PACKET_FETCH_SECS: u64 = 15;
const BLOCKLIST_POLL_SECS: i64 = 60;
const ISC_POLL_SECS: i64 = 1800;
const SERVICE_LIST_BASE: &str = "https://lists.blocklist.de/lists";
const SERVICE_POLL_SECS: i64 = 1800;
/// blocklist.de service list → (label, attack type). Only what the provider asserts.
pub const SERVICE_LISTS: [(&str, &str, &str); 8] = [
    ("ssh", "SSH brute force", "bruteforce"),
    ("bruteforcelogin", "Web login brute force (WordPress, Joomla…)", "bruteforce"),
    ("ftp", "FTP brute force", "bruteforce"),
    ("imap", "IMAP / POP3 brute force", "bruteforce"),
    ("sip", "SIP / VoIP brute force", "bruteforce"),
    ("mail", "Mail server abuse (SMTP auth brute force, spam)", "mail"),
    ("apache", "Web server attack (Apache: exploits, DDoS, bad bots)", "web"),
    ("bots", "Spam bot / IRC bot (forms, comments)", "bot"),
];
/// Attack types shown in the UI filter, in priority order (first match is an IP's main type).
pub const ATTACK_TYPES: [(&str, &str); 7] = [
    ("ddos", "DDoS (flood backscatter / amplification)"),
    ("malware", "Malware / botnet C2"),
    ("bruteforce", "Brute force (SSH, FTP, IMAP, SIP, logins)"),
    ("web", "Web attack"),
    ("mail", "Mail abuse"),
    ("bot", "Spam / IRC bot"),
    ("scan", "Port scan / recon"),
];

#[derive(Debug, Clone, Serialize, Default)]
pub struct SourceStatus {
    pub name: String,
    pub url: String,
    pub state: String, // idle | connecting | live | ok | error | disabled
    pub detail: Option<String>,
    pub last_ok_at: Option<String>,
    pub records_total: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BgpEvent {
    pub seq: u64,
    pub timestamp: String,
    pub collector: String,
    pub peer_ip: String,
    pub peer_asn: Option<u32>,
    pub peer_country: Option<String>,
    /// "announce" | "withdraw"
    pub kind: String,
    pub prefixes: Vec<String>,
    pub prefix_count: usize,
    pub as_path: Vec<u32>,
    pub origin_asn: Option<u32>,
    pub origin_org: Option<String>,
    pub origin_country: Option<String>,
    pub next_hop: Option<String>,
    /// [lon, lat] of the announced prefix's first address (DB-IP City Lite, approximate).
    pub origin_loc: Option<[f64; 2]>,
    /// [lon, lat] of the RIS peer router that reported the update (approximate).
    pub peer_loc: Option<[f64; 2]>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct BgpSecond {
    pub ts: i64,
    pub messages: u64,
    pub announced_prefixes: u64,
    pub withdrawn_prefixes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttackReport {
    pub seq: u64,
    pub reported_at: String,
    pub ip: String,
    pub country_iso: Option<String>,
    pub country_name: Option<String>,
    pub asn_str: Option<String>,
    pub organization: Option<String>,
    pub network: Option<String>,
    /// Threat feeds already synced locally that also list this IP or its netblock.
    pub also_listed_by: Vec<String>,
    pub source: String,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    /// Threat categories of the local feed entries that match this IP or its netblock.
    pub categories: Vec<String>,
    /// blocklist.de service lists (48 h) that also hold this IP: "ssh", "mail", "apache"…
    pub services: Vec<String>,
    /// Every attack type the evidence supports, main type first (see `ATTACK_TYPES`).
    pub attack_types: Vec<String>,
    /// Main attack type, used for the map colour: `attack_types[0]`.
    pub kind: String,
}

/// One AS hop on a route, with whatever we can verify about it.
#[derive(Debug, Clone, Serialize)]
pub struct PathHop {
    pub asn: u32,
    pub position: usize,
    pub role: String, // origin | transit | peer
}

/// A real route a focus-country network announced, and the global AS path it travels.
#[derive(Debug, Clone, Serialize)]
pub struct PathTrace {
    pub seq: u64,
    pub timestamp: String,
    pub kind: String,
    pub prefix: String,
    pub prefix_count: usize,
    pub origin_asn: Option<u32>,
    pub origin_org: Option<String>,
    pub origin_country: Option<String>,
    pub hops: Vec<PathHop>,
    pub as_path_len: usize,
    pub seen_by_asn: Option<u32>,
    pub seen_by_country: Option<String>,
    pub collector: String,
    pub next_hop: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TraceSnapshot {
    pub now: String,
    pub focus_iso: Option<String>,
    pub streaming: bool,
    pub capturing: bool,
    pub traces: Vec<PathTrace>,
    pub total_captured: u64,
    /// ASNs most often crossed on the way out of the focus country.
    pub top_transit_asns: Vec<CountCell>,
    /// Origin networks (ISPs) of the focus country seen announcing routes.
    pub origin_networks: Vec<CountCell>,
    pub destination_peers: Vec<CountCell>,
    pub note: String,
}

/// One IP tied to a country in the live view, with every piece of evidence we hold for it.
#[derive(Debug, Clone, Serialize)]
pub struct CountryIp {
    pub ip: String,
    pub organization: Option<String>,
    pub asn_str: Option<String>,
    pub city: Option<String>,
    pub network: Option<String>,
    pub risk_score: Option<u8>,
    pub categories: Vec<String>,
    pub feeds: Vec<String>,
    pub live_reports: usize,
    pub last_live_report: Option<String>,
    pub dshield_reports: Option<i64>,
    pub dshield_targets: Option<i64>,
    pub last_seen: Option<String>,
    /// Which sources put this IP on the list: "threat-feeds", "blocklist.de-live", "dshield-top".
    pub evidence: Vec<String>,
    pub seen_by_sensor: bool,
    /// blocklist.de service lists (48 h) holding this IP.
    pub services: Vec<String>,
    /// Attack types the evidence supports, main type first.
    pub attack_types: Vec<String>,
    /// DShield sensor packets captured from this IP in this session.
    pub packets_captured: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryLiveView {
    pub iso: String,
    pub now: String,
    pub ips_total: usize,
    pub feed_attackers_total: usize,
    pub ips: Vec<CountryIp>,
    pub live_attacks: Vec<AttackReport>,
    pub bgp_events: Vec<BgpEvent>,
    pub bgp_origin_networks: Vec<CountCell>,
    pub networks: Vec<CountCell>,
    pub categories: Vec<CountCell>,
    /// IPs per attack type (see `ATTACK_TYPES`), label = human description.
    pub attack_type_counts: Vec<CountCell>,
    pub dshield_sources: Vec<IscSource>,
    pub note: String,
}

/// One suspicious packet captured by DShield's worldwide sensors, from a live attacker.
#[derive(Debug, Clone, Serialize)]
pub struct GlobalPacket {
    pub seq: u64,
    pub collected_at: String,
    pub captured_at: String,
    pub ip: String,
    pub country_iso: Option<String>,
    pub organization: Option<String>,
    pub asn_str: Option<String>,
    pub protocol: String,
    pub source_port: Option<u16>,
    pub target_port: Option<u16>,
    pub service: Option<String>,
    pub flags: Option<String>,
    pub scan_type: String,
    pub intent: String,
    pub severity: String,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    /// Map class: "ddos" | "malware" | "bruteforce" | "scan" (see `packet_kind`).
    pub kind: String,
}

/// Map class of a blocklist.de report. blocklist.de only receives reports of attacks on its
/// members' servers (brute force / abuse); it becomes "malware" when a local malware, C2 or
/// compromised-host feed also lists the address.
pub fn attack_kind(categories: &[String]) -> &'static str {
    const MALWARE: [&str; 5] = ["botnet_c2", "ssl_c2", "malware_distribution", "malware_sample", "compromised_host"];
    if categories.iter().any(|c| MALWARE.contains(&c.as_str())) {
        "malware"
    } else {
        "bruteforce"
    }
}

/// Attack type a local threat-feed category asserts, if it maps to one.
pub fn category_type(category: &str) -> Option<&'static str> {
    match category {
        "botnet_c2" | "ssl_c2" | "malware_distribution" | "malware_sample" | "compromised_host" => Some("malware"),
        "brute_force_attacker" => Some("bruteforce"),
        "malicious_scanner" => Some("scan"),
        _ => None,
    }
}

/// Attack type of one blocklist.de service list.
pub fn service_type(service: &str) -> Option<&'static str> {
    SERVICE_LISTS.iter().find(|s| s.0 == service).map(|s| s.2)
}

pub fn attack_type_label(t: &str) -> &'static str {
    ATTACK_TYPES.iter().find(|a| a.0 == t).map(|a| a.1).unwrap_or("Other")
}

/// Every attack type supported by the evidence, deduplicated, in `ATTACK_TYPES` priority order.
pub fn attack_types_of(categories: &[String], services: &[String], packet_kinds: &[&'static str]) -> Vec<String> {
    let mut set: HashSet<&str> = HashSet::new();
    set.extend(categories.iter().filter_map(|c| category_type(c)));
    set.extend(services.iter().filter_map(|s| service_type(s)));
    set.extend(packet_kinds.iter().copied());
    ATTACK_TYPES.iter().filter(|(k, _)| set.contains(k)).map(|(k, _)| k.to_string()).collect()
}

/// Types of a blocklist.de live report: a report is always a fail2ban-style attack on a
/// member's server, so with no more specific evidence it counts as brute force.
fn live_report_types(categories: &[String], services: &[String], packet_kinds: &[&'static str]) -> Vec<String> {
    let mut t = attack_types_of(categories, services, packet_kinds);
    if t.is_empty() {
        t.push("bruteforce".into());
    }
    t
}

/// Map class of one sensor packet, from its decoded scan type and the service it targeted.
/// "ddos": spoofed-source flood backscatter or a UDP amplification-reflector probe.
pub fn packet_kind(scan_type: &str, intent: &str) -> &'static str {
    let st = scan_type.to_ascii_lowercase();
    let it = intent.to_ascii_lowercase();
    if st.contains("backscatter") || st.contains("flood") || it.contains("ddos") {
        "ddos"
    } else if ["mirai", "botnet", "worm", "ransomware", "router exploit", "exploitation"].iter().any(|k| it.contains(k)) {
        "malware"
    } else if it.contains("brute force") {
        "bruteforce"
    } else {
        "scan"
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PacketCaptureSnapshot {
    pub now: String,
    pub collecting: bool,
    pub packets: Vec<GlobalPacket>,
    pub total_packets: usize,
    pub attackers_processed: u64,
    pub attackers_with_packets: u64,
    pub queue: usize,
    pub seconds_per_attacker: u64,
    pub last_error: Option<String>,
    pub by_intent: Vec<CountCell>,
    pub by_service: Vec<CountCell>,
    pub by_scan_type: Vec<CountCell>,
    pub by_country: Vec<CountCell>,
    pub by_severity: Vec<CountCell>,
    pub by_hour: Vec<CountCell>,
    pub note: String,
}

/// Worldwide per-country picture: attacker index + live sources, every country.
#[derive(Debug, Clone, Serialize)]
pub struct GlobalCountryRow {
    #[serde(flatten)]
    pub rollup: crate::attackers::CountryRollup,
    pub live_attacks_1h: usize,
    pub dshield_top_sources: usize,
    pub bgp_updates_sampled: usize,
    pub packets_captured: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct GlobalCountriesSnapshot {
    pub now: String,
    pub countries: Vec<GlobalCountryRow>,
    pub total_attacker_ips: usize,
    pub note: String,
}

#[derive(Debug, Clone, Default)]
struct PacketQueueItem {
    ip: String,
    country_iso: Option<String>,
    organization: Option<String>,
    asn_str: Option<String>,
    city: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AsnLiveRoute {
    pub trace: PathTrace,
    /// This AS's role on the path: "origin" | "transit" | "peer"
    pub role: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AsnLiveView {
    pub profile: crate::attackers::AsnProfile,
    /// Live routes captured this session (country focus) that this AS originates or carries.
    pub live_routes: Vec<AsnLiveRoute>,
    /// Live worldwide BGP updates (sampled) that involve this AS.
    pub bgp_events: Vec<BgpEvent>,
    /// For a carrier: which origin networks it carries traffic for.
    pub carried_origins: Vec<CountCell>,
    pub next_hops_toward_origin: Vec<CountCell>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpLiveView {
    pub ip: String,
    pub geo: crate::geoip::GeoAsnLookup,
    pub attacker: Option<crate::attackers::AttackerRow>,
    pub indicators: Vec<crate::models::ThreatIndicator>,
    pub live_reports: Vec<AttackReport>,
    pub journey: crate::ip_journey::IpJourney,
}

#[derive(Debug, Clone, Serialize)]
pub struct IscSource {
    pub ip: String,
    pub reports: i64,
    pub targets: i64,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub country_iso: Option<String>,
    pub asn_str: Option<String>,
    pub organization: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IscPort {
    pub rank: i64,
    pub port: i64,
    pub records: i64,
    pub targets: i64,
    pub sources: i64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct IscSnapshot {
    pub date: Option<String>,
    pub top_sources: Vec<IscSource>,
    pub top_ports: Vec<IscPort>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountCell {
    pub key: String,
    pub label: Option<String>,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttackTypeStat {
    pub key: String,
    pub label: String,
    /// Distinct IPs with this attack type (48 h service lists + live reports + sensor packets).
    pub ips: u64,
    pub countries: u64,
    /// Of those, reported live in the last hour.
    pub live_1h: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TypeCountryCell {
    pub iso: String,
    pub attack_type: String,
    pub ips: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceStat {
    pub service: String,
    pub label: String,
    pub attack_type: String,
    pub ips: u64,
    pub url: String,
}

/// Where each kind of attack comes from, worldwide, per country.
#[derive(Debug, Clone, Serialize)]
pub struct AttackTypesSnapshot {
    pub now: String,
    pub lists_updated_at: Option<String>,
    pub types: Vec<AttackTypeStat>,
    pub by_country: Vec<TypeCountryCell>,
    pub services: Vec<ServiceStat>,
    pub source: SourceStatus,
    pub note: String,
}

#[derive(Debug, Clone, Default)]
struct ServiceList {
    ips: Vec<IpAddr>,
    etag: Option<String>,
    last_modified: Option<String>,
}

#[derive(Debug, Default)]
struct ServicePoll {
    changed: usize,
    not_modified: usize,
    total_ips: usize,
    retry_after: Option<i64>,
    errors: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct ServiceHit {
    services: Vec<String>,
    country_iso: Option<String>,
    country_name: Option<String>,
    asn_str: Option<String>,
    organization: Option<String>,
    network: Option<String>,
    city: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GlobalLiveSnapshot {
    pub now: String,
    pub streaming: bool,
    pub sources: Vec<SourceStatus>,
    pub bgp_seconds: Vec<BgpSecond>,
    pub bgp_last_minute: BgpSecond,
    pub bgp_events: Vec<BgpEvent>,
    pub bgp_top_origin_countries: Vec<CountCell>,
    pub bgp_top_origin_asns: Vec<CountCell>,
    pub bgp_collectors: Vec<CountCell>,
    pub attacks: Vec<AttackReport>,
    pub attacks_last_hour: u64,
    pub attack_top_countries: Vec<CountCell>,
    pub attack_top_asns: Vec<CountCell>,
    pub isc: IscSnapshot,
    /// Sensor packets (DShield) newer than `after_packet`, newest first; each has a `kind`.
    pub packets: Vec<GlobalPacket>,
    pub latest_bgp_seq: u64,
    pub latest_attack_seq: u64,
    pub latest_packet_seq: u64,
    pub note: String,
}

#[derive(Default)]
struct State {
    seq: u64,
    bgp_events: VecDeque<BgpEvent>,
    bgp_seconds: VecDeque<BgpSecond>,
    current: BgpSecond,
    sampled_this_sec: usize,
    attacks: VecDeque<AttackReport>,
    attack_ips_seen: HashMap<String, i64>,
    isc: IscSnapshot,
    focus_iso: Option<String>,
    focus_traces: VecDeque<PathTrace>,
    focus_total: u64,
    packet_log: VecDeque<GlobalPacket>,
    packet_queue: VecDeque<PacketQueueItem>,
    packet_done: HashMap<String, i64>,
    packets_processed: u64,
    packets_hit: u64,
    packet_error: Option<String>,
    ris: SourceStatus,
    blocklist: SourceStatus,
    isc_status: SourceStatus,
    streaming: bool,
    service_lists: HashMap<String, ServiceList>,
    service_ips: HashMap<IpAddr, ServiceHit>,
    service_status: SourceStatus,
    services_updated_at: Option<String>,
    /// Attack kinds seen in each IP's DShield sensor packets ("ddos", "scan"…).
    packet_kinds: HashMap<String, Vec<&'static str>>,
}

#[derive(Clone)]
pub struct GlobalLive {
    state: Arc<RwLock<State>>,
    last_viewer: Arc<AtomicI64>,
    packet_viewer: Arc<AtomicI64>,
    geoip: GeoIpEngine,
    cidr: CidrThreatIndex,
    db: Database,
    client: reqwest::Client,
    enabled: bool,
    pub attackers: crate::attackers::AttackerIntel,
    pub nmap: crate::nmap_scan::NmapService,
    pub journeys: crate::ip_journey::IpJourneyService,
    /// Cloudflare Radar worldwide DDoS aggregates (needs a free API token).
    pub ddos: crate::ddos_radar::DdosRadar,
    /// Devices on this PC's own local network (ARP table + user-triggered sweep).
    pub lan: crate::lan_discovery::LanService,
}

/// One IP that DShield sensors caught sending DDoS-related packets (flood backscatter or an
/// amplification-reflector probe), aggregated over this session's packet log.
#[derive(Debug, Clone, Serialize)]
pub struct DdosIp {
    pub ip: String,
    pub country_iso: Option<String>,
    pub organization: Option<String>,
    pub asn_str: Option<String>,
    pub packets: usize,
    pub first_captured: String,
    pub last_captured: String,
    pub target_ports: Vec<u16>,
    pub protocols: Vec<String>,
    pub scan_types: Vec<String>,
    pub intents: Vec<String>,
}

/// Public evidence the live view holds about one IP (see `GlobalLive::ip_evidence`).
#[derive(Debug, Clone, Serialize, Default)]
pub struct IpEvidence {
    pub services: Vec<String>,
    pub packet_kinds: Vec<String>,
    pub live_reports: usize,
    pub last_live_report: Option<String>,
    pub dshield_reports: Option<i64>,
    pub dshield_targets: Option<i64>,
    pub sensor_packets: usize,
}

/// Worldwide third-party data about one country, incremental by sequence number.
#[derive(Debug, Clone, Serialize)]
pub struct CountryFeed {
    pub attacks: Vec<AttackReport>,
    pub packets: Vec<GlobalPacket>,
    pub bgp_events: Vec<BgpEvent>,
    pub latest_attack_seq: u64,
    pub latest_packet_seq: u64,
    pub latest_bgp_seq: u64,
    pub attacks_last_hour: usize,
    pub sources: Vec<SourceStatus>,
}

/// Everything real we hold about DDoS attacks: Cloudflare Radar's worldwide aggregates
/// (country level, percentages) and the individual IPs DShield sensors caught.
#[derive(Debug, Clone, Serialize)]
pub struct DdosSnapshot {
    pub now: String,
    pub radar: crate::ddos_radar::RadarDdos,
    pub ips: Vec<DdosIp>,
    pub by_country: Vec<CountCell>,
    pub ddos_packets: usize,
    pub attackers_checked: u64,
    pub packet_queue: usize,
    pub seconds_per_attacker: u64,
    pub note: String,
}

fn status(name: &str, url: &str, state: &str) -> SourceStatus {
    SourceStatus { name: name.into(), url: url.into(), state: state.into(), ..Default::default() }
}

fn now_unix() -> i64 {
    Utc::now().timestamp()
}

/// blocklist.de services of each given IP (only those on a service list).
fn ips_services(st: &State, ips: &[String]) -> HashMap<String, Vec<String>> {
    ips.iter()
        .filter_map(|ip| {
            let addr = ip.parse::<IpAddr>().ok()?;
            st.service_ips.get(&addr).map(|h| (ip.clone(), h.services.clone()))
        })
        .collect()
}

/// Recomputes services and attack types of the live reports (all, or one IP's).
fn retag_attacks(st: &mut State, only_ip: Option<&str>) {
    let State { attacks, service_ips, packet_kinds, .. } = st;
    for a in attacks.iter_mut().filter(|a| only_ip.is_none_or(|ip| a.ip == ip)) {
        let services = a.ip.parse::<IpAddr>().ok().and_then(|ip| service_ips.get(&ip)).map(|h| h.services.clone()).unwrap_or_default();
        let kinds = packet_kinds.get(&a.ip).map(Vec::as_slice).unwrap_or(&[]);
        a.attack_types = live_report_types(&a.categories, &services, kinds);
        a.kind = a.attack_types[0].clone();
        a.services = services;
    }
}

impl GlobalLive {
    pub fn new(geoip: GeoIpEngine, cidr: CidrThreatIndex, db: Database) -> Self {
        let geoip_for_attackers = geoip.clone();
        let db_for_attackers = db.clone();
        let enabled = std::env::var("CYBERTRACE_GLOBAL_LIVE")
            .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        let st = State {
            ris: status("RIPE RIS Live (global BGP updates)", "https://ris-live.ripe.net/", if enabled { "idle" } else { "disabled" }),
            blocklist: status("blocklist.de live attack reports", "https://www.blocklist.de/", if enabled { "idle" } else { "disabled" }),
            isc_status: status("SANS ISC DShield", "https://isc.sans.edu/", if enabled { "idle" } else { "disabled" }),
            service_status: status(
                "blocklist.de attack-type lists (48 h)",
                "https://lists.blocklist.de/lists/",
                if enabled { "idle" } else { "disabled" },
            ),
            ..Default::default()
        };
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .expect("reqwest client");
        Self {
            state: Arc::new(RwLock::new(st)),
            last_viewer: Arc::new(AtomicI64::new(0)),
            packet_viewer: Arc::new(AtomicI64::new(0)),
            geoip,
            cidr,
            db,
            client,
            enabled,
            attackers: crate::attackers::AttackerIntel::new(geoip_for_attackers, db_for_attackers),
            nmap: crate::nmap_scan::NmapService::new(),
            journeys: crate::ip_journey::IpJourneyService::new(),
            ddos: crate::ddos_radar::DdosRadar::new(),
            lan: crate::lan_discovery::LanService::new(),
        }
    }

    fn viewer_active(&self) -> bool {
        now_unix() - self.last_viewer.load(Ordering::Relaxed) < VIEWER_GRACE_SECS
    }

    /// Starts the background workers (they idle until a viewer appears).
    pub fn spawn(&self) {
        if !self.enabled {
            info!("Global live view disabled (CYBERTRACE_GLOBAL_LIVE=0)");
            return;
        }
        let me = self.clone();
        tokio::spawn(async move { me.ris_supervisor().await });
        let me = self.clone();
        tokio::spawn(async move { me.poll_loop().await });
        let me = self.clone();
        tokio::spawn(async move { me.packet_loop().await });
    }

    fn packet_viewer_active(&self) -> bool {
        now_unix() - self.packet_viewer.load(Ordering::Relaxed) < VIEWER_GRACE_SECS
    }

    /// Worldwide suspicious-packet collector: for each live attacker IP, pull the packets
    /// DShield's sensors captured from it. One request every PACKET_FETCH_SECS, and only while
    /// someone has the packet view open, to stay a polite client of a community service.
    async fn packet_loop(self) {
        loop {
            // DDoS and attack-type evidence come from these packets, so the collector also runs
            // while the main live page is open (still one DShield request per PACKET_FETCH_SECS).
            let active = self.packet_viewer_active() || self.viewer_active();
            tokio::time::sleep(Duration::from_secs(if active { PACKET_FETCH_SECS } else { 2 })).await;
            if !(self.packet_viewer_active() || self.viewer_active()) {
                continue;
            }
            let item = {
                let mut st = self.state.write().await;
                let now = now_unix();
                st.packet_done.retain(|_, t| now - *t < 86_400);
                // Newest attackers first: they are the ones being reported right now.
                let mut next = None;
                while let Some(it) = st.packet_queue.pop_back() {
                    if !st.packet_done.contains_key(&it.ip) {
                        next = Some(it);
                        break;
                    }
                }
                if let Some(it) = &next {
                    st.packet_done.insert(it.ip.clone(), now);
                }
                next
            };
            let Some(item) = item else { continue };
            let Ok(addr) = item.ip.parse::<IpAddr>() else { continue };
            let result = self.journeys.packets_only(addr).await;
            let mut st = self.state.write().await;
            st.packets_processed += 1;
            match result {
                Err(e) => st.packet_error = Some(e),
                Ok(packets) => {
                    st.packet_error = None;
                    if !packets.is_empty() {
                        st.packets_hit += 1;
                    }
                    let collected_at = Utc::now().to_rfc3339();
                    let mut kinds: Vec<&'static str> = Vec::new();
                    // Oldest first, so seq order follows capture time within one attacker.
                    for p in packets.into_iter().rev() {
                        let class = crate::ip_journey::classify_packet(&p);
                        let kind = packet_kind(&class.scan_type, &class.intent);
                        if !kinds.contains(&kind) {
                            kinds.push(kind);
                        }
                        st.seq += 1;
                        let seq = st.seq;
                        st.packet_log.push_back(GlobalPacket {
                            seq,
                            collected_at: collected_at.clone(),
                            captured_at: p.timestamp,
                            ip: item.ip.clone(),
                            country_iso: item.country_iso.clone(),
                            organization: item.organization.clone(),
                            asn_str: item.asn_str.clone(),
                            protocol: p.protocol,
                            source_port: p.source_port,
                            target_port: p.target_port,
                            service: p.service,
                            flags: p.flags,
                            kind: kind.into(),
                            scan_type: class.scan_type,
                            intent: class.intent,
                            severity: class.severity,
                            city: item.city.clone(),
                            latitude: item.latitude,
                            longitude: item.longitude,
                        });
                    }
                    while st.packet_log.len() > PACKET_LOG_CAP {
                        st.packet_log.pop_front();
                    }
                    if !kinds.is_empty() {
                        if st.packet_kinds.len() > 50_000 {
                            st.packet_kinds.clear();
                        }
                        st.packet_kinds.insert(item.ip.clone(), kinds);
                        retag_attacks(&mut st, Some(&item.ip));
                    }
                }
            }
        }
    }

    /// Every country with worldwide (not this-PC) activity: feed attackers, live attacks,
    /// DShield top sources, sampled BGP updates and captured packets.
    pub async fn countries_snapshot(&self) -> anyhow::Result<GlobalCountriesSnapshot> {
        self.last_viewer.store(now_unix(), Ordering::Relaxed);
        let rollup = self.attackers.country_rollup().await?;
        let st = self.state.read().await;
        let tally = |it: &mut dyn Iterator<Item = Option<String>>| {
            let mut m: HashMap<String, usize> = HashMap::new();
            for c in it.flatten() {
                *m.entry(c).or_default() += 1;
            }
            m
        };
        let live = tally(&mut st.attacks.iter().map(|a| a.country_iso.clone()));
        let isc = tally(&mut st.isc.top_sources.iter().map(|a| a.country_iso.clone()));
        let bgp = tally(&mut st.bgp_events.iter().map(|a| a.origin_country.clone()));
        let pk = tally(&mut st.packet_log.iter().map(|a| a.country_iso.clone()));
        let total = rollup.iter().map(|r| r.attacker_ips).sum();
        let mut seen: std::collections::HashSet<String> = rollup.iter().map(|r| r.iso.clone()).collect();
        let mut countries: Vec<GlobalCountryRow> = rollup
            .into_iter()
            .map(|r| GlobalCountryRow {
                live_attacks_1h: live.get(&r.iso).copied().unwrap_or(0),
                dshield_top_sources: isc.get(&r.iso).copied().unwrap_or(0),
                bgp_updates_sampled: bgp.get(&r.iso).copied().unwrap_or(0),
                packets_captured: pk.get(&r.iso).copied().unwrap_or(0),
                rollup: r,
            })
            .collect();
        // Countries active only in the live sources (no feed attackers) still get a row.
        for iso in live.keys().chain(bgp.keys()).chain(isc.keys()) {
            if seen.insert(iso.clone()) {
                countries.push(GlobalCountryRow {
                    rollup: crate::attackers::CountryRollup {
                        iso: iso.clone(),
                        name: None,
                        attacker_ips: 0,
                        multi_source: 0,
                        high_risk: 0,
                        seen_by_sensor: 0,
                        networks: 0,
                        top_network: None,
                        top_category: None,
                        last_reported: None,
                    },
                    live_attacks_1h: live.get(iso).copied().unwrap_or(0),
                    dshield_top_sources: isc.get(iso).copied().unwrap_or(0),
                    bgp_updates_sampled: bgp.get(iso).copied().unwrap_or(0),
                    packets_captured: pk.get(iso).copied().unwrap_or(0),
                });
            }
        }
        Ok(GlobalCountriesSnapshot {
            now: Utc::now().to_rfc3339(),
            countries,
            total_attacker_ips: total,
            note: "Worldwide data per country, not your PC's traffic: attacker IPs registered there (public threat feeds), live attack reports (blocklist.de, last hour), DShield top attackers, sampled live BGP updates and suspicious packets captured by DShield sensors. Country = GeoIP registration of the IP block, not the person behind it.".into(),
        })
    }

    pub async fn packet_snapshot(&self, after: u64, country: Option<String>, intent: Option<String>) -> PacketCaptureSnapshot {
        self.packet_viewer.store(now_unix(), Ordering::Relaxed);
        // The packet view also needs blocklist.de polling, which is gated on the main viewer.
        self.last_viewer.store(now_unix(), Ordering::Relaxed);
        self.seed_packet_queue().await;
        self.packet_view(after, country, intent).await
    }

    /// First open: seed the packet queue with the attackers already reported this hour.
    async fn seed_packet_queue(&self) {
        {
            let mut st = self.state.write().await;
            if st.packet_queue.is_empty() && st.packet_log.is_empty() {
                let seed: Vec<PacketQueueItem> = st
                    .attacks
                    .iter()
                    .filter(|a| !st.packet_done.contains_key(&a.ip))
                    .map(|a| PacketQueueItem {
                        ip: a.ip.clone(),
                        country_iso: a.country_iso.clone(),
                        organization: a.organization.clone(),
                        asn_str: a.asn_str.clone(),
                        city: a.city.clone(),
                        latitude: a.latitude,
                        longitude: a.longitude,
                    })
                    .collect();
                st.packet_queue.extend(seed);
                let top: Vec<PacketQueueItem> = st
                    .isc
                    .top_sources
                    .iter()
                    .filter(|a| !st.packet_done.contains_key(&a.ip))
                    .map(|a| PacketQueueItem {
                        ip: a.ip.clone(),
                        country_iso: a.country_iso.clone(),
                        organization: a.organization.clone(),
                        asn_str: a.asn_str.clone(),
                        city: None,
                        latitude: None,
                        longitude: None,
                    })
                    .collect();
                st.packet_queue.extend(top);
                while st.packet_queue.len() > PACKET_QUEUE_CAP {
                    st.packet_queue.pop_front();
                }
            }
        }
    }

    async fn packet_view(&self, after: u64, country: Option<String>, intent: Option<String>) -> PacketCaptureSnapshot {
        let st = self.state.read().await;
        let country = country.map(|c| c.trim().to_ascii_uppercase()).filter(|c| !c.is_empty());
        let intent = intent.filter(|i| !i.is_empty());
        let matches = |p: &&GlobalPacket| {
            country.as_deref().is_none_or(|c| p.country_iso.as_deref() == Some(c)) && intent.as_deref().is_none_or(|i| p.intent == i)
        };
        let count = |it: &mut dyn Iterator<Item = String>, n: usize| -> Vec<CountCell> {
            let mut m: HashMap<String, u64> = HashMap::new();
            for k in it {
                *m.entry(k).or_default() += 1;
            }
            let mut v: Vec<CountCell> = m.into_iter().map(|(key, count)| CountCell { key, label: None, count }).collect();
            v.sort_by(|a, b| b.count.cmp(&a.count).then(a.key.cmp(&b.key)));
            v.truncate(n);
            v
        };
        let all: Vec<&GlobalPacket> = st.packet_log.iter().filter(matches).collect();
        let mut by_hour = count(&mut all.iter().map(|p| p.captured_at.get(..13).unwrap_or("").to_string()), 72);
        by_hour.sort_by(|a, b| a.key.cmp(&b.key));
        PacketCaptureSnapshot {
            now: Utc::now().to_rfc3339(),
            collecting: self.enabled && st.blocklist.state != "error",
            packets: all.iter().filter(|p| p.seq > after).rev().take(400).map(|p| (*p).clone()).collect(),
            total_packets: all.len(),
            attackers_processed: st.packets_processed,
            attackers_with_packets: st.packets_hit,
            queue: st.packet_queue.len(),
            seconds_per_attacker: PACKET_FETCH_SECS,
            last_error: st.packet_error.clone(),
            by_intent: count(&mut all.iter().map(|p| p.intent.clone()), 20),
            by_service: count(
                &mut all.iter().map(|p| match (p.target_port, &p.service) {
                    (Some(port), Some(s)) => format!("{port}/{} {s}", p.protocol),
                    (Some(port), None) => format!("{port}/{}", p.protocol),
                    _ => p.protocol.clone(),
                }),
                20,
            ),
            by_scan_type: count(&mut all.iter().map(|p| p.scan_type.clone()), 12),
            by_country: count(&mut all.iter().filter_map(|p| p.country_iso.clone()), 30),
            by_severity: count(&mut all.iter().map(|p| p.severity.clone()), 5),
            by_hour,
            note: "Suspicious packets captured by SANS ISC / DShield's worldwide sensor network (firewalls and honeypots in many countries), pulled for each attacker IP that blocklist.de reports live. Each packet shows time, source port, the targeted port/service, protocol and TCP flags; scan type and intent are classified from those fields. Victim addresses are never published, and no tool can capture all Internet traffic — this is what public sensors saw.".into(),
        }
    }

    // ───────────── RIS Live ─────────────

    async fn ris_supervisor(self) {
        let mut backoff = 2u64;
        loop {
            if !self.viewer_active() {
                {
                    let mut st = self.state.write().await;
                    st.streaming = false;
                    if st.ris.state != "error" {
                        st.ris.state = "idle".into();
                        st.ris.detail = Some("Paused: starts when the Global Live page is open".into());
                    }
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            match self.ris_stream_once().await {
                Ok(()) => backoff = 2,
                Err(e) => {
                    warn!(error = %e, "RIS Live stream error");
                    let mut st = self.state.write().await;
                    st.streaming = false;
                    st.ris.state = "error".into();
                    st.ris.detail = Some(format!("{e} — retrying in {backoff}s"));
                    drop(st);
                    tokio::time::sleep(Duration::from_secs(backoff)).await;
                    backoff = (backoff * 2).min(120);
                }
            }
        }
    }

    async fn ris_stream_once(&self) -> anyhow::Result<()> {
        {
            let mut st = self.state.write().await;
            st.ris.state = "connecting".into();
            st.ris.detail = None;
        }
        let mut resp = self
            .client
            .get(RIS_URL)
            .send()
            .await?;
        let code = resp.status();
        if code.as_u16() == 429 || code.is_server_error() || !code.is_success() {
            anyhow::bail!("HTTP {code}");
        }
        {
            let mut st = self.state.write().await;
            st.ris.state = "live".into();
            st.ris.detail = Some("Streaming every BGP UPDATE from RIPE route collectors".into());
            st.streaming = true;
        }
        info!("RIS Live stream connected");
        let mut buf: Vec<u8> = Vec::with_capacity(1 << 16);
        loop {
            if !self.viewer_active() {
                info!("RIS Live stream paused (no viewers)");
                return Ok(());
            }
            let chunk = tokio::time::timeout(Duration::from_secs(30), resp.chunk()).await;
            let chunk = match chunk {
                Err(_) => anyhow::bail!("no data for 30 s"),
                Ok(Err(e)) => return Err(e.into()),
                Ok(Ok(None)) => anyhow::bail!("stream closed by server"),
                Ok(Ok(Some(c))) => c,
            };
            buf.extend_from_slice(&chunk);
            let mut lines: Vec<Vec<u8>> = Vec::new();
            while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buf.drain(..=pos).collect();
                lines.push(line);
            }
            if buf.len() > 4 << 20 {
                buf.clear(); // a single line this large is not RIS output
            }
            for line in lines {
                if let Ok(v) = serde_json::from_slice::<Value>(&line) {
                    self.ingest_ris(&v).await;
                }
            }
        }
    }

    async fn roll_second(st: &mut State, ts: i64) {
        if st.current.ts != ts {
            if st.current.ts != 0 {
                let done = std::mem::take(&mut st.current);
                st.bgp_seconds.push_back(done);
                while st.bgp_seconds.len() > BGP_SECONDS_CAP {
                    st.bgp_seconds.pop_front();
                }
            }
            st.current = BgpSecond { ts, ..Default::default() };
            st.sampled_this_sec = 0;
        }
    }

    async fn ingest_ris(&self, v: &Value) {
        let Some(d) = v.get("data") else { return };
        if d.get("type").and_then(Value::as_str) != Some("UPDATE") {
            return;
        }
        let ts_f = d.get("timestamp").and_then(Value::as_f64).unwrap_or_else(|| now_unix() as f64);
        let ann: Vec<(String, Option<String>)> = d
            .get("announcements")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .flat_map(|x| {
                        let nh = x.get("next_hop").and_then(Value::as_str).map(str::to_string);
                        x.get("prefixes")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter_map(|p| p.as_str().map(|s| (s.to_string(), nh.clone())))
                            .collect::<Vec<_>>()
                    })
                    .collect()
            })
            .unwrap_or_default();
        let wd: Vec<String> = d
            .get("withdrawals")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|p| p.as_str().map(str::to_string)).collect())
            .unwrap_or_default();

        // Count everything; decide on sampling under the lock, geolocate outside it.
        let take_sample = {
            let mut st = self.state.write().await;
            let now = now_unix();
            Self::roll_second(&mut st, now).await;
            st.current.messages += 1;
            st.current.announced_prefixes += ann.len() as u64;
            st.current.withdrawn_prefixes += wd.len() as u64;
            st.ris.records_total += 1;
            st.ris.last_ok_at = Some(Utc::now().to_rfc3339());
            let ok = st.sampled_this_sec < BGP_SAMPLES_PER_SEC && (!ann.is_empty() || !wd.is_empty());
            if ok {
                st.sampled_this_sec += 1;
            }
            (ok, st.focus_iso.clone())
        };
        let (take_sample, focus) = take_sample;
        // Nothing to do unless we keep this for the general sample or a country focus is active.
        if !take_sample && focus.is_none() {
            return;
        }
        if ann.is_empty() && wd.is_empty() {
            return;
        }

        let path: Vec<u32> = d
            .get("path")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u32)).take(16).collect())
            .unwrap_or_default();
        let kind = if ann.is_empty() { "withdraw" } else { "announce" };
        let prefixes: Vec<String> = if ann.is_empty() { wd.clone() } else { ann.iter().map(|(p, _)| p.clone()).collect() };
        let prefix_count = prefixes.len();
        let peer_ip = d.get("peer").and_then(Value::as_str).unwrap_or_default().to_string();
        let peer_asn = d.get("peer_asn").and_then(|x| x.as_str().and_then(|s| s.parse().ok()).or_else(|| x.as_u64().map(|n| n as u32)));

        let first_addr = prefixes.first().and_then(|p| p.split('/').next()).and_then(|a| a.parse::<IpAddr>().ok());
        let origin = match first_addr {
            Some(ip) => Some(self.geoip.lookup(ip).await),
            None => None,
        };
        let peer_geo = match peer_ip.parse::<IpAddr>() {
            Ok(ip) => Some(self.geoip.lookup(ip).await),
            Err(_) => None,
        };
        let origin_country = origin.as_ref().and_then(|g| g.country_iso.clone());
        let loc = |g: &crate::geoip::GeoAsnLookup| match (g.longitude, g.latitude) {
            (Some(lon), Some(lat)) => Some([lon, lat]),
            _ => None,
        };
        let origin_loc = origin.as_ref().and_then(loc);
        let peer_loc = peer_geo.as_ref().and_then(loc);
        let origin_asn = if kind == "announce" { path.last().copied() } else { None };

        let mut st = self.state.write().await;
        st.seq += 1;
        let seq = st.seq;

        // Country focus: keep every matching route regardless of the global sample cap.
        if let Some(f) = &focus {
            if origin_country.as_deref() == Some(f.as_str()) {
                let n = path.len();
                let hops: Vec<PathHop> = path
                    .iter()
                    .enumerate()
                    .map(|(i, a)| PathHop {
                        asn: *a,
                        position: i,
                        role: if i + 1 == n { "origin" } else if i == 0 { "peer" } else { "transit" }.into(),
                    })
                    .collect();
                let trace = PathTrace {
                    seq,
                    timestamp: Utc.timestamp_millis_opt((ts_f * 1000.0) as i64).single().unwrap_or_else(Utc::now).to_rfc3339(),
                    kind: kind.into(),
                    prefix: prefixes.first().cloned().unwrap_or_default(),
                    prefix_count,
                    origin_asn,
                    origin_org: origin.as_ref().and_then(|g| g.organization.clone()),
                    origin_country: origin_country.clone(),
                    hops,
                    as_path_len: n,
                    seen_by_asn: peer_asn,
                    seen_by_country: peer_geo.as_ref().and_then(|g| g.country_iso.clone()),
                    collector: d.get("host").and_then(Value::as_str).unwrap_or_default().to_string(),
                    next_hop: ann.first().and_then(|(_, nh)| nh.clone()),
                };
                st.focus_traces.push_back(trace);
                st.focus_total += 1;
                while st.focus_traces.len() > FOCUS_TRACE_CAP {
                    st.focus_traces.pop_front();
                }
            }
        }
        if !take_sample {
            return;
        }
        let ev = BgpEvent {
            seq: st.seq,
            timestamp: Utc
                .timestamp_millis_opt((ts_f * 1000.0) as i64)
                .single()
                .unwrap_or_else(Utc::now)
                .to_rfc3339(),
            collector: d.get("host").and_then(Value::as_str).unwrap_or_default().to_string(),
            peer_ip,
            peer_asn,
            peer_country: peer_geo.and_then(|g| g.country_iso),
            kind: kind.into(),
            prefixes: prefixes.into_iter().take(6).collect(),
            prefix_count,
            origin_asn,
            as_path: path,
            origin_org: origin.as_ref().and_then(|g| g.organization.clone()),
            origin_country,
            next_hop: ann.first().and_then(|(_, nh)| nh.clone()),
            origin_loc,
            peer_loc,
        };
        st.bgp_events.push_back(ev);
        while st.bgp_events.len() > BGP_EVENT_CAP {
            st.bgp_events.pop_front();
        }
    }

    // ───────────── Attack reports & DShield ─────────────

    async fn poll_loop(self) {
        let mut last_blocklist: i64 = 0;
        let mut last_isc: i64 = 0;
        let mut blocklist_backoff_until: i64 = 0;
        let mut isc_backoff_until: i64 = 0;
        let mut last_services: i64 = 0;
        let mut services_backoff_until: i64 = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if !self.viewer_active() {
                continue;
            }
            let now = now_unix();
            // Attack-type lists first, so the first live reports already carry their types.
            if now - last_services >= SERVICE_POLL_SECS && now >= services_backoff_until {
                last_services = now;
                match self.poll_services().await {
                    Ok(p) => {
                        let mut st = self.state.write().await;
                        st.service_status.state = if p.errors.is_empty() { "ok" } else { "degraded" }.into();
                        st.service_status.records_total = p.total_ips as u64;
                        st.service_status.detail = Some(format!(
                            "{} IPs over {} service lists; {} changed, {} unchanged (304){}; refreshed every 30 min",
                            p.total_ips,
                            SERVICE_LISTS.len(),
                            p.changed,
                            p.not_modified,
                            if p.errors.is_empty() { String::new() } else { format!("; errors: {}", p.errors.join(", ")) }
                        ));
                        st.service_status.last_ok_at = Some(Utc::now().to_rfc3339());
                        if let Some(ra) = p.retry_after {
                            services_backoff_until = now + ra.max(900);
                        }
                    }
                    Err(e) => {
                        services_backoff_until = now + 900;
                        let mut st = self.state.write().await;
                        st.service_status.state = "error".into();
                        st.service_status.detail = Some(format!("{e} — next try in 15 min"));
                    }
                }
            }
            if now - last_blocklist >= BLOCKLIST_POLL_SECS && now >= blocklist_backoff_until {
                // First poll after a pause reaches back 10 minutes; afterwards since the last poll.
                let since = if last_blocklist == 0 || now - last_blocklist > 600 { now - 600 } else { last_blocklist - 5 };
                match self.poll_blocklist(since).await {
                    Ok(n) => {
                        last_blocklist = now;
                        let mut st = self.state.write().await;
                        st.blocklist.state = "ok".into();
                        st.blocklist.detail = Some(format!("{n} new reports in last poll; polled every {BLOCKLIST_POLL_SECS}s"));
                        st.blocklist.last_ok_at = Some(Utc::now().to_rfc3339());
                    }
                    Err(e) => {
                        blocklist_backoff_until = now + 300;
                        last_blocklist = now;
                        let mut st = self.state.write().await;
                        st.blocklist.state = "error".into();
                        st.blocklist.detail = Some(format!("{e} — next try in 5 min"));
                    }
                }
            }
            if now - last_isc >= ISC_POLL_SECS && now >= isc_backoff_until {
                match self.poll_isc().await {
                    Ok(()) => {
                        last_isc = now;
                        let mut st = self.state.write().await;
                        st.isc_status.state = "ok".into();
                        st.isc_status.detail = Some("Refreshed every 30 min".into());
                        st.isc_status.last_ok_at = Some(Utc::now().to_rfc3339());
                    }
                    Err(e) => {
                        isc_backoff_until = now + 900;
                        let mut st = self.state.write().await;
                        st.isc_status.state = "error".into();
                        st.isc_status.detail = Some(format!("{e} — next try in 15 min"));
                    }
                }
            }
        }
    }

    async fn checked_get(&self, url: &str) -> anyhow::Result<String> {
        let resp = self.client.get(url).timeout(Duration::from_secs(20)).send().await?;
        let code = resp.status();
        if code.as_u16() == 429 {
            anyhow::bail!("rate limited (HTTP 429)");
        }
        if !code.is_success() {
            anyhow::bail!("HTTP {code}");
        }
        Ok(resp.text().await?)
    }

    async fn poll_blocklist(&self, since_unix: i64) -> anyhow::Result<usize> {
        let body = self.checked_get(&format!("{BLOCKLIST_URL}?time={since_unix}")).await?;
        if body.contains("ERROR") {
            anyhow::bail!("API error: {}", body.lines().next().unwrap_or_default().chars().take(120).collect::<String>());
        }
        let now = now_unix();
        let ips: Vec<IpAddr> = body.lines().filter_map(|l| l.trim().parse::<IpAddr>().ok()).collect();
        let fresh: Vec<IpAddr> = {
            let mut st = self.state.write().await;
            st.attack_ips_seen.retain(|_, t| now - *t < 3600);
            let mut out = Vec::new();
            let mut batch: HashSet<IpAddr> = HashSet::new();
            for ip in ips {
                let key = ip.to_string();
                if !st.attack_ips_seen.contains_key(&key) && batch.insert(ip) {
                    st.attack_ips_seen.insert(key, now);
                    out.push(ip);
                }
            }
            out
        };
        let mut reports = Vec::with_capacity(fresh.len());
        for ip in &fresh {
            let g = self.geoip.lookup(*ip).await;
            let mut hits = self.cidr.match_ip(*ip).await;
            if let Ok(exact) = self.db.find_exact_threat_indicators(&ip.to_string()).await {
                hits.extend(exact);
            }
            let mut listed: Vec<String> = hits.iter().map(|t| t.source_name.clone()).collect();
            listed.sort();
            listed.dedup();
            let mut cats: Vec<String> = hits.into_iter().map(|t| t.threat_category).collect();
            cats.sort();
            cats.dedup();
            reports.push((ip.to_string(), g, listed, cats));
        }
        let n = reports.len();
        let mut st = self.state.write().await;
        let stamp = Utc::now().to_rfc3339();
        for (ip, g, listed, cats) in reports {
            st.seq += 1;
            let services = ip.parse::<IpAddr>().ok().and_then(|a| st.service_ips.get(&a)).map(|h| h.services.clone()).unwrap_or_default();
            let attack_types = live_report_types(&cats, &services, st.packet_kinds.get(&ip).map(Vec::as_slice).unwrap_or(&[]));
            let r = AttackReport {
                seq: st.seq,
                reported_at: stamp.clone(),
                ip,
                country_iso: g.country_iso,
                country_name: g.country_name,
                asn_str: g.asn_str,
                organization: g.organization,
                network: g.network_range,
                also_listed_by: listed,
                source: "blocklist.de".into(),
                city: g.city,
                latitude: g.latitude,
                longitude: g.longitude,
                kind: attack_types[0].clone(),
                attack_types,
                services,
                categories: cats,
            };
            if !st.packet_done.contains_key(&r.ip) {
                st.packet_queue.push_back(PacketQueueItem {
                    ip: r.ip.clone(),
                    country_iso: r.country_iso.clone(),
                    organization: r.organization.clone(),
                    asn_str: r.asn_str.clone(),
                    city: r.city.clone(),
                    latitude: r.latitude,
                    longitude: r.longitude,
                });
                while st.packet_queue.len() > PACKET_QUEUE_CAP {
                    st.packet_queue.pop_front();
                }
            }
            st.attacks.push_back(r);
        }
        while st.attacks.len() > ATTACK_CAP {
            st.attacks.pop_front();
        }
        st.blocklist.records_total += n as u64;
        Ok(n)
    }

    /// Fetches the blocklist.de per-service lists (conditional GET), geolocates every IP once
    /// and re-tags the live reports. Honors 304, 401/403 and 429 Retry-After.
    async fn poll_services(&self) -> anyhow::Result<ServicePoll> {
        use reqwest::header::{ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, RETRY_AFTER};
        let mut out = ServicePoll::default();
        for (svc, _, _) in SERVICE_LISTS {
            let prev = self.state.read().await.service_lists.get(svc).cloned();
            let mut req = self.client.get(format!("{SERVICE_LIST_BASE}/{svc}.txt")).timeout(Duration::from_secs(30));
            if let Some(p) = &prev {
                if let Some(e) = &p.etag {
                    req = req.header(IF_NONE_MATCH, e);
                }
                if let Some(lm) = &p.last_modified {
                    req = req.header(IF_MODIFIED_SINCE, lm);
                }
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    out.errors.push(format!("{svc}: {e}"));
                    continue;
                }
            };
            let code = resp.status().as_u16();
            if code == 304 {
                out.not_modified += 1;
                continue;
            }
            if code == 429 {
                let ra = resp.headers().get(RETRY_AFTER).and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(1800);
                out.retry_after = Some(ra);
                out.errors.push(format!("{svc}: rate limited (HTTP 429)"));
                break;
            }
            if !resp.status().is_success() {
                // 401/403 and server errors: keep the previous copy, never retry around it.
                out.errors.push(format!("{svc}: HTTP {code}"));
                continue;
            }
            let header = |h| resp.headers().get(h).and_then(|v: &reqwest::header::HeaderValue| v.to_str().ok()).map(str::to_string);
            let etag = header(ETAG);
            let last_modified = header(LAST_MODIFIED);
            let body = match resp.text().await {
                Ok(b) => b,
                Err(e) => {
                    out.errors.push(format!("{svc}: {e}"));
                    continue;
                }
            };
            let ips: Vec<IpAddr> = body
                .lines()
                .take(500_000)
                .filter_map(|l| l.trim().parse::<IpAddr>().ok())
                .filter(|ip| crate::geoip::classify_ip_scope(*ip).2)
                .collect();
            out.changed += 1;
            self.state.write().await.service_lists.insert(svc.to_string(), ServiceList { ips, etag, last_modified });
        }

        // Rebuild the per-IP map when anything changed (or on the first run).
        let needs_rebuild = out.changed > 0 || self.state.read().await.service_ips.is_empty();
        if needs_rebuild {
            let (lists, old): (Vec<(String, Vec<IpAddr>)>, HashMap<IpAddr, ServiceHit>) = {
                let st = self.state.read().await;
                (st.service_lists.iter().map(|(k, v)| (k.clone(), v.ips.clone())).collect(), st.service_ips.clone())
            };
            let mut merged: HashMap<IpAddr, ServiceHit> = HashMap::new();
            for (svc, ips) in &lists {
                for ip in ips {
                    let e = merged.entry(*ip).or_default();
                    if !e.services.contains(svc) {
                        e.services.push(svc.clone());
                    }
                }
            }
            for (ip, hit) in merged.iter_mut() {
                // Reuse a previous lookup for IPs that stay listed; geolocate the new ones.
                if let Some(o) = old.get(ip) {
                    hit.country_iso = o.country_iso.clone();
                    hit.country_name = o.country_name.clone();
                    hit.asn_str = o.asn_str.clone();
                    hit.organization = o.organization.clone();
                    hit.network = o.network.clone();
                    hit.city = o.city.clone();
                } else {
                    let g = self.geoip.lookup(*ip).await;
                    hit.country_iso = g.country_iso;
                    hit.country_name = g.country_name;
                    hit.asn_str = g.asn_str;
                    hit.organization = g.organization;
                    hit.network = g.network_range;
                    hit.city = g.city;
                }
                hit.services.sort_by_key(|s| SERVICE_LISTS.iter().position(|x| x.0 == s.as_str()).unwrap_or(99));
            }
            let mut st = self.state.write().await;
            st.service_ips = merged;
            st.services_updated_at = Some(Utc::now().to_rfc3339());
            retag_attacks(&mut st, None);
        }
        out.total_ips = self.state.read().await.service_ips.len();
        if out.changed == 0 && out.not_modified == 0 && !out.errors.is_empty() {
            anyhow::bail!("all service lists failed: {}", out.errors.join(", "));
        }
        Ok(out)
    }

    /// Public evidence held in memory for each given IP: blocklist.de 48 h service lists, live
    /// reports of the last hour, DShield top-source rank, and DShield sensor packet kinds.
    pub async fn ip_evidence(&self, ips: &[IpAddr]) -> HashMap<IpAddr, IpEvidence> {
        let st = self.state.read().await;
        let hour_ago = (Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
        let wanted: HashSet<String> = ips.iter().map(|i| i.to_string()).collect();
        let mut live: HashMap<&str, (usize, &str)> = HashMap::new();
        for a in st.attacks.iter().filter(|a| a.reported_at >= hour_ago && wanted.contains(&a.ip)) {
            let e = live.entry(a.ip.as_str()).or_insert((0, a.reported_at.as_str()));
            e.0 += 1;
            if a.reported_at.as_str() > e.1 {
                e.1 = a.reported_at.as_str();
            }
        }
        let mut out = HashMap::new();
        for ip in ips {
            let key = ip.to_string();
            let services = st.service_ips.get(ip).map(|h| h.services.clone()).unwrap_or_default();
            let kinds: Vec<&'static str> = st.packet_kinds.get(&key).cloned().unwrap_or_default();
            let (live_reports, last_live) = live.get(key.as_str()).map(|(n, t)| (*n, Some(t.to_string()))).unwrap_or((0, None));
            let dshield = st.isc.top_sources.iter().find(|s| s.ip == key).map(|s| (s.reports, s.targets));
            let packets = st.packet_log.iter().filter(|p| p.ip == key).count();
            if services.is_empty() && kinds.is_empty() && live_reports == 0 && dshield.is_none() && packets == 0 {
                continue;
            }
            out.insert(
                *ip,
                IpEvidence {
                    services,
                    packet_kinds: kinds.iter().map(|k| k.to_string()).collect(),
                    live_reports,
                    last_live_report: last_live,
                    dshield_reports: dshield.map(|d| d.0),
                    dshield_targets: dshield.map(|d| d.1),
                    sensor_packets: packets,
                },
            );
        }
        out
    }

    /// Every IPv4 address inside `net` that a live source holds (48 h lists, live reports,
    /// DShield top sources, sensor packets).
    pub async fn reported_ips_in(&self, net: &ipnet::Ipv4Net) -> Vec<std::net::Ipv4Addr> {
        let st = self.state.read().await;
        let mut out: HashSet<std::net::Ipv4Addr> = HashSet::new();
        for ip in st.service_ips.keys() {
            if let IpAddr::V4(a) = ip {
                if net.contains(a) {
                    out.insert(*a);
                }
            }
        }
        let strs = st.attacks.iter().map(|a| a.ip.as_str()).chain(st.isc.top_sources.iter().map(|s| s.ip.as_str())).chain(st.packet_log.iter().map(|p| p.ip.as_str()));
        for s in strs {
            if let Ok(a) = s.parse::<std::net::Ipv4Addr>() {
                if net.contains(&a) {
                    out.insert(a);
                }
            }
        }
        out.into_iter().collect()
    }

    /// Local threat-feed entries (CIDR index) matching one IP.
    pub async fn threat_matches(&self, ip: IpAddr) -> Vec<crate::models::ThreatIndicator> {
        self.cidr.match_ip(ip).await
    }

    /// Live attack reports, DShield sensor packets and BGP updates of one country with a
    /// sequence number above the given cursors. Marks the live view as watched.
    pub async fn country_feed(&self, iso: &str, after_attack: u64, after_packet: u64, after_bgp: u64) -> CountryFeed {
        self.last_viewer.store(now_unix(), Ordering::Relaxed);
        let st = self.state.read().await;
        let mine = |c: &Option<String>| c.as_deref() == Some(iso);
        let hour_ago = (Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
        let take = |n: usize, first: bool| if first { n } else { n.min(200) };
        let attacks: Vec<AttackReport> = st.attacks.iter().rev().filter(|a| a.seq > after_attack && mine(&a.country_iso)).take(take(300, after_attack == 0)).cloned().collect();
        let packets: Vec<GlobalPacket> = st.packet_log.iter().rev().filter(|p| p.seq > after_packet && mine(&p.country_iso)).take(take(300, after_packet == 0)).cloned().collect();
        let bgp_events: Vec<BgpEvent> = st
            .bgp_events
            .iter()
            .rev()
            .filter(|e| e.seq > after_bgp && (mine(&e.origin_country) || mine(&e.peer_country)))
            .take(take(200, after_bgp == 0))
            .cloned()
            .collect();
        CountryFeed {
            attacks_last_hour: st.attacks.iter().filter(|a| mine(&a.country_iso) && a.reported_at >= hour_ago).count(),
            latest_attack_seq: st.attacks.iter().map(|a| a.seq).max().unwrap_or(0).max(after_attack),
            latest_packet_seq: st.packet_log.iter().map(|p| p.seq).max().unwrap_or(0).max(after_packet),
            latest_bgp_seq: st.bgp_events.iter().map(|e| e.seq).max().unwrap_or(0).max(after_bgp),
            attacks,
            packets,
            bgp_events,
            sources: vec![st.ris.clone(), st.blocklist.clone(), st.isc_status.clone()],
        }
    }

    /// Real DDoS view: Cloudflare Radar aggregates plus the IPs DShield sensors caught.
    pub async fn ddos_snapshot(&self, radar_token: Option<String>) -> DdosSnapshot {
        self.last_viewer.store(now_unix(), Ordering::Relaxed);
        self.seed_packet_queue().await;
        let radar = self.ddos.snapshot(radar_token).await;
        let st = self.state.read().await;
        let mut map: HashMap<&str, DdosIp> = HashMap::new();
        let mut ddos_packets = 0;
        for p in st.packet_log.iter().filter(|p| p.kind == "ddos") {
            ddos_packets += 1;
            let e = map.entry(p.ip.as_str()).or_insert_with(|| DdosIp {
                ip: p.ip.clone(),
                country_iso: p.country_iso.clone(),
                organization: p.organization.clone(),
                asn_str: p.asn_str.clone(),
                packets: 0,
                first_captured: p.captured_at.clone(),
                last_captured: p.captured_at.clone(),
                target_ports: vec![],
                protocols: vec![],
                scan_types: vec![],
                intents: vec![],
            });
            e.packets += 1;
            if p.captured_at < e.first_captured {
                e.first_captured = p.captured_at.clone();
            }
            if p.captured_at > e.last_captured {
                e.last_captured = p.captured_at.clone();
            }
            if let Some(port) = p.target_port {
                if !e.target_ports.contains(&port) && e.target_ports.len() < 12 {
                    e.target_ports.push(port);
                }
            }
            for (list, v) in [(&mut e.protocols, &p.protocol), (&mut e.scan_types, &p.scan_type), (&mut e.intents, &p.intent)] {
                if !list.contains(v) {
                    list.push(v.clone());
                }
            }
        }
        let mut ips: Vec<DdosIp> = map.into_values().collect();
        ips.sort_by(|a, b| b.packets.cmp(&a.packets).then(b.last_captured.cmp(&a.last_captured)));
        let mut per_iso: HashMap<String, u64> = HashMap::new();
        for ip in &ips {
            if let Some(c) = &ip.country_iso {
                *per_iso.entry(c.clone()).or_default() += 1;
            }
        }
        let mut by_country: Vec<CountCell> =
            per_iso.into_iter().map(|(key, count)| CountCell { label: None, key, count }).collect();
        by_country.sort_by(|a, b| b.count.cmp(&a.count).then(a.key.cmp(&b.key)));
        DdosSnapshot {
            now: Utc::now().to_rfc3339(),
            radar,
            ips,
            by_country,
            ddos_packets,
            attackers_checked: st.packets_processed,
            packet_queue: st.packet_queue.len(),
            seconds_per_attacker: PACKET_FETCH_SECS,
            note: "Cloudflare Radar: share (%) of all DDoS attacks Cloudflare mitigated in the last 24 h, by country of origin and of target; layer 3/4 = network floods (SYN, UDP, ACK…), layer 7 = HTTP floods (origin = client IP). Flood source addresses are often spoofed and many attacks come from hijacked devices, so an origin country is where traffic came from, not who ordered it. Radar publishes no attacker IPs. IP list: addresses DShield's worldwide sensors caught sending flood backscatter (SYN-ACK/RST answers to spoofed floods) or amplification-reflector probes — collected one attacker every 15 s while this page is open.".into(),
        }
    }

    /// Where each kind of attack comes from: distinct IPs per attack type and per country,
    /// from the 48 h service lists, the live reports of the last hour and sensor packets.
    pub async fn attack_types_snapshot(&self) -> AttackTypesSnapshot {
        self.last_viewer.store(now_unix(), Ordering::Relaxed);
        let st = self.state.read().await;
        let hour_ago = (Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
        // (ip, country, type) triples, deduplicated per IP and type.
        let mut seen: HashSet<(String, &str)> = HashSet::new();
        let mut seen_any: HashSet<String> = HashSet::new();
        let mut per_cell: HashMap<(String, &str), u64> = HashMap::new();
        let mut per_type: HashMap<&str, (u64, HashSet<String>, u64)> = HashMap::new();
        let mut add = |ip: String, iso: Option<&String>, t: &'static str, live: bool| {
            let ip_key = ip.clone();
            if !seen.insert((ip, t)) {
                return;
            }
            let e = per_type.entry(t).or_default();
            e.0 += 1;
            if live {
                e.2 += 1;
            }
            if let Some(c) = iso {
                e.1.insert(c.clone());
                *per_cell.entry((c.clone(), t)).or_default() += 1;
                // "all": distinct attacking IPs per country, whatever their types.
                if seen_any.insert(ip_key) {
                    *per_cell.entry((c.clone(), "all")).or_default() += 1;
                }
            }
        };
        let static_type = |t: &str| ATTACK_TYPES.iter().find(|a| a.0 == t).map(|a| a.0);
        // Live first, so "live_1h" counts an IP that is also on a 48 h list.
        for a in st.attacks.iter().filter(|a| a.reported_at >= hour_ago) {
            for t in a.attack_types.iter().filter_map(|t| static_type(t)) {
                add(a.ip.clone(), a.country_iso.as_ref(), t, true);
            }
        }
        let packet_iso: HashMap<&str, &String> =
            st.packet_log.iter().filter_map(|p| p.country_iso.as_ref().map(|c| (p.ip.as_str(), c))).collect();
        for (ip, kinds) in &st.packet_kinds {
            let iso = packet_iso.get(ip.as_str()).copied();
            for t in kinds {
                add(ip.clone(), iso, t, false);
            }
        }
        for (ip, hit) in &st.service_ips {
            for t in hit.services.iter().filter_map(|s| service_type(s)) {
                add(ip.to_string(), hit.country_iso.as_ref(), t, false);
            }
        }
        let types = ATTACK_TYPES
            .iter()
            .map(|(k, label)| {
                let e = per_type.get(k);
                AttackTypeStat {
                    key: k.to_string(),
                    label: label.to_string(),
                    ips: e.map(|e| e.0).unwrap_or(0),
                    countries: e.map(|e| e.1.len() as u64).unwrap_or(0),
                    live_1h: e.map(|e| e.2).unwrap_or(0),
                }
            })
            .collect();
        let mut by_country: Vec<TypeCountryCell> =
            per_cell.into_iter().map(|((iso, t), ips)| TypeCountryCell { iso, attack_type: t.to_string(), ips }).collect();
        by_country.sort_by(|a, b| b.ips.cmp(&a.ips).then(a.iso.cmp(&b.iso)));
        let services = SERVICE_LISTS
            .iter()
            .map(|(svc, label, t)| ServiceStat {
                service: svc.to_string(),
                label: label.to_string(),
                attack_type: t.to_string(),
                ips: st.service_lists.get(*svc).map(|l| l.ips.len() as u64).unwrap_or(0),
                url: format!("{SERVICE_LIST_BASE}/{svc}.txt"),
            })
            .collect();
        AttackTypesSnapshot {
            now: Utc::now().to_rfc3339(),
            lists_updated_at: st.services_updated_at.clone(),
            types,
            by_country,
            services,
            source: st.service_status.clone(),
            note: "Attack types come only from what each source asserts: blocklist.de splits its fail2ban reports by attacked service (SSH, FTP, IMAP, SIP and web logins = brute force; Apache = web attacks; mail = SMTP abuse; bots = spam/IRC bots), local threat feeds add malware/C2 and scanners, and DShield sensor packets add DDoS evidence (SYN-ACK backscatter of spoofed floods, amplification-reflector probes) and scans. A listing is a report, not proof of intent; country = GeoIP registration of the IP block, not the person behind it.".into(),
        }
    }

    async fn poll_isc(&self) -> anyhow::Result<()> {
        let body = self.checked_get(ISC_TOP_IPS_URL).await?;
        let arr: Vec<Value> = serde_json::from_str(&body)?;
        let mut sources = Vec::new();
        for v in arr {
            let Some(ip) = v.get("ip").or_else(|| v.get("source")).and_then(Value::as_str) else { continue };
            let ip_clean: String = ip.split('.').map(|o| o.trim_start_matches('0')).map(|o| if o.is_empty() { "0" } else { o }).collect::<Vec<_>>().join(".");
            let g = match ip_clean.parse::<IpAddr>() {
                Ok(a) => Some(self.geoip.lookup(a).await),
                Err(_) => None,
            };
            let num = |k: &str| v.get(k).and_then(|x| x.as_i64().or_else(|| x.as_str().and_then(|s| s.parse().ok()))).unwrap_or(0);
            sources.push(IscSource {
                ip: ip_clean,
                reports: num("count").max(num("reports")),
                targets: num("attacks").max(num("targets")),
                first_seen: v.get("firstseen").and_then(Value::as_str).map(str::to_string),
                last_seen: v.get("lastseen").and_then(Value::as_str).map(str::to_string),
                country_iso: g.as_ref().and_then(|g| g.country_iso.clone()),
                asn_str: g.as_ref().and_then(|g| g.asn_str.clone()),
                organization: g.and_then(|g| g.organization),
            });
        }
        // Port statistics are published per day; yesterday's is the latest complete one.
        let mut ports = Vec::new();
        let mut date = None;
        for back in 0..3 {
            let day = (Utc::now() - chrono::Duration::days(back)).format("%Y-%m-%d").to_string();
            let Ok(body) = self.checked_get(&format!("{ISC_TOP_PORTS_URL}/{day}?json")).await else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&body) else { continue };
            let Some(obj) = v.as_object() else { continue };
            for (k, row) in obj {
                if k.parse::<i64>().is_err() {
                    continue;
                }
                let num = |key: &str| row.get(key).and_then(|x| x.as_i64().or_else(|| x.as_str().and_then(|s| s.parse().ok()))).unwrap_or(0);
                ports.push(IscPort {
                    rank: num("rank"),
                    port: num("targetport"),
                    records: num("records"),
                    targets: num("targets"),
                    sources: num("sources"),
                });
            }
            if !ports.is_empty() {
                ports.sort_by_key(|p| p.rank);
                date = Some(day);
                break;
            }
        }
        let mut st = self.state.write().await;
        st.isc_status.records_total = (sources.len() + ports.len()) as u64;
        st.isc = IscSnapshot { date, top_sources: sources, top_ports: ports };
        Ok(())
    }

    // ───────────── API snapshot ─────────────

    /// Marks a viewer as present and returns everything newer than the given sequence numbers.
    /// Everything we can show about one country right now: every IP tied to it (threat feeds,
    /// live blocklist.de reports, DShield top sources), its live BGP announcements and networks.
    pub async fn country_view(&self, iso: &str) -> anyhow::Result<CountryLiveView> {
        self.last_viewer.store(now_unix(), Ordering::Relaxed);
        let iso = iso.trim().to_ascii_uppercase();
        anyhow::ensure!(iso.len() == 2 && iso.chars().all(|c| c.is_ascii_alphabetic()), "invalid ISO-3166 alpha-2 code");

        let feed = self
            .attackers
            .list(crate::attackers::AttackerQuery { country: Some(iso.clone()), limit: 500, ..Default::default() })
            .await?;

        let st = self.state.read().await;
        let live_attacks: Vec<AttackReport> =
            st.attacks.iter().rev().filter(|a| a.country_iso.as_deref() == Some(iso.as_str())).cloned().collect();
        let bgp_events: Vec<BgpEvent> = st
            .bgp_events
            .iter()
            .rev()
            .filter(|e| e.origin_country.as_deref() == Some(iso.as_str()))
            .take(150)
            .cloned()
            .collect();
        let dshield_sources: Vec<IscSource> =
            st.isc.top_sources.iter().filter(|s| s.country_iso.as_deref() == Some(iso.as_str())).cloned().collect();
        // Every IP of this country on a blocklist.de service list (48 h), with its services.
        let mut service_hits: Vec<(String, ServiceHit)> = st
            .service_ips
            .iter()
            .filter(|(_, h)| h.country_iso.as_deref() == Some(iso.as_str()))
            .map(|(ip, h)| (ip.to_string(), h.clone()))
            .collect();
        service_hits.sort_by(|a, b| b.1.services.len().cmp(&a.1.services.len()).then(a.0.cmp(&b.0)));
        let service_hits_total = service_hits.len();
        service_hits.truncate(5000);
        let mut packet_counts: HashMap<String, usize> = HashMap::new();
        for p in st.packet_log.iter().filter(|p| p.country_iso.as_deref() == Some(iso.as_str())) {
            *packet_counts.entry(p.ip.clone()).or_default() += 1;
        }
        let packet_kinds: HashMap<String, Vec<&'static str>> =
            packet_counts.keys().filter_map(|ip| st.packet_kinds.get(ip).map(|k| (ip.clone(), k.clone()))).collect();
        let all_service_ips: HashMap<String, Vec<String>> = ips_services(&st, &feed.items.iter().map(|r| r.ip.clone()).collect::<Vec<_>>());
        drop(st);

        let mut ips: Vec<CountryIp> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut add = |ips: &mut Vec<CountryIp>, ip: &str, make: &dyn Fn() -> CountryIp| -> usize {
            *index.entry(ip.to_string()).or_insert_with(|| {
                ips.push(make());
                ips.len() - 1
            })
        };
        for r in &feed.items {
            let i = add(&mut ips, &r.ip, &|| CountryIp {
                ip: r.ip.clone(),
                organization: r.organization.clone(),
                asn_str: r.asn_str.clone(),
                city: r.city.clone(),
                network: r.network_range.clone(),
                risk_score: None,
                categories: vec![],
                feeds: vec![],
                live_reports: 0,
                last_live_report: None,
                dshield_reports: None,
                dshield_targets: None,
                last_seen: None,
                evidence: vec![],
                seen_by_sensor: r.seen_by_sensor,
                services: vec![],
                attack_types: vec![],
                packets_captured: 0,
            });
            let e = &mut ips[i];
            e.risk_score = Some(r.risk_score);
            e.categories = r.categories.clone();
            e.feeds = r.sources.clone();
            e.last_seen = Some(r.last_seen.clone());
            e.evidence.push("threat-feeds".into());
        }
        for a in &live_attacks {
            let i = add(&mut ips, &a.ip, &|| CountryIp {
                ip: a.ip.clone(),
                organization: a.organization.clone(),
                asn_str: a.asn_str.clone(),
                city: None,
                network: a.network.clone(),
                risk_score: None,
                categories: vec![],
                feeds: vec![],
                live_reports: 0,
                last_live_report: None,
                dshield_reports: None,
                dshield_targets: None,
                last_seen: None,
                evidence: vec![],
                seen_by_sensor: false,
                services: vec![],
                attack_types: vec![],
                packets_captured: 0,
            });
            let e = &mut ips[i];
            e.live_reports += 1;
            if e.last_live_report.as_deref().is_none_or(|t| a.reported_at.as_str() > t) {
                e.last_live_report = Some(a.reported_at.clone());
            }
            if !e.evidence.iter().any(|x| x == "blocklist.de-live") {
                e.evidence.push("blocklist.de-live".into());
            }
            if e.last_seen.as_deref().is_none_or(|t| a.reported_at.as_str() > t) {
                e.last_seen = Some(a.reported_at.clone());
            }
        }
        for d in &dshield_sources {
            let i = add(&mut ips, &d.ip, &|| CountryIp {
                ip: d.ip.clone(),
                organization: d.organization.clone(),
                asn_str: d.asn_str.clone(),
                city: None,
                network: None,
                risk_score: None,
                categories: vec![],
                feeds: vec![],
                live_reports: 0,
                last_live_report: None,
                dshield_reports: None,
                dshield_targets: None,
                last_seen: d.last_seen.clone(),
                evidence: vec![],
                seen_by_sensor: false,
                services: vec![],
                attack_types: vec![],
                packets_captured: 0,
            });
            let e = &mut ips[i];
            e.dshield_reports = Some(d.reports);
            e.dshield_targets = Some(d.targets);
            e.evidence.push("dshield-top".into());
        }
        for (ip, h) in &service_hits {
            let i = add(&mut ips, ip, &|| CountryIp {
                ip: ip.clone(),
                organization: h.organization.clone(),
                asn_str: h.asn_str.clone(),
                city: h.city.clone(),
                network: h.network.clone(),
                risk_score: None,
                categories: vec![],
                feeds: vec![],
                live_reports: 0,
                last_live_report: None,
                dshield_reports: None,
                dshield_targets: None,
                last_seen: None,
                evidence: vec![],
                seen_by_sensor: false,
                services: vec![],
                attack_types: vec![],
                packets_captured: 0,
            });
            let e = &mut ips[i];
            e.services = h.services.clone();
            e.evidence.push("blocklist.de-48h".into());
        }
        for (ip, n) in &packet_counts {
            if let Some(&i) = index.get(ip) {
                ips[i].packets_captured = *n;
                if !ips[i].evidence.iter().any(|x| x == "dshield-packets") {
                    ips[i].evidence.push("dshield-packets".into());
                }
            }
        }
        for e in ips.iter_mut() {
            if e.services.is_empty() {
                if let Some(s) = all_service_ips.get(&e.ip) {
                    e.services = s.clone();
                }
            }
            let kinds = packet_kinds.get(&e.ip).map(Vec::as_slice).unwrap_or(&[]);
            e.attack_types = if e.live_reports > 0 {
                live_report_types(&e.categories, &e.services, kinds)
            } else {
                attack_types_of(&e.categories, &e.services, kinds)
            };
            // A DShield top source with nothing more specific is a sensor-hitting scanner.
            if e.attack_types.is_empty() && e.dshield_reports.is_some() {
                e.attack_types.push("scan".into());
            }
        }
        let mut type_counts: HashMap<String, u64> = HashMap::new();
        for e in &ips {
            for t in &e.attack_types {
                *type_counts.entry(t.clone()).or_default() += 1;
            }
        }
        let attack_type_counts: Vec<CountCell> = ATTACK_TYPES
            .iter()
            .filter_map(|(k, label)| type_counts.get(*k).map(|c| CountCell { key: k.to_string(), label: Some(label.to_string()), count: *c }))
            .collect();
        // Live activity first, then by risk.
        ips.sort_by(|a, b| {
            b.live_reports
                .cmp(&a.live_reports)
                .then(b.packets_captured.cmp(&a.packets_captured))
                .then(b.dshield_reports.unwrap_or(0).cmp(&a.dshield_reports.unwrap_or(0)))
                .then(b.risk_score.unwrap_or(0).cmp(&a.risk_score.unwrap_or(0)))
                .then(b.services.len().cmp(&a.services.len()))
        });

        let count = |it: &mut dyn Iterator<Item = (String, Option<String>)>, n: usize| -> Vec<CountCell> {
            let mut m: HashMap<String, (Option<String>, u64)> = HashMap::new();
            for (k, label) in it {
                let e = m.entry(k).or_insert((label, 0));
                e.1 += 1;
            }
            let mut v: Vec<CountCell> = m.into_iter().map(|(key, (label, count))| CountCell { key, label, count }).collect();
            v.sort_by(|a, b| b.count.cmp(&a.count));
            v.truncate(n);
            v
        };
        let bgp_origin_networks = count(
            &mut bgp_events.iter().filter_map(|e| e.origin_asn.map(|a| (format!("AS{a}"), e.origin_org.clone()))),
            15,
        );
        let extra = ips.iter().filter(|i| !i.evidence.iter().any(|e| e == "threat-feeds")).count()
            + service_hits_total.saturating_sub(service_hits.len());

        Ok(CountryLiveView {
            ips_total: feed.matched + extra,
            feed_attackers_total: feed.matched,
            networks: feed.facets.asns.clone(),
            categories: feed.facets.categories.clone(),
            attack_type_counts,
            iso,
            now: Utc::now().to_rfc3339(),
            ips,
            live_attacks,
            bgp_events,
            bgp_origin_networks,
            dshield_sources,
            note: "IPs registered in this country (GeoIP of the IP block, not the person) that public sources report: threat feeds, blocklist.de live attack reports and DShield top sources, blocklist.de's per-service lists of the last 48 h (which give each IP its attack type: SSH/FTP/IMAP/SIP/login brute force, web, mail, bots) and DShield sensor packets (DDoS backscatter / amplification, scans), plus the country's live BGP announcements. The list shows the 500 highest-risk feed IPs, up to 5,000 service-list IPs and every live report.".into(),
        })
    }

    /// One network's full picture: RIPEstat profile plus the live routes it originates/carries.
    pub async fn asn_view(&self, asn: u32) -> Result<AsnLiveView, String> {
        self.last_viewer.store(now_unix(), Ordering::Relaxed);
        let profile = self.attackers.asn_profile(asn).await?;
        let st = self.state.read().await;
        let live_routes: Vec<AsnLiveRoute> = st
            .focus_traces
            .iter()
            .rev()
            .filter_map(|t| {
                t.hops.iter().find(|h| h.asn == asn).map(|h| AsnLiveRoute { trace: t.clone(), role: h.role.clone() })
            })
            .take(300)
            .collect();
        let bgp_events: Vec<BgpEvent> =
            st.bgp_events.iter().rev().filter(|e| e.as_path.contains(&asn)).take(150).cloned().collect();
        drop(st);

        let mut carried: HashMap<String, (Option<String>, u64)> = HashMap::new();
        let mut next: HashMap<String, (Option<String>, u64)> = HashMap::new();
        for r in live_routes.iter().filter(|r| r.role != "origin") {
            if let Some(o) = r.trace.origin_asn {
                let e = carried.entry(format!("AS{o}")).or_insert((r.trace.origin_org.clone(), 0));
                e.1 += 1;
            }
            // The AS right after this one on the path, i.e. one step closer to the origin.
            if let Some(pos) = r.trace.hops.iter().position(|h| h.asn == asn) {
                if let Some(nh) = r.trace.hops.get(pos + 1) {
                    next.entry(format!("AS{}", nh.asn)).or_insert((None, 0)).1 += 1;
                }
            }
        }
        let cells = |m: HashMap<String, (Option<String>, u64)>| {
            let mut v: Vec<CountCell> = m.into_iter().map(|(key, (label, count))| CountCell { key, label, count }).collect();
            v.sort_by(|a, b| b.count.cmp(&a.count));
            v.truncate(20);
            v
        };
        Ok(AsnLiveView {
            profile,
            live_routes,
            bgp_events,
            carried_origins: cells(carried),
            next_hops_toward_origin: cells(next),
        })
    }

    /// One IP's full picture: GeoIP, feed evidence, live reports and its DShield packet log.
    pub async fn ip_view(&self, ip: IpAddr) -> anyhow::Result<IpLiveView> {
        self.last_viewer.store(now_unix(), Ordering::Relaxed);
        let ip_s = ip.to_string();
        let detail = self.attackers.detail(&ip_s).await?;
        let live_reports: Vec<AttackReport> =
            self.state.read().await.attacks.iter().rev().filter(|a| a.ip == ip_s).cloned().collect();
        let journey = self.journeys.journey(ip).await;
        Ok(IpLiveView {
            ip: ip_s,
            geo: detail.geo,
            attacker: detail.attacker,
            indicators: detail.indicators,
            live_reports,
            journey,
        })
    }

    pub async fn snapshot(&self, after_bgp: u64, after_attack: u64, after_packet: u64) -> GlobalLiveSnapshot {
        self.last_viewer.store(now_unix(), Ordering::Relaxed);
        // The live map shows DDoS / scan evidence from sensor packets, so it keeps the
        // (rate-limited, 1 lookup / 15 s) packet collector running too.
        self.packet_viewer.store(now_unix(), Ordering::Relaxed);
        self.seed_packet_queue().await;
        let st = self.state.read().await;

        let now = now_unix();
        let mut last_min = BgpSecond { ts: now, ..Default::default() };
        for s in st.bgp_seconds.iter().filter(|s| now - s.ts <= 60) {
            last_min.messages += s.messages;
            last_min.announced_prefixes += s.announced_prefixes;
            last_min.withdrawn_prefixes += s.withdrawn_prefixes;
        }

        let top = |it: &mut dyn Iterator<Item = (String, Option<String>)>, n: usize| -> Vec<CountCell> {
            let mut m: HashMap<String, (Option<String>, u64)> = HashMap::new();
            for (k, label) in it {
                let e = m.entry(k).or_insert((label, 0));
                e.1 += 1;
            }
            let mut v: Vec<CountCell> = m.into_iter().map(|(key, (label, count))| CountCell { key, label, count }).collect();
            v.sort_by(|a, b| b.count.cmp(&a.count));
            v.truncate(n);
            v
        };

        let bgp_top_origin_countries = top(&mut st.bgp_events.iter().filter_map(|e| e.origin_country.clone().map(|c| (c, None))), 12);
        let bgp_top_origin_asns = top(
            &mut st.bgp_events.iter().filter_map(|e| e.origin_asn.map(|a| (format!("AS{a}"), e.origin_org.clone()))),
            12,
        );
        let bgp_collectors = top(&mut st.bgp_events.iter().map(|e| (e.collector.clone(), None)), 30);
        let hour_ago = (Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
        let recent_attacks: Vec<&AttackReport> = st.attacks.iter().filter(|a| a.reported_at >= hour_ago).collect();
        let attack_top_countries = top(&mut recent_attacks.iter().filter_map(|a| a.country_iso.clone().map(|c| (c, a.country_name.clone()))), 12);
        let attack_top_asns = top(
            &mut recent_attacks.iter().filter_map(|a| a.asn_str.clone().map(|s| (s, a.organization.clone()))),
            12,
        );

        GlobalLiveSnapshot {
            now: Utc::now().to_rfc3339(),
            streaming: st.streaming,
            sources: vec![st.ris.clone(), st.blocklist.clone(), st.service_status.clone(), st.isc_status.clone()],
            bgp_seconds: st.bgp_seconds.iter().rev().take(120).rev().cloned().collect(),
            bgp_last_minute: last_min,
            bgp_events: st.bgp_events.iter().filter(|e| e.seq > after_bgp).rev().take(200).cloned().collect(),
            bgp_top_origin_countries,
            bgp_top_origin_asns,
            bgp_collectors,
            attacks_last_hour: recent_attacks.len() as u64,
            attacks: st.attacks.iter().filter(|a| a.seq > after_attack).rev().take(300).cloned().collect(),
            attack_top_countries,
            attack_top_asns,
            isc: st.isc.clone(),
            packets: st.packet_log.iter().filter(|p| p.seq > after_packet).rev().take(300).cloned().collect(),
            latest_bgp_seq: st.bgp_events.back().map(|e| e.seq).unwrap_or(0),
            latest_attack_seq: st.attacks.back().map(|a| a.seq).unwrap_or(0),
            latest_packet_seq: st.packet_log.back().map(|p| p.seq).unwrap_or(0),
            note: "Global view from public sources, not packet capture: BGP UPDATEs are routing changes seen by RIPE RIS collectors (all counted, a geolocated sample shown); attack reports are IPs reported by blocklist.de participants in the last minutes; DShield aggregates are daily. Countries are GeoIP registrations of the address block, not attacker identity.".to_string(),
        }
    }

    /// Sets the focus country (so the ingester starts keeping its routes) and returns the
    /// traces captured since `after`. Keeping a viewer alive keeps the stream running.
    pub async fn trace_snapshot(&self, iso: Option<String>, after: u64) -> TraceSnapshot {
        self.last_viewer.store(now_unix(), Ordering::Relaxed);
        let iso = iso.map(|s| s.trim().to_ascii_uppercase()).filter(|s| s.len() == 2);
        {
            let mut st = self.state.write().await;
            if st.focus_iso != iso {
                st.focus_iso = iso.clone();
                st.focus_traces.clear();
                st.focus_total = 0;
            }
        }
        let st = self.state.read().await;

        let count = |it: &mut dyn Iterator<Item = (String, Option<String>)>, n: usize| -> Vec<CountCell> {
            let mut m: HashMap<String, (Option<String>, u64)> = HashMap::new();
            for (k, label) in it {
                let e = m.entry(k).or_insert((label, 0));
                e.1 += 1;
            }
            let mut v: Vec<CountCell> = m.into_iter().map(|(key, (label, count))| CountCell { key, label, count }).collect();
            v.sort_by(|a, b| b.count.cmp(&a.count));
            v.truncate(n);
            v
        };
        // Transit = every AS on a path that is not the origin itself.
        let top_transit_asns = count(
            &mut st.focus_traces.iter().flat_map(|t| {
                t.hops.iter().filter(|h| h.role != "origin").map(|h| (format!("AS{}", h.asn), None)).collect::<Vec<_>>()
            }),
            15,
        );
        let origin_networks = count(
            &mut st.focus_traces.iter().filter_map(|t| t.origin_asn.map(|a| (format!("AS{a}"), t.origin_org.clone()))),
            15,
        );
        let destination_peers = count(
            &mut st.focus_traces.iter().filter_map(|t| t.seen_by_country.clone().map(|c| (c, None))),
            15,
        );

        TraceSnapshot {
            now: Utc::now().to_rfc3339(),
            focus_iso: st.focus_iso.clone(),
            streaming: st.streaming,
            capturing: st.focus_iso.is_some() && st.streaming,
            traces: st.focus_traces.iter().filter(|t| t.seq > after).rev().take(200).cloned().collect(),
            total_captured: st.focus_total,
            top_transit_asns,
            origin_networks,
            destination_peers,
            note: "Each trace is a real BGP route the country's network announced, and the AS_PATH it travels: origin network → transit networks → the RIPE collector peer that observed it. This is how the country's IP ranges are reachable across the global Internet, from public routing data (not packet capture or your PC). Rare countries may take a minute to appear.".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_kinds_follow_decoded_packet_and_feed_categories() {
        assert_eq!(packet_kind("SYN-ACK backscatter (spoofed-source flood)", "Web exploit / vulnerability scanner"), "ddos");
        assert_eq!(packet_kind("UDP probe", "DDoS amplification reflector probe"), "ddos");
        assert_eq!(packet_kind("SYN scan / connection attempt", "Telnet brute force — Mirai-style IoT botnet"), "malware");
        assert_eq!(packet_kind("SYN scan / connection attempt", "SSH brute force"), "bruteforce");
        assert_eq!(packet_kind("SYN scan / connection attempt", "Port scan / reconnaissance"), "scan");
        assert_eq!(attack_kind(&["compromised_host".into()]), "malware");
        assert_eq!(attack_kind(&["brute_force_attacker".into()]), "bruteforce");
        assert_eq!(attack_kind(&[]), "bruteforce");
    }

    #[test]
    fn attack_types_follow_service_lists_feeds_and_packets() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(attack_types_of(&[], &s(&["ssh", "apache"]), &[]), s(&["bruteforce", "web"]));
        assert_eq!(attack_types_of(&s(&["botnet_c2"]), &s(&["mail"]), &["ddos"]), s(&["ddos", "malware", "mail"]));
        assert_eq!(attack_types_of(&s(&["malicious_scanner"]), &s(&["bots"]), &[]), s(&["bot", "scan"]));
        assert!(attack_types_of(&s(&["aggregated_blocklist"]), &[], &[]).is_empty());
        // A live blocklist.de report with no other evidence is a brute-force report.
        assert_eq!(live_report_types(&[], &[], &[]), s(&["bruteforce"]));
        assert_eq!(live_report_types(&[], &[], &["ddos"]), s(&["ddos"]));
    }

    #[tokio::test]
    async fn ingests_ris_update_and_counts_prefixes() {
        let db = Database::connect_sqlite_in_memory().await.unwrap();
        let dir = std::env::temp_dir().join(format!("ct-gl-{}", std::process::id()));
        let gl = GlobalLive::new(GeoIpEngine::new(&dir), CidrThreatIndex::new(), db);
        let msg: Value = serde_json::from_str(r#"{"type":"ris_message","data":{"timestamp":1797240419.22,"peer":"62.115.129.90","peer_asn":"1299","host":"rrc25.ripe.net","type":"UPDATE","path":[1299,6939,328333,328167],"announcements":[{"next_hop":"2001:2034::1","prefixes":["2c0f:e840::/32","2c0f:e841::/32"]}],"withdrawals":["10.0.0.0/8"]}}"#).unwrap();
        gl.ingest_ris(&msg).await;
        let snap = gl.snapshot(0, 0, 0).await;
        assert_eq!(snap.bgp_events.len(), 1);
        let e = &snap.bgp_events[0];
        assert_eq!(e.kind, "announce");
        assert_eq!(e.prefix_count, 2);
        assert_eq!(e.origin_asn, Some(328167));
        assert_eq!(e.peer_asn, Some(1299));
        let st = gl.state.read().await;
        assert_eq!(st.current.announced_prefixes, 2);
        assert_eq!(st.current.withdrawn_prefixes, 1);
        // Non-UPDATE messages are ignored.
        drop(st);
        let other: Value = serde_json::from_str(r#"{"type":"ris_message","data":{"type":"KEEPALIVE"}}"#).unwrap();
        gl.ingest_ris(&other).await;
        assert_eq!(gl.snapshot(0, 0, 0).await.bgp_events.len(), 1);
    }
}
