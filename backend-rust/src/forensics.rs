//! Network Forensics support: this host's identity (interfaces, addresses, gateway), an
//! on-demand public-IP lookup, and offline PCAP / PCAPNG import & analysis.
//!
//! Everything here is either read from this machine, parsed out of a file the analyst
//! uploaded, or labelled with the third-party dataset it came from. Imported captures are
//! kept apart from live monitoring data (in memory only) so the two are never mixed up.

use crate::db::Database;
use crate::feeds::CidrThreatIndex;
use crate::geoip::{classify_ip_scope, GeoIpEngine};
use crate::models::PacketSample;
use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, TimeZone, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------------------------
// Host identity
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct HostAddress {
    pub ip: String,
    pub prefix_len: Option<u8>,
    pub family: String,
    pub scope: String,
    pub scope_description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostInterface {
    pub name: String,
    pub mac: Option<String>,
    pub operstate: Option<String>,
    pub mtu: Option<u32>,
    pub addresses: Vec<HostAddress>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostIdentity {
    pub hostname: String,
    pub interfaces: Vec<HostInterface>,
    pub default_gateways: Vec<String>,
    pub dns_resolvers: Vec<String>,
    pub public_ip: Option<PublicIpInfo>,
    pub generated_at: String,
    pub data_source: String,
}

fn read_trim(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Collects interface addresses with `getifaddrs(3)` plus MAC / state / MTU from sysfs.
pub fn host_identity() -> HostIdentity {
    let mut by_name: BTreeMap<String, HostInterface> = BTreeMap::new();

    // SAFETY: getifaddrs allocates a linked list that we walk read-only and free once.
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) == 0 {
            let mut cur = head;
            while !cur.is_null() {
                let ifa = &*cur;
                cur = ifa.ifa_next;
                if ifa.ifa_name.is_null() {
                    continue;
                }
                let name = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy().to_string();
                let entry = by_name.entry(name.clone()).or_insert_with(|| HostInterface {
                    name: name.clone(),
                    mac: None,
                    operstate: None,
                    mtu: None,
                    addresses: Vec::new(),
                });
                if ifa.ifa_addr.is_null() {
                    continue;
                }
                let family = (*ifa.ifa_addr).sa_family as i32;
                let ip: Option<IpAddr> = match family {
                    libc::AF_INET => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        Some(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr))))
                    }
                    libc::AF_INET6 => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        Some(IpAddr::V6(std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr)))
                    }
                    _ => None,
                };
                let Some(ip) = ip else { continue };
                let prefix_len = if ifa.ifa_netmask.is_null() {
                    None
                } else {
                    match family {
                        libc::AF_INET => {
                            let m = &*(ifa.ifa_netmask as *const libc::sockaddr_in);
                            Some(u32::from_be(m.sin_addr.s_addr).count_ones() as u8)
                        }
                        _ => {
                            let m = &*(ifa.ifa_netmask as *const libc::sockaddr_in6);
                            Some(m.sin6_addr.s6_addr.iter().map(|b| b.count_ones()).sum::<u32>() as u8)
                        }
                    }
                };
                let (scope, desc, _) = classify_ip_scope(ip);
                entry.addresses.push(HostAddress {
                    ip: ip.to_string(),
                    prefix_len,
                    family: if ip.is_ipv4() { "IPv4".into() } else { "IPv6".into() },
                    scope,
                    scope_description: desc,
                });
            }
            libc::freeifaddrs(head);
        }
    }

    for iface in by_name.values_mut() {
        let base = format!("/sys/class/net/{}", iface.name);
        iface.mac = read_trim(&format!("{base}/address")).filter(|m| m != "00:00:00:00:00:00");
        iface.operstate = read_trim(&format!("{base}/operstate"));
        iface.mtu = read_trim(&format!("{base}/mtu")).and_then(|m| m.parse().ok());
    }

    HostIdentity {
        hostname: crate::process_map::local_hostname(),
        interfaces: by_name.into_values().collect(),
        default_gateways: default_gateways(),
        dns_resolvers: dns_resolvers(),
        public_ip: cached_public_ip(),
        generated_at: Utc::now().to_rfc3339(),
        data_source: "This host: getifaddrs(3), /sys/class/net, /proc/net/route, /etc/resolv.conf".into(),
    }
}

/// IPv4 default routes from `/proc/net/route` (gateway is little-endian hex).
fn default_gateways() -> Vec<String> {
    let Ok(text) = std::fs::read_to_string("/proc/net/route") else { return Vec::new() };
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 || cols[1] != "00000000" {
            continue;
        }
        if let Ok(gw) = u32::from_str_radix(cols[2], 16) {
            if gw != 0 {
                let ip = std::net::Ipv4Addr::from(gw.swap_bytes());
                out.push(format!("{ip} via {}", cols[0]));
            }
        }
    }
    out
}

fn dns_resolvers() -> Vec<String> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|t| {
            t.lines()
                .filter_map(|l| l.trim().strip_prefix("nameserver"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// Public IP (on demand, third-party echo service)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct PublicIpInfo {
    pub ip: String,
    pub source: String,
    pub fetched_at: String,
    pub country_iso: Option<String>,
    pub country_name: Option<String>,
    pub city: Option<String>,
    pub asn_str: Option<String>,
    pub organization: Option<String>,
    pub network_range: Option<String>,
    pub geo_dataset: Option<String>,
    pub geo_note: String,
}

const PUBLIC_IP_URL: &str = "https://stat.ripe.net/data/whats-my-ip/data.json?sourceapp=cybertrace-intelligence";
const PUBLIC_IP_TTL: Duration = Duration::from_secs(600);

fn public_ip_cell() -> &'static Mutex<Option<(Instant, PublicIpInfo)>> {
    static CELL: OnceLock<Mutex<Option<(Instant, PublicIpInfo)>>> = OnceLock::new();
    CELL.get_or_init(|| Mutex::new(None))
}

pub fn cached_public_ip() -> Option<PublicIpInfo> {
    public_ip_cell().lock().ok()?.as_ref().map(|(_, info)| info.clone())
}

/// Asks RIPEstat which address our request came from. Only runs when the analyst asks, and is
/// cached for 10 minutes so repeated clicks do not hit the service.
pub async fn lookup_public_ip(geoip: &GeoIpEngine) -> Result<PublicIpInfo> {
    if let Some((at, info)) = public_ip_cell().lock().ok().and_then(|g| g.clone()) {
        if at.elapsed() < PUBLIC_IP_TTL {
            return Ok(info);
        }
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("cybertrace-intelligence/2.0")
        .build()?;
    let resp = client.get(PUBLIC_IP_URL).send().await?;
    let status = resp.status();
    if status.as_u16() == 429 {
        bail!("RIPEstat rate-limited the lookup (HTTP 429); try again later");
    }
    if !status.is_success() {
        bail!("RIPEstat whats-my-ip returned HTTP {status}");
    }
    let body: serde_json::Value = resp.json().await?;
    let ip_str = body
        .pointer("/data/ip")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("RIPEstat response had no data.ip field"))?;
    let ip: IpAddr = ip_str.parse().map_err(|_| anyhow!("RIPEstat returned a non-IP value"))?;
    let geo = geoip.lookup(ip).await;
    let info = PublicIpInfo {
        ip: ip.to_string(),
        source: "RIPEstat whats-my-ip (stat.ripe.net) — the address your outbound request appeared from".into(),
        fetched_at: Utc::now().to_rfc3339(),
        country_iso: geo.country_iso,
        country_name: geo.country_name,
        city: geo.city,
        asn_str: geo.asn_str,
        organization: geo.organization.or(geo.isp),
        network_range: geo.network_range,
        geo_dataset: geo.country_dataset_version.or(geo.asn_dataset_version),
        geo_note: "Country/ASN are estimated from the DB-IP Lite dataset, not measured.".into(),
    };
    if let Ok(mut g) = public_ip_cell().lock() {
        *g = Some((Instant::now(), info.clone()));
    }
    Ok(info)
}

// ---------------------------------------------------------------------------------------------
// PCAP / PCAPNG import
// ---------------------------------------------------------------------------------------------

pub const MAX_PCAP_BYTES: usize = 64 * 1024 * 1024;
const MAX_PACKET_SAMPLES: usize = 2_000;
const MAX_FLOWS: usize = 5_000;
const MAX_ENDPOINTS: usize = 2_000;
const MAX_INTEL_LOOKUPS: usize = 500;
const MAX_STORED_IMPORTS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq)]
enum LinkType {
    Ethernet,
    RawIp,
    LinuxSll,
    LinuxSll2,
    Null,
    Unsupported(u32),
}

impl LinkType {
    fn from_code(code: u32) -> Self {
        match code {
            1 => Self::Ethernet,
            12 | 14 | 101 | 228 | 229 => Self::RawIp,
            113 => Self::LinuxSll,
            276 => Self::LinuxSll2,
            0 | 108 => Self::Null,
            other => Self::Unsupported(other),
        }
    }
    fn label(&self) -> String {
        match self {
            Self::Ethernet => "Ethernet (1)".into(),
            Self::RawIp => "Raw IP".into(),
            Self::LinuxSll => "Linux cooked SLL (113)".into(),
            Self::LinuxSll2 => "Linux cooked SLL2 (276)".into(),
            Self::Null => "BSD loopback / NULL".into(),
            Self::Unsupported(c) => format!("unsupported link type {c}"),
        }
    }
}

struct RawRecord<'a> {
    ts_nanos: i64,
    orig_len: u32,
    link: LinkType,
    data: &'a [u8],
}

struct CaptureFile<'a> {
    format: &'static str,
    records: Vec<RawRecord<'a>>,
    link_types: Vec<String>,
}

fn rd_u16(b: &[u8], le: bool) -> u16 {
    let a = [b[0], b[1]];
    if le { u16::from_le_bytes(a) } else { u16::from_be_bytes(a) }
}
fn rd_u32(b: &[u8], le: bool) -> u32 {
    let a = [b[0], b[1], b[2], b[3]];
    if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) }
}

fn parse_capture(buf: &[u8]) -> Result<CaptureFile<'_>> {
    if buf.len() < 24 {
        bail!("File is too small to be a PCAP or PCAPNG capture");
    }
    let magic = [buf[0], buf[1], buf[2], buf[3]];
    match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => parse_pcap(buf, true, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => parse_pcap(buf, false, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => parse_pcap(buf, true, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => parse_pcap(buf, false, true),
        [0x0a, 0x0d, 0x0d, 0x0a] => parse_pcapng(buf),
        _ => bail!("Not a PCAP/PCAPNG file (unrecognised magic number)"),
    }
}

fn parse_pcap(buf: &[u8], le: bool, nanos: bool) -> Result<CaptureFile<'_>> {
    let link = LinkType::from_code(rd_u32(&buf[20..24], le) & 0x0fff_ffff);
    let mut off = 24;
    let mut records = Vec::new();
    while off + 16 <= buf.len() {
        let sec = rd_u32(&buf[off..], le) as i64;
        let frac = rd_u32(&buf[off + 4..], le) as i64;
        let incl = rd_u32(&buf[off + 8..], le) as usize;
        let orig = rd_u32(&buf[off + 12..], le);
        off += 16;
        if incl > 262_144 || off + incl > buf.len() {
            break; // truncated or corrupt tail
        }
        let ts_nanos = sec * 1_000_000_000 + if nanos { frac } else { frac * 1_000 };
        records.push(RawRecord { ts_nanos, orig_len: orig, link, data: &buf[off..off + incl] });
        off += incl;
    }
    Ok(CaptureFile { format: if nanos { "pcap (ns)" } else { "pcap" }, records, link_types: vec![link.label()] })
}

fn parse_pcapng(buf: &[u8]) -> Result<CaptureFile<'_>> {
    let mut off = 0usize;
    let mut le = true;
    // (link type, timestamp resolution in units/second) per interface in the current section
    let mut ifaces: Vec<(LinkType, i64)> = Vec::new();
    let mut records = Vec::new();
    let mut link_labels: HashSet<String> = HashSet::new();

    while off + 12 <= buf.len() {
        let btype_raw = &buf[off..off + 4];
        if btype_raw == [0x0a, 0x0d, 0x0d, 0x0a] {
            // Section header: byte-order magic decides endianness for the section.
            if off + 12 > buf.len() {
                break;
            }
            le = buf[off + 8..off + 12] == [0x4d, 0x3c, 0x2b, 0x1a];
            ifaces.clear();
        }
        let btype = rd_u32(btype_raw, le);
        let blen = rd_u32(&buf[off + 4..], le) as usize;
        if blen < 12 || off + blen > buf.len() {
            break;
        }
        let body = &buf[off + 8..off + blen - 4];
        match btype {
            0x0000_0001 if body.len() >= 8 => {
                // Interface Description Block: link type + options (if_tsresol = code 9)
                let link = LinkType::from_code(rd_u16(body, le) as u32);
                let mut resol: i64 = 1_000_000;
                let mut o = 8;
                while o + 4 <= body.len() {
                    let code = rd_u16(&body[o..], le);
                    let len = rd_u16(&body[o + 2..], le) as usize;
                    if code == 0 || o + 4 + len > body.len() {
                        break;
                    }
                    if code == 9 && len >= 1 {
                        let v = body[o + 4];
                        resol = if v & 0x80 == 0 {
                            10i64.checked_pow(v as u32).unwrap_or(1_000_000)
                        } else {
                            2i64.checked_pow((v & 0x7f) as u32).unwrap_or(1_000_000)
                        };
                    }
                    o += 4 + ((len + 3) & !3);
                }
                link_labels.insert(link.label());
                ifaces.push((link, resol));
            }
            0x0000_0006 if body.len() >= 20 => {
                // Enhanced Packet Block
                let if_id = rd_u32(body, le) as usize;
                let ts = ((rd_u32(&body[4..], le) as u64) << 32) | rd_u32(&body[8..], le) as u64;
                let cap = rd_u32(&body[12..], le) as usize;
                let orig = rd_u32(&body[16..], le);
                if let Some(&(link, resol)) = ifaces.get(if_id) {
                    if 20 + cap <= body.len() {
                        let ts = ts as i128;
                        let ts_nanos = (ts * 1_000_000_000 / resol.max(1) as i128) as i64;
                        records.push(RawRecord { ts_nanos, orig_len: orig, link, data: &body[20..20 + cap] });
                    }
                }
            }
            0x0000_0003 if body.len() >= 4 => {
                // Simple Packet Block: interface 0, no timestamp
                let orig = rd_u32(body, le);
                if let Some(&(link, _)) = ifaces.first() {
                    let cap = (orig as usize).min(body.len() - 4);
                    records.push(RawRecord { ts_nanos: 0, orig_len: orig, link, data: &body[4..4 + cap] });
                }
            }
            _ => {}
        }
        off += blen;
    }
    let mut link_types: Vec<String> = link_labels.into_iter().collect();
    link_types.sort();
    Ok(CaptureFile { format: "pcapng", records, link_types })
}

/// Turns a captured frame into an Ethernet frame or bare IP packet `parse_wire_frame` accepts.
fn normalise_frame(link: LinkType, data: &[u8]) -> Option<&[u8]> {
    match link {
        LinkType::Ethernet | LinkType::RawIp => Some(data),
        LinkType::LinuxSll => data.get(16..),
        LinkType::LinuxSll2 => data.get(20..),
        LinkType::Null => data.get(4..),
        LinkType::Unsupported(_) => None,
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ProtoCount {
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FeedMatch {
    pub source_id: String,
    pub source_name: String,
    pub indicator: String,
    pub category: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcapEndpoint {
    pub ip: String,
    pub scope: String,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub peers: usize,
    pub ports: Vec<u16>,
    pub country_iso: Option<String>,
    pub country_name: Option<String>,
    pub city: Option<String>,
    pub asn_str: Option<String>,
    pub organization: Option<String>,
    pub network_range: Option<String>,
    pub geo_dataset: Option<String>,
    pub feed_matches: Vec<FeedMatch>,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcapFlow {
    pub protocol: String,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub direction: String,
    pub packets: u64,
    pub bytes: u64,
    pub first_seen: String,
    pub last_seen: String,
    pub tcp_flags: Vec<String>,
    pub dns_queries: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcapCountry {
    pub iso: String,
    pub name: String,
    pub endpoints: usize,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcapBucket {
    pub t: String,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcapDns {
    pub qname: String,
    pub qtype: Option<String>,
    pub queries: u64,
    pub responses: u64,
    pub rcodes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcapSummary {
    pub id: String,
    pub file_name: String,
    pub file_size: u64,
    pub file_sha256: String,
    pub format: String,
    pub imported_at: String,
    pub imported_by: String,
    pub total_packets: u64,
    pub parsed_packets: u64,
    pub first_packet_at: Option<String>,
    pub last_packet_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcapAnalysis {
    #[serde(flatten)]
    pub summary: PcapSummary,
    pub link_types: Vec<String>,
    pub skipped_packets: u64,
    pub total_bytes: u64,
    pub duration_seconds: f64,
    pub protocols: BTreeMap<String, ProtoCount>,
    pub endpoints: Vec<PcapEndpoint>,
    pub flows: Vec<PcapFlow>,
    pub countries: Vec<PcapCountry>,
    pub timeline: Vec<PcapBucket>,
    pub timeline_bucket_seconds: i64,
    pub dns: Vec<PcapDns>,
    pub packets: Vec<PacketSample>,
    pub truncated: BTreeMap<String, bool>,
    pub notes: Vec<String>,
    pub data_source: String,
}

fn imports() -> &'static Mutex<VecDeque<PcapAnalysis>> {
    static STORE: OnceLock<Mutex<VecDeque<PcapAnalysis>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(VecDeque::new()))
}

pub fn list_imports() -> Vec<PcapSummary> {
    imports().lock().map(|s| s.iter().map(|a| a.summary.clone()).collect()).unwrap_or_default()
}

pub fn get_import(id: &str) -> Option<PcapAnalysis> {
    imports().lock().ok()?.iter().find(|a| a.summary.id == id).cloned()
}

fn ts_string(nanos: i64) -> String {
    Utc.timestamp_nanos(nanos).to_rfc3339()
}

#[derive(Default)]
struct EndpointAcc {
    pkts_tx: u64,
    pkts_rx: u64,
    bytes_tx: u64,
    bytes_rx: u64,
    peers: HashSet<IpAddr>,
    ports: HashSet<u16>,
    first: i64,
    last: i64,
}

struct FlowAcc {
    protocol: String,
    src: IpAddr,
    sport: u16,
    dst: IpAddr,
    dport: u16,
    direction: String,
    packets: u64,
    bytes: u64,
    first: i64,
    last: i64,
    flags: HashSet<String>,
    dns: HashSet<String>,
}

/// Parses an uploaded capture, enriches its endpoints with GeoIP and feed matches, and stores
/// the result in memory (newest first, last 8 kept).
pub async fn analyse_pcap(
    bytes: &[u8],
    file_name: &str,
    imported_by: &str,
    db: &Database,
    geoip: &GeoIpEngine,
    cidr: &CidrThreatIndex,
) -> Result<PcapAnalysis> {
    if bytes.len() > MAX_PCAP_BYTES {
        bail!("Capture is larger than the {} MiB import limit", MAX_PCAP_BYTES / (1024 * 1024));
    }
    let file_sha256 = hex::encode(Sha256::digest(bytes));
    let cap = parse_capture(bytes)?;

    let mut protocols: BTreeMap<String, ProtoCount> = BTreeMap::new();
    let mut endpoints: HashMap<IpAddr, EndpointAcc> = HashMap::new();
    let mut flows: HashMap<(String, IpAddr, u16, IpAddr, u16), FlowAcc> = HashMap::new();
    let mut dns: HashMap<String, PcapDns> = HashMap::new();
    let mut samples: Vec<PacketSample> = Vec::new();
    let mut parsed = 0u64;
    let mut skipped = 0u64;
    let mut total_bytes = 0u64;
    let mut first_ts = i64::MAX;
    let mut last_ts = i64::MIN;
    let mut times: Vec<(i64, u64)> = Vec::new();
    let mut flows_truncated = false;
    let mut unsupported = HashSet::new();

    for rec in &cap.records {
        let Some(frame) = normalise_frame(rec.link, rec.data) else {
            if let LinkType::Unsupported(c) = rec.link {
                unsupported.insert(c);
            }
            skipped += 1;
            continue;
        };
        let Some(ev) = crate::monitor::parse_wire_frame(frame, file_name, samples.len() < MAX_PACKET_SAMPLES) else {
            skipped += 1;
            continue;
        };
        parsed += 1;
        let wire_len = rec.orig_len.max(rec.data.len() as u32) as u64;
        total_bytes += wire_len;
        let ts = rec.ts_nanos;
        if ts > 0 {
            first_ts = first_ts.min(ts);
            last_ts = last_ts.max(ts);
            times.push((ts, wire_len));
        }

        let p = protocols.entry(ev.protocol.clone()).or_default();
        p.packets += 1;
        p.bytes += wire_len;

        for (ip, tx) in [(ev.src_ip, true), (ev.dst_ip, false)] {
            let e = endpoints.entry(ip).or_insert_with(|| EndpointAcc { first: ts, last: ts, ..Default::default() });
            if tx {
                e.pkts_tx += 1;
                e.bytes_tx += wire_len;
                e.peers.insert(ev.dst_ip);
                if ev.src_port != 0 && e.ports.len() < 64 {
                    e.ports.insert(ev.src_port);
                }
            } else {
                e.pkts_rx += 1;
                e.bytes_rx += wire_len;
                e.peers.insert(ev.src_ip);
                if ev.dst_port != 0 && e.ports.len() < 64 {
                    e.ports.insert(ev.dst_port);
                }
            }
            e.first = e.first.min(ts);
            e.last = e.last.max(ts);
        }

        // Bidirectional flow key: the lower (ip, port) pair first, so replies join their request.
        let (a, b) = ((ev.src_ip, ev.src_port), (ev.dst_ip, ev.dst_port));
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let key = (ev.protocol.clone(), lo.0, lo.1, hi.0, hi.1);
        if !flows.contains_key(&key) && flows.len() >= MAX_FLOWS {
            flows_truncated = true;
        } else {
            let f = flows.entry(key).or_insert_with(|| FlowAcc {
                protocol: ev.protocol.clone(),
                src: ev.src_ip,
                sport: ev.src_port,
                dst: ev.dst_ip,
                dport: ev.dst_port,
                direction: ev.direction.clone(),
                packets: 0,
                bytes: 0,
                first: ts,
                last: ts,
                flags: HashSet::new(),
                dns: HashSet::new(),
            });
            f.packets += 1;
            f.bytes += wire_len;
            f.first = f.first.min(ts);
            f.last = f.last.max(ts);
            if let Some(fl) = &ev.tcp_flags {
                for x in fl.split('|').filter(|x| !x.is_empty()) {
                    f.flags.insert(x.to_string());
                }
            }
            if let Some(q) = &ev.dns_qname {
                if f.dns.len() < 16 {
                    f.dns.insert(q.clone());
                }
            }
        }

        if let Some(q) = &ev.dns_qname {
            let d = dns.entry(q.clone()).or_insert_with(|| PcapDns {
                qname: q.clone(),
                qtype: ev.dns_qtype.clone(),
                queries: 0,
                responses: 0,
                rcodes: Vec::new(),
            });
            if ev.dns_is_response == Some(true) {
                d.responses += 1;
                if let Some(rc) = &ev.dns_rcode {
                    if !d.rcodes.contains(rc) {
                        d.rcodes.push(rc.clone());
                    }
                }
            } else {
                d.queries += 1;
            }
        }

        if let Some(mut s) = ev.sample {
            s.captured_at = if ts > 0 { ts_string(ts) } else { "unknown (no timestamp in block)".into() };
            s.capture_mode = "pcap_import".into();
            s.frame_len = wire_len as u32;
            samples.push(s);
        }
    }

    if cap.records.is_empty() {
        bail!("The capture contains no packet records");
    }

    // Enrich the busiest endpoints with GeoIP + feed matches.
    let mut ep_list: Vec<(IpAddr, EndpointAcc)> = endpoints.into_iter().collect();
    ep_list.sort_by(|a, b| (b.1.bytes_tx + b.1.bytes_rx).cmp(&(a.1.bytes_tx + a.1.bytes_rx)));
    let endpoints_truncated = ep_list.len() > MAX_ENDPOINTS;
    ep_list.truncate(MAX_ENDPOINTS);

    let mut out_endpoints = Vec::with_capacity(ep_list.len());
    let mut countries: BTreeMap<String, PcapCountry> = BTreeMap::new();
    let mut intel_lookups = 0usize;
    for (ip, acc) in ep_list {
        let (scope, _, global) = classify_ip_scope(ip);
        let mut ep = PcapEndpoint {
            ip: ip.to_string(),
            scope,
            packets_sent: acc.pkts_tx,
            packets_received: acc.pkts_rx,
            bytes_sent: acc.bytes_tx,
            bytes_received: acc.bytes_rx,
            peers: acc.peers.len(),
            ports: {
                let mut v: Vec<u16> = acc.ports.into_iter().collect();
                v.sort_unstable();
                v
            },
            country_iso: None,
            country_name: None,
            city: None,
            asn_str: None,
            organization: None,
            network_range: None,
            geo_dataset: None,
            feed_matches: Vec::new(),
            first_seen: if acc.first > 0 { ts_string(acc.first) } else { String::new() },
            last_seen: if acc.last > 0 { ts_string(acc.last) } else { String::new() },
        };
        if global && intel_lookups < MAX_INTEL_LOOKUPS {
            intel_lookups += 1;
            let geo = geoip.lookup(ip).await;
            ep.country_iso = geo.country_iso.clone();
            ep.country_name = geo.country_name.clone();
            ep.city = geo.city.clone();
            ep.asn_str = geo.asn_str.clone();
            ep.organization = geo.organization.clone().or(geo.isp.clone());
            ep.network_range = geo.network_range.clone();
            ep.geo_dataset = geo.country_dataset_version.clone().or(geo.asn_dataset_version.clone());
            let mut matches = db.find_exact_threat_indicators(&ep.ip).await.unwrap_or_default();
            matches.extend(cidr.match_ip(ip).await);
            ep.feed_matches = matches
                .into_iter()
                .take(10)
                .map(|m| FeedMatch {
                    source_id: m.source_id,
                    source_name: m.source_name,
                    indicator: m.indicator,
                    category: m.threat_category,
                    last_seen: m.last_seen,
                })
                .collect();
            if let Some(iso) = &ep.country_iso {
                let c = countries.entry(iso.clone()).or_insert_with(|| PcapCountry {
                    iso: iso.clone(),
                    name: ep.country_name.clone().unwrap_or_else(|| iso.clone()),
                    endpoints: 0,
                    packets: 0,
                    bytes: 0,
                });
                c.endpoints += 1;
                c.packets += ep.packets_sent + ep.packets_received;
                c.bytes += ep.bytes_sent + ep.bytes_received;
            }
        }
        out_endpoints.push(ep);
    }

    let mut out_flows: Vec<PcapFlow> = flows
        .into_values()
        .map(|f| {
            let mut flags: Vec<String> = f.flags.into_iter().collect();
            flags.sort();
            let mut dq: Vec<String> = f.dns.into_iter().collect();
            dq.sort();
            PcapFlow {
                protocol: f.protocol,
                src_ip: f.src.to_string(),
                src_port: f.sport,
                dst_ip: f.dst.to_string(),
                dst_port: f.dport,
                direction: f.direction,
                packets: f.packets,
                bytes: f.bytes,
                first_seen: if f.first > 0 { ts_string(f.first) } else { String::new() },
                last_seen: if f.last > 0 { ts_string(f.last) } else { String::new() },
                tcp_flags: flags,
                dns_queries: dq,
            }
        })
        .collect();
    out_flows.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    // Timeline with at most ~300 buckets.
    let (timeline, bucket_secs) = if first_ts <= last_ts && first_ts != i64::MAX {
        let span_s = ((last_ts - first_ts) / 1_000_000_000).max(1);
        let bucket = [1i64, 5, 10, 30, 60, 300, 900, 3600, 21600, 86400]
            .into_iter()
            .find(|b| span_s / b <= 300)
            .unwrap_or(86400);
        let mut map: BTreeMap<i64, (u64, u64)> = BTreeMap::new();
        for (t, len) in &times {
            let k = (t / 1_000_000_000) / bucket * bucket;
            let e = map.entry(k).or_default();
            e.0 += 1;
            e.1 += len;
        }
        (
            map.into_iter()
                .map(|(k, (p, b))| PcapBucket { t: ts_string(k * 1_000_000_000), packets: p, bytes: b })
                .collect(),
            bucket,
        )
    } else {
        (Vec::new(), 0)
    };

    let mut dns_list: Vec<PcapDns> = dns.into_values().collect();
    dns_list.sort_by(|a, b| (b.queries + b.responses).cmp(&(a.queries + a.responses)));
    dns_list.truncate(500);

    let mut countries: Vec<PcapCountry> = countries.into_values().collect();
    countries.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    let mut notes = vec![
        "Traffic, packets and flows below were parsed from the uploaded file only; they are not live observations of this host.".to_string(),
        "Country / ASN / organisation are estimates from the DB-IP Lite dataset. Feed matches come from third-party threat feeds and are not proof of malice.".to_string(),
        "Packet payloads are not stored; only header metadata (and DNS query names) is extracted.".to_string(),
    ];
    if !unsupported.is_empty() {
        let mut v: Vec<u32> = unsupported.into_iter().collect();
        v.sort_unstable();
        notes.push(format!("Frames with unsupported link types {v:?} were skipped."));
    }
    if intel_lookups >= MAX_INTEL_LOOKUPS {
        notes.push(format!("Only the {MAX_INTEL_LOOKUPS} busiest public endpoints were enriched with GeoIP / feed data."));
    }
    let duration_seconds = if first_ts <= last_ts && first_ts != i64::MAX {
        (last_ts - first_ts) as f64 / 1e9
    } else {
        0.0
    };

    let mut truncated = BTreeMap::new();
    truncated.insert("packets".to_string(), parsed as usize > MAX_PACKET_SAMPLES);
    truncated.insert("flows".to_string(), flows_truncated);
    truncated.insert("endpoints".to_string(), endpoints_truncated);

    let analysis = PcapAnalysis {
        summary: PcapSummary {
            id: uuid::Uuid::new_v4().to_string(),
            file_name: file_name.to_string(),
            file_size: bytes.len() as u64,
            file_sha256,
            format: cap.format.to_string(),
            imported_at: Utc::now().to_rfc3339(),
            imported_by: imported_by.to_string(),
            total_packets: cap.records.len() as u64,
            parsed_packets: parsed,
            first_packet_at: (first_ts != i64::MAX).then(|| ts_string(first_ts)),
            last_packet_at: (last_ts != i64::MIN).then(|| ts_string(last_ts)),
        },
        link_types: cap.link_types,
        skipped_packets: skipped,
        total_bytes,
        duration_seconds,
        protocols,
        endpoints: out_endpoints,
        flows: out_flows,
        countries,
        timeline,
        timeline_bucket_seconds: bucket_secs,
        dns: dns_list,
        packets: samples,
        truncated,
        notes,
        data_source: format!("PCAP import: {file_name}"),
    };

    if let Ok(mut store) = imports().lock() {
        store.push_front(analysis.clone());
        store.truncate(MAX_STORED_IMPORTS);
    }
    Ok(analysis)
}


// ---------------------------------------------------------------------------------------------
// This PC: aggregate of observed flows
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Default)]
pub struct FlowTotals {
    pub flows: u64,
    pub packets: u64,
    pub bytes_inbound_flows: u64,
    pub bytes_outbound_flows: u64,
    pub bytes_internal_flows: u64,
    pub suspicious_flows: u64,
    pub unique_remote_ips: usize,
    pub unique_local_ips: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortUsage {
    pub port: u16,
    pub protocol: String,
    pub service: Option<String>,
    pub flows: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryUsage {
    pub iso: String,
    pub name: String,
    pub remote_ips: usize,
    pub flows: u64,
    pub bytes_inbound_flows: u64,
    pub bytes_outbound_flows: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteHost {
    pub ip: String,
    pub scope: String,
    pub country_iso: Option<String>,
    pub country_name: Option<String>,
    pub city: Option<String>,
    pub asn_str: Option<String>,
    pub isp: Option<String>,
    pub organization: Option<String>,
    pub reputation_status: Option<String>,
    pub risk_score: i32,
    pub threat_match_count: i64,
    pub flows: u64,
    pub inbound_flows: u64,
    pub outbound_flows: u64,
    pub packets: u64,
    pub bytes: u64,
    pub protocols: Vec<String>,
    pub remote_ports: Vec<u16>,
    pub programs: Vec<String>,
    pub suspicious_flows: u64,
    pub first_seen: String,
    pub last_seen: String,
    pub data_sources: Vec<String>,
    pub intel_last_updated: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrafficBucket {
    pub t: String,
    pub flows: u64,
    pub bytes_inbound_flows: u64,
    pub bytes_outbound_flows: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostTrafficSummary {
    pub range: String,
    pub since: Option<String>,
    pub until: Option<String>,
    pub generated_at: String,
    pub records_considered: usize,
    pub truncated: bool,
    pub totals: FlowTotals,
    pub protocols: BTreeMap<String, ProtoCount>,
    pub ports: Vec<PortUsage>,
    pub countries: Vec<CountryUsage>,
    pub remote_hosts: Vec<RemoteHost>,
    pub local_ips: Vec<(String, u64)>,
    pub timeline: Vec<TrafficBucket>,
    pub timeline_bucket_seconds: i64,
    pub capture_modes: Vec<String>,
    pub data_source: String,
    pub notes: Vec<String>,
}

pub fn summarise_host_traffic(
    conns: &[crate::models::ConnectionRecord],
    ip_records: &HashMap<String, crate::models::IpRecord>,
    range: &str,
    since: Option<String>,
    until: Option<String>,
    limit: usize,
) -> HostTrafficSummary {
    let mut totals = FlowTotals::default();
    let mut protocols: BTreeMap<String, ProtoCount> = BTreeMap::new();
    let mut ports: HashMap<(u16, String), (u64, u64)> = HashMap::new();
    let mut countries: HashMap<String, (HashSet<String>, u64, u64, u64)> = HashMap::new();
    let mut hosts: HashMap<String, RemoteHost> = HashMap::new();
    let mut host_sets: HashMap<String, (HashSet<String>, HashSet<u16>, HashSet<String>)> = HashMap::new();
    let mut locals: HashMap<String, u64> = HashMap::new();
    let mut modes: HashSet<String> = HashSet::new();
    let mut stamps: Vec<(i64, u64, &str)> = Vec::new();

    for c in conns {
        totals.flows += 1;
        totals.packets += c.packet_count.max(0) as u64;
        let bytes = c.byte_count.max(0) as u64;
        match c.direction.as_str() {
            "inbound" => totals.bytes_inbound_flows += bytes,
            "outbound" => totals.bytes_outbound_flows += bytes,
            _ => totals.bytes_internal_flows += bytes,
        }
        if c.is_suspicious {
            totals.suspicious_flows += 1;
        }
        modes.insert(c.capture_mode.clone());
        let p = protocols.entry(c.protocol.clone()).or_default();
        p.packets += c.packet_count.max(0) as u64;
        p.bytes += bytes;

        // Work out which side is this machine and which is the remote peer.
        let src_global = c.src_ip.parse::<IpAddr>().map(|ip| classify_ip_scope(ip).2).unwrap_or(false);
        let dst_global = c.dst_ip.parse::<IpAddr>().map(|ip| classify_ip_scope(ip).2).unwrap_or(false);
        let (local_ip, remote_ip, remote_port, remote_iso, remote_asn) = if src_global && !dst_global {
            (&c.dst_ip, &c.src_ip, c.src_port, &c.src_country_iso, &c.src_asn)
        } else {
            (&c.src_ip, &c.dst_ip, c.dst_port, &c.dst_country_iso, &c.dst_asn)
        };
        *locals.entry(local_ip.clone()).or_default() += bytes;

        let port_key = if c.direction == "inbound" { c.dst_port } else { remote_port };
        if port_key != 0 {
            let e = ports.entry((port_key, c.protocol.clone())).or_default();
            e.0 += 1;
            e.1 += bytes;
        }

        if let Some(iso) = remote_iso.as_ref().filter(|s| !s.is_empty()) {
            let e = countries.entry(iso.clone()).or_default();
            e.0.insert(remote_ip.clone());
            e.1 += 1;
            if c.direction == "inbound" { e.2 += bytes } else { e.3 += bytes }
        }

        let h = hosts.entry(remote_ip.clone()).or_insert_with(|| {
            let rec = ip_records.get(remote_ip);
            let scope = remote_ip
                .parse::<IpAddr>()
                .map(|ip| classify_ip_scope(ip).0)
                .unwrap_or_else(|_| "unknown".into());
            RemoteHost {
                ip: remote_ip.clone(),
                scope,
                country_iso: rec.and_then(|r| r.country_iso.clone()).or_else(|| remote_iso.clone()),
                country_name: rec.and_then(|r| r.country_name.clone()),
                city: rec.and_then(|r| r.city.clone()),
                asn_str: rec.and_then(|r| r.asn_str.clone()).or_else(|| remote_asn.clone()),
                isp: rec.and_then(|r| r.isp.clone()),
                organization: rec.and_then(|r| r.organization.clone()),
                reputation_status: rec.map(|r| r.reputation_status.clone()),
                risk_score: rec.map(|r| r.risk_score).unwrap_or(0),
                threat_match_count: rec.map(|r| r.threat_match_count).unwrap_or(0),
                flows: 0,
                inbound_flows: 0,
                outbound_flows: 0,
                packets: 0,
                bytes: 0,
                protocols: Vec::new(),
                remote_ports: Vec::new(),
                programs: Vec::new(),
                suspicious_flows: 0,
                first_seen: c.observed_at.clone(),
                last_seen: c.observed_at.clone(),
                data_sources: rec.map(|r| r.data_sources.clone()).unwrap_or_default(),
                intel_last_updated: rec.map(|r| r.last_updated.clone()),
            }
        });
        h.flows += 1;
        if c.direction == "inbound" { h.inbound_flows += 1 } else if c.direction == "outbound" { h.outbound_flows += 1 }
        h.packets += c.packet_count.max(0) as u64;
        h.bytes += bytes;
        h.risk_score = h.risk_score.max(c.risk_score);
        if c.is_suspicious {
            h.suspicious_flows += 1;
        }
        if c.observed_at < h.first_seen { h.first_seen = c.observed_at.clone() }
        if c.observed_at > h.last_seen { h.last_seen = c.observed_at.clone() }
        let sets = host_sets.entry(remote_ip.clone()).or_default();
        sets.0.insert(c.protocol.clone());
        if remote_port != 0 && sets.1.len() < 32 { sets.1.insert(remote_port); }
        if let Some(p) = &c.process_name { if sets.2.len() < 16 { sets.2.insert(p.clone()); } }

        if let Ok(dt) = DateTime::parse_from_rfc3339(&c.observed_at) {
            stamps.push((dt.timestamp(), bytes, if c.direction == "inbound" { "in" } else { "out" }));
        }
    }

    for (ip, (protos, ports, progs)) in host_sets {
        if let Some(h) = hosts.get_mut(&ip) {
            h.protocols = { let mut v: Vec<_> = protos.into_iter().collect(); v.sort(); v };
            h.remote_ports = { let mut v: Vec<_> = ports.into_iter().collect(); v.sort_unstable(); v };
            h.programs = { let mut v: Vec<_> = progs.into_iter().collect(); v.sort(); v };
        }
    }

    totals.unique_remote_ips = hosts.len();
    totals.unique_local_ips = locals.len();

    let mut port_list: Vec<PortUsage> = ports
        .into_iter()
        .map(|((port, proto), (flows, bytes))| PortUsage {
            port,
            service: crate::rdns::service_name(port, &proto).map(|s| s.to_string()),
            protocol: proto,
            flows,
            bytes,
        })
        .collect();
    port_list.sort_by(|a, b| b.flows.cmp(&a.flows).then(b.bytes.cmp(&a.bytes)));
    port_list.truncate(30);

    let mut country_list: Vec<CountryUsage> = countries
        .into_iter()
        .map(|(iso, (ips, flows, bin, bout))| CountryUsage {
            name: crate::geoip::iso_country_name(&iso).map(|s| s.to_string()).unwrap_or_else(|| iso.clone()),
            iso,
            remote_ips: ips.len(),
            flows,
            bytes_inbound_flows: bin,
            bytes_outbound_flows: bout,
        })
        .collect();
    country_list.sort_by(|a, b| b.flows.cmp(&a.flows));

    let mut host_list: Vec<RemoteHost> = hosts.into_values().collect();
    host_list.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(b.flows.cmp(&a.flows)));
    host_list.truncate(300);

    let mut local_list: Vec<(String, u64)> = locals.into_iter().collect();
    local_list.sort_by(|a, b| b.1.cmp(&a.1));

    let (timeline, bucket) = if let (Some(min), Some(max)) =
        (stamps.iter().map(|s| s.0).min(), stamps.iter().map(|s| s.0).max())
    {
        let span = (max - min).max(1);
        let bucket = [10i64, 30, 60, 300, 900, 3600, 10800, 21600, 86400]
            .into_iter()
            .find(|b| span / b <= 120)
            .unwrap_or(86400);
        let mut map: BTreeMap<i64, (u64, u64, u64)> = BTreeMap::new();
        for (t, b, d) in &stamps {
            let e = map.entry(t / bucket * bucket).or_default();
            e.0 += 1;
            if *d == "in" { e.1 += b } else { e.2 += b }
        }
        (
            map.into_iter()
                .map(|(k, (f, bi, bo))| TrafficBucket {
                    t: Utc.timestamp_opt(k, 0).single().map(|d| d.to_rfc3339()).unwrap_or_default(),
                    flows: f,
                    bytes_inbound_flows: bi,
                    bytes_outbound_flows: bo,
                })
                .collect(),
            bucket,
        )
    } else {
        (Vec::new(), 0)
    };

    let mut capture_modes: Vec<String> = modes.into_iter().collect();
    capture_modes.sort();

    HostTrafficSummary {
        range: range.to_string(),
        since,
        until,
        generated_at: Utc::now().to_rfc3339(),
        records_considered: conns.len(),
        truncated: conns.len() >= limit,
        totals,
        protocols,
        ports: port_list,
        countries: country_list,
        remote_hosts: host_list,
        local_ips: local_list,
        timeline,
        timeline_bucket_seconds: bucket,
        capture_modes,
        data_source: "Observed by this CyberTrace monitor on this host (connection_records table)".into(),
        notes: vec![
            "Flow bytes are what the monitor recorded per flow sample; interface counters (rx/tx) are the authoritative upload/download totals.".into(),
            "Remote country / ASN / ISP are estimates from the DB-IP Lite dataset; reputation comes from third-party feeds.".into(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a classic little-endian pcap with one Ethernet/IPv4/UDP DNS query frame.
    fn sample_pcap() -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]);
        f.extend_from_slice(&[0; 8]);
        f.extend_from_slice(&65535u32.to_le_bytes());
        f.extend_from_slice(&1u32.to_le_bytes());

        // DNS query for example.com A
        let mut dns = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        dns.extend_from_slice(b"\x07example\x03com\x00");
        dns.extend_from_slice(&[0, 1, 0, 1]);
        let udp_len = 8 + dns.len();
        let mut udp = Vec::new();
        udp.extend_from_slice(&40000u16.to_be_bytes());
        udp.extend_from_slice(&53u16.to_be_bytes());
        udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(&dns);
        let ip_len = 20 + udp.len();
        let mut ip = vec![0x45, 0, (ip_len >> 8) as u8, ip_len as u8, 0, 0, 0, 0, 64, 17, 0, 0];
        ip.extend_from_slice(&[192, 168, 1, 10]);
        ip.extend_from_slice(&[8, 8, 8, 8]);
        ip.extend_from_slice(&udp);
        let mut eth = vec![0u8; 12];
        eth.extend_from_slice(&[0x08, 0x00]);
        eth.extend_from_slice(&ip);

        f.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        f.extend_from_slice(&500u32.to_le_bytes());
        f.extend_from_slice(&(eth.len() as u32).to_le_bytes());
        f.extend_from_slice(&(eth.len() as u32).to_le_bytes());
        f.extend_from_slice(&eth);
        f
    }

    #[test]
    fn parses_classic_pcap_and_dns() {
        let buf = sample_pcap();
        let cap = parse_capture(&buf).expect("parse");
        assert_eq!(cap.records.len(), 1);
        assert_eq!(cap.records[0].link, LinkType::Ethernet);
        let ev = crate::monitor::parse_wire_frame(cap.records[0].data, "t", true).expect("frame");
        assert_eq!(ev.protocol, "DNS");
        assert_eq!(ev.dns_qname.as_deref(), Some("example.com"));
        assert_eq!(ev.dst_ip.to_string(), "8.8.8.8");
    }

    #[test]
    fn rejects_non_capture() {
        assert!(parse_capture(b"this is definitely not a pcap file at all").is_err());
    }

    #[test]
    fn host_identity_has_loopback() {
        let h = host_identity();
        assert!(h.interfaces.iter().any(|i| i.addresses.iter().any(|a| a.ip == "127.0.0.1")));
    }
}
