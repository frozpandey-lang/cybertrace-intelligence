//! Live per-country monitor (the "Nepal live" section): every flow, packet and alert between
//! this PC and one country, rebuilt from the Rust monitor's real records on each request
//! (the UI polls once per second).
//!
//! What it can see is exactly what the monitor captured on this machine: kernel sockets
//! (`sock_diag` / `/proc/net`) and, with `CAP_NET_RAW`, wire packets. Remote endpoints are
//! attributed to the country by the GeoIP registration of their IP block. Worldwide data about
//! the country (live attack reports, DShield sensor packets, BGP updates) is added separately
//! and clearly labelled third-party; it is not traffic of this PC.

use crate::db::Database;
use crate::geoip::{iso_country_name, validate_iso3166_alpha2, GeoIpEngine};
use crate::models::{ConnectionRecord, PacketSample, SecurityEvent};
use anyhow::{bail, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Duration;

const FLOW_CAP: usize = 600;
const PACKET_CAP: usize = 400;
const ACTIVE_SECS: i64 = 15;
const SERIES_SECS: i64 = 120;

#[derive(Debug, Clone, Serialize)]
pub struct TrackedFlow {
    pub key: String,
    pub protocol: String,
    pub direction: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    /// Well-known service of the remote port (outbound) or local port (inbound).
    pub service: Option<String>,
    pub remote_org: Option<String>,
    pub remote_asn: Option<String>,
    pub remote_city: Option<String>,
    pub remote_network: Option<String>,
    pub remote_rdns: Option<String>,
    pub process_name: Option<String>,
    pub process_pid: Option<i64>,
    pub process_exe: Option<String>,
    pub process_cmdline: Option<String>,
    pub process_user: Option<String>,
    pub interface_name: String,
    pub capture_mode: String,
    pub first_seen: String,
    pub last_seen: String,
    pub duration_secs: i64,
    pub observations: i64,
    pub bytes: i64,
    pub packets: i64,
    pub states: Vec<String>,
    pub tcp_flags: Vec<String>,
    pub dns_names: Vec<String>,
    pub active: bool,
    pub risk_score: i32,
    /// unknown | observed_no_indicators | suspicious | feed_matched
    pub reputation: String,
    /// Why the flow is (or is not) flagged; one line per piece of evidence.
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteHostLive {
    pub ip: String,
    pub organization: Option<String>,
    pub asn_str: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub network: Option<String>,
    pub rdns: Option<String>,
    pub flows: usize,
    pub active_flows: usize,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub ports: Vec<u16>,
    pub programs: Vec<String>,
    pub reputation: String,
    pub feeds: Vec<String>,
    pub categories: Vec<String>,
    pub events: usize,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PacketLive {
    pub id: String,
    pub captured_at: String,
    pub direction: String,
    pub protocol: String,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub frame_len: u32,
    pub ttl_hop_limit: Option<u8>,
    pub tcp_flags: Option<String>,
    pub tcp_seq: Option<u64>,
    pub tcp_window: Option<u16>,
    pub icmp_type: Option<u8>,
    pub dns_query: Option<String>,
    pub dns_qtype: Option<String>,
    pub dns_rcode: Option<String>,
    pub service: Option<String>,
    pub remote_org: Option<String>,
    pub remote_city: Option<String>,
    pub process_name: Option<String>,
    pub suspicious: bool,
    pub reason: Option<String>,
    pub headers: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SecondPoint {
    pub ts: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub flows: u32,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CountryLiveSummary {
    pub flows_total: usize,
    pub flows_active: usize,
    pub inbound_flows: usize,
    pub outbound_flows: usize,
    pub remote_hosts: usize,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub packets: i64,
    pub suspicious_flows: usize,
    pub feed_matched_hosts: usize,
    pub programs: usize,
    pub networks: usize,
    pub security_events: usize,
    pub wire_packets: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryLiveMonitor {
    pub now: String,
    pub iso: String,
    pub country_name: Option<String>,
    pub window_secs: i64,
    pub capture_modes: Vec<String>,
    pub summary: CountryLiveSummary,
    pub flows: Vec<TrackedFlow>,
    pub hosts: Vec<RemoteHostLive>,
    pub packets: Vec<PacketLive>,
    pub per_second: Vec<SecondPoint>,
    pub events: Vec<SecurityEvent>,
    pub world: crate::global_live::CountryFeed,
    pub note: String,
}

fn ts(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s).ok().map(|d| d.with_timezone(&Utc))
}

fn push_cap<T: PartialEq>(v: &mut Vec<T>, x: T, cap: usize) {
    if v.len() < cap && !v.contains(&x) {
        v.push(x);
    }
}

struct HostIntel {
    geo: crate::geoip::GeoAsnLookup,
    feeds: Vec<String>,
    categories: Vec<String>,
}

async fn country_of(geoip: &GeoIpEngine, cache: &mut HashMap<String, Option<String>>, ip: &str) -> Option<String> {
    if let Some(c) = cache.get(ip) {
        return c.clone();
    }
    let c = match ip.parse::<IpAddr>() {
        Ok(a) => geoip.lookup(a).await.country_iso,
        Err(_) => None,
    };
    cache.insert(ip.to_string(), c.clone());
    c
}

pub struct CountryLiveRequest {
    pub iso: String,
    pub window_secs: i64,
    pub after_attack: u64,
    pub after_packet: u64,
    pub after_bgp: u64,
}

pub async fn build_country_live(
    db: &Database,
    geoip: &GeoIpEngine,
    global: &crate::global_live::GlobalLive,
    req: CountryLiveRequest,
) -> Result<CountryLiveMonitor> {
    let Some(iso) = validate_iso3166_alpha2(req.iso.trim()) else {
        bail!("Invalid ISO-3166-1 alpha-2 country code: {}", req.iso);
    };
    let window = req.window_secs.clamp(30, 86_400);
    let now = Utc::now();
    let since = (now - ChronoDuration::seconds(window)).to_rfc3339();

    // 1. This PC's flows whose remote end is registered in the country.
    let rows: Vec<ConnectionRecord> = db
        .list_connections(None, None, Some(&iso), Some(&since), None, 20_000)
        .await?
        .into_iter()
        .filter(|c| {
            let remote = if c.direction == "inbound" { &c.src_country_iso } else { &c.dst_country_iso };
            remote.as_deref() == Some(iso.as_str())
        })
        .collect();

    // 2. Alerts about the country in the window.
    let events: Vec<SecurityEvent> = db
        .list_security_events(None, None, None, Some(&since), 2_000)
        .await?
        .into_iter()
        .filter(|e| e.country_iso.as_deref() == Some(iso.as_str()))
        .collect();
    let mut events_per_ip: HashMap<String, Vec<&SecurityEvent>> = HashMap::new();
    for e in &events {
        events_per_ip.entry(e.primary_ip.clone()).or_default().push(e);
        if let Some(p) = &e.peer_ip {
            events_per_ip.entry(p.clone()).or_default().push(e);
        }
    }

    // 3. Intel per distinct remote IP: GeoIP (in-memory MMDB) + local threat-feed index.
    let remote_of = |c: &ConnectionRecord| if c.direction == "inbound" { c.src_ip.clone() } else { c.dst_ip.clone() };
    let remote_ips: BTreeSet<String> = rows.iter().map(remote_of).collect();
    let mut intel: HashMap<String, HostIntel> = HashMap::new();
    for ip in &remote_ips {
        let Ok(addr) = ip.parse::<IpAddr>() else { continue };
        let geo = geoip.lookup(addr).await;
        let hits = global.threat_matches(addr).await;
        let mut feeds = Vec::new();
        let mut categories = Vec::new();
        for h in hits {
            push_cap(&mut feeds, h.source_name, 8);
            push_cap(&mut categories, h.threat_category, 8);
        }
        intel.insert(ip.clone(), HostIntel { geo, feeds, categories });
    }
    let addrs: Vec<IpAddr> = remote_ips.iter().filter_map(|i| i.parse().ok()).take(64).collect();
    let rdns: HashMap<String, String> = crate::rdns::lookup_many(&addrs, Duration::from_millis(60))
        .await
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();

    // 4. Track each flow by its 5-tuple.
    let mut flows: BTreeMap<String, TrackedFlow> = BTreeMap::new();
    let mut series: BTreeMap<i64, SecondPoint> = BTreeMap::new();
    let series_from = now.timestamp() - SERIES_SECS;
    let mut modes: BTreeSet<String> = BTreeSet::new();
    let mut summary = CountryLiveSummary::default();
    for c in &rows {
        let inbound = c.direction == "inbound";
        let (rip, rport, lip, lport) =
            if inbound { (&c.src_ip, c.src_port, &c.dst_ip, c.dst_port) } else { (&c.dst_ip, c.dst_port, &c.src_ip, c.src_port) };
        modes.insert(c.capture_mode.clone());
        if inbound {
            summary.bytes_in += c.byte_count;
        } else {
            summary.bytes_out += c.byte_count;
        }
        summary.packets += c.packet_count;
        if let Some(t) = ts(&c.observed_at).map(|d| d.timestamp()).filter(|t| *t >= series_from) {
            let p = series.entry(t).or_insert_with(|| SecondPoint { ts: t, ..Default::default() });
            if inbound {
                p.bytes_in += c.byte_count;
            } else {
                p.bytes_out += c.byte_count;
            }
            p.flows += 1;
        }
        let key = format!("{}|{lip}:{lport}|{rip}:{rport}", c.protocol);
        let hi = intel.get(rip);
        let svc_port = if inbound { lport } else { rport };
        let f = flows.entry(key.clone()).or_insert_with(|| TrackedFlow {
            key,
            protocol: c.protocol.clone(),
            direction: c.direction.clone(),
            local_ip: lip.clone(),
            local_port: lport,
            remote_ip: rip.clone(),
            remote_port: rport,
            service: crate::rdns::service_name(svc_port, &c.protocol).map(str::to_string),
            remote_org: hi.and_then(|h| h.geo.organization.clone().or_else(|| h.geo.isp.clone())),
            remote_asn: hi.and_then(|h| h.geo.asn_str.clone()).or_else(|| if inbound { c.src_asn.clone() } else { c.dst_asn.clone() }),
            remote_city: hi.and_then(|h| h.geo.city.clone()),
            remote_network: hi.and_then(|h| h.geo.network_range.clone()),
            remote_rdns: rdns.get(rip).cloned(),
            process_name: None,
            process_pid: None,
            process_exe: None,
            process_cmdline: None,
            process_user: None,
            interface_name: c.interface_name.clone(),
            capture_mode: c.capture_mode.clone(),
            first_seen: c.observed_at.clone(),
            last_seen: c.observed_at.clone(),
            duration_secs: 0,
            observations: 0,
            bytes: 0,
            packets: 0,
            states: vec![],
            tcp_flags: vec![],
            dns_names: vec![],
            active: false,
            risk_score: 0,
            reputation: "unknown".into(),
            reasons: vec![],
        });
        f.observations += 1;
        f.bytes += c.byte_count;
        f.packets += c.packet_count;
        f.risk_score = f.risk_score.max(c.risk_score);
        if c.observed_at < f.first_seen {
            f.first_seen = c.observed_at.clone();
        }
        if c.observed_at > f.last_seen {
            f.last_seen = c.observed_at.clone();
        }
        if f.process_name.is_none() && c.process_name.is_some() {
            f.process_name = c.process_name.clone();
            f.process_pid = c.process_pid;
            f.process_exe = c.process_exe.clone();
            f.process_cmdline = c.process_cmdline.clone();
            f.process_user = c.process_user.clone();
        }
        if let Some(s) = &c.connection_state {
            push_cap(&mut f.states, s.clone(), 6);
        }
        if let Some(fl) = &c.tcp_flags {
            push_cap(&mut f.tcp_flags, fl.clone(), 8);
        }
        if let Some(q) = &c.dns_qname {
            push_cap(&mut f.dns_names, q.clone(), 8);
        }
        if c.is_suspicious && !f.reasons.iter().any(|r| r.starts_with("Correlator")) {
            f.reasons.push(format!("Correlator flagged this flow (risk {})", c.risk_score));
        }
    }

    // 5. Reputation + reasons per flow, strictly from evidence.
    for f in flows.values_mut() {
        f.active = ts(&f.last_seen).is_some_and(|t| (now - t).num_seconds() <= ACTIVE_SECS);
        f.duration_secs = match (ts(&f.first_seen), ts(&f.last_seen)) {
            (Some(a), Some(b)) => (b - a).num_seconds().max(0),
            _ => 0,
        };
        let hi = intel.get(&f.remote_ip);
        let feed_hit = hi.is_some_and(|h| !h.feeds.is_empty());
        if let Some(h) = hi.filter(|h| !h.feeds.is_empty()) {
            f.reasons.insert(
                0,
                format!("Remote IP listed by {} ({})", h.feeds.join(", "), h.categories.join(", ").replace('_', " ")),
            );
        }
        if let Some(evs) = events_per_ip.get(&f.remote_ip) {
            for e in evs.iter().take(3) {
                f.reasons.push(format!("Alert [{}] {}: {}", e.severity, e.title, e.detection_reason));
            }
        }
        f.reputation = if feed_hit {
            "feed_matched"
        } else if !f.reasons.is_empty() || f.risk_score >= 30 {
            "suspicious"
        } else if hi.is_some() {
            "observed_no_indicators"
        } else {
            "unknown"
        }
        .into();
        if f.reasons.is_empty() {
            f.reasons.push("No threat-feed match and no alert for this remote IP".into());
        }
    }

    // 6. Hosts.
    let mut hosts: BTreeMap<String, RemoteHostLive> = BTreeMap::new();
    for f in flows.values() {
        let hi = intel.get(&f.remote_ip);
        let h = hosts.entry(f.remote_ip.clone()).or_insert_with(|| RemoteHostLive {
            ip: f.remote_ip.clone(),
            organization: f.remote_org.clone(),
            asn_str: f.remote_asn.clone(),
            city: f.remote_city.clone(),
            region: hi.and_then(|h| h.geo.region.clone()),
            network: f.remote_network.clone(),
            rdns: f.remote_rdns.clone(),
            flows: 0,
            active_flows: 0,
            bytes_in: 0,
            bytes_out: 0,
            ports: vec![],
            programs: vec![],
            reputation: "observed_no_indicators".into(),
            feeds: hi.map(|h| h.feeds.clone()).unwrap_or_default(),
            categories: hi.map(|h| h.categories.clone()).unwrap_or_default(),
            events: events_per_ip.get(&f.remote_ip).map(Vec::len).unwrap_or(0),
            first_seen: f.first_seen.clone(),
            last_seen: f.last_seen.clone(),
        });
        h.flows += 1;
        if f.active {
            h.active_flows += 1;
        }
        if f.direction == "inbound" {
            h.bytes_in += f.bytes;
        } else {
            h.bytes_out += f.bytes;
        }
        push_cap(&mut h.ports, if f.direction == "inbound" { f.local_port } else { f.remote_port }, 12);
        if let Some(p) = &f.process_name {
            push_cap(&mut h.programs, p.clone(), 8);
        }
        if f.first_seen < h.first_seen {
            h.first_seen = f.first_seen.clone();
        }
        if f.last_seen > h.last_seen {
            h.last_seen = f.last_seen.clone();
        }
        let rank = |r: &str| match r {
            "feed_matched" => 3,
            "suspicious" => 2,
            "observed_no_indicators" => 1,
            _ => 0,
        };
        if rank(&f.reputation) > rank(&h.reputation) {
            h.reputation = f.reputation.clone();
        }
    }

    // 7. Wire packets (AF_PACKET mode) to or from the country.
    let mut packets = Vec::new();
    let samples: Vec<PacketSample> = db.list_packet_samples(None, None, 1000).await.unwrap_or_default();
    let mut geo_cache: HashMap<String, Option<String>> = HashMap::new();
    for s in samples.into_iter().filter(|s| s.captured_at.as_str() >= since.as_str()) {
        let src_in = country_of(geoip, &mut geo_cache, &s.src_ip).await.as_deref() == Some(iso.as_str());
        let dst_in = country_of(geoip, &mut geo_cache, &s.dst_ip).await.as_deref() == Some(iso.as_str());
        if !src_in && !dst_in {
            continue;
        }
        let inbound = src_in;
        let (rip, rport, lport) = if inbound { (&s.src_ip, s.src_port, s.dst_port) } else { (&s.dst_ip, s.dst_port, s.src_port) };
        let flow = flows.values().find(|f| &f.remote_ip == rip && f.remote_port == rport && f.local_port == lport);
        let hi = intel.get(rip);
        let reason = if let Some(h) = hi.filter(|h| !h.feeds.is_empty()) {
            Some(format!("Remote IP on {}", h.feeds.join(", ")))
        } else if events_per_ip.contains_key(rip) {
            Some("Remote IP has an alert in this window".to_string())
        } else {
            flow.filter(|f| f.reputation == "suspicious").map(|f| f.reasons[0].clone())
        };
        let svc_port = if inbound { lport } else { rport };
        packets.push(PacketLive {
            id: s.id,
            captured_at: s.captured_at,
            direction: if inbound { "inbound" } else { "outbound" }.into(),
            service: crate::rdns::service_name(svc_port, &s.protocol).map(str::to_string),
            protocol: s.protocol,
            src_ip: s.src_ip.clone(),
            src_port: s.src_port,
            dst_ip: s.dst_ip.clone(),
            dst_port: s.dst_port,
            frame_len: s.frame_len,
            ttl_hop_limit: s.ttl_hop_limit,
            tcp_flags: s.tcp_flags,
            tcp_seq: s.tcp_seq,
            tcp_window: s.tcp_window,
            icmp_type: s.icmp_type,
            dns_query: s.dns_query,
            dns_qtype: s.dns_qtype,
            dns_rcode: s.dns_rcode,
            remote_org: hi.and_then(|h| h.geo.organization.clone()),
            remote_city: hi.and_then(|h| h.geo.city.clone()),
            process_name: flow.and_then(|f| f.process_name.clone()),
            suspicious: reason.is_some(),
            reason,
            headers: s.headers,
        });
        if packets.len() >= PACKET_CAP {
            break;
        }
    }

    let mut flows: Vec<TrackedFlow> = flows.into_values().collect();
    flows.sort_by(|a, b| b.active.cmp(&a.active).then(b.last_seen.cmp(&a.last_seen)));
    let mut hosts: Vec<RemoteHostLive> = hosts.into_values().collect();
    hosts.sort_by(|a, b| (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)));

    summary.flows_total = flows.len();
    summary.flows_active = flows.iter().filter(|f| f.active).count();
    summary.inbound_flows = flows.iter().filter(|f| f.direction == "inbound").count();
    summary.outbound_flows = summary.flows_total - summary.inbound_flows;
    summary.remote_hosts = hosts.len();
    summary.suspicious_flows = flows.iter().filter(|f| f.reputation == "suspicious" || f.reputation == "feed_matched").count();
    summary.feed_matched_hosts = hosts.iter().filter(|h| h.reputation == "feed_matched").count();
    summary.programs = flows.iter().filter_map(|f| f.process_name.as_ref()).collect::<BTreeSet<_>>().len();
    summary.networks = hosts.iter().filter_map(|h| h.asn_str.as_ref()).collect::<BTreeSet<_>>().len();
    summary.security_events = events.len();
    summary.wire_packets = packets.len();
    flows.truncate(FLOW_CAP);

    // Continuous per-second series (gaps filled with zero) for the chart.
    let per_second: Vec<SecondPoint> = (series_from + 1..=now.timestamp())
        .map(|t| series.get(&t).cloned().unwrap_or(SecondPoint { ts: t, ..Default::default() }))
        .collect();

    let world = global.country_feed(&iso, req.after_attack, req.after_packet, req.after_bgp).await;

    Ok(CountryLiveMonitor {
        now: now.to_rfc3339(),
        country_name: iso_country_name(&iso).map(str::to_string),
        iso,
        window_secs: window,
        capture_modes: modes.into_iter().collect(),
        summary,
        flows,
        hosts,
        packets,
        per_second,
        events,
        world,
        note: "This PC's traffic only: every socket flow and wire packet the Rust monitor captured whose remote end is registered in this country (GeoIP of the IP block, not the person behind it). Wire packets need CAP_NET_RAW; without it flows come from kernel sockets. 'Suspicious' requires evidence: a local threat-feed match, an alert, or the correlator's risk score — a feed match is a report, not proof. The 'worldwide' tab is third-party data about the country, not your traffic.".into(),
    })
}
