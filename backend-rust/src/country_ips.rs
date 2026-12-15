//! Country IP explorer: every individual address of one of a country's networks, one page at a
//! time, each with everything verifiable we hold about it.
//!
//! The address space comes from the DB-IP Lite Country + ASN datasets (`country_profile`), so a
//! prefix is only served when the dataset assigns it to the requested country. Each address is
//! then geolocated on its own (city, ASN) and checked against: the synchronized threat feeds
//! (CIDR index), blocklist.de 48 h service lists and live reports, SANS ISC DShield top sources and
//! sensor packets, and this host's own telemetry. An address with none of these is reported as
//! having no public report: we never claim it is clean, active or malicious.

use crate::db::Database;
use crate::geoip::{validate_iso3166_alpha2, GeoIpEngine};
use anyhow::{bail, Result};
use chrono::Utc;
use ipnet::IpNet;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

pub const PAGE_MAX: u64 = 256;

#[derive(Debug, Clone, Serialize)]
pub struct ExplorerIp {
    pub ip: String,
    pub asn_str: Option<String>,
    pub organization: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub rdns: Option<String>,
    /// unknown (no report) | observed_no_indicators | suspicious | feed_matched
    pub reputation: String,
    pub feeds: Vec<String>,
    pub categories: Vec<String>,
    pub services: Vec<String>,
    pub attack_types: Vec<String>,
    pub live_reports: usize,
    pub last_live_report: Option<String>,
    pub dshield_reports: Option<i64>,
    pub dshield_targets: Option<i64>,
    pub sensor_packets: usize,
    pub seen_by_this_pc: bool,
    pub this_pc_connections: i64,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpExplorerPage {
    pub iso: String,
    pub cidr: String,
    pub generated_at: String,
    pub asn: Option<u32>,
    pub organization: Option<String>,
    pub total_addresses: u64,
    pub page: u64,
    pub page_size: u64,
    pub pages: u64,
    pub reported_on_page: usize,
    pub ips: Vec<ExplorerIp>,
    pub note: String,
}

fn v4_size(n: &ipnet::Ipv4Net) -> u64 {
    1u64 << (32 - n.prefix_len() as u32)
}

pub struct ExplorerRequest {
    pub iso: String,
    pub cidr: String,
    pub page: u64,
    pub page_size: u64,
    pub only_reported: bool,
    pub rdns: bool,
}

pub async fn explore_prefix(
    db: &Database,
    geoip: &GeoIpEngine,
    global: &crate::global_live::GlobalLive,
    req: ExplorerRequest,
) -> Result<IpExplorerPage> {
    let Some(iso) = validate_iso3166_alpha2(req.iso.trim()) else {
        bail!("Invalid ISO-3166-1 alpha-2 country code: {}", req.iso);
    };
    let Ok(net) = IpNet::from_str(req.cidr.trim()) else {
        bail!("'{}' is not a valid CIDR prefix", req.cidr);
    };
    let IpNet::V4(net4) = net.trunc() else {
        bail!("IPv6 prefixes hold too many addresses to list one by one; open an IPv6 address directly instead");
    };
    // The prefix must sit inside the country's address space as the dataset assigns it.
    let networks = crate::country_profile::country_networks(geoip, &iso).await?;
    let owner = networks.iter().find(|n| match IpNet::from_str(&n.cidr) {
        Ok(IpNet::V4(c)) => c.contains(&net4.network()) && c.prefix_len() <= net4.prefix_len(),
        _ => false,
    });
    let Some(owner) = owner else {
        bail!("{} is not part of {iso}'s address space in the loaded DB-IP dataset", net4);
    };

    let total = v4_size(&net4);
    let page_size = req.page_size.clamp(16, PAGE_MAX);
    let base = u32::from(net4.network()) as u64;

    // Candidate addresses: one page of the range, or (only_reported) every reported address in it.
    let mut candidates: Vec<IpAddr> = Vec::new();
    if req.only_reported {
        let mut set: BTreeSet<u32> = BTreeSet::new();
        // Exact feed IPs of the country (from the cached profile) inside this prefix.
        let profile = crate::country_profile::cached_country_profile(db, geoip, &iso).await?;
        for ind in profile.threat_indicators.iter().filter(|i| i.indicator_type == "ip") {
            if let Ok(IpAddr::V4(a)) = IpAddr::from_str(&ind.indicator) {
                if net4.contains(&a) {
                    set.insert(u32::from(a));
                }
            }
        }
        for r in db.list_ip_records(None, Some(&iso), None, 10_000).await? {
            if let Ok(IpAddr::V4(a)) = IpAddr::from_str(&r.ip) {
                if net4.contains(&a) {
                    set.insert(u32::from(a));
                }
            }
        }
        for a in global.reported_ips_in(&net4).await {
            set.insert(u32::from(a));
        }
        candidates = set.into_iter().map(|a| IpAddr::V4(a.into())).collect();
    }
    let (page, pages) = if req.only_reported {
        let pages = (candidates.len() as u64).div_ceil(page_size).max(1);
        let page = req.page.min(pages - 1);
        candidates = candidates.into_iter().skip((page * page_size) as usize).take(page_size as usize).collect();
        (page, pages)
    } else {
        let pages = total.div_ceil(page_size).max(1);
        let page = req.page.min(pages - 1);
        let start = base + page * page_size;
        let end = (start + page_size).min(base + total);
        candidates = (start..end).map(|a| IpAddr::V4((a as u32).into())).collect();
        (page, pages)
    };

    let evidence = global.ip_evidence(&candidates).await;
    let observed: HashMap<String, i64> = db
        .list_ip_records(None, Some(&iso), None, 10_000)
        .await?
        .into_iter()
        .map(|r| (r.ip, r.total_connections))
        .collect();
    let rdns: HashMap<IpAddr, String> = if req.rdns {
        crate::rdns::lookup_many(&candidates, Duration::from_millis(1500)).await
    } else {
        HashMap::new()
    };

    let mut ips = Vec::with_capacity(candidates.len());
    for ip in candidates {
        let geo = geoip.lookup(ip).await;
        // Never attribute an address the dataset places elsewhere.
        if geo.country_iso.as_deref() != Some(iso.as_str()) {
            continue;
        }
        let key = ip.to_string();
        let mut feeds = Vec::new();
        let mut categories = Vec::new();
        for h in global.threat_matches(ip).await {
            if !feeds.contains(&h.source_name) {
                feeds.push(h.source_name);
            }
            if !categories.contains(&h.threat_category) {
                categories.push(h.threat_category);
            }
        }
        let ev = evidence.get(&ip).cloned().unwrap_or_default();
        let kinds: Vec<&'static str> = ev
            .packet_kinds
            .iter()
            .filter_map(|k| crate::global_live::ATTACK_TYPES.iter().find(|a| a.0 == k).map(|a| a.0))
            .collect();
        let mut attack_types = crate::global_live::attack_types_of(&categories, &ev.services, &kinds);
        if attack_types.is_empty() && ev.live_reports > 0 {
            attack_types.push("bruteforce".into());
        }
        let mut evidence_list = Vec::new();
        if !feeds.is_empty() {
            evidence_list.push(format!("Threat feeds: {}", feeds.join(", ")));
        }
        if !ev.services.is_empty() {
            evidence_list.push(format!("blocklist.de 48 h: {}", ev.services.join(", ")));
        }
        if ev.live_reports > 0 {
            evidence_list.push(format!("{} live attack report(s) in the last hour", ev.live_reports));
        }
        if let Some(r) = ev.dshield_reports {
            evidence_list.push(format!("DShield top source: {r} reports"));
        }
        if ev.sensor_packets > 0 {
            evidence_list.push(format!("{} DShield sensor packet(s) this session", ev.sensor_packets));
        }
        let pc = observed.get(&key).copied();
        if let Some(n) = pc {
            evidence_list.push(format!("Seen by this PC ({n} connections)"));
        }
        let reported = !feeds.is_empty() || !ev.services.is_empty() || ev.live_reports > 0 || ev.dshield_reports.is_some() || ev.sensor_packets > 0;
        let reputation = if !feeds.is_empty() {
            "feed_matched"
        } else if reported {
            "suspicious"
        } else if pc.is_some() {
            "observed_no_indicators"
        } else {
            "unknown"
        };
        ips.push(ExplorerIp {
            ip: key,
            asn_str: geo.asn_str,
            organization: geo.organization.or(geo.isp),
            city: geo.city,
            region: geo.region,
            latitude: geo.latitude,
            longitude: geo.longitude,
            rdns: rdns.get(&ip).cloned(),
            reputation: reputation.into(),
            feeds,
            categories,
            services: ev.services,
            attack_types,
            live_reports: ev.live_reports,
            last_live_report: ev.last_live_report,
            dshield_reports: ev.dshield_reports,
            dshield_targets: ev.dshield_targets,
            sensor_packets: ev.sensor_packets,
            seen_by_this_pc: pc.is_some(),
            this_pc_connections: pc.unwrap_or(0),
            evidence: evidence_list,
        });
    }

    Ok(IpExplorerPage {
        reported_on_page: ips.iter().filter(|i| i.reputation == "feed_matched" || i.reputation == "suspicious").count(),
        iso,
        cidr: net4.to_string(),
        generated_at: Utc::now().to_rfc3339(),
        asn: owner.asn,
        organization: owner.organization.clone(),
        total_addresses: total,
        page,
        page_size,
        pages,
        ips,
        note: "Every address of this prefix as the DB-IP Lite dataset assigns it (registration of the IP block, not the person or device behind it). 'No public report' means none of the connected sources has reported the address — it does not mean the address is in use, clean or safe. Reverse DNS (PTR) is queried only when asked.".into(),
    })
}
