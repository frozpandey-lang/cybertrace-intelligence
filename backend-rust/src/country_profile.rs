//! Country cyber-infrastructure profile built exclusively from verifiable data:
//! DB-IP Lite Country + ASN datasets (address allocation and routing origin), the public threat
//! feeds synchronized into the indicator store, and traffic this host has actually observed.

use crate::db::Database;
use crate::geoip::{iso_country_name, validate_iso3166_alpha2, CountryNetwork, GeoIpEngine};
use crate::models::IpRecord;
use anyhow::{bail, Result};
use chrono::Utc;
use ipnet::IpNet;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Debug, Clone, Serialize)]
pub struct AsnFootprint {
    pub asn: Option<u32>,
    pub asn_str: String,
    pub organization: String,
    pub ipv4_prefixes: u64,
    pub ipv4_addresses: u64,
    pub ipv6_prefixes: u64,
    /// IPv6 space expressed in /48 site allocations (saturating).
    pub ipv6_slash48s: u64,
    pub share_of_country_ipv4_pct: f64,
    pub threat_indicator_count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryThreatHit {
    pub indicator: String,
    pub indicator_type: String,
    pub source_id: String,
    pub source_name: String,
    pub threat_category: String,
    pub malware_family: Option<String>,
    pub confidence: i32,
    pub severity: String,
    pub first_seen: String,
    pub last_seen: String,
    pub asn_str: Option<String>,
    pub organization: Option<String>,
    pub network: Option<String>,
    pub reference_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceBreakdown {
    pub source_id: String,
    pub source_name: String,
    pub indicators: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryProfile {
    pub country_iso: String,
    pub country_name: String,
    pub generated_at: String,
    pub country_dataset_version: Option<String>,
    pub asn_dataset_version: Option<String>,
    pub ipv4_prefix_count: u64,
    pub ipv4_address_count: u64,
    pub ipv6_prefix_count: u64,
    pub ipv6_slash48_count: u64,
    pub asn_count: u64,
    pub asns: Vec<AsnFootprint>,
    pub networks: Vec<CountryNetwork>,
    pub threat_indicator_count: u64,
    pub threat_by_source: Vec<SourceBreakdown>,
    pub threat_by_category: BTreeMap<String, u64>,
    pub threat_indicators: Vec<CountryThreatHit>,
    pub observed_ips: Vec<IpRecord>,
    pub methodology: Vec<String>,
}

fn net_cache() -> &'static Mutex<HashMap<String, (String, Arc<Vec<CountryNetwork>>)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (String, Arc<Vec<CountryNetwork>>)>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

fn addresses(n: &CountryNetwork) -> (u64, u64) {
    if n.ip_version == "IPv4" {
        (1u64 << (32 - n.prefix_len.min(32) as u32), 0)
    } else if n.prefix_len <= 48 {
        (0, 1u64.checked_shl((48 - n.prefix_len) as u32).unwrap_or(u64::MAX))
    } else {
        (0, 0)
    }
}

fn profile_cache() -> &'static tokio::sync::Mutex<HashMap<String, (i64, Arc<CountryProfile>)>> {
    static CACHE: OnceLock<tokio::sync::Mutex<HashMap<String, (i64, Arc<CountryProfile>)>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

const PROFILE_TTL_SECS: i64 = 600;

/// `build_country_profile`, cached for 10 minutes per country (it geolocates every feed
/// indicator, which takes seconds). Concurrent callers wait for one build instead of repeating it.
pub async fn cached_country_profile(db: &Database, geoip: &GeoIpEngine, iso_raw: &str) -> Result<Arc<CountryProfile>> {
    let Some(iso) = validate_iso3166_alpha2(iso_raw) else {
        bail!("'{iso_raw}' is not a valid ISO 3166-1 alpha-2 country code");
    };
    let mut cache = profile_cache().lock().await;
    let now = Utc::now().timestamp();
    if let Some((at, p)) = cache.get(&iso) {
        if now - at < PROFILE_TTL_SECS {
            return Ok(p.clone());
        }
    }
    let p = Arc::new(build_country_profile(db, geoip, &iso).await?);
    cache.insert(iso, (now, p.clone()));
    Ok(p)
}

/// Every network the loaded DB-IP dataset assigns to `iso`, cached per dataset version.
pub async fn country_networks(geoip: &GeoIpEngine, iso: &str) -> Result<Arc<Vec<CountryNetwork>>> {
    let status = geoip.status_summary().await;
    let version_key = format!(
        "{}|{}",
        status.get("country_version").and_then(|v| v.as_str()).unwrap_or(""),
        status.get("asn_version").and_then(|v| v.as_str()).unwrap_or("")
    );
    if let Some(n) = net_cache().lock().unwrap_or_else(|e| e.into_inner()).get(iso).filter(|(v, _)| *v == version_key).map(|(_, n)| n.clone()) {
        return Ok(n);
    }
    let (nets, _, _) = geoip.enumerate_country_networks(iso).await?;
    let arc = Arc::new(nets);
    net_cache().lock().unwrap_or_else(|e| e.into_inner()).insert(iso.to_string(), (version_key, arc.clone()));
    Ok(arc)
}

pub async fn build_country_profile(
    db: &Database,
    geoip: &GeoIpEngine,
    iso_raw: &str,
) -> Result<CountryProfile> {
    let Some(iso) = validate_iso3166_alpha2(iso_raw) else {
        bail!("'{iso_raw}' is not a valid ISO 3166-1 alpha-2 country code");
    };

    // Network enumeration is cached per dataset version (it only changes when DB-IP updates).
    let status = geoip.status_summary().await;
    let version_key = format!(
        "{}|{}",
        status.get("country_version").and_then(|v| v.as_str()).unwrap_or(""),
        status.get("asn_version").and_then(|v| v.as_str()).unwrap_or("")
    );
    let cached = net_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&iso)
        .filter(|(v, _)| *v == version_key)
        .map(|(_, n)| n.clone());
    let (networks, c_ver, a_ver) = match cached {
        Some(n) => (n, status.get("country_version").and_then(|v| v.as_str()).map(String::from), status.get("asn_version").and_then(|v| v.as_str()).map(String::from)),
        None => {
            let (nets, cv, av) = geoip.enumerate_country_networks(&iso).await?;
            let arc = Arc::new(nets);
            net_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(iso.clone(), (version_key, arc.clone()));
            (arc, cv, av)
        }
    };

    // Aggregate address space per autonomous system.
    let mut by_asn: HashMap<Option<u32>, AsnFootprint> = HashMap::new();
    let (mut v4_pfx, mut v4_addr, mut v6_pfx, mut v6_48) = (0u64, 0u64, 0u64, 0u64);
    let mut v4_index: HashMap<u8, Vec<(ipnet::Ipv4Net, Option<u32>)>> = HashMap::new();
    let mut v6_list: Vec<(ipnet::Ipv6Net, Option<u32>)> = Vec::new();
    for n in networks.iter() {
        let (a4, a6) = addresses(n);
        let entry = by_asn.entry(n.asn).or_insert_with(|| AsnFootprint {
            asn: n.asn,
            asn_str: n.asn.map(|a| format!("AS{a}")).unwrap_or_else(|| "Unattributed".into()),
            organization: n.organization.clone().unwrap_or_else(|| "No ASN record in DB-IP".into()),
            ipv4_prefixes: 0,
            ipv4_addresses: 0,
            ipv6_prefixes: 0,
            ipv6_slash48s: 0,
            share_of_country_ipv4_pct: 0.0,
            threat_indicator_count: 0,
        });
        if n.ip_version == "IPv4" {
            entry.ipv4_prefixes += 1;
            entry.ipv4_addresses += a4;
            v4_pfx += 1;
            v4_addr += a4;
        } else {
            entry.ipv6_prefixes += 1;
            entry.ipv6_slash48s = entry.ipv6_slash48s.saturating_add(a6);
            v6_pfx += 1;
            v6_48 = v6_48.saturating_add(a6);
        }
        match IpNet::from_str(&n.cidr) {
            Ok(IpNet::V4(n4)) => v4_index.entry(n4.addr().octets()[0]).or_default().push((n4, n.asn)),
            Ok(IpNet::V6(n6)) => v6_list.push((n6, n.asn)),
            Err(_) => {}
        }
    }

    // Threat indicators located inside this country's address space (exact IPs + CIDR overlap).
    let mut hits: Vec<CountryThreatHit> = Vec::new();
    for ind in db.load_active_indicators_of_type("ip").await? {
        let Ok(ip) = IpAddr::from_str(&ind.indicator) else { continue };
        let geo = geoip.lookup(ip).await;
        if geo.country_iso.as_deref() != Some(iso.as_str()) {
            continue;
        }
        hits.push(CountryThreatHit {
            indicator: ind.indicator,
            indicator_type: ind.indicator_type,
            source_id: ind.source_id,
            source_name: ind.source_name,
            threat_category: ind.threat_category,
            malware_family: ind.malware_family,
            confidence: ind.confidence,
            severity: ind.severity,
            first_seen: ind.first_seen,
            last_seen: ind.last_seen,
            asn_str: geo.asn_str,
            organization: geo.organization,
            network: geo.network_range,
            reference_url: ind.reference_url,
        });
    }
    for ind in db.load_active_indicators_of_type("cidr").await? {
        let Ok(net) = IpNet::from_str(&ind.indicator) else { continue };
        let overlap = match net {
            IpNet::V4(n4) => {
                let first = n4.addr().octets()[0];
                let span = if n4.prefix_len() >= 8 { first..=first } else { 0..=255 };
                span.into_iter().any(|o| {
                    v4_index.get(&o).is_some_and(|v| v.iter().any(|(c, _)| c.contains(&n4.network()) || n4.contains(&c.network())))
                })
            }
            IpNet::V6(n6) => v6_list.iter().any(|(c, _)| c.contains(&n6.network()) || n6.contains(&c.network())),
        };
        if !overlap {
            continue;
        }
        let geo = geoip.lookup(net.addr()).await;
        hits.push(CountryThreatHit {
            indicator: ind.indicator,
            indicator_type: ind.indicator_type,
            source_id: ind.source_id,
            source_name: ind.source_name,
            threat_category: ind.threat_category,
            malware_family: ind.malware_family,
            confidence: ind.confidence,
            severity: ind.severity,
            first_seen: ind.first_seen,
            last_seen: ind.last_seen,
            asn_str: geo.asn_str,
            organization: geo.organization,
            network: Some(net.to_string()),
            reference_url: ind.reference_url,
        });
    }

    let mut by_source: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut by_category: BTreeMap<String, u64> = BTreeMap::new();
    for h in &hits {
        *by_source.entry((h.source_id.clone(), h.source_name.clone())).or_default() += 1;
        *by_category.entry(h.threat_category.clone()).or_default() += 1;
        let asn_num = h.asn_str.as_deref().and_then(|s| s.trim_start_matches("AS").parse::<u32>().ok());
        if let Some(fp) = by_asn.get_mut(&asn_num) {
            fp.threat_indicator_count += 1;
        }
    }
    hits.sort_by(|a, b| b.confidence.cmp(&a.confidence).then(b.last_seen.cmp(&a.last_seen)));

    let mut asns: Vec<AsnFootprint> = by_asn.into_values().collect();
    for a in asns.iter_mut() {
        a.share_of_country_ipv4_pct = if v4_addr > 0 {
            ((a.ipv4_addresses as f64 / v4_addr as f64) * 10_000.0).round() / 100.0
        } else {
            0.0
        };
    }
    asns.sort_by(|a, b| b.ipv4_addresses.cmp(&a.ipv4_addresses).then(b.ipv6_slash48s.cmp(&a.ipv6_slash48s)));

    let observed_ips = db.list_ip_records(None, Some(&iso), None, 500).await?;
    let country_name = iso_country_name(&iso).map(String::from).unwrap_or_else(|| iso.clone());
    let threat_total = hits.len() as u64;

    Ok(CountryProfile {
        methodology: vec![
            format!("Address space: every prefix the {} assigns to {iso} (country or registered country).", c_ver.clone().unwrap_or_else(|| "DB-IP Lite Country dataset".into())),
            format!("Network ownership: originating autonomous system per prefix from the {} (routing origin, not physical location).", a_ver.clone().unwrap_or_else(|| "DB-IP Lite ASN dataset".into())),
            "Threat indicators: active entries from the synchronized public feeds whose IP or CIDR falls inside this country's address space. A listing is a provider's report about the address, not proof of the operator's intent.".into(),
            "Observed IPs: addresses seen in this host's own network telemetry that geolocate to this country.".into(),
            "Geolocation reflects registered network allocation; it does not identify a person or attack origin.".into(),
        ],
        country_iso: iso,
        country_name,
        generated_at: Utc::now().to_rfc3339(),
        country_dataset_version: c_ver,
        asn_dataset_version: a_ver,
        ipv4_prefix_count: v4_pfx,
        ipv4_address_count: v4_addr,
        ipv6_prefix_count: v6_pfx,
        ipv6_slash48_count: v6_48,
        asn_count: asns.iter().filter(|a| a.asn.is_some()).count() as u64,
        asns,
        networks: networks.as_ref().clone(),
        threat_indicator_count: threat_total,
        threat_by_source: by_source
            .into_iter()
            .map(|((source_id, source_name), indicators)| SourceBreakdown { source_id, source_name, indicators })
            .collect(),
        threat_by_category: by_category,
        threat_indicators: hits,
        observed_ips,
    })
}
