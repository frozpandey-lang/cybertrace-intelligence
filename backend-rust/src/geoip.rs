use crate::collector::{
    atomic_write_file, compute_sha256_hex, gunzip_bytes, verify_mmdb_integrity, DataCollector,
    FetchOutcome, FetchRequest,
};
use anyhow::{anyhow, bail, Result};
use chrono::{Datelike, Utc};
use ipnet::IpNet;
use maxminddb::Reader;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GeoAsnLookup {
    pub ip_version: String,
    pub scope: String,
    pub is_global_routable: bool,
    pub country_iso: Option<String>,
    pub country_name: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub asn: Option<i64>,
    pub asn_str: Option<String>,
    pub isp: Option<String>,
    pub organization: Option<String>,
    pub network_range: Option<String>,
    pub country_dataset_version: Option<String>,
    pub asn_dataset_version: Option<String>,
    /// DB-IP City Lite build that supplied region/city/coordinates, when loaded and mapped.
    pub city_dataset_version: Option<String>,
    pub data_sources: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct MmdbCountryDoc {
    country: Option<MmdbCountryNode>,
    registered_country: Option<MmdbCountryNode>,
    subdivisions: Option<Vec<MmdbSubdivisionNode>>,
    city: Option<MmdbCityNode>,
    location: Option<MmdbLocationNode>,
}

#[derive(Debug, Deserialize)]
struct MmdbCountryNode {
    iso_code: Option<String>,
    names: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct MmdbSubdivisionNode {
    names: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct MmdbCityNode {
    names: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct MmdbLocationNode {
    latitude: Option<f64>,
    longitude: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct MmdbAsnDoc {
    autonomous_system_number: Option<u32>,
    autonomous_system_organization: Option<String>,
}

struct GeoIpInner {
    country_reader: Option<Reader<Vec<u8>>>,
    country_version: Option<String>,
    country_sha256: Option<String>,
    asn_reader: Option<Reader<Vec<u8>>>,
    asn_version: Option<String>,
    asn_sha256: Option<String>,
    city_reader: Option<Reader<Vec<u8>>>,
    city_version: Option<String>,
    city_sha256: Option<String>,
}

#[derive(Clone)]
pub struct GeoIpEngine {
    mmdb_dir: PathBuf,
    inner: Arc<RwLock<GeoIpInner>>,
}

#[derive(Debug, Clone)]
pub struct MmdbSyncResult {
    pub resolved_url: String,
    pub status: String,
    pub dataset_version: String,
    pub sha256_hex: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub http_status: i32,
    pub node_count: i64,
}

impl GeoIpEngine {
    pub fn new(mmdb_dir: &Path) -> Self {
        let engine = Self {
            mmdb_dir: mmdb_dir.to_path_buf(),
            inner: Arc::new(RwLock::new(GeoIpInner {
                country_reader: None,
                country_version: None,
                country_sha256: None,
                asn_reader: None,
                asn_version: None,
                asn_sha256: None,
                city_reader: None,
                city_version: None,
                city_sha256: None,
            })),
        };
        engine.try_load_cached_from_disk_blocking();
        engine
    }

    fn country_mmdb_path(&self) -> PathBuf {
        self.mmdb_dir.join("dbip-country-lite.mmdb")
    }

    fn asn_mmdb_path(&self) -> PathBuf {
        self.mmdb_dir.join("dbip-asn-lite.mmdb")
    }

    fn city_mmdb_path(&self) -> PathBuf {
        self.mmdb_dir.join("dbip-city-lite.mmdb")
    }

    fn try_load_cached_from_disk_blocking(&self) {
        let c_path = self.country_mmdb_path();
        let a_path = self.asn_mmdb_path();

        if let Ok(bytes) = std::fs::read(&c_path) {
            let sha = compute_sha256_hex(&bytes);
            if let Ok(reader) = Reader::from_source(bytes) {
                let ver = format!(
                    "DB-IP Country Lite (build {})",
                    reader.metadata.build_epoch
                );
                if let Ok(mut guard) = self.inner.try_write() {
                    guard.country_reader = Some(reader);
                    guard.country_version = Some(ver);
                    guard.country_sha256 = Some(sha);
                }
            }
        }

        if let Ok(bytes) = std::fs::read(&a_path) {
            let sha = compute_sha256_hex(&bytes);
            if let Ok(reader) = Reader::from_source(bytes) {
                let ver = format!("DB-IP ASN Lite (build {})", reader.metadata.build_epoch);
                if let Ok(mut guard) = self.inner.try_write() {
                    guard.asn_reader = Some(reader);
                    guard.asn_version = Some(ver);
                    guard.asn_sha256 = Some(sha);
                }
            }
        }

        if let Ok(bytes) = std::fs::read(self.city_mmdb_path()) {
            let sha = compute_sha256_hex(&bytes);
            if let Ok(reader) = Reader::from_source(bytes) {
                let ver = format!("DB-IP City Lite (build {})", reader.metadata.build_epoch);
                if let Ok(mut guard) = self.inner.try_write() {
                    guard.city_reader = Some(reader);
                    guard.city_version = Some(ver);
                    guard.city_sha256 = Some(sha);
                }
            }
        }
    }

    pub async fn load_city_bytes(&self, mmdb_bytes: Vec<u8>, version_label: String) -> Result<i64> {
        verify_mmdb_integrity(&mmdb_bytes)?;
        let sha = compute_sha256_hex(&mmdb_bytes);
        let reader = Reader::from_source(mmdb_bytes)
            .map_err(|e| anyhow!("Failed opening City MMDB reader: {e}"))?;
        let nodes = reader.metadata.node_count as i64;
        let mut guard = self.inner.write().await;
        guard.city_reader = Some(reader);
        guard.city_version = Some(version_label);
        guard.city_sha256 = Some(sha);
        Ok(nodes)
    }

    pub async fn city_loaded(&self) -> bool {
        self.inner.read().await.city_reader.is_some()
    }

    pub async fn load_country_bytes(&self, mmdb_bytes: Vec<u8>, version_label: String) -> Result<i64> {
        verify_mmdb_integrity(&mmdb_bytes)?;
        let sha = compute_sha256_hex(&mmdb_bytes);
        let reader = Reader::from_source(mmdb_bytes)
            .map_err(|e| anyhow!("Failed opening Country MMDB reader: {e}"))?;
        let nodes = reader.metadata.node_count as i64;
        let mut guard = self.inner.write().await;
        guard.country_reader = Some(reader);
        guard.country_version = Some(version_label);
        guard.country_sha256 = Some(sha);
        Ok(nodes)
    }

    pub async fn load_asn_bytes(&self, mmdb_bytes: Vec<u8>, version_label: String) -> Result<i64> {
        verify_mmdb_integrity(&mmdb_bytes)?;
        let sha = compute_sha256_hex(&mmdb_bytes);
        let reader = Reader::from_source(mmdb_bytes)
            .map_err(|e| anyhow!("Failed opening ASN MMDB reader: {e}"))?;
        let nodes = reader.metadata.node_count as i64;
        let mut guard = self.inner.write().await;
        guard.asn_reader = Some(reader);
        guard.asn_version = Some(version_label);
        guard.asn_sha256 = Some(sha);
        Ok(nodes)
    }

    pub async fn status_summary(&self) -> serde_json::Value {
        let guard = self.inner.read().await;
        serde_json::json!({
            "country_loaded": guard.country_reader.is_some(),
            "country_version": guard.country_version,
            "country_sha256": guard.country_sha256,
            "asn_loaded": guard.asn_reader.is_some(),
            "asn_version": guard.asn_version,
            "asn_sha256": guard.asn_sha256,
            "city_loaded": guard.city_reader.is_some(),
            "city_version": guard.city_version,
            "city_sha256": guard.city_sha256,
        })
    }

    /// Generates candidate official DB-IP Lite monthly URLs (current month, then previous 2 months fallback).
    pub fn candidate_dbip_urls(dataset_kind: &str, configured_url: &str) -> Vec<(String, String)> {
        let now = Utc::now();
        let mut year = now.year();
        let mut month = now.month() as i32;
        let mut out = Vec::new();

        for idx in 0..3 {
            let ym = format!("{year:04}-{month:02}");
            let url = format!("https://download.db-ip.com/free/dbip-{dataset_kind}-lite-{ym}.mmdb.gz");
            if idx == 0 && !configured_url.contains("db-ip.com/free/dbip-") {
                out.push((configured_url.to_string(), format!("Custom ({ym})")));
            }
            out.push((url, format!("DB-IP {dataset_kind} Lite {ym}")));
            month -= 1;
            if month == 0 {
                month = 12;
                year -= 1;
            }
        }
        out
    }

    /// Downloads, decompresses, verifies, atomically persists, and hot-swaps Country or ASN MMDB without blocking lookups.
    pub async fn sync_mmdb(
        &self,
        collector: &DataCollector,
        dataset_kind: &str, // "country" | "asn" | "city"
        configured_url: &str,
        etag: Option<String>,
        last_modified: Option<String>,
    ) -> Result<MmdbSyncResult> {
        let candidates = Self::candidate_dbip_urls(dataset_kind, configured_url);
        let target_path = match dataset_kind {
            "country" => self.country_mmdb_path(),
            "city" => self.city_mmdb_path(),
            _ => self.asn_mmdb_path(),
        };

        let mut last_err = None;
        for (idx, (url, label)) in candidates.into_iter().enumerate() {
            let mut req = FetchRequest::new(&url);
            req.timeout_secs = 90;
            req.max_retries = if idx == 0 { 2 } else { 1 };
            // Only send conditional headers if URL matches configured_url and file already exists on disk
            if url == configured_url && target_path.exists() {
                req.etag = etag.clone();
                req.last_modified = last_modified.clone();
            }

            match collector.fetch(&req).await {
                Ok(FetchOutcome::NotModified { http_status }) => {
                    let guard = self.inner.read().await;
                    let (ver, sha) = match dataset_kind {
                        "country" => (
                            guard.country_version.clone().unwrap_or(label),
                            guard.country_sha256.clone().unwrap_or_default(),
                        ),
                        "city" => (
                            guard.city_version.clone().unwrap_or(label),
                            guard.city_sha256.clone().unwrap_or_default(),
                        ),
                        _ => (
                            guard.asn_version.clone().unwrap_or(label),
                            guard.asn_sha256.clone().unwrap_or_default(),
                        ),
                    };
                    return Ok(MmdbSyncResult {
                        resolved_url: url,
                        status: "up_to_date".to_string(),
                        dataset_version: ver,
                        sha256_hex: sha,
                        etag,
                        last_modified,
                        http_status: http_status as i32,
                        node_count: 0,
                    });
                }
                Ok(FetchOutcome::Downloaded {
                    bytes,
                    etag: new_etag,
                    last_modified: new_lm,
                    http_status,
                    ..
                }) => {
                    let raw_mmdb = if url.ends_with(".gz") || (bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b) {
                        gunzip_bytes(&bytes)?
                    } else {
                        bytes
                    };

                    verify_mmdb_integrity(&raw_mmdb)?;
                    let mmdb_sha256 = compute_sha256_hex(&raw_mmdb);
                    atomic_write_file(&target_path, &raw_mmdb)?;

                    let node_count = match dataset_kind {
                        "country" => self.load_country_bytes(raw_mmdb, label.clone()).await?,
                        "city" => self.load_city_bytes(raw_mmdb, label.clone()).await?,
                        _ => self.load_asn_bytes(raw_mmdb, label.clone()).await?,
                    };

                    info!(
                        dataset = dataset_kind,
                        version = %label,
                        node_count,
                        sha256 = %mmdb_sha256,
                        "Hot-swapped verified MMDB database"
                    );

                    return Ok(MmdbSyncResult {
                        resolved_url: url,
                        status: "succeeded".to_string(),
                        dataset_version: label,
                        sha256_hex: mmdb_sha256,
                        etag: new_etag,
                        last_modified: new_lm,
                        http_status: http_status as i32,
                        node_count,
                    });
                }
                Err(err) => {
                    warn!(url = %url, error = %err, "Candidate MMDB download attempt did not succeed");
                    last_err = Some(err);
                }
            }
        }

        bail!(
            "All candidate {} MMDB sources failed: {}",
            dataset_kind,
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".into())
        )
    }

    /// Enumerates every network the loaded DB-IP country dataset assigns to `iso` (IPv4 and IPv6),
    /// splitting each block by the ASN dataset so every returned prefix carries its real
    /// originating autonomous system. Returns `(networks, country_version, asn_version)`.
    pub async fn enumerate_country_networks(
        &self,
        iso: &str,
    ) -> Result<(Vec<CountryNetwork>, Option<String>, Option<String>)> {
        #[derive(Deserialize)]
        struct IsoOnly {
            iso_code: Option<String>,
        }
        #[derive(Deserialize)]
        struct CountryIsoDoc {
            country: Option<IsoOnly>,
            registered_country: Option<IsoOnly>,
        }

        let target = iso.trim().to_ascii_uppercase();
        let guard = self.inner.read().await;
        let Some(c_reader) = &guard.country_reader else {
            bail!("Country MMDB dataset not loaded yet; wait for the DB-IP synchronization to finish");
        };
        let asn_reader = guard.asn_reader.as_ref();

        // CPU-bound tree walk (~1.4M records): run it without stalling other async tasks.
        let networks = tokio::task::block_in_place(|| -> Result<Vec<CountryNetwork>> {
            let mut out = Vec::new();
            let roots = [
                ipnetwork::IpNetwork::V4("0.0.0.0/0".parse().expect("static v4 root")),
                ipnetwork::IpNetwork::V6("::/0".parse().expect("static v6 root")),
            ];
            for root in roots {
                let iter = c_reader
                    .within::<CountryIsoDoc>(root)
                    .map_err(|e| anyhow::anyhow!("Country MMDB traversal failed: {e}"))?;
                for item in iter {
                    let item = item.map_err(|e| anyhow::anyhow!("Country MMDB record error: {e}"))?;
                    let code = item
                        .info
                        .country
                        .as_ref()
                        .and_then(|c| c.iso_code.clone())
                        .or_else(|| item.info.registered_country.as_ref().and_then(|c| c.iso_code.clone()));
                    if code.as_deref() != Some(target.as_str()) {
                        continue;
                    }
                    let Ok(net) = IpNet::from_str(&item.ip_net.to_string()) else { continue };
                    // In the IPv6 walk, skip the IPv4-mapped/compatible subtree (already covered by
                    // the IPv4 walk) and the 6to4/Teredo aliases.
                    if let IpNet::V6(n6) = net {
                        let seg = n6.addr().segments();
                        if seg[..6].iter().all(|s| *s == 0) || seg[0] == 0x2002 || (seg[0] == 0x2001 && seg[1] == 0) {
                            continue;
                        }
                    }
                    out.extend(split_by_asn(asn_reader, net));
                }
            }
            Ok(out)
        })?;

        Ok((networks, guard.country_version.clone(), guard.asn_version.clone()))
    }

    /// Performs a lock-free concurrent read against active Country and ASN MMDB prefix trees.
    /// Strictly distinguishes global routable IPs from local/special RFC scopes and never fabricates locations.
    pub async fn lookup(&self, ip: IpAddr) -> GeoAsnLookup {
        let (ip_version, scope, is_global) = classify_ip_scope(ip);
        let mut out = GeoAsnLookup {
            ip_version,
            scope,
            is_global_routable: is_global,
            ..Default::default()
        };

        if !is_global {
            return out;
        }

        let guard = self.inner.read().await;

        if let Some(c_reader) = &guard.country_reader {
            if let Ok((doc, prefix_len)) = c_reader.lookup_prefix::<MmdbCountryDoc>(ip) {
                let node = doc.country.as_ref().or(doc.registered_country.as_ref());
                if let Some(cnode) = node {
                    if let Some(raw_iso) = &cnode.iso_code {
                        if let Some(valid_iso) = validate_iso3166_alpha2(raw_iso) {
                            let cname = cnode
                                .names
                                .as_ref()
                                .and_then(|m| m.get("en").cloned())
                                .or_else(|| iso_country_name(&valid_iso).map(|s| s.to_string()));
                            out.country_iso = Some(valid_iso);
                            out.country_name = cname;
                        }
                    }
                }
                out.region = doc
                    .subdivisions
                    .as_ref()
                    .and_then(|v| v.first())
                    .and_then(|s| s.names.as_ref())
                    .and_then(|m| m.get("en").cloned());
                out.city = doc
                    .city
                    .as_ref()
                    .and_then(|c| c.names.as_ref())
                    .and_then(|m| m.get("en").cloned());
                if let Some(loc) = &doc.location {
                    out.latitude = loc.latitude;
                    out.longitude = loc.longitude;
                }
                if out.network_range.is_none() {
                    if let Ok(net) = IpNet::new(ip, prefix_len as u8) {
                        out.network_range = Some(net.trunc().to_string());
                    }
                }
                if let Some(ver) = &guard.country_version {
                    out.country_dataset_version = Some(ver.clone());
                    out.data_sources.push(ver.clone());
                }
            }
        }

        // Region, city and approximate coordinates come only from the DB-IP City Lite dataset,
        // and only when it maps this prefix to the same country (never mixed across datasets).
        if let Some(city_reader) = &guard.city_reader {
            if let Ok(doc) = city_reader.lookup::<MmdbCountryDoc>(ip) {
                let city_iso = doc
                    .country
                    .as_ref()
                    .and_then(|c| c.iso_code.as_deref())
                    .and_then(validate_iso3166_alpha2);
                let consistent = match (&out.country_iso, &city_iso) {
                    (Some(a), Some(b)) => a == b,
                    (None, _) => true,
                    _ => false,
                };
                if consistent {
                    let en = |m: &Option<BTreeMap<String, String>>| {
                        m.as_ref()
                            .and_then(|m| m.get("en").cloned())
                            .filter(|s| !s.trim().is_empty())
                    };
                    let region = doc
                        .subdivisions
                        .as_ref()
                        .and_then(|v| v.first())
                        .and_then(|s| en(&s.names));
                    let city = doc.city.as_ref().and_then(|c| en(&c.names));
                    if region.is_some() || city.is_some() {
                        if out.country_iso.is_none() {
                            if let Some(iso) = city_iso {
                                out.country_name = iso_country_name(&iso).map(|s| s.to_string());
                                out.country_iso = Some(iso);
                            }
                        }
                        out.region = region;
                        out.city = city;
                        if let Some(loc) = &doc.location {
                            out.latitude = loc.latitude;
                            out.longitude = loc.longitude;
                        }
                        if let Some(ver) = &guard.city_version {
                            out.city_dataset_version = Some(ver.clone());
                            out.data_sources.push(ver.clone());
                        }
                    }
                }
            }
        }

        if let Some(a_reader) = &guard.asn_reader {
            if let Ok((doc, prefix_len)) = a_reader.lookup_prefix::<MmdbAsnDoc>(ip) {
                if let Some(asn_num) = doc.autonomous_system_number {
                    out.asn = Some(asn_num as i64);
                    out.asn_str = Some(format!("AS{asn_num}"));
                }
                if let Some(org) = doc.autonomous_system_organization {
                    if !org.trim().is_empty() {
                        out.isp = Some(org.clone());
                        out.organization = Some(org);
                    }
                }
                // Prefer the more specific ASN network CIDR prefix over broad country allocation prefix
                if let Ok(net) = IpNet::new(ip, prefix_len as u8) {
                    out.network_range = Some(net.trunc().to_string());
                }
                if let Some(ver) = &guard.asn_version {
                    out.asn_dataset_version = Some(ver.clone());
                    out.data_sources.push(ver.clone());
                }
            }
        }

        out
    }
}

/// Classifies IPv4 and IPv6 addresses into exact IETF/RFC scope without guessing.
pub fn classify_ip_scope(ip: IpAddr) -> (String, String, bool) {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let scope = if v4.is_unspecified() {
                "unspecified"
            } else if v4.is_loopback() {
                "loopback"
            } else if v4.is_private() || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64) {
                "private"
            } else if v4.is_link_local() {
                "link_local"
            } else if v4.is_multicast() {
                "multicast"
            } else if v4.is_broadcast() {
                "broadcast"
            } else if (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)
                || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
                || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113)
            {
                "documentation"
            } else {
                "global"
            };
            ("IPv4".to_string(), scope.to_string(), scope == "global")
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            // Handle IPv4-mapped IPv6 addresses seamlessly
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                let (_, scope, is_glob) = classify_ip_scope(IpAddr::V4(mapped_v4));
                return ("IPv6".to_string(), scope, is_glob);
            }
            let scope = if v6.is_unspecified() {
                "unspecified"
            } else if v6.is_loopback() {
                "loopback"
            } else if (seg[0] & 0xfe00) == 0xfc00 {
                "private" // RFC 4193 Unique Local Address
            } else if (seg[0] & 0xffc0) == 0xfe80 {
                "link_local"
            } else if v6.is_multicast() {
                "multicast"
            } else if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                "documentation"
            } else {
                "global"
            };
            ("IPv6".to_string(), scope.to_string(), scope == "global")
        }
    }
}

/// Validates a two-letter ISO 3166-1 alpha-2 country code against the official ISO registry.
pub fn validate_iso3166_alpha2(code: &str) -> Option<String> {
    let upper = code.trim().to_ascii_uppercase();
    if upper.len() != 2 || !upper.chars().all(|c| c.is_ascii_uppercase()) {
        return None;
    }
    if iso_country_name(&upper).is_some() {
        Some(upper)
    } else {
        None
    }
}

/// Canonical ISO 3166-1 alpha-2 code to official English country/territory name registry.
pub fn iso_country_name(iso: &str) -> Option<&'static str> {
    match iso {
        "AD" => Some("Andorra"),
        "AE" => Some("United Arab Emirates"),
        "AF" => Some("Afghanistan"),
        "AG" => Some("Antigua and Barbuda"),
        "AI" => Some("Anguilla"),
        "AL" => Some("Albania"),
        "AM" => Some("Armenia"),
        "AO" => Some("Angola"),
        "AQ" => Some("Antarctica"),
        "AR" => Some("Argentina"),
        "AS" => Some("American Samoa"),
        "AT" => Some("Austria"),
        "AU" => Some("Australia"),
        "AW" => Some("Aruba"),
        "AX" => Some("Aland Islands"),
        "AZ" => Some("Azerbaijan"),
        "BA" => Some("Bosnia and Herzegovina"),
        "BB" => Some("Barbados"),
        "BD" => Some("Bangladesh"),
        "BE" => Some("Belgium"),
        "BF" => Some("Burkina Faso"),
        "BG" => Some("Bulgaria"),
        "BH" => Some("Bahrain"),
        "BI" => Some("Burundi"),
        "BJ" => Some("Benin"),
        "BL" => Some("Saint Barthelemy"),
        "BM" => Some("Bermuda"),
        "BN" => Some("Brunei"),
        "BO" => Some("Bolivia"),
        "BQ" => Some("Bonaire, Sint Eustatius and Saba"),
        "BR" => Some("Brazil"),
        "BS" => Some("Bahamas"),
        "BT" => Some("Bhutan"),
        "BV" => Some("Bouvet Island"),
        "BW" => Some("Botswana"),
        "BY" => Some("Belarus"),
        "BZ" => Some("Belize"),
        "CA" => Some("Canada"),
        "CC" => Some("Cocos Islands"),
        "CD" => Some("DR Congo"),
        "CF" => Some("Central African Republic"),
        "CG" => Some("Republic of the Congo"),
        "CH" => Some("Switzerland"),
        "CI" => Some("Cote d'Ivoire"),
        "CK" => Some("Cook Islands"),
        "CL" => Some("Chile"),
        "CM" => Some("Cameroon"),
        "CN" => Some("China"),
        "CO" => Some("Colombia"),
        "CR" => Some("Costa Rica"),
        "CU" => Some("Cuba"),
        "CV" => Some("Cabo Verde"),
        "CW" => Some("Curacao"),
        "CX" => Some("Christmas Island"),
        "CY" => Some("Cyprus"),
        "CZ" => Some("Czechia"),
        "DE" => Some("Germany"),
        "DJ" => Some("Djibouti"),
        "DK" => Some("Denmark"),
        "DM" => Some("Dominica"),
        "DO" => Some("Dominican Republic"),
        "DZ" => Some("Algeria"),
        "EC" => Some("Ecuador"),
        "EE" => Some("Estonia"),
        "EG" => Some("Egypt"),
        "EH" => Some("Western Sahara"),
        "ER" => Some("Eritrea"),
        "ES" => Some("Spain"),
        "ET" => Some("Ethiopia"),
        "FI" => Some("Finland"),
        "FJ" => Some("Fiji"),
        "FK" => Some("Falkland Islands"),
        "FM" => Some("Micronesia"),
        "FO" => Some("Faroe Islands"),
        "FR" => Some("France"),
        "GA" => Some("Gabon"),
        "GB" => Some("United Kingdom"),
        "GD" => Some("Grenada"),
        "GE" => Some("Georgia"),
        "GF" => Some("French Guiana"),
        "GG" => Some("Guernsey"),
        "GH" => Some("Ghana"),
        "GI" => Some("Gibraltar"),
        "GL" => Some("Greenland"),
        "GM" => Some("Gambia"),
        "GN" => Some("Guinea"),
        "GP" => Some("Guadeloupe"),
        "GQ" => Some("Equatorial Guinea"),
        "GR" => Some("Greece"),
        "GS" => Some("South Georgia"),
        "GT" => Some("Guatemala"),
        "GU" => Some("Guam"),
        "GW" => Some("Guinea-Bissau"),
        "GY" => Some("Guyana"),
        "HK" => Some("Hong Kong"),
        "HM" => Some("Heard Island and McDonald Islands"),
        "HN" => Some("Honduras"),
        "HR" => Some("Croatia"),
        "HT" => Some("Haiti"),
        "HU" => Some("Hungary"),
        "ID" => Some("Indonesia"),
        "IE" => Some("Ireland"),
        "IL" => Some("Israel"),
        "IM" => Some("Isle of Man"),
        "IN" => Some("India"),
        "IO" => Some("British Indian Ocean Territory"),
        "IQ" => Some("Iraq"),
        "IR" => Some("Iran"),
        "IS" => Some("Iceland"),
        "IT" => Some("Italy"),
        "JE" => Some("Jersey"),
        "JM" => Some("Jamaica"),
        "JO" => Some("Jordan"),
        "JP" => Some("Japan"),
        "KE" => Some("Kenya"),
        "KG" => Some("Kyrgyzstan"),
        "KH" => Some("Cambodia"),
        "KI" => Some("Kiribati"),
        "KM" => Some("Comoros"),
        "KN" => Some("Saint Kitts and Nevis"),
        "KP" => Some("North Korea"),
        "KR" => Some("South Korea"),
        "KW" => Some("Kuwait"),
        "KY" => Some("Cayman Islands"),
        "KZ" => Some("Kazakhstan"),
        "LA" => Some("Laos"),
        "LB" => Some("Lebanon"),
        "LC" => Some("Saint Lucia"),
        "LI" => Some("Liechtenstein"),
        "LK" => Some("Sri Lanka"),
        "LR" => Some("Liberia"),
        "LS" => Some("Lesotho"),
        "LT" => Some("Lithuania"),
        "LU" => Some("Luxembourg"),
        "LV" => Some("Latvia"),
        "LY" => Some("Libya"),
        "MA" => Some("Morocco"),
        "MC" => Some("Monaco"),
        "MD" => Some("Moldova"),
        "ME" => Some("Montenegro"),
        "MF" => Some("Saint Martin"),
        "MG" => Some("Madagascar"),
        "MH" => Some("Marshall Islands"),
        "MK" => Some("North Macedonia"),
        "ML" => Some("Mali"),
        "MM" => Some("Myanmar"),
        "MN" => Some("Mongolia"),
        "MO" => Some("Macao"),
        "MP" => Some("Northern Mariana Islands"),
        "MQ" => Some("Martinique"),
        "MR" => Some("Mauritania"),
        "MS" => Some("Montserrat"),
        "MT" => Some("Malta"),
        "MU" => Some("Mauritius"),
        "MV" => Some("Maldives"),
        "MW" => Some("Malawi"),
        "MX" => Some("Mexico"),
        "MY" => Some("Malaysia"),
        "MZ" => Some("Mozambique"),
        "NA" => Some("Namibia"),
        "NC" => Some("New Caledonia"),
        "NE" => Some("Niger"),
        "NF" => Some("Norfolk Island"),
        "NG" => Some("Nigeria"),
        "NI" => Some("Nicaragua"),
        "NL" => Some("Netherlands"),
        "NO" => Some("Norway"),
        "NP" => Some("Nepal"),
        "NR" => Some("Nauru"),
        "NU" => Some("Niue"),
        "NZ" => Some("New Zealand"),
        "OM" => Some("Oman"),
        "PA" => Some("Panama"),
        "PE" => Some("Peru"),
        "PF" => Some("French Polynesia"),
        "PG" => Some("Papua New Guinea"),
        "PH" => Some("Philippines"),
        "PK" => Some("Pakistan"),
        "PL" => Some("Poland"),
        "PM" => Some("Saint Pierre and Miquelon"),
        "PN" => Some("Pitcairn"),
        "PR" => Some("Puerto Rico"),
        "PS" => Some("Palestine"),
        "PT" => Some("Portugal"),
        "PW" => Some("Palau"),
        "PY" => Some("Paraguay"),
        "QA" => Some("Qatar"),
        "RE" => Some("Reunion"),
        "RO" => Some("Romania"),
        "RS" => Some("Serbia"),
        "RU" => Some("Russia"),
        "RW" => Some("Rwanda"),
        "SA" => Some("Saudi Arabia"),
        "SB" => Some("Solomon Islands"),
        "SC" => Some("Seychelles"),
        "SD" => Some("Sudan"),
        "SE" => Some("Sweden"),
        "SG" => Some("Singapore"),
        "SH" => Some("Saint Helena"),
        "SI" => Some("Slovenia"),
        "SJ" => Some("Svalbard and Jan Mayen"),
        "SK" => Some("Slovakia"),
        "SL" => Some("Sierra Leone"),
        "SM" => Some("San Marino"),
        "SN" => Some("Senegal"),
        "SO" => Some("Somalia"),
        "SR" => Some("Suriname"),
        "SS" => Some("South Sudan"),
        "ST" => Some("Sao Tome and Principe"),
        "SV" => Some("El Salvador"),
        "SX" => Some("Sint Maarten"),
        "SY" => Some("Syria"),
        "SZ" => Some("Eswatini"),
        "TC" => Some("Turks and Caicos Islands"),
        "TD" => Some("Chad"),
        "TF" => Some("French Southern Territories"),
        "TG" => Some("Togo"),
        "TH" => Some("Thailand"),
        "TJ" => Some("Tajikistan"),
        "TK" => Some("Tokelau"),
        "TL" => Some("Timor-Leste"),
        "TM" => Some("Turkmenistan"),
        "TN" => Some("Tunisia"),
        "TO" => Some("Tonga"),
        "TR" => Some("Turkey"),
        "TT" => Some("Trinidad and Tobago"),
        "TV" => Some("Tuvalu"),
        "TW" => Some("Taiwan"),
        "TZ" => Some("Tanzania"),
        "UA" => Some("Ukraine"),
        "UG" => Some("Uganda"),
        "UM" => Some("U.S. Minor Outlying Islands"),
        "US" => Some("United States"),
        "UY" => Some("Uruguay"),
        "UZ" => Some("Uzbekistan"),
        "VA" => Some("Vatican City"),
        "VC" => Some("Saint Vincent and the Grenadines"),
        "VE" => Some("Venezuela"),
        "VG" => Some("British Virgin Islands"),
        "VI" => Some("U.S. Virgin Islands"),
        "VN" => Some("Vietnam"),
        "VU" => Some("Vanuatu"),
        "WF" => Some("Wallis and Futuna"),
        "WS" => Some("Samoa"),
        "XK" => Some("Kosovo"),
        "YE" => Some("Yemen"),
        "YT" => Some("Mayotte"),
        "ZA" => Some("South Africa"),
        "ZM" => Some("Zambia"),
        "ZW" => Some("Zimbabwe"),
        _ => None,
    }
}

#[allow(dead_code)]
fn _keep_ip_imports() -> (Ipv4Addr, Ipv6Addr) {
    (Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ip_scope_classification_ipv4_and_ipv6() {
        let (v, s, g) = classify_ip_scope("127.0.0.1".parse().unwrap());
        assert_eq!((v.as_str(), s.as_str(), g), ("IPv4", "loopback", false));

        let (v, s, g) = classify_ip_scope("192.168.1.25".parse().unwrap());
        assert_eq!((v.as_str(), s.as_str(), g), ("IPv4", "private", false));

        let (v, s, g) = classify_ip_scope("100.64.12.1".parse().unwrap());
        assert_eq!((v.as_str(), s.as_str(), g), ("IPv4", "private", false));

        let (v, s, g) = classify_ip_scope("1.1.1.1".parse().unwrap());
        assert_eq!((v.as_str(), s.as_str(), g), ("IPv4", "global", true));

        let (v, s, g) = classify_ip_scope("2606:4700:4700::1111".parse().unwrap());
        assert_eq!((v.as_str(), s.as_str(), g), ("IPv6", "global", true));

        let (v, s, g) = classify_ip_scope("fe80::1".parse().unwrap());
        assert_eq!((v.as_str(), s.as_str(), g), ("IPv6", "link_local", false));

        let (v, s, g) = classify_ip_scope("fd00::1234".parse().unwrap());
        assert_eq!((v.as_str(), s.as_str(), g), ("IPv6", "private", false));
    }

    #[test]
    fn test_iso3166_validation_rejects_invalid_codes() {
        assert_eq!(validate_iso3166_alpha2("us").as_deref(), Some("US"));
        assert_eq!(validate_iso3166_alpha2("NP").as_deref(), Some("NP"));
        assert_eq!(validate_iso3166_alpha2("DE").as_deref(), Some("DE"));
        assert!(validate_iso3166_alpha2("ZZ").is_none());
        assert!(validate_iso3166_alpha2("USA").is_none());
        assert!(validate_iso3166_alpha2("--").is_none());
    }

    #[tokio::test]
    async fn test_private_ips_never_fabricate_geoip() {
        let dir = std::env::temp_dir().join("cybertrace-geoip-test");
        let engine = GeoIpEngine::new(&dir);
        let res = engine.lookup("10.10.1.5".parse().unwrap()).await;
        assert!(!res.is_global_routable);
        assert_eq!(res.scope, "private");
        assert!(res.country_iso.is_none());
        assert!(res.asn.is_none());
    }
}


/// One prefix of a country's address space with its originating autonomous system.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CountryNetwork {
    pub cidr: String,
    pub ip_version: String,
    pub prefix_len: u8,
    pub asn: Option<u32>,
    pub organization: Option<String>,
}

fn split_by_asn(asn_reader: Option<&Reader<Vec<u8>>>, net: IpNet) -> Vec<CountryNetwork> {
    let ver = if net.addr().is_ipv4() { "IPv4" } else { "IPv6" };
    let mk = |n: IpNet, asn: Option<u32>, org: Option<String>| CountryNetwork {
        cidr: n.to_string(),
        ip_version: ver.to_string(),
        prefix_len: n.prefix_len(),
        asn,
        organization: org.filter(|o| !o.trim().is_empty()),
    };
    let Some(reader) = asn_reader else {
        return vec![mk(net, None, None)];
    };
    let mut parts = Vec::new();
    if let Ok(query) = ipnetwork::IpNetwork::from_str(&net.to_string()) {
        if let Ok(iter) = reader.within::<MmdbAsnDoc>(query) {
            for item in iter.flatten() {
                if let Ok(sub) = IpNet::from_str(&item.ip_net.to_string()) {
                    parts.push(mk(sub, item.info.autonomous_system_number, item.info.autonomous_system_organization));
                }
            }
        }
    }
    if parts.is_empty() {
        // The whole block sits inside one (larger) ASN record, or has no ASN data at all.
        match reader.lookup::<MmdbAsnDoc>(net.addr()) {
            Ok(doc) => parts.push(mk(net, doc.autonomous_system_number, doc.autonomous_system_organization)),
            Err(_) => parts.push(mk(net, None, None)),
        }
    }
    parts
}
