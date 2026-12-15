use crate::db::Database;
use crate::feeds::CidrThreatIndex;
use crate::geoip::GeoIpEngine;
use crate::models::*;
use anyhow::{anyhow, Result};
use chrono::Utc;
use ipnet::IpNet;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Instant;

/// Collects `AnalysisStep`s when an investigation asks for a trace.
#[derive(Default)]
pub struct Trace(pub Option<Vec<AnalysisStep>>);

impl Trace {
    fn push(&mut self, t0: Instant, module: &str, function: &str, description: &str, result: String, status: &str) {
        if let Some(v) = self.0.as_mut() {
            v.push(AnalysisStep {
                step: v.len() as u32 + 1,
                module: module.to_string(),
                function: function.to_string(),
                description: description.to_string(),
                result,
                status: status.to_string(),
                duration_us: t0.elapsed().as_micros() as u64,
            });
        }
    }
}

#[derive(Clone)]
pub struct IpIntelligenceEngine {
    pub db: Database,
    pub geoip: GeoIpEngine,
    pub cidr_index: CidrThreatIndex,
}

#[derive(Debug, Default, Clone)]
pub struct TrafficDelta {
    pub protocol: String,
    pub direction: String, // "inbound" | "outbound" | "internal"
    pub packets: i64,
    pub bytes: i64,
    pub behavioral_anomaly_bonus: i32,
    pub behavioral_reason: Option<String>,
}

impl IpIntelligenceEngine {
    pub fn new(db: Database, geoip: GeoIpEngine, cidr_index: CidrThreatIndex) -> Self {
        Self {
            db,
            geoip,
            cidr_index,
        }
    }

    /// Evaluates or updates full IP intelligence for an observed or queried IPv4/IPv6 address.
    pub async fn evaluate_ip(
        &self,
        ip_str: &str,
        delta: Option<TrafficDelta>,
        persist: bool,
    ) -> Result<(IpRecord, Vec<ThreatIndicator>, Option<IpPolicy>)> {
        self.evaluate_ip_traced(ip_str, delta, persist, &mut Trace::default()).await
    }

    /// `evaluate_ip` that also records each step into `trace` (used by investigations).
    pub async fn evaluate_ip_traced(
        &self,
        ip_str: &str,
        delta: Option<TrafficDelta>,
        persist: bool,
        trace: &mut Trace,
    ) -> Result<(IpRecord, Vec<ThreatIndicator>, Option<IpPolicy>)> {
        let t = Instant::now();
        let ip = IpAddr::from_str(ip_str.trim())
            .map_err(|_| anyhow!("Invalid IPv4 or IPv6 address: {ip_str}"))?;
        let canonical_ip = ip.to_string();
        let now = Utc::now().to_rfc3339();
        trace.push(t, "intel.rs", "IpAddr::from_str", "Parses and canonicalises the IPv4/IPv6 address.",
            format!("{} -> {} ({})", ip_str.trim(), canonical_ip, if ip.is_ipv4() { "IPv4" } else { "IPv6" }), "ok");

        let t = Instant::now();
        let geo = self.geoip.lookup(ip).await;
        trace.push(t, "geoip.rs", "GeoIpEngine::lookup",
            "Classifies the RFC address scope, then reads the DB-IP Lite Country, City and ASN MMDB files (lock-free hot-reloaded readers).",
            format!(
                "scope={}, routable={}, country={}, region={}, city={}, asn={}, org={}, range={}",
                geo.scope,
                geo.is_global_routable,
                geo.country_iso.clone().unwrap_or_else(|| "unmapped".into()),
                geo.region.clone().unwrap_or_else(|| "unmapped".into()),
                geo.city.clone().unwrap_or_else(|| "unmapped".into()),
                geo.asn_str.clone().unwrap_or_else(|| "unmapped".into()),
                geo.organization.clone().unwrap_or_else(|| "-".into()),
                geo.network_range.clone().unwrap_or_else(|| "-".into()),
            ),
            if geo.data_sources.is_empty() { "no_data" } else { "ok" });

        let t = Instant::now();
        let existing = self.db.get_ip_record(&canonical_ip).await?;
        trace.push(t, "db.rs", "Database::get_ip_record", "Loads the stored traffic profile for this IP.",
            match &existing {
                Some(e) => format!("first seen {}, {} connections, {} bytes", e.first_observed, e.total_connections, e.total_bytes),
                None => "no stored profile (never observed on this host)".to_string(),
            },
            if existing.is_some() { "ok" } else { "no_data" });

        // Match exact indicators + CIDR netblock indicators
        let t = Instant::now();
        let mut indicators = self.db.find_exact_threat_indicators(&canonical_ip).await?;
        trace.push(t, "db.rs", "Database::find_exact_threat_indicators",
            "Looks up the exact address in all active threat-feed indicators.",
            format!("{} exact indicator(s){}", indicators.len(),
                if indicators.is_empty() { String::new() } else {
                    format!(": {}", indicators.iter().map(|i| i.source_name.as_str()).collect::<Vec<_>>().join(", "))
                }),
            if indicators.is_empty() { "ok" } else { "match" });
        let t = Instant::now();
        let cidr_matches = self.cidr_index.match_ip(ip).await;
        trace.push(t, "feeds.rs", "CidrThreatIndex::match_ip",
            "Checks the in-memory CIDR radix index of blocklisted netblocks (Spamhaus DROP, FireHOL, ...).",
            if cidr_matches.is_empty() { "no netblock contains this address".to_string() } else {
                format!("inside {}", cidr_matches.iter().map(|c| format!("{} ({})", c.indicator, c.source_name)).collect::<Vec<_>>().join(", "))
            },
            if cidr_matches.is_empty() { "ok" } else { "match" });
        for cm in cidr_matches {
            if !indicators
                .iter()
                .any(|x| x.indicator == cm.indicator && x.source_id == cm.source_id)
            {
                indicators.push(cm);
            }
        }

        // Check internal allowlist / blocklist policies (exact IP or CIDR)
        let t = Instant::now();
        let policies = self.db.list_ip_policies().await?;
        let matched_policy = match_ip_policy(ip, &policies);
        trace.push(t, "intel.rs", "match_ip_policy",
            "Applies analyst allowlist / blocklist entries (exact IP or CIDR).",
            match &matched_policy {
                Some(p) => format!("{} via {} — {}", p.list_type, p.target, p.reason),
                None => format!("no match among {} policies", policies.len()),
            },
            if matched_policy.is_some() { "match" } else { "ok" });

        // Merge traffic & protocol statistics
        let first_observed = existing
            .as_ref()
            .map(|e| e.first_observed.clone())
            .unwrap_or_else(|| now.clone());
        let mut total_connections = existing.as_ref().map(|e| e.total_connections).unwrap_or(0);
        let mut inbound_connections = existing.as_ref().map(|e| e.inbound_connections).unwrap_or(0);
        let mut outbound_connections = existing.as_ref().map(|e| e.outbound_connections).unwrap_or(0);
        let mut inbound_bytes = existing.as_ref().map(|e| e.inbound_bytes).unwrap_or(0);
        let mut outbound_bytes = existing.as_ref().map(|e| e.outbound_bytes).unwrap_or(0);
        let mut proto_dist = existing
            .as_ref()
            .map(|e| e.protocol_distribution.clone())
            .unwrap_or_default();

        if let Some(d) = &delta {
            total_connections += 1;
            if d.direction == "inbound" {
                inbound_connections += 1;
                inbound_bytes += d.bytes.max(0);
            } else {
                outbound_connections += 1;
                outbound_bytes += d.bytes.max(0);
            }
            *proto_dist.entry(d.protocol.clone()).or_insert(0) += 1;
        }
        let total_bytes = inbound_bytes + outbound_bytes;

        // Build attribution sources
        let mut source_set: BTreeSet<String> = BTreeSet::new();
        for s in &geo.data_sources {
            source_set.insert(s.clone());
        }
        for ind in &indicators {
            source_set.insert(ind.source_name.clone());
        }
        if delta.is_some() || total_connections > 0 {
            source_set.insert("CyberTrace Network Telemetry".to_string());
        }
        if let Some(pol) = &matched_policy {
            source_set.insert(format!("Internal Policy ({})", pol.list_type));
        }

        // Compute nuanced reputation & explainable 0..100 risk score
        let t = Instant::now();
        let (reputation_status, risk_score, risk_factors) = compute_reputation_and_risk(
            &geo.scope,
            geo.is_global_routable,
            !geo.data_sources.is_empty(),
            total_connections,
            &indicators,
            matched_policy.as_ref(),
            delta.as_ref(),
        );
        trace.push(t, "intel.rs", "compute_reputation_and_risk",
            "Explainable reputation state machine and itemised 0-100 risk score.",
            format!("reputation={}, risk={}/100{}", reputation_status, risk_score,
                if risk_factors.is_empty() { String::new() } else {
                    format!(" [{}]", risk_factors.iter().map(|f| format!("{} {:+}", f.code, f.weight)).collect::<Vec<_>>().join(", "))
                }),
            if risk_score >= 30 { "match" } else { "ok" });

        let record = IpRecord {
            ip: canonical_ip,
            ip_version: geo.ip_version,
            scope: geo.scope,
            country_iso: geo.country_iso,
            country_name: geo.country_name,
            region: geo.region,
            city: geo.city,
            latitude: geo.latitude,
            longitude: geo.longitude,
            asn: geo.asn,
            asn_str: geo.asn_str,
            isp: geo.isp,
            organization: geo.organization,
            network_range: geo.network_range,
            first_observed,
            last_observed: now.clone(),
            total_connections,
            inbound_connections,
            outbound_connections,
            inbound_bytes,
            outbound_bytes,
            total_bytes,
            protocol_distribution: proto_dist,
            reputation_status,
            risk_score,
            risk_factors,
            threat_match_count: indicators.len() as i64,
            data_sources: source_set.into_iter().collect(),
            geo_dataset_version: geo.country_dataset_version.or(geo.asn_dataset_version),
            last_updated: now,
        };

        if persist {
            let t = Instant::now();
            self.db.upsert_ip_record(&record).await?;
            trace.push(t, "db.rs", "Database::upsert_ip_record", "Persists the refreshed IP profile.",
                "saved".to_string(), "ok");
        }

        Ok((record, indicators, matched_policy))
    }

    /// Produces a full forensic IP investigation dossier with explicit verification notes for unavailable fields.
    pub async fn investigate_ip(&self, ip_str: &str) -> Result<IpInvestigationDetail> {
        let mut trace = Trace(Some(Vec::new()));
        let (record, matched_indicators, policy_match) =
            self.evaluate_ip_traced(ip_str, None, true, &mut trace).await?;

        let t = Instant::now();
        let recent_connections = self
            .db
            .list_connections(Some(&record.ip), None, None, None, None, 200)
            .await?;
        trace.push(t, "db.rs", "Database::list_connections",
            "Loads the most recent flows (up to 200) where this IP is source or destination.",
            format!("{} flow record(s)", recent_connections.len()),
            if recent_connections.is_empty() { "no_data" } else { "ok" });
        let t = Instant::now();
        let security_events = self
            .db
            .list_security_events(Some(&record.ip), None, None, None, 50)
            .await?;
        trace.push(t, "db.rs", "Database::list_security_events",
            "Loads correlated security events raised by correlator.rs for this IP.",
            format!("{} event(s)", security_events.len()),
            if security_events.is_empty() { "ok" } else { "match" });

        // Which programs on this host talked to the IP.
        let t = Instant::now();
        let mut procs: BTreeMap<(Option<i64>, Option<String>, Option<String>), LocalProcessSummary> = BTreeMap::new();
        for c in &recent_connections {
            if c.process_pid.is_none() && c.process_user.is_none() {
                continue;
            }
            let remote_is_src = c.src_ip == record.ip;
            let (local_port, remote_port) = if remote_is_src { (c.dst_port, c.src_port) } else { (c.src_port, c.dst_port) };
            let e = procs
                .entry((c.process_pid, c.process_name.clone(), c.process_user.clone()))
                .or_insert_with(|| LocalProcessSummary {
                    pid: c.process_pid,
                    name: c.process_name.clone(),
                    exe: c.process_exe.clone(),
                    cmdline: c.process_cmdline.clone(),
                    user: c.process_user.clone(),
                    connections: 0,
                    bytes: 0,
                    local_ports: Vec::new(),
                    remote_ports: Vec::new(),
                    first_seen: c.observed_at.clone(),
                    last_seen: c.observed_at.clone(),
                });
            e.connections += 1;
            e.bytes += c.byte_count;
            if !e.local_ports.contains(&local_port) && e.local_ports.len() < 20 {
                e.local_ports.push(local_port);
            }
            if !e.remote_ports.contains(&remote_port) && e.remote_ports.len() < 20 {
                e.remote_ports.push(remote_port);
            }
            if c.observed_at < e.first_seen {
                e.first_seen = c.observed_at.clone();
            }
            if c.observed_at > e.last_seen {
                e.last_seen = c.observed_at.clone();
            }
        }
        let mut local_processes: Vec<LocalProcessSummary> = procs.into_values().collect();
        local_processes.sort_by(|a, b| b.connections.cmp(&a.connections));
        trace.push(t, "process_map.rs", "ProcessResolver::resolve (aggregated)",
            "Maps each kernel socket inode to the owning program via /proc/<pid>/fd; uid comes from NETLINK_SOCK_DIAG.",
            if local_processes.is_empty() { "no local process attribution recorded for these flows".to_string() } else {
                local_processes.iter().take(6).map(|p| format!("{} (pid {}, user {})",
                    p.name.clone().unwrap_or_else(|| "unknown program".into()),
                    p.pid.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
                    p.user.clone().unwrap_or_else(|| "-".into()))).collect::<Vec<_>>().join(", ")
            },
            if local_processes.is_empty() { "no_data" } else { "ok" });

        // Build hourly/bucketed historical activity from observed connections
        let mut bucket_map: BTreeMap<String, TimelineBucket> = BTreeMap::new();
        for c in &recent_connections {
            let key = if c.observed_at.len() >= 16 {
                format!("{}:00Z", &c.observed_at[..16])
            } else {
                c.observed_at.clone()
            };
            let entry = bucket_map.entry(key.clone()).or_insert_with(|| TimelineBucket {
                bucket: key,
                connections: 0,
                inbound_bytes: 0,
                outbound_bytes: 0,
                events: 0,
            });
            entry.connections += 1;
            if c.direction == "inbound" {
                entry.inbound_bytes += c.byte_count;
            } else {
                entry.outbound_bytes += c.byte_count;
            }
        }
        for ev in &security_events {
            let key = if ev.created_at.len() >= 16 {
                format!("{}:00Z", &ev.created_at[..16])
            } else {
                ev.created_at.clone()
            };
            let entry = bucket_map.entry(key.clone()).or_insert_with(|| TimelineBucket {
                bucket: key,
                connections: 0,
                inbound_bytes: 0,
                outbound_bytes: 0,
                events: 0,
            });
            entry.events += 1;
        }

        let mut verification_notes = Vec::new();
        if record.scope != "global" {
            verification_notes.push(format!(
                "Address belongs to non-global '{}' RFC scope; public GeoIP and ASN geolocation do not apply.",
                record.scope
            ));
        } else {
            if record.country_iso.is_none() {
                verification_notes.push(
                    "Country location unverified: GeoIP MMDB has not yet mapped this prefix or initial synchronization is pending.".to_string(),
                );
            }
            if record.region.is_none() && record.city.is_none() {
                verification_notes.push(if self.geoip.city_loaded().await {
                    "Region and City not mapped for this prefix in DB-IP City Lite (left blank, never guessed).".to_string()
                } else {
                    "Region and City pending: DB-IP City Lite MMDB has not finished its first synchronization (left blank, never guessed).".to_string()
                });
            } else {
                verification_notes.push(
                    "Region, City and coordinates come from DB-IP City Lite and are approximate (often the ISP's point of presence, not the device's physical location).".to_string(),
                );
            }
            if record.asn.is_none() {
                verification_notes.push(
                    "ASN / Organization unverified in current ASN MMDB snapshot.".to_string(),
                );
            }
        }
        if !matched_indicators.is_empty() {
            verification_notes.push(
                "Public threat feed match reflects historical or community-reported malicious activity (e.g., shared cloud/VPN/compromised host) and is not standalone proof that current packets are malicious.".to_string(),
            );
        }

        let t = Instant::now();
        let reverse_dns = match record.ip.parse::<IpAddr>() {
            Ok(ip) => crate::rdns::lookup_many(&[ip], std::time::Duration::from_millis(2500)).await.remove(&ip),
            Err(_) => None,
        };
        trace.push(t, "rdns.rs", "rdns::lookup_many",
            "Reverse DNS (PTR) lookup through the system resolver, cached 6 h.",
            reverse_dns.clone().unwrap_or_else(|| "no PTR record published (or lookup still pending)".to_string()),
            if reverse_dns.is_some() { "ok" } else { "no_data" });

        Ok(IpInvestigationDetail {
            reverse_dns,
            record,
            matched_indicators,
            recent_connections,
            security_events,
            policy_match,
            historical_timeline: bucket_map.into_values().collect(),
            verification_notes,
            local_hostname: crate::process_map::local_hostname(),
            local_processes,
            analysis_trace: trace.0.unwrap_or_default(),
        })
    }
}

pub fn match_ip_policy(ip: IpAddr, policies: &[IpPolicy]) -> Option<IpPolicy> {
    for pol in policies {
        if let Ok(exact) = IpAddr::from_str(pol.target.trim()) {
            if exact == ip {
                return Some(pol.clone());
            }
        } else if let Ok(net) = IpNet::from_str(pol.target.trim()) {
            if net.contains(&ip) {
                return Some(pol.clone());
            }
        }
    }
    None
}

fn compute_reputation_and_risk(
    scope: &str,
    is_global: bool,
    has_geo_context: bool,
    total_connections: i64,
    indicators: &[ThreatIndicator],
    policy: Option<&IpPolicy>,
    delta: Option<&TrafficDelta>,
) -> (String, i32, Vec<RiskFactor>) {
    let mut factors = Vec::new();

    if !is_global {
        factors.push(RiskFactor {
            code: "LOCAL_RFC_SCOPE".to_string(),
            weight: 0,
            description: format!("Non-global '{}' address scope", scope),
            source: "RFC Address Classifier".to_string(),
        });
        return ("local_scope".to_string(), 0, factors);
    }

    if let Some(pol) = policy {
        if pol.list_type == "allowlist" {
            factors.push(RiskFactor {
                code: "INTERNAL_ALLOWLIST".to_string(),
                weight: -80,
                description: format!("Matched internal allowlist policy: {}", pol.reason),
                source: format!("Policy by {}", pol.created_by),
            });
            return ("allowlisted".to_string(), 0, factors);
        }
        if pol.list_type == "blocklist" {
            factors.push(RiskFactor {
                code: "INTERNAL_BLOCKLIST".to_string(),
                weight: 95,
                description: format!("Matched confirmed internal blocklist: {}", pol.reason),
                source: format!("Policy by {}", pol.created_by),
            });
            return ("confirmed_blocklisted".to_string(), 98, factors);
        }
    }

    let mut score: i32 = 0;
    let mut distinct_sources = BTreeSet::new();

    for (idx, ind) in indicators.iter().enumerate() {
        distinct_sources.insert(ind.source_id.clone());
        let base_weight = match ind.threat_category.as_str() {
            "hijacked_netblock" => 72,
            "botnet_c2" | "ssl_c2" => 68,
            "malware_distribution" => 62,
            "compromised_host" => 48,
            _ => 42,
        };
        // First indicator contributes full calibrated weight; corroborating sources add incremental boost
        let weight = if idx == 0 {
            (base_weight * ind.confidence) / 100
        } else {
            14
        };
        score += weight;
        factors.push(RiskFactor {
            code: format!("FEED_{}", ind.threat_category.to_ascii_uppercase()),
            weight,
            description: format!(
                "Listed in {} ({}) [indicator {}]",
                ind.source_name, ind.threat_category, ind.indicator
            ),
            source: ind.source_name.clone(),
        });
    }

    if distinct_sources.len() >= 2 {
        factors.push(RiskFactor {
            code: "MULTI_SOURCE_CORROBORATION".to_string(),
            weight: 12,
            description: format!(
                "Corroborated across {} independent threat feeds",
                distinct_sources.len()
            ),
            source: "CyberTrace Correlation Engine".to_string(),
        });
        score += 12;
    }

    if let Some(d) = delta {
        if d.behavioral_anomaly_bonus > 0 {
            let bonus = d.behavioral_anomaly_bonus.min(45);
            score += bonus;
            factors.push(RiskFactor {
                code: "BEHAVIORAL_ANOMALY".to_string(),
                weight: bonus,
                description: d
                    .behavioral_reason
                    .clone()
                    .unwrap_or_else(|| "Abnormal network traffic pattern detected".to_string()),
                source: "CyberTrace Network Monitor".to_string(),
            });
        }
    }

    score = score.clamp(0, 96); // Reserve 97..100 for analyst-confirmed blocklisted indicators

    let reputation = if !indicators.is_empty() && (score >= 60 || distinct_sources.len() >= 2) {
        "feed_matched"
    } else if score >= 25 || !indicators.is_empty() {
        "suspicious"
    } else if total_connections > 0 || has_geo_context {
        // Explicitly distinguish observed with zero known threat matches from unknown!
        "observed_no_indicators"
    } else {
        "unknown"
    };

    (reputation.to_string(), score, factors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use uuid::Uuid;

    #[tokio::test]
    async fn test_nuanced_reputation_distinguishes_unknown_observed_and_feed_matched() {
        let db = Database::connect_sqlite_in_memory().await.unwrap();
        let geo = GeoIpEngine::new(&std::env::temp_dir().join("ct-intel-test"));
        let cidr = CidrThreatIndex::new();
        let engine = IpIntelligenceEngine::new(db.clone(), geo, cidr);

        // 1. Unobserved IP before GeoIP MMDB is loaded -> "unknown" (never falsely marked "clean")
        let (rec_unknown, _, _) = engine.evaluate_ip("93.184.216.34", None, false).await.unwrap();
        assert_eq!(rec_unknown.reputation_status, "unknown");
        assert_eq!(rec_unknown.risk_score, 0);

        // 2. Observed on network with zero threat indicators -> "observed_no_indicators"
        let (rec_obs, _, _) = engine
            .evaluate_ip(
                "1.1.1.1",
                Some(TrafficDelta {
                    protocol: "DNS".to_string(),
                    direction: "outbound".to_string(),
                    packets: 2,
                    bytes: 180,
                    behavioral_anomaly_bonus: 0,
                    behavioral_reason: None,
                }),
                true,
            )
            .await
            .unwrap();
        assert_eq!(rec_obs.reputation_status, "observed_no_indicators");

        // 3. Feed-matched IP -> "feed_matched" with explainable factors, capped below confirmed_blocklisted
        let ind = ThreatIndicator {
            id: Uuid::new_v4().to_string(),
            indicator: "198.54.117.200".to_string(),
            indicator_type: "ip".to_string(),
            ip_version: Some("IPv4".to_string()),
            source_id: "feed-feodo-tracker".to_string(),
            source_name: "Abuse.ch Feodo Tracker Botnet C2".to_string(),
            threat_category: "botnet_c2".to_string(),
            malware_family: Some("Emotet".to_string()),
            confidence: 95,
            severity: "high".to_string(),
            first_seen: "2026-12-10T00:00:00Z".to_string(),
            last_seen: "2026-12-14T00:00:00Z".to_string(),
            source_reported_at: None,
            sighting_count: 1,
            tags: vec![],
            reference_url: None,
            raw_attribution: "abuse.ch".to_string(),
            record_hash: "h1".to_string(),
            is_active: true,
        };
        db.upsert_threat_indicators(&[ind]).await.unwrap();

        let (rec_feed, matches, _) = engine.evaluate_ip("198.54.117.200", None, true).await.unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(rec_feed.reputation_status, "feed_matched");
        assert!(rec_feed.risk_score >= 60 && rec_feed.risk_score <= 96);
        assert!(!rec_feed.risk_factors.is_empty());
    }
}
