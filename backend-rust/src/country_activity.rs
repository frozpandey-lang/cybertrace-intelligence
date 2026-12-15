//! Observed-traffic dossier for one country: every remote IP this host exchanged traffic with
//! whose network block is registered there, with reverse DNS names, the local IP:port and program
//! each one talked to, ASNs, security events and the raw flow log.
//!
//! Only traffic actually observed on this host is used. Country attribution is the GeoIP
//! registration of the remote network block, never the location of a person.

use crate::db::Database;
use crate::geoip::{iso_country_name, validate_iso3166_alpha2};
use crate::models::{ConnectionRecord, IpRecord, SecurityEvent};
use crate::rdns;
use anyhow::{bail, Result};
use chrono::Utc;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Default)]
pub struct ProgramRef {
    pub name: Option<String>,
    pub pid: Option<i64>,
    pub user: Option<String>,
    pub exe: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteHostActivity {
    pub ip: String,
    /// PTR record published by the address owner (hosting/CDN name, not necessarily the site).
    pub reverse_dns: Option<String>,
    pub asn_str: Option<String>,
    pub organization: Option<String>,
    pub network_range: Option<String>,
    pub reputation_status: Option<String>,
    pub risk_score: i32,
    pub threat_match_count: i64,
    pub flows: i64,
    pub inbound_flows: i64,
    pub outbound_flows: i64,
    pub bytes: i64,
    pub remote_ports: Vec<u16>,
    pub services: Vec<String>,
    /// Local endpoints on this host it talked to, as `ip:port`.
    pub local_endpoints: Vec<String>,
    pub programs: Vec<ProgramRef>,
    pub protocols: Vec<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub security_events: i64,
}

/// A local IP:port that remote hosts from this country connected *to* (inbound).
#[derive(Debug, Clone, Serialize)]
pub struct LocalTarget {
    pub local_ip: String,
    pub local_port: u16,
    pub service: Option<String>,
    pub program: Option<ProgramRef>,
    pub remote_ips: Vec<String>,
    pub flows: i64,
    pub bytes: i64,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AsnActivity {
    pub asn_str: String,
    pub organization: Option<String>,
    pub remote_ips: i64,
    pub flows: i64,
    pub bytes: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProgramActivity {
    pub program: ProgramRef,
    pub remote_ips: i64,
    pub flows: i64,
    pub bytes: i64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CountryActivitySummary {
    pub remote_ips: i64,
    pub flows: i64,
    pub inbound_flows: i64,
    pub outbound_flows: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub suspicious_ips: i64,
    pub security_events: i64,
    pub asns: i64,
    pub programs: i64,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryActivity {
    pub country_iso: String,
    pub country_name: String,
    pub range: String,
    pub generated_at: String,
    pub local_hostname: String,
    pub attribution_note: String,
    pub summary: CountryActivitySummary,
    pub remote_hosts: Vec<RemoteHostActivity>,
    pub inbound_targets: Vec<LocalTarget>,
    pub asns: Vec<AsnActivity>,
    pub programs: Vec<ProgramActivity>,
    pub security_events: Vec<SecurityEvent>,
    pub flows: Vec<ConnectionRecord>,
}

fn program_of(c: &ConnectionRecord) -> Option<ProgramRef> {
    (c.process_name.is_some() || c.process_user.is_some()).then(|| ProgramRef {
        name: c.process_name.clone(),
        pid: c.process_pid,
        user: c.process_user.clone(),
        exe: c.process_exe.clone(),
    })
}

fn push_unique<T: PartialEq>(v: &mut Vec<T>, x: T, cap: usize) {
    if v.len() < cap && !v.contains(&x) {
        v.push(x);
    }
}

pub async fn build_country_activity(
    db: &Database,
    iso_raw: &str,
    range_label: &str,
    since: Option<&str>,
    until: Option<&str>,
) -> Result<CountryActivity> {
    let Some(iso) = validate_iso3166_alpha2(iso_raw.trim()) else {
        bail!("Invalid ISO-3166-1 alpha-2 country code: {iso_raw}");
    };

    let all = db.list_connections(None, None, Some(&iso), since, until, 20_000).await?;
    // Keep flows whose *remote* end is registered in this country.
    let flows: Vec<ConnectionRecord> = all
        .into_iter()
        .filter(|c| {
            let remote_iso = if c.direction == "inbound" { &c.src_country_iso } else { &c.dst_country_iso };
            remote_iso.as_deref() == Some(iso.as_str())
        })
        .collect();

    let ip_records: HashMap<String, IpRecord> = db
        .list_ip_records(None, Some(&iso), None, 10_000)
        .await?
        .into_iter()
        .map(|r| (r.ip.clone(), r))
        .collect();

    let events: Vec<SecurityEvent> = db
        .list_security_events(None, None, None, since, 2_000)
        .await?
        .into_iter()
        .filter(|e| e.country_iso.as_deref() == Some(iso.as_str()))
        .collect();
    let mut events_per_ip: HashMap<String, i64> = HashMap::new();
    for e in &events {
        *events_per_ip.entry(e.primary_ip.clone()).or_insert(0) += 1;
        if let Some(p) = &e.peer_ip {
            *events_per_ip.entry(p.clone()).or_insert(0) += 1;
        }
    }

    let mut hosts: BTreeMap<String, RemoteHostActivity> = BTreeMap::new();
    let mut targets: BTreeMap<(String, u16), LocalTarget> = BTreeMap::new();
    let mut summary = CountryActivitySummary::default();
    let mut programs: BTreeMap<(Option<String>, Option<i64>, Option<String>), (ProgramRef, BTreeSet<String>, i64, i64)> =
        BTreeMap::new();

    for c in &flows {
        let inbound = c.direction == "inbound";
        let (rip, rport, lip, lport, rasn) = if inbound {
            (&c.src_ip, c.src_port, &c.dst_ip, c.dst_port, &c.src_asn)
        } else {
            (&c.dst_ip, c.dst_port, &c.src_ip, c.src_port, &c.dst_asn)
        };
        summary.flows += 1;
        if inbound {
            summary.inbound_flows += 1;
            summary.bytes_in += c.byte_count;
        } else {
            summary.outbound_flows += 1;
            summary.bytes_out += c.byte_count;
        }
        if summary.first_seen.as_deref().is_none_or(|f| c.observed_at.as_str() < f) {
            summary.first_seen = Some(c.observed_at.clone());
        }
        if summary.last_seen.as_deref().is_none_or(|l| c.observed_at.as_str() > l) {
            summary.last_seen = Some(c.observed_at.clone());
        }

        let rec = ip_records.get(rip);
        let h = hosts.entry(rip.clone()).or_insert_with(|| RemoteHostActivity {
            ip: rip.clone(),
            reverse_dns: None,
            asn_str: rec.and_then(|r| r.asn_str.clone()).or_else(|| rasn.clone()),
            organization: rec.and_then(|r| r.organization.clone().or_else(|| r.isp.clone())),
            network_range: rec.and_then(|r| r.network_range.clone()),
            reputation_status: rec.map(|r| r.reputation_status.clone()),
            risk_score: rec.map(|r| r.risk_score).unwrap_or(c.risk_score),
            threat_match_count: rec.map(|r| r.threat_match_count).unwrap_or(0),
            flows: 0,
            inbound_flows: 0,
            outbound_flows: 0,
            bytes: 0,
            remote_ports: Vec::new(),
            services: Vec::new(),
            local_endpoints: Vec::new(),
            programs: Vec::new(),
            protocols: Vec::new(),
            first_seen: c.observed_at.clone(),
            last_seen: c.observed_at.clone(),
            security_events: events_per_ip.get(rip).copied().unwrap_or(0),
        });
        h.flows += 1;
        if inbound {
            h.inbound_flows += 1;
        } else {
            h.outbound_flows += 1;
        }
        h.bytes += c.byte_count;
        // For outbound flows the remote port is the service; for inbound it is the local port.
        let svc_port = if inbound { lport } else { rport };
        push_unique(&mut h.remote_ports, rport, 24);
        if let Some(s) = rdns::service_name(svc_port, &c.protocol) {
            push_unique(&mut h.services, s.to_string(), 12);
        }
        push_unique(&mut h.local_endpoints, format!("{lip}:{lport}"), 24);
        push_unique(&mut h.protocols, c.protocol.clone(), 6);
        if let Some(p) = program_of(c) {
            if !h.programs.iter().any(|x| x.name == p.name && x.pid == p.pid) && h.programs.len() < 12 {
                h.programs.push(p.clone());
            }
            let e = programs
                .entry((p.name.clone(), p.pid, p.user.clone()))
                .or_insert_with(|| (p, BTreeSet::new(), 0, 0));
            e.1.insert(rip.clone());
            e.2 += 1;
            e.3 += c.byte_count;
        }
        if c.observed_at < h.first_seen {
            h.first_seen = c.observed_at.clone();
        }
        if c.observed_at > h.last_seen {
            h.last_seen = c.observed_at.clone();
        }

        if inbound {
            let t = targets.entry((lip.clone(), lport)).or_insert_with(|| LocalTarget {
                local_ip: lip.clone(),
                local_port: lport,
                service: rdns::service_name(lport, &c.protocol).map(str::to_string),
                program: program_of(c),
                remote_ips: Vec::new(),
                flows: 0,
                bytes: 0,
                first_seen: c.observed_at.clone(),
                last_seen: c.observed_at.clone(),
            });
            t.flows += 1;
            t.bytes += c.byte_count;
            push_unique(&mut t.remote_ips, rip.clone(), 50);
            if c.observed_at < t.first_seen {
                t.first_seen = c.observed_at.clone();
            }
            if c.observed_at > t.last_seen {
                t.last_seen = c.observed_at.clone();
            }
        }
    }

    // IPs recorded for this country without flows in the window are still listed.
    for (ip, r) in &ip_records {
        hosts.entry(ip.clone()).or_insert_with(|| RemoteHostActivity {
            ip: ip.clone(),
            reverse_dns: None,
            asn_str: r.asn_str.clone(),
            organization: r.organization.clone().or_else(|| r.isp.clone()),
            network_range: r.network_range.clone(),
            reputation_status: Some(r.reputation_status.clone()),
            risk_score: r.risk_score,
            threat_match_count: r.threat_match_count,
            flows: 0,
            inbound_flows: 0,
            outbound_flows: 0,
            bytes: 0,
            remote_ports: Vec::new(),
            services: Vec::new(),
            local_endpoints: Vec::new(),
            programs: Vec::new(),
            protocols: Vec::new(),
            first_seen: r.first_observed.clone(),
            last_seen: r.last_observed.clone(),
            security_events: events_per_ip.get(ip).copied().unwrap_or(0),
        });
    }

    let mut remote_hosts: Vec<RemoteHostActivity> = hosts.into_values().collect();
    remote_hosts.sort_by(|a, b| b.flows.cmp(&a.flows).then(b.bytes.cmp(&a.bytes)));

    // Reverse DNS for the busiest hosts (bounded wait; the rest fill in on later requests).
    let to_resolve: Vec<IpAddr> = remote_hosts.iter().take(300).filter_map(|h| h.ip.parse().ok()).collect();
    let names = rdns::lookup_many(&to_resolve, Duration::from_millis(2500)).await;
    for h in remote_hosts.iter_mut() {
        if let Ok(ip) = h.ip.parse::<IpAddr>() {
            h.reverse_dns = names.get(&ip).cloned();
        }
    }

    let mut asns: BTreeMap<String, AsnActivity> = BTreeMap::new();
    for h in &remote_hosts {
        let key = h.asn_str.clone().unwrap_or_else(|| "Unmapped ASN".to_string());
        let a = asns.entry(key.clone()).or_insert_with(|| AsnActivity {
            asn_str: key,
            organization: h.organization.clone(),
            remote_ips: 0,
            flows: 0,
            bytes: 0,
        });
        a.remote_ips += 1;
        a.flows += h.flows;
        a.bytes += h.bytes;
    }
    let mut asns: Vec<AsnActivity> = asns.into_values().collect();
    asns.sort_by(|a, b| b.flows.cmp(&a.flows));

    let mut programs: Vec<ProgramActivity> = programs
        .into_values()
        .map(|(program, ips, flows, bytes)| ProgramActivity { program, remote_ips: ips.len() as i64, flows, bytes })
        .collect();
    programs.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    let mut inbound_targets: Vec<LocalTarget> = targets.into_values().collect();
    inbound_targets.sort_by(|a, b| b.flows.cmp(&a.flows));

    summary.remote_ips = remote_hosts.len() as i64;
    summary.suspicious_ips = remote_hosts.iter().filter(|h| h.risk_score >= 30 || h.threat_match_count > 0).count() as i64;
    summary.security_events = events.len() as i64;
    summary.asns = asns.len() as i64;
    summary.programs = programs.len() as i64;

    let mut flow_log = flows;
    flow_log.truncate(1000);

    Ok(CountryActivity {
        country_name: iso_country_name(&iso).map(str::to_string).unwrap_or_else(|| iso.clone()),
        country_iso: iso,
        range: range_label.to_string(),
        generated_at: Utc::now().to_rfc3339(),
        local_hostname: crate::process_map::local_hostname(),
        attribution_note: "Country = GeoIP registration of the remote network block (DB-IP Lite). Hostnames are reverse-DNS (PTR) records published by the address owner; they name the server or hosting provider, not necessarily the website requested. Inbound flows are connections a remote host opened to this PC; they are not by themselves evidence of an attack.".to_string(),
        summary,
        remote_hosts,
        inbound_targets,
        asns,
        programs,
        security_events: events,
        flows: flow_log,
    })
}
