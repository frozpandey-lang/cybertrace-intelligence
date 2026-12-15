use crate::db::Database;
use crate::geoip::classify_ip_scope;
use crate::intel::{IpIntelligenceEngine, TrafficDelta};
use crate::models::*;
use crate::detection::{BehavioralAnomaly, DetectionEngine};
use crate::monitor::{MonitorMetrics, ObservedPacketEvent};
use anyhow::Result;
use chrono::{Duration as ChronoDuration, Utc};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc};
use tracing::warn;
use uuid::Uuid;

#[derive(Clone)]
pub struct CorrelationEngine {
    pub db: Database,
    pub intel: IpIntelligenceEngine,
    pub live_tx: broadcast::Sender<LiveStreamEvent>,
}

impl CorrelationEngine {
    pub fn new(
        db: Database,
        intel: IpIntelligenceEngine,
        live_tx: broadcast::Sender<LiveStreamEvent>,
    ) -> Self {
        Self { db, intel, live_tx }
    }

    /// Consumes observed packets/flows from the bounded monitoring queue, correlates against GeoIP,
    /// ASN, public threat intelligence feeds, internal allowlists/blocklists, and behavioral trackers,
    /// and emits explainable findings without blocking capture.
    pub fn spawn_pipeline(
        self,
        mut rx: mpsc::Receiver<ObservedPacketEvent>,
        metrics: Arc<MonitorMetrics>,
    ) {
        tokio::spawn(async move {
            let mut detection = DetectionEngine::default();
            while let Some(obs) = rx.recv().await {
                metrics.flows_processed.fetch_add(1, Ordering::Relaxed);
                let anomalies = detection.observe(&obs);
                if let Err(err) = self.process_observed_event(obs, anomalies).await {
                    warn!("Correlation pipeline warning: {err}");
                }
            }
        });
    }

    pub async fn process_observed_event(
        &self,
        obs: ObservedPacketEvent,
        anomalies: Vec<BehavioralAnomaly>,
    ) -> Result<()> {
        if let Some(sample) = &obs.sample {
            let _ = self.db.insert_packet_sample(sample).await;
        }

        // Choose primary external IP to correlate (or src_ip for internal traffic)
        let (_, _, src_global) = classify_ip_scope(obs.src_ip);
        let (_, _, dst_global) = classify_ip_scope(obs.dst_ip);

        let (primary_ip, peer_ip, primary_dir) = match (src_global, dst_global) {
            (true, false) => (obs.src_ip, obs.dst_ip, "inbound"),
            (false, true) => (obs.dst_ip, obs.src_ip, "outbound"),
            _ => (obs.dst_ip, obs.src_ip, obs.direction.as_str()),
        };

        let delta = TrafficDelta {
            protocol: obs.protocol.clone(),
            direction: primary_dir.to_string(),
            packets: obs.packet_count,
            bytes: obs.byte_count,
            // Strongest pattern drives the score; every reason stays visible in the explanation.
            behavioral_anomaly_bonus: anomalies.iter().map(|a| a.bonus_score).max().unwrap_or(0),
            behavioral_reason: (!anomalies.is_empty()).then(|| {
                anomalies.iter().map(|a| a.reason.as_str()).collect::<Vec<_>>().join("; ")
            }),
        };

        let (primary_rec, matched_indicators, matched_policy) = self
            .intel
            .evaluate_ip(&primary_ip.to_string(), Some(delta), true)
            .await?;

        // Also enrich peer IP if global and distinct
        let peer_geo = self.intel.geoip.lookup(peer_ip).await;

        let (src_country, src_asn, dst_country, dst_asn) = if primary_ip == obs.src_ip {
            (
                primary_rec.country_iso.clone(),
                primary_rec.asn_str.clone(),
                peer_geo.country_iso,
                peer_geo.asn_str,
            )
        } else {
            (
                peer_geo.country_iso,
                peer_geo.asn_str,
                primary_rec.country_iso.clone(),
                primary_rec.asn_str.clone(),
            )
        };

        let is_suspicious = primary_rec.risk_score >= 30 || !anomalies.is_empty();
        let conn = ConnectionRecord {
            id: Uuid::new_v4().to_string(),
            observed_at: obs.observed_at.clone(),
            interface_name: obs.interface_name.clone(),
            capture_mode: obs.capture_mode.clone(),
            src_ip: obs.src_ip.to_string(),
            src_port: obs.src_port,
            src_country_iso: src_country,
            src_asn,
            dst_ip: obs.dst_ip.to_string(),
            dst_port: obs.dst_port,
            dst_country_iso: dst_country,
            dst_asn,
            ip_version: obs.ip_version.clone(),
            protocol: obs.protocol.clone(),
            direction: obs.direction.clone(),
            tcp_flags: obs.tcp_flags.clone(),
            icmp_type: obs.icmp_type,
            icmp_code: obs.icmp_code,
            dns_qname: obs.dns_qname.clone(),
            dns_qtype: obs.dns_qtype.clone(),
            dns_rcode: obs.dns_rcode.clone(),
            packet_count: obs.packet_count,
            byte_count: obs.byte_count,
            connection_state: obs.connection_state.clone(),
            risk_score: primary_rec.risk_score,
            is_suspicious,
            process_pid: obs.process.as_ref().and_then(|p| p.pid).map(i64::from),
            process_name: obs.process.as_ref().and_then(|p| p.name.clone()),
            process_exe: obs.process.as_ref().and_then(|p| p.exe.clone()),
            process_cmdline: obs.process.as_ref().and_then(|p| p.cmdline.clone()),
            process_user: obs.process.as_ref().and_then(|p| p.user.clone()),
        };

        self.db.insert_connection_record(&conn).await?;
        let _ = self.live_tx.send(LiveStreamEvent::Connection(conn.clone()));

        // Skip alerting if internal allowlist explicitly permits this IP
        if matched_policy.as_ref().map(|p| p.list_type.as_str()) == Some("allowlist") {
            return Ok(());
        }

        // One finding for the feed / blocklist match, plus one per behavioural pattern, so a
        // brute-force run from a feed-listed IP is not hidden behind the feed alert.
        let mut findings = Vec::new();
        if let Some(ev) = self
            .build_explainable_finding(
                &primary_rec,
                &peer_ip.to_string(),
                &obs,
                &matched_indicators,
                matched_policy.as_ref(),
                None,
            )
            .await?
        {
            findings.push(ev);
        }
        for anom in &anomalies {
            if let Some(ev) = self
                .build_explainable_finding(
                    &primary_rec,
                    &peer_ip.to_string(),
                    &obs,
                    &matched_indicators,
                    matched_policy.as_ref(),
                    Some(anom),
                )
                .await?
            {
                findings.push(ev);
            }
        }

        // Cooldown check (avoid duplicate open alert storm for same IP & event_type within 10 minutes)
        let cooldown_since = (Utc::now() - ChronoDuration::minutes(10)).to_rfc3339();
        for ev in findings {
            if !self
                .db
                .has_recent_open_event(&ev.primary_ip, &ev.event_type, &cooldown_since)
                .await?
            {
                self.db.insert_security_event(&ev).await?;
                let _ = self.live_tx.send(LiveStreamEvent::SecurityAlert(ev));
            }
        }

        Ok(())
    }

    async fn build_explainable_finding(
        &self,
        ip_rec: &IpRecord,
        peer_ip: &str,
        obs: &ObservedPacketEvent,
        indicators: &[ThreatIndicator],
        policy: Option<&IpPolicy>,
        anomaly: Option<&BehavioralAnomaly>,
    ) -> Result<Option<SecurityEvent>> {
        let is_blocklisted = policy.map(|p| p.list_type.as_str()) == Some("blocklist");
        if !is_blocklisted && indicators.is_empty() && anomaly.is_none() {
            return Ok(None);
        }

        let now = Utc::now().to_rfc3339();
        let related: Vec<String> = self
            .db
            .list_security_events(Some(&ip_rec.ip), None, None, None, 5)
            .await?
            .into_iter()
            .map(|e| e.id)
            .collect();

        let matched_sources: Vec<MatchedSourceInfo> = indicators
            .iter()
            .map(|i| MatchedSourceInfo {
                source_id: i.source_id.clone(),
                source_name: i.source_name.clone(),
                indicator: i.indicator.clone(),
                indicator_type: i.indicator_type.clone(),
                category: i.threat_category.clone(),
                malware_family: i.malware_family.clone(),
                first_seen: i.first_seen.clone(),
                last_seen: i.last_seen.clone(),
                attribution: i.raw_attribution.clone(),
            })
            .collect();

        let mut match_timestamps: Vec<String> =
            indicators.iter().map(|i| i.last_seen.clone()).collect();
        match_timestamps.push(now.clone());

        let (event_type, severity, confidence_score, title, detection_reason, recommended_steps) =
            if let Some(anom) = anomaly {
                // Behaviour observed on this network, corroborated (never proven) by public feeds.
                let corroboration = if indicators.is_empty() {
                    String::new()
                } else {
                    let names: Vec<String> = indicators
                        .iter()
                        .map(|i| format!("{} [{}]", i.source_name, i.threat_category))
                        .collect();
                    format!(
                        " The same IP also appears in {} public intelligence record(s): {}. Feed association reflects reported activity and is corroboration, not proof.",
                        indicators.len(),
                        names.join("; ")
                    )
                };
                let conf = if indicators.is_empty() { anom.confidence } else { (anom.confidence + 8).min(95) };
                (
                    anom.event_type.clone(),
                    anom.severity.to_string(),
                    conf,
                    anom.title.clone(),
                    format!(
                        "{} on interface {} ({} {}). GeoIP/ASN: {} / {}.{}",
                        anom.reason,
                        obs.interface_name,
                        obs.direction,
                        obs.protocol,
                        ip_rec.country_iso.as_deref().unwrap_or("Local/Unverified"),
                        ip_rec.asn_str.as_deref().unwrap_or("Local/Unverified"),
                        corroboration,
                    ),
                    anom.recommended_steps.clone(),
                )
            } else if let Some(pol) = policy.filter(|p| p.list_type == "blocklist") {
                (
                    "blocklist_match".to_string(),
                    "critical".to_string(),
                    98,
                    format!("Confirmed Blocklist Traffic Involving {}", ip_rec.ip),
                    format!(
                        "Observed {} {} connection ({}:{} -> {}:{}) matched organization blocklist rule '{}' ({}).",
                        obs.direction,
                        obs.protocol,
                        obs.src_ip,
                        obs.src_port,
                        obs.dst_ip,
                        obs.dst_port,
                        pol.target,
                        pol.reason
                    ),
                    vec![
                        "Verify perimeter firewall or host egress filter enforcement for this blocklisted target.".to_string(),
                        "Inspect originating host socket/process owner to identify unauthorized communication.".to_string(),
                        "Review Network Forensics session timeline for preceding DNS queries and payload byte transfer.".to_string(),
                    ],
                )
            } else if !indicators.is_empty() {
                let has_cidr = indicators.iter().any(|i| i.indicator_type == "cidr");
                let etype = if has_cidr {
                    "cidr_netblock_match"
                } else {
                    "threat_feed_match"
                }
                .to_string();

                let top_conf = indicators.iter().map(|i| i.confidence).max().unwrap_or(75);
                let multi_bonus = if indicators.len() >= 2 { 8 } else { 0 };
                let conf_score = (top_conf + multi_bonus).min(96);
                let sev = if conf_score >= 90 {
                    "high"
                } else if conf_score >= 75 {
                    "medium"
                } else {
                    "low"
                }
                .to_string();

                let src_names: Vec<String> = indicators
                    .iter()
                    .map(|i| format!("{} [{}]", i.source_name, i.threat_category))
                    .collect();

                let reason = format!(
                    "Observed {} {} flow ({}:{} -> {}:{}) correlated against {} public intelligence record(s): {}. ASN: {}, Country: {}. Note: Public feed association reflects reported/historical malicious infrastructure and requires host/session verification before blocking shared networks.",
                    obs.direction,
                    obs.protocol,
                    obs.src_ip,
                    obs.src_port,
                    obs.dst_ip,
                    obs.dst_port,
                    indicators.len(),
                    src_names.join("; "),
                    ip_rec.asn_str.as_deref().unwrap_or("Unverified"),
                    ip_rec.country_iso.as_deref().unwrap_or("Unverified")
                );

                let steps = vec![
                    format!(
                        "Inspect preceding DNS queries and flow asymmetry for {} in Network Forensics.",
                        ip_rec.ip
                    ),
                    "Check ASN / Organization context to determine whether the IP belongs to a shared CDN/cloud provider or dedicated C2 range.".to_string(),
                    "Verify whether the internal peer initiated an outbound callback or received unsolicited inbound reconnaissance.".to_string(),
                    "If malicious behavior is confirmed on the internal endpoint, isolate the host and promote the indicator to the Confirmed Blocklist.".to_string(),
                ];

                (
                    etype,
                    sev,
                    conf_score,
                    format!(
                        "Threat Feed Correlation: {} ({})",
                        ip_rec.ip,
                        indicators[0].threat_category
                    ),
                    reason,
                    steps,
                )
            } else {
                return Ok(None);
            };

        let confidence_level = if confidence_score >= 85 {
            "high"
        } else if confidence_score >= 65 {
            "medium"
        } else {
            "low"
        }
        .to_string();

        Ok(Some(SecurityEvent {
            id: Uuid::new_v4().to_string(),
            created_at: now.clone(),
            updated_at: now,
            event_type,
            severity,
            confidence_level,
            confidence_score,
            primary_ip: ip_rec.ip.clone(),
            peer_ip: Some(peer_ip.to_string()),
            country_iso: ip_rec.country_iso.clone(),
            asn_str: ip_rec.asn_str.clone(),
            protocol: Some(obs.protocol.clone()),
            dst_port: Some(obs.dst_port),
            direction: Some(obs.direction.clone()),
            title,
            detection_reason,
            matched_sources,
            match_timestamps,
            related_event_ids: related,
            recommended_steps,
            status: "open".to_string(),
            assigned_to: None,
            resolution_notes: None,
        }))
    }
}
