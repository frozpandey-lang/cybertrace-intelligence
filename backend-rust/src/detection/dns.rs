//! DNS answer patterns. NXDOMAIN bursts are typical of domain-generation-algorithm malware
//! (or a misconfigured resolver). Visible in raw wire capture only: kernel socket telemetry
//! carries no DNS payload.

use super::{BehavioralAnomaly, MAX_TRACKED_KEYS};
use crate::monitor::ObservedPacketEvent;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);
const NXDOMAIN_THRESHOLD: u32 = 10;

#[derive(Default)]
pub struct DnsDetector {
    /// querier -> (window start, NXDOMAIN count, already alerted)
    nxdomain: HashMap<IpAddr, (Instant, u32, bool)>,
}

impl DnsDetector {
    pub fn observe(&mut self, ev: &ObservedPacketEvent) -> Option<BehavioralAnomaly> {
        if ev.protocol != "DNS"
            || ev.dns_is_response != Some(true)
            || ev.dns_rcode.as_deref() != Some("NXDOMAIN")
        {
            return None;
        }
        let now = Instant::now();
        if self.nxdomain.len() > MAX_TRACKED_KEYS {
            self.nxdomain.retain(|_, (t, _, _)| now.duration_since(*t) < WINDOW);
        }
        let querier = ev.dst_ip;
        let entry = self.nxdomain.entry(querier).or_insert((now, 0, false));
        if now.duration_since(entry.0) >= WINDOW {
            *entry = (now, 0, false);
        }
        entry.1 += 1;
        if entry.1 < NXDOMAIN_THRESHOLD || entry.2 {
            return None;
        }
        entry.2 = true;
        Some(BehavioralAnomaly {
            event_type: "dns_nxdomain_burst".to_string(),
            bonus_score: 30,
            severity: "medium",
            confidence: 70,
            title: format!("DNS NXDOMAIN Burst: {querier}"),
            reason: format!(
                "{querier} received {} NXDOMAIN DNS answers within 60s (pattern consistent with domain-generation-algorithm malware or a misconfigured resolver)",
                entry.1
            ),
            recommended_steps: vec![
                "Review the queried names in Network Forensics: random-looking labels suggest a DGA, typos suggest misconfiguration.".to_string(),
                "Identify the local program issuing the queries and check it against known software.".to_string(),
                "If a DGA is likely, isolate the host and inspect it for malware persistence.".to_string(),
            ],
        })
    }
}
