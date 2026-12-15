//! Real-time behavioural detection on the correlation pipeline.
//!
//! Every [`ObservedPacketEvent`] from `monitor.rs` passes through [`DetectionEngine::observe`]
//! inside the correlator task (never on the capture hot path). Each detector keeps its own
//! bounded sliding window and reports a pattern at most once per window per key, so the
//! correlator's 10-minute cooldown only has to absorb repeats across windows.
//!
//! Detectors report *patterns*, not verdicts: wording stays "consistent with" and every finding
//! carries the observed counts so an analyst can verify it.

pub mod beacon;
pub mod bruteforce;
pub mod dns;
pub mod portscan;
pub mod tcp_flags;

use crate::geoip::classify_ip_scope;
use crate::monitor::ObservedPacketEvent;
use std::net::IpAddr;

/// One behavioural finding produced by a detector.
#[derive(Debug, Clone)]
pub struct BehavioralAnomaly {
    /// Stable machine id stored as `security_events.event_type` (e.g. `brute_force_anomaly`).
    pub event_type: String,
    /// Risk points added to the primary IP's explainable score (capped in `intel.rs`).
    pub bonus_score: i32,
    pub severity: &'static str,
    /// 0-100 confidence that the described pattern really occurred (not that it is malicious).
    pub confidence: i32,
    pub title: String,
    pub reason: String,
    pub recommended_steps: Vec<String>,
}

/// Runs every detector on each observation and returns all patterns it completed.
#[derive(Default)]
pub struct DetectionEngine {
    portscan: portscan::PortScanDetector,
    bruteforce: bruteforce::BruteForceDetector,
    dns: dns::DnsDetector,
    beacon: beacon::BeaconDetector,
}

impl DetectionEngine {
    pub fn observe(&mut self, ev: &ObservedPacketEvent) -> Vec<BehavioralAnomaly> {
        let mut out = Vec::new();
        out.extend(self.dns.observe(ev));
        out.extend(self.portscan.observe(ev));
        out.extend(self.bruteforce.observe(ev));
        out.extend(self.beacon.observe(ev));
        out
    }
}

/// Upper bound on tracked keys per detector before expired windows are pruned.
pub(crate) const MAX_TRACKED_KEYS: usize = 20_000;

/// True when the address is publicly routable (GeoIP scope `global`).
pub(crate) fn is_external(ip: IpAddr) -> bool {
    classify_ip_scope(ip).2
}

#[cfg(test)]
pub(crate) mod test_support {
    use crate::monitor::ObservedPacketEvent;

    pub fn flow(src: &str, dst: &str, dport: u16) -> ObservedPacketEvent {
        ObservedPacketEvent {
            observed_at: String::new(),
            interface_name: "eth0".into(),
            capture_mode: "test".into(),
            ip_version: "IPv4".into(),
            protocol: "TCP".into(),
            src_ip: src.parse().unwrap(),
            src_port: 40000,
            dst_ip: dst.parse().unwrap(),
            dst_port: dport,
            direction: "outbound".into(),
            byte_count: 0,
            packet_count: 0,
            ttl_hop_limit: None,
            tcp_flags: None,
            tcp_seq: None,
            tcp_window: None,
            icmp_type: None,
            icmp_code: None,
            dns_qname: None,
            dns_qtype: None,
            dns_is_response: None,
            dns_rcode: None,
            connection_state: None,
            process: None,
            flow_start: true,
            sample: None,
        }
    }
}
