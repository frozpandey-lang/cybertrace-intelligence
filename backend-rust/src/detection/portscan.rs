//! Port scanning indicators:
//! - vertical scan: one initiator opening connections to many ports on one target,
//! - horizontal sweep: one initiator contacting many hosts on the same uncommon port,
//! - stealth scan: FIN / NULL / Xmas probes, which only scanners send (raw wire capture only).
//!
//! Only connection starts are counted for vertical/horizontal (never every packet or reply),
//! so normal browsing and CDN replies never look like scans.

use super::tcp_flags::TcpProbeKind;
use super::{is_external, BehavioralAnomaly, MAX_TRACKED_KEYS};
use crate::monitor::ObservedPacketEvent;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Ports ordinary clients contact on many different hosts (web, DNS, NTP, STUN, discovery).
/// Many destinations on these ports is normal browsing, not a sweep.
const COMMON_CLIENT_PORTS: [u16; 11] = [53, 80, 123, 443, 853, 1900, 3478, 5228, 5353, 8443, 19302];
const WINDOW: Duration = Duration::from_secs(60);
const VERTICAL_INBOUND_THRESHOLD: usize = 8;
const VERTICAL_THRESHOLD: usize = 15;
const HORIZONTAL_THRESHOLD: usize = 25;
/// Distinct (target, port) pairs probed with stealth flags. A conforming TCP stack never sends
/// these combinations, so a low threshold is safe.
const STEALTH_THRESHOLD: usize = 3;

struct InitiatorWindow {
    started: Instant,
    ports_per_target: HashMap<IpAddr, HashSet<u16>>,
    hosts_per_port: HashMap<u16, HashSet<IpAddr>>,
    stealth_probes: HashSet<(IpAddr, u16)>,
    stealth_kinds: HashSet<&'static str>,
    alerted: HashSet<&'static str>,
}

impl InitiatorWindow {
    fn new(now: Instant) -> Self {
        Self {
            started: now,
            ports_per_target: HashMap::new(),
            hosts_per_port: HashMap::new(),
            stealth_probes: HashSet::new(),
            stealth_kinds: HashSet::new(),
            alerted: HashSet::new(),
        }
    }
}

fn scan_steps() -> Vec<String> {
    vec![
        "Review Packet Analyzer headers (TCP flags, destination port spread) for automated scanning signatures.".to_string(),
        "Correlate the timestamp against authorized vulnerability scans or asset discovery jobs.".to_string(),
        "Check which listening services on the target answered; close or firewall any that need not be exposed.".to_string(),
        "Add authorized scanner IPs to the Internal Allowlist if the activity is approved.".to_string(),
    ]
}

#[derive(Default)]
pub struct PortScanDetector {
    windows: HashMap<IpAddr, InitiatorWindow>,
}

impl PortScanDetector {
    pub fn observe(&mut self, ev: &ObservedPacketEvent) -> Vec<BehavioralAnomaly> {
        let mut out = Vec::new();
        if ev.dst_port == 0 || ev.src_ip == ev.dst_ip {
            return out;
        }
        let stealth = match (ev.protocol.as_str(), ev.tcp_flags.as_deref()) {
            ("TCP", Some(flags)) => Some(TcpProbeKind::classify(flags)).filter(|k| k.is_stealth_probe()),
            _ => None,
        };
        if !ev.flow_start && stealth.is_none() {
            return out;
        }

        let now = Instant::now();
        if self.windows.len() > MAX_TRACKED_KEYS {
            self.windows.retain(|_, w| now.duration_since(w.started) < WINDOW);
        }
        let initiator = ev.src_ip;
        let target = ev.dst_ip;
        // An external host probing this machine is a much stronger signal than a local process
        // contacting many ports on one server.
        let inbound_probe = is_external(initiator) && !is_external(target);

        let win = self.windows.entry(initiator).or_insert_with(|| InitiatorWindow::new(now));
        if now.duration_since(win.started) >= WINDOW {
            *win = InitiatorWindow::new(now);
        }

        if let Some(kind) = stealth {
            win.stealth_probes.insert((target, ev.dst_port));
            win.stealth_kinds.insert(kind.stealth_label());
            let probes = win.stealth_probes.len();
            if probes >= STEALTH_THRESHOLD && win.alerted.insert("stealth") {
                let mut kinds: Vec<&str> = win.stealth_kinds.iter().copied().collect();
                kinds.sort_unstable();
                let targets: HashSet<IpAddr> = win.stealth_probes.iter().map(|(t, _)| *t).collect();
                let what = if inbound_probe { "Inbound stealth scan against this network" } else { "Stealth scan pattern" };
                out.push(BehavioralAnomaly {
                    event_type: "stealth_scan_anomaly".to_string(),
                    bonus_score: if inbound_probe { 42 } else { 35 },
                    severity: "high",
                    confidence: 88,
                    title: format!("Stealth Port Scan: {initiator}"),
                    reason: format!(
                        "{what}: {initiator} sent {} TCP probe(s) to {probes} distinct port(s) on {} host(s) within 60s. Normal TCP stacks never send these flag combinations; they are used by scanners (e.g. nmap -sF/-sN/-sX) to map ports and fingerprint operating systems.",
                        kinds.join(", "),
                        targets.len()
                    ),
                    recommended_steps: scan_steps(),
                });
            }
        }

        if !ev.flow_start {
            return out;
        }

        let ports = win.ports_per_target.entry(target).or_default();
        ports.insert(ev.dst_port);
        let port_count = ports.len();
        let vertical_threshold = if inbound_probe { VERTICAL_INBOUND_THRESHOLD } else { VERTICAL_THRESHOLD };
        if port_count >= vertical_threshold && win.alerted.insert("vertical") {
            let what = if inbound_probe { "Inbound port scan against this host" } else { "Vertical port scan pattern" };
            out.push(BehavioralAnomaly {
                event_type: "port_scan_anomaly".to_string(),
                bonus_score: if inbound_probe { 40 } else { 30 },
                severity: if inbound_probe { "high" } else { "medium" },
                confidence: 78,
                title: format!("Port Scan: {initiator}"),
                reason: format!(
                    "{what}: {initiator} initiated connections to {port_count} distinct ports on {target} within 60s"
                ),
                recommended_steps: scan_steps(),
            });
        }

        if !COMMON_CLIENT_PORTS.contains(&ev.dst_port) {
            let hosts = win.hosts_per_port.entry(ev.dst_port).or_default();
            hosts.insert(target);
            let host_count = hosts.len();
            if host_count >= HORIZONTAL_THRESHOLD && win.alerted.insert("horizontal") {
                out.push(BehavioralAnomaly {
                    event_type: "network_sweep_anomaly".to_string(),
                    bonus_score: 32,
                    severity: "medium",
                    confidence: 75,
                    title: format!("Network Sweep: {initiator}"),
                    reason: format!(
                        "Horizontal sweep pattern: {initiator} initiated connections to {host_count} distinct hosts on port {} within 60s",
                        ev.dst_port
                    ),
                    recommended_steps: scan_steps(),
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::test_support::flow;

    #[test]
    fn ignores_browsing_but_flags_inbound_scan() {
        let mut t = PortScanDetector::default();
        // Browsing: one host opening HTTPS connections to 60 different servers is normal.
        for i in 0..60u8 {
            assert!(t.observe(&flow("192.168.1.10", &format!("151.101.{i}.1"), 443)).is_empty());
        }
        // External host probing 8 distinct ports on this machine is an inbound scan.
        let mut found = Vec::new();
        for p in [21u16, 22, 23, 25, 80, 110, 139, 445] {
            found.extend(t.observe(&flow("45.155.205.233", "192.168.1.10", p)));
        }
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].event_type, "port_scan_anomaly");
        // Reported once per window, not on every subsequent connection.
        assert!(t.observe(&flow("45.155.205.233", "192.168.1.10", 3389)).is_empty());
    }

    #[test]
    fn flags_stealth_probes_but_not_normal_closes() {
        let mut t = PortScanDetector::default();
        let pkt = |dport: u16, flags: &str| {
            let mut e = flow("45.155.205.233", "192.168.1.10", dport);
            e.flow_start = false;
            e.tcp_flags = Some(flags.to_string());
            e
        };
        // Normal connection teardown from a web server must never count.
        for p in 0..50u16 {
            let mut e = flow("151.101.1.1", "192.168.1.10", 50000 + p);
            e.flow_start = false;
            e.tcp_flags = Some("ACK|FIN".into());
            assert!(t.observe(&e).is_empty());
        }
        assert!(t.observe(&pkt(22, "FIN")).is_empty());
        assert!(t.observe(&pkt(80, "")).is_empty());
        let found = t.observe(&pkt(443, "FIN|PSH|URG"));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].event_type, "stealth_scan_anomaly");
        assert!(found[0].reason.contains("Xmas"));
        assert!(t.observe(&pkt(8080, "FIN")).is_empty(), "once per window");
    }
}
