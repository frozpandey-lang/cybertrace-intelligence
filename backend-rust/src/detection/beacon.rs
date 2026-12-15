//! Beaconing (command-and-control heartbeat) detection.
//!
//! Implants "check in" with their controller on a timer: a new connection from the same local
//! host to the same remote endpoint every N seconds, often with random jitter added. That rhythm
//! is visible even when the remote IP is on no threat feed, so this detector looks only at
//! *timing*, never at reputation.
//!
//! Per (initiator, remote IP, remote port, protocol) it keeps the start times of recent
//! connections, merges starts that are a moment apart into one check-in (parallel sockets,
//! happy-eyeballs, retries), and measures how regular the gaps are with robust statistics
//! (median interval and median absolute deviation, so a missed beat or a sleeping laptop does
//! not hide the pattern).
//!
//! Works in every capture mode: kernel socket telemetry reports each new socket within one poll
//! interval (TIME_WAIT keeps even sub-second connections visible), and raw capture sees each SYN.
//! The 1-second poll resolution is absorbed by an absolute tolerance floor.
//!
//! Benign software also beacons (update checkers, telemetry, sync and push clients), so findings
//! are medium severity and worded as "consistent with"; the analyst decides from the program and
//! destination named in the finding.

use super::{is_external, BehavioralAnomaly, MAX_TRACKED_KEYS};
use crate::monitor::ObservedPacketEvent;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

/// Connection starts closer than this are one check-in.
const MERGE_GAP_SECS: f64 = 2.0;
/// Faster than this is ordinary polling/streaming at 1-second measurement resolution.
const MIN_INTERVAL_SECS: f64 = 10.0;
/// Slower than this is out of the detector's memory horizon.
const MAX_INTERVAL_SECS: f64 = 3600.0;
/// Check-ins needed before any judgement (7 intervals).
const MIN_CHECKINS: usize = 8;
/// Jittered beacons need more evidence than fixed-interval ones.
const MIN_CHECKINS_JITTERED: usize = 12;
/// The pattern must persist at least this long, so a short burst of retries cannot qualify.
const MIN_SPAN_SECS: f64 = 180.0;
/// Check-ins kept per key (sliding window).
const MAX_HISTORY: usize = 48;
/// Fixed-interval: deviation within 10% of the interval (or the measurement floor).
const FIXED_JITTER_RATIO: f64 = 0.10;
/// Jittered: deviation within 25% of the interval (typical C2 jitter settings are 10-30%).
const JITTERED_RATIO: f64 = 0.25;
/// Absolute tolerance for 1-second poll resolution and scheduler delay.
const TIMING_FLOOR_SECS: f64 = 1.5;
/// The same channel is reported again only after this long.
const REALERT_AFTER_SECS: f64 = 6.0 * 3600.0;

/// Infrastructure protocols that are periodic by design and never interesting as beacons.
fn periodic_by_design(port: u16) -> bool {
    matches!(port, 53 | 67 | 68 | 123 | 853 | 1900 | 3478 | 5353 | 19302)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Regularity {
    Fixed,
    Jittered,
}

/// Timing verdict for one sequence of check-in times.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct BeaconStats {
    pub regularity: Regularity,
    pub checkins: usize,
    pub median_interval: f64,
    pub mad: f64,
    pub span: f64,
}

fn median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

fn sorted(mut v: Vec<f64>) -> Vec<f64> {
    v.sort_by(|a, b| a.total_cmp(b));
    v
}

/// Pure timing analysis: returns a verdict when check-in times (ascending, seconds) are periodic.
pub(crate) fn analyze_checkins(times: &[f64]) -> Option<BeaconStats> {
    if times.len() < MIN_CHECKINS {
        return None;
    }
    let span = times[times.len() - 1] - times[0];
    if span < MIN_SPAN_SECS {
        return None;
    }
    let intervals = sorted(times.windows(2).map(|w| w[1] - w[0]).collect());
    let m = median(&intervals);
    if !(MIN_INTERVAL_SECS..=MAX_INTERVAL_SECS).contains(&m) {
        return None;
    }
    let mad = median(&sorted(intervals.iter().map(|x| (x - m).abs()).collect()));

    let regularity = if mad <= (FIXED_JITTER_RATIO * m).max(TIMING_FLOOR_SECS) {
        Regularity::Fixed
    } else if times.len() >= MIN_CHECKINS_JITTERED && mad <= JITTERED_RATIO * m {
        Regularity::Jittered
    } else {
        return None;
    };
    Some(BeaconStats { regularity, checkins: times.len(), median_interval: m, mad, span })
}

struct Channel {
    checkins: VecDeque<f64>,
    /// First-interval bytes of each check-in (0 when the capture mode reports none).
    sizes: VecDeque<i64>,
    process: Option<String>,
    last_alert: Option<f64>,
}

#[derive(Default)]
pub struct BeaconDetector {
    channels: HashMap<(IpAddr, IpAddr, u16, String), Channel>,
}

fn event_time_secs(ev: &ObservedPacketEvent) -> f64 {
    chrono::DateTime::parse_from_rfc3339(&ev.observed_at)
        .map(|t| t.timestamp_millis() as f64 / 1000.0)
        .unwrap_or_else(|_| chrono::Utc::now().timestamp_millis() as f64 / 1000.0)
}

fn fmt_secs(s: f64) -> String {
    if s >= 120.0 {
        format!("{:.1} min", s / 60.0)
    } else {
        format!("{s:.0} s")
    }
}

impl BeaconDetector {
    pub fn observe(&mut self, ev: &ObservedPacketEvent) -> Option<BehavioralAnomaly> {
        self.observe_at(ev, event_time_secs(ev))
    }

    pub(crate) fn observe_at(&mut self, ev: &ObservedPacketEvent, now: f64) -> Option<BehavioralAnomaly> {
        if !ev.flow_start || !matches!(ev.protocol.as_str(), "TCP" | "UDP") {
            return None;
        }
        let (local, remote, port) = (ev.src_ip, ev.dst_ip, ev.dst_port);
        // Only this network calling out to the internet.
        if local.is_loopback() || is_external(local) || !is_external(remote) || periodic_by_design(port) {
            return None;
        }

        if self.channels.len() > MAX_TRACKED_KEYS {
            let horizon = 2.0 * MAX_INTERVAL_SECS;
            self.channels
                .retain(|_, c| c.checkins.back().is_some_and(|t| now - t < horizon));
        }
        let ch = self
            .channels
            .entry((local, remote, port, ev.protocol.clone()))
            .or_insert_with(|| Channel { checkins: VecDeque::new(), sizes: VecDeque::new(), process: None, last_alert: None });

        if let Some(name) = ev.process.as_ref().and_then(|p| p.name.clone()) {
            ch.process = Some(match ev.process.as_ref().and_then(|p| p.pid) {
                Some(pid) => format!("{name} (PID {pid})"),
                None => name,
            });
        }
        // Idle for longer than any interval we track: start a fresh sequence.
        if ch.checkins.back().is_some_and(|t| now - t > 2.0 * MAX_INTERVAL_SECS) {
            ch.checkins.clear();
            ch.sizes.clear();
        }
        match ch.checkins.back() {
            Some(&last) if now - last < MERGE_GAP_SECS => {
                if let Some(s) = ch.sizes.back_mut() {
                    *s += ev.byte_count.max(0);
                }
                return None;
            }
            _ => {
                ch.checkins.push_back(now);
                ch.sizes.push_back(ev.byte_count.max(0));
                if ch.checkins.len() > MAX_HISTORY {
                    ch.checkins.pop_front();
                    ch.sizes.pop_front();
                }
            }
        }
        if ch.last_alert.is_some_and(|t| now - t < REALERT_AFTER_SECS) {
            return None;
        }

        let times: Vec<f64> = ch.checkins.iter().copied().collect();
        let stats = analyze_checkins(&times)?;
        ch.last_alert = Some(now);

        // Similar payload sizes per check-in strengthen the pattern (only when bytes are known).
        let sizes: Vec<f64> = ch.sizes.iter().map(|&s| s as f64).collect();
        let size_note = if sizes.iter().all(|&s| s > 0.0) {
            let mean = sizes.iter().sum::<f64>() / sizes.len() as f64;
            let var = sizes.iter().map(|s| (s - mean).powi(2)).sum::<f64>() / sizes.len() as f64;
            let cv = var.sqrt() / mean;
            Some((mean, cv))
        } else {
            None
        };
        let uniform_sizes = size_note.is_some_and(|(_, cv)| cv < 0.25);

        let extra = (stats.checkins - MIN_CHECKINS).min(15) as i32;
        let (kind, base_conf, bonus) = match stats.regularity {
            Regularity::Fixed => ("fixed-interval", 62, 22),
            Regularity::Jittered => ("jittered", 52, 16),
        };
        let confidence = (base_conf + extra + if uniform_sizes { 8 } else { 0 }).min(88);
        let who = ch.process.clone().unwrap_or_else(|| "an unidentified program".to_string());
        let interval = fmt_secs(stats.median_interval);
        let size_text = match size_note {
            Some((mean, cv)) => format!(
                " Each check-in carried about {mean:.0} bytes in its first interval ({}).",
                if cv < 0.25 { "nearly constant size, typical of automated check-ins" } else { "varying size" }
            ),
            None => String::new(),
        };

        Some(BehavioralAnomaly {
            event_type: "beaconing_anomaly".to_string(),
            bonus_score: bonus,
            severity: "medium",
            confidence,
            title: format!("Periodic Beaconing: {local} → {remote}:{port} every ~{interval}"),
            reason: format!(
                "{local} ({who}) opened a new {proto} connection to {remote}:{port} {n} times over {span}, a median of {interval} apart (median deviation {mad:.1} s, {kind}).{size_text} Machine-regular check-ins to one endpoint are consistent with command-and-control beaconing (MITRE ATT&CK T1071 Application Layer Protocol, T1029 Scheduled Transfer), but update checkers, telemetry and sync clients behave the same way; the program and destination decide.",
                proto = ev.protocol,
                n = stats.checkins,
                span = fmt_secs(stats.span),
                mad = stats.mad,
            ),
            recommended_steps: vec![
                format!("Confirm the owning program ({who}): check its executable path, package owner (dpkg -S / rpm -qf) and whether it should run on this host."),
                format!("Open {remote} in IP Intelligence: check ASN, reverse DNS, feed matches and when it was first contacted."),
                "If the program and destination are a known vendor (OS updates, browser, cloud sync, chat push), mark the event as benign.".to_string(),
                format!("Otherwise capture one interval of traffic (PCAP Import) to inspect what is sent every ~{interval}, and add {remote} to the Internal Blocklist while investigating."),
                "Check the host for persistence: new systemd units, cron jobs, autostart entries or recently written binaries.".to_string(),
            ],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::test_support::flow;

    fn run(d: &mut BeaconDetector, src: &str, dst: &str, port: u16, times: &[f64]) -> Vec<BehavioralAnomaly> {
        times.iter().filter_map(|&t| d.observe_at(&flow(src, dst, port), t)).collect()
    }

    #[test]
    fn flags_fixed_interval_beacon_once() {
        let mut d = BeaconDetector::default();
        // Every 60 s with ±1 s poll-resolution noise, for 20 check-ins.
        let times: Vec<f64> = (0..20).map(|i| i as f64 * 60.0 + if i % 2 == 0 { 0.0 } else { 1.0 }).collect();
        let found = run(&mut d, "192.168.1.10", "185.220.101.4", 443, &times);
        assert_eq!(found.len(), 1, "reported once, then suppressed");
        assert_eq!(found[0].event_type, "beaconing_anomaly");
        assert!(found[0].title.contains("every ~61 s"), "{}", found[0].title);
        assert!(found[0].reason.contains("fixed-interval"));
        assert!(found[0].reason.contains("T1071"));
    }

    #[test]
    fn flags_jittered_beacon_but_needs_more_evidence() {
        // 120 s ± up to 20% deterministic jitter.
        let jitter = [0.0, 18.0, -15.0, 22.0, -20.0, 9.0, -11.0, 16.0, -6.0, 13.0, -19.0, 5.0, 21.0, -8.0];
        let mut t = 0.0;
        let times: Vec<f64> = jitter.iter().map(|j| { t += 120.0 + j; t }).collect();
        assert!(analyze_checkins(&times[..10]).is_none(), "10 jittered check-ins are not enough");
        let stats = analyze_checkins(&times).expect("14 jittered check-ins qualify");
        assert_eq!(stats.regularity, Regularity::Jittered);

        let mut d = BeaconDetector::default();
        let found = run(&mut d, "10.0.0.7", "45.9.148.3", 8443, &times);
        assert_eq!(found.len(), 1);
        assert!(found[0].reason.contains("jittered"));
    }

    #[test]
    fn ignores_human_and_infrastructure_traffic() {
        let mut d = BeaconDetector::default();
        // Irregular, human-paced browsing to one site.
        let human = [0.0, 14.0, 95.0, 101.0, 340.0, 410.0, 900.0, 925.0, 1600.0, 1700.0, 2500.0, 2510.0];
        assert!(run(&mut d, "192.168.1.10", "151.101.1.1", 443, &human).is_empty());
        // NTP is periodic by design.
        let ntp: Vec<f64> = (0..30).map(|i| i as f64 * 64.0).collect();
        assert!(run(&mut d, "192.168.1.10", "162.159.200.1", 123, &ntp).is_empty());
        // Internal and inbound traffic is not outgoing beaconing.
        let regular: Vec<f64> = (0..30).map(|i| i as f64 * 60.0).collect();
        assert!(run(&mut d, "192.168.1.10", "192.168.1.1", 443, &regular).is_empty());
        assert!(run(&mut d, "45.155.205.233", "192.168.1.10", 443, &regular).is_empty());
        // Sub-10 s polling is not judged.
        let fast: Vec<f64> = (0..100).map(|i| i as f64 * 5.0).collect();
        assert!(run(&mut d, "192.168.1.10", "142.250.1.1", 443, &fast).is_empty());
    }

    #[test]
    fn parallel_sockets_merge_and_short_bursts_do_not_qualify() {
        let mut d = BeaconDetector::default();
        // Each check-in opens 3 sockets within 1 s: still one 30 s rhythm.
        let mut times = Vec::new();
        for i in 0..12 {
            let base = i as f64 * 30.0;
            times.extend([base, base + 0.4, base + 0.9]);
        }
        let found = run(&mut d, "192.168.1.10", "185.220.101.4", 443, &times);
        assert_eq!(found.len(), 1);
        // Reported as soon as 8 merged check-ins span 3+ minutes (not 24 raw sockets).
        assert!(found[0].reason.contains("8 times"), "{}", found[0].reason);

        // 8 check-ins 12 s apart span only 84 s: a retry burst, not a beacon.
        let burst: Vec<f64> = (0..8).map(|i| i as f64 * 12.0).collect();
        assert!(analyze_checkins(&burst).is_none());
    }
}
