//! Brute-force activity detection: repeated connection attempts from one initiator to the same
//! authentication service on one target within a short window.
//!
//! Works in every capture mode: kernel socket telemetry sees each new login connection as a new
//! socket, raw capture sees each SYN. Counting is per (initiator, target, port), so one attacker
//! hitting SSH and RDP produces two findings, and one host contacting many servers produces none.
//!
//! Database / cache ports are only counted for external initiators: application connection
//! pools legitimately open many connections to them inside a network.

use super::{is_external, BehavioralAnomaly, MAX_TRACKED_KEYS};
use crate::monitor::ObservedPacketEvent;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(120);
/// Attempts from an internet host to a service on this network.
const INBOUND_THRESHOLD: u32 = 10;
/// Attempts from a local or internal host (possible compromised machine attacking others).
const OTHER_THRESHOLD: u32 = 20;

/// Interactive login services: counted for every initiator.
fn login_service(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "FTP",
        22 | 2222 => "SSH",
        23 | 2323 => "Telnet",
        110 | 995 => "POP3",
        143 | 993 => "IMAP",
        389 | 636 => "LDAP",
        445 => "SMB",
        3389 => "RDP",
        5900 | 5901 => "VNC",
        5985 | 5986 => "WinRM",
        _ => return None,
    })
}

/// Database / cache services: counted only when the initiator is external.
fn data_service(port: u16) -> Option<&'static str> {
    Some(match port {
        1433 => "MSSQL",
        3306 => "MySQL",
        5432 => "PostgreSQL",
        6379 => "Redis",
        9200 => "Elasticsearch",
        11211 => "Memcached",
        27017 => "MongoDB",
        _ => return None,
    })
}

struct AttemptWindow {
    started: Instant,
    attempts: u32,
    alerted: bool,
}

#[derive(Default)]
pub struct BruteForceDetector {
    windows: HashMap<(IpAddr, IpAddr, u16), AttemptWindow>,
}

impl BruteForceDetector {
    pub fn observe(&mut self, ev: &ObservedPacketEvent) -> Option<BehavioralAnomaly> {
        if !ev.flow_start || ev.protocol != "TCP" {
            return None;
        }
        let (initiator, target, port) = (ev.src_ip, ev.dst_ip, ev.dst_port);
        if initiator == target || initiator.is_loopback() || target.is_loopback() {
            return None;
        }
        let initiator_external = is_external(initiator);
        let target_external = is_external(target);
        let service = login_service(port).or_else(|| data_service(port).filter(|_| initiator_external))?;

        let now = Instant::now();
        if self.windows.len() > MAX_TRACKED_KEYS {
            self.windows.retain(|_, w| now.duration_since(w.started) < WINDOW);
        }
        let w = self
            .windows
            .entry((initiator, target, port))
            .or_insert(AttemptWindow { started: now, attempts: 0, alerted: false });
        if now.duration_since(w.started) >= WINDOW {
            *w = AttemptWindow { started: now, attempts: 0, alerted: false };
        }
        w.attempts += 1;

        let inbound = initiator_external && !target_external;
        let threshold = if inbound { INBOUND_THRESHOLD } else { OTHER_THRESHOLD };
        if w.attempts < threshold || w.alerted {
            return None;
        }
        w.alerted = true;
        let attempts = w.attempts;

        let (what, severity, confidence, bonus, steps) = if inbound {
            (
                format!("Inbound {service} brute-force pattern against this network"),
                "high",
                80,
                38,
                vec![
                    format!("Check the {service} service logs on {target} (e.g. journalctl -u sshd, Windows event 4625) for failed logins from {initiator}."),
                    "Confirm no attempt succeeded: look for a successful login from this IP followed by new processes or outbound connections.".to_string(),
                    format!("Limit exposure of port {port}: firewall it to trusted ranges, enable rate limiting (fail2ban) and key/MFA-only authentication."),
                    "Add the IP to the Internal Blocklist if the attempts continue.".to_string(),
                ],
            )
        } else {
            let origin = if is_external(target) { "towards an internet host" } else { "inside the network" };
            (
                format!("Outgoing {service} brute-force pattern {origin}"),
                "high",
                75,
                32,
                vec![
                    format!("Identify the program on {initiator} that opened these connections (Live Network Monitoring shows the owning process)."),
                    "If it is not an approved admin or audit tool, treat the host as possibly compromised and isolate it.".to_string(),
                    "Check the host for credential lists, unexpected scheduled tasks or new binaries.".to_string(),
                ],
            )
        };

        Some(BehavioralAnomaly {
            event_type: "brute_force_anomaly".to_string(),
            bonus_score: bonus,
            severity,
            confidence,
            title: format!("{service} Brute-Force Pattern: {initiator}"),
            reason: format!(
                "{what}: {initiator} opened {attempts} connection attempts to {service} (port {port}) on {target} within {}s. Repeated short connections to a login service are consistent with password guessing or credential stuffing; a legitimate user normally needs one or two.",
                WINDOW.as_secs()
            ),
            recommended_steps: steps,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::test_support::flow;

    #[test]
    fn flags_inbound_ssh_guessing_once() {
        let mut d = BruteForceDetector::default();
        let mut found = Vec::new();
        for _ in 0..15 {
            found.extend(d.observe(&flow("45.155.205.233", "192.168.1.10", 22)));
        }
        assert_eq!(found.len(), 1, "reported once per window");
        assert_eq!(found[0].event_type, "brute_force_anomaly");
        assert!(found[0].title.contains("SSH"));
        assert!(found[0].reason.contains("10 connection attempts"));
    }

    #[test]
    fn ignores_normal_use_and_internal_db_pools() {
        let mut d = BruteForceDetector::default();
        // A few SSH sessions from an admin laptop are normal.
        for _ in 0..5 {
            assert!(d.observe(&flow("192.168.1.20", "192.168.1.10", 22)).is_none());
        }
        // An app server's PostgreSQL pool opening many connections is normal.
        for _ in 0..100 {
            assert!(d.observe(&flow("10.0.0.5", "10.0.0.6", 5432)).is_none());
        }
        // Loopback is never brute force from the network.
        for _ in 0..100 {
            assert!(d.observe(&flow("127.0.0.1", "127.0.0.1", 22)).is_none());
        }
        // Many HTTPS connections are not a login service.
        for _ in 0..100 {
            assert!(d.observe(&flow("192.168.1.10", "151.101.1.1", 443)).is_none());
        }
    }

    #[test]
    fn flags_external_database_guessing_and_outgoing_attacks() {
        let mut d = BruteForceDetector::default();
        let inbound: Vec<_> = (0..10).filter_map(|_| d.observe(&flow("45.155.205.233", "192.168.1.10", 3306))).collect();
        assert_eq!(inbound.len(), 1);
        assert!(inbound[0].title.contains("MySQL"));

        let outgoing: Vec<_> = (0..20).filter_map(|_| d.observe(&flow("192.168.1.10", "203.0.113.50", 3389))).collect();
        assert_eq!(outgoing.len(), 1);
        assert!(outgoing[0].reason.contains("Outgoing RDP"));
    }
}
