//! "Where did this IP's packets go?" — per-IP attack telemetry from SANS ISC / DShield.
//!
//! DShield aggregates firewall and honeypot logs from sensors around the world. For one IP it
//! publishes (1) a summary: reports, distinct targets hit, first/last day, network and abuse
//! contact, (2) the per-service blocklist history (e.g. blocklist.de port 22 = SSH attacks),
//! and (3) individual packet records seen by its sensors: time, source port, target port,
//! protocol and TCP flags. Victim IP addresses are never published (sensor privacy), so this
//! shows which services the IP attacked and when, not whose machines.
//!
//! Requests are cached for 30 minutes, spaced at least 1.5 s apart, and a 429 is honored.

use crate::rdns::service_name;
use chrono::Utc;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock};
use tracing::warn;

const ISC_API: &str = "https://isc.sans.edu/api";
const CACHE_TTL_SECS: i64 = 1800;
const CACHE_CAP: usize = 500;
const MIN_SPACING: Duration = Duration::from_millis(1500);
const MAX_PACKETS: usize = 2000;

#[derive(Debug, Clone, Serialize, Default)]
pub struct DshieldSummary {
    pub reports: Option<i64>,
    pub targets: Option<i64>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub updated: Option<String>,
    pub asn: Option<i64>,
    pub as_name: Option<String>,
    pub as_country: Option<String>,
    pub as_size: Option<i64>,
    pub network: Option<String>,
    pub abuse_contact: Option<String>,
    pub comment: Option<String>,
    pub max_risk: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FeedHistory {
    pub feed: String,
    pub raw_key: String,
    pub port: Option<u16>,
    pub service: Option<String>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PacketRecord {
    pub timestamp: String,
    pub source_port: Option<u16>,
    pub target_port: Option<u16>,
    pub protocol: String,
    pub flags: Option<String>,
    pub flags_meaning: Option<String>,
    pub service: Option<String>,
    /// How it probes and what it is after (heuristic, from protocol, flags and target port).
    pub classification: Option<PacketClass>,
}

/// What Shodan's Internet-wide scans saw running on the sending device (InternetDB, free, no key).
/// The OS is only reported when a scan identified it; otherwise it stays empty.
#[derive(Debug, Clone, Serialize, Default)]
pub struct DeviceProfile {
    /// InternetDB had a record for this IP.
    pub found: bool,
    pub os: Option<String>,
    /// "scan_cpe" (Shodan identified the OS) | "inferred_from_software" | null
    pub os_basis: Option<String>,
    pub software: Vec<String>,
    pub cpes: Vec<String>,
    pub open_ports: Vec<u16>,
    pub hostnames: Vec<String>,
    pub tags: Vec<String>,
    pub vulns: Vec<String>,
    pub device_type: Option<String>,
    pub error: Option<String>,
    pub source: String,
}

/// "cpe:/o:canonical:ubuntu_linux:20.04" -> "Canonical Ubuntu Linux 20.04".
fn cpe_label(cpe: &str) -> String {
    let parts: Vec<&str> = cpe.trim_start_matches("cpe:/").split(':').skip(1).filter(|p| !p.is_empty()).collect();
    parts
        .iter()
        .map(|p| {
            p.split('_')
                .map(|w| {
                    let mut c = w.chars();
                    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// OS from software that only runs on one platform. Returned as an inference, never as a scan result.
fn os_from_software(cpes: &[String]) -> Option<String> {
    let has = |s: &str| cpes.iter().any(|c| c.contains(s));
    if has("microsoft:internet_information_services") || has("microsoft:exchange") || has("microsoft:windows") {
        Some("Microsoft Windows".into())
    } else if has("mikrotik") {
        Some("MikroTik RouterOS".into())
    } else if has("canonical:") || has("debian:") || has("redhat:") || has("centos") {
        Some("Linux".into())
    } else {
        None
    }
}

fn device_type(tags: &[String], cpes: &[String], ports: &[u16]) -> Option<String> {
    let tag = |t: &str| tags.iter().any(|x| x == t);
    let cpe = |s: &str| cpes.iter().any(|c| c.contains(s));
    Some(
        if tag("tor") {
            "Tor relay / exit node"
        } else if tag("vpn") {
            "VPN endpoint"
        } else if tag("proxy") {
            "Open proxy"
        } else if tag("honeypot") {
            "Honeypot"
        } else if tag("cloud") {
            "Cloud server"
        } else if tag("ics") {
            "Industrial control system"
        } else if tag("iot") || tag("webcam") || cpe("hikvision") || cpe("dahua") {
            "IoT device / camera"
        } else if ports.contains(&554) || ports.contains(&37777) || ports.contains(&34567) {
            "Likely IP camera / DVR (RTSP or DVR port open)"
        } else if cpe("mikrotik") || ports.contains(&7547) || ports.contains(&8291) {
            "Router"
        } else if tag("database") {
            "Database server"
        } else {
            return None;
        },
    )
    .map(str::to_string)
}

#[derive(Debug, Clone, Serialize)]
pub struct PortTarget {
    pub port: u16,
    pub protocol: String,
    pub service: Option<String>,
    pub packets: usize,
    pub first: String,
    pub last: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpJourney {
    pub ip: String,
    pub fetched_at: String,
    pub dshield: Option<DshieldSummary>,
    pub feed_history: Vec<FeedHistory>,
    pub device: Option<DeviceProfile>,
    pub packets: Vec<PacketRecord>,
    pub packets_total: usize,
    pub targeted_ports: Vec<PortTarget>,
    pub protocols: BTreeMap<String, usize>,
    pub days_active: usize,
    pub errors: Vec<String>,
    pub cached: bool,
    pub source: String,
    pub note: String,
}

/// Parses DShield `ipdetails` rows into packet records.
fn parse_packets(details: &Value) -> Vec<PacketRecord> {
    details
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter(|r| r.is_object())
                .map(|r| {
                    let flags = as_string(r.get("flags"));
                    // DShield sometimes leaves the protocol empty on rows that carry TCP flags;
                    // only TCP has flags, so such a row is a TCP packet.
                    let proto_num = as_i64(r.get("protocol")).or_else(|| flags.as_ref().map(|_| 6));
                    let protocol = proto_name(proto_num);
                    let target_port = as_i64(r.get("targetport")).and_then(|p| u16::try_from(p).ok());
                    PacketRecord {
                        timestamp: format!(
                            "{} {}",
                            as_string(r.get("date")).unwrap_or_default(),
                            as_string(r.get("time")).unwrap_or_default()
                        )
                        .trim()
                        .to_string(),
                        source_port: as_i64(r.get("sourceport")).and_then(|p| u16::try_from(p).ok()),
                        service: target_port.and_then(|p| service_name(p, &protocol)).map(str::to_string),
                        target_port,
                        flags_meaning: if protocol == "TCP" { flags.as_deref().and_then(flags_meaning) } else { None },
                        flags,
                        protocol,
                        classification: None,
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Packet classification: how it probes (scan type from TCP flags / protocol) and what it is
/// after (intent from the targeted service), with a severity. Heuristic, explained in the UI.
#[derive(Debug, Clone, Serialize)]
pub struct PacketClass {
    pub scan_type: String,
    pub intent: String,
    pub severity: String,
}

pub fn classify_packet(p: &PacketRecord) -> PacketClass {
    let scan_type = match p.protocol.as_str() {
        "TCP" => {
            use crate::detection::tcp_flags::TcpProbeKind;
            let raw = p.flags.as_deref().unwrap_or("").trim();
            match TcpProbeKind::classify(raw) {
                TcpProbeKind::Syn => "SYN scan / connection attempt".to_string(),
                TcpProbeKind::SynAck => "SYN-ACK backscatter (spoofed-source flood)".to_string(),
                TcpProbeKind::Fin => "FIN scan (stealth)".to_string(),
                TcpProbeKind::Xmas => "Xmas scan (stealth fingerprinting)".to_string(),
                TcpProbeKind::Ack => "ACK scan (firewall mapping)".to_string(),
                TcpProbeKind::Rst => "RST backscatter".to_string(),
                TcpProbeKind::Null => "NULL scan (stealth)".to_string(),
                TcpProbeKind::Other => {
                    let f = crate::detection::tcp_flags::TcpFlagSet::parse(raw);
                    match (f.syn, f.ack, f.fin, f.rst, f.psh) {
                        (false, true, false, false, true) => "PSH-ACK (data inside an established session)".to_string(),
                        (false, true, true, false, _) => "FIN-ACK (session teardown)".to_string(),
                        (true, _, true, _, _) => "SYN+FIN (invalid, firewall evasion / OS fingerprinting)".to_string(),
                        _ => format!("Crafted flags {} ({})", raw.to_ascii_uppercase(), flag_names(&f)),
                    }
                }
            }
        }
        "UDP" => "UDP probe".to_string(),
        "ICMP" | "ICMPv6" => "ICMP probe".to_string(),
        "unknown" => "Packet (protocol not recorded by the sensor)".to_string(),
        other => format!("{other} packet"),
    };
    let (intent, severity) = match p.target_port {
        Some(22) | Some(2222) => ("SSH brute force", "high"),
        Some(23) | Some(2323) => ("Telnet brute force — Mirai-style IoT botnet", "high"),
        Some(445) | Some(139) => ("SMB exploitation / worm (EternalBlue-class)", "critical"),
        Some(3389) => ("RDP brute force / ransomware access", "critical"),
        Some(5900) | Some(5901) => ("VNC brute force", "high"),
        Some(5555) => ("Android ADB botnet", "high"),
        Some(6379) => ("Redis exploitation", "high"),
        Some(1433) | Some(3306) | Some(5432) | Some(27017) | Some(9200) => ("Database attack", "high"),
        Some(37215) | Some(52869) | Some(7547) | Some(60001) => ("Router exploit (Huawei / Realtek / TR-069)", "critical"),
        Some(80) | Some(81) | Some(443) | Some(8000) | Some(8080) | Some(8443) | Some(8888) => ("Web exploit / vulnerability scanner", "medium"),
        Some(25) | Some(465) | Some(587) => ("Spam / mail relay abuse", "medium"),
        Some(5060) | Some(5061) => ("SIP / VoIP toll fraud", "medium"),
        Some(21) => ("FTP brute force", "medium"),
        Some(123) | Some(1900) | Some(11211) | Some(19) | Some(389) => ("DDoS amplification reflector probe", "medium"),
        Some(53) => ("DNS probe", "low"),
        _ => ("Port scan / reconnaissance", "low"),
    };
    PacketClass { scan_type, intent: intent.into(), severity: severity.into() }
}

#[derive(Clone)]
pub struct IpJourneyService {
    client: reqwest::Client,
    cache: Arc<RwLock<HashMap<String, (i64, IpJourney)>>>,
    gate: Arc<Mutex<Option<Instant>>>,
    backoff_until: Arc<AtomicI64>,
    idb_backoff_until: Arc<AtomicI64>,
}

fn now_unix() -> i64 {
    Utc::now().timestamp()
}

fn as_i64(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn as_string(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn proto_name(n: Option<i64>) -> String {
    match n {
        Some(6) => "TCP".into(),
        Some(17) => "UDP".into(),
        Some(1) => "ICMP".into(),
        Some(58) => "ICMPv6".into(),
        Some(p) => format!("proto {p}"),
        None => "unknown".into(),
    }
}

/// Names of the flags set, in header order ("SYN+ACK").
fn flag_names(f: &crate::detection::tcp_flags::TcpFlagSet) -> String {
    [(f.urg, "URG"), (f.ack, "ACK"), (f.psh, "PSH"), (f.rst, "RST"), (f.syn, "SYN"), (f.fin, "FIN")]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join("+")
}

/// Human meaning of a TCP flag string as DShield records it (e.g. "S", "SA", "AP", "FPU").
/// Letter order does not matter: "AF" and "FA" are the same packet.
fn flags_meaning(flags: &str) -> Option<String> {
    let f = crate::detection::tcp_flags::TcpFlagSet::parse(flags);
    if f.is_empty() {
        return Some("NULL — no flags set; never sent by a normal TCP stack (stealth scan)".into());
    }
    let names = flag_names(&f);
    let what = match (f.syn, f.ack, f.fin, f.rst, f.psh, f.urg) {
        (true, false, false, false, false, false) => "connection attempt / port probe",
        (true, true, false, false, false, false) => "reply to a connection attempt (often backscatter from a spoofed flood)",
        (false, true, false, false, false, false) => "acknowledgement inside a session, or an ACK scan mapping firewall rules",
        (false, true, false, false, true, false) => "data sent inside an established session (e.g. a login attempt or exploit payload after the handshake)",
        (false, true, true, false, _, false) => "closing an established session",
        (false, _, false, true, false, false) => "connection refused / reset",
        (false, false, true, false, false, false) => "FIN without ACK — FIN scan (stealth)",
        (_, false, true, false, true, true) => "Xmas scan (stealth fingerprinting)",
        (true, _, true, _, _, _) => "SYN+FIN together — invalid combination used to evade firewalls / fingerprint the OS",
        _ => "unusual flag combination, typical of crafted scanner packets",
    };
    Some(format!("{names} — {what}"))
}

/// Splits keys such as "blocklistde22" into ("blocklist.de", Some(22), None) and
/// "blocklistdeasterisk" into ("blocklist.de", None, Some("Asterisk VoIP")).
fn decode_feed_key(key: &str) -> (String, Option<u16>, Option<String>) {
    const FEEDS: &[(&str, &str)] = &[
        ("blocklistde", "blocklist.de"),
        ("ciarmy", "CINS Army"),
        ("emergingthreats", "Emerging Threats"),
        ("etcompromised", "Emerging Threats"),
        ("feodotracker", "Feodo Tracker"),
    ];
    let Some((prefix, feed)) = FEEDS.iter().find(|(p, _)| key.starts_with(p)) else {
        return (key.to_string(), None, None);
    };
    let rest = &key[prefix.len()..];
    if rest.is_empty() {
        return (feed.to_string(), None, None);
    }
    if let Ok(port) = rest.parse::<u16>() {
        return (feed.to_string(), Some(port), None);
    }
    let service = match rest {
        "ssh" => "SSH",
        "mail" => "Mail (SMTP/POP/IMAP)",
        "apache" => "Web server (Apache)",
        "imap" | "courierimap" | "dovecot" => "IMAP",
        "courierpop3" | "pop3" => "POP3",
        "postfix" | "smtp" | "exim" => "SMTP",
        "pureftpd" | "proftpd" | "vsftpd" => "FTP",
        "wordpress" | "joomla" | "drupal" => "Web CMS login (WordPress/Joomla)",
        "http" | "nginx" => "Web server (HTTP)",
        "telnet" => "Telnet",
        "rdp" => "RDP",
        "vnc" => "VNC",
        "mysql" => "MySQL",
        "ftp" => "FTP",
        "sip" => "SIP / VoIP",
        "asterisk" => "Asterisk VoIP",
        "bots" => "Web bots / spam bots",
        "ircbot" => "IRC bot",
        "bruteforcelogin" => "Web login brute force",
        "strongips" => "Persistent attacker (strong IPs)",
        other => other,
    };
    (feed.to_string(), None, Some(service.to_string()))
}

impl IpJourneyService {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::builder()
                .user_agent("CyberTrace-Intelligence/2.0 (SOC dashboard; per-IP lookups, cached 30 min)")
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(30))
                .build()
                .expect("reqwest client"),
            cache: Arc::new(RwLock::new(HashMap::new())),
            gate: Arc::new(Mutex::new(None)),
            backoff_until: Arc::new(AtomicI64::new(0)),
            idb_backoff_until: Arc::new(AtomicI64::new(0)),
        }
    }

    async fn isc(&self, endpoint: &str, ip: &str) -> Result<Value, String> {
        let wait = self.backoff_until.load(Ordering::Relaxed) - now_unix();
        if wait > 0 {
            return Err(format!("DShield asked us to slow down; retry in {wait}s"));
        }
        {
            // Space requests so we stay a polite client of a free community service.
            let mut last = self.gate.lock().await;
            if let Some(t) = *last {
                let since = t.elapsed();
                if since < MIN_SPACING {
                    tokio::time::sleep(MIN_SPACING - since).await;
                }
            }
            *last = Some(Instant::now());
        }
        let url = format!("{ISC_API}/{endpoint}/{ip}?json");
        let resp = self.client.get(&url).send().await.map_err(|e| format!("{endpoint}: {e}"))?;
        let status = resp.status().as_u16();
        if status == 429 || status == 403 {
            let retry = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<i64>().ok())
                .unwrap_or(300)
                .clamp(60, 3600);
            self.backoff_until.store(now_unix() + retry, Ordering::Relaxed);
            warn!(endpoint, status, retry, "DShield rate limit honored");
            return Err(format!("{endpoint}: HTTP {status} (backing off {retry}s)"));
        }
        if !(200..300).contains(&status) {
            return Err(format!("{endpoint}: HTTP {status}"));
        }
        resp.json::<Value>().await.map_err(|e| format!("{endpoint}: {e}"))
    }

    /// Shodan InternetDB record for a public IP. Never called for private/reserved scopes.
    async fn device_profile(&self, ip: IpAddr) -> Option<DeviceProfile> {
        if std::env::var("CYBERTRACE_INTERNETDB").is_ok_and(|v| v == "0") {
            return None;
        }
        if !crate::geoip::classify_ip_scope(ip).2 {
            return None;
        }
        let source = "Shodan InternetDB (internetdb.shodan.io) — results of Shodan's Internet-wide scans".to_string();
        let fail = |e: String| Some(DeviceProfile { error: Some(e), source: source.clone(), ..Default::default() });
        let wait = self.idb_backoff_until.load(Ordering::Relaxed) - now_unix();
        if wait > 0 {
            return fail(format!("InternetDB asked us to slow down; retry in {wait}s"));
        }
        let resp = match self.client.get(format!("https://internetdb.shodan.io/{ip}")).send().await {
            Ok(r) => r,
            Err(e) => return fail(format!("InternetDB: {e}")),
        };
        let status = resp.status().as_u16();
        if status == 404 {
            return Some(DeviceProfile { found: false, source, ..Default::default() });
        }
        if status == 429 || status == 403 {
            let retry = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<i64>().ok())
                .unwrap_or(300)
                .clamp(60, 3600);
            self.idb_backoff_until.store(now_unix() + retry, Ordering::Relaxed);
            warn!(status, retry, "InternetDB rate limit honored");
            return fail(format!("InternetDB: HTTP {status} (backing off {retry}s)"));
        }
        if !(200..300).contains(&status) {
            return fail(format!("InternetDB: HTTP {status}"));
        }
        let v: Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => return fail(format!("InternetDB: {e}")),
        };
        let strs = |k: &str| -> Vec<String> {
            v.get(k).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
        };
        let cpes = strs("cpes");
        let tags = strs("tags");
        let open_ports: Vec<u16> =
            v.get("ports").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_u64).filter_map(|p| u16::try_from(p).ok()).collect();
        let scanned_os = cpes.iter().find(|c| c.starts_with("cpe:/o:")).map(|c| cpe_label(c));
        let (os, os_basis) = match scanned_os {
            Some(o) => (Some(o), Some("scan_cpe".to_string())),
            None => match os_from_software(&cpes) {
                Some(o) => (Some(o), Some("inferred_from_software".to_string())),
                None => (None, None),
            },
        };
        Some(DeviceProfile {
            found: true,
            os,
            os_basis,
            software: cpes.iter().filter(|c| !c.starts_with("cpe:/o:")).map(|c| cpe_label(c)).collect(),
            device_type: device_type(&tags, &cpes, &open_ports),
            hostnames: strs("hostnames").into_iter().filter(|h| !h.ends_with("localhost") && !h.starts_with("undefined.")).collect(),
            vulns: strs("vulns"),
            cpes,
            open_ports,
            tags,
            error: None,
            source,
        })
    }

    /// Only the packet log for one IP (one request), for the worldwide packet collector.
    pub async fn packets_only(&self, ip: IpAddr) -> Result<Vec<PacketRecord>, String> {
        let v = self.isc("ipdetails", &ip.to_string()).await?;
        let mut packets = parse_packets(&v);
        packets.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        packets.dedup_by(|a, b| a.timestamp == b.timestamp && a.source_port == b.source_port && a.target_port == b.target_port);
        packets.truncate(200);
        Ok(packets)
    }

    pub async fn journey(&self, ip: IpAddr) -> IpJourney {
        let addr = ip;
        let ip = ip.to_string();
        if let Some((at, j)) = self.cache.read().await.get(&ip) {
            if now_unix() - at < CACHE_TTL_SECS {
                let mut j = j.clone();
                j.cached = true;
                return j;
            }
        }
        let mut errors = Vec::new();

        let summary_v = self.isc("ip", &ip).await.unwrap_or_else(|e| {
            errors.push(e);
            Value::Null
        });
        let (details_r, device) = tokio::join!(self.isc("ipdetails", &ip), self.device_profile(addr));
        let details_v = details_r.unwrap_or_else(|e| {
            errors.push(e);
            Value::Null
        });

        let s = summary_v.get("ip");
        let dshield = s.map(|s| DshieldSummary {
            reports: as_i64(s.get("count")),
            targets: as_i64(s.get("attacks")),
            first_seen: as_string(s.get("mindate")),
            last_seen: as_string(s.get("maxdate")),
            updated: as_string(s.get("updated")),
            asn: as_i64(s.get("as")),
            as_name: as_string(s.get("asname")),
            as_country: as_string(s.get("ascountry")),
            as_size: as_i64(s.get("assize")),
            network: as_string(s.get("network")),
            abuse_contact: as_string(s.get("asabusecontact")).filter(|c| c.contains('@')),
            comment: as_string(s.get("comment")),
            max_risk: as_i64(s.get("maxrisk")),
        });

        let mut feed_history: Vec<FeedHistory> = s
            .and_then(|s| s.get("threatfeeds"))
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .map(|(k, v)| {
                        let (feed, port, named) = decode_feed_key(k);
                        FeedHistory {
                            service: named.or_else(|| port.and_then(|p| service_name(p, "TCP")).map(str::to_string)),
                            feed,
                            raw_key: k.clone(),
                            port,
                            first_seen: as_string(v.get("firstseen")),
                            last_seen: as_string(v.get("lastseen")),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        feed_history.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then(a.port.cmp(&b.port)));

        let mut packets = parse_packets(&details_v);
        packets.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        // DShield repeats identical rows when several sensors log the same packet.
        packets.dedup_by(|a, b| a.timestamp == b.timestamp && a.source_port == b.source_port && a.target_port == b.target_port);
        for p in packets.iter_mut() {
            p.classification = Some(classify_packet(p));
        }

        let mut ports: HashMap<(u16, String), PortTarget> = HashMap::new();
        let mut protocols: BTreeMap<String, usize> = BTreeMap::new();
        let mut days = std::collections::BTreeSet::new();
        for p in &packets {
            *protocols.entry(p.protocol.clone()).or_default() += 1;
            if let Some(d) = p.timestamp.split(' ').next() {
                days.insert(d.to_string());
            }
            if let Some(port) = p.target_port {
                let e = ports.entry((port, p.protocol.clone())).or_insert_with(|| PortTarget {
                    port,
                    protocol: p.protocol.clone(),
                    service: p.service.clone(),
                    packets: 0,
                    first: p.timestamp.clone(),
                    last: p.timestamp.clone(),
                });
                e.packets += 1;
                if p.timestamp < e.first {
                    e.first = p.timestamp.clone();
                }
                if p.timestamp > e.last {
                    e.last = p.timestamp.clone();
                }
            }
        }
        let mut targeted_ports: Vec<PortTarget> = ports.into_values().collect();
        targeted_ports.sort_by(|a, b| b.packets.cmp(&a.packets).then(a.port.cmp(&b.port)));
        let packets_total = packets.len();
        packets.truncate(MAX_PACKETS);

        let j = IpJourney {
            ip: ip.clone(),
            fetched_at: Utc::now().to_rfc3339(),
            dshield,
            feed_history,
            device,
            packets,
            packets_total,
            targeted_ports,
            protocols,
            days_active: days.len(),
            errors,
            cached: false,
            source: "SANS Internet Storm Center / DShield (api/ip, api/ipdetails) — firewall & honeypot logs from sensors worldwide".into(),
            note: "Packets this IP sent that DShield's sensors logged: time, source port, target port (the service it went after), protocol and TCP flags. Victim IP addresses are not published by DShield, so this shows what it attacked and when, not whose machines.".into(),
        };
        let mut cache = self.cache.write().await;
        if cache.len() >= CACHE_CAP {
            let cutoff = now_unix() - CACHE_TTL_SECS;
            cache.retain(|_, (at, _)| *at >= cutoff);
            if cache.len() >= CACHE_CAP {
                cache.clear();
            }
        }
        cache.insert(ip, (now_unix(), j.clone()));
        j
    }
}

impl Default for IpJourneyService {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_feed_keys_and_flags() {
        assert_eq!(decode_feed_key("blocklistde22"), ("blocklist.de".to_string(), Some(22), None));
        assert_eq!(decode_feed_key("ciarmy"), ("CINS Army".to_string(), None, None));
        assert_eq!(decode_feed_key("blocklistdeasterisk").2.as_deref(), Some("Asterisk VoIP"));
        assert!(flags_meaning("S").unwrap().contains("SYN"));
        assert_eq!(proto_name(Some(17)), "UDP");
        let p = PacketRecord {
            timestamp: "2026-12-13 10:00:00".into(),
            source_port: Some(40000),
            target_port: Some(23),
            protocol: "TCP".into(),
            flags: Some("S".into()),
            flags_meaning: None,
            service: None,
            classification: None,
        };
        let c = classify_packet(&p);
        assert!(c.intent.contains("Mirai"));
        assert!(c.scan_type.starts_with("SYN"));
    }

    #[test]
    fn named_feed_keys_decode() {
        assert_eq!(decode_feed_key("blocklistdecourierimap"), ("blocklist.de".into(), None, Some("IMAP".into())));
        assert_eq!(decode_feed_key("blocklistde22"), ("blocklist.de".into(), Some(22), None));
    }

    #[test]
    fn flag_combinations_are_decoded() {
        assert!(flags_meaning("AP").unwrap().starts_with("ACK+PSH — data sent"));
        assert_eq!(flags_meaning("AF"), flags_meaning("FA"));
        assert!(flags_meaning("S").unwrap().contains("connection attempt"));
        let mut p = PacketRecord {
            timestamp: String::new(),
            source_port: None,
            target_port: Some(22),
            protocol: "TCP".into(),
            flags: Some("AP".into()),
            flags_meaning: None,
            service: None,
            classification: None,
        };
        assert!(classify_packet(&p).scan_type.starts_with("PSH-ACK"));
        p.flags = Some("AF".into());
        assert!(classify_packet(&p).scan_type.starts_with("FIN-ACK"));
    }

    #[test]
    fn cpe_os_labels() {
        assert_eq!(cpe_label("cpe:/o:canonical:ubuntu_linux"), "Canonical Ubuntu Linux");
        assert_eq!(cpe_label("cpe:/a:f5:nginx"), "F5 Nginx");
        assert_eq!(os_from_software(&["cpe:/a:microsoft:internet_information_services:10.0".into()]).as_deref(), Some("Microsoft Windows"));
        assert_eq!(os_from_software(&["cpe:/a:f5:nginx".into()]), None);
        assert_eq!(device_type(&["tor".into()], &[], &[]).as_deref(), Some("Tor relay / exit node"));
    }
}
