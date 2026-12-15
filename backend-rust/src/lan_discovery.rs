//! Local network (LAN) device discovery: which devices are connected to the same network as
//! this PC (for example every host of 192.168.0.0/24 behind the router 192.168.0.1).
//!
//! * **Passive** (every request): the kernel's neighbour table `/proc/net/arp` lists every device
//!   this PC exchanged frames with recently: IP, MAC address and interface. No packet is sent.
//! * **Active sweep** (user-triggered, Analyst role, audit-logged, one per minute): an
//!   unprivileged ICMP echo (`SOCK_DGRAM`/`IPPROTO_ICMP`, allowed by `net.ipv4.ping_group_range`)
//!   plus TCP connect probes to a few common ports, for every address of a private subnet that is
//!   directly attached to one of this PC's interfaces. Answers (and the ARP resolution they cause)
//!   reveal devices that have not talked to this PC yet. Only RFC 1918 / link-local subnets of
//!   at most 1,024 addresses are accepted: this never scans the Internet.
//!
//! The vendor comes from the MAC's IEEE OUI (nmap's `nmap-mac-prefixes` or `ieee-data/oui.txt`);
//! a locally administered (randomised) MAC, as phones use for privacy, has no vendor. Device
//! hints from open ports are hints, never an identification.

use chrono::Utc;
use ipnet::Ipv4Net;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{RwLock, Semaphore};

const SCAN_COOLDOWN_SECS: i64 = 60;
const MAX_HOSTS: u64 = 1024;
const QUICK_PORTS: [u16; 6] = [80, 443, 22, 445, 62078, 8080];
const DEEP_PORTS: [u16; 16] = [21, 22, 23, 53, 80, 139, 443, 445, 554, 1883, 3389, 5000, 7000, 8009, 8080, 9100];

#[derive(Debug, Clone, Serialize)]
pub struct LanDevice {
    pub ip: String,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    /// Locally administered MAC (privacy / randomised address, typical of phones).
    pub mac_randomized: bool,
    pub interface: Option<String>,
    pub hostname: Option<String>,
    pub is_gateway: bool,
    pub is_this_pc: bool,
    pub first_seen: String,
    pub last_seen: String,
    /// How the device was seen: "arp-table", "icmp", "tcp/443"…
    pub seen_by: Vec<String>,
    pub open_ports: Vec<u16>,
    pub rtt_ms: Option<f64>,
    pub device_hints: Vec<String>,
    /// In the kernel's neighbour table right now (complete entry).
    pub in_arp_table: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LanSubnet {
    pub interface: String,
    pub cidr: String,
    pub local_ip: String,
    pub addresses: u64,
    pub gateway: Option<String>,
    pub scannable: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct LanScanStatus {
    pub running: bool,
    pub subnet: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub hosts_total: u64,
    pub hosts_probed: u64,
    pub devices_found: u64,
    pub requested_by: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LanSnapshot {
    pub now: String,
    pub hostname: String,
    pub subnets: Vec<LanSubnet>,
    pub devices: Vec<LanDevice>,
    pub scan: LanScanStatus,
    pub enabled: bool,
    pub vendor_db: Option<String>,
    pub note: String,
}

#[derive(Default)]
struct LanState {
    devices: BTreeMap<u32, LanDevice>,
    scan: LanScanStatus,
    last_scan_unix: i64,
}

#[derive(Clone)]
pub struct LanService {
    state: Arc<RwLock<LanState>>,
    enabled: bool,
}

impl Default for LanService {
    fn default() -> Self {
        Self::new()
    }
}

// ---------- MAC vendor (IEEE OUI) ----------

struct VendorDb {
    source: String,
    map: HashMap<String, String>,
}

fn vendor_db() -> &'static Option<VendorDb> {
    static DB: OnceLock<Option<VendorDb>> = OnceLock::new();
    DB.get_or_init(|| {
        if let Ok(text) = std::fs::read_to_string("/usr/share/nmap/nmap-mac-prefixes") {
            let map = text
                .lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| {
                    let (p, v) = l.split_once(char::is_whitespace)?;
                    Some((p.trim().to_ascii_uppercase(), v.trim().to_string()))
                })
                .collect();
            return Some(VendorDb { source: "nmap-mac-prefixes (IEEE OUI)".into(), map });
        }
        if let Ok(text) = std::fs::read_to_string("/usr/share/ieee-data/oui.txt") {
            let map = text
                .lines()
                .filter(|l| l.contains("(base 16)"))
                .filter_map(|l| {
                    let (p, v) = l.split_once("(base 16)")?;
                    Some((p.trim().to_ascii_uppercase(), v.trim().to_string()))
                })
                .collect();
            return Some(VendorDb { source: "IEEE oui.txt".into(), map });
        }
        None
    })
}

/// Vendor of a MAC address by its longest registered prefix (MA-S 36 bit, MA-M 28 bit, MA-L 24 bit).
pub fn mac_vendor(mac: &str) -> Option<String> {
    let hex: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_uppercase();
    if hex.len() != 12 || mac_is_local(mac) {
        return None;
    }
    let db = vendor_db().as_ref()?;
    [9usize, 7, 6].iter().find_map(|n| db.map.get(&hex[..*n]).cloned())
}

/// Locally administered bit (0x02 of the first octet) set: a randomised / private MAC.
pub fn mac_is_local(mac: &str) -> bool {
    u8::from_str_radix(mac.get(0..2).unwrap_or("00"), 16).map(|b| b & 0x02 != 0).unwrap_or(false)
}

// ---------- neighbour table ----------

#[derive(Debug, Clone, PartialEq)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub mac: String,
    pub device: String,
    pub complete: bool,
}

pub fn parse_proc_arp(text: &str) -> Vec<ArpEntry> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 6 {
                return None;
            }
            let ip = f[0].parse().ok()?;
            let flags = u32::from_str_radix(f[2].trim_start_matches("0x"), 16).unwrap_or(0);
            let mac = f[3].to_ascii_lowercase();
            Some(ArpEntry { ip, complete: flags & 0x2 != 0 && mac != "00:00:00:00:00:00", mac, device: f[5].to_string() })
        })
        .collect()
}

fn read_arp() -> Vec<ArpEntry> {
    std::fs::read_to_string("/proc/net/arp").map(|t| parse_proc_arp(&t)).unwrap_or_default()
}

fn is_private_v4(a: Ipv4Addr) -> bool {
    a.is_private() || a.is_link_local()
}

/// Private IPv4 subnets directly attached to this PC's interfaces.
pub fn attached_subnets() -> (String, Vec<LanSubnet>) {
    let host = crate::forensics::host_identity();
    // Entries look like "192.168.0.1 via wlp6s0".
    let gateways: Vec<Ipv4Addr> = host.default_gateways.iter().filter_map(|g| g.split_whitespace().next()?.parse().ok()).collect();
    let mut out = Vec::new();
    for iface in &host.interfaces {
        if iface.name == "lo" {
            continue;
        }
        for a in &iface.addresses {
            let (Ok(ip), Some(len)) = (a.ip.parse::<Ipv4Addr>(), a.prefix_len) else { continue };
            if !is_private_v4(ip) {
                continue;
            }
            let Ok(net) = Ipv4Net::new(ip, len) else { continue };
            let net = net.trunc();
            let addresses = 1u64 << (32 - len as u32);
            out.push(LanSubnet {
                interface: iface.name.clone(),
                cidr: net.to_string(),
                local_ip: ip.to_string(),
                addresses,
                gateway: gateways.iter().find(|g| net.contains(*g)).map(|g| g.to_string()),
                scannable: addresses <= MAX_HOSTS && len <= 30,
            });
        }
    }
    (host.hostname, out)
}

// ---------- probes ----------

/// One unprivileged ICMP echo. Returns the round-trip time when the host answers.
fn icmp_ping_blocking(dst: Ipv4Addr, timeout: Duration) -> Option<f64> {
    // SAFETY: plain libc socket calls on a descriptor we own and close on every path.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP);
        if fd < 0 {
            return None;
        }
        let tv = libc::timeval { tv_sec: timeout.as_secs() as libc::time_t, tv_usec: timeout.subsec_micros() as libc::suseconds_t };
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void, std::mem::size_of::<libc::timeval>() as u32);
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_addr.s_addr = u32::from(dst).to_be();
        if libc::connect(fd, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_in>() as u32) != 0 {
            libc::close(fd);
            return None;
        }
        // Echo request; the kernel sets the identifier and the checksum for ping sockets.
        let pkt: [u8; 16] = [8, 0, 0, 0, 0, 0, 0, 1, b'C', b'T', b'L', b'A', b'N', 0, 0, 0];
        let t0 = Instant::now();
        if libc::send(fd, pkt.as_ptr() as *const libc::c_void, pkt.len(), 0) < 0 {
            libc::close(fd);
            return None;
        }
        let mut buf = [0u8; 128];
        let deadline = t0 + timeout;
        let mut rtt = None;
        while Instant::now() < deadline {
            let n = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
            if n <= 0 {
                break;
            }
            if buf[0] == 0 {
                rtt = Some(t0.elapsed().as_secs_f64() * 1000.0);
                break;
            }
        }
        libc::close(fd);
        rtt
    }
}

async fn tcp_open(ip: Ipv4Addr, port: u16, timeout: Duration) -> bool {
    matches!(tokio::time::timeout(timeout, tokio::net::TcpStream::connect(SocketAddr::new(IpAddr::V4(ip), port))).await, Ok(Ok(_)))
}

pub fn port_hint(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "FTP server",
        22 => "SSH (Linux / router / NAS)",
        23 => "Telnet (old router / IoT — insecure)",
        53 => "DNS server (usually the router)",
        80 | 8080 => "Web interface",
        139 | 445 => "Windows / SMB file sharing",
        443 => "HTTPS web interface",
        554 => "IP camera / RTSP stream",
        1883 => "MQTT (smart-home / IoT)",
        3389 => "Windows Remote Desktop",
        5000 | 7000 => "AirPlay / UPnP / NAS",
        8009 => "Chromecast / Google Cast",
        9100 => "Network printer (JetDirect)",
        62078 => "Apple iPhone / iPad (sync service)",
        _ => return None,
    })
}

fn hints(ports: &[u16], vendor: Option<&str>, randomized: bool, gateway: bool) -> Vec<String> {
    let mut h: Vec<String> = Vec::new();
    if gateway {
        h.push("Default gateway (router)".into());
    }
    if randomized {
        h.push("Private/randomised MAC (typical of phones & laptops)".into());
    }
    if let Some(v) = vendor {
        h.push(format!("Made by {v}"));
    }
    for p in ports {
        if let Some(x) = port_hint(*p) {
            let s = format!("port {p}: {x}");
            if !h.contains(&s) {
                h.push(s);
            }
        }
    }
    h
}

impl LanService {
    pub fn new() -> Self {
        let enabled = std::env::var("CYBERTRACE_LAN_SCAN").map(|v| v != "0" && !v.eq_ignore_ascii_case("false")).unwrap_or(true);
        Self { state: Arc::new(RwLock::new(LanState::default())), enabled }
    }

    /// Current view: neighbour table merged with everything the last sweeps found.
    pub async fn snapshot(&self) -> LanSnapshot {
        let (hostname, subnets) = attached_subnets();
        let arp = read_arp();
        let now = Utc::now().to_rfc3339();
        let mut st = self.state.write().await;
        for d in st.devices.values_mut() {
            d.in_arp_table = false;
        }
        for e in arp.iter().filter(|e| e.complete) {
            let Some(sn) = subnets.iter().find(|s| s.cidr.parse::<Ipv4Net>().is_ok_and(|n| n.contains(&e.ip))) else { continue };
            let gw = sn.gateway.as_deref() == Some(e.ip.to_string().as_str());
            let d = st.devices.entry(u32::from(e.ip)).or_insert_with(|| new_device(e.ip, &now));
            d.mac = Some(e.mac.clone());
            d.mac_randomized = mac_is_local(&e.mac);
            d.vendor = mac_vendor(&e.mac);
            d.interface = Some(e.device.clone());
            d.is_gateway = gw;
            d.in_arp_table = true;
            d.last_seen = now.clone();
            if !d.seen_by.iter().any(|s| s == "arp-table") {
                d.seen_by.push("arp-table".into());
            }
        }
        // This PC itself, on each attached subnet.
        for sn in &subnets {
            if let Ok(ip) = sn.local_ip.parse::<Ipv4Addr>() {
                let d = st.devices.entry(u32::from(ip)).or_insert_with(|| new_device(ip, &now));
                d.is_this_pc = true;
                d.hostname = Some(hostname.clone());
                d.interface = Some(sn.interface.clone());
                d.last_seen = now.clone();
                let host = crate::forensics::host_identity();
                if let Some(m) = host.interfaces.iter().find(|i| i.name == sn.interface).and_then(|i| i.mac.clone()) {
                    d.vendor = mac_vendor(&m);
                    d.mac_randomized = mac_is_local(&m);
                    d.mac = Some(m);
                }
            }
        }
        for d in st.devices.values_mut() {
            d.device_hints = hints(&d.open_ports, d.vendor.as_deref(), d.mac_randomized, d.is_gateway);
            if d.is_this_pc {
                d.device_hints.insert(0, "This PC".into());
            }
        }
        // PTR names for devices without one (non-blocking: cached answers only, lookups start in background).
        let missing: Vec<IpAddr> = st.devices.values().filter(|d| d.hostname.is_none()).filter_map(|d| d.ip.parse().ok()).collect();
        drop(st);
        let names = crate::rdns::lookup_many(&missing, Duration::from_millis(0)).await;
        let mut st = self.state.write().await;
        for (ip, name) in names {
            if let IpAddr::V4(v4) = ip {
                if let Some(d) = st.devices.get_mut(&u32::from(v4)) {
                    d.hostname = Some(name);
                }
            }
        }
        let devices: Vec<LanDevice> = st
            .devices
            .values()
            .filter(|d| subnets.iter().any(|s| s.cidr.parse::<Ipv4Net>().is_ok_and(|n| d.ip.parse::<Ipv4Addr>().is_ok_and(|a| n.contains(&a)))))
            .cloned()
            .collect();
        LanSnapshot {
            now,
            hostname,
            subnets,
            devices,
            scan: st.scan.clone(),
            enabled: self.enabled,
            vendor_db: vendor_db().as_ref().map(|v| v.source.clone()),
            note: "Devices on your own local network. Passive: the kernel neighbour (ARP) table shows every device this PC exchanged frames with recently. 'Scan network' additionally sends one ping and a few TCP connection attempts to every address of the chosen private subnet (only subnets attached to this PC, at most 1,024 addresses). Phones and firewalled devices may not answer and can be missing; devices that sleep drop out of the ARP table after a few minutes. Vendor = IEEE owner of the MAC prefix; port hints are hints, not identification.".into(),
        }
    }

    /// Validates the subnet and starts a sweep in the background. Returns the subnet scanned.
    pub async fn start_scan(&self, cidr: Option<String>, user: &str) -> Result<LanSubnet, String> {
        if !self.enabled {
            return Err("LAN scanning is disabled (CYBERTRACE_LAN_SCAN=0)".into());
        }
        let (_, subnets) = attached_subnets();
        let sn = match cidr.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
            Some(c) => subnets.iter().find(|s| s.cidr == c).cloned().ok_or_else(|| format!("{c} is not a private subnet attached to this PC"))?,
            None => subnets
                .iter()
                .find(|s| s.gateway.is_some() && s.scannable)
                .or_else(|| subnets.iter().find(|s| s.scannable))
                .cloned()
                .ok_or("No private subnet is attached to this PC")?,
        };
        if !sn.scannable {
            return Err(format!("{} has {} addresses; only subnets up to {MAX_HOSTS} addresses are scanned", sn.cidr, sn.addresses));
        }
        {
            let mut st = self.state.write().await;
            if st.scan.running {
                return Err("A scan is already running".into());
            }
            let now = Utc::now().timestamp();
            if now - st.last_scan_unix < SCAN_COOLDOWN_SECS {
                return Err(format!("Please wait {} s before the next scan", SCAN_COOLDOWN_SECS - (now - st.last_scan_unix)));
            }
            st.last_scan_unix = now;
            let net: Ipv4Net = sn.cidr.parse().map_err(|_| "bad subnet".to_string())?;
            st.scan = LanScanStatus {
                running: true,
                subnet: Some(sn.cidr.clone()),
                started_at: Some(Utc::now().to_rfc3339()),
                hosts_total: net.hosts().count() as u64,
                requested_by: Some(user.to_string()),
                ..Default::default()
            };
        }
        let me = self.clone();
        let sn2 = sn.clone();
        tokio::spawn(async move { me.run_scan(sn2).await });
        Ok(sn)
    }

    async fn run_scan(&self, sn: LanSubnet) {
        let Ok(net) = sn.cidr.parse::<Ipv4Net>() else { return };
        let local: Option<Ipv4Addr> = sn.local_ip.parse().ok();
        let hosts: Vec<Ipv4Addr> = net.hosts().filter(|h| Some(*h) != local).collect();
        let sem = Arc::new(Semaphore::new(64));
        let mut tasks = Vec::new();
        for ip in hosts {
            let sem = sem.clone();
            let me = self.clone();
            tasks.push(tokio::spawn(async move {
                let _permit = sem.acquire_owned().await;
                let ping = tokio::task::spawn_blocking(move || icmp_ping_blocking(ip, Duration::from_millis(700))).await.ok().flatten();
                let mut open = Vec::new();
                for p in QUICK_PORTS {
                    if tcp_open(ip, p, Duration::from_millis(350)).await {
                        open.push(p);
                    }
                }
                me.record(ip, ping, &open).await;
                me.state.write().await.scan.hosts_probed += 1;
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
        // Deeper port check on every device now known on the subnet (answers + ARP table).
        let _ = self.snapshot().await;
        let found: Vec<Ipv4Addr> = {
            let st = self.state.read().await;
            st.devices.values().filter(|d| !d.is_this_pc).filter_map(|d| d.ip.parse::<Ipv4Addr>().ok()).filter(|a| net.contains(a)).collect()
        };
        let sem = Arc::new(Semaphore::new(32));
        let mut tasks = Vec::new();
        for ip in found {
            let sem = sem.clone();
            let me = self.clone();
            tasks.push(tokio::spawn(async move {
                let _permit = sem.acquire_owned().await;
                let mut open = Vec::new();
                for p in DEEP_PORTS {
                    if tcp_open(ip, p, Duration::from_millis(400)).await {
                        open.push(p);
                    }
                }
                me.record(ip, None, &open).await;
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
        let addrs: Vec<IpAddr> = self.state.read().await.devices.values().filter_map(|d| d.ip.parse().ok()).collect();
        let names = crate::rdns::lookup_many(&addrs, Duration::from_millis(2500)).await;
        let snap = self.snapshot().await;
        let mut st = self.state.write().await;
        for (ip, name) in names {
            if let IpAddr::V4(v4) = ip {
                if let Some(d) = st.devices.get_mut(&u32::from(v4)) {
                    if !d.is_this_pc {
                        d.hostname = Some(name);
                    }
                }
            }
        }
        st.scan.running = false;
        st.scan.finished_at = Some(Utc::now().to_rfc3339());
        st.scan.devices_found = snap.devices.iter().filter(|d| !d.is_this_pc && net.contains(&d.ip.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED))).count() as u64;
    }

    async fn record(&self, ip: Ipv4Addr, ping: Option<f64>, open: &[u16]) {
        if ping.is_none() && open.is_empty() {
            return;
        }
        let now = Utc::now().to_rfc3339();
        let mut st = self.state.write().await;
        let d = st.devices.entry(u32::from(ip)).or_insert_with(|| new_device(ip, &now));
        d.last_seen = now;
        if let Some(r) = ping {
            d.rtt_ms = Some((r * 10.0).round() / 10.0);
            if !d.seen_by.iter().any(|s| s == "icmp") {
                d.seen_by.push("icmp".into());
            }
        }
        for p in open {
            if !d.open_ports.contains(p) {
                d.open_ports.push(*p);
            }
            let tag = format!("tcp/{p}");
            if !d.seen_by.contains(&tag) {
                d.seen_by.push(tag);
            }
        }
        d.open_ports.sort_unstable();
    }
}

fn new_device(ip: Ipv4Addr, now: &str) -> LanDevice {
    LanDevice {
        ip: ip.to_string(),
        mac: None,
        vendor: None,
        mac_randomized: false,
        interface: None,
        hostname: None,
        is_gateway: false,
        is_this_pc: false,
        first_seen: now.to_string(),
        last_seen: now.to_string(),
        seen_by: vec![],
        open_ports: vec![],
        rtt_ms: None,
        device_hints: vec![],
        in_arp_table: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_arp_table_and_mac_bits() {
        let t = "IP address       HW type     Flags       HW address            Mask     Device\n\
                 192.168.0.107    0x1         0x2         80:af:ca:c6:f1:8f     *        wlp6s0\n\
                 192.168.0.50     0x1         0x0         00:00:00:00:00:00     *        wlp6s0\n\
                 192.168.0.104    0x1         0x2         56:2f:00:3a:de:6d     *        wlp6s0\n";
        let e = parse_proc_arp(t);
        assert_eq!(e.len(), 3);
        assert!(e[0].complete && !e[1].complete && e[2].complete);
        assert_eq!(e[0].device, "wlp6s0");
        assert!(!mac_is_local("80:af:ca:c6:f1:8f"));
        assert!(mac_is_local("56:2f:00:3a:de:6d"));
        assert_eq!(port_hint(62078), Some("Apple iPhone / iPad (sync service)"));
    }
}
