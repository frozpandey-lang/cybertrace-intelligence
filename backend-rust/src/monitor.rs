use crate::geoip::classify_ip_scope;
use crate::models::{InterfaceThroughput, MonitorHealthSnapshot, PacketSample, ThroughputPoint};
use chrono::Utc;
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use serde_json::json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, RwLock};
use tracing::{info, warn};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ObservedPacketEvent {
    pub observed_at: String,
    pub interface_name: String,
    pub capture_mode: String,
    pub ip_version: String,
    pub protocol: String,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub direction: String,
    pub byte_count: i64,
    pub packet_count: i64,
    pub ttl_hop_limit: Option<u8>,
    pub tcp_flags: Option<String>,
    pub tcp_seq: Option<u64>,
    pub tcp_window: Option<u16>,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub dns_qname: Option<String>,
    pub dns_qtype: Option<String>,
    pub dns_is_response: Option<bool>,
    pub dns_rcode: Option<String>,
    pub connection_state: Option<String>,
    /// Program on this host that owns the socket (kernel socket mode only).
    pub process: Option<crate::process_map::ProcessInfo>,
    /// True when this event marks the start of a connection (TCP SYN without ACK on the wire,
    /// or a socket first seen by the kernel socket monitor). Used by the behaviour detector.
    pub flow_start: bool,
    pub sample: Option<PacketSample>,
}

/// Number of per-second throughput points retained in memory (15 minutes).
pub const THROUGHPUT_HISTORY_LEN: usize = 900;

#[derive(Default)]
pub struct ThroughputState {
    pub interfaces: Vec<InterfaceThroughput>,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub rx_packets_per_sec: f64,
    pub tx_packets_per_sec: f64,
    pub history: VecDeque<ThroughputPoint>,
}

pub struct MonitorMetrics {
    pub capture_mode: RwLock<String>,
    pub active_interfaces: RwLock<Vec<String>>,
    pub packets_captured: AtomicU64,
    pub flows_processed: AtomicU64,
    pub backpressure_drops: AtomicU64,
    pub rx_bytes_total: AtomicU64,
    pub tx_bytes_total: AtomicU64,
    pub active_flows: AtomicU64,
    pub sample_interval_ms: AtomicU64,
    pub throughput: RwLock<ThroughputState>,
    pub queue_capacity: usize,
}

impl MonitorMetrics {
    pub fn new(queue_capacity: usize) -> Self {
        Self {
            capture_mode: RwLock::new("initializing".to_string()),
            active_interfaces: RwLock::new(Vec::new()),
            packets_captured: AtomicU64::new(0),
            flows_processed: AtomicU64::new(0),
            backpressure_drops: AtomicU64::new(0),
            rx_bytes_total: AtomicU64::new(0),
            tx_bytes_total: AtomicU64::new(0),
            active_flows: AtomicU64::new(0),
            sample_interval_ms: AtomicU64::new(1000),
            throughput: RwLock::new(ThroughputState::default()),
            queue_capacity,
        }
    }

    pub async fn snapshot(&self, current_queue_depth: usize) -> MonitorHealthSnapshot {
        let tp = self.throughput.read().await;
        MonitorHealthSnapshot {
            capture_mode: self.capture_mode.read().await.clone(),
            active_interfaces: self.active_interfaces.read().await.clone(),
            packets_captured: self.packets_captured.load(Ordering::Relaxed),
            flows_processed: self.flows_processed.load(Ordering::Relaxed),
            queue_depth: current_queue_depth,
            queue_capacity: self.queue_capacity,
            backpressure_drops: self.backpressure_drops.load(Ordering::Relaxed),
            rx_bytes_total: self.rx_bytes_total.load(Ordering::Relaxed),
            tx_bytes_total: self.tx_bytes_total.load(Ordering::Relaxed),
            rx_bytes_per_sec: tp.rx_bytes_per_sec,
            tx_bytes_per_sec: tp.tx_bytes_per_sec,
            rx_packets_per_sec: tp.rx_packets_per_sec,
            tx_packets_per_sec: tp.tx_packets_per_sec,
            active_flows: self.active_flows.load(Ordering::Relaxed),
            sample_interval_ms: self.sample_interval_ms.load(Ordering::Relaxed),
            interfaces: tp.interfaces.clone(),
            timestamp: Utc::now().to_rfc3339(),
        }
    }

    pub async fn throughput_history(&self, last_seconds: usize) -> Vec<ThroughputPoint> {
        let tp = self.throughput.read().await;
        let skip = tp.history.len().saturating_sub(last_seconds);
        tp.history.iter().skip(skip).cloned().collect()
    }
}

/// Discovers authorized active Linux network interfaces from `/sys/class/net`.
pub fn discover_authorized_interfaces(configured: &[String]) -> Vec<String> {
    let mut available = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.is_empty() {
                available.push(name);
            }
        }
    }
    available.sort();

    let auto_mode = configured.is_empty()
        || configured
            .iter()
            .any(|s| s.eq_ignore_ascii_case("auto") || s == "*");

    if auto_mode {
        let non_lo: Vec<String> = available
            .iter()
            .filter(|n| n.as_str() != "lo")
            .cloned()
            .collect();
        if non_lo.is_empty() {
            available
        } else {
            non_lo
        }
    } else {
        available
            .into_iter()
            .filter(|n| configured.iter().any(|c| c == n))
            .collect()
    }
}

/// Attempts to open a non-blocking Linux `AF_PACKET` raw socket (requires `CAP_NET_RAW`).
fn try_open_af_packet_socket(bind_iface: Option<&str>) -> std::io::Result<OwnedFd> {
    let proto = (libc::ETH_P_ALL as u16).to_be() as i32;
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            proto,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    if let Some(ifname) = bind_iface {
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        let bytes = ifname.as_bytes();
        let copy_len = bytes.len().min(libc::IFNAMSIZ - 1);
        for (i, b) in bytes[..copy_len].iter().enumerate() {
            ifr.ifr_name[i] = *b as libc::c_char;
        }
        let rc = unsafe { libc::ioctl(owned.as_raw_fd(), libc::SIOCGIFINDEX as _, &mut ifr) };
        if rc == 0 {
            let ifindex = unsafe { ifr.ifr_ifru.ifru_ifindex };
            let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            sll.sll_family = libc::AF_PACKET as u16;
            sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
            sll.sll_ifindex = ifindex;
            let _ = unsafe {
                libc::bind(
                    owned.as_raw_fd(),
                    &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_ll>() as u32,
                )
            };
        }
    }
    Ok(owned)
}

/// Spawns the network monitoring engine: a 1-second interface throughput sampler plus either raw
/// `AF_PACKET` capture (with `CAP_NET_RAW`) aggregated into per-second flows, or unprivileged
/// kernel socket telemetry via `sock_diag` netlink with real per-connection byte counters.
pub fn spawn_network_monitor(
    configured_interfaces: Vec<String>,
    poll_ms: u64,
    metrics: Arc<MonitorMetrics>,
    tx: mpsc::Sender<ObservedPacketEvent>,
) {
    let interval_ms = poll_ms.clamp(250, 10_000);
    metrics.sample_interval_ms.store(interval_ms, Ordering::Relaxed);

    tokio::spawn(async move {
        let active_ifaces = discover_authorized_interfaces(&configured_interfaces);
        *metrics.active_interfaces.write().await = active_ifaces.clone();

        {
            let m = metrics.clone();
            let ifaces = active_ifaces.clone();
            tokio::spawn(async move { run_throughput_sampler(ifaces, interval_ms, m).await });
        }

        let bind_opt = if active_ifaces.len() == 1 {
            active_ifaces.first().map(|s| s.as_str())
        } else {
            None
        };

        match try_open_af_packet_socket(bind_opt) {
            Ok(raw_fd) => {
                info!(
                    interfaces = ?active_ifaces,
                    flush_ms = interval_ms,
                    "CAP_NET_RAW available: raw AF_PACKET capture with per-second flow aggregation"
                );
                *metrics.capture_mode.write().await = "af_packet_raw".to_string();
                run_af_packet_loop(raw_fd, active_ifaces, interval_ms, metrics, tx).await;
            }
            Err(err) => {
                info!(
                    reason = %err,
                    interfaces = ?active_ifaces,
                    "CAP_NET_RAW unavailable; using kernel sock_diag socket telemetry (real per-connection counters)"
                );
                *metrics.capture_mode.write().await = "socket_diag".to_string();
                run_socket_diag_loop(active_ifaces, interval_ms, metrics, tx).await;
            }
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Interface throughput (both modes): /proc/net/dev sampled every interval.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct DevCounters {
    rx_bytes: u64,
    rx_packets: u64,
    rx_errs: u64,
    rx_drop: u64,
    tx_bytes: u64,
    tx_packets: u64,
    tx_errs: u64,
    tx_drop: u64,
}

fn read_proc_net_dev() -> HashMap<String, DevCounters> {
    let mut out = HashMap::new();
    let Ok(content) = std::fs::read_to_string("/proc/net/dev") else {
        return out;
    };
    for line in content.lines().skip(2) {
        let Some((iface, stats)) = line.split_once(':') else {
            continue;
        };
        let c: Vec<u64> = stats.split_whitespace().map(|v| v.parse().unwrap_or(0)).collect();
        if c.len() >= 12 {
            out.insert(
                iface.trim().to_string(),
                DevCounters {
                    rx_bytes: c[0],
                    rx_packets: c[1],
                    rx_errs: c[2],
                    rx_drop: c[3],
                    tx_bytes: c[8],
                    tx_packets: c[9],
                    tx_errs: c[10],
                    tx_drop: c[11],
                },
            );
        }
    }
    out
}

async fn run_throughput_sampler(active_ifaces: Vec<String>, interval_ms: u64, metrics: Arc<MonitorMetrics>) {
    let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut prev: Option<(Instant, HashMap<String, DevCounters>)> = None;

    loop {
        ticker.tick().await;
        let now = Instant::now();
        let current = read_proc_net_dev();
        let mut per_iface = Vec::new();
        let (mut rx_total, mut tx_total) = (0u64, 0u64);
        let (mut rx_bps, mut tx_bps, mut rx_pps, mut tx_pps) = (0f64, 0f64, 0f64, 0f64);

        for name in &active_ifaces {
            let Some(cur) = current.get(name) else { continue };
            rx_total += cur.rx_bytes;
            tx_total += cur.tx_bytes;
            let mut it = InterfaceThroughput {
                name: name.clone(),
                operstate: std::fs::read_to_string(format!("/sys/class/net/{name}/operstate"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|_| "unknown".into()),
                rx_bytes_total: cur.rx_bytes,
                tx_bytes_total: cur.tx_bytes,
                rx_packets_total: cur.rx_packets,
                tx_packets_total: cur.tx_packets,
                rx_errors: cur.rx_errs,
                tx_errors: cur.tx_errs,
                rx_drops: cur.rx_drop,
                tx_drops: cur.tx_drop,
                ..Default::default()
            };
            if let Some((t0, prev_map)) = &prev {
                if let Some(p) = prev_map.get(name) {
                    let secs = now.duration_since(*t0).as_secs_f64().max(0.001);
                    // Counters can reset when an interface is re-created; never report negatives.
                    it.rx_bytes_per_sec = cur.rx_bytes.saturating_sub(p.rx_bytes) as f64 / secs;
                    it.tx_bytes_per_sec = cur.tx_bytes.saturating_sub(p.tx_bytes) as f64 / secs;
                    it.rx_packets_per_sec = cur.rx_packets.saturating_sub(p.rx_packets) as f64 / secs;
                    it.tx_packets_per_sec = cur.tx_packets.saturating_sub(p.tx_packets) as f64 / secs;
                }
            }
            rx_bps += it.rx_bytes_per_sec;
            tx_bps += it.tx_bytes_per_sec;
            rx_pps += it.rx_packets_per_sec;
            tx_pps += it.tx_packets_per_sec;
            per_iface.push(it);
        }

        metrics.rx_bytes_total.store(rx_total, Ordering::Relaxed);
        metrics.tx_bytes_total.store(tx_total, Ordering::Relaxed);
        let first_sample = prev.is_none();
        {
            let mut tp = metrics.throughput.write().await;
            tp.interfaces = per_iface;
            tp.rx_bytes_per_sec = rx_bps;
            tp.tx_bytes_per_sec = tx_bps;
            tp.rx_packets_per_sec = rx_pps;
            tp.tx_packets_per_sec = tx_pps;
            if !first_sample {
                tp.history.push_back(ThroughputPoint {
                    timestamp: Utc::now().to_rfc3339(),
                    rx_bytes_per_sec: rx_bps,
                    tx_bytes_per_sec: tx_bps,
                    rx_packets_per_sec: rx_pps,
                    tx_packets_per_sec: tx_pps,
                    active_flows: metrics.active_flows.load(Ordering::Relaxed),
                });
                while tp.history.len() > THROUGHPUT_HISTORY_LEN {
                    tp.history.pop_front();
                }
            }
        }
        prev = Some((now, current));
    }
}

// ---------------------------------------------------------------------------------------------
// Privileged mode: raw AF_PACKET capture aggregated into per-interval flows.
// ---------------------------------------------------------------------------------------------

type FlowKey = (String, IpAddr, u16, IpAddr, u16, String);

fn interface_name_for_index(cache: &mut HashMap<i32, String>, ifindex: i32) -> String {
    if let Some(n) = cache.get(&ifindex) {
        return n.clone();
    }
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    let ptr = unsafe { libc::if_indextoname(ifindex as u32, buf.as_mut_ptr()) };
    let name = if ptr.is_null() {
        format!("ifindex{ifindex}")
    } else {
        unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().to_string()
    };
    cache.insert(ifindex, name.clone());
    name
}

async fn run_af_packet_loop(
    raw_fd: OwnedFd,
    active_ifaces: Vec<String>,
    flush_ms: u64,
    metrics: Arc<MonitorMetrics>,
    tx: mpsc::Sender<ObservedPacketEvent>,
) {
    #[allow(deprecated)]
    let Ok(async_fd) = AsyncFd::new(raw_fd) else {
        warn!("Failed wrapping AF_PACKET fd in Tokio AsyncFd");
        return;
    };

    let mut buf = vec![0u8; 65535];
    let mut ifname_cache: HashMap<i32, String> = HashMap::new();
    let mut flows: HashMap<FlowKey, ObservedPacketEvent> = HashMap::new();
    let mut udp_seen: HashMap<FlowKey, Instant> = HashMap::new();
    let mut sample_throttle = Instant::now() - Duration::from_secs(1);
    let mut flush = tokio::time::interval(Duration::from_millis(flush_ms));
    flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            ready = async_fd.readable() => {
                let Ok(mut guard) = ready else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                // Drain everything currently queued on the socket.
                loop {
                    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
                    let mut sll_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                    let res = guard.try_io(|inner| {
                        let n = unsafe {
                            libc::recvfrom(
                                inner.as_raw_fd(),
                                buf.as_mut_ptr() as *mut libc::c_void,
                                buf.len(),
                                0,
                                &mut sll as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                                &mut sll_len,
                            )
                        };
                        if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) }
                    });
                    let n = match res {
                        Ok(Ok(n)) if n > 0 => n,
                        Ok(Ok(_)) => break,
                        Ok(Err(e)) => {
                            if e.kind() != std::io::ErrorKind::WouldBlock {
                                warn!("AF_PACKET recv error: {e}");
                            }
                            break;
                        }
                        Err(_would_block) => break,
                    };
                    let iface = interface_name_for_index(&mut ifname_cache, sll.sll_ifindex);
                    if !active_ifaces.is_empty() && !active_ifaces.iter().any(|a| a == &iface) {
                        continue;
                    }
                    metrics.packets_captured.fetch_add(1, Ordering::Relaxed);
                    let include_sample = sample_throttle.elapsed() >= Duration::from_millis(120);
                    let Some(ev) = parse_wire_frame(&buf[..n], &iface, include_sample) else { continue };
                    if ev.sample.is_some() {
                        sample_throttle = Instant::now();
                    }

                    // DNS transactions keep per-packet granularity (query names, RCODEs).
                    if ev.protocol == "DNS" {
                        if tx.try_send(ev).is_err() {
                            metrics.backpressure_drops.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }

                    let key: FlowKey = (ev.protocol.clone(), ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port, iface);
                    match flows.get_mut(&key) {
                        Some(agg) => {
                            agg.byte_count += ev.byte_count;
                            agg.packet_count += 1;
                            agg.flow_start |= ev.flow_start;
                            if ev.tcp_flags.is_some() {
                                agg.tcp_flags = ev.tcp_flags;
                            }
                            if agg.sample.is_none() {
                                agg.sample = ev.sample;
                            }
                        }
                        None => {
                            let mut ev = ev;
                            if ev.protocol == "UDP" && !udp_seen.contains_key(&key) {
                                ev.flow_start = true;
                            }
                            if ev.protocol == "UDP" {
                                udp_seen.insert(key.clone(), Instant::now());
                            }
                            flows.insert(key, ev);
                        }
                    }
                }
                guard.clear_ready();
            }
            _ = flush.tick() => {
                metrics.active_flows.store(flows.len() as u64, Ordering::Relaxed);
                let now_ts = Utc::now().to_rfc3339();
                for (_, mut ev) in flows.drain() {
                    ev.observed_at = now_ts.clone();
                    if tx.try_send(ev).is_err() {
                        metrics.backpressure_drops.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let cutoff = Instant::now();
                udp_seen.retain(|_, t| cutoff.duration_since(*t) < Duration::from_secs(120));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Unprivileged mode: kernel sock_diag (NETLINK_SOCK_DIAG) socket telemetry.
// ---------------------------------------------------------------------------------------------

/// Real per-connection TCP counters from the kernel `tcp_info` structure.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct TcpCounters {
    pub bytes_acked: u64,
    pub bytes_received: u64,
    pub segs_out: u32,
    pub segs_in: u32,
    pub rtt_us: u32,
    pub total_retrans: u32,
}

#[derive(Debug, Clone)]
pub struct DiagSocket {
    pub protocol: &'static str,
    pub state: u8,
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub uid: u32,
    pub inode: u32,
    pub tcp: Option<TcpCounters>,
}

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const INET_DIAG_INFO: u16 = 2;
const TCP_LISTEN: u8 = 10;

fn diag_addr(family: u8, raw: &[u8]) -> IpAddr {
    if family == libc::AF_INET as u8 {
        IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))
    } else {
        let mut b = [0u8; 16];
        b.copy_from_slice(&raw[..16]);
        let v6 = Ipv6Addr::from(b);
        v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6))
    }
}

/// Parses `tcp_info` (linux/tcp.h). Offsets are ABI-stable; fields newer than the kernel
/// provides are left at zero.
pub fn parse_tcp_info(d: &[u8]) -> TcpCounters {
    let u32_at = |o: usize| d.get(o..o + 4).map(|b| u32::from_ne_bytes(b.try_into().unwrap())).unwrap_or(0);
    let u64_at = |o: usize| d.get(o..o + 8).map(|b| u64::from_ne_bytes(b.try_into().unwrap())).unwrap_or(0);
    TcpCounters {
        rtt_us: u32_at(68),
        total_retrans: u32_at(100),
        // tcpi_bytes_acked (RFC 4898) includes the SYN's sequence number; report payload bytes.
        bytes_acked: u64_at(120).saturating_sub(1),
        bytes_received: u64_at(128),
        segs_out: u32_at(136),
        segs_in: u32_at(140),
    }
}

/// Parses one `inet_diag_msg` netlink payload (plus its attributes).
pub fn parse_inet_diag_msg(p: &[u8], protocol: &'static str) -> Option<DiagSocket> {
    if p.len() < 72 {
        return None;
    }
    let family = p[0];
    let state = p[1];
    let local_port = u16::from_be_bytes([p[4], p[5]]);
    let remote_port = u16::from_be_bytes([p[6], p[7]]);
    let local = diag_addr(family, &p[8..24]);
    let remote = diag_addr(family, &p[24..40]);
    let uid = u32::from_ne_bytes(p[64..68].try_into().ok()?);
    let inode = u32::from_ne_bytes(p[68..72].try_into().ok()?);

    let mut tcp = None;
    let mut off = 72;
    while off + 4 <= p.len() {
        let rta_len = u16::from_ne_bytes([p[off], p[off + 1]]) as usize;
        let rta_type = u16::from_ne_bytes([p[off + 2], p[off + 3]]);
        if rta_len < 4 || off + rta_len > p.len() {
            break;
        }
        if rta_type == INET_DIAG_INFO {
            tcp = Some(parse_tcp_info(&p[off + 4..off + rta_len]));
        }
        off += (rta_len + 3) & !3;
    }
    Some(DiagSocket { protocol, state, local, local_port, remote, remote_port, uid, inode, tcp })
}

/// Dumps all sockets of one family/protocol through NETLINK_SOCK_DIAG (what `ss` uses). Works
/// without privileges; TCP entries include `tcp_info` counters.
pub fn sock_diag_dump(family: u8, ip_proto: u8) -> std::io::Result<Vec<DiagSocket>> {
    let protocol: &'static str = if ip_proto == libc::IPPROTO_TCP as u8 { "TCP" } else { "UDP" };
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_SOCK_DIAG) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    // nlmsghdr (16) + inet_diag_req_v2 (56)
    let mut req = [0u8; 72];
    req[0..4].copy_from_slice(&(72u32).to_ne_bytes());
    req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    req[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    req[16] = family;
    req[17] = ip_proto;
    req[18] = if protocol == "TCP" { 1 << (INET_DIAG_INFO - 1) } else { 0 };
    req[20..24].copy_from_slice(&u32::MAX.to_ne_bytes());

    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    let sent = unsafe {
        libc::sendto(
            sock.as_raw_fd(),
            req.as_ptr() as *const libc::c_void,
            req.len(),
            0,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut out = Vec::new();
    let mut buf = vec![0u8; 256 * 1024];
    'recv: loop {
        let n = unsafe { libc::recv(sock.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let n = n as usize;
        if n == 0 {
            break;
        }
        let mut off = 0;
        while off + 16 <= n {
            let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let ty = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            if len < 16 || off + len > n {
                break;
            }
            match ty {
                NLMSG_DONE => break 'recv,
                NLMSG_ERROR => {
                    return Err(std::io::Error::other("sock_diag request rejected by kernel"));
                }
                _ => {
                    if let Some(s) = parse_inet_diag_msg(&buf[off + 16..off + len], protocol) {
                        out.push(s);
                    }
                }
            }
            off += (len + 3) & !3;
        }
    }
    Ok(out)
}

/// Maps every local interface address to its interface name (getifaddrs).
fn interface_address_map() -> HashMap<IpAddr, String> {
    let mut out = HashMap::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() && !ifa.ifa_name.is_null() {
                let name = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy().to_string();
                match (*ifa.ifa_addr).sa_family as i32 {
                    libc::AF_INET => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        out.insert(IpAddr::V4(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr))), name);
                    }
                    libc::AF_INET6 => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        out.insert(IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr)), name);
                    }
                    _ => {}
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

fn collect_diag_sockets() -> std::io::Result<Vec<DiagSocket>> {
    let mut all = Vec::new();
    let mut any_ok = false;
    let mut last_err = None;
    for fam in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        for proto in [libc::IPPROTO_TCP as u8, libc::IPPROTO_UDP as u8] {
            match sock_diag_dump(fam, proto) {
                Ok(v) => {
                    any_ok = true;
                    all.extend(v);
                }
                Err(e) => last_err = Some(e),
            }
        }
    }
    if any_ok {
        Ok(all)
    } else {
        Err(last_err.unwrap_or_else(|| std::io::Error::other("sock_diag unavailable")))
    }
}

struct DiagFlowState {
    counters: TcpCounters,
    seen_tick: u64,
}

async fn run_socket_diag_loop(
    active_ifaces: Vec<String>,
    interval_ms: u64,
    metrics: Arc<MonitorMetrics>,
    tx: mpsc::Sender<ObservedPacketEvent>,
) {
    let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut flows: HashMap<(&'static str, IpAddr, u16, IpAddr, u16), DiagFlowState> = HashMap::new();
    let mut ifmap = interface_address_map();
    let mut tick: u64 = 0;
    let fallback_iface = active_ifaces.first().cloned().unwrap_or_else(|| "host".to_string());
    let mut proc_fallback_seen: HashMap<String, Instant> = HashMap::new();
    let mut warned = false;
    let mut resolver = crate::process_map::ProcessResolver::new();

    loop {
        ticker.tick().await;
        tick += 1;
        if tick % 30 == 0 {
            ifmap = interface_address_map();
        }

        let mut res = std::mem::take(&mut resolver);
        let joined = tokio::task::spawn_blocking(move || {
            let r = collect_diag_sockets();
            if let Ok(socks) = &r {
                // Rescan /proc only when a socket's owner is not yet known.
                if socks.iter().any(|s| s.inode != 0 && !res.contains(s.inode)) {
                    res.refresh();
                }
            }
            (r, res)
        })
        .await;
        let collected = match joined {
            Ok((r, res)) => {
                resolver = res;
                r
            }
            Err(e) => {
                resolver = crate::process_map::ProcessResolver::new();
                Err(std::io::Error::other(e.to_string()))
            }
        };
        let sockets = match collected {
            Ok(s) => s,
            other => {
                if !warned {
                    warn!(error = ?other.err(), "sock_diag unavailable; falling back to /proc/net socket tables (no byte counters)");
                    warned = true;
                }
                *metrics.capture_mode.write().await = "proc_net_telemetry".to_string();
                emit_proc_fallback(&fallback_iface, &mut proc_fallback_seen, &metrics, &tx);
                continue;
            }
        };

        // Listening sockets tell us which side initiated each connection.
        let mut listening: HashSet<(&'static str, u16)> = HashSet::new();
        for s in &sockets {
            let unconnected = s.remote.is_unspecified() || s.remote_port == 0;
            if (s.protocol == "TCP" && s.state == TCP_LISTEN) || (s.protocol == "UDP" && unconnected) {
                listening.insert((s.protocol, s.local_port));
            }
        }

        let now_ts = Utc::now().to_rfc3339();
        let mut active = 0u64;
        for s in sockets {
            if s.remote.is_unspecified() || s.remote_port == 0 || s.state == TCP_LISTEN {
                continue;
            }
            if s.local.is_loopback() && s.remote.is_loopback() {
                continue;
            }
            let key = (s.protocol, s.local, s.local_port, s.remote, s.remote_port);
            let cur = s.tcp.unwrap_or_default();
            let prev = flows.get(&key).map(|f| f.counters);
            let is_new = prev.is_none();
            let p = prev.unwrap_or_default();
            let d_sent = cur.bytes_acked.saturating_sub(p.bytes_acked);
            let d_recv = cur.bytes_received.saturating_sub(p.bytes_received);
            let d_segs = (cur.segs_out.saturating_sub(p.segs_out) as u64) + (cur.segs_in.saturating_sub(p.segs_in) as u64);
            flows.insert(key, DiagFlowState { counters: cur, seen_tick: tick });

            if !is_new && d_sent + d_recv == 0 {
                continue;
            }
            active += 1;

            let inbound = listening.contains(&(s.protocol, s.local_port));
            let (src_ip, src_port, dst_ip, dst_port) = if inbound {
                (s.remote, s.remote_port, s.local, s.local_port)
            } else {
                (s.local, s.local_port, s.remote, s.remote_port)
            };
            let iface = ifmap.get(&s.local).cloned().unwrap_or_else(|| fallback_iface.clone());
            let protocol = if s.local_port == 53 || s.remote_port == 53 { "DNS" } else { s.protocol };
            let state = if s.protocol == "TCP" { tcp_state_name(s.state) } else { "UDP_CONNECTED" };
            let ip_version = if src_ip.is_ipv4() { "IPv4" } else { "IPv6" }.to_string();
            let direction = if inbound {
                let (_, _, remote_global) = classify_ip_scope(s.remote);
                if remote_global { "inbound" } else { "internal" }.to_string()
            } else {
                infer_flow_direction(src_ip, dst_ip)
            };

            let proc_info = resolver.resolve(s.inode, s.uid);
            let sample = if is_new {
                Some(PacketSample {
                    id: Uuid::new_v4().to_string(),
                    captured_at: now_ts.clone(),
                    interface_name: iface.clone(),
                    capture_mode: "socket_diag".to_string(),
                    ip_version: ip_version.clone(),
                    protocol: protocol.to_string(),
                    src_ip: src_ip.to_string(),
                    src_port,
                    dst_ip: dst_ip.to_string(),
                    dst_port,
                    frame_len: 0,
                    ttl_hop_limit: None,
                    tcp_flags: None,
                    tcp_seq: None,
                    tcp_window: None,
                    icmp_type: None,
                    icmp_code: None,
                    dns_query: None,
                    dns_qtype: None,
                    dns_is_response: None,
                    dns_rcode: None,
                    headers: json!({
                        "kernel_socket": {
                            "source": "NETLINK_SOCK_DIAG",
                            "protocol": s.protocol,
                            "state": state,
                            "initiator": if inbound { "remote" } else { "local" },
                            "local": format!("{}:{}", s.local, s.local_port),
                            "remote": format!("{}:{}", s.remote, s.remote_port),
                            "uid": s.uid,
                            "inode": s.inode,
                            "process": &proc_info,
                            "bytes_sent": cur.bytes_acked,
                            "bytes_received": cur.bytes_received,
                            "segments_out": cur.segs_out,
                            "segments_in": cur.segs_in,
                            "rtt_ms": (cur.rtt_us as f64) / 1000.0,
                            "retransmits_total": cur.total_retrans,
                        }
                    }),
                })
            } else {
                None
            };

            let ev = ObservedPacketEvent {
                observed_at: now_ts.clone(),
                interface_name: iface,
                capture_mode: "socket_diag".to_string(),
                ip_version,
                protocol: protocol.to_string(),
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                direction,
                byte_count: (d_sent + d_recv) as i64,
                packet_count: d_segs as i64,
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
                connection_state: Some(state.to_string()),
                process: Some(proc_info),
                flow_start: is_new && tick > 1,
                sample,
            };
            metrics.packets_captured.fetch_add(d_segs, Ordering::Relaxed);
            if tx.try_send(ev).is_err() {
                metrics.backpressure_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        flows.retain(|_, f| f.seen_tick == tick);
        metrics.active_flows.store(active, Ordering::Relaxed);
    }
}

/// Last-resort telemetry when netlink is unavailable: socket tables without traffic counters.
fn emit_proc_fallback(
    iface: &str,
    seen: &mut HashMap<String, Instant>,
    metrics: &MonitorMetrics,
    tx: &mpsc::Sender<ObservedPacketEvent>,
) {
    let now = Instant::now();
    seen.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(45));
    let mut active = 0;
    for ev in collect_proc_net_connections(iface) {
        let key = format!("{}:{}:{}:{}:{}", ev.protocol, ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port);
        if seen.contains_key(&key) {
            continue;
        }
        seen.insert(key, now);
        active += 1;
        if tx.try_send(ev).is_err() {
            metrics.backpressure_drops.fetch_add(1, Ordering::Relaxed);
        }
    }
    metrics.active_flows.store(active, Ordering::Relaxed);
}

/// Parses raw Ethernet or IP wire packet frames into `ObservedPacketEvent` (IPv4/IPv6 + TCP/UDP/ICMP + DNS wire metadata).
pub fn parse_wire_frame(
    frame: &[u8],
    interface_name: &str,
    include_sample: bool,
) -> Option<ObservedPacketEvent> {
    let parsed = SlicedPacket::from_ethernet(frame)
        .or_else(|_| SlicedPacket::from_ip(frame))
        .ok()?;

    let (src_ip, dst_ip, ip_version, ttl) = match parsed.net? {
        NetSlice::Ipv4(v4) => {
            let hdr = v4.header();
            (
                IpAddr::V4(hdr.source_addr()),
                IpAddr::V4(hdr.destination_addr()),
                "IPv4".to_string(),
                Some(hdr.ttl()),
            )
        }
        NetSlice::Ipv6(v6) => {
            let hdr = v6.header();
            (
                IpAddr::V6(hdr.source_addr()),
                IpAddr::V6(hdr.destination_addr()),
                "IPv6".to_string(),
                Some(hdr.hop_limit()),
            )
        }
    };

    if src_ip.is_loopback() && dst_ip.is_loopback() {
        return None;
    }

    let mut protocol: String;
    let mut src_port = 0u16;
    let mut dst_port = 0u16;
    let mut tcp_flags = None;
    let mut tcp_seq = None;
    let mut tcp_window = None;
    let mut icmp_type = None;
    let mut icmp_code = None;
    let mut dns_meta: Option<DnsWireMetadata> = None;
    let mut tcp_syn_only = false;

    match parsed.transport {
        Some(TransportSlice::Tcp(tcp)) => {
            protocol = "TCP".to_string();
            src_port = tcp.source_port();
            dst_port = tcp.destination_port();
            tcp_seq = Some(tcp.sequence_number() as u64);
            tcp_window = Some(tcp.window_size());
            let mut fl = Vec::new();
            if tcp.syn() {
                fl.push("SYN");
            }
            if tcp.ack() {
                fl.push("ACK");
            }
            if tcp.fin() {
                fl.push("FIN");
            }
            if tcp.rst() {
                fl.push("RST");
            }
            if tcp.psh() {
                fl.push("PSH");
            }
            if tcp.urg() {
                fl.push("URG");
            }
            tcp_flags = Some(fl.join("|"));
            tcp_syn_only = tcp.syn() && !tcp.ack();

            if (src_port == 53 || dst_port == 53) && tcp.payload().len() > 14 {
                if let Some(dm) = parse_dns_wire_payload(&tcp.payload()[2..]) {
                    protocol = "DNS".to_string();
                    dns_meta = Some(dm);
                }
            }
        }
        Some(TransportSlice::Udp(udp)) => {
            protocol = "UDP".to_string();
            src_port = udp.source_port();
            dst_port = udp.destination_port();
            if src_port == 53 || dst_port == 53 {
                if let Some(dm) = parse_dns_wire_payload(udp.payload()) {
                    protocol = "DNS".to_string();
                    dns_meta = Some(dm);
                }
            }
        }
        Some(TransportSlice::Icmpv4(ic4)) => {
            protocol = "ICMP".to_string();
            let bytes = ic4.slice();
            if bytes.len() >= 2 {
                icmp_type = Some(bytes[0]);
                icmp_code = Some(bytes[1]);
            }
        }
        Some(TransportSlice::Icmpv6(ic6)) => {
            protocol = "ICMP".to_string();
            let bytes = ic6.slice();
            if bytes.len() >= 2 {
                icmp_type = Some(bytes[0]);
                icmp_code = Some(bytes[1]);
            }
        }
        None => return None,
    }

    let direction = infer_flow_direction(src_ip, dst_ip);
    let now = Utc::now().to_rfc3339();
    let dns_qname = dns_meta.as_ref().and_then(|d| d.qname.clone());
    let dns_qtype = dns_meta.as_ref().and_then(|d| d.qtype.clone());
    let dns_is_response = dns_meta.as_ref().map(|d| d.is_response);
    let dns_rcode = dns_meta.as_ref().map(|d| d.rcode.clone());

    let sample = if include_sample {
        Some(PacketSample {
            id: Uuid::new_v4().to_string(),
            captured_at: now.clone(),
            interface_name: interface_name.to_string(),
            capture_mode: "af_packet_raw".to_string(),
            ip_version: ip_version.clone(),
            protocol: protocol.clone(),
            src_ip: src_ip.to_string(),
            src_port,
            dst_ip: dst_ip.to_string(),
            dst_port,
            frame_len: frame.len() as u32,
            ttl_hop_limit: ttl,
            tcp_flags: tcp_flags.clone(),
            tcp_seq,
            tcp_window,
            icmp_type,
            icmp_code,
            dns_query: dns_qname.clone(),
            dns_qtype: dns_qtype.clone(),
            dns_is_response,
            dns_rcode: dns_rcode.clone(),
            headers: json!({
                "layer3": {
                    "version": ip_version,
                    "src": src_ip.to_string(),
                    "dst": dst_ip.to_string(),
                    "ttl_or_hop_limit": ttl,
                },
                "layer4": {
                    "protocol": protocol,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "tcp_flags": tcp_flags,
                    "tcp_seq": tcp_seq,
                    "tcp_window": tcp_window,
                    "icmp_type": icmp_type,
                    "icmp_code": icmp_code,
                },
                "dns": dns_meta.as_ref().map(|d| json!({
                    "tx_id": d.tx_id,
                    "is_response": d.is_response,
                    "qname": d.qname,
                    "qtype": d.qtype,
                    "rcode": d.rcode,
                    "answer_count": d.answer_count,
                }))
            }),
        })
    } else {
        None
    };

    Some(ObservedPacketEvent {
        observed_at: now,
        interface_name: interface_name.to_string(),
        capture_mode: "af_packet_raw".to_string(),
        ip_version,
        protocol,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        direction,
        byte_count: frame.len() as i64,
        packet_count: 1,
        ttl_hop_limit: ttl,
        tcp_flags,
        tcp_seq,
        tcp_window,
        icmp_type,
        icmp_code,
        dns_qname,
        dns_qtype,
        dns_is_response,
        dns_rcode,
        connection_state: None,
        process: None,
        flow_start: tcp_syn_only,
        sample,
    })
}

#[derive(Debug, Clone)]
pub struct DnsWireMetadata {
    pub tx_id: u16,
    pub is_response: bool,
    pub rcode: String,
    pub answer_count: u16,
    pub qname: Option<String>,
    pub qtype: Option<String>,
}

/// Safely decodes RFC 1035 DNS packet metadata without storing packet body payloads.
pub fn parse_dns_wire_payload(buf: &[u8]) -> Option<DnsWireMetadata> {
    if buf.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let is_response = (flags & 0x8000) != 0;
    let opcode = (flags >> 11) & 0x0f;
    if opcode > 2 {
        return None;
    }
    let rcode_num = flags & 0x000f;
    let rcode = match rcode_num {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "OTHER",
    }
    .to_string();

    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);

    let mut qname = None;
    let mut qtype = None;

    if qdcount >= 1 && buf.len() > 12 {
        let mut pos = 12usize;
        let mut labels = Vec::new();
        let mut jumps = 0u8;
        let mut end_after_ptr = None;

        while pos < buf.len() && jumps < 6 {
            let len = buf[pos];
            if len == 0 {
                pos += 1;
                break;
            }
            if (len & 0xc0) == 0xc0 {
                if pos + 1 >= buf.len() {
                    break;
                }
                let offset = (((len & 0x3f) as usize) << 8) | (buf[pos + 1] as usize);
                if end_after_ptr.is_none() {
                    end_after_ptr = Some(pos + 2);
                }
                pos = offset;
                jumps += 1;
                continue;
            }
            let label_len = len as usize;
            if label_len > 63 || pos + 1 + label_len > buf.len() {
                break;
            }
            let raw_lbl = &buf[pos + 1..pos + 1 + label_len];
            if let Ok(s) = std::str::from_utf8(raw_lbl) {
                if s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    labels.push(s.to_ascii_lowercase());
                }
            }
            pos += 1 + label_len;
        }

        if let Some(after) = end_after_ptr {
            pos = after;
        }
        if !labels.is_empty() {
            qname = Some(labels.join("."));
        }
        if pos + 2 <= buf.len() {
            let qt = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            qtype = Some(
                match qt {
                    1 => "A",
                    2 => "NS",
                    5 => "CNAME",
                    6 => "SOA",
                    12 => "PTR",
                    15 => "MX",
                    16 => "TXT",
                    28 => "AAAA",
                    33 => "SRV",
                    65 => "HTTPS",
                    _ => "OTHER",
                }
                .to_string(),
            );
        }
    }

    Some(DnsWireMetadata {
        tx_id,
        is_response,
        rcode,
        answer_count: ancount,
        qname,
        qtype,
    })
}

fn infer_flow_direction(src: IpAddr, dst: IpAddr) -> String {
    let (_, _, src_global) = classify_ip_scope(src);
    let (_, _, dst_global) = classify_ip_scope(dst);
    match (src_global, dst_global) {
        (true, false) => "inbound".to_string(),
        (false, true) => "outbound".to_string(),
        (false, false) => "internal".to_string(),
        (true, true) => "outbound".to_string(),
    }
}

/// Reads active Linux kernel TCP, UDP, and ICMP IPv4/IPv6 socket tables from `/proc/net/*`.
pub fn collect_proc_net_connections(interface_name: &str) -> Vec<ObservedPacketEvent> {
    let mut out = Vec::new();
    let tables = [
        ("/proc/net/tcp", "TCP", false),
        ("/proc/net/tcp6", "TCP", true),
        ("/proc/net/udp", "UDP", false),
        ("/proc/net/udp6", "UDP", true),
        ("/proc/net/icmp", "ICMP", false),
        ("/proc/net/icmp6", "ICMP", true),
    ];

    for (path, proto_base, is_v6) in tables {
        if let Ok(text) = std::fs::read_to_string(path) {
            out.extend(parse_proc_net_table(
                &text,
                proto_base,
                is_v6,
                interface_name,
            ));
        }
    }
    out
}

pub fn parse_proc_net_table(
    content: &str,
    proto_base: &str,
    is_v6: bool,
    interface_name: &str,
) -> Vec<ObservedPacketEvent> {
    let mut events = Vec::new();
    let now = Utc::now().to_rfc3339();

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let Some((local_ip, local_port)) = parse_proc_hex_endpoint(cols[1], is_v6) else {
            continue;
        };
        let Some((rem_ip, rem_port)) = parse_proc_hex_endpoint(cols[2], is_v6) else {
            continue;
        };

        // Skip unconnected listening sockets (remote == unspecified 0.0.0.0 / ::) and pure loopback
        if rem_ip.is_unspecified() || (local_ip.is_loopback() && rem_ip.is_loopback()) {
            continue;
        }

        let state_code = u8::from_str_radix(cols[3], 16).unwrap_or(0);
        let state_str = tcp_state_name(state_code);
        let queue_bytes = cols[4]
            .split(':')
            .filter_map(|h| i64::from_str_radix(h, 16).ok())
            .sum::<i64>();

        let protocol = if local_port == 53 || rem_port == 53 {
            "DNS".to_string()
        } else {
            proto_base.to_string()
        };
        let ip_version = if is_v6 { "IPv6" } else { "IPv4" }.to_string();
        let direction = infer_flow_direction(local_ip, rem_ip);

        let sample = PacketSample {
            id: Uuid::new_v4().to_string(),
            captured_at: now.clone(),
            interface_name: interface_name.to_string(),
            capture_mode: "proc_net_telemetry".to_string(),
            ip_version: ip_version.clone(),
            protocol: protocol.clone(),
            src_ip: local_ip.to_string(),
            src_port: local_port,
            dst_ip: rem_ip.to_string(),
            dst_port: rem_port,
            frame_len: 0,
            ttl_hop_limit: None,
            tcp_flags: None,
            tcp_seq: None,
            tcp_window: None,
            icmp_type: None,
            icmp_code: None,
            dns_query: None,
            dns_qtype: None,
            dns_is_response: None,
            dns_rcode: None,
            headers: json!({
                "kernel_socket": {
                    "table": if is_v6 { format!("{proto_base}6") } else { proto_base.to_string() },
                    "state": state_str,
                    "local": format!("{local_ip}:{local_port}"),
                    "remote": format!("{rem_ip}:{rem_port}"),
                    "queue_bytes": queue_bytes,
                }
            }),
        };

        events.push(ObservedPacketEvent {
            observed_at: now.clone(),
            interface_name: interface_name.to_string(),
            capture_mode: "proc_net_telemetry".to_string(),
            ip_version,
            protocol,
            src_ip: local_ip,
            src_port: local_port,
            dst_ip: rem_ip,
            dst_port: rem_port,
            direction,
            // /proc/net socket tables carry no traffic counters: volume is unknown, never invented.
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
            connection_state: Some(state_str.to_string()),
            process: None,
            flow_start: true,
            sample: Some(sample),
        });
    }

    events
}

pub fn parse_proc_hex_endpoint(raw: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (hex_ip, hex_port) = raw.split_once(':')?;
    let port = u16::from_str_radix(hex_port, 16).ok()?;

    if !is_v6 {
        if hex_ip.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(hex_ip, 16).ok()?;
        let octets = word.to_le_bytes();
        Some((IpAddr::V4(Ipv4Addr::from(octets)), port))
    } else {
        if hex_ip.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for chunk_idx in 0..4 {
            let slice = &hex_ip[chunk_idx * 8..(chunk_idx + 1) * 8];
            let word = u32::from_str_radix(slice, 16).ok()?;
            let le = word.to_le_bytes();
            bytes[chunk_idx * 4..(chunk_idx + 1) * 4].copy_from_slice(&le);
        }
        let v6 = Ipv6Addr::from(bytes);
        if let Some(mapped) = v6.to_ipv4_mapped() {
            Some((IpAddr::V4(mapped), port))
        } else {
            Some((IpAddr::V6(v6), port))
        }
    }
}

fn tcp_state_name(code: u8) -> &'static str {
    match code {
        0x01 => "ESTABLISHED",
        0x02 => "SYN_SENT",
        0x03 => "SYN_RECV",
        0x04 => "FIN_WAIT1",
        0x05 => "FIN_WAIT2",
        0x06 => "TIME_WAIT",
        0x07 => "CLOSE",
        0x08 => "CLOSE_WAIT",
        0x09 => "LAST_ACK",
        0x0A => "LISTEN",
        0x0B => "CLOSING",
        _ => "ACTIVE",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    #[test]
    fn test_parse_wire_ipv4_tcp_and_dns_udp() {
        // 1. Construct real IPv4 + TCP SYN packet
        let builder = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12])
            .ipv4([192, 168, 1, 50], [1, 1, 1, 1], 64)
            .tcp(51234, 443, 1001, 4096)
            .syn();
        let mut pkt = Vec::new();
        builder.write(&mut pkt, &[]).unwrap();

        let parsed = parse_wire_frame(&pkt, "eth0", true).unwrap();
        assert_eq!(parsed.ip_version, "IPv4");
        assert_eq!(parsed.protocol, "TCP");
        assert_eq!(parsed.dst_ip.to_string(), "1.1.1.1");
        assert_eq!(parsed.dst_port, 443);
        assert_eq!(parsed.tcp_flags.as_deref(), Some("SYN"));
        assert_eq!(parsed.direction, "outbound");
        assert!(parsed.sample.is_some());

        // 2. Construct real IPv6 + UDP port 53 DNS query for "c2.example.com" (QTYPE A = 1)
        let mut dns_payload = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // Standard query
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x02, b'c', b'2',
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            0x03, b'c', b'o', b'm',
            0x00,
            0x00, 0x01, // QTYPE A
            0x00, 0x01, // QCLASS IN
        ];
        let v6_builder = PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv6(
                [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5],
                [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11],
                64,
            )
            .udp(55300, 53);
        let mut dns_pkt = Vec::new();
        v6_builder.write(&mut dns_pkt, &mut dns_payload).unwrap();

        let parsed_dns = parse_wire_frame(&dns_pkt, "eth0", true).unwrap();
        assert_eq!(parsed_dns.ip_version, "IPv6");
        assert_eq!(parsed_dns.protocol, "DNS");
        assert_eq!(parsed_dns.dns_qname.as_deref(), Some("c2.example.com"));
        assert_eq!(parsed_dns.dns_qtype.as_deref(), Some("A"));
        assert_eq!(parsed_dns.dns_rcode.as_deref(), Some("NOERROR"));
    }

    #[test]
    fn test_parse_proc_net_tcp_hex() {
        let sample_proc = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0A01A8C0:C876 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 20 4 30 10 -1\n";
        let rows = parse_proc_net_table(sample_proc, "TCP", false, "eth0");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].src_ip.to_string(), "192.168.1.10");
        assert_eq!(rows[0].dst_ip.to_string(), "8.8.8.8");
        assert_eq!(rows[0].dst_port, 443);
        assert_eq!(rows[0].connection_state.as_deref(), Some("ESTABLISHED"));
    }

    #[test]
    fn test_sock_diag_reports_real_tcp_byte_counters() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.write_all(&[7u8; 4000]).unwrap();
        let mut got = vec![0u8; 4000];
        server.read_exact(&mut got).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));

        let socks = sock_diag_dump(libc::AF_INET as u8, libc::IPPROTO_TCP as u8).expect("sock_diag dump");
        let client_port = client.local_addr().unwrap().port();
        let sender = socks
            .iter()
            .find(|s| s.local_port == client_port && s.remote_port == port)
            .expect("client socket visible via sock_diag");
        let receiver = socks
            .iter()
            .find(|s| s.local_port == port && s.remote_port == client_port)
            .expect("server socket visible via sock_diag");
        let tx = sender.tcp.expect("tcp_info present");
        let rx = receiver.tcp.expect("tcp_info present");
        assert_eq!(tx.bytes_acked, 4000, "sender bytes_acked must equal bytes written");
        assert_eq!(rx.bytes_received, 4000, "receiver bytes_received must equal bytes read");
        assert!(socks.iter().any(|s| s.state == TCP_LISTEN && s.local_port == port));
    }
}
