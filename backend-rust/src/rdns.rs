//! Reverse DNS (PTR) lookups for observed IPs, via the system resolver (`getnameinfo`).
//!
//! A PTR name is what the address owner published (e.g. `server-1-2-3-4.fra.cdn.example.net`).
//! It identifies the host or hosting provider, not necessarily the website a browser requested.
//! Lookups run on blocking threads, are cached (positive 6 h, negative 30 min) and never block
//! an API request for longer than the caller's budget: names still pending appear on a later call.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const POSITIVE_TTL: Duration = Duration::from_secs(6 * 3600);
const NEGATIVE_TTL: Duration = Duration::from_secs(30 * 60);
const MAX_CACHE: usize = 20_000;
const MAX_PARALLEL_NEW: usize = 48;

struct Cache {
    entries: HashMap<IpAddr, (Option<String>, Instant)>,
    pending: HashSet<IpAddr>,
}

fn cache() -> &'static Mutex<Cache> {
    static C: OnceLock<Mutex<Cache>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(Cache { entries: HashMap::new(), pending: HashSet::new() }))
}

fn cached(ip: &IpAddr) -> Option<Option<String>> {
    let c = cache().lock().unwrap_or_else(|e| e.into_inner());
    c.entries.get(ip).and_then(|(name, at)| {
        let ttl = if name.is_some() { POSITIVE_TTL } else { NEGATIVE_TTL };
        (at.elapsed() < ttl).then(|| name.clone())
    })
}

/// Blocking PTR lookup through the system resolver. `None` when no PTR record exists.
pub fn lookup_blocking(ip: IpAddr) -> Option<String> {
    use std::ffi::CStr;
    let mut host = [0 as libc::c_char; 1025];
    let rc = unsafe {
        match ip {
            IpAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(v4.octets()) };
                libc::getnameinfo(
                    &sa as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    host.as_mut_ptr(),
                    host.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
            IpAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_addr = libc::in6_addr { s6_addr: v6.octets() };
                libc::getnameinfo(
                    &sa as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    host.as_mut_ptr(),
                    host.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
    };
    if rc != 0 {
        return None;
    }
    let name = unsafe { CStr::from_ptr(host.as_ptr()) }.to_string_lossy().trim_end_matches('.').to_string();
    // getnameinfo may echo the numeric address back; that is not a name.
    (!name.is_empty() && name.parse::<IpAddr>().is_err()).then_some(name)
}

fn start_lookup(ip: IpAddr) {
    {
        let mut c = cache().lock().unwrap_or_else(|e| e.into_inner());
        if !c.pending.insert(ip) {
            return;
        }
    }
    tokio::task::spawn_blocking(move || {
        let name = lookup_blocking(ip);
        let mut c = cache().lock().unwrap_or_else(|e| e.into_inner());
        c.pending.remove(&ip);
        if c.entries.len() >= MAX_CACHE {
            c.entries.clear();
        }
        c.entries.insert(ip, (name, Instant::now()));
    });
}

/// Resolves many IPs, waiting at most `budget` for uncached ones. Returns names known so far
/// (IPs without a PTR record or still pending are absent).
pub async fn lookup_many(ips: &[IpAddr], budget: Duration) -> HashMap<IpAddr, String> {
    let mut started = 0usize;
    for ip in ips {
        if cached(ip).is_none() && started < MAX_PARALLEL_NEW {
            start_lookup(*ip);
            started += 1;
        }
    }
    if started > 0 {
        let deadline = Instant::now() + budget;
        while Instant::now() < deadline {
            let pending = {
                let c = cache().lock().unwrap_or_else(|e| e.into_inner());
                ips.iter().any(|ip| c.pending.contains(ip))
            };
            if !pending {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    ips.iter()
        .filter_map(|ip| cached(ip).flatten().map(|n| (*ip, n)))
        .collect()
}

/// Well-known service for a port, used to label flows (e.g. 443 -> HTTPS).
pub fn service_name(port: u16, protocol: &str) -> Option<&'static str> {
    Some(match (port, protocol) {
        (53, _) => "DNS",
        (80, _) => "HTTP",
        (443, "UDP") => "HTTPS/QUIC",
        (443, _) => "HTTPS",
        (22, _) => "SSH",
        (21, _) => "FTP",
        (25, _) | (465, _) | (587, _) => "SMTP",
        (110, _) | (995, _) => "POP3",
        (143, _) | (993, _) => "IMAP",
        (123, _) => "NTP",
        (853, _) => "DNS-over-TLS",
        (3389, _) => "RDP",
        (5228, _) => "Google Play/FCM",
        (5222, _) | (5223, _) => "XMPP/Push",
        (8080, _) | (8000, _) => "HTTP-alt",
        (8443, _) => "HTTPS-alt",
        (3478, _) | (19302..=19309, _) => "STUN/WebRTC",
        (1194, _) => "OpenVPN",
        (51820, _) => "WireGuard",
        (445, _) => "SMB",
        (3306, _) => "MySQL",
        (5432, _) => "PostgreSQL",
        (6379, _) => "Redis",
        (23, _) | (2323, _) => "Telnet",
        (2222, _) => "SSH-alt",
        (135, _) => "MS-RPC",
        (137..=139, _) => "NetBIOS",
        (161, _) => "SNMP",
        (1433, _) => "MSSQL",
        (1521, _) => "Oracle DB",
        (1900, _) => "SSDP/UPnP",
        (2375, _) | (2376, _) => "Docker API",
        (5060, _) | (5061, _) => "SIP",
        (5555, _) => "Android ADB",
        (5900..=5903, _) => "VNC",
        (7547, _) => "TR-069 (router mgmt)",
        (8081, _) | (8888, _) => "HTTP-alt",
        (9200, _) => "Elasticsearch",
        (11211, _) => "Memcached",
        (27017, _) => "MongoDB",
        (502, _) => "Modbus (ICS)",
        (554, _) => "RTSP (camera stream)",
        (81, _) => "HTTP-alt",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_ptr_is_not_numeric() {
        // Whatever the resolver returns, a numeric echo must never be reported as a name.
        if let Some(n) = lookup_blocking("127.0.0.1".parse().unwrap()) {
            assert!(n.parse::<IpAddr>().is_err());
        }
    }

    #[test]
    fn service_names() {
        assert_eq!(service_name(443, "TCP"), Some("HTTPS"));
        assert_eq!(service_name(443, "UDP"), Some("HTTPS/QUIC"));
        assert_eq!(service_name(40000, "TCP"), None);
    }
}
