//! Controlled Nmap integration for the IP investigation dossier.
//!
//! Active scanning sends packets to someone else's host, so this module is deliberately
//! narrow: one IP address per scan (no ranges or hostnames, so no mass scanning), a fixed
//! set of non-intrusive profiles (no user-supplied flags: no injection, no vuln/brute/
//! exploit scripts), unprivileged TCP connect scans, a per-target cooldown, at most two
//! concurrent scans, and a hard timeout. The API layer requires the Analyst role, an
//! explicit authorization acknowledgment for public IPs, and writes every scan to the
//! hash-chained audit log. `CYBERTRACE_NMAP=0` disables it.

use chrono::Utc;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::process::Command;
use tokio::sync::{RwLock, Semaphore};
use tracing::{info, warn};
use uuid::Uuid;

const JOB_CAP: usize = 60;
const TARGET_COOLDOWN_SECS: i64 = 60;
const HARD_TIMEOUT_SECS: u64 = 330;
const MAX_CONCURRENT: usize = 2;

#[derive(Debug, Clone, Serialize)]
pub struct ScanProfile {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub args: &'static [&'static str],
}

pub const PROFILES: &[ScanProfile] = &[
    ScanProfile {
        id: "quick",
        label: "Quick service scan",
        description: "Top 100 TCP ports, light service/version detection. ~10–60 s.",
        args: &["-sT", "-Pn", "-T3", "--top-ports", "100", "-sV", "--version-light"],
    },
    ScanProfile {
        id: "standard",
        label: "Standard service scan",
        description: "Top 1000 TCP ports with full service/version detection. ~1–4 min.",
        args: &["-sT", "-Pn", "-T3", "--top-ports", "1000", "-sV"],
    },
    ScanProfile {
        id: "safe-scripts",
        label: "Service + safe NSE scripts",
        description: "Top 200 TCP ports, version detection and Nmap's 'default and safe' scripts (TLS certs, HTTP titles, SSH host keys). No intrusive, vuln, brute or exploit scripts.",
        args: &["-sT", "-Pn", "-T3", "--top-ports", "200", "-sV", "--script", "default and safe"],
    },
];

const COMMON_ARGS: &[&str] = &["--unprivileged", "--reason", "--max-retries", "2", "--host-timeout", "300s", "-oX", "-"];

#[derive(Debug, Clone, Serialize, Default)]
pub struct NmapScript {
    pub id: String,
    pub output: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct NmapPort {
    pub protocol: String,
    pub port: u16,
    pub state: String,
    pub reason: String,
    pub reason_ttl: Option<String>,
    pub service: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub extrainfo: Option<String>,
    pub ostype: Option<String>,
    pub tunnel: Option<String>,
    pub method: Option<String>,
    pub confidence: Option<String>,
    pub cpes: Vec<String>,
    pub scripts: Vec<NmapScript>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct NmapResult {
    pub nmap_version: Option<String>,
    pub command_line: Option<String>,
    pub started: Option<String>,
    pub finished: Option<String>,
    pub elapsed_secs: Option<String>,
    pub summary: Option<String>,
    pub host_state: Option<String>,
    pub host_reason: Option<String>,
    pub addresses: Vec<(String, String)>,
    pub hostnames: Vec<(String, String)>,
    pub srtt_ms: Option<f64>,
    pub distance: Option<String>,
    pub uptime_secs: Option<String>,
    pub last_boot: Option<String>,
    pub os_matches: Vec<(String, String)>,
    pub ports: Vec<NmapPort>,
    pub extraports: Vec<(String, String)>,
    pub host_scripts: Vec<NmapScript>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanJob {
    pub id: String,
    pub target: String,
    pub profile: String,
    pub status: String, // queued | running | completed | failed
    pub requested_by: String,
    pub requested_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub elapsed_ms: Option<u64>,
    pub command: String,
    pub result: Option<NmapResult>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NmapStatus {
    pub enabled: bool,
    pub available: bool,
    pub version: Option<String>,
    pub privileged: bool,
    pub profiles: Vec<ScanProfile>,
    pub max_concurrent: usize,
    pub target_cooldown_secs: i64,
    pub policy: String,
}

#[derive(Clone)]
pub struct NmapService {
    enabled: bool,
    binary: Option<String>,
    version: Option<String>,
    jobs: Arc<RwLock<VecDeque<ScanJob>>>,
    last_target: Arc<RwLock<HashMap<String, i64>>>,
    slots: Arc<Semaphore>,
}

fn find_binary() -> Option<String> {
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/usr/bin", "/usr/local/bin"].iter().map(std::path::PathBuf::from))
        .map(|d| d.join("nmap"))
        .find(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
}

impl NmapService {
    pub fn new() -> Self {
        let enabled = std::env::var("CYBERTRACE_NMAP").map(|v| v != "0" && !v.eq_ignore_ascii_case("false")).unwrap_or(true);
        let binary = if enabled { find_binary() } else { None };
        let version = binary.as_ref().and_then(|b| {
            std::process::Command::new(b)
                .arg("--version")
                .output()
                .ok()
                .and_then(|o| String::from_utf8_lossy(&o.stdout).lines().next().map(|l| l.trim().to_string()))
        });
        Self {
            enabled,
            binary,
            version,
            jobs: Arc::new(RwLock::new(VecDeque::new())),
            last_target: Arc::new(RwLock::new(HashMap::new())),
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT)),
        }
    }

    pub fn status(&self) -> NmapStatus {
        NmapStatus {
            enabled: self.enabled,
            available: self.binary.is_some(),
            version: self.version.clone(),
            privileged: false,
            profiles: PROFILES.to_vec(),
            max_concurrent: MAX_CONCURRENT,
            target_cooldown_secs: TARGET_COOLDOWN_SECS,
            policy: "Scan only hosts you own or have written permission to test. One IP per scan, fixed non-intrusive profiles, unprivileged TCP connect scans, every scan audit-logged.".into(),
        }
    }

    pub async fn jobs_for(&self, ip: Option<&str>) -> Vec<ScanJob> {
        let jobs = self.jobs.read().await;
        jobs.iter().rev().filter(|j| ip.is_none_or(|ip| j.target == ip)).cloned().collect()
    }

    pub async fn job(&self, id: &str) -> Option<ScanJob> {
        self.jobs.read().await.iter().find(|j| j.id == id).cloned()
    }

    /// Validates and queues a scan. The caller has already checked RBAC and authorization.
    pub async fn start(&self, target: IpAddr, profile_id: &str, requested_by: &str) -> Result<ScanJob, String> {
        if !self.enabled {
            return Err("Nmap scanning is disabled (CYBERTRACE_NMAP=0)".into());
        }
        let Some(binary) = self.binary.clone() else {
            return Err("nmap is not installed on the server (install the 'nmap' package)".into());
        };
        if target.is_unspecified() || target.is_multicast() || matches!(target, IpAddr::V4(v4) if v4.is_broadcast()) {
            return Err(format!("{target} is not a scannable unicast host"));
        }
        let profile = PROFILES.iter().find(|p| p.id == profile_id).ok_or_else(|| format!("unknown profile '{profile_id}'"))?;
        let target_s = target.to_string();

        {
            let now = Utc::now().timestamp();
            let mut last = self.last_target.write().await;
            if let Some(t) = last.get(&target_s) {
                let wait = TARGET_COOLDOWN_SECS - (now - t);
                if wait > 0 {
                    return Err(format!("{target_s} was scanned moments ago; wait {wait}s"));
                }
            }
            if self.jobs.read().await.iter().any(|j| j.target == target_s && (j.status == "running" || j.status == "queued")) {
                return Err(format!("a scan of {target_s} is already in progress"));
            }
            last.insert(target_s.clone(), now);
        }

        let mut args: Vec<String> = profile.args.iter().map(|s| s.to_string()).collect();
        if target.is_ipv6() {
            args.push("-6".into());
        }
        args.extend(COMMON_ARGS.iter().map(|s| s.to_string()));
        args.push("--".into());
        args.push(target_s.clone());
        let command = format!(
            "nmap {}",
            args.iter().map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a.clone() }).collect::<Vec<_>>().join(" ")
        );

        let job = ScanJob {
            id: Uuid::new_v4().simple().to_string()[..12].to_string(),
            target: target_s,
            profile: profile.id.into(),
            status: "queued".into(),
            requested_by: requested_by.into(),
            requested_at: Utc::now().to_rfc3339(),
            started_at: None,
            finished_at: None,
            elapsed_ms: None,
            command,
            result: None,
            error: None,
        };
        {
            let mut jobs = self.jobs.write().await;
            jobs.push_back(job.clone());
            while jobs.len() > JOB_CAP {
                // Drop the oldest finished job; never drop a running one.
                if let Some(pos) = jobs.iter().position(|j| j.status == "completed" || j.status == "failed") {
                    jobs.remove(pos);
                } else {
                    break;
                }
            }
        }

        let this = self.clone();
        let id = job.id.clone();
        tokio::spawn(async move {
            let _permit = this.slots.clone().acquire_owned().await;
            this.update(&id, |j| {
                j.status = "running".into();
                j.started_at = Some(Utc::now().to_rfc3339());
            })
            .await;
            let started = Instant::now();
            let run = Command::new(&binary).args(&args).kill_on_drop(true).output();
            let outcome = match tokio::time::timeout(Duration::from_secs(HARD_TIMEOUT_SECS), run).await {
                Err(_) => Err(format!("scan exceeded {HARD_TIMEOUT_SECS}s and was stopped")),
                Ok(Err(e)) => Err(format!("could not start nmap: {e}")),
                Ok(Ok(out)) => {
                    let xml = String::from_utf8_lossy(&out.stdout);
                    if xml.contains("<nmaprun") {
                        Ok(parse_nmap_xml(&xml))
                    } else {
                        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        Err(if err.is_empty() { format!("nmap exited with {}", out.status) } else { err })
                    }
                }
            };
            let elapsed = started.elapsed().as_millis() as u64;
            match &outcome {
                Ok(r) => info!(id = %id, ports = r.ports.len(), ms = elapsed, "nmap scan completed"),
                Err(e) => warn!(id = %id, error = %e, "nmap scan failed"),
            }
            this.update(&id, |j| {
                j.finished_at = Some(Utc::now().to_rfc3339());
                j.elapsed_ms = Some(elapsed);
                match outcome {
                    Ok(r) => {
                        j.status = "completed".into();
                        j.result = Some(r);
                    }
                    Err(e) => {
                        j.status = "failed".into();
                        j.error = Some(e);
                    }
                }
            })
            .await;
        });
        Ok(job)
    }

    async fn update(&self, id: &str, f: impl FnOnce(&mut ScanJob)) {
        if let Some(j) = self.jobs.write().await.iter_mut().find(|j| j.id == id) {
            f(j);
        }
    }
}

impl Default for NmapService {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------------------
// Minimal parser for Nmap's machine-generated XML (-oX). Handles exactly the elements the
// dossier shows; unknown elements are ignored.
// ---------------------------------------------------------------------------------------

struct Tag {
    name: String,
    closing: bool,
    attrs: HashMap<String, String>,
    text_after: String,
}

fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';') else {
            break;
        };
        let ent = &rest[1..end];
        let decoded = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            e if e.starts_with("#x") => u32::from_str_radix(&e[2..], 16).ok().and_then(char::from_u32),
            e if e.starts_with('#') => e[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn tokenize(xml: &str) -> Vec<Tag> {
    let b = xml.as_bytes();
    let mut tags = Vec::new();
    let mut i = 0;
    while let Some(off) = xml[i..].find('<') {
        let start = i + off;
        // Find the closing '>' that is not inside a quoted attribute value.
        let mut j = start + 1;
        let mut quote: Option<u8> = None;
        while j < b.len() {
            match (quote, b[j]) {
                (None, b'"') | (None, b'\'') => quote = Some(b[j]),
                (Some(q), c) if c == q => quote = None,
                (None, b'>') => break,
                _ => {}
            }
            j += 1;
        }
        if j >= b.len() {
            break;
        }
        let inner = &xml[start + 1..j];
        let next_lt = xml[j + 1..].find('<').map(|o| j + 1 + o).unwrap_or(xml.len());
        let text_after = unescape(xml[j + 1..next_lt].trim());
        i = j + 1;
        if inner.starts_with('?') || inner.starts_with('!') {
            continue;
        }
        let closing = inner.starts_with('/');
        let body = inner.trim_start_matches('/').trim_end_matches('/');
        let name_end = body.find(|c: char| c.is_whitespace()).unwrap_or(body.len());
        let name = body[..name_end].to_string();
        let mut attrs = HashMap::new();
        let mut rest = &body[name_end..];
        while let Some(eq) = rest.find('=') {
            let key = rest[..eq].trim().to_string();
            let after = rest[eq + 1..].trim_start();
            let Some(q) = after.chars().next().filter(|c| *c == '"' || *c == '\'') else {
                break;
            };
            let Some(close) = after[1..].find(q) else {
                break;
            };
            attrs.insert(key, unescape(&after[1..1 + close]));
            rest = &after[close + 2..];
        }
        tags.push(Tag { name, closing, attrs, text_after });
    }
    tags
}

pub fn parse_nmap_xml(xml: &str) -> NmapResult {
    let mut r = NmapResult::default();
    let mut port: Option<NmapPort> = None;
    let mut in_hostscript = false;
    let get = |t: &Tag, k: &str| t.attrs.get(k).cloned().filter(|v| !v.is_empty());
    for t in tokenize(xml) {
        match (t.name.as_str(), t.closing) {
            ("nmaprun", false) => {
                r.nmap_version = get(&t, "version");
                r.command_line = get(&t, "args");
                r.started = get(&t, "startstr");
            }
            ("finished", false) => {
                r.finished = get(&t, "timestr");
                r.elapsed_secs = get(&t, "elapsed");
                r.summary = get(&t, "summary");
            }
            ("status", false) if port.is_none() => {
                r.host_state = get(&t, "state");
                r.host_reason = get(&t, "reason");
            }
            ("address", false) => {
                if let Some(a) = get(&t, "addr") {
                    r.addresses.push((a, get(&t, "addrtype").unwrap_or_default()));
                }
            }
            ("hostname", false) => {
                if let Some(n) = get(&t, "name") {
                    r.hostnames.push((n, get(&t, "type").unwrap_or_default()));
                }
            }
            ("times", false) => {
                r.srtt_ms = get(&t, "srtt").and_then(|v| v.parse::<f64>().ok()).map(|us| (us / 10.0).round() / 100.0);
            }
            ("distance", false) => r.distance = get(&t, "value"),
            ("uptime", false) => {
                r.uptime_secs = get(&t, "seconds");
                r.last_boot = get(&t, "lastboot");
            }
            ("osmatch", false) => {
                if let Some(n) = get(&t, "name") {
                    r.os_matches.push((n, get(&t, "accuracy").unwrap_or_default()));
                }
            }
            ("extraports", false) => {
                r.extraports.push((get(&t, "state").unwrap_or_default(), get(&t, "count").unwrap_or_default()));
            }
            ("hostscript", false) => in_hostscript = true,
            ("hostscript", true) => in_hostscript = false,
            ("port", false) => {
                port = Some(NmapPort {
                    protocol: get(&t, "protocol").unwrap_or_default(),
                    port: get(&t, "portid").and_then(|p| p.parse().ok()).unwrap_or(0),
                    ..Default::default()
                });
            }
            ("port", true) => {
                if let Some(p) = port.take() {
                    r.ports.push(p);
                }
            }
            ("state", false) => {
                if let Some(p) = port.as_mut() {
                    p.state = get(&t, "state").unwrap_or_default();
                    p.reason = get(&t, "reason").unwrap_or_default();
                    p.reason_ttl = get(&t, "reason_ttl");
                }
            }
            ("service", false) => {
                if let Some(p) = port.as_mut() {
                    p.service = get(&t, "name");
                    p.product = get(&t, "product");
                    p.version = get(&t, "version");
                    p.extrainfo = get(&t, "extrainfo");
                    p.ostype = get(&t, "ostype");
                    p.tunnel = get(&t, "tunnel");
                    p.method = get(&t, "method");
                    p.confidence = get(&t, "conf");
                }
            }
            ("cpe", false) => {
                if let Some(p) = port.as_mut() {
                    if !t.text_after.is_empty() {
                        p.cpes.push(t.text_after.clone());
                    }
                }
            }
            ("script", false) => {
                let s = NmapScript { id: get(&t, "id").unwrap_or_default(), output: get(&t, "output").unwrap_or_default() };
                if let Some(p) = port.as_mut() {
                    p.scripts.push(s);
                } else if in_hostscript {
                    r.host_scripts.push(s);
                }
            }
            _ => {}
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -Pn 192.0.2.10" start="1" startstr="Mon Dec 14 10:00:00 2026" version="7.98">
<host><status state="up" reason="user-set" reason_ttl="0"/>
<address addr="192.0.2.10" addrtype="ipv4"/>
<hostnames><hostname name="srv.example.net" type="PTR"/></hostnames>
<ports><extraports state="closed" count="98"><extrareasons reason="conn-refused" count="98"/></extraports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="ssh" product="OpenSSH" version="9.6p1 Ubuntu 3ubuntu13" extrainfo="Ubuntu Linux; protocol 2.0" ostype="Linux" method="probed" conf="10"><cpe>cpe:/a:openbsd:openssh:9.6p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service><script id="ssh-hostkey" output="&#xa;  256 aa:bb (ECDSA)"/></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="http" product="nginx" tunnel="ssl" method="probed" conf="10"/><script id="http-title" output="Welcome &amp; hello"><elem key="title">Welcome</elem></script></port>
</ports>
<times srtt="12345" rttvar="100" to="100000"/>
</host>
<runstats><finished time="2" timestr="Mon Dec 14 10:00:12 2026" summary="Nmap done: 1 IP address (1 host up) scanned in 12.00 seconds" elapsed="12.00" exit="success"/></runstats>
</nmaprun>"#;

    #[test]
    fn parses_ports_services_cpes_and_scripts() {
        let r = parse_nmap_xml(SAMPLE);
        assert_eq!(r.nmap_version.as_deref(), Some("7.98"));
        assert_eq!(r.host_state.as_deref(), Some("up"));
        assert_eq!(r.hostnames[0].0, "srv.example.net");
        assert_eq!(r.extraports[0], ("closed".to_string(), "98".to_string()));
        assert_eq!(r.ports.len(), 2);
        let ssh = &r.ports[0];
        assert_eq!((ssh.port, ssh.state.as_str()), (22, "open"));
        assert_eq!(ssh.product.as_deref(), Some("OpenSSH"));
        assert_eq!(ssh.cpes.len(), 2);
        assert!(ssh.scripts[0].output.contains("256 aa:bb"));
        assert_eq!(r.ports[1].tunnel.as_deref(), Some("ssl"));
        assert_eq!(r.ports[1].scripts[0].output, "Welcome & hello");
        assert_eq!(r.srtt_ms, Some(12.35));
        assert!(r.summary.unwrap().contains("1 host up"));
    }

    #[test]
    fn profiles_never_include_intrusive_options() {
        for p in PROFILES {
            for a in p.args {
                for banned in ["vuln", "brute", "exploit", "intrusive", "dos", "-O", "-A", "-iL", "-iR"] {
                    assert!(!a.contains(banned) || *a == "default and safe", "profile {} has {a}", p.id);
                }
            }
        }
    }
}
