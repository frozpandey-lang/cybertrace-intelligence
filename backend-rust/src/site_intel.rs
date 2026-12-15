//! Website / URL investigation: DNS, domain registration (RDAP), hosting servers (GeoIP/ASN,
//! feed matches, reverse DNS), HTTP redirect chain & headers, technology fingerprinting,
//! passive security findings, known-vulnerable library versions (OSV.dev), TLS certificate,
//! popularity rank (Tranco) and the traffic *this host* exchanged with the site.
//!
//! Everything is passive: one ordinary page load (like a browser), DNS queries, and lookups in
//! public registries. No probing of paths, ports or forms. Targets that resolve to private,
//! loopback or link-local addresses are not fetched (no SSRF into the local network).

use crate::db::Database;
use crate::feeds::CidrThreatIndex;
use crate::geoip::{classify_ip_scope, GeoIpEngine};
use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const UA: &str = "Mozilla/5.0 (compatible; CyberTrace-Intelligence/2.0; passive site check)";
const MAX_BODY: usize = 768 * 1024;
const CACHE_TTL: Duration = Duration::from_secs(600);

// ---------------------------------------------------------------------------------------------
// Output model
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct Sourced<T: Serialize> {
    pub value: T,
    pub source: String,
    pub retrieved_at: String,
}

fn sourced<T: Serialize>(value: T, source: &str) -> Sourced<T> {
    Sourced { value, source: source.to_string(), retrieved_at: Utc::now().to_rfc3339() }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DnsRecords {
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    pub cname: Vec<String>,
    pub ns: Vec<String>,
    pub mx: Vec<String>,
    pub txt: Vec<String>,
    pub soa: Vec<String>,
    pub caa: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Registration {
    pub available: bool,
    pub queried_domain: String,
    pub registrar: Option<String>,
    pub registrar_iana_id: Option<String>,
    pub registrant_org: Option<String>,
    pub registrant_country: Option<String>,
    pub created: Option<String>,
    pub updated: Option<String>,
    pub expires: Option<String>,
    pub domain_age_days: Option<i64>,
    pub status: Vec<String>,
    pub nameservers: Vec<String>,
    pub dnssec: Option<bool>,
    pub rdap_url: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostingServer {
    pub ip: String,
    pub ip_version: String,
    pub scope: String,
    pub reverse_dns: Option<String>,
    pub country_iso: Option<String>,
    pub country_name: Option<String>,
    pub city: Option<String>,
    pub asn_str: Option<String>,
    pub organization: Option<String>,
    pub network_range: Option<String>,
    pub provider_kind: Option<String>,
    pub feed_matches: Vec<String>,
    pub geo_dataset: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HttpHop {
    pub url: String,
    pub status: u16,
    pub location: Option<String>,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct HttpInfo {
    pub fetched: bool,
    pub error: Option<String>,
    pub chain: Vec<HttpHop>,
    pub final_url: Option<String>,
    pub final_status: Option<u16>,
    pub headers: BTreeMap<String, String>,
    pub title: Option<String>,
    pub body_bytes_read: usize,
    pub http_to_https_redirect: Option<bool>,
    pub cookies: Vec<CookieInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CookieInfo {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Technology {
    pub name: String,
    pub category: String,
    pub version: Option<String>,
    pub evidence: String,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub severity: String, // info | low | medium | high | critical
    pub title: String,
    pub detail: String,
    pub recommendation: String,
    pub evidence: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct KnownVuln {
    pub technology: String,
    pub version: String,
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub severity: Option<String>,
    pub published: Option<String>,
    pub reference: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct TlsInfo {
    pub available: bool,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub days_remaining: Option<i64>,
    pub san: Vec<String>,
    pub protocol: Option<String>,
    pub cipher: Option<String>,
    pub verify_result: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct LocalTraffic {
    pub flows: u64,
    pub bytes: u64,
    pub packets: u64,
    pub dns_queries: u64,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub programs: Vec<(String, u64)>,
    pub by_day: Vec<(String, u64, u64)>,
    pub recent: Vec<crate::models::ConnectionRecord>,
    pub window: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Popularity {
    pub tranco_rank: Option<u64>,
    pub list_date: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteInvestigation {
    pub input: String,
    pub url: String,
    pub host: String,
    pub registrable_domain: String,
    pub generated_at: String,
    pub duration_ms: u128,
    pub dns: Sourced<DnsRecords>,
    pub registration: Sourced<Registration>,
    pub hosting: Sourced<Vec<HostingServer>>,
    pub cdn_note: Option<String>,
    pub http: Sourced<HttpInfo>,
    pub technologies: Sourced<Vec<Technology>>,
    pub findings: Sourced<Vec<Finding>>,
    pub known_vulnerabilities: Sourced<Vec<KnownVuln>>,
    pub tls: Sourced<TlsInfo>,
    pub feed_matches: Sourced<Vec<String>>,
    pub popularity: Sourced<Popularity>,
    pub local_traffic: Sourced<LocalTraffic>,
    pub risk_score: i32,
    pub risk_label: String,
    pub notes: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Input handling
// ---------------------------------------------------------------------------------------------

/// Accepts `example.com`, `https://example.com/path`, `sub.example.com.np` etc.
pub fn normalise_target(input: &str) -> Result<(reqwest::Url, String)> {
    let raw = input.trim();
    if raw.is_empty() || raw.len() > 2048 {
        bail!("Enter a URL or domain name");
    }
    let with_scheme = if raw.contains("://") { raw.to_string() } else { format!("https://{raw}") };
    let url = reqwest::Url::parse(&with_scheme).map_err(|e| anyhow!("Not a valid URL: {e}"))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        bail!("Only http:// and https:// URLs are supported");
    }
    let host = url.host_str().ok_or_else(|| anyhow!("URL has no host"))?.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<IpAddr>().is_err() {
        let ok = host.len() <= 253
            && host.contains('.')
            && host.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') && !l.starts_with('-'));
        if !ok {
            bail!("'{host}' is not a valid domain name");
        }
    }
    Ok((url, host))
}

/// Second-level suffixes where the registrable domain has three labels (e.g. example.com.np).
const MULTI_LABEL_SUFFIXES: &[&str] = &[
    "com.np", "org.np", "edu.np", "gov.np", "net.np", "mil.np", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au",
    "org.au", "co.in", "net.in", "org.in", "gov.in", "ac.in", "co.jp", "ne.jp", "or.jp", "com.br", "com.cn", "net.cn",
    "org.cn", "co.za", "com.sg", "com.my", "com.pk", "com.bd", "co.nz", "com.tr", "com.mx", "co.kr", "com.hk", "com.tw",
];

pub fn registrable_domain(host: &str) -> String {
    if host.parse::<IpAddr>().is_ok() {
        return host.to_string();
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        return host.to_string();
    }
    let last2 = labels[labels.len() - 2..].join(".");
    let take = if MULTI_LABEL_SUFFIXES.contains(&last2.as_str()) { 3 } else { 2 };
    labels[labels.len().saturating_sub(take)..].join(".")
}

// ---------------------------------------------------------------------------------------------
// DNS via the system resolver (`dig`)
// ---------------------------------------------------------------------------------------------

async fn dig(name: &str, rtype: &str) -> Vec<String> {
    let out = tokio::time::timeout(
        Duration::from_secs(6),
        tokio::process::Command::new("dig").args(["+short", "+time=3", "+tries=1", rtype, name]).kill_on_drop(true).output(),
    )
    .await;
    match out {
        Ok(Ok(o)) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|l| l.trim().trim_end_matches('.').to_string())
            .filter(|l| !l.is_empty() && !l.starts_with(';'))
            .take(40)
            .collect(),
        _ => Vec::new(),
    }
}

async fn resolve_dns(host: &str, apex: &str) -> DnsRecords {
    let (a, aaaa, cname, ns, mx, txt, soa, caa) = tokio::join!(
        dig(host, "A"),
        dig(host, "AAAA"),
        dig(host, "CNAME"),
        dig(apex, "NS"),
        dig(apex, "MX"),
        dig(apex, "TXT"),
        dig(apex, "SOA"),
        dig(apex, "CAA"),
    );
    let only_ips = |v: Vec<String>| v.into_iter().filter(|x| x.parse::<IpAddr>().is_ok()).collect::<Vec<_>>();
    let mut rec = DnsRecords { a: only_ips(a), aaaa: only_ips(aaaa), cname, ns, mx, txt, soa, caa };
    if rec.a.is_empty() && rec.aaaa.is_empty() {
        // Fallback to the OS resolver (e.g. when dig is missing).
        if let Ok(addrs) = tokio::net::lookup_host(format!("{host}:443")).await {
            for sa in addrs {
                let s = sa.ip().to_string();
                if sa.is_ipv4() { rec.a.push(s) } else { rec.aaaa.push(s) }
            }
            rec.a.dedup();
            rec.aaaa.dedup();
        }
    }
    rec
}

// ---------------------------------------------------------------------------------------------
// RDAP registration
// ---------------------------------------------------------------------------------------------

fn vcard_field(entity: &serde_json::Value, field: &str) -> Option<String> {
    let arr = entity.pointer("/vcardArray/1")?.as_array()?;
    for item in arr {
        let it = item.as_array()?;
        if it.first()?.as_str()? == field {
            if field == "adr" {
                // country is the last component of the address array, or a "cc" parameter
                if let Some(cc) = it.get(1).and_then(|p| p.get("cc")).and_then(|v| v.as_str()) {
                    return Some(cc.to_string());
                }
                if let Some(parts) = it.get(3).and_then(|v| v.as_array()) {
                    return parts.last().and_then(|v| v.as_str()).map(|s| s.to_string()).filter(|s| !s.is_empty());
                }
                return None;
            }
            return it.get(3).and_then(|v| v.as_str()).map(|s| s.to_string()).filter(|s| !s.is_empty() && !s.to_lowercase().contains("redacted"));
        }
    }
    None
}

async fn rdap(client: &reqwest::Client, domain: &str) -> Registration {
    let mut reg = Registration { queried_domain: domain.to_string(), ..Default::default() };
    let url = format!("https://rdap.org/domain/{domain}");
    let resp = match client.get(&url).header("Accept", "application/rdap+json").timeout(Duration::from_secs(12)).send().await {
        Ok(r) => r,
        Err(e) => {
            reg.note = Some(format!("RDAP lookup failed: {e}"));
            return reg;
        }
    };
    let status = resp.status().as_u16();
    let final_url = resp.url().to_string();
    if status == 404 {
        let tld = domain.rsplit('.').next().unwrap_or("");
        reg.note = Some(format!(
            "The registry for .{tld} does not publish RDAP data (or the domain is not registered). Registration details for .{tld} are only available from the registry's own WHOIS/web service."
        ));
        return reg;
    }
    if status == 429 {
        reg.note = Some("RDAP service rate-limited this lookup (HTTP 429); try again later.".into());
        return reg;
    }
    if !(200..300).contains(&status) {
        reg.note = Some(format!("RDAP returned HTTP {status}"));
        return reg;
    }
    let Ok(j) = resp.json::<serde_json::Value>().await else {
        reg.note = Some("RDAP response was not valid JSON".into());
        return reg;
    };
    reg.available = true;
    reg.rdap_url = Some(final_url);
    if let Some(events) = j.get("events").and_then(|v| v.as_array()) {
        for ev in events {
            let action = ev.get("eventAction").and_then(|v| v.as_str()).unwrap_or("");
            let date = ev.get("eventDate").and_then(|v| v.as_str()).map(|s| s.to_string());
            match action {
                "registration" => reg.created = date,
                "last changed" => reg.updated = date,
                "expiration" => reg.expires = date,
                _ => {}
            }
        }
    }
    if let Some(c) = reg.created.as_deref().and_then(|d| DateTime::parse_from_rfc3339(d).ok()) {
        reg.domain_age_days = Some((Utc::now() - c.with_timezone(&Utc)).num_days());
    }
    reg.status = j
        .get("status")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|s| s.as_str().map(|x| x.to_string())).collect())
        .unwrap_or_default();
    reg.nameservers = j
        .get("nameservers")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|n| n.get("ldhName").and_then(|x| x.as_str()).map(|s| s.to_ascii_lowercase())).collect())
        .unwrap_or_default();
    reg.dnssec = j.pointer("/secureDNS/delegationSigned").and_then(|v| v.as_bool());
    if let Some(ents) = j.get("entities").and_then(|v| v.as_array()) {
        for e in ents {
            let roles: Vec<&str> = e.get("roles").and_then(|r| r.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
            if roles.contains(&"registrar") {
                reg.registrar = vcard_field(e, "fn");
                reg.registrar_iana_id = e
                    .get("publicIds")
                    .and_then(|p| p.as_array())
                    .and_then(|a| a.first())
                    .and_then(|p| p.get("identifier"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
            }
            if roles.contains(&"registrant") {
                reg.registrant_org = vcard_field(e, "org").or_else(|| vcard_field(e, "fn"));
                reg.registrant_country = vcard_field(e, "adr");
            }
        }
    }
    reg
}

// ---------------------------------------------------------------------------------------------
// Hosting servers
// ---------------------------------------------------------------------------------------------

fn provider_kind(org: &str) -> Option<&'static str> {
    let o = org.to_ascii_lowercase();
    let table: &[(&str, &str)] = &[
        ("cloudflare", "CDN / reverse proxy (Cloudflare)"),
        ("akamai", "CDN (Akamai)"),
        ("fastly", "CDN (Fastly)"),
        ("cloudfront", "CDN (Amazon CloudFront)"),
        ("amazon", "Cloud hosting (AWS)"),
        ("google", "Cloud / CDN (Google)"),
        ("microsoft", "Cloud hosting (Microsoft Azure)"),
        ("digitalocean", "Cloud hosting (DigitalOcean)"),
        ("hetzner", "Hosting (Hetzner)"),
        ("ovh", "Hosting (OVH)"),
        ("linode", "Cloud hosting (Akamai/Linode)"),
        ("vultr", "Cloud hosting (Vultr)"),
        ("contabo", "Hosting (Contabo)"),
        ("hostinger", "Shared hosting (Hostinger)"),
        ("godaddy", "Hosting (GoDaddy)"),
        ("bluehost", "Shared hosting (Bluehost)"),
        ("namecheap", "Hosting (Namecheap)"),
        ("vercel", "Edge hosting (Vercel)"),
        ("netlify", "Edge hosting (Netlify)"),
        ("github", "Static hosting (GitHub Pages)"),
        ("oracle", "Cloud hosting (Oracle)"),
        ("alibaba", "Cloud hosting (Alibaba)"),
        ("incapsula", "CDN / WAF (Imperva)"),
        ("sucuri", "WAF (Sucuri)"),
    ];
    table.iter().find(|(k, _)| o.contains(k)).map(|(_, v)| *v)
}

// ---------------------------------------------------------------------------------------------
// HTTP fetch (manual redirects so every hop is recorded and checked)
// ---------------------------------------------------------------------------------------------

async fn host_is_public(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return classify_ip_scope(ip).2;
    }
    match tokio::net::lookup_host(format!("{host}:443")).await {
        Ok(mut it) => {
            let addrs: Vec<IpAddr> = it.by_ref().map(|s| s.ip()).collect();
            !addrs.is_empty() && addrs.iter().all(|ip| classify_ip_scope(*ip).2)
        }
        Err(_) => false,
    }
}

async fn fetch(client: &reqwest::Client, start: &reqwest::Url) -> (HttpInfo, String) {
    let mut info = HttpInfo::default();
    let mut url = start.clone();
    let mut body = String::new();
    for _ in 0..8 {
        let host = url.host_str().unwrap_or("").to_string();
        if !host_is_public(&host).await {
            info.error = Some(format!("Not fetched: {host} resolves to a private/loopback/unknown address (blocked to protect the local network)."));
            return (info, body);
        }
        let t0 = Instant::now();
        let resp = match client.get(url.clone()).timeout(Duration::from_secs(12)).send().await {
            Ok(r) => r,
            Err(e) => {
                let mut msg = e.to_string();
                if let Some(src) = std::error::Error::source(&e) {
                    msg = format!("{msg}: {src}");
                }
                info.error = Some(msg);
                return (info, body);
            }
        };
        let status = resp.status().as_u16();
        let loc = resp.headers().get("location").and_then(|v| v.to_str().ok()).map(|s| s.to_string());
        info.chain.push(HttpHop { url: url.to_string(), status, location: loc.clone(), elapsed_ms: t0.elapsed().as_millis() });
        if (300..400).contains(&status) {
            if let Some(l) = loc {
                if let Ok(next) = url.join(&l) {
                    url = next;
                    continue;
                }
            }
        }
        info.fetched = true;
        info.final_url = Some(url.to_string());
        info.final_status = Some(status);
        for (k, v) in resp.headers() {
            let key = k.as_str().to_ascii_lowercase();
            let val = v.to_str().unwrap_or("<binary>").to_string();
            if key == "set-cookie" {
                info.cookies.push(parse_cookie(&val));
                continue;
            }
            info.headers
                .entry(key)
                .and_modify(|e| {
                    e.push_str(", ");
                    e.push_str(&val);
                })
                .or_insert(val);
        }
        // Read at most MAX_BODY bytes.
        let mut resp = resp;
        let mut buf: Vec<u8> = Vec::new();
        while let Ok(Some(chunk)) = resp.chunk().await {
            buf.extend_from_slice(&chunk);
            if buf.len() >= MAX_BODY {
                buf.truncate(MAX_BODY);
                break;
            }
        }
        info.body_bytes_read = buf.len();
        body = String::from_utf8_lossy(&buf).to_string();
        info.title = extract_between_ci(&body, "<title", "</title>")
            .map(|t| t.split_once('>').map(|x| x.1).unwrap_or(&t).trim().chars().take(200).collect());
        return (info, body);
    }
    info.error = Some("Too many redirects".into());
    (info, body)
}

fn parse_cookie(raw: &str) -> CookieInfo {
    let mut parts = raw.split(';');
    let name = parts.next().and_then(|p| p.split('=').next()).unwrap_or("").trim().to_string();
    let mut c = CookieInfo { name, secure: false, http_only: false, same_site: None };
    for p in parts {
        let p = p.trim().to_ascii_lowercase();
        if p == "secure" {
            c.secure = true;
        } else if p == "httponly" {
            c.http_only = true;
        } else if let Some(v) = p.strip_prefix("samesite=") {
            c.same_site = Some(v.to_string());
        }
    }
    c
}

fn extract_between_ci(hay: &str, start: &str, end: &str) -> Option<String> {
    let lower = hay.to_ascii_lowercase();
    let s = lower.find(&start.to_ascii_lowercase())?;
    let e = lower[s..].find(&end.to_ascii_lowercase())? + s;
    hay.get(s + start.len()..e).map(|x| x.to_string())
}

// ---------------------------------------------------------------------------------------------
// Technology fingerprinting
// ---------------------------------------------------------------------------------------------

fn version_after(hay: &str, marker: &str) -> Option<String> {
    let lower = hay.to_ascii_lowercase();
    let idx = lower.find(&marker.to_ascii_lowercase())? + marker.len();
    let v: String = hay[idx..].chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let v = v.trim_matches('.').to_string();
    (!v.is_empty() && v.contains('.') && v.len() <= 20).then_some(v)
}

fn meta_generator(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find("<meta") {
        let s = from + i;
        let e = lower[s..].find('>').map(|x| s + x).unwrap_or(lower.len());
        let tag = &body[s..e];
        let tl = tag.to_ascii_lowercase();
        if tl.contains("name=\"generator\"") || tl.contains("name='generator'") {
            if let Some(ci) = tl.find("content=") {
                let rest = &tag[ci + 8..];
                let q = rest.chars().next().unwrap_or('"');
                let val: String = rest[1..].chars().take_while(|c| *c != q).collect();
                return Some(val.trim().to_string()).filter(|s| !s.is_empty());
            }
        }
        from = e;
    }
    None
}

fn add(t: &mut Vec<Technology>, name: &str, cat: &str, version: Option<String>, evidence: String, conf: &str) {
    if let Some(ex) = t.iter_mut().find(|x| x.name == name) {
        if ex.version.is_none() && version.is_some() {
            ex.version = version;
            ex.evidence = evidence;
        }
        return;
    }
    t.push(Technology { name: name.into(), category: cat.into(), version, evidence, confidence: conf.into() });
}

pub fn fingerprint(http: &HttpInfo, body: &str) -> Vec<Technology> {
    let mut t = Vec::new();
    let h = |k: &str| http.headers.get(k).cloned();

    if let Some(server) = h("server") {
        let s = server.to_ascii_lowercase();
        for (needle, name) in [
            ("nginx", "nginx"),
            ("apache", "Apache HTTP Server"),
            ("litespeed", "LiteSpeed"),
            ("microsoft-iis", "Microsoft IIS"),
            ("cloudflare", "Cloudflare"),
            ("openresty", "OpenResty"),
            ("caddy", "Caddy"),
            ("gws", "Google Web Server"),
            ("envoy", "Envoy"),
            ("akamaighost", "Akamai"),
            ("vercel", "Vercel"),
            ("netlify", "Netlify"),
            ("github.com", "GitHub Pages"),
            ("amazons3", "Amazon S3"),
            ("tengine", "Tengine"),
            ("gunicorn", "Gunicorn"),
            ("uvicorn", "Uvicorn"),
            ("kestrel", "ASP.NET Kestrel"),
            ("jetty", "Jetty"),
            ("tomcat", "Apache Tomcat"),
        ] {
            if s.contains(needle) {
                let cat = if ["Cloudflare", "Akamai", "Vercel", "Netlify", "GitHub Pages", "Amazon S3"].contains(&name) { "CDN / hosting" } else { "Web server" };
                add(&mut t, name, cat, version_after(&server, needle), format!("Server: {server}"), "high");
            }
        }
        if s.contains("openssl") {
            add(&mut t, "OpenSSL", "TLS library", version_after(&server, "openssl"), format!("Server: {server}"), "high");
        }
        if s.contains("php") {
            add(&mut t, "PHP", "Language", version_after(&server, "php"), format!("Server: {server}"), "high");
        }
    }
    if let Some(p) = h("x-powered-by") {
        let pl = p.to_ascii_lowercase();
        for (needle, name, cat) in [
            ("php", "PHP", "Language"),
            ("asp.net", "ASP.NET", "Framework"),
            ("express", "Express", "Framework"),
            ("next.js", "Next.js", "Framework"),
            ("nuxt", "Nuxt", "Framework"),
            ("servlet", "Java Servlet", "Framework"),
            ("plesk", "Plesk", "Hosting panel"),
            ("wp engine", "WP Engine", "Hosting"),
            ("laravel", "Laravel", "Framework"),
        ] {
            if pl.contains(needle) {
                add(&mut t, name, cat, version_after(&p, needle), format!("X-Powered-By: {p}"), "high");
            }
        }
    }
    if let Some(v) = h("x-aspnet-version") {
        add(&mut t, "ASP.NET", "Framework", Some(v.clone()), format!("X-AspNet-Version: {v}"), "high");
    }
    if let Some(v) = h("x-generator") {
        add(&mut t, &v, "CMS / generator", None, format!("X-Generator: {v}"), "high");
    }
    for (hdr, name, cat) in [
        ("cf-ray", "Cloudflare", "CDN / hosting"),
        ("x-vercel-id", "Vercel", "CDN / hosting"),
        ("x-nf-request-id", "Netlify", "CDN / hosting"),
        ("x-amz-cf-id", "Amazon CloudFront", "CDN / hosting"),
        ("x-github-request-id", "GitHub Pages", "CDN / hosting"),
        ("x-drupal-cache", "Drupal", "CMS"),
        ("x-drupal-dynamic-cache", "Drupal", "CMS"),
        ("x-shopify-stage", "Shopify", "E-commerce"),
        ("x-wix-request-id", "Wix", "Website builder"),
        ("x-litespeed-cache", "LiteSpeed Cache", "Cache"),
        ("x-varnish", "Varnish", "Cache"),
        ("x-sucuri-id", "Sucuri WAF", "Security"),
        ("x-akamai-transformed", "Akamai", "CDN / hosting"),
        ("x-fastly-request-id", "Fastly", "CDN / hosting"),
    ] {
        if http.headers.contains_key(hdr) {
            add(&mut t, name, cat, None, format!("response header {hdr}"), "high");
        }
    }
    if h("x-served-by").map(|v| v.contains("cache-")).unwrap_or(false) {
        add(&mut t, "Fastly", "CDN / hosting", None, "X-Served-By: cache-*".into(), "medium");
    }
    for c in &http.cookies {
        let n = c.name.to_ascii_lowercase();
        let hit = if n == "phpsessid" {
            Some(("PHP", "Language"))
        } else if n == "jsessionid" {
            Some(("Java (servlet container)", "Language"))
        } else if n == "asp.net_sessionid" || n.starts_with(".aspnetcore") {
            Some(("ASP.NET", "Framework"))
        } else if n == "laravel_session" || n == "xsrf-token" {
            Some(("Laravel", "Framework"))
        } else if n == "csrftoken" || n == "sessionid" {
            Some(("Django (likely)", "Framework"))
        } else if n == "ci_session" {
            Some(("CodeIgniter", "Framework"))
        } else if n.starts_with("wordpress_") || n.starts_with("wp-") {
            Some(("WordPress", "CMS"))
        } else if n == "_shopify_y" || n == "_shopify_s" {
            Some(("Shopify", "E-commerce"))
        } else if n == "connect.sid" {
            Some(("Express", "Framework"))
        } else if n.starts_with("__cf") || n == "cf_clearance" {
            Some(("Cloudflare", "CDN / hosting"))
        } else {
            None
        };
        if let Some((name, cat)) = hit {
            add(&mut t, name, cat, None, format!("cookie {}", c.name), "medium");
        }
    }
    if let Some(g) = meta_generator(body) {
        let gl = g.to_ascii_lowercase();
        let name = if gl.starts_with("wordpress") {
            "WordPress"
        } else if gl.starts_with("joomla") {
            "Joomla"
        } else if gl.starts_with("drupal") {
            "Drupal"
        } else if gl.contains("wix") {
            "Wix"
        } else if gl.contains("hugo") {
            "Hugo"
        } else if gl.contains("ghost") {
            "Ghost"
        } else if gl.contains("woocommerce") {
            "WooCommerce"
        } else if gl.contains("typo3") {
            "TYPO3"
        } else {
            ""
        };
        let name = if name.is_empty() { g.split_whitespace().next().unwrap_or(&g).to_string() } else { name.to_string() };
        add(&mut t, &name, "CMS / generator", version_after(&g, &name).or_else(|| version_after(&g, "")), format!("<meta name=\"generator\" content=\"{g}\">"), "high");
    }
    let bl = body.to_ascii_lowercase();
    let body_markers: &[(&str, &str, &str)] = &[
        ("/wp-content/", "WordPress", "CMS"),
        ("/wp-includes/", "WordPress", "CMS"),
        ("/sites/default/files", "Drupal", "CMS"),
        ("drupal.settings", "Drupal", "CMS"),
        ("/media/jui/", "Joomla", "CMS"),
        ("cdn.shopify.com", "Shopify", "E-commerce"),
        ("/_next/static", "Next.js", "Framework"),
        ("__next_data__", "Next.js", "Framework"),
        ("window.__nuxt__", "Nuxt", "Framework"),
        ("/_nuxt/", "Nuxt", "Framework"),
        ("ng-version=", "Angular", "JavaScript framework"),
        ("data-reactroot", "React", "JavaScript framework"),
        ("data-v-app", "Vue.js", "JavaScript framework"),
        ("/static/js/main.", "React (Create React App, likely)", "JavaScript framework"),
        ("gatsby-", "Gatsby", "Framework"),
        ("/assets/index-", "Vite (build output, likely)", "Build tool"),
        ("googletagmanager.com", "Google Tag Manager", "Analytics"),
        ("google-analytics.com", "Google Analytics", "Analytics"),
        ("connect.facebook.net", "Facebook Pixel", "Analytics"),
        ("static.hotjar.com", "Hotjar", "Analytics"),
        ("cdn.jsdelivr.net", "jsDelivr CDN", "CDN / hosting"),
        ("cdnjs.cloudflare.com", "cdnjs", "CDN / hosting"),
        ("recaptcha", "Google reCAPTCHA", "Security"),
        ("hcaptcha.com", "hCaptcha", "Security"),
        ("elementor", "Elementor", "WordPress plugin"),
        ("woocommerce", "WooCommerce", "E-commerce"),
        ("tailwind", "Tailwind CSS", "CSS framework"),
        ("font-awesome", "Font Awesome", "Font"),
        ("fonts.googleapis.com", "Google Fonts", "Font"),
        ("laravel", "Laravel", "Framework"),
        ("csrfmiddlewaretoken", "Django", "Framework"),
    ];
    for (m, name, cat) in body_markers {
        if bl.contains(m) {
            add(&mut t, name, cat, None, format!("page HTML contains \"{m}\""), "medium");
        }
    }
    // Library versions from script/link URLs.
    let libs: &[(&str, &str, &[&str])] = &[
        ("jQuery", "JavaScript library", &["jquery-", "jquery/", "jquery.min.js?ver=", "jquery@"]),
        ("Bootstrap", "CSS framework", &["bootstrap@", "bootstrap/", "bootstrap.min.css?ver=", "bootstrap-"]),
        ("jQuery UI", "JavaScript library", &["jquery-ui-", "jqueryui/", "jquery-ui@"]),
        ("Angular", "JavaScript framework", &["ng-version=\""]),
        ("Vue.js", "JavaScript framework", &["vue@", "vue/"]),
        ("React", "JavaScript framework", &["react@", "react/"]),
        ("Lodash", "JavaScript library", &["lodash@", "lodash.js/"]),
        ("Moment.js", "JavaScript library", &["moment@", "moment.js/"]),
        ("WordPress", "CMS", &["wp-emoji-release.min.js?ver=", "wp-embed.min.js?ver="]),
    ];
    for (name, cat, markers) in libs {
        for m in *markers {
            if let Some(idx) = bl.find(m) {
                let tail = &body[idx + m.len()..(idx + m.len() + 24).min(body.len())];
                let v: String = tail.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
                let v = v.trim_matches('.').to_string();
                if v.contains('.') {
                    add(&mut t, name, cat, Some(v.clone()), format!("asset URL \"…{m}{v}…\""), "medium");
                    break;
                } else if bl.contains(&name.to_ascii_lowercase()) && !["React", "Vue.js", "Angular", "WordPress"].contains(name) {
                    add(&mut t, name, cat, None, format!("asset URL contains \"{m}\""), "low");
                }
            }
        }
    }
    t
}

// ---------------------------------------------------------------------------------------------
// Passive security findings
// ---------------------------------------------------------------------------------------------

fn f(id: &str, sev: &str, title: &str, detail: String, rec: &str, evidence: String) -> Finding {
    Finding { id: id.into(), severity: sev.into(), title: title.into(), detail, recommendation: rec.into(), evidence, source: "CyberTrace passive check".into() }
}

pub fn security_findings(url: &reqwest::Url, http: &HttpInfo, tech: &[Technology], tls: &TlsInfo, reg: &Registration) -> Vec<Finding> {
    let mut out = Vec::new();
    if !http.fetched {
        if let Some(e) = &http.error {
            let sev = if e.to_ascii_lowercase().contains("certificate") { "high" } else { "info" };
            out.push(f("fetch_failed", sev, "Site could not be fetched", e.clone(), "If this is a certificate error, browsers will warn visitors too.", e.clone()));
        }
        return out;
    }
    let final_https = http.final_url.as_deref().map(|u| u.starts_with("https://")).unwrap_or(false);
    if !final_https {
        out.push(f("no_https", "high", "Page is served over plain HTTP", "Traffic, cookies and form data can be read or altered on the network.".into(), "Serve the site over HTTPS and redirect HTTP to HTTPS.", http.final_url.clone().unwrap_or_default()));
    }
    if http.http_to_https_redirect == Some(false) {
        out.push(f("no_http_redirect", "medium", "HTTP does not redirect to HTTPS", "Visitors who type the address without https:// stay on an unencrypted page.".into(), "Return a 301 redirect from http:// to https://.", format!("http://{}/", url.host_str().unwrap_or(""))));
    }
    let hdr = |k: &str| http.headers.get(k);
    if final_https && hdr("strict-transport-security").is_none() {
        out.push(f("no_hsts", "medium", "HSTS header missing", "Without Strict-Transport-Security browsers can be downgraded to HTTP on first visit.".into(), "Add Strict-Transport-Security: max-age=31536000; includeSubDomains", "header absent".into()));
    }
    let csp = hdr("content-security-policy");
    if csp.is_none() {
        out.push(f("no_csp", "low", "Content-Security-Policy missing", "No CSP means injected scripts (XSS) run without restriction.".into(), "Define a Content-Security-Policy.", "header absent".into()));
    }
    if hdr("x-frame-options").is_none() && !csp.map(|c| c.contains("frame-ancestors")).unwrap_or(false) {
        out.push(f("no_frame_protection", "low", "Clickjacking protection missing", "Neither X-Frame-Options nor CSP frame-ancestors is set, so the page can be framed by other sites.".into(), "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'.", "headers absent".into()));
    }
    if hdr("x-content-type-options").map(|v| v.to_ascii_lowercase() != "nosniff").unwrap_or(true) {
        out.push(f("no_nosniff", "low", "X-Content-Type-Options: nosniff missing", "Browsers may MIME-sniff responses into executable types.".into(), "Add X-Content-Type-Options: nosniff.", "header absent".into()));
    }
    if hdr("referrer-policy").is_none() {
        out.push(f("no_referrer_policy", "info", "Referrer-Policy missing", "Full URLs may leak to third parties in the Referer header.".into(), "Add Referrer-Policy: strict-origin-when-cross-origin.", "header absent".into()));
    }
    if hdr("permissions-policy").is_none() {
        out.push(f("no_permissions_policy", "info", "Permissions-Policy missing", "Browser features (camera, geolocation…) are not explicitly restricted.".into(), "Add a Permissions-Policy header.", "header absent".into()));
    }
    for k in ["server", "x-powered-by", "x-aspnet-version"] {
        if let Some(v) = hdr(k) {
            if v.chars().any(|c| c.is_ascii_digit()) {
                out.push(f(&format!("version_disclosure_{k}"), "low", "Software version disclosed", format!("The {k} header reveals exact software versions, which helps attackers pick exploits."), "Remove version numbers from response headers.", format!("{k}: {v}")));
            }
        }
    }
    if let Some(acao) = hdr("access-control-allow-origin") {
        if acao.trim() == "*" && hdr("access-control-allow-credentials").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false) {
            out.push(f("cors_wildcard_credentials", "high", "CORS allows any origin with credentials", "Any website could read authenticated responses.".into(), "Restrict Access-Control-Allow-Origin to trusted origins.", format!("Access-Control-Allow-Origin: {acao}")));
        } else if acao.trim() == "*" {
            out.push(f("cors_wildcard", "info", "CORS allows any origin", "Fine for public content; risky for authenticated APIs.".into(), "Restrict CORS if the endpoint serves private data.", format!("Access-Control-Allow-Origin: {acao}")));
        }
    }
    for c in &http.cookies {
        let mut miss = Vec::new();
        if final_https && !c.secure {
            miss.push("Secure");
        }
        if !c.http_only {
            miss.push("HttpOnly");
        }
        if c.same_site.is_none() {
            miss.push("SameSite");
        }
        if !miss.is_empty() {
            let sev = if !c.http_only && c.name.to_ascii_lowercase().contains("sess") { "medium" } else { "low" };
            out.push(f(&format!("cookie_{}", c.name), sev, "Cookie missing security flags", format!("Cookie '{}' lacks {}.", c.name, miss.join(", ")), "Set Secure, HttpOnly and SameSite on cookies.", format!("Set-Cookie: {}=…", c.name)));
        }
    }
    if tls.available {
        if let Some(d) = tls.days_remaining {
            if d < 0 {
                out.push(f("cert_expired", "critical", "TLS certificate expired", format!("Expired {} days ago.", -d), "Renew the certificate.", tls.not_after.clone().unwrap_or_default()));
            } else if d < 14 {
                out.push(f("cert_expiring", "medium", "TLS certificate expires soon", format!("{d} days left."), "Renew the certificate.", tls.not_after.clone().unwrap_or_default()));
            }
        }
        if let Some(p) = &tls.protocol {
            if p.contains("TLSv1.0") || p.contains("TLSv1.1") || p.contains("SSLv") {
                out.push(f("old_tls", "high", "Obsolete TLS protocol negotiated", format!("{p} is deprecated."), "Allow only TLS 1.2 and 1.3.", p.clone()));
            }
        }
        if let Some(v) = &tls.verify_result {
            if !v.contains("ok") && !v.starts_with("0") {
                out.push(f("cert_verify", "high", "Certificate did not verify", v.clone(), "Install a certificate from a trusted CA that matches the host name.", v.clone()));
            }
        }
    }
    if let Some(age) = reg.domain_age_days {
        if age < 30 {
            out.push(f("young_domain", "medium", "Very new domain", format!("Registered {age} days ago. Phishing and malware sites are often days old."), "Treat with extra caution.", reg.created.clone().unwrap_or_default()));
        }
    }
    let cms_ver: Vec<&Technology> = tech.iter().filter(|t| t.category.contains("CMS") && t.version.is_some()).collect();
    for t in cms_ver {
        out.push(f(&format!("cms_version_{}", t.name), "info", "CMS version publicly visible", format!("{} {} is advertised in the page.", t.name, t.version.clone().unwrap_or_default()), "Hide the generator tag and keep the CMS patched.", t.evidence.clone()));
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Known vulnerabilities via OSV.dev (npm libraries with a detected version)
// ---------------------------------------------------------------------------------------------

fn osv_package(tech: &str) -> Option<(&'static str, &'static str)> {
    match tech {
        "jQuery" => Some(("npm", "jquery")),
        "jQuery UI" => Some(("npm", "jquery-ui")),
        "Bootstrap" => Some(("npm", "bootstrap")),
        "Angular" => Some(("npm", "@angular/core")),
        "Vue.js" => Some(("npm", "vue")),
        "React" => Some(("npm", "react")),
        "Lodash" => Some(("npm", "lodash")),
        "Moment.js" => Some(("npm", "moment")),
        "Next.js" => Some(("npm", "next")),
        "Express" => Some(("npm", "express")),
        "Nuxt" => Some(("npm", "nuxt")),
        "Laravel" => Some(("Packagist", "laravel/framework")),
        "Django" => Some(("PyPI", "django")),
        _ => None,
    }
}

async fn osv_lookup(client: &reqwest::Client, tech: &[Technology]) -> (Vec<KnownVuln>, Vec<String>) {
    let mut out = Vec::new();
    let mut checked = Vec::new();
    for t in tech {
        let (Some(ver), Some((eco, pkg))) = (t.version.as_ref(), osv_package(&t.name)) else { continue };
        checked.push(format!("{} {}", t.name, ver));
        let body = serde_json::json!({ "package": { "name": pkg, "ecosystem": eco }, "version": ver });
        let Ok(resp) = client.post("https://api.osv.dev/v1/query").json(&body).timeout(Duration::from_secs(10)).send().await else { continue };
        let Ok(j) = resp.json::<serde_json::Value>().await else { continue };
        for v in j.get("vulns").and_then(|x| x.as_array()).cloned().unwrap_or_default().into_iter().take(25) {
            let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let sev = v
                .pointer("/database_specific/severity")
                .and_then(|x| x.as_str())
                .map(|s| s.to_ascii_lowercase())
                .or_else(|| v.pointer("/severity/0/score").and_then(|x| x.as_str()).map(|s| s.to_string()));
            out.push(KnownVuln {
                technology: t.name.clone(),
                version: ver.clone(),
                aliases: v.get("aliases").and_then(|a| a.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default(),
                summary: v.get("summary").and_then(|x| x.as_str()).or_else(|| v.get("details").and_then(|x| x.as_str())).unwrap_or("").chars().take(300).collect(),
                severity: sev,
                published: v.get("published").and_then(|x| x.as_str()).map(|s| s.to_string()),
                reference: format!("https://osv.dev/vulnerability/{id}"),
                id,
            });
        }
    }
    (out, checked)
}

// ---------------------------------------------------------------------------------------------
// TLS certificate via openssl
// ---------------------------------------------------------------------------------------------

async fn tls_info(host: &str) -> TlsInfo {
    let mut info = TlsInfo::default();
    if !host_is_public(host).await {
        info.note = Some("Not checked (host is not a public address).".into());
        return info;
    }
    let script = format!(
        "echo | openssl s_client -connect {host}:443 -servername {host} 2>/dev/null | tee /dev/stderr | openssl x509 -noout -subject -issuer -startdate -enddate -ext subjectAltName 2>/dev/null"
    );
    // host has been validated as a DNS name / IP literal (no shell metacharacters).
    let out = tokio::time::timeout(
        Duration::from_secs(12),
        tokio::process::Command::new("sh").arg("-c").arg(script).kill_on_drop(true).output(),
    )
    .await;
    let Ok(Ok(o)) = out else {
        info.note = Some("openssl s_client timed out or is unavailable".into());
        return info;
    };
    let cert = String::from_utf8_lossy(&o.stdout).to_string();
    let session = String::from_utf8_lossy(&o.stderr).to_string();
    for line in session.lines() {
        let l = line.trim();
        if let Some(v) = l.strip_prefix("Protocol  :").or_else(|| l.strip_prefix("Protocol :")) {
            info.protocol = Some(v.trim().to_string());
        } else if let Some(v) = l.strip_prefix("Cipher    :").or_else(|| l.strip_prefix("Cipher :")) {
            info.cipher = Some(v.trim().to_string());
        } else if let Some(v) = l.strip_prefix("Verify return code:") {
            info.verify_result = Some(v.trim().to_string());
        } else if l.starts_with("New, ") && info.protocol.is_none() {
            // "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384"
            let parts: Vec<&str> = l.split(", ").collect();
            if parts.len() >= 3 {
                info.protocol = Some(parts[1].to_string());
                info.cipher = parts[2].strip_prefix("Cipher is ").map(|s| s.to_string());
            }
        }
    }
    let mut in_san = false;
    for line in cert.lines() {
        let l = line.trim();
        if let Some(v) = l.strip_prefix("subject=") {
            info.subject = Some(v.trim().to_string());
        } else if let Some(v) = l.strip_prefix("issuer=") {
            info.issuer = Some(v.trim().to_string());
        } else if let Some(v) = l.strip_prefix("notBefore=") {
            info.not_before = Some(v.trim().to_string());
        } else if let Some(v) = l.strip_prefix("notAfter=") {
            info.not_after = Some(v.trim().to_string());
        } else if l.starts_with("X509v3 Subject Alternative Name") {
            in_san = true;
        } else if in_san {
            info.san = l.split(',').filter_map(|s| s.trim().strip_prefix("DNS:").map(|x| x.to_string())).take(50).collect();
            in_san = false;
        }
    }
    if let Some(na) = &info.not_after {
        if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(na.trim_end_matches(" GMT"), "%b %e %H:%M:%S %Y") {
            info.days_remaining = Some((dt.and_utc() - Utc::now()).num_days());
        }
    }
    info.available = info.subject.is_some() || info.issuer.is_some();
    if !info.available {
        info.note = Some("No certificate returned on port 443 (no HTTPS, or the handshake failed verification).".into());
    }
    info
}

// ---------------------------------------------------------------------------------------------
// Tranco popularity rank
// ---------------------------------------------------------------------------------------------

async fn tranco(client: &reqwest::Client, domain: &str) -> Popularity {
    let url = format!("https://tranco-list.eu/api/ranks/domain/{domain}");
    let note = "Tranco ranks the ~1M most popular domains by aggregating several traffic-ranking lists. It is a popularity rank, not a visitor count — real visit numbers for third-party sites are not public.".to_string();
    match client.get(&url).timeout(Duration::from_secs(8)).send().await {
        Ok(r) if r.status().is_success() => {
            let j: serde_json::Value = r.json().await.unwrap_or_default();
            let latest = j.get("ranks").and_then(|a| a.as_array()).and_then(|a| a.first()).cloned();
            Popularity {
                tranco_rank: latest.as_ref().and_then(|x| x.get("rank")).and_then(|x| x.as_u64()),
                list_date: latest.as_ref().and_then(|x| x.get("date")).and_then(|x| x.as_str()).map(|s| s.to_string()),
                note: if latest.is_some() { note } else { format!("Not in the Tranco top list (fewer visitors than the top ~1M sites). {note}") },
            }
        }
        Ok(r) => Popularity { tranco_rank: None, list_date: None, note: format!("Tranco returned HTTP {}. {note}", r.status()) },
        Err(e) => Popularity { tranco_rank: None, list_date: None, note: format!("Tranco lookup failed: {e}") },
    }
}

// ---------------------------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------------------------

fn cache() -> &'static Mutex<HashMap<String, (Instant, SiteInvestigation)>> {
    static C: OnceLock<Mutex<HashMap<String, (Instant, SiteInvestigation)>>> = OnceLock::new();
    C.get_or_init(Default::default)
}

pub async fn investigate(input: &str, db: &Database, geoip: &GeoIpEngine, cidr: &CidrThreatIndex) -> Result<SiteInvestigation> {
    let (url, host) = normalise_target(input)?;
    let key = url.to_string();
    if let Some((at, v)) = cache().lock().ok().and_then(|c| c.get(&key).cloned()) {
        if at.elapsed() < CACHE_TTL {
            return Ok(v);
        }
    }
    let t0 = Instant::now();
    let apex = registrable_domain(&host);
    let client = reqwest::Client::builder()
        .user_agent(UA)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    let rdap_client = reqwest::Client::builder().user_agent(UA).timeout(Duration::from_secs(15)).build()?;

    let is_ip = host.parse::<IpAddr>().is_ok();
    let dns_fut = async {
        if is_ip {
            let mut d = DnsRecords::default();
            if host.contains(':') { d.aaaa.push(host.clone()) } else { d.a.push(host.clone()) }
            d
        } else {
            resolve_dns(&host, &apex).await
        }
    };
    let reg_fut = async {
        if is_ip {
            Registration { queried_domain: host.clone(), note: Some("Input is an IP address; see the IP inspection page for its network registration.".into()), ..Default::default() }
        } else {
            rdap(&rdap_client, &apex).await
        }
    };
    let http_fut = fetch(&client, &url);
    let tls_fut = tls_info(&host);
    let tranco_fut = async {
        if is_ip { Popularity { tranco_rank: None, list_date: None, note: "Not applicable to IP addresses".into() } } else { tranco(&rdap_client, &apex).await }
    };
    let ((dns, reg), ((mut http, body), tls), pop) = tokio::join!(
        async { tokio::join!(dns_fut, reg_fut) },
        async { tokio::join!(http_fut, tls_fut) },
        tranco_fut
    );

    // Does plain HTTP redirect to HTTPS?
    if url.scheme() == "https" && !is_ip {
        if let Ok(plain) = reqwest::Url::parse(&format!("http://{host}/")) {
            if host_is_public(&host).await {
                if let Ok(r) = client.get(plain).timeout(Duration::from_secs(8)).send().await {
                    let loc = r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("");
                    http.http_to_https_redirect = Some(r.status().is_redirection() && loc.starts_with("https://"));
                }
            }
        }
    }

    // Hosting servers
    let ips: Vec<IpAddr> = dns.a.iter().chain(dns.aaaa.iter()).filter_map(|s| s.parse().ok()).collect();
    let ptrs = crate::rdns::lookup_many(&ips, Duration::from_millis(1500)).await;
    let mut hosting = Vec::new();
    let mut feed_hits: Vec<String> = Vec::new();
    for ip in &ips {
        let geo = geoip.lookup(*ip).await;
        let org = geo.organization.clone().or(geo.isp.clone());
        let mut matches: Vec<String> = db
            .find_exact_threat_indicators(&ip.to_string())
            .await
            .unwrap_or_default()
            .into_iter()
            .chain(cidr.match_ip(*ip).await)
            .map(|m| format!("{} — {} ({})", m.source_name, m.threat_category, m.indicator))
            .collect();
        matches.dedup();
        feed_hits.extend(matches.iter().map(|m| format!("{ip}: {m}")));
        hosting.push(HostingServer {
            ip: ip.to_string(),
            ip_version: geo.ip_version.clone(),
            scope: geo.scope.clone(),
            reverse_dns: ptrs.get(ip).cloned(),
            country_iso: geo.country_iso.clone(),
            country_name: geo.country_name.clone(),
            city: geo.city.clone(),
            asn_str: geo.asn_str.clone(),
            provider_kind: org.as_deref().and_then(provider_kind).map(|s| s.to_string()),
            organization: org,
            network_range: geo.network_range.clone(),
            feed_matches: matches,
            geo_dataset: geo.country_dataset_version.clone().or(geo.asn_dataset_version.clone()),
        });
    }
    // Domain / URL indicators (URLhaus etc.)
    for ind in [host.clone(), apex.clone(), url.to_string(), http.final_url.clone().unwrap_or_default()] {
        if ind.is_empty() {
            continue;
        }
        for m in db.find_exact_threat_indicators(&ind).await.unwrap_or_default() {
            feed_hits.push(format!("{ind}: {} — {}", m.source_name, m.threat_category));
        }
    }
    feed_hits.sort();
    feed_hits.dedup();

    let cdn_note = hosting.iter().find_map(|h| h.provider_kind.as_ref().filter(|k| k.contains("CDN") || k.contains("WAF")).cloned()).map(|k| {
        format!("The site is served through {k}. The IPs above belong to that provider's edge network; the real origin server's address and location are hidden behind it.")
    });

    let technologies = fingerprint(&http, &body);
    let (vulns, osv_checked) = osv_lookup(&rdap_client, &technologies).await;
    let mut findings = security_findings(&url, &http, &technologies, &tls, &reg);
    if !feed_hits.is_empty() {
        findings.insert(0, f("feed_listed", "high", "Listed by threat intelligence feeds", format!("{} feed listing(s) for this site's host names or IPs.", feed_hits.len()), "Investigate before visiting; a listing is a report, not proof.", feed_hits.join("; ")));
    }
    for v in &vulns {
        let sev = match v.severity.as_deref() {
            Some("critical") => "critical",
            Some("high") => "high",
            Some("moderate") | Some("medium") => "medium",
            _ => "medium",
        };
        findings.push(Finding {
            id: format!("osv_{}", v.id),
            severity: sev.into(),
            title: format!("{} {} has a known vulnerability ({})", v.technology, v.version, v.aliases.first().unwrap_or(&v.id)),
            detail: v.summary.clone(),
            recommendation: format!("Upgrade {} to a patched release.", v.technology),
            evidence: format!("version detected from page; advisory {}", v.reference),
            source: "OSV.dev".into(),
        });
    }

    let weight = |s: &str| match s {
        "critical" => 35,
        "high" => 20,
        "medium" => 8,
        "low" => 3,
        _ => 0,
    };
    let risk_score = findings.iter().map(|x| weight(&x.severity)).sum::<i32>().min(100);
    let risk_label = match risk_score {
        0..=9 => "low",
        10..=29 => "moderate",
        30..=59 => "elevated",
        _ => "high",
    }
    .to_string();

    // Traffic this host exchanged with the site.
    let local = local_traffic(db, &ips, &host, &apex).await;

    let mut notes = vec![
        "Passive assessment only: one normal page request, DNS lookups and public registry queries. No ports, paths or forms were probed.".to_string(),
        "Hosting location / ISP are estimates from the DB-IP Lite dataset for the resolved IPs.".to_string(),
        "Vulnerability results cover only issues visible from outside (headers, TLS, disclosed versions). A clean result is not proof the site is secure.".to_string(),
    ];
    if !osv_checked.is_empty() {
        notes.push(format!("OSV.dev was queried for: {}.", osv_checked.join(", ")));
    }

    let result = SiteInvestigation {
        input: input.trim().to_string(),
        url: url.to_string(),
        host: host.clone(),
        registrable_domain: apex,
        generated_at: Utc::now().to_rfc3339(),
        duration_ms: t0.elapsed().as_millis(),
        dns: sourced(dns, "System DNS resolver (dig)"),
        registration: sourced(reg, "RDAP via rdap.org (authoritative registry)"),
        hosting: sourced(hosting, "DNS + DB-IP Lite Country/ASN + reverse DNS + synced threat feeds"),
        cdn_note,
        http: sourced(http, "Direct HTTPS request from this host"),
        technologies: sourced(technologies, "Fingerprint of response headers, cookies and page HTML"),
        findings: sourced(findings, "CyberTrace passive checks + OSV.dev"),
        known_vulnerabilities: sourced(vulns, "OSV.dev open vulnerability database"),
        tls: sourced(tls, "openssl s_client handshake from this host"),
        feed_matches: sourced(feed_hits, "Synced threat feeds (abuse.ch, Spamhaus, ET, CINS, blocklist.de, FireHOL, URLhaus if configured)"),
        popularity: sourced(pop, "Tranco list (tranco-list.eu)"),
        local_traffic: sourced(local, "connection_records observed on this host"),
        risk_score,
        risk_label,
        notes,
    };
    if let Ok(mut c) = cache().lock() {
        c.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
        c.insert(key, (Instant::now(), result.clone()));
    }
    Ok(result)
}

async fn local_traffic(db: &Database, ips: &[IpAddr], host: &str, apex: &str) -> LocalTraffic {
    let since = (Utc::now() - chrono::Duration::days(30)).to_rfc3339();
    let mut rows = Vec::new();
    let mut seen_ids = HashSet::new();
    for ip in ips.iter().take(8) {
        for r in db.list_connections(Some(&ip.to_string()), None, None, Some(&since), None, 2000).await.unwrap_or_default() {
            if seen_ids.insert(r.id.clone()) {
                rows.push(r);
            }
        }
    }
    let mut dns_queries = 0u64;
    for r in db.list_connections(None, Some("DNS"), None, Some(&since), None, 5000).await.unwrap_or_default() {
        if let Some(q) = &r.dns_qname {
            let q = q.trim_end_matches('.').to_ascii_lowercase();
            if q == host || q.ends_with(&format!(".{apex}")) || q == apex {
                dns_queries += 1;
                if seen_ids.insert(r.id.clone()) {
                    rows.push(r);
                }
            }
        }
    }
    rows.sort_by(|a, b| b.observed_at.cmp(&a.observed_at));
    let mut lt = LocalTraffic {
        window: "last 30 days".into(),
        dns_queries,
        note: "Only traffic between THIS host and the site's current IPs (plus DNS lookups of its name) is counted. Other visitors' traffic is not observable.".into(),
        ..Default::default()
    };
    let mut progs: HashMap<String, u64> = HashMap::new();
    let mut days: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for r in &rows {
        lt.flows += 1;
        lt.bytes += r.byte_count.max(0) as u64;
        lt.packets += r.packet_count.max(0) as u64;
        if lt.first_seen.as_deref().map(|f| r.observed_at.as_str() < f).unwrap_or(true) {
            lt.first_seen = Some(r.observed_at.clone());
        }
        if lt.last_seen.as_deref().map(|l| r.observed_at.as_str() > l).unwrap_or(true) {
            lt.last_seen = Some(r.observed_at.clone());
        }
        if let Some(p) = &r.process_name {
            *progs.entry(p.clone()).or_default() += 1;
        }
        let d = days.entry(r.observed_at.chars().take(10).collect()).or_default();
        d.0 += 1;
        d.1 += r.byte_count.max(0) as u64;
    }
    let mut pv: Vec<(String, u64)> = progs.into_iter().collect();
    pv.sort_by(|a, b| b.1.cmp(&a.1));
    lt.programs = pv;
    lt.by_day = days.into_iter().map(|(d, (f, b))| (d, f, b)).collect();
    lt.recent = rows.into_iter().take(200).collect();
    lt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_inputs() {
        assert_eq!(normalise_target("example.com").unwrap().1, "example.com");
        assert_eq!(normalise_target("https://Sub.Example.com.np/x?y=1").unwrap().1, "sub.example.com.np");
        assert!(normalise_target("ftp://example.com").is_err());
        assert!(normalise_target("not a domain").is_err());
        assert!(normalise_target("exa$mple.com").is_err());
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable_domain("www.example.com"), "example.com");
        assert_eq!(registrable_domain("a.b.example.com.np"), "example.com.np");
        assert_eq!(registrable_domain("example.org"), "example.org");
    }

    #[test]
    fn fingerprints_headers_and_html() {
        let mut http = HttpInfo { fetched: true, final_url: Some("https://x.test/".into()), ..Default::default() };
        http.headers.insert("server".into(), "nginx/1.18.0".into());
        http.headers.insert("x-powered-by".into(), "PHP/7.4.3".into());
        http.cookies.push(parse_cookie("PHPSESSID=abc; path=/"));
        let body = r#"<meta name="generator" content="WordPress 6.2.1"><script src="/wp-includes/js/jquery/jquery.min.js?ver=3.6.4"></script><script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>"#;
        let t = fingerprint(&http, body);
        let get = |n: &str| t.iter().find(|x| x.name == n).cloned();
        assert_eq!(get("nginx").unwrap().version.as_deref(), Some("1.18.0"));
        assert_eq!(get("PHP").unwrap().version.as_deref(), Some("7.4.3"));
        assert_eq!(get("WordPress").unwrap().version.as_deref(), Some("6.2.1"));
        assert_eq!(get("jQuery").unwrap().version.as_deref(), Some("3.4.1"));
        let url = reqwest::Url::parse("https://x.test/").unwrap();
        let fs = security_findings(&url, &http, &t, &TlsInfo::default(), &Registration::default());
        assert!(fs.iter().any(|f| f.id == "no_hsts"));
        assert!(fs.iter().any(|f| f.id.starts_with("version_disclosure")));
        assert!(fs.iter().any(|f| f.id == "cookie_PHPSESSID"));
    }
}
