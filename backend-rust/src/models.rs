use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncSource {
    pub id: String,
    pub name: String,
    pub category: String,
    pub url: String,
    pub format: String,
    pub enabled: bool,
    pub interval_seconds: i64,
    pub etag: Option<String>,
    pub last_modified_header: Option<String>,
    pub dataset_version: Option<String>,
    pub checksum_sha256: Option<String>,
    pub current_status: String,
    pub last_success_at: Option<String>,
    pub last_attempt_at: Option<String>,
    pub next_scheduled_at: Option<String>,
    pub records_downloaded: i64,
    pub records_processed: i64,
    pub records_failed: i64,
    pub consecutive_failures: i64,
    pub last_error: Option<String>,
    pub attribution: String,
    pub license_notes: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncRun {
    pub id: String,
    pub source_id: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub status: String,
    pub records_downloaded: i64,
    pub records_processed: i64,
    pub records_duplicate: i64,
    pub records_failed: i64,
    pub checksum_sha256: Option<String>,
    pub dataset_version: Option<String>,
    pub http_status: Option<i32>,
    pub duration_ms: i64,
    pub error_details: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatIndicator {
    pub id: String,
    pub indicator: String,
    pub indicator_type: String, // "ip" | "cidr" | "url" | "sha256"
    pub ip_version: Option<String>,
    pub source_id: String,
    pub source_name: String,
    pub threat_category: String,
    pub malware_family: Option<String>,
    pub confidence: i32,
    pub severity: String,
    pub first_seen: String,
    pub last_seen: String,
    pub source_reported_at: Option<String>,
    pub sighting_count: i64,
    pub tags: Vec<String>,
    pub reference_url: Option<String>,
    pub raw_attribution: String,
    pub record_hash: String,
    pub is_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskFactor {
    pub code: String,
    pub weight: i32,
    pub description: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpRecord {
    pub ip: String,
    pub ip_version: String,
    pub scope: String,
    pub country_iso: Option<String>,
    pub country_name: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub asn: Option<i64>,
    pub asn_str: Option<String>,
    pub isp: Option<String>,
    pub organization: Option<String>,
    pub network_range: Option<String>,
    pub first_observed: String,
    pub last_observed: String,
    pub total_connections: i64,
    pub inbound_connections: i64,
    pub outbound_connections: i64,
    pub inbound_bytes: i64,
    pub outbound_bytes: i64,
    pub total_bytes: i64,
    pub protocol_distribution: BTreeMap<String, i64>,
    pub reputation_status: String,
    pub risk_score: i32,
    pub risk_factors: Vec<RiskFactor>,
    pub threat_match_count: i64,
    pub data_sources: Vec<String>,
    pub geo_dataset_version: Option<String>,
    pub last_updated: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpInvestigationDetail {
    pub record: IpRecord,
    pub matched_indicators: Vec<ThreatIndicator>,
    pub recent_connections: Vec<ConnectionRecord>,
    pub security_events: Vec<SecurityEvent>,
    pub policy_match: Option<IpPolicy>,
    pub historical_timeline: Vec<TimelineBucket>,
    pub verification_notes: Vec<String>,
    /// Hostname of the machine running the monitor (the "local" side of every flow).
    #[serde(default)]
    pub local_hostname: String,
    /// PTR record for the IP, when one exists.
    #[serde(default)]
    pub reverse_dns: Option<String>,
    /// Programs on this host that exchanged traffic with the IP, aggregated from connections.
    #[serde(default)]
    pub local_processes: Vec<LocalProcessSummary>,
    /// Every backend function that ran for this investigation, in order, with its result.
    #[serde(default)]
    pub analysis_trace: Vec<AnalysisStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalProcessSummary {
    pub pid: Option<i64>,
    pub name: Option<String>,
    pub exe: Option<String>,
    pub cmdline: Option<String>,
    pub user: Option<String>,
    pub connections: i64,
    pub bytes: i64,
    pub local_ports: Vec<u16>,
    pub remote_ports: Vec<u16>,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisStep {
    pub step: u32,
    /// Rust source module, e.g. `geoip.rs`.
    pub module: String,
    /// Function that ran, e.g. `GeoIpEngine::lookup`.
    pub function: String,
    /// What the function does.
    pub description: String,
    /// What it found for this IP.
    pub result: String,
    /// "ok" | "match" | "no_data" | "error"
    pub status: String,
    pub duration_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineBucket {
    pub bucket: String,
    pub connections: i64,
    pub inbound_bytes: i64,
    pub outbound_bytes: i64,
    pub events: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpPolicy {
    pub id: String,
    pub target: String,
    pub list_type: String, // "allowlist" | "blocklist"
    pub reason: String,
    pub created_by: String,
    pub expires_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRecord {
    pub id: String,
    pub observed_at: String,
    pub interface_name: String,
    pub capture_mode: String,
    pub src_ip: String,
    pub src_port: u16,
    pub src_country_iso: Option<String>,
    pub src_asn: Option<String>,
    pub dst_ip: String,
    pub dst_port: u16,
    pub dst_country_iso: Option<String>,
    pub dst_asn: Option<String>,
    pub ip_version: String,
    pub protocol: String,
    pub direction: String,
    pub tcp_flags: Option<String>,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub dns_qname: Option<String>,
    pub dns_qtype: Option<String>,
    pub dns_rcode: Option<String>,
    pub packet_count: i64,
    pub byte_count: i64,
    pub connection_state: Option<String>,
    pub risk_score: i32,
    pub is_suspicious: bool,
    /// Local program that owns the socket (`/proc/<pid>/fd` inode match); `None` when unreadable.
    #[serde(default)]
    pub process_pid: Option<i64>,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub process_exe: Option<String>,
    #[serde(default)]
    pub process_cmdline: Option<String>,
    /// Local account owning the socket, from the kernel's socket uid.
    #[serde(default)]
    pub process_user: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketSample {
    pub id: String,
    pub captured_at: String,
    pub interface_name: String,
    pub capture_mode: String,
    pub ip_version: String,
    pub protocol: String,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub frame_len: u32,
    pub ttl_hop_limit: Option<u8>,
    pub tcp_flags: Option<String>,
    pub tcp_seq: Option<u64>,
    pub tcp_window: Option<u16>,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub dns_query: Option<String>,
    pub dns_qtype: Option<String>,
    pub dns_is_response: Option<bool>,
    pub dns_rcode: Option<String>,
    pub headers: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchedSourceInfo {
    pub source_id: String,
    pub source_name: String,
    pub indicator: String,
    pub indicator_type: String,
    pub category: String,
    pub malware_family: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub attribution: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
    pub event_type: String,
    pub severity: String,
    pub confidence_level: String,
    pub confidence_score: i32,
    pub primary_ip: String,
    pub peer_ip: Option<String>,
    pub country_iso: Option<String>,
    pub asn_str: Option<String>,
    pub protocol: Option<String>,
    pub dst_port: Option<u16>,
    pub direction: Option<String>,
    pub title: String,
    pub detection_reason: String,
    pub matched_sources: Vec<MatchedSourceInfo>,
    pub match_timestamps: Vec<String>,
    pub related_event_ids: Vec<String>,
    pub recommended_steps: Vec<String>,
    pub status: String,
    pub assigned_to: Option<String>,
    pub resolution_notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CountryAnalyticsRow {
    pub country_iso: String,
    pub country_name: String,
    pub unique_ips: i64,
    pub total_connections: i64,
    pub inbound_connections: i64,
    pub outbound_connections: i64,
    pub inbound_bytes: i64,
    pub outbound_bytes: i64,
    pub total_bytes: i64,
    pub suspicious_ips: i64,
    pub security_events: i64,
    pub avg_risk_score: f64,
    pub top_asns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsnAnalyticsRow {
    pub asn: i64,
    pub asn_str: String,
    pub organization: String,
    pub country_iso: Option<String>,
    pub network_ranges: Vec<String>,
    pub unique_ips: i64,
    pub total_connections: i64,
    pub total_bytes: i64,
    pub suspicious_ips: i64,
    pub max_risk_score: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsSnapshot {
    pub id: String,
    pub computed_at: String,
    pub window_label: String,
    pub summary: serde_json::Value,
    pub anomalies: serde_json::Value,
    pub risk_trend: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedReport {
    pub id: String,
    pub title: String,
    pub report_type: String,
    pub time_range: String,
    pub format: String,
    pub file_path: String,
    pub checksum_sha256: String,
    pub summary: String,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserAccount {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: String, // "admin" | "analyst" | "viewer"
    pub is_active: bool,
    pub last_login_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: String,
    pub created_at: String,
    pub actor: String,
    pub actor_role: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub ip_address: Option<String>,
    pub details: serde_json::Value,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRecord {
    pub id: String,
    pub created_at: String,
    pub file_path: String,
    pub size_bytes: i64,
    pub checksum_sha256: String,
    pub created_by: String,
    pub verified_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event_kind", content = "payload")]
pub enum LiveStreamEvent {
    Connection(ConnectionRecord),
    SecurityAlert(SecurityEvent),
    SyncStatus {
        source_id: String,
        source_name: String,
        status: String,
        records_processed: i64,
        timestamp: String,
    },
    MonitorTelemetry(MonitorHealthSnapshot),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorHealthSnapshot {
    pub capture_mode: String,
    pub active_interfaces: Vec<String>,
    pub packets_captured: u64,
    pub flows_processed: u64,
    pub queue_depth: usize,
    pub queue_capacity: usize,
    pub backpressure_drops: u64,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    /// Measured over the last 1-second sampling interval from kernel interface counters.
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub rx_packets_per_sec: f64,
    pub tx_packets_per_sec: f64,
    /// Flows with traffic in the last sampling interval (socket diag) or flush window (raw).
    pub active_flows: u64,
    pub sample_interval_ms: u64,
    pub interfaces: Vec<InterfaceThroughput>,
    pub timestamp: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterfaceThroughput {
    pub name: String,
    pub operstate: String,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_packets_total: u64,
    pub tx_packets_total: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_drops: u64,
    pub tx_drops: u64,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub rx_packets_per_sec: f64,
    pub tx_packets_per_sec: f64,
}

/// One per-second point of the live throughput time series.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ThroughputPoint {
    pub timestamp: String,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub rx_packets_per_sec: f64,
    pub tx_packets_per_sec: f64,
    pub active_flows: u64,
}
