export type TimeRangePreset = '15m' | '1h' | '24h' | '7d' | '30d' | 'custom';

export interface TimeFilterState {
  range: TimeRangePreset;
  since?: string;
  until?: string;
}

export type NavPageId =
  | 'overview'
  | 'live-monitor'
  | 'global-map'
  | 'ip-intel'
  | 'country-intel'
  | 'asn-intel'
  | 'packet-analyzer'
  | 'threat-feeds'
  | 'security-events'
  | 'network-forensics'
  | 'historical-analytics'
  | 'sync-center'
  | 'reports'
  | 'audit-logs'
  | 'system-settings';

export interface SyncSource {
  id: string;
  name: string;
  category: string;
  url: string;
  format: string;
  enabled: boolean;
  interval_seconds: number;
  etag: string | null;
  last_modified_header: string | null;
  dataset_version: string | null;
  checksum_sha256: string | null;
  current_status: string;
  last_success_at: string | null;
  last_attempt_at: string | null;
  next_scheduled_at: string | null;
  records_downloaded: number;
  records_processed: number;
  records_failed: number;
  consecutive_failures: number;
  last_error: string | null;
  attribution: string;
  license_notes: string;
  created_at: string;
  updated_at: string;
}

export interface SyncRun {
  id: string;
  source_id: string;
  started_at: string;
  finished_at: string | null;
  status: string;
  records_downloaded: number;
  records_processed: number;
  records_duplicate: number;
  records_failed: number;
  checksum_sha256: string | null;
  dataset_version: string | null;
  http_status: number | null;
  duration_ms: number;
  error_details: string | null;
}

export interface ThreatIndicator {
  id: string;
  indicator: string;
  indicator_type: string;
  ip_version: string | null;
  source_id: string;
  source_name: string;
  threat_category: string;
  malware_family: string | null;
  confidence: number;
  severity: string;
  first_seen: string;
  last_seen: string;
  source_reported_at: string | null;
  sighting_count: number;
  tags: string[];
  reference_url: string | null;
  raw_attribution: string;
  record_hash: string;
  is_active: boolean;
}

export interface RiskFactor {
  code: string;
  weight: number;
  description: string;
  source: string;
}

export interface IpRecord {
  ip: string;
  ip_version: string;
  scope: string;
  country_iso: string | null;
  country_name: string | null;
  region: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  asn: number | null;
  asn_str: string | null;
  isp: string | null;
  organization: string | null;
  network_range: string | null;
  first_observed: string;
  last_observed: string;
  total_connections: number;
  inbound_connections: number;
  outbound_connections: number;
  inbound_bytes: number;
  outbound_bytes: number;
  total_bytes: number;
  protocol_distribution: Record<string, number>;
  reputation_status: string;
  risk_score: number;
  risk_factors: RiskFactor[];
  threat_match_count: number;
  data_sources: string[];
  geo_dataset_version: string | null;
  last_updated: string;
}

export interface TimelineBucket {
  bucket: string;
  connections: number;
  inbound_bytes: number;
  outbound_bytes: number;
  events: number;
}

export interface IpPolicy {
  id: string;
  target: string;
  list_type: 'allowlist' | 'blocklist';
  reason: string;
  created_by: string;
  expires_at: string | null;
  created_at: string;
}

export interface ConnectionRecord {
  id: string;
  observed_at: string;
  interface_name: string;
  capture_mode: string;
  src_ip: string;
  src_port: number;
  src_country_iso: string | null;
  src_asn: string | null;
  dst_ip: string;
  dst_port: number;
  dst_country_iso: string | null;
  dst_asn: string | null;
  ip_version: string;
  protocol: string;
  direction: string;
  tcp_flags: string | null;
  icmp_type: number | null;
  icmp_code: number | null;
  dns_qname: string | null;
  dns_qtype: string | null;
  dns_rcode: string | null;
  packet_count: number;
  byte_count: number;
  connection_state: string | null;
  risk_score: number;
  is_suspicious: boolean;
  /** Program on this host that owns the socket (null when not readable without root). */
  process_pid?: number | null;
  process_name?: string | null;
  process_exe?: string | null;
  process_cmdline?: string | null;
  process_user?: string | null;
}

export interface PacketSample {
  id: string;
  captured_at: string;
  interface_name: string;
  capture_mode: string;
  ip_version: string;
  protocol: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  frame_len: number;
  ttl_hop_limit: number | null;
  tcp_flags: string | null;
  tcp_seq: number | null;
  tcp_window: number | null;
  icmp_type: number | null;
  icmp_code: number | null;
  dns_query: string | null;
  dns_qtype: string | null;
  dns_is_response: boolean | null;
  dns_rcode: string | null;
  headers: Record<string, unknown>;
}

export interface MatchedSourceInfo {
  source_id: string;
  source_name: string;
  indicator: string;
  indicator_type: string;
  category: string;
  malware_family: string | null;
  first_seen: string;
  last_seen: string;
  attribution: string;
}

export interface SecurityEvent {
  id: string;
  created_at: string;
  updated_at: string;
  event_type: string;
  severity: string;
  confidence_level: string;
  confidence_score: number;
  primary_ip: string;
  peer_ip: string | null;
  country_iso: string | null;
  asn_str: string | null;
  protocol: string | null;
  dst_port: number | null;
  direction: string | null;
  title: string;
  detection_reason: string;
  matched_sources: MatchedSourceInfo[];
  match_timestamps: string[];
  related_event_ids: string[];
  recommended_steps: string[];
  status: string;
  assigned_to: string | null;
  resolution_notes: string | null;
}

export interface IpInvestigationDetail {
  record: IpRecord;
  matched_indicators: ThreatIndicator[];
  recent_connections: ConnectionRecord[];
  security_events: SecurityEvent[];
  policy_match: IpPolicy | null;
  historical_timeline: TimelineBucket[];
  verification_notes: string[];
  local_hostname?: string;
  reverse_dns?: string | null;
  local_processes?: LocalProcessSummary[];
  analysis_trace?: AnalysisStep[];
}

export interface LocalProcessSummary {
  pid: number | null;
  name: string | null;
  exe: string | null;
  cmdline: string | null;
  user: string | null;
  connections: number;
  bytes: number;
  local_ports: number[];
  remote_ports: number[];
  first_seen: string;
  last_seen: string;
}

export interface AnalysisStep {
  step: number;
  module: string;
  function: string;
  description: string;
  result: string;
  status: 'ok' | 'match' | 'no_data' | 'error' | string;
  duration_us: number;
}

export interface CountryAnalyticsRow {
  country_iso: string;
  country_name: string;
  unique_ips: number;
  total_connections: number;
  inbound_connections: number;
  outbound_connections: number;
  inbound_bytes: number;
  outbound_bytes: number;
  total_bytes: number;
  suspicious_ips: number;
  security_events: number;
  avg_risk_score: number;
  top_asns: string[];
}

export interface AsnAnalyticsRow {
  asn: number;
  asn_str: string;
  organization: string;
  country_iso: string | null;
  network_ranges: string[];
  unique_ips: number;
  total_connections: number;
  total_bytes: number;
  suspicious_ips: number;
  max_risk_score: number;
}

export interface MonitorHealthSnapshot {
  capture_mode: string;
  active_interfaces: string[];
  packets_captured: number;
  flows_processed: number;
  queue_depth: number;
  queue_capacity: number;
  backpressure_drops: number;
  rx_bytes_total: number;
  tx_bytes_total: number;
  rx_bytes_per_sec?: number;
  tx_bytes_per_sec?: number;
  rx_packets_per_sec?: number;
  tx_packets_per_sec?: number;
  active_flows?: number;
  sample_interval_ms?: number;
  interfaces?: InterfaceThroughput[];
  timestamp: string;
}

export interface InterfaceThroughput {
  name: string;
  operstate: string;
  rx_bytes_total: number;
  tx_bytes_total: number;
  rx_errors: number;
  tx_errors: number;
  rx_drops: number;
  tx_drops: number;
  rx_bytes_per_sec: number;
  tx_bytes_per_sec: number;
  rx_packets_per_sec: number;
  tx_packets_per_sec: number;
}

export interface ThroughputPoint {
  timestamp: string;
  rx_bytes_per_sec: number;
  tx_bytes_per_sec: number;
  rx_packets_per_sec: number;
  tx_packets_per_sec: number;
  active_flows: number;
}

export interface OverviewPayload {
  range: string;
  kpis: {
    observed_ips: number;
    high_risk_ips: number;
    connections_in_window: number;
    inbound_bytes: number;
    outbound_bytes: number;
    open_security_events: number;
    total_security_events: number;
    active_threat_indicators: number;
    healthy_sync_sources: number;
    total_sync_sources: number;
  };
  geoip: {
    country_loaded: boolean;
    country_version: string | null;
    country_sha256: string | null;
    asn_loaded: boolean;
    asn_version: string | null;
    asn_sha256: string | null;
  };
  monitor: MonitorHealthSnapshot;
  recent_events: SecurityEvent[];
  recent_connections: ConnectionRecord[];
  top_risk_ips: IpRecord[];
}

export interface AnalyticsChartsPayload {
  range: string;
  country_traffic: Array<{
    country_iso: string;
    country_name: string;
    connections: number;
    inbound_bytes: number;
    outbound_bytes: number;
    total_bytes: number;
  }>;
  ip_activity_timeline: Array<{
    bucket: string;
    connections: number;
    suspicious_connections: number;
  }>;
  protocol_distribution: Array<{ name: string; value: number }>;
  top_source_ips: Array<{ ip: string; connections: number }>;
  top_destination_ips: Array<{ ip: string; connections: number }>;
  threat_categories: Array<{ category: string; count: number }>;
  daily_security_events: Array<{
    date: string;
    high_critical: number;
    medium: number;
    low: number;
  }>;
  incoming_vs_outgoing: Array<{
    bucket: string;
    inbound_bytes: number;
    outbound_bytes: number;
  }>;
  asn_distribution: Array<{
    asn_str: string;
    organization: string;
    unique_ips: number;
    connections: number;
    total_bytes: number;
  }>;
  historical_risk_trends: Array<{
    bucket: string;
    avg_risk_score: number;
    suspicious_flows: number;
  }>;
  python_statistical_snapshot: {
    id: string;
    computed_at: string;
    window_label: string;
    summary: Record<string, unknown>;
    anomalies: Array<Record<string, unknown>>;
  } | null;
}

export interface GeneratedReport {
  id: string;
  title: string;
  report_type: string;
  time_range: string;
  format: string;
  file_path: string;
  checksum_sha256: string;
  summary: string;
  created_by: string;
  created_at: string;
}

export interface UserAccount {
  id: string;
  username: string;
  display_name: string;
  role: 'admin' | 'analyst' | 'viewer';
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface AuditLogEntry {
  id: string;
  created_at: string;
  actor: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  ip_address: string | null;
  details: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

export interface BackupRecord {
  id: string;
  created_at: string;
  file_path: string;
  size_bytes: number;
  checksum_sha256: string;
  created_by: string;
  verified_status: string;
}

export type LiveStreamMessage =
  | { event_kind: 'Connection'; payload: ConnectionRecord }
  | { event_kind: 'SecurityAlert'; payload: SecurityEvent }
  | {
      event_kind: 'SyncStatus';
      payload: {
        source_id: string;
        source_name: string;
        status: string;
        records_processed: number;
        timestamp: string;
      };
    }
  | { event_kind: 'MonitorTelemetry'; payload: MonitorHealthSnapshot };

export interface ProgramRef {
  name: string | null;
  pid: number | null;
  user: string | null;
  exe: string | null;
}

export interface RemoteHostActivity {
  ip: string;
  reverse_dns: string | null;
  asn_str: string | null;
  organization: string | null;
  network_range: string | null;
  reputation_status: string | null;
  risk_score: number;
  threat_match_count: number;
  flows: number;
  inbound_flows: number;
  outbound_flows: number;
  bytes: number;
  remote_ports: number[];
  services: string[];
  local_endpoints: string[];
  programs: ProgramRef[];
  protocols: string[];
  first_seen: string;
  last_seen: string;
  security_events: number;
}

export interface LocalTarget {
  local_ip: string;
  local_port: number;
  service: string | null;
  program: ProgramRef | null;
  remote_ips: string[];
  flows: number;
  bytes: number;
  first_seen: string;
  last_seen: string;
}

export interface CountryActivity {
  country_iso: string;
  country_name: string;
  range: string;
  generated_at: string;
  local_hostname: string;
  attribution_note: string;
  summary: {
    remote_ips: number;
    flows: number;
    inbound_flows: number;
    outbound_flows: number;
    bytes_in: number;
    bytes_out: number;
    suspicious_ips: number;
    security_events: number;
    asns: number;
    programs: number;
    first_seen: string | null;
    last_seen: string | null;
  };
  remote_hosts: RemoteHostActivity[];
  inbound_targets: LocalTarget[];
  asns: Array<{ asn_str: string; organization: string | null; remote_ips: number; flows: number; bytes: number }>;
  programs: Array<{ program: ProgramRef; remote_ips: number; flows: number; bytes: number }>;
  security_events: SecurityEvent[];
  flows: ConnectionRecord[];
}

export interface GlobalSourceStatus {
  name: string;
  url: string;
  state: string;
  detail: string | null;
  last_ok_at: string | null;
  records_total: number;
}

export interface BgpEvent {
  seq: number;
  timestamp: string;
  collector: string;
  peer_ip: string;
  peer_asn: number | null;
  peer_country: string | null;
  kind: 'announce' | 'withdraw' | string;
  prefixes: string[];
  prefix_count: number;
  as_path: number[];
  origin_asn: number | null;
  origin_org: string | null;
  origin_country: string | null;
  next_hop: string | null;
}

export interface BgpSecond {
  ts: number;
  messages: number;
  announced_prefixes: number;
  withdrawn_prefixes: number;
}

export interface AttackReport {
  seq: number;
  reported_at: string;
  ip: string;
  country_iso: string | null;
  country_name: string | null;
  asn_str: string | null;
  organization: string | null;
  network: string | null;
  also_listed_by: string[];
  source: string;
  city?: string | null;
  latitude?: number | null;
  longitude?: number | null;
  categories?: string[];
  /** blocklist.de service lists (48 h) holding this IP: "ssh", "mail", "apache"… */
  services?: string[];
  /** Every attack type the evidence supports, main type first. */
  attack_types?: string[];
  /** Main attack type (attack_types[0]). */
  kind?: string;
}

export interface RadarLocation { iso: string; name: string | null; rank: number | null; pct: number }
export interface RadarShare { name: string; pct: number }
export interface DdosIp {
  ip: string;
  country_iso: string | null;
  organization: string | null;
  asn_str: string | null;
  packets: number;
  first_captured: string;
  last_captured: string;
  target_ports: number[];
  protocols: string[];
  scan_types: string[];
  intents: string[];
}
export interface DdosSnapshot {
  now: string;
  radar: {
    state: 'awaiting_credentials' | 'ok' | 'partial' | 'error' | 'auth_failed' | 'rate_limited' | string;
    detail: string | null;
    fetched_at: string | null;
    date_range: string;
    l3_origin: RadarLocation[];
    l3_target: RadarLocation[];
    l7_origin: RadarLocation[];
    l7_target: RadarLocation[];
    l3_protocol: RadarShare[];
    l3_vector: RadarShare[];
  };
  ips: DdosIp[];
  by_country: CountCell[];
  ddos_packets: number;
  attackers_checked: number;
  packet_queue: number;
  seconds_per_attacker: number;
  note: string;
}

export type AttackTypeKey = 'ddos' | 'malware' | 'bruteforce' | 'web' | 'mail' | 'bot' | 'scan';

export interface AttackTypeStat {
  key: AttackTypeKey | string;
  label: string;
  ips: number;
  countries: number;
  live_1h: number;
}
export interface AttackTypesSnapshot {
  now: string;
  lists_updated_at: string | null;
  types: AttackTypeStat[];
  by_country: Array<{ iso: string; attack_type: string; ips: number }>;
  services: Array<{ service: string; label: string; attack_type: string; ips: number; url: string }>;
  source: { name: string; url: string; state: string; detail: string | null; last_ok_at: string | null; records_total: number };
  note: string;
}

export interface CountCell {
  key: string;
  label: string | null;
  count: number;
}

export interface GlobalLiveSnapshot {
  now: string;
  streaming: boolean;
  sources: GlobalSourceStatus[];
  bgp_seconds: BgpSecond[];
  bgp_last_minute: BgpSecond;
  bgp_events: BgpEvent[];
  bgp_top_origin_countries: CountCell[];
  bgp_top_origin_asns: CountCell[];
  bgp_collectors: CountCell[];
  attacks: AttackReport[];
  attacks_last_hour: number;
  attack_top_countries: CountCell[];
  attack_top_asns: CountCell[];
  isc: {
    date: string | null;
    top_sources: Array<{ ip: string; reports: number; targets: number; first_seen: string | null; last_seen: string | null; country_iso: string | null; asn_str: string | null; organization: string | null }>;
    top_ports: Array<{ rank: number; port: number; records: number; targets: number; sources: number }>;
  };
  latest_bgp_seq: number;
  latest_attack_seq: number;
  note: string;
}

export interface PathHop { asn: number; position: number; role: 'origin' | 'transit' | 'peer' | string }
export interface PathTrace {
  seq: number;
  timestamp: string;
  kind: 'announce' | 'withdraw' | string;
  prefix: string;
  prefix_count: number;
  origin_asn: number | null;
  origin_org: string | null;
  origin_country: string | null;
  hops: PathHop[];
  as_path_len: number;
  seen_by_asn: number | null;
  seen_by_country: string | null;
  collector: string;
  next_hop: string | null;
}
export interface TraceSnapshot {
  now: string;
  focus_iso: string | null;
  streaming: boolean;
  capturing: boolean;
  traces: PathTrace[];
  total_captured: number;
  top_transit_asns: CountCell[];
  origin_networks: CountCell[];
  destination_peers: CountCell[];
  note: string;
}

// ---- Attacker intelligence (public threat feeds) ----
export interface AttackerRow {
  ip: string;
  ip_version: string;
  risk_score: number;
  severity: string;
  categories: string[];
  sources: string[];
  malware_families: string[];
  confidence: number;
  first_seen: string;
  last_seen: string;
  sightings: number;
  reference_urls: string[];
  country_iso: string | null;
  country_name: string | null;
  city: string | null;
  asn: number | null;
  asn_str: string | null;
  organization: string | null;
  network_range: string | null;
  latitude: number | null;
  longitude: number | null;
  seen_by_sensor: boolean;
}
export interface AttackerListResponse {
  index_built_at: string;
  total_attackers: number;
  matched: number;
  seen_by_sensor: number;
  multi_source: number;
  offset: number;
  limit: number;
  items: AttackerRow[];
  facets: { countries: CountCell[]; categories: CountCell[]; sources: CountCell[]; asns: CountCell[] };
  note: string;
}
export interface AttackerDetail {
  attacker: AttackerRow | null;
  indicators: ThreatIndicator[];
}

// ---- Live BGP route trace (RIPEstat) ----
export interface RouteTrace {
  ip: string;
  fetched_at: string;
  prefix: string | null;
  origin_asns: number[];
  asn_names: Record<string, string>;
  routing_first_seen: string | null;
  routing_last_seen: string | null;
  ris_peers_seeing: number | null;
  total_ris_peers: number | null;
  route_objects: string[];
  more_specifics: number;
  collectors: Array<{ rrc: string; location: string; paths: Array<{ peer_ip: string; as_path: number[]; last_updated: string | null }> }>;
  unique_paths: Array<{ as_path: number[]; seen_count: number; locations: string[] }>;
  upstreams: CountCell[];
  transit: CountCell[];
  total_paths: number;
  avg_path_len: number;
  errors: string[];
  cached: boolean;
  source: string;
}

// ---- Controlled Nmap scanning ----
export interface NmapProfile { id: string; label: string; description: string; args: string[] }
export interface NmapStatus {
  enabled: boolean;
  available: boolean;
  version: string | null;
  privileged: boolean;
  profiles: NmapProfile[];
  max_concurrent: number;
  target_cooldown_secs: number;
  policy: string;
}
export interface NmapScript { id: string; output: string }
export interface NmapPort {
  protocol: string;
  port: number;
  state: string;
  reason: string;
  reason_ttl: string | null;
  service: string | null;
  product: string | null;
  version: string | null;
  extrainfo: string | null;
  ostype: string | null;
  tunnel: string | null;
  method: string | null;
  confidence: string | null;
  cpes: string[];
  scripts: NmapScript[];
}
export interface NmapResult {
  nmap_version: string | null;
  command_line: string | null;
  started: string | null;
  finished: string | null;
  elapsed_secs: string | null;
  summary: string | null;
  host_state: string | null;
  host_reason: string | null;
  addresses: Array<[string, string]>;
  hostnames: Array<[string, string]>;
  srtt_ms: number | null;
  distance: string | null;
  uptime_secs: string | null;
  last_boot: string | null;
  os_matches: Array<[string, string]>;
  ports: NmapPort[];
  extraports: Array<[string, string]>;
  host_scripts: NmapScript[];
}
export interface ScanJob {
  id: string;
  target: string;
  profile: string;
  status: 'queued' | 'running' | 'completed' | 'failed' | string;
  requested_by: string;
  requested_at: string;
  started_at: string | null;
  finished_at: string | null;
  elapsed_ms: number | null;
  command: string;
  result: NmapResult | null;
  error: string | null;
}

// ---- Global drill-down: country → IP → packets, and network (AS) profiles ----
export interface CountryIp {
  ip: string;
  organization: string | null;
  asn_str: string | null;
  city: string | null;
  network: string | null;
  risk_score: number | null;
  categories: string[];
  feeds: string[];
  live_reports: number;
  last_live_report: string | null;
  dshield_reports: number | null;
  dshield_targets: number | null;
  last_seen: string | null;
  evidence: string[];
  seen_by_sensor: boolean;
  services?: string[];
  attack_types?: string[];
  packets_captured?: number;
}
export interface CountryLiveView {
  iso: string;
  now: string;
  ips_total: number;
  feed_attackers_total: number;
  ips: CountryIp[];
  live_attacks: AttackReport[];
  bgp_events: BgpEvent[];
  bgp_origin_networks: CountCell[];
  networks: CountCell[];
  categories: CountCell[];
  attack_type_counts?: CountCell[];
  dshield_sources: IscSource[];
  note: string;
}
export interface DshieldSummary {
  reports: number | null;
  targets: number | null;
  first_seen: string | null;
  last_seen: string | null;
  updated: string | null;
  asn: number | null;
  as_name: string | null;
  as_country: string | null;
  as_size: number | null;
  network: string | null;
  abuse_contact: string | null;
  comment: string | null;
  max_risk: number | null;
}
export interface PacketRecord {
  timestamp: string;
  source_port: number | null;
  target_port: number | null;
  protocol: string;
  flags: string | null;
  flags_meaning: string | null;
  service: string | null;
  classification: { scan_type: string; intent: string; severity: string } | null;
}
export interface DeviceProfile {
  found: boolean;
  os: string | null;
  os_basis: 'scan_cpe' | 'inferred_from_software' | null;
  software: string[];
  cpes: string[];
  open_ports: number[];
  hostnames: string[];
  tags: string[];
  vulns: string[];
  device_type: string | null;
  error: string | null;
  source: string;
}
export interface IpJourney {
  ip: string;
  fetched_at: string;
  dshield: DshieldSummary | null;
  device: DeviceProfile | null;
  feed_history: Array<{ feed: string; raw_key: string; port: number | null; service: string | null; first_seen: string | null; last_seen: string | null }>;
  packets: PacketRecord[];
  packets_total: number;
  targeted_ports: Array<{ port: number; protocol: string; service: string | null; packets: number; first: string; last: string }>;
  protocols: Record<string, number>;
  days_active: number;
  errors: string[];
  cached: boolean;
  source: string;
  note: string;
}
export interface GeoAsnLookup {
  ip_version: string;
  scope: string;
  is_global_routable: boolean;
  country_iso: string | null;
  country_name: string | null;
  region: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  asn: number | null;
  asn_str: string | null;
  isp: string | null;
  organization: string | null;
  network_range: string | null;
}
export interface IpLiveView {
  ip: string;
  geo: GeoAsnLookup;
  attacker: AttackerRow | null;
  indicators: ThreatIndicator[];
  live_reports: AttackReport[];
  journey: IpJourney;
}
export interface AnnouncedPrefix {
  prefix: string;
  ip_version: string;
  addresses: string;
  announced_since: string | null;
  announced_until: string | null;
  country_iso: string | null;
  city: string | null;
  attacker_ips: string[];
}
export interface AsnNeighbour { asn: number; name: string | null; relation: string; power: number; v4_peers: number; v6_peers: number }
export interface AsnAttacker extends AttackerRow {
  /** Why this IP is listed under the network. */
  matched_by: 'asn_record+route' | 'asn_record' | 'route';
  /** The announced route of this AS that contains the IP. */
  route: string | null;
}
export interface BlocklistedRange {
  cidr: string;
  addresses: string;
  route: string;
  relation: 'inside_route' | 'covers_route';
  sources: string[];
  categories: string[];
  malware_families: string[];
  severity: string;
  first_seen: string;
  last_seen: string;
  reference_urls: string[];
}
export interface AsnProfile {
  asn: number;
  holder: string | null;
  announced: boolean | null;
  registry_block: string | null;
  fetched_at: string;
  prefixes: AnnouncedPrefix[];
  v4_prefixes: number;
  v6_prefixes: number;
  ipv4_addresses: number;
  neighbours: AsnNeighbour[];
  upstream_count: number;
  downstream_count: number;
  attacker_ips_total: number;
  attackers_by_asn_record: number;
  attackers_by_route: number;
  attackers: AsnAttacker[];
  blocklisted_ranges: BlocklistedRange[];
  countries: CountCell[];
  errors: string[];
  cached: boolean;
  source: string;
}
export interface AsnLiveView {
  profile: AsnProfile;
  live_routes: Array<{ trace: PathTrace; role: string }>;
  bgp_events: BgpEvent[];
  carried_origins: CountCell[];
  next_hops_toward_origin: CountCell[];
}
export interface IscSource { ip: string; reports: number; targets: number; first_seen: string | null; last_seen: string | null; country_iso: string | null; asn_str: string | null; organization: string | null }

// ---- Worldwide suspicious packets (DShield sensors) & per-country roll-up ----
export interface GlobalPacket {
  seq: number;
  collected_at: string;
  captured_at: string;
  ip: string;
  country_iso: string | null;
  organization: string | null;
  asn_str: string | null;
  protocol: string;
  source_port: number | null;
  target_port: number | null;
  service: string | null;
  flags: string | null;
  scan_type: string;
  intent: string;
  severity: string;
}
export interface PacketCaptureSnapshot {
  now: string;
  collecting: boolean;
  packets: GlobalPacket[];
  total_packets: number;
  attackers_processed: number;
  attackers_with_packets: number;
  queue: number;
  seconds_per_attacker: number;
  last_error: string | null;
  by_intent: CountCell[];
  by_service: CountCell[];
  by_scan_type: CountCell[];
  by_country: CountCell[];
  by_severity: CountCell[];
  by_hour: CountCell[];
  note: string;
}
export interface GlobalCountryRow {
  iso: string;
  name: string | null;
  attacker_ips: number;
  multi_source: number;
  high_risk: number;
  seen_by_sensor: number;
  networks: number;
  top_network: CountCell | null;
  top_category: CountCell | null;
  last_reported: string | null;
  live_attacks_1h: number;
  dshield_top_sources: number;
  bgp_updates_sampled: number;
  packets_captured: number;
}
export interface GlobalCountriesSnapshot { now: string; countries: GlobalCountryRow[]; total_attacker_ips: number; note: string }

// ---------------------------------------------------------------------------------------------
// Network Forensics (This PC / World / PCAP import)
// ---------------------------------------------------------------------------------------------

export interface HostAddress { ip: string; prefix_len: number | null; family: string; scope: string; scope_description: string }
export interface HostInterface { name: string; mac: string | null; operstate: string | null; mtu: number | null; addresses: HostAddress[] }
export interface PublicIpInfo {
  ip: string;
  source: string;
  fetched_at: string;
  country_iso: string | null;
  country_name: string | null;
  city: string | null;
  asn_str: string | null;
  organization: string | null;
  network_range: string | null;
  geo_dataset: string | null;
  geo_note: string;
}
export interface HostIdentity {
  hostname: string;
  interfaces: HostInterface[];
  default_gateways: string[];
  dns_resolvers: string[];
  public_ip: PublicIpInfo | null;
  generated_at: string;
  data_source: string;
}

export interface ProtoCount { packets: number; bytes: number }

export interface HostRemoteHost {
  ip: string;
  scope: string;
  country_iso: string | null;
  country_name: string | null;
  city: string | null;
  asn_str: string | null;
  isp: string | null;
  organization: string | null;
  reputation_status: string | null;
  risk_score: number;
  threat_match_count: number;
  flows: number;
  inbound_flows: number;
  outbound_flows: number;
  packets: number;
  bytes: number;
  protocols: string[];
  remote_ports: number[];
  programs: string[];
  suspicious_flows: number;
  first_seen: string;
  last_seen: string;
  data_sources: string[];
  intel_last_updated: string | null;
}

export interface HostTrafficSummary {
  range: string;
  since: string | null;
  until: string | null;
  generated_at: string;
  records_considered: number;
  truncated: boolean;
  totals: {
    flows: number;
    packets: number;
    bytes_inbound_flows: number;
    bytes_outbound_flows: number;
    bytes_internal_flows: number;
    suspicious_flows: number;
    unique_remote_ips: number;
    unique_local_ips: number;
  };
  protocols: Record<string, ProtoCount>;
  ports: Array<{ port: number; protocol: string; service: string | null; flows: number; bytes: number }>;
  countries: Array<{ iso: string; name: string; remote_ips: number; flows: number; bytes_inbound_flows: number; bytes_outbound_flows: number }>;
  remote_hosts: HostRemoteHost[];
  local_ips: Array<[string, number]>;
  timeline: Array<{ t: string; flows: number; bytes_inbound_flows: number; bytes_outbound_flows: number }>;
  timeline_bucket_seconds: number;
  capture_modes: string[];
  data_source: string;
  notes: string[];
}

export interface PcapFeedMatch { source_id: string; source_name: string; indicator: string; category: string; last_seen: string }
export interface PcapEndpoint {
  ip: string;
  scope: string;
  packets_sent: number;
  packets_received: number;
  bytes_sent: number;
  bytes_received: number;
  peers: number;
  ports: number[];
  country_iso: string | null;
  country_name: string | null;
  city: string | null;
  asn_str: string | null;
  organization: string | null;
  network_range: string | null;
  geo_dataset: string | null;
  feed_matches: PcapFeedMatch[];
  first_seen: string;
  last_seen: string;
}
export interface PcapFlow {
  protocol: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  direction: string;
  packets: number;
  bytes: number;
  first_seen: string;
  last_seen: string;
  tcp_flags: string[];
  dns_queries: string[];
}
export interface PcapSummary {
  id: string;
  file_name: string;
  file_size: number;
  file_sha256: string;
  format: string;
  imported_at: string;
  imported_by: string;
  total_packets: number;
  parsed_packets: number;
  first_packet_at: string | null;
  last_packet_at: string | null;
}
export interface PcapAnalysis extends PcapSummary {
  link_types: string[];
  skipped_packets: number;
  total_bytes: number;
  duration_seconds: number;
  protocols: Record<string, ProtoCount>;
  endpoints: PcapEndpoint[];
  flows: PcapFlow[];
  countries: Array<{ iso: string; name: string; endpoints: number; packets: number; bytes: number }>;
  timeline: Array<{ t: string; packets: number; bytes: number }>;
  timeline_bucket_seconds: number;
  dns: Array<{ qname: string; qtype: string | null; queries: number; responses: number; rcodes: string[] }>;
  packets: PacketSample[];
  truncated: Record<string, boolean>;
  notes: string[];
  data_source: string;
}

/* ---- Live per-country monitor (GET /live/country/{iso}, polled every second) ---- */
export interface TrackedFlow {
  key: string;
  protocol: string;
  direction: 'inbound' | 'outbound' | string;
  local_ip: string;
  local_port: number;
  remote_ip: string;
  remote_port: number;
  service: string | null;
  remote_org: string | null;
  remote_asn: string | null;
  remote_city: string | null;
  remote_network: string | null;
  remote_rdns: string | null;
  process_name: string | null;
  process_pid: number | null;
  process_exe: string | null;
  process_cmdline: string | null;
  process_user: string | null;
  interface_name: string;
  capture_mode: string;
  first_seen: string;
  last_seen: string;
  duration_secs: number;
  observations: number;
  bytes: number;
  packets: number;
  states: string[];
  tcp_flags: string[];
  dns_names: string[];
  active: boolean;
  risk_score: number;
  reputation: string;
  reasons: string[];
}
export interface RemoteHostLive {
  ip: string;
  organization: string | null;
  asn_str: string | null;
  city: string | null;
  region: string | null;
  network: string | null;
  rdns: string | null;
  flows: number;
  active_flows: number;
  bytes_in: number;
  bytes_out: number;
  ports: number[];
  programs: string[];
  reputation: string;
  feeds: string[];
  categories: string[];
  events: number;
  first_seen: string;
  last_seen: string;
}
export interface PacketLive {
  id: string;
  captured_at: string;
  direction: string;
  protocol: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  frame_len: number;
  ttl_hop_limit: number | null;
  tcp_flags: string | null;
  tcp_seq: number | null;
  tcp_window: number | null;
  icmp_type: number | null;
  dns_query: string | null;
  dns_qtype: string | null;
  dns_rcode: string | null;
  service: string | null;
  remote_org: string | null;
  remote_city: string | null;
  process_name: string | null;
  suspicious: boolean;
  reason: string | null;
  headers: unknown;
}
export interface CountryFeed {
  attacks: AttackReport[];
  packets: GlobalPacket[];
  bgp_events: BgpEvent[];
  latest_attack_seq: number;
  latest_packet_seq: number;
  latest_bgp_seq: number;
  attacks_last_hour: number;
  sources: GlobalSourceStatus[];
}
export interface CountryLiveMonitor {
  now: string;
  iso: string;
  country_name: string | null;
  window_secs: number;
  capture_modes: string[];
  summary: {
    flows_total: number;
    flows_active: number;
    inbound_flows: number;
    outbound_flows: number;
    remote_hosts: number;
    bytes_in: number;
    bytes_out: number;
    packets: number;
    suspicious_flows: number;
    feed_matched_hosts: number;
    programs: number;
    networks: number;
    security_events: number;
    wire_packets: number;
  };
  flows: TrackedFlow[];
  hosts: RemoteHostLive[];
  packets: PacketLive[];
  per_second: Array<{ ts: number; bytes_in: number; bytes_out: number; flows: number }>;
  events: SecurityEvent[];
  world: CountryFeed;
  note: string;
}

/* ---- Country address space (GET /countries/{iso}/profile) & IP explorer (GET /countries/{iso}/ips) ---- */
export interface AsnFootprint {
  asn: number | null;
  asn_str: string;
  organization: string;
  ipv4_prefixes: number;
  ipv4_addresses: number;
  ipv6_prefixes: number;
  ipv6_slash48s: number;
  share_of_country_ipv4_pct: number;
  threat_indicator_count: number;
}
export interface CountryNetwork {
  cidr: string;
  ip_version: 'IPv4' | 'IPv6' | string;
  prefix_len: number;
  asn: number | null;
  organization: string | null;
}
export interface CountryThreatHit {
  indicator: string;
  indicator_type: string;
  source_id: string;
  source_name: string;
  threat_category: string;
  malware_family: string | null;
  confidence: number;
  severity: string;
  first_seen: string;
  last_seen: string;
  asn_str: string | null;
  organization: string | null;
  network: string | null;
  reference_url: string | null;
}
export interface CountryProfile {
  country_iso: string;
  country_name: string;
  generated_at: string;
  country_dataset_version: string | null;
  asn_dataset_version: string | null;
  ipv4_prefix_count: number;
  ipv4_address_count: number;
  ipv6_prefix_count: number;
  ipv6_slash48_count: number;
  asn_count: number;
  asns: AsnFootprint[];
  networks: CountryNetwork[];
  threat_indicator_count: number;
  threat_by_source: Array<{ source_id: string; source_name: string; indicators: number }>;
  threat_by_category: Record<string, number>;
  threat_indicators: CountryThreatHit[];
  observed_ips: IpRecord[];
  methodology: string[];
}
export interface ExplorerIp {
  ip: string;
  asn_str: string | null;
  organization: string | null;
  city: string | null;
  region: string | null;
  latitude: number | null;
  longitude: number | null;
  rdns: string | null;
  reputation: string;
  feeds: string[];
  categories: string[];
  services: string[];
  attack_types: string[];
  live_reports: number;
  last_live_report: string | null;
  dshield_reports: number | null;
  dshield_targets: number | null;
  sensor_packets: number;
  seen_by_this_pc: boolean;
  this_pc_connections: number;
  evidence: string[];
}
export interface IpExplorerPage {
  iso: string;
  cidr: string;
  generated_at: string;
  asn: number | null;
  organization: string | null;
  total_addresses: number;
  page: number;
  page_size: number;
  pages: number;
  reported_on_page: number;
  ips: ExplorerIp[];
  note: string;
}

/* ---- Local network devices (GET /lan/devices, POST /lan/scan) ---- */
export interface LanDevice {
  ip: string;
  mac: string | null;
  vendor: string | null;
  mac_randomized: boolean;
  interface: string | null;
  hostname: string | null;
  is_gateway: boolean;
  is_this_pc: boolean;
  first_seen: string;
  last_seen: string;
  seen_by: string[];
  open_ports: number[];
  rtt_ms: number | null;
  device_hints: string[];
  in_arp_table: boolean;
}
export interface LanSubnet {
  interface: string;
  cidr: string;
  local_ip: string;
  addresses: number;
  gateway: string | null;
  scannable: boolean;
}
export interface LanSnapshot {
  now: string;
  hostname: string;
  subnets: LanSubnet[];
  devices: LanDevice[];
  scan: {
    running: boolean;
    subnet: string | null;
    started_at: string | null;
    finished_at: string | null;
    hosts_total: number;
    hosts_probed: number;
    devices_found: number;
    requested_by: string | null;
    error: string | null;
  };
  enabled: boolean;
  vendor_db: string | null;
  note: string;
}
