-- CyberTrace Intelligence — PostgreSQL 16 Primary Schema
-- Preserves full source attribution, dataset versions, nuanced reputation states, and hash-chained audit logs.

CREATE TABLE IF NOT EXISTS sync_sources (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    url TEXT NOT NULL,
    format TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    interval_seconds BIGINT NOT NULL DEFAULT 3600,
    etag TEXT,
    last_modified_header TEXT,
    dataset_version TEXT,
    checksum_sha256 TEXT,
    current_status TEXT NOT NULL DEFAULT 'idle',
    last_success_at TEXT,
    last_attempt_at TEXT,
    next_scheduled_at TEXT,
    records_downloaded BIGINT NOT NULL DEFAULT 0,
    records_processed BIGINT NOT NULL DEFAULT 0,
    records_failed BIGINT NOT NULL DEFAULT 0,
    consecutive_failures BIGINT NOT NULL DEFAULT 0,
    last_error TEXT,
    attribution TEXT NOT NULL,
    license_notes TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_runs (
    id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES sync_sources(id) ON DELETE CASCADE,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    records_downloaded BIGINT NOT NULL DEFAULT 0,
    records_processed BIGINT NOT NULL DEFAULT 0,
    records_duplicate BIGINT NOT NULL DEFAULT 0,
    records_failed BIGINT NOT NULL DEFAULT 0,
    checksum_sha256 TEXT,
    dataset_version TEXT,
    http_status INTEGER,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    error_details TEXT
);
CREATE INDEX IF NOT EXISTS idx_sync_runs_source_started ON sync_runs(source_id, started_at DESC);

CREATE TABLE IF NOT EXISTS threat_indicators (
    id TEXT PRIMARY KEY,
    indicator TEXT NOT NULL,
    indicator_type TEXT NOT NULL,
    ip_version TEXT,
    source_id TEXT NOT NULL REFERENCES sync_sources(id) ON DELETE CASCADE,
    source_name TEXT NOT NULL,
    threat_category TEXT NOT NULL,
    malware_family TEXT,
    confidence INTEGER NOT NULL DEFAULT 70,
    severity TEXT NOT NULL DEFAULT 'medium',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    source_reported_at TEXT,
    sighting_count BIGINT NOT NULL DEFAULT 1,
    tags_json TEXT NOT NULL DEFAULT '[]',
    reference_url TEXT,
    raw_attribution TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    UNIQUE(indicator, source_id, indicator_type)
);
CREATE INDEX IF NOT EXISTS idx_threat_indicators_lookup ON threat_indicators(indicator, is_active);
CREATE INDEX IF NOT EXISTS idx_threat_indicators_type ON threat_indicators(indicator_type, is_active);
CREATE INDEX IF NOT EXISTS idx_threat_indicators_category ON threat_indicators(threat_category);

CREATE TABLE IF NOT EXISTS threat_indicator_history (
    id TEXT PRIMARY KEY,
    indicator TEXT NOT NULL,
    source_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    snapshot_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_threat_history_indicator ON threat_indicator_history(indicator, observed_at DESC);

CREATE TABLE IF NOT EXISTS ip_records (
    ip TEXT PRIMARY KEY,
    ip_version TEXT NOT NULL,
    scope TEXT NOT NULL,
    country_iso TEXT,
    country_name TEXT,
    region TEXT,
    city TEXT,
    latitude DOUBLE PRECISION,
    longitude DOUBLE PRECISION,
    asn BIGINT,
    asn_str TEXT,
    isp TEXT,
    organization TEXT,
    network_range TEXT,
    first_observed TEXT NOT NULL,
    last_observed TEXT NOT NULL,
    total_connections BIGINT NOT NULL DEFAULT 0,
    inbound_connections BIGINT NOT NULL DEFAULT 0,
    outbound_connections BIGINT NOT NULL DEFAULT 0,
    inbound_bytes BIGINT NOT NULL DEFAULT 0,
    outbound_bytes BIGINT NOT NULL DEFAULT 0,
    total_bytes BIGINT NOT NULL DEFAULT 0,
    protocol_distribution_json TEXT NOT NULL DEFAULT '{}',
    reputation_status TEXT NOT NULL DEFAULT 'unknown',
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_factors_json TEXT NOT NULL DEFAULT '[]',
    threat_match_count BIGINT NOT NULL DEFAULT 0,
    data_sources_json TEXT NOT NULL DEFAULT '[]',
    geo_dataset_version TEXT,
    last_updated TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ip_records_country ON ip_records(country_iso);
CREATE INDEX IF NOT EXISTS idx_ip_records_asn ON ip_records(asn);
CREATE INDEX IF NOT EXISTS idx_ip_records_risk ON ip_records(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_ip_records_last_obs ON ip_records(last_observed DESC);

CREATE TABLE IF NOT EXISTS ip_policies (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL UNIQUE,
    list_type TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    expires_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS connection_records (
    id TEXT PRIMARY KEY,
    observed_at TEXT NOT NULL,
    interface_name TEXT NOT NULL,
    capture_mode TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL DEFAULT 0,
    src_country_iso TEXT,
    src_asn TEXT,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL DEFAULT 0,
    dst_country_iso TEXT,
    dst_asn TEXT,
    ip_version TEXT NOT NULL,
    protocol TEXT NOT NULL,
    direction TEXT NOT NULL,
    tcp_flags TEXT,
    icmp_type INTEGER,
    icmp_code INTEGER,
    dns_qname TEXT,
    dns_qtype TEXT,
    dns_rcode TEXT,
    packet_count BIGINT NOT NULL DEFAULT 1,
    byte_count BIGINT NOT NULL DEFAULT 0,
    connection_state TEXT,
    risk_score INTEGER NOT NULL DEFAULT 0,
    is_suspicious BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_conn_observed_at ON connection_records(observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_conn_src_ip ON connection_records(src_ip);
CREATE INDEX IF NOT EXISTS idx_conn_dst_ip ON connection_records(dst_ip);
CREATE INDEX IF NOT EXISTS idx_conn_protocol ON connection_records(protocol);

CREATE TABLE IF NOT EXISTS packet_samples (
    id TEXT PRIMARY KEY,
    captured_at TEXT NOT NULL,
    interface_name TEXT NOT NULL,
    capture_mode TEXT NOT NULL,
    ip_version TEXT NOT NULL,
    protocol TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL DEFAULT 0,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL DEFAULT 0,
    frame_len INTEGER NOT NULL DEFAULT 0,
    ttl_hop_limit INTEGER,
    tcp_flags TEXT,
    tcp_seq BIGINT,
    tcp_window INTEGER,
    icmp_type INTEGER,
    icmp_code INTEGER,
    dns_query TEXT,
    dns_qtype TEXT,
    dns_is_response BOOLEAN,
    dns_rcode TEXT,
    headers_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_packets_captured_at ON packet_samples(captured_at DESC);

CREATE TABLE IF NOT EXISTS security_events (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence_level TEXT NOT NULL,
    confidence_score INTEGER NOT NULL,
    primary_ip TEXT NOT NULL,
    peer_ip TEXT,
    country_iso TEXT,
    asn_str TEXT,
    protocol TEXT,
    dst_port INTEGER,
    direction TEXT,
    title TEXT NOT NULL,
    detection_reason TEXT NOT NULL,
    matched_sources_json TEXT NOT NULL DEFAULT '[]',
    match_timestamps_json TEXT NOT NULL DEFAULT '[]',
    related_event_ids_json TEXT NOT NULL DEFAULT '[]',
    recommended_steps_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'open',
    assigned_to TEXT,
    resolution_notes TEXT
);
CREATE INDEX IF NOT EXISTS idx_sec_events_created ON security_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sec_events_ip ON security_events(primary_ip);
CREATE INDEX IF NOT EXISTS idx_sec_events_severity ON security_events(severity, status);

CREATE TABLE IF NOT EXISTS analytics_snapshots (
    id TEXT PRIMARY KEY,
    computed_at TEXT NOT NULL,
    window_label TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    anomalies_json TEXT NOT NULL,
    risk_trend_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_analytics_computed ON analytics_snapshots(computed_at DESC);

CREATE TABLE IF NOT EXISTS generated_reports (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    report_type TEXT NOT NULL,
    time_range TEXT NOT NULL,
    format TEXT NOT NULL,
    file_path TEXT NOT NULL,
    checksum_sha256 TEXT NOT NULL,
    summary TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    api_key_hash TEXT,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    last_login_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value_text TEXT NOT NULL,
    is_secret BOOLEAN NOT NULL DEFAULT FALSE,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    ip_address TEXT,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS backup_records (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    file_path TEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
    checksum_sha256 TEXT NOT NULL,
    created_by TEXT NOT NULL,
    verified_status TEXT NOT NULL
);
