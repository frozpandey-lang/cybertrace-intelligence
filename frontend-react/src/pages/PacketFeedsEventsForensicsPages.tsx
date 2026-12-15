import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Download,
  ExternalLink,
  Plus,
  RefreshCw,
} from 'lucide-react';
import { api } from '../api';
import type {
  ConnectionRecord,
  PacketSample,
  SecurityEvent,
  SyncSource,
  ThreatIndicator,
  TimeFilterState,
  UserAccount,
} from '../types';
import { formatBytes, formatTimestamp } from '../utils/isoCountries';
import { CountryFlag } from '../components/CountryFlag';
import {
  DataTable,
  ErrorBanner,
  LoadingState,
  ModalDialog,
  RiskMeter,
  SeverityBadge,
  TimeRangeBar,
} from '../components/UiPrimitives';

export const PacketAnalyzerPage: React.FC<{
  onInvestigateIp: (ip: string) => void;
}> = ({ onInvestigateIp }) => {
  const [packets, setPackets] = useState<PacketSample[]>([]);
  const [protocol, setProtocol] = useState('');
  const [ipFilter, setIpFilter] = useState('');
  const [selected, setSelected] = useState<PacketSample | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const data = await api.getPackets({
        protocol: protocol || undefined,
        ip: ipFilter || undefined,
        limit: 250,
      });
      setPackets(data);
      if (data.length > 0 && !selected) {
        setSelected(data[0]);
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [protocol, ipFilter, selected]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>Packet &amp; Socket Header Analyzer</h2>
          <p className="ct-muted">
            Structured Layer-3 / Layer-4 / DNS wire metadata inspector (zero sensitive payload capture)
          </p>
        </div>
        <button type="button" className="ct-btn ct-btn--sm" onClick={() => void load()}>
          <RefreshCw size={14} /> Refresh Capture Buffer
        </button>
      </div>

      <div className="ct-filter-bar">
        <input
          type="search"
          className="ct-input"
          placeholder="Filter by source or destination IP..."
          value={ipFilter}
          onChange={(e) => setIpFilter(e.target.value)}
          aria-label="Filter packets by IP"
        />
        <select
          className="ct-select"
          value={protocol}
          onChange={(e) => setProtocol(e.target.value)}
          aria-label="Filter packets by protocol"
        >
          <option value="">All Protocols</option>
          <option value="TCP">TCP</option>
          <option value="UDP">UDP</option>
          <option value="DNS">DNS</option>
          <option value="ICMP">ICMP</option>
        </select>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading && packets.length === 0 ? (
        <LoadingState label="Reading packet metadata ring buffer..." />
      ) : (
        <div className="ct-grid ct-grid--packet">
          <section className="ct-card">
            <h3>Captured Metadata Frames ({packets.length})</h3>
            <DataTable
              caption="Captured packet and socket samples"
              rows={packets}
              rowKey={(r) => r.id}
              columns={[
                {
                  key: 'ts',
                  header: 'Time',
                  sortable: true,
                  getValue: (r) => r.captured_at,
                  render: (r) => (
                    <button
                      type="button"
                      className="ct-ip-link"
                      onClick={() => setSelected(r)}
                    >
                      <span className="ct-text-xs">{formatTimestamp(r.captured_at)}</span>
                    </button>
                  ),
                },
                {
                  key: 'proto',
                  header: 'Proto',
                  sortable: true,
                  getValue: (r) => r.protocol,
                  render: (r) => <span className="ct-badge ct-badge--info">{r.protocol}</span>,
                },
                {
                  key: 'src',
                  header: 'Source',
                  render: (r) => (
                    <button
                      type="button"
                      className="ct-ip-link"
                      onClick={() => onInvestigateIp(r.src_ip)}
                    >
                      <code>
                        {r.src_ip}:{r.src_port}
                      </code>
                    </button>
                  ),
                },
                {
                  key: 'dst',
                  header: 'Destination',
                  render: (r) => (
                    <button
                      type="button"
                      className="ct-ip-link"
                      onClick={() => onInvestigateIp(r.dst_ip)}
                    >
                      <code>
                        {r.dst_ip}:{r.dst_port}
                      </code>
                    </button>
                  ),
                },
                {
                  key: 'len',
                  header: 'Len',
                  sortable: true,
                  type: 'number',
                  getValue: (r) => r.frame_len,
                  render: (r) => <span>{r.frame_len} B</span>,
                },
                {
                  key: 'inspect',
                  header: 'Decode',
                  render: (r) => (
                    <button
                      type="button"
                      className={`ct-btn ct-btn--xs ${selected?.id === r.id ? 'ct-btn--primary' : ''}`}
                      onClick={() => setSelected(r)}
                    >
                      Inspect
                    </button>
                  ),
                },
              ]}
            />
          </section>

          <aside className="ct-card">
            <h3>Protocol Header Decode Tree</h3>
            {!selected ? (
              <p className="ct-muted ct-text-sm">Select a frame to inspect decoded protocol headers.</p>
            ) : (
              <div className="ct-stack">
                <dl className="ct-kv-list">
                  <div>
                    <dt>Interface / Engine</dt>
                    <dd>
                      <code>{selected.interface_name}</code> ({selected.capture_mode})
                    </dd>
                  </div>
                  <div>
                    <dt>Network Layer</dt>
                    <dd>
                      {selected.ip_version} &bull; TTL/Hop:{' '}
                      {selected.ttl_hop_limit ?? 'Kernel Managed'}
                    </dd>
                  </div>
                  <div>
                    <dt>Transport Layer</dt>
                    <dd>
                      {selected.protocol} &bull; Flags: <code>{selected.tcp_flags || 'N/A'}</code>{' '}
                      &bull; Win: {selected.tcp_window ?? 'N/A'}
                    </dd>
                  </div>
                  {selected.dns_query && (
                    <div>
                      <dt>DNS Wire Metadata</dt>
                      <dd>
                        <code>{selected.dns_qtype}</code> <strong>{selected.dns_query}</strong> (
                        {selected.dns_rcode})
                      </dd>
                    </div>
                  )}
                </dl>
                <pre className="ct-code-block">
                  {JSON.stringify(selected.headers, null, 2)}
                </pre>
              </div>
            )}
          </aside>
        </div>
      )}
    </div>
  );
};

export const ThreatIntelligenceFeedsPage: React.FC<{
  onInvestigateIp: (ip: string) => void;
  currentUser: UserAccount | null;
}> = ({ onInvestigateIp, currentUser }) => {
  const [sources, setSources] = useState<SyncSource[]>([]);
  const [indicators, setIndicators] = useState<ThreatIndicator[]>([]);
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [newFeed, setNewFeed] = useState({
    name: '',
    url: '',
    format: 'ip_list_txt',
    interval_seconds: 3600,
    attribution: '',
    license_notes: 'Public Security Feed',
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const [srcs, inds] = await Promise.all([
        api.getSyncSources(),
        api.getFeedIndicators({
          query: query || undefined,
          category: category || undefined,
          source_id: sourceFilter || undefined,
          limit: 300,
        }),
      ]);
      setSources(srcs.filter((s) => s.category === 'threat_feed'));
      setIndicators(inds);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [query, category, sourceFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  const canWrite = currentUser?.role === 'admin' || currentUser?.role === 'analyst';

  const handleAddFeed = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.addCustomFeed(newFeed);
      setModalOpen(false);
      setNewFeed({
        name: '',
        url: '',
        format: 'ip_list_txt',
        interval_seconds: 3600,
        attribution: '',
        license_notes: 'Public Security Feed',
      });
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>Automated Threat Intelligence Feeds</h2>
          <p className="ct-muted">
            Abuse.ch (Feodo, SSLBL, URLhaus, MalwareBazaar), Spamhaus DROP v4/v6, Emerging Threats, CINSscore
          </p>
        </div>
        <div className="ct-header-controls">
          {canWrite && (
            <button
              type="button"
              className="ct-btn ct-btn--primary ct-btn--sm"
              onClick={() => setModalOpen(true)}
            >
              <Plus size={14} /> Add Public Feed
            </button>
          )}
          <button type="button" className="ct-btn ct-btn--sm" onClick={() => void load()}>
            <RefreshCw size={14} /> Refresh
          </button>
        </div>
      </div>

      <div className="ct-notice">
        <span>
          <strong>Attribution &amp; Verification Policy:</strong> Original feed attribution and license terms are preserved on every record. A public feed match reflects historical or reported malicious activity and is never treated as standalone proof that an observed IP is currently malicious.
        </span>
      </div>

      {error && <ErrorBanner message={error} />}

      <div className="ct-feed-cards">
        {sources.map((s) => (
          <div key={s.id} className="ct-card ct-card--compact">
            <div className="ct-row-between">
              <strong>{s.name}</strong>
              <span
                className={`ct-badge ${
                  s.current_status === 'succeeded' || s.current_status === 'up_to_date'
                    ? 'ct-badge--ok'
                    : s.current_status === 'running'
                      ? 'ct-badge--info'
                      : s.current_status === 'failed'
                        ? 'ct-badge--crit'
                        : 'ct-badge--neutral'
                }`}
              >
                {s.current_status}
              </span>
            </div>
            <div className="ct-text-xs ct-muted ct-mt-xs">
              Records: <strong>{s.records_processed.toLocaleString()}</strong> &bull; Last Sync:{' '}
              {formatTimestamp(s.last_success_at)}
            </div>
            <div className="ct-text-xs ct-muted">{s.attribution}</div>
          </div>
        ))}
      </div>

      <div className="ct-filter-bar">
        <input
          type="search"
          className="ct-input"
          placeholder="Search indicator (IP, CIDR, URL, SHA-256, malware family)..."
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          aria-label="Search threat indicators"
        />
        <select
          className="ct-select"
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          aria-label="Filter by threat category"
        >
          <option value="">All Categories</option>
          <option value="botnet_c2">Botnet C2</option>
          <option value="ssl_c2">SSL Botnet C2</option>
          <option value="malware_distribution">Malware Distribution</option>
          <option value="hijacked_netblock">Hijacked Netblock (DROP)</option>
          <option value="compromised_host">Compromised Host</option>
          <option value="malware_sample">Malware SHA-256</option>
        </select>
        <select
          className="ct-select"
          value={sourceFilter}
          onChange={(e) => setSourceFilter(e.target.value)}
          aria-label="Filter by source"
        >
          <option value="">All Sources</option>
          {sources.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name}
            </option>
          ))}
        </select>
      </div>

      {loading && indicators.length === 0 ? (
        <LoadingState label="Querying synchronized threat intelligence indicators..." />
      ) : (
        <section className="ct-card">
          <DataTable
            caption="Synchronized public threat intelligence indicators"
            rows={indicators}
            rowKey={(r) => r.id}
            columns={[
              {
                key: 'ind',
                header: 'Indicator',
                sortable: true,
                getValue: (r) => r.indicator,
                render: (r) =>
                  r.indicator_type === 'ip' ? (
                    <button
                      type="button"
                      className="ct-ip-link"
                      onClick={() => onInvestigateIp(r.indicator)}
                    >
                      <code>{r.indicator}</code>
                    </button>
                  ) : (
                    <code className="ct-truncate">{r.indicator}</code>
                  ),
              },
              {
                key: 'type',
                header: 'Type / Category',
                sortable: true,
                getValue: (r) => r.threat_category,
                render: (r) => (
                  <span>
                    <code>{r.indicator_type}</code> &bull; {r.threat_category}
                    {r.malware_family ? ` (${r.malware_family})` : ''}
                  </span>
                ),
              },
              {
                key: 'src',
                header: 'Attributed Source',
                sortable: true,
                getValue: (r) => r.source_name,
                render: (r) => (
                  <div>
                    <div>{r.source_name}</div>
                    {r.reference_url && (
                      <a
                        href={r.reference_url}
                        target="_blank"
                        rel="noreferrer"
                        className="ct-text-xs"
                      >
                        Attribution Link <ExternalLink size={10} />
                      </a>
                    )}
                  </div>
                ),
              },
              {
                key: 'sev',
                header: 'Severity / Conf',
                sortable: true,
                type: 'number',
                getValue: (r) => r.confidence,
                render: (r) => (
                  <span>
                    <SeverityBadge severity={r.severity} /> {r.confidence}%
                  </span>
                ),
              },
              {
                key: 'seen',
                header: 'Last Seen (Sightings)',
                sortable: true,
                getValue: (r) => r.last_seen,
                render: (r) => (
                  <span className="ct-text-xs">
                    {formatTimestamp(r.last_seen)} ({r.sighting_count}x)
                  </span>
                ),
              },
            ]}
          />
        </section>
      )}

      <ModalDialog
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title="Register Public Threat Intelligence Feed"
      >
        <form className="ct-form-stack" onSubmit={handleAddFeed}>
          <label>
            <span>Feed Name</span>
            <input
              required
              className="ct-input"
              value={newFeed.name}
              onChange={(e) => setNewFeed({ ...newFeed, name: e.target.value })}
              placeholder="e.g. Blocklist.de Public SSH Attackers"
            />
          </label>
          <label>
            <span>HTTPS Download URL</span>
            <input
              required
              type="url"
              className="ct-input"
              value={newFeed.url}
              onChange={(e) => setNewFeed({ ...newFeed, url: e.target.value })}
              placeholder="https://lists.blocklist.de/lists/ssh.txt"
            />
          </label>
          <label>
            <span>Parser Format</span>
            <select
              className="ct-select"
              value={newFeed.format}
              onChange={(e) => setNewFeed({ ...newFeed, format: e.target.value })}
            >
              <option value="ip_list_txt">Plaintext IP / CIDR List (.txt)</option>
              <option value="spamhaus_drop_json">Spamhaus DROP JSONL / TXT</option>
              <option value="feodo_json">Feodo C2 JSON</option>
              <option value="sslbl_csv">SSLBL CSV</option>
              <option value="urlhaus_csv">URLhaus CSV</option>
            </select>
          </label>
          <label>
            <span>Update Interval (seconds)</span>
            <input
              type="number"
              min={300}
              className="ct-input"
              value={newFeed.interval_seconds}
              onChange={(e) =>
                setNewFeed({ ...newFeed, interval_seconds: Number(e.target.value) })
              }
            />
          </label>
          <label>
            <span>Source Attribution</span>
            <input
              required
              className="ct-input"
              value={newFeed.attribution}
              onChange={(e) => setNewFeed({ ...newFeed, attribution: e.target.value })}
              placeholder="Publisher attribution notice"
            />
          </label>
          <div className="ct-btn-row">
            <button type="submit" className="ct-btn ct-btn--primary">
              Register &amp; Sync Now
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  );
};

export const SecurityEventsPage: React.FC<{
  timeFilter: TimeFilterState;
  onTimeFilterChange: (tf: TimeFilterState) => void;
  onInvestigateIp: (ip: string) => void;
  currentUser: UserAccount | null;
}> = ({ timeFilter, onTimeFilterChange, onInvestigateIp, currentUser }) => {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [severity, setSeverity] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const [notes, setNotes] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const data = await api.getSecurityEvents({
        severity: severity || undefined,
        status: statusFilter || undefined,
        tf: timeFilter,
        limit: 250,
      });
      setEvents(data);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [severity, statusFilter, timeFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  const canTriage = currentUser?.role === 'admin' || currentUser?.role === 'analyst';

  const handleTriage = async (ev: SecurityEvent, nextStatus: string) => {
    try {
      await api.triageEvent(ev.id, {
        status: nextStatus,
        assigned_to: currentUser?.username,
        resolution_notes: notes || undefined,
      });
      setNotes('');
      await load();
      setSelected(null);
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>Security Events &amp; Explainable Correlation Findings</h2>
          <p className="ct-muted">
            Matched sources, confidence calibration, detection reasons, and recommended SOC playbooks
          </p>
        </div>
        <TimeRangeBar value={timeFilter} onChange={onTimeFilterChange} />
      </div>

      <div className="ct-filter-bar">
        <select
          className="ct-select"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          aria-label="Filter by severity"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select
          className="ct-select"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          aria-label="Filter by triage status"
        >
          <option value="">All Triage States</option>
          <option value="open">Open</option>
          <option value="investigating">Investigating</option>
          <option value="resolved">Resolved</option>
          <option value="false_positive">False Positive</option>
        </select>
      </div>

      {error && <ErrorBanner message={error} />}
      {loading && events.length === 0 ? (
        <LoadingState label="Loading correlated security findings..." />
      ) : (
        <section className="ct-card">
          <DataTable
            caption="Explainable security correlation events"
            rows={events}
            rowKey={(r) => r.id}
            columns={[
              {
                key: 'ts',
                header: 'Detected At',
                sortable: true,
                getValue: (r) => r.created_at,
                render: (r) => <span className="ct-text-xs">{formatTimestamp(r.created_at)}</span>,
              },
              {
                key: 'sev',
                header: 'Severity / Confidence',
                sortable: true,
                type: 'number',
                getValue: (r) => r.confidence_score,
                render: (r) => (
                  <span>
                    <SeverityBadge severity={r.severity} />{' '}
                    <small className="ct-muted">
                      {r.confidence_level} ({r.confidence_score}%)
                    </small>
                  </span>
                ),
              },
              {
                key: 'ip',
                header: 'Primary IP',
                sortable: true,
                getValue: (r) => r.primary_ip,
                render: (r) => (
                  <button
                    type="button"
                    className="ct-ip-link"
                    onClick={() => onInvestigateIp(r.primary_ip)}
                  >
                    <CountryFlag iso={r.country_iso} />
                    <code>{r.primary_ip}</code>
                  </button>
                ),
              },
              {
                key: 'title',
                header: 'Finding & Reason',
                render: (r) => (
                  <div>
                    <strong>{r.title}</strong>
                    <div className="ct-text-xs ct-muted">{r.detection_reason}</div>
                  </div>
                ),
              },
              {
                key: 'status',
                header: 'Status',
                sortable: true,
                getValue: (r) => r.status,
                render: (r) => <span className="ct-badge ct-badge--neutral">{r.status}</span>,
              },
              {
                key: 'act',
                header: 'Playbook',
                render: (r) => (
                  <button
                    type="button"
                    className="ct-btn ct-btn--xs ct-btn--primary"
                    onClick={() => setSelected(r)}
                  >
                    Inspect Finding
                  </button>
                ),
              },
            ]}
          />
        </section>
      )}

      <ModalDialog
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={selected ? selected.title : 'Security Finding'}
        wide
      >
        {selected && (
          <div className="ct-stack">
            <div className="ct-row-between">
              <div className="ct-btn-row">
                <SeverityBadge severity={selected.severity} />
                <span className="ct-badge ct-badge--info">
                  Confidence: {selected.confidence_level.toUpperCase()} ({selected.confidence_score}%)
                </span>
                <button
                  type="button"
                  className="ct-ip-link"
                  onClick={() => onInvestigateIp(selected.primary_ip)}
                >
                  <CountryFlag iso={selected.country_iso} />
                  <code>{selected.primary_ip}</code>
                </button>
              </div>
              <span className="ct-muted ct-text-sm">{formatTimestamp(selected.created_at)}</span>
            </div>

            <div className="ct-card ct-card--inner">
              <h3>Explainable Detection Reason</h3>
              <p>{selected.detection_reason}</p>
            </div>

            {selected.matched_sources.length > 0 && (
              <div className="ct-card ct-card--inner">
                <h3>Matched Intelligence Sources &amp; Timestamps</h3>
                <ul className="ct-indicator-list">
                  {selected.matched_sources.map((ms, idx) => (
                    <li key={idx}>
                      <strong>{ms.source_name}</strong> &bull; Indicator: <code>{ms.indicator}</code> (
                      {ms.indicator_type}) &bull; Category: <code>{ms.category}</code>
                      <div className="ct-text-xs ct-muted">
                        First Seen: {ms.first_seen} &bull; Last Seen: {ms.last_seen} &bull;{' '}
                        {ms.attribution}
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <div className="ct-card ct-card--inner">
              <h3>Recommended SOC Investigation Steps</h3>
              <ol className="ct-playbook-list">
                {selected.recommended_steps.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ol>
            </div>

            {canTriage && (
              <div className="ct-card ct-card--inner">
                <h3>Analyst Triage &amp; Audit Disposition</h3>
                <textarea
                  className="ct-input"
                  rows={2}
                  placeholder="Enter analyst triage findings or containment notes..."
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                />
                <div className="ct-btn-row ct-mt-sm">
                  <button
                    type="button"
                    className="ct-btn ct-btn--sm"
                    onClick={() => void handleTriage(selected, 'investigating')}
                  >
                    Mark Investigating
                  </button>
                  <button
                    type="button"
                    className="ct-btn ct-btn--sm ct-btn--primary"
                    onClick={() => void handleTriage(selected, 'resolved')}
                  >
                    <CheckCircle2 size={14} /> Mark Resolved
                  </button>
                  <button
                    type="button"
                    className="ct-btn ct-btn--sm"
                    onClick={() => void handleTriage(selected, 'false_positive')}
                  >
                    Mark False Positive
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </ModalDialog>
    </div>
  );
};
