import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Cpu,
  ExternalLink,
  FileText,
  Fingerprint,
  ListTree,
  Network,
  ShieldAlert,
  ShieldCheck,
  Siren,
} from 'lucide-react';
import { api } from '../api';
import type { ConnectionRecord, IpInvestigationDetail, UserAccount } from '../types';
import { formatBytes, formatTimestamp } from '../utils/isoCountries';
import { CountryFlag } from './CountryFlag';
import { EChartBox } from './EChartBox';
import {
  DataTable,
  ErrorBanner,
  LoadingState,
  ModalDialog,
  ReputationBadge,
  RiskMeter,
  SeverityBadge,
} from './UiPrimitives';
import { DirectionBadge, ProcessCell } from '../pages/LiveNetworkMonitoringPage';
import { RouteTracePanel } from './RouteTracePanel';
import { NmapScanPanel } from './NmapScanPanel';
import { Radar, Route } from 'lucide-react';

type TabId = 'overview' | 'route' | 'nmap' | 'programs' | 'flows' | 'intel' | 'events' | 'trace';

const SCOPE_HELP: Record<string, string> = {
  global: 'Publicly routable Internet address — GeoIP and ASN data apply.',
  private: 'RFC 1918 / RFC 4193 private network address — belongs to a local network, never geolocated.',
  loopback: 'Loopback address — traffic never leaves this machine.',
  link_local: 'Link-local address — only valid on the directly attached network segment.',
  multicast: 'Multicast group address.',
  cgnat: 'Carrier-grade NAT (RFC 6598) shared address space of an ISP.',
};

const REPUTATION_HELP: Record<string, string> = {
  unknown: 'Never observed and no intelligence available yet.',
  local_scope: 'Non-public address; reputation feeds do not apply.',
  observed_no_indicators: 'Seen in traffic; no threat feed or policy lists it.',
  allowlisted: 'An analyst explicitly trusted this address or its network.',
  suspicious: 'Behavioural or contextual signals raise concern, without a feed match.',
  feed_matched: 'Listed by at least one public threat feed — historical, not proof of current malice.',
  confirmed_blocklisted: 'Listed on a high-confidence blocklist or blocked by internal policy.',
};

const Field: React.FC<{ label: string; help: string; children: React.ReactNode }> = ({ label, help, children }) => (
  <div className="ct-field">
    <dt>
      {label}
      <small>{help}</small>
    </dt>
    <dd>{children}</dd>
  </div>
);

const StatusDot: React.FC<{ status: string }> = ({ status }) => (
  <span className={`ct-trace-status ct-trace-status--${status}`}>
    {status === 'ok' ? 'OK' : status === 'match' ? 'MATCH' : status === 'no_data' ? 'NO DATA' : status.toUpperCase()}
  </span>
);

export const IpInvestigationModal: React.FC<{
  ip: string | null;
  onClose: () => void;
  currentUser: UserAccount | null;
  onPolicyChanged?: () => void;
}> = ({ ip, onClose, currentUser, onPolicyChanged }) => {
  const [detail, setDetail] = useState<IpInvestigationDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [policyBusy, setPolicyBusy] = useState(false);
  const [policyNotice, setPolicyNotice] = useState<string | null>(null);
  const [tab, setTab] = useState<TabId>('overview');

  useEffect(() => {
    if (!ip) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    setPolicyNotice(null);
    setTab('overview');
    api
      .investigateIp(ip)
      .then((res) => {
        if (!cancelled) setDetail(res);
      })
      .catch((err: Error) => {
        if (!cancelled) setError(err.message);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [ip]);

  const canWrite = currentUser?.role === 'admin' || currentUser?.role === 'analyst';

  const applyQuickPolicy = async (listType: 'allowlist' | 'blocklist') => {
    if (!detail) return;
    setPolicyBusy(true);
    setPolicyNotice(null);
    try {
      await api.upsertPolicy({
        target: detail.record.ip,
        list_type: listType,
        reason: `SOC IP Investigation manual ${listType} action`,
      });
      const refreshed = await api.investigateIp(detail.record.ip);
      setDetail(refreshed);
      setPolicyNotice(`Added ${detail.record.ip} to internal ${listType}.`);
      onPolicyChanged?.();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setPolicyBusy(false);
    }
  };

  const rec = detail?.record;
  const procs = detail?.local_processes ?? [];
  const trace = detail?.analysis_trace ?? [];
  const totalTraceUs = trace.reduce((a, s) => a + s.duration_us, 0);

  const portSummary = useMemo(() => {
    if (!detail || !rec) return [] as Array<[number, number]>;
    const m = new Map<number, number>();
    for (const c of detail.recent_connections) {
      const remotePort = c.src_ip === rec.ip ? c.src_port : c.dst_port;
      m.set(remotePort, (m.get(remotePort) || 0) + 1);
    }
    return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
  }, [detail, rec]);

  const tabs: Array<[TabId, string, React.ReactNode, number | null]> = [
    ['overview', 'Overview', <Fingerprint size={14} key="o" />, null],
    ['route', 'Route trace (BGP)', <Route size={14} key="r" />, null],
    ['nmap', 'Nmap scan', <Radar size={14} key="n" />, null],
    ['programs', 'Programs on this PC', <Cpu size={14} key="p" />, procs.length],
    ['flows', 'Flow log', <Network size={14} key="f" />, detail?.recent_connections.length ?? 0],
    ['intel', 'Threat intel', <ShieldAlert size={14} key="i" />, detail?.matched_indicators.length ?? 0],
    ['events', 'Security events', <Siren size={14} key="e" />, detail?.security_events.length ?? 0],
    ['trace', 'Engine trace', <ListTree size={14} key="t" />, trace.length],
  ];

  return (
    <ModalDialog
      open={Boolean(ip)}
      onClose={onClose}
      title={ip ? `IP Intelligence Investigation — ${ip}` : 'IP Investigation'}
      wide
    >
      {loading && <LoadingState label={`Correlating GeoIP, ASN, threat feeds, and flows for ${ip}...`} />}
      {error && <ErrorBanner message={error} />}
      {policyNotice && (
        <div className="ct-notice ct-notice--ok">
          <CheckCircle2 size={16} aria-hidden="true" />
          <span>{policyNotice}</span>
        </div>
      )}

      {detail && rec && (
        <div className="ct-dossier">
          <div className="ct-dossier__top">
            <div className="ct-dossier__identity">
              <div className="ct-dossier__ip-row">
                <CountryFlag iso={rec.country_iso} countryName={rec.country_name} scope={rec.scope} showName size="lg" />
                <code className="ct-ip-hero">{rec.ip}</code>
                <span className="ct-badge ct-badge--info">{rec.ip_version}</span>
                <ReputationBadge status={rec.reputation_status} />
              </div>
              <div className="ct-muted ct-text-sm">
                {rec.organization || rec.isp || 'Organisation unverified'} · {rec.asn_str || 'ASN unverified'} ·{' '}
                <code>{rec.network_range || 'no CIDR'}</code> · observed from{' '}
                <strong>{detail.local_hostname || 'this host'}</strong>
              </div>
            </div>
            <div className="ct-dossier__actions">
              <div className="ct-dossier__score-box">
                <span className="ct-label">Risk score</span>
                <RiskMeter score={rec.risk_score} />
              </div>
              {canWrite && rec.scope === 'global' && (
                <div className="ct-btn-row">
                  <button type="button" className="ct-btn ct-btn--sm" disabled={policyBusy} onClick={() => applyQuickPolicy('allowlist')}>
                    <ShieldCheck size={14} aria-hidden="true" /> Allowlist
                  </button>
                  <button type="button" className="ct-btn ct-btn--sm ct-btn--danger" disabled={policyBusy} onClick={() => applyQuickPolicy('blocklist')}>
                    <ShieldAlert size={14} aria-hidden="true" /> Blocklist
                  </button>
                </div>
              )}
            </div>
          </div>

          <div className="ct-tabs" role="tablist" aria-label="Investigation sections">
            {tabs.map(([id, label, icon, count]) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={tab === id}
                className={`ct-tab ${tab === id ? 'is-active' : ''}`}
                onClick={() => setTab(id)}
              >
                {icon}
                {label}
                {count !== null && <span className="ct-tab__count">{count}</span>}
              </button>
            ))}
          </div>

          {tab === 'overview' && (
            <div className="ct-stack" role="tabpanel">
              {detail.verification_notes.length > 0 && (
                <div className="ct-notice">
                  <div>
                    <strong>Data accuracy notes</strong>
                    <ul className="ct-compact-list">
                      {detail.verification_notes.map((n, idx) => (
                        <li key={idx}>{n}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}

              <div className="ct-grid ct-grid--2">
                <section className="ct-card ct-card--inner">
                  <h3>Identity &amp; location</h3>
                  <dl className="ct-field-list">
                    <Field label="Address scope" help={SCOPE_HELP[rec.scope] || 'RFC address classification.'}>
                      {rec.scope}
                    </Field>
                    <Field label="Country" help="From the DB-IP Lite Country MMDB: where the network block is registered, not where a person is.">
                      {rec.country_name ? `${rec.country_name} (${rec.country_iso})` : 'Unverified'}
                    </Field>
                    <Field label="Region / city" help="Not present in the Lite datasets; never estimated.">
                      {rec.region || '—'} / {rec.city || '—'}
                    </Field>
                    <Field label="ASN" help="Autonomous System that announces this address (DB-IP Lite ASN MMDB).">
                      {rec.asn_str || 'Unverified'}
                    </Field>
                    <Field label="Organisation" help="Operator of the ASN (ISP, hosting, CDN or enterprise).">
                      {rec.organization || rec.isp || 'Unverified'}
                    </Field>
                    <Field label="Network range" help="The CIDR block the MMDB record covers.">
                      <code>{rec.network_range || '—'}</code>
                    </Field>
                    <Field label="Dataset version" help="GeoIP snapshot used for this lookup.">
                      {rec.geo_dataset_version || 'Pending sync'}
                    </Field>
                  </dl>
                </section>

                <section className="ct-card ct-card--inner">
                  <h3>Traffic with this host</h3>
                  <dl className="ct-field-list">
                    <Field label="Reputation" help={REPUTATION_HELP[rec.reputation_status] || ''}>
                      <ReputationBadge status={rec.reputation_status} />
                    </Field>
                    <Field label="First / last seen" help="First and most recent flow the monitor recorded.">
                      {formatTimestamp(rec.first_observed)} → {formatTimestamp(rec.last_observed)}
                    </Field>
                    <Field label="Connections" help="Flow samples involving this IP, split by who initiated.">
                      {rec.total_connections.toLocaleString()} ({rec.inbound_connections} inbound · {rec.outbound_connections} outbound)
                    </Field>
                    <Field label="Volume" help="Bytes received from (RX) and sent to (TX) this IP.">
                      {formatBytes(rec.total_bytes)} — {formatBytes(rec.inbound_bytes)} RX · {formatBytes(rec.outbound_bytes)} TX
                    </Field>
                    <Field label="Protocols" help="Flow count per transport protocol.">
                      {Object.entries(rec.protocol_distribution).map(([p, c]) => `${p} ${c}`).join(' · ') || '—'}
                    </Field>
                    <Field label="Remote ports" help="Ports used on the remote side (443 = HTTPS, 53 = DNS, …).">
                      {portSummary.map(([p, c]) => `${p} (${c})`).join(' · ') || '—'}
                    </Field>
                    <Field label="Local programs" help="Programs on this PC that exchanged traffic with this IP.">
                      {procs.length > 0
                        ? procs.slice(0, 4).map((p) => p.name || 'other user').join(', ')
                        : 'Not attributed'}
                    </Field>
                    <Field label="Policy" help="Analyst allowlist / blocklist entry that covers this IP.">
                      {detail.policy_match
                        ? `${detail.policy_match.list_type} via ${detail.policy_match.target} — ${detail.policy_match.reason}`
                        : 'None'}
                    </Field>
                  </dl>
                </section>
              </div>

              <section className="ct-card ct-card--inner">
                <h3>Risk score breakdown</h3>
                {rec.risk_factors.length === 0 ? (
                  <p className="ct-muted ct-text-sm">No risk factors: score {rec.risk_score}/100.</p>
                ) : (
                  <ul className="ct-factor-list">
                    {rec.risk_factors.map((rf, i) => (
                      <li key={i}>
                        <span className="ct-factor-weight">{rf.weight >= 0 ? `+${rf.weight}` : rf.weight}</span>
                        <div>
                          <div>
                            <code className="ct-text-xs">{rf.code}</code> {rf.description}
                          </div>
                          <small className="ct-muted">Source: {rf.source}</small>
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
                <div className="ct-mt-sm ct-text-xs ct-muted">
                  Data sources: {rec.data_sources.join(' · ') || 'none'} · updated {formatTimestamp(rec.last_updated)}
                </div>
              </section>

              {detail.historical_timeline.length > 0 && (
                <section className="ct-card ct-card--inner">
                  <h3>Activity timeline (per minute)</h3>
                  <EChartBox
                    height={190}
                    option={{
                      backgroundColor: 'transparent',
                      tooltip: { trigger: 'axis', backgroundColor: '#0b1222', borderColor: '#1e2d4a', textStyle: { color: '#e2e8f0' } },
                      legend: { top: 0, right: 0, textStyle: { color: '#8ea3c3', fontSize: 11 } },
                      grid: { left: 45, right: 20, top: 26, bottom: 28 },
                      xAxis: {
                        type: 'category',
                        data: detail.historical_timeline.map((b) => b.bucket.slice(11, 16) || b.bucket),
                        axisLabel: { color: '#6b80a3', fontSize: 10 },
                      },
                      yAxis: { type: 'value', splitLine: { lineStyle: { color: '#16223a' } }, axisLabel: { color: '#6b80a3', fontSize: 10 } },
                      series: [
                        { name: 'Flows', type: 'bar', data: detail.historical_timeline.map((b) => b.connections), itemStyle: { color: '#38bdf8', borderRadius: [2, 2, 0, 0] } },
                        { name: 'Security events', type: 'line', data: detail.historical_timeline.map((b) => b.events), itemStyle: { color: '#f43f5e' } },
                      ],
                    }}
                  />
                </section>
              )}
            </div>
          )}

          {tab === 'programs' && (
            <div className="ct-stack" role="tabpanel">
              <p className="ct-muted ct-text-sm">
                Which programs on <strong>{detail.local_hostname || 'this host'}</strong> talked to {rec.ip}. Resolved by{' '}
                <code>process_map.rs</code>: each kernel socket inode is matched to <code>/proc/&lt;pid&gt;/fd</code>. Sockets of
                other users show only the user unless the server runs as root.
              </p>
              {procs.length === 0 ? (
                <p className="ct-muted">No local program attribution recorded for flows with this IP.</p>
              ) : (
                <div className="ct-proc-grid">
                  {procs.map((p, i) => (
                    <article key={i} className="ct-card ct-card--inner ct-proc-card">
                      <div className="ct-row-between">
                        <strong className="ct-proc-card__name">
                          <Cpu size={15} aria-hidden="true" /> {p.name || 'Other user’s program'}
                        </strong>
                        <span className="ct-badge ct-badge--neutral">{p.pid ? `PID ${p.pid}` : 'PID hidden'}</span>
                      </div>
                      <dl className="ct-field-list ct-field-list--tight">
                        <Field label="User" help="Local account that owns the socket.">{p.user || '—'}</Field>
                        <Field label="Executable" help="Binary path (/proc/<pid>/exe).">
                          <code className="ct-break">{p.exe || '—'}</code>
                        </Field>
                        <Field label="Command line" help="Arguments (/proc/<pid>/cmdline).">
                          <code className="ct-break">{p.cmdline || '—'}</code>
                        </Field>
                        <Field label="Flows / bytes" help="Flow samples and bytes this program exchanged with the IP.">
                          {p.connections} flows · {formatBytes(p.bytes)}
                        </Field>
                        <Field label="Ports" help="Local ports on this PC → remote ports.">
                          {p.local_ports.slice(0, 6).join(', ')} → {p.remote_ports.slice(0, 6).join(', ')}
                        </Field>
                        <Field label="Seen" help="First and last flow sample.">
                          {formatTimestamp(p.first_seen)} → {formatTimestamp(p.last_seen)}
                        </Field>
                      </dl>
                    </article>
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === 'flows' && (
            <div role="tabpanel">
              <p className="ct-muted ct-text-sm">Most recent {detail.recent_connections.length} flow samples involving {rec.ip}.</p>
              <DataTable<ConnectionRecord>
                caption={`Flow log for ${rec.ip}`}
                rows={detail.recent_connections}
                rowKey={(r) => r.id}
                columns={[
                  { key: 'ts', header: 'Time', sortable: true, getValue: (r) => r.observed_at, render: (r) => <span className="ct-text-xs ct-mono">{formatTimestamp(r.observed_at)}</span> },
                  { key: 'dir', header: 'Dir', sortable: true, getValue: (r) => r.direction, render: (r) => <DirectionBadge direction={r.direction} /> },
                  { key: 'proto', header: 'Proto', sortable: true, getValue: (r) => r.protocol, render: (r) => <span className="ct-badge ct-badge--info">{r.protocol}</span> },
                  { key: 'proc', header: 'Program', sortable: true, getValue: (r) => r.process_name || '', render: (r) => <ProcessCell c={r} /> },
                  { key: 'src', header: 'Source', render: (r) => <code className="ct-text-xs">{r.src_ip}:{r.src_port}</code> },
                  { key: 'dst', header: 'Destination', render: (r) => <code className="ct-text-xs">{r.dst_ip}:{r.dst_port}</code> },
                  { key: 'iface', header: 'Iface', render: (r) => <span className="ct-text-xs ct-muted">{r.interface_name}</span> },
                  { key: 'state', header: 'State', render: (r) => <span className="ct-text-xs ct-muted">{r.connection_state || r.tcp_flags || '—'}</span> },
                  { key: 'bytes', header: 'Bytes', sortable: true, type: 'number', getValue: (r) => r.byte_count, render: (r) => <span className="ct-mono ct-text-xs">{formatBytes(r.byte_count)}</span> },
                ]}
              />
            </div>
          )}

          {tab === 'intel' && (
            <div role="tabpanel">
              {detail.matched_indicators.length === 0 ? (
                <p className="ct-muted">No public threat feed lists this address or a netblock containing it.</p>
              ) : (
                <ul className="ct-indicator-list">
                  {detail.matched_indicators.map((ind) => (
                    <li key={ind.id}>
                      <div className="ct-row-between">
                        <strong>{ind.source_name}</strong>
                        <SeverityBadge severity={ind.severity} />
                      </div>
                      <div className="ct-text-sm">
                        Indicator <code>{ind.indicator}</code> ({ind.indicator_type}) · category <code>{ind.threat_category}</code>
                        {ind.malware_family ? ` · family ${ind.malware_family}` : ''}
                      </div>
                      <div className="ct-text-xs ct-muted">
                        First seen {formatTimestamp(ind.first_seen)} · last seen {formatTimestamp(ind.last_seen)} · confidence {ind.confidence}%
                        {ind.reference_url && (
                          <>
                            {' '}·{' '}
                            <a href={ind.reference_url} target="_blank" rel="noreferrer">
                              Source <ExternalLink size={11} />
                            </a>
                          </>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
              <p className="ct-text-xs ct-muted ct-mt-sm">
                A feed match reflects historical or community-reported activity (shared hosting, VPNs, compromised hosts) and is not
                proof that current traffic is malicious.
              </p>
            </div>
          )}

          {tab === 'events' && (
            <div role="tabpanel">
              {detail.security_events.length === 0 ? (
                <p className="ct-muted">correlator.rs has raised no security events for this IP.</p>
              ) : (
                <ul className="ct-indicator-list">
                  {detail.security_events.map((ev) => (
                    <li key={ev.id}>
                      <div className="ct-row-between">
                        <strong>{ev.title}</strong>
                        <SeverityBadge severity={ev.severity} />
                      </div>
                      <p className="ct-text-sm">{ev.detection_reason}</p>
                      <small className="ct-muted">
                        {formatTimestamp(ev.created_at)} · confidence {ev.confidence_level} ({ev.confidence_score}%)
                      </small>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {tab === 'route' && (
            <div role="tabpanel">
              {rec.scope === 'global' ? (
                <RouteTracePanel ip={rec.ip} />
              ) : (
                <p className="ct-muted ct-text-sm">{rec.ip} is {rec.scope} scope: it is not announced on the public Internet, so it has no global route.</p>
              )}
            </div>
          )}

          {tab === 'nmap' && (
            <div role="tabpanel">
              <NmapScanPanel ip={rec.ip} isPublic={rec.scope === 'global'} canScan={canWrite} />
            </div>
          )}

          {tab === 'trace' && (
            <div role="tabpanel" className="ct-stack">
              <p className="ct-muted ct-text-sm">
                Every Rust function the backend ran for this investigation, in order, with what it found.{' '}
                <Activity size={12} aria-hidden="true" /> Total {(totalTraceUs / 1000).toFixed(2)} ms.
              </p>
              <ol className="ct-trace">
                {trace.map((s) => (
                  <li key={s.step} className={`ct-trace__step ct-trace__step--${s.status}`}>
                    <div className="ct-trace__head">
                      <span className="ct-trace__num">{s.step}</span>
                      <code className="ct-trace__fn">{s.function}</code>
                      <span className="ct-trace__mod">
                        <FileText size={11} aria-hidden="true" /> {s.module}
                      </span>
                      <StatusDot status={s.status} />
                      <span className="ct-trace__dur">{s.duration_us < 1000 ? `${s.duration_us} µs` : `${(s.duration_us / 1000).toFixed(2)} ms`}</span>
                    </div>
                    <div className="ct-trace__desc">{s.description}</div>
                    <div className="ct-trace__result">
                      <span className="ct-label">Result</span> {s.result}
                    </div>
                  </li>
                ))}
              </ol>
            </div>
          )}
        </div>
      )}
    </ModalDialog>
  );
};
