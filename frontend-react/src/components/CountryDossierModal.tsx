import React, { useEffect, useMemo, useState } from 'react';
import { Building2, Cpu, Globe2, Info, Network, RefreshCw, Search, Server, Siren, Target } from 'lucide-react';
import { api } from '../api';
import type { ConnectionRecord, CountryActivity, LocalTarget, RemoteHostActivity, TimeFilterState } from '../types';
import { formatBytes, formatTimestamp } from '../utils/isoCountries';
import { CountryFlag } from './CountryFlag';
import { DataTable, ErrorBanner, LoadingState, ModalDialog, ReputationBadge, RiskMeter, SeverityBadge } from './UiPrimitives';
import { DirectionBadge, ProcessCell } from '../pages/LiveNetworkMonitoringPage';

type TabId = 'hosts' | 'targets' | 'programs' | 'asns' | 'events' | 'flows';

const programText = (p: { name: string | null; pid: number | null; user: string | null }) =>
  `${p.name || 'other user'}${p.pid ? ` (pid ${p.pid})` : ''}${p.user ? ` · ${p.user}` : ''}`;

const RemoteHostDetail: React.FC<{ h: RemoteHostActivity; onInvestigateIp: (ip: string) => void }> = ({ h, onInvestigateIp }) => (
  <div className="ct-card ct-card--inner ct-host-detail">
    <div className="ct-row-between ct-wrap">
      <div>
        <code className="ct-ip-hero ct-ip-hero--sm">{h.ip}</code>
        <div className="ct-host-detail__name">
          <Server size={13} aria-hidden="true" /> {h.reverse_dns || 'No reverse-DNS (PTR) name published'}
        </div>
      </div>
      <div className="ct-btn-row">
        {h.reputation_status && <ReputationBadge status={h.reputation_status} />}
        <RiskMeter score={h.risk_score} />
        <button type="button" className="ct-btn ct-btn--sm ct-btn--primary" onClick={() => onInvestigateIp(h.ip)}>
          <Search size={13} /> Full investigation
        </button>
      </div>
    </div>
    <dl className="ct-field-list ct-field-list--2col">
      <div className="ct-field"><dt>Organisation<small>Operator of the announcing ASN</small></dt><dd>{h.organization || '—'}</dd></div>
      <div className="ct-field"><dt>ASN / network<small>From the DB-IP Lite ASN MMDB</small></dt><dd>{h.asn_str || '—'} · <code>{h.network_range || '—'}</code></dd></div>
      <div className="ct-field"><dt>Services<small>Well-known service of the port in use</small></dt><dd>{h.services.join(', ') || '—'}</dd></div>
      <div className="ct-field"><dt>Remote ports<small>Ports on the remote host</small></dt><dd>{h.remote_ports.join(', ') || '—'}</dd></div>
      <div className="ct-field"><dt>Local endpoints<small>IP:port on this PC it talked to</small></dt><dd><code className="ct-break">{h.local_endpoints.join('  ') || '—'}</code></dd></div>
      <div className="ct-field"><dt>Programs<small>Program on this PC owning the socket</small></dt><dd>{h.programs.map(programText).join(', ') || '—'}</dd></div>
      <div className="ct-field"><dt>Flows<small>Inbound = remote opened the connection</small></dt><dd>{h.flows} ({h.inbound_flows} in · {h.outbound_flows} out) · {formatBytes(h.bytes)}</dd></div>
      <div className="ct-field"><dt>Threat intel / events<small>Feed matches and correlated events</small></dt><dd>{h.threat_match_count} feed match(es) · {h.security_events} event(s)</dd></div>
      <div className="ct-field"><dt>First / last seen<small>Within the selected window</small></dt><dd>{formatTimestamp(h.first_seen)} → {formatTimestamp(h.last_seen)}</dd></div>
    </dl>
  </div>
);

export const CountryDossierModal: React.FC<{
  iso: string | null;
  timeFilter: TimeFilterState;
  onClose: () => void;
  onInvestigateIp: (ip: string) => void;
}> = ({ iso, timeFilter, onClose, onInvestigateIp }) => {
  const [data, setData] = useState<CountryActivity | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<TabId>('hosts');
  const [selectedHost, setSelectedHost] = useState<RemoteHostActivity | null>(null);
  const [search, setSearch] = useState('');
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    if (!iso) {
      setData(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    api
      .getCountryActivity(iso, timeFilter)
      .then((d) => {
        if (cancelled) return;
        setData(d);
        setSelectedHost((prev) => (prev ? d.remote_hosts.find((h) => h.ip === prev.ip) || null : null));
      })
      .catch((e: Error) => !cancelled && setError(e.message))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [iso, timeFilter, reloadKey]);

  useEffect(() => {
    setTab('hosts');
    setSelectedHost(null);
    setSearch('');
  }, [iso]);

  const hosts = useMemo(() => {
    if (!data) return [];
    const q = search.trim().toLowerCase();
    if (!q) return data.remote_hosts;
    return data.remote_hosts.filter((h) =>
      [h.ip, h.reverse_dns, h.organization, h.asn_str, ...h.services, ...h.local_endpoints, ...h.programs.map((p) => p.name)]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
        .includes(q),
    );
  }, [data, search]);

  const s = data?.summary;
  const tabs: Array<[TabId, string, React.ReactNode, number]> = data
    ? [
        ['hosts', 'Remote hosts', <Server size={14} key="h" />, data.remote_hosts.length],
        ['targets', 'Targets on this PC (inbound)', <Target size={14} key="t" />, data.inbound_targets.length],
        ['programs', 'Programs', <Cpu size={14} key="p" />, data.programs.length],
        ['asns', 'Networks (ASN)', <Building2 size={14} key="a" />, data.asns.length],
        ['events', 'Security events', <Siren size={14} key="e" />, data.security_events.length],
        ['flows', 'Flow log', <Network size={14} key="f" />, data.flows.length],
      ]
    : [];

  return (
    <ModalDialog open={Boolean(iso)} onClose={onClose} title={iso ? `Country dossier — ${data?.country_name || iso}` : 'Country dossier'} wide>
      {loading && !data && <LoadingState label="Correlating flows, reverse DNS, programs and events..." />}
      {error && <ErrorBanner message={error} onRetry={() => setReloadKey((k) => k + 1)} />}
      {data && s && (
        <div className="ct-dossier">
          <div className="ct-dossier__top">
            <div className="ct-dossier__identity">
              <div className="ct-dossier__ip-row">
                <CountryFlag iso={data.country_iso} countryName={data.country_name} showName size="lg" />
                <span className="ct-badge ct-badge--info">window {data.range}</span>
              </div>
              <div className="ct-muted ct-text-sm">
                Traffic observed from <strong>{data.local_hostname}</strong> · {s.first_seen ? `${formatTimestamp(s.first_seen)} → ${formatTimestamp(s.last_seen)}` : 'no flows in window'}
              </div>
            </div>
            <button type="button" className="ct-btn ct-btn--sm" onClick={() => setReloadKey((k) => k + 1)} disabled={loading}>
              <RefreshCw size={13} className={loading ? 'ct-spin' : ''} /> Refresh
            </button>
          </div>

          <div className="ct-kpi-strip ct-kpi-strip--6">
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">Remote IPs</span><strong className="ct-kpi-card__val">{s.remote_ips}</strong><small className="ct-muted">{s.suspicious_ips} suspicious</small></div>
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">Flows</span><strong className="ct-kpi-card__val">{s.flows.toLocaleString()}</strong><small className="ct-muted">{s.outbound_flows} out · {s.inbound_flows} in</small></div>
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">Traffic volume</span><strong className="ct-kpi-card__val ct-text-md">{formatBytes(s.bytes_in + s.bytes_out)}</strong><small className="ct-muted">in-flows {formatBytes(s.bytes_in)} · out-flows {formatBytes(s.bytes_out)}</small></div>
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">Networks</span><strong className="ct-kpi-card__val">{s.asns}</strong><small className="ct-muted">distinct ASNs</small></div>
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">Programs</span><strong className="ct-kpi-card__val">{s.programs}</strong><small className="ct-muted">on this PC</small></div>
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">Security events</span><strong className={`ct-kpi-card__val ${s.security_events > 0 ? 'ct-c-crit' : ''}`}>{s.security_events}</strong><small className="ct-muted">correlated alerts</small></div>
          </div>

          <div className="ct-notice">
            <Info size={15} aria-hidden="true" />
            <span className="ct-text-xs">{data.attribution_note}</span>
          </div>

          <div className="ct-tabs" role="tablist" aria-label="Country dossier sections">
            {tabs.map(([id, label, icon, count]) => (
              <button key={id} type="button" role="tab" aria-selected={tab === id} className={`ct-tab ${tab === id ? 'is-active' : ''}`} onClick={() => setTab(id)}>
                {icon}
                {label}
                <span className="ct-tab__count">{count}</span>
              </button>
            ))}
          </div>

          {tab === 'hosts' && (
            <div className="ct-stack" role="tabpanel">
              <div className="ct-search-input ct-search-input--wide">
                <Search size={14} aria-hidden="true" />
                <input className="ct-input" placeholder="Filter by IP, hostname, organisation, service, program…" aria-label="Filter remote hosts" value={search} onChange={(e) => setSearch(e.target.value)} />
              </div>
              {selectedHost && <RemoteHostDetail h={selectedHost} onInvestigateIp={onInvestigateIp} />}
              <DataTable<RemoteHostActivity>
                caption={`Remote hosts in ${data.country_name}`}
                rows={hosts}
                rowKey={(h) => h.ip}
                selectedKey={selectedHost?.ip ?? null}
                onRowClick={(h) => setSelectedHost(h)}
                emptyTitle="No hosts observed"
                emptyDescription="No traffic with this country in the selected window."
                columns={[
                  { key: 'ip', header: 'Remote IP', sortable: true, getValue: (h) => h.ip, render: (h) => <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(h.ip)}><code>{h.ip}</code></button> },
                  { key: 'host', header: 'Hostname (PTR)', sortable: true, getValue: (h) => h.reverse_dns || '', render: (h) => <span className="ct-text-xs ct-break">{h.reverse_dns || <span className="ct-muted">—</span>}</span> },
                  { key: 'org', header: 'Organisation / ASN', sortable: true, getValue: (h) => h.organization || '', render: (h) => <span className="ct-text-xs">{h.organization || '—'}<br /><span className="ct-muted">{h.asn_str || ''}</span></span> },
                  { key: 'svc', header: 'Service', render: (h) => <span className="ct-text-xs">{h.services.join(', ') || h.remote_ports.slice(0, 3).join(', ') || '—'}</span> },
                  { key: 'local', header: 'This PC (IP:port)', render: (h) => <code className="ct-text-xs">{h.local_endpoints.slice(0, 2).join(' ')}{h.local_endpoints.length > 2 ? ` +${h.local_endpoints.length - 2}` : ''}</code> },
                  { key: 'prog', header: 'Program', render: (h) => <span className="ct-text-xs">{h.programs.slice(0, 2).map((p) => p.name || 'other user').join(', ') || '—'}</span> },
                  { key: 'flows', header: 'Flows', sortable: true, type: 'number', getValue: (h) => h.flows, render: (h) => <span className="ct-mono ct-text-xs">{h.flows} <span className="ct-muted">({h.inbound_flows}↓ {h.outbound_flows}↑)</span></span> },
                  { key: 'bytes', header: 'Bytes', sortable: true, type: 'number', getValue: (h) => h.bytes, render: (h) => <span className="ct-mono ct-text-xs">{formatBytes(h.bytes)}</span> },
                  { key: 'last', header: 'Last seen', sortable: true, getValue: (h) => h.last_seen, render: (h) => <span className="ct-text-xs">{formatTimestamp(h.last_seen)}</span> },
                  { key: 'risk', header: 'Risk', sortable: true, type: 'number', getValue: (h) => h.risk_score, render: (h) => <RiskMeter score={h.risk_score} /> },
                ]}
              />
            </div>
          )}

          {tab === 'targets' && (
            <div className="ct-stack" role="tabpanel">
              <p className="ct-muted ct-text-sm">
                Local IP:port on this PC that hosts in {data.country_name} connected <em>to</em> (inbound). Outbound browsing is under Remote hosts.
              </p>
              <DataTable<LocalTarget>
                caption="Inbound targets"
                rows={data.inbound_targets}
                rowKey={(t) => `${t.local_ip}:${t.local_port}`}
                emptyTitle="No inbound connections"
                emptyDescription={`No host in ${data.country_name} opened a connection to this PC in the window.`}
                columns={[
                  { key: 'ep', header: 'Target on this PC', sortable: true, getValue: (t) => `${t.local_ip}:${t.local_port}`, render: (t) => <code>{t.local_ip}:{t.local_port}</code> },
                  { key: 'svc', header: 'Service', render: (t) => <span className="ct-text-xs">{t.service || 'unregistered port'}</span> },
                  { key: 'prog', header: 'Listening program', render: (t) => <span className="ct-text-xs">{t.program ? programText(t.program) : '—'}</span> },
                  { key: 'src', header: 'Remote sources', render: (t) => (
                    <span className="ct-text-xs">
                      {t.remote_ips.slice(0, 4).map((ip) => (
                        <button key={ip} type="button" className="ct-ip-link" onClick={() => onInvestigateIp(ip)}><code>{ip}</code></button>
                      ))}
                      {t.remote_ips.length > 4 ? ` +${t.remote_ips.length - 4}` : ''}
                    </span>
                  ) },
                  { key: 'flows', header: 'Flows', sortable: true, type: 'number', getValue: (t) => t.flows, render: (t) => <span className="ct-mono ct-text-xs">{t.flows}</span> },
                  { key: 'bytes', header: 'Bytes', sortable: true, type: 'number', getValue: (t) => t.bytes, render: (t) => <span className="ct-mono ct-text-xs">{formatBytes(t.bytes)}</span> },
                  { key: 'seen', header: 'First → last', render: (t) => <span className="ct-text-xs">{formatTimestamp(t.first_seen)} → {formatTimestamp(t.last_seen)}</span> },
                ]}
              />
            </div>
          )}

          {tab === 'programs' && (
            <div role="tabpanel">
              <DataTable
                caption="Programs"
                rows={data.programs}
                rowKey={(p) => `${p.program.name}-${p.program.pid}-${p.program.user}`}
                emptyTitle="No program attribution"
                emptyDescription="Process attribution needs the kernel socket monitor."
                columns={[
                  { key: 'n', header: 'Program', sortable: true, getValue: (p) => p.program.name || '', render: (p) => <span><Cpu size={12} /> <strong>{p.program.name || 'other user'}</strong></span> },
                  { key: 'pid', header: 'PID', render: (p) => <span className="ct-mono ct-text-xs">{p.program.pid ?? '—'}</span> },
                  { key: 'u', header: 'User', render: (p) => <span className="ct-text-xs">{p.program.user || '—'}</span> },
                  { key: 'exe', header: 'Executable', render: (p) => <code className="ct-text-xs ct-break">{p.program.exe || '—'}</code> },
                  { key: 'ips', header: 'Remote IPs', sortable: true, type: 'number', getValue: (p) => p.remote_ips, render: (p) => <span className="ct-mono ct-text-xs">{p.remote_ips}</span> },
                  { key: 'f', header: 'Flows', sortable: true, type: 'number', getValue: (p) => p.flows, render: (p) => <span className="ct-mono ct-text-xs">{p.flows}</span> },
                  { key: 'b', header: 'Bytes', sortable: true, type: 'number', getValue: (p) => p.bytes, render: (p) => <span className="ct-mono ct-text-xs">{formatBytes(p.bytes)}</span> },
                ]}
              />
            </div>
          )}

          {tab === 'asns' && (
            <div role="tabpanel">
              <DataTable
                caption="Networks"
                rows={data.asns}
                rowKey={(a) => a.asn_str}
                columns={[
                  { key: 'a', header: 'ASN', sortable: true, getValue: (a) => a.asn_str, render: (a) => <code>{a.asn_str}</code> },
                  { key: 'o', header: 'Organisation', sortable: true, getValue: (a) => a.organization || '', render: (a) => <span><Globe2 size={12} /> {a.organization || '—'}</span> },
                  { key: 'i', header: 'Remote IPs', sortable: true, type: 'number', getValue: (a) => a.remote_ips, render: (a) => <span className="ct-mono">{a.remote_ips}</span> },
                  { key: 'f', header: 'Flows', sortable: true, type: 'number', getValue: (a) => a.flows, render: (a) => <span className="ct-mono">{a.flows}</span> },
                  { key: 'b', header: 'Bytes', sortable: true, type: 'number', getValue: (a) => a.bytes, render: (a) => <span className="ct-mono">{formatBytes(a.bytes)}</span> },
                ]}
              />
            </div>
          )}

          {tab === 'events' && (
            <div role="tabpanel">
              {data.security_events.length === 0 ? (
                <p className="ct-muted">No security events attributed to {data.country_name} in this window.</p>
              ) : (
                <ul className="ct-indicator-list">
                  {data.security_events.map((ev) => (
                    <li key={ev.id}>
                      <div className="ct-row-between">
                        <strong>{ev.title}</strong>
                        <SeverityBadge severity={ev.severity} />
                      </div>
                      <div className="ct-text-sm">
                        <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(ev.primary_ip)}><code>{ev.primary_ip}</code></button>
                        {ev.peer_ip ? <> ↔ <code>{ev.peer_ip}</code></> : null}
                        {ev.dst_port ? ` · port ${ev.dst_port}` : ''} {ev.protocol ? ` · ${ev.protocol}` : ''} {ev.direction ? ` · ${ev.direction}` : ''}
                      </div>
                      <p className="ct-text-sm">{ev.detection_reason}</p>
                      {ev.recommended_steps.length > 0 && (
                        <ul className="ct-compact-list ct-text-xs">
                          {ev.recommended_steps.map((r, i) => <li key={i}>{r}</li>)}
                        </ul>
                      )}
                      <small className="ct-muted">{formatTimestamp(ev.created_at)} · {ev.status} · confidence {ev.confidence_level} ({ev.confidence_score}%)</small>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {tab === 'flows' && (
            <div role="tabpanel">
              <DataTable<ConnectionRecord>
                caption="Flow log"
                rows={data.flows}
                rowKey={(r) => r.id}
                columns={[
                  { key: 'ts', header: 'Time', sortable: true, getValue: (r) => r.observed_at, render: (r) => <span className="ct-text-xs ct-mono">{formatTimestamp(r.observed_at)}</span> },
                  { key: 'dir', header: 'Dir', sortable: true, getValue: (r) => r.direction, render: (r) => <DirectionBadge direction={r.direction} /> },
                  { key: 'proto', header: 'Proto', render: (r) => <span className="ct-badge ct-badge--info">{r.protocol}</span> },
                  { key: 'proc', header: 'Program', sortable: true, getValue: (r) => r.process_name || '', render: (r) => <ProcessCell c={r} /> },
                  { key: 'src', header: 'Source', render: (r) => <code className="ct-text-xs">{r.src_ip}:{r.src_port}</code> },
                  { key: 'dst', header: 'Destination', render: (r) => <code className="ct-text-xs">{r.dst_ip}:{r.dst_port}</code> },
                  { key: 'state', header: 'State', render: (r) => <span className="ct-text-xs ct-muted">{r.connection_state || '—'}</span> },
                  { key: 'bytes', header: 'Bytes', sortable: true, type: 'number', getValue: (r) => r.byte_count, render: (r) => <span className="ct-mono ct-text-xs">{formatBytes(r.byte_count)}</span> },
                  { key: 'risk', header: 'Risk', sortable: true, type: 'number', getValue: (r) => r.risk_score, render: (r) => <RiskMeter score={r.risk_score} /> },
                ]}
              />
            </div>
          )}
        </div>
      )}
    </ModalDialog>
  );
};
