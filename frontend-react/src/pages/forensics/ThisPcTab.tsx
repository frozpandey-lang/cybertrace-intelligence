import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowDownToLine,
  ArrowUpFromLine,
  Cpu,
  Download,
  Globe2,
  History,
  Network,
  Radar,
  RefreshCw,
  Server,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../../api';
import type {
  ConnectionRecord,
  CountryAnalyticsRow,
  HostIdentity,
  HostTrafficSummary,
  MonitorHealthSnapshot,
  PacketSample,
  PublicIpInfo,
  SecurityEvent,
  TimeFilterState,
} from '../../types';
import { formatBytes, formatTimestamp } from '../../utils/isoCountries';
import { CountryFlag } from '../../components/CountryFlag';
import { EChartBox } from '../../components/EChartBox';
import { WorldThreatMap } from '../../components/WorldThreatMap';
import {
  DataTable,
  EmptyState,
  ErrorBanner,
  LoadingState,
  ModalDialog,
  ReputationBadge,
  RiskMeter,
  SeverityBadge,
} from '../../components/UiPrimitives';
import {
  AXIS_LABEL,
  C_IN,
  C_OUT,
  C_WARN,
  Kpi,
  Provenance,
  SectionHead,
  SPLIT_LINE,
  TOOLTIP_DARK,
  donutOption,
  formatNumber,
  hbarOption,
} from './shared';

type Section = 'overview' | 'hosts' | 'active' | 'sessions' | 'packets' | 'threats';

const LIVE_TF: TimeFilterState = { range: '15m' };

export const ThisPcTab: React.FC<{
  timeFilter: TimeFilterState;
  live: boolean;
  onInvestigateIp: (ip: string) => void;
}> = ({ timeFilter, live, onInvestigateIp }) => {
  const tf = live ? LIVE_TF : timeFilter;
  const [host, setHost] = useState<HostIdentity | null>(null);
  const [publicIp, setPublicIp] = useState<PublicIpInfo | null>(null);
  const [pubErr, setPubErr] = useState<string | null>(null);
  const [pubBusy, setPubBusy] = useState(false);
  const [traffic, setTraffic] = useState<HostTrafficSummary | null>(null);
  const [monitor, setMonitor] = useState<MonitorHealthSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [section, setSection] = useState<Section>('overview');

  const load = useCallback(async () => {
    try {
      setError(null);
      const [h, t, m] = await Promise.all([api.getForensicsHost(), api.getHostTraffic(tf), api.getMonitorStatus()]);
      setHost(h);
      if (h.public_ip) setPublicIp((p) => p ?? h.public_ip);
      setTraffic(t);
      setMonitor(m);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [tf]);

  useEffect(() => {
    void load();
    if (!live) return;
    const id = window.setInterval(() => void load(), 5000);
    return () => window.clearInterval(id);
  }, [load, live]);

  const lookupPublic = async () => {
    setPubBusy(true);
    setPubErr(null);
    try {
      setPublicIp(await api.lookupPublicIp());
    } catch (e) {
      setPubErr((e as Error).message);
    } finally {
      setPubBusy(false);
    }
  };

  const mapRows = useMemo<CountryAnalyticsRow[]>(
    () =>
      (traffic?.countries ?? []).map((c) => ({
        country_iso: c.iso,
        country_name: c.name,
        unique_ips: c.remote_ips,
        total_connections: c.flows,
        inbound_connections: c.bytes_inbound_flows > 0 ? 1 : 0,
        outbound_connections: c.bytes_outbound_flows > 0 ? 1 : 0,
        inbound_bytes: c.bytes_inbound_flows,
        outbound_bytes: c.bytes_outbound_flows,
        total_bytes: c.bytes_inbound_flows + c.bytes_outbound_flows,
        suspicious_ips: 0,
        security_events: 0,
        avg_risk_score: 0,
        top_asns: [],
      })),
    [traffic],
  );

  if (error && !traffic) return <ErrorBanner message={error} onRetry={() => void load()} />;
  if (!traffic || !host) return <LoadingState label="Reading this host's interfaces and observed traffic..." />;

  const localAddrs = host.interfaces.flatMap((i) => i.addresses.map((a) => ({ ...a, iface: i.name, state: i.operstate })));
  const t = traffic.totals;
  const rawCapture = monitor?.capture_mode?.includes('af_packet');

  const sections: Array<[Section, string, React.ReactNode, number | null]> = [
    ['overview', 'Traffic overview', <Activity size={14} key="o" />, null],
    ['hosts', 'Remote hosts', <Globe2 size={14} key="h" />, t.unique_remote_ips],
    ['active', 'Active connections', <Radar size={14} key="a" />, null],
    ['sessions', 'Session history', <History size={14} key="s" />, null],
    ['packets', 'Packets', <Network size={14} key="p" />, null],
    ['threats', 'Suspicious activity', <ShieldAlert size={14} key="t" />, t.suspicious_flows],
  ];

  return (
    <div className="ct-stack">
      {error && <ErrorBanner message={error} />}

      {/* ---------------- Identity ---------------- */}
      <div className="ct-grid ct-grid--2">
        <section className="ct-card">
          <SectionHead title={`This host: ${host.hostname}`} icon={<Server size={16} aria-hidden="true" />}>
            <Provenance kind="observed" source="getifaddrs / sysfs" updated={host.generated_at} />
          </SectionHead>
          <div className="table-wrapper" role="region" aria-label="Local addresses" tabIndex={0}>
            <table className="ct-table">
              <caption className="ct-sr-only">Local interface addresses</caption>
              <thead>
                <tr>
                  <th scope="col">Interface</th>
                  <th scope="col">Local IP</th>
                  <th scope="col">Scope</th>
                  <th scope="col">MAC / state</th>
                </tr>
              </thead>
              <tbody>
                {localAddrs.map((a) => (
                  <tr key={`${a.iface}-${a.ip}`}>
                    <td><code>{a.iface}</code></td>
                    <td>
                      <code>
                        {a.ip}
                        {a.prefix_len != null ? `/${a.prefix_len}` : ''}
                      </code>
                    </td>
                    <td><span className="ct-badge ct-badge--neutral" title={a.scope_description}>{a.scope}</span></td>
                    <td className="ct-text-xs ct-muted">
                      {host.interfaces.find((i) => i.name === a.iface)?.mac || '—'} · {a.state || 'unknown'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <dl className="ct-kv-list ct-mt-sm">
            <dt>Default gateway</dt>
            <dd>{host.default_gateways.length ? host.default_gateways.join(', ') : 'None found in /proc/net/route'}</dd>
            <dt>DNS resolvers</dt>
            <dd>{host.dns_resolvers.length ? host.dns_resolvers.join(', ') : 'None in /etc/resolv.conf'}</dd>
            <dt>Capture mode</dt>
            <dd>
              <code>{monitor?.capture_mode ?? 'unknown'}</code>{' '}
              {!rawCapture && <span className="ct-text-xs ct-muted">(socket telemetry — no packet bodies or headers)</span>}
            </dd>
          </dl>
        </section>

        <section className="ct-card">
          <SectionHead title="Public IP & ISP" icon={<Globe2 size={16} aria-hidden="true" />}>
            {publicIp && <Provenance kind="third_party" source="RIPEstat whats-my-ip" updated={publicIp.fetched_at} />}
            {publicIp && <Provenance kind="estimated" source={publicIp.geo_dataset || 'DB-IP Lite'} />}
          </SectionHead>
          {publicIp ? (
            <>
              <code className="ct-ip-hero">{publicIp.ip}</code>
              <dl className="ct-kv-list ct-mt-sm">
                <dt>ISP / organisation</dt>
                <dd>{publicIp.organization || 'Not in ASN dataset'}</dd>
                <dt>ASN</dt>
                <dd>{publicIp.asn_str || 'unknown'}</dd>
                <dt>Network</dt>
                <dd><code>{publicIp.network_range || 'unknown'}</code></dd>
                <dt>Country (estimated)</dt>
                <dd>
                  <CountryFlag iso={publicIp.country_iso} countryName={publicIp.country_name} showName />
                  {publicIp.city ? ` · ${publicIp.city}` : ''}
                </dd>
              </dl>
              <p className="ct-text-xs ct-muted">{publicIp.geo_note}</p>
              <div className="ct-btn-row">
                <button type="button" className="ct-btn ct-btn--sm" onClick={() => onInvestigateIp(publicIp.ip)}>
                  Inspect this IP
                </button>
                <button type="button" className="ct-btn ct-btn--sm" onClick={() => void lookupPublic()} disabled={pubBusy}>
                  <RefreshCw size={13} className={pubBusy ? 'ct-spin' : ''} /> Refresh
                </button>
              </div>
            </>
          ) : (
            <>
              <p className="ct-text-sm ct-muted">
                This host only knows its local addresses. Finding the public address means asking an outside service which
                address your request came from. Nothing is sent until you click.
              </p>
              <button type="button" className="ct-btn ct-btn--primary ct-btn--sm" onClick={() => void lookupPublic()} disabled={pubBusy}>
                <Globe2 size={14} /> {pubBusy ? 'Asking stat.ripe.net…' : 'Look up public IP (stat.ripe.net)'}
              </button>
            </>
          )}
          {pubErr && <ErrorBanner message={pubErr} />}

          <h4 className="ct-mt-sm">Interface counters</h4>
          <div className="ct-kpi-strip ct-kpi-strip--4">
            <Kpi
              label="Downloaded (rx)"
              value={formatBytes(monitor?.rx_bytes_total ?? 0)}
              sub={`${formatBytes(monitor?.rx_bytes_per_sec ?? 0)}/s now`}
              icon={<ArrowDownToLine size={15} color={C_IN} aria-hidden="true" />}
            />
            <Kpi
              label="Uploaded (tx)"
              value={formatBytes(monitor?.tx_bytes_total ?? 0)}
              sub={`${formatBytes(monitor?.tx_bytes_per_sec ?? 0)}/s now`}
              icon={<ArrowUpFromLine size={15} color={C_OUT} aria-hidden="true" />}
            />
          </div>
          <div className="ct-prov-row ct-mt-xs">
            <Provenance kind="observed" source="kernel /proc/net/dev counters (since interface up)" updated={monitor?.timestamp} />
          </div>
        </section>
      </div>

      {/* ---------------- KPIs ---------------- */}
      <div className="ct-kpi-strip ct-kpi-strip--6">
        <Kpi label="Flows observed" value={formatNumber(t.flows)} sub={`${traffic.range}${traffic.truncated ? ' · newest 20 000 only' : ''}`} icon={<Activity size={15} className="ct-accent" />} />
        <Kpi label="Packets" value={formatNumber(t.packets)} sub="sum of per-flow counts" icon={<Network size={15} className="ct-accent" />} />
        <Kpi label="Inbound-flow bytes" value={formatBytes(t.bytes_inbound_flows)} sub="remote → this host" tone={C_IN} />
        <Kpi label="Outbound-flow bytes" value={formatBytes(t.bytes_outbound_flows)} sub="this host → remote" tone={C_OUT} />
        <Kpi label="Remote IPs" value={formatNumber(t.unique_remote_ips)} sub={`${t.unique_local_ips} local addresses`} icon={<Globe2 size={15} className="ct-accent" />} />
        <Kpi label="Suspicious flows" value={formatNumber(t.suspicious_flows)} sub="feed match or behaviour rule" tone={t.suspicious_flows ? 'var(--ct-crit)' : undefined} icon={<AlertTriangle size={15} color={C_WARN} />} />
      </div>
      <div className="ct-prov-row">
        <Provenance kind="observed" source={`connection_records · ${traffic.capture_modes.join(', ') || 'no capture yet'}`} updated={traffic.generated_at} />
        {traffic.notes.map((n) => (
          <span key={n} className="ct-text-xs ct-muted">{n}</span>
        ))}
      </div>

      <div className="ct-tabs" role="tablist" aria-label="This PC sections">
        {sections.map(([id, label, icon, count]) => (
          <button key={id} type="button" role="tab" aria-selected={section === id} className={`ct-tab ${section === id ? 'is-active' : ''}`} onClick={() => setSection(id)}>
            {icon} {label}
            {count != null && <span className="ct-tab__count">{count}</span>}
          </button>
        ))}
      </div>

      {section === 'overview' && <OverviewSection traffic={traffic} mapRows={mapRows} sensorIso={publicIp?.country_iso ?? null} />}
      {section === 'hosts' && <RemoteHostsSection traffic={traffic} onInvestigateIp={onInvestigateIp} />}
      {section === 'active' && <ActiveConnections live={live} onInvestigateIp={onInvestigateIp} />}
      {section === 'sessions' && <SessionHistory tf={tf} onInvestigateIp={onInvestigateIp} />}
      {section === 'packets' && <PacketsSection rawCapture={!!rawCapture} onInvestigateIp={onInvestigateIp} />}
      {section === 'threats' && <ThreatsSection tf={tf} onInvestigateIp={onInvestigateIp} />}
    </div>
  );
};

// ---------------------------------------------------------------------------------------------

const OverviewSection: React.FC<{ traffic: HostTrafficSummary; mapRows: CountryAnalyticsRow[]; sensorIso: string | null }> = ({
  traffic,
  mapRows,
  sensorIso,
}) => {
  const timeline = useMemo(
    () => ({
      tooltip: { ...TOOLTIP_DARK, trigger: 'axis' },
      legend: { top: 0, textStyle: { color: '#cbd5e1', fontSize: 11 } },
      grid: { left: 8, right: 8, top: 30, bottom: 8, containLabel: true },
      xAxis: { type: 'time', axisLabel: AXIS_LABEL },
      yAxis: [
        { type: 'value', axisLabel: { ...AXIS_LABEL, formatter: (v: number) => formatBytes(v) }, splitLine: SPLIT_LINE },
        { type: 'value', axisLabel: AXIS_LABEL, splitLine: { show: false } },
      ],
      series: [
        { name: 'Inbound-flow bytes', type: 'bar', stack: 'b', itemStyle: { color: C_IN }, data: traffic.timeline.map((b) => [b.t, b.bytes_inbound_flows]) },
        { name: 'Outbound-flow bytes', type: 'bar', stack: 'b', itemStyle: { color: C_OUT }, data: traffic.timeline.map((b) => [b.t, b.bytes_outbound_flows]) },
        { name: 'Flows', type: 'line', yAxisIndex: 1, smooth: true, showSymbol: false, lineStyle: { color: '#f8fafc', width: 1.5 }, itemStyle: { color: '#f8fafc' }, data: traffic.timeline.map((b) => [b.t, b.flows]) },
      ],
    }),
    [traffic],
  );
  const protoEntries = Object.entries(traffic.protocols).map(([k, v]) => [k, v.bytes] as [string, number]);
  const ports = traffic.ports.slice(0, 12);
  const countries = traffic.countries.slice(0, 12);

  if (traffic.totals.flows === 0) {
    return <EmptyState title="No flows in this time range" description="The monitor has not recorded traffic for the selected window yet. Widen the time range or wait for live capture." />;
  }

  return (
    <div className="ct-stack">
      <section className="ct-card">
        <SectionHead title={`Traffic over time (${traffic.timeline_bucket_seconds}s buckets)`} icon={<Activity size={16} />}>
          <Provenance kind="observed" />
        </SectionHead>
        <EChartBox option={timeline} height={280} />
      </section>
      <div className="ct-grid ct-grid--3">
        <section className="ct-card">
          <SectionHead title="Protocols (bytes)" icon={<Cpu size={16} />}>
            <Provenance kind="observed" />
          </SectionHead>
          <EChartBox option={donutOption(protoEntries, formatBytes)} height={260} />
        </section>
        <section className="ct-card">
          <SectionHead title="Top service ports (flows)" icon={<Network size={16} />}>
            <Provenance kind="observed" />
          </SectionHead>
          <EChartBox
            option={hbarOption(
              ports.map((p) => `${p.port}/${p.protocol}${p.service ? ` ${p.service}` : ''}`),
              ports.map((p) => p.flows),
              '#38bdf8',
              (v) => formatNumber(v),
            )}
            height={260}
          />
        </section>
        <section className="ct-card">
          <SectionHead title="Remote countries (flows)" icon={<Globe2 size={16} />}>
            <Provenance kind="estimated" />
          </SectionHead>
          <EChartBox
            option={hbarOption(countries.map((c) => `${c.iso} ${c.name}`), countries.map((c) => c.flows), C_OUT, (v) => formatNumber(v))}
            height={260}
          />
        </section>
      </div>
      <section className="ct-card">
        <SectionHead title="Where this host's traffic went (by registered country of the remote IP)" icon={<Globe2 size={16} />}>
          <Provenance kind="observed" />
          <Provenance kind="estimated" source="DB-IP Lite" />
        </SectionHead>
        <WorldThreatMap countries={mapRows} mode="volume" height={380} sensorIso={sensorIso} />
        <p className="ct-disclaimer">
          Country = the country an IP block is registered to (DB-IP Lite). CDNs, VPNs and anycast make this an estimate, not the
          physical location of a device.{sensorIso ? '' : ' Look up the public IP above to draw flow arcs from this host.'}
        </p>
      </section>
    </div>
  );
};

const RemoteHostsSection: React.FC<{ traffic: HostTrafficSummary; onInvestigateIp: (ip: string) => void }> = ({ traffic, onInvestigateIp }) => {
  const [q, setQ] = useState('');
  const rows = traffic.remote_hosts.filter((h) => {
    const s = q.trim().toLowerCase();
    return !s || h.ip.includes(s) || (h.organization || h.isp || '').toLowerCase().includes(s) || (h.asn_str || '').toLowerCase().includes(s) || (h.country_iso || '').toLowerCase() === s;
  });
  return (
    <section className="ct-card">
      <SectionHead title="Source & destination IPs this host talked to" icon={<Globe2 size={16} />}>
        <Provenance kind="observed" source="flows" />
        <Provenance kind="estimated" source="geo/ASN" />
        <Provenance kind="third_party" source="reputation" />
      </SectionHead>
      <div className="ct-filter-bar">
        <input type="search" className="ct-input" placeholder="Filter by IP, ISP, ASN or ISO code…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter remote hosts" />
        <span className="ct-text-xs ct-muted">Click an IP for its full inspection page.</span>
      </div>
      <DataTable
        caption="Remote hosts observed from this PC"
        rows={rows}
        rowKey={(r) => r.ip}
        columns={[
          {
            key: 'ip',
            header: 'Remote IP',
            sortable: true,
            getValue: (r) => r.ip,
            render: (r) => (
              <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(r.ip)}>
                <CountryFlag iso={r.country_iso} scope={r.scope} />
                <code>{r.ip}</code>
              </button>
            ),
          },
          {
            key: 'isp',
            header: 'ISP / ASN',
            sortable: true,
            getValue: (r) => r.organization || r.isp || '',
            render: (r) => (
              <div>
                <div className="ct-truncate">{r.organization || r.isp || <span className="ct-muted">unknown</span>}</div>
                <div className="ct-text-xs ct-muted">{r.asn_str || '—'}{r.city ? ` · ${r.city}` : ''}</div>
              </div>
            ),
          },
          {
            key: 'dir',
            header: 'In / Out flows',
            sortable: true,
            type: 'number',
            getValue: (r) => r.flows,
            render: (r) => (
              <span>
                <span className="ct-c-in">{r.inbound_flows}↓</span> <span className="ct-c-tx">{r.outbound_flows}↑</span>
              </span>
            ),
          },
          { key: 'bytes', header: 'Bytes', sortable: true, type: 'number', getValue: (r) => r.bytes, render: (r) => formatBytes(r.bytes) },
          { key: 'pk', header: 'Packets', sortable: true, type: 'number', getValue: (r) => r.packets, render: (r) => formatNumber(r.packets) },
          {
            key: 'proto',
            header: 'Protocol / ports',
            render: (r) => (
              <span className="ct-text-xs">
                {r.protocols.join(', ')} · {r.remote_ports.slice(0, 6).join(', ')}
                {r.remote_ports.length > 6 ? '…' : ''}
              </span>
            ),
          },
          { key: 'prog', header: 'Programs', render: (r) => <span className="ct-text-xs">{r.programs.join(', ') || '—'}</span> },
          {
            key: 'rep',
            header: 'Reputation',
            sortable: true,
            getValue: (r) => r.reputation_status || '',
            render: (r) => (r.reputation_status ? <ReputationBadge status={r.reputation_status} /> : <span className="ct-muted">not evaluated</span>),
          },
          { key: 'risk', header: 'Risk', sortable: true, type: 'number', getValue: (r) => r.risk_score, render: (r) => <RiskMeter score={r.risk_score} /> },
          {
            key: 'seen',
            header: 'Last seen',
            sortable: true,
            getValue: (r) => r.last_seen,
            render: (r) => (
              <span className="ct-text-xs" title={`Intel updated ${formatTimestamp(r.intel_last_updated)} · sources: ${r.data_sources.join(', ') || 'none'}`}>
                {formatTimestamp(r.last_seen)}
              </span>
            ),
          },
        ]}
      />
    </section>
  );
};

const ActiveConnections: React.FC<{ live: boolean; onInvestigateIp: (ip: string) => void }> = ({ live, onInvestigateIp }) => {
  const [rows, setRows] = useState<ConnectionRecord[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const load = useCallback(async () => {
    try {
      const data = await api.getConnections({ tf: LIVE_TF, limit: 600 });
      const cutoff = Date.now() - 120_000;
      const latest = new Map<string, ConnectionRecord>();
      for (const r of data) {
        if (new Date(r.observed_at).getTime() < cutoff) continue;
        const k = `${r.protocol}|${r.src_ip}:${r.src_port}|${r.dst_ip}:${r.dst_port}`;
        const prev = latest.get(k);
        if (!prev || prev.observed_at < r.observed_at) latest.set(k, r);
      }
      setRows([...latest.values()]);
      setErr(null);
    } catch (e) {
      setErr((e as Error).message);
    }
  }, []);
  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), live ? 3000 : 10000);
    return () => window.clearInterval(id);
  }, [load, live]);
  if (err) return <ErrorBanner message={err} />;
  if (!rows) return <LoadingState label="Reading active connections..." />;
  return (
    <section className="ct-card">
      <SectionHead title={`Active connections (seen in the last 2 minutes): ${rows.length}`} icon={<Radar size={16} />}>
        <Provenance kind="observed" source="live monitor" updated={new Date().toISOString()} />
      </SectionHead>
      <ConnTable rows={rows} onInvestigateIp={onInvestigateIp} />
    </section>
  );
};

const ConnTable: React.FC<{ rows: ConnectionRecord[]; onInvestigateIp: (ip: string) => void }> = ({ rows, onInvestigateIp }) => (
  <DataTable
    caption="Connection records"
    rows={rows}
    rowKey={(r) => r.id}
    columns={[
      { key: 'ts', header: 'Observed', sortable: true, getValue: (r) => r.observed_at, render: (r) => <span className="ct-text-xs">{formatTimestamp(r.observed_at)}</span> },
      {
        key: 'dir',
        header: 'Dir / Proto',
        sortable: true,
        getValue: (r) => `${r.direction}-${r.protocol}`,
        render: (r) => (
          <span>
            <span className="ct-badge ct-badge--info">{r.protocol}</span> <small className={`ct-dir ct-dir--${r.direction === 'inbound' ? 'in' : r.direction === 'outbound' ? 'out' : 'lan'}`}>{r.direction}</small>
          </span>
        ),
      },
      {
        key: 'src',
        header: 'Source',
        sortable: true,
        getValue: (r) => r.src_ip,
        render: (r) => (
          <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(r.src_ip)}>
            <CountryFlag iso={r.src_country_iso} />
            <code>{r.src_ip}:{r.src_port}</code>
          </button>
        ),
      },
      {
        key: 'dst',
        header: 'Destination',
        sortable: true,
        getValue: (r) => r.dst_ip,
        render: (r) => (
          <div>
            <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(r.dst_ip)}>
              <CountryFlag iso={r.dst_country_iso} />
              <code>{r.dst_ip}:{r.dst_port}</code>
            </button>
            {r.dst_asn && <div className="ct-text-xs ct-muted">{r.dst_asn}</div>}
          </div>
        ),
      },
      { key: 'prog', header: 'Program', sortable: true, getValue: (r) => r.process_name || '', render: (r) => <span className="ct-text-xs">{r.process_name ? `${r.process_name}${r.process_pid ? ` (${r.process_pid})` : ''}` : '—'}</span> },
      {
        key: 'meta',
        header: 'State / DNS',
        render: (r) => <span className="ct-text-xs">{r.dns_qname ? `DNS ${r.dns_qtype ?? ''} ${r.dns_qname}` : r.connection_state || r.tcp_flags || '—'}</span>,
      },
      { key: 'pk', header: 'Pkts', sortable: true, type: 'number', getValue: (r) => r.packet_count, render: (r) => formatNumber(r.packet_count) },
      { key: 'b', header: 'Bytes', sortable: true, type: 'number', getValue: (r) => r.byte_count, render: (r) => formatBytes(r.byte_count) },
      { key: 'risk', header: 'Risk', sortable: true, type: 'number', getValue: (r) => r.risk_score, render: (r) => <RiskMeter score={r.risk_score} /> },
    ]}
  />
);

const SessionHistory: React.FC<{ tf: TimeFilterState; onInvestigateIp: (ip: string) => void }> = ({ tf, onInvestigateIp }) => {
  const [rows, setRows] = useState<ConnectionRecord[] | null>(null);
  const [ip, setIp] = useState('');
  const [protocol, setProtocol] = useState('');
  const [direction, setDirection] = useState('');
  const [country, setCountry] = useState('');
  const [suspicious, setSuspicious] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const h = window.setTimeout(() => {
      api
        .getConnections({ ip: ip || undefined, protocol: protocol || undefined, direction: direction || undefined, country: country || undefined, suspicious_only: suspicious, tf, limit: 1000 })
        .then((d) => !cancelled && (setRows(d), setErr(null)))
        .catch((e: Error) => !cancelled && setErr(e.message));
    }, 250);
    return () => {
      cancelled = true;
      window.clearTimeout(h);
    };
  }, [ip, protocol, direction, country, suspicious, tf]);

  const exportJson = () => {
    const blob = new Blob([JSON.stringify({ exported_at: new Date().toISOString(), source: 'CyberTrace observed connection_records', filter: { ip, protocol, direction, country, suspicious, tf }, rows }, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cybertrace-sessions-${new Date().toISOString().slice(0, 19)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section className="ct-card">
      <SectionHead title="Session history (historical forensics)" icon={<History size={16} />}>
        <Provenance kind="observed" source="connection_records" />
        <button type="button" className="ct-btn ct-btn--sm" onClick={exportJson} disabled={!rows?.length}>
          <Download size={14} /> Export evidence JSON
        </button>
      </SectionHead>
      <div className="ct-filter-bar">
        <input type="search" className="ct-input" placeholder="Exact IP…" value={ip} onChange={(e) => setIp(e.target.value.trim())} aria-label="Filter by IP" />
        <input type="search" className="ct-input ct-input--xs" placeholder="ISO" maxLength={2} value={country} onChange={(e) => setCountry(e.target.value.toUpperCase())} aria-label="Filter by country" />
        <select className="ct-select" value={protocol} onChange={(e) => setProtocol(e.target.value)} aria-label="Protocol">
          <option value="">All protocols</option>
          {['TCP', 'UDP', 'DNS', 'ICMP'].map((p) => <option key={p} value={p}>{p}</option>)}
        </select>
        <select className="ct-select" value={direction} onChange={(e) => setDirection(e.target.value)} aria-label="Direction">
          <option value="">All directions</option>
          <option value="inbound">Inbound</option>
          <option value="outbound">Outbound</option>
          <option value="internal">Internal</option>
        </select>
        <label className="ct-check-label">
          <input type="checkbox" checked={suspicious} onChange={(e) => setSuspicious(e.target.checked)} /> Suspicious only
        </label>
        <span className="ct-text-xs ct-muted">{rows ? `${rows.length} records (max 1000)` : ''}</span>
      </div>
      {err && <ErrorBanner message={err} />}
      {!rows ? <LoadingState label="Reconstructing sessions..." /> : <ConnTable rows={rows} onInvestigateIp={onInvestigateIp} />}
    </section>
  );
};

export const PacketDetail: React.FC<{ packet: PacketSample | null; onClose: () => void; onInvestigateIp: (ip: string) => void }> = ({ packet, onClose, onInvestigateIp }) => (
  <ModalDialog open={!!packet} onClose={onClose} title="Packet detail">
    {packet && (
      <div className="ct-stack">
        <dl className="ct-kv-list">
          <dt>Captured</dt>
          <dd>{packet.captured_at.startsWith('unknown') ? packet.captured_at : formatTimestamp(packet.captured_at)}</dd>
          <dt>Interface / mode</dt>
          <dd><code>{packet.interface_name}</code> · {packet.capture_mode}</dd>
          <dt>Source</dt>
          <dd><button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(packet.src_ip)}><code>{packet.src_ip}:{packet.src_port}</code></button></dd>
          <dt>Destination</dt>
          <dd><button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(packet.dst_ip)}><code>{packet.dst_ip}:{packet.dst_port}</code></button></dd>
          <dt>Protocol</dt>
          <dd>{packet.ip_version} / {packet.protocol}</dd>
          <dt>Frame length</dt>
          <dd>{packet.frame_len} bytes</dd>
          <dt>TTL / hop limit</dt>
          <dd>{packet.ttl_hop_limit ?? '—'}</dd>
          {packet.tcp_flags && (<><dt>TCP flags / seq / window</dt><dd>{packet.tcp_flags} · {packet.tcp_seq ?? '—'} · {packet.tcp_window ?? '—'}</dd></>)}
          {packet.icmp_type != null && (<><dt>ICMP type / code</dt><dd>{packet.icmp_type} / {packet.icmp_code}</dd></>)}
          {packet.dns_query && (<><dt>DNS</dt><dd>{packet.dns_is_response ? 'Response' : 'Query'} {packet.dns_qtype} <code>{packet.dns_query}</code> {packet.dns_rcode ? `[${packet.dns_rcode}]` : ''}</dd></>)}
        </dl>
        <h4>Decoded headers</h4>
        <pre className="ct-code-block">{JSON.stringify(packet.headers, null, 2)}</pre>
        <p className="ct-text-xs ct-muted">Payload bytes are never stored; only header metadata is kept.</p>
      </div>
    )}
  </ModalDialog>
);

export const PacketTable: React.FC<{ rows: PacketSample[]; onSelect: (p: PacketSample) => void }> = ({ rows, onSelect }) => (
  <DataTable
    caption="Packets"
    rows={rows}
    rowKey={(r) => r.id}
    onRowClick={onSelect}
    columns={[
      { key: 't', header: 'Time', sortable: true, getValue: (r) => r.captured_at, render: (r) => <span className="ct-text-xs">{r.captured_at.startsWith('unknown') ? '—' : formatTimestamp(r.captured_at)}</span> },
      { key: 'p', header: 'Proto', sortable: true, getValue: (r) => r.protocol, render: (r) => <span className="ct-badge ct-badge--info">{r.protocol}</span> },
      { key: 's', header: 'Source', sortable: true, getValue: (r) => r.src_ip, render: (r) => <code>{r.src_ip}:{r.src_port}</code> },
      { key: 'd', header: 'Destination', sortable: true, getValue: (r) => r.dst_ip, render: (r) => <code>{r.dst_ip}:{r.dst_port}</code> },
      { key: 'l', header: 'Len', sortable: true, type: 'number', getValue: (r) => r.frame_len, render: (r) => r.frame_len },
      { key: 'ttl', header: 'TTL', sortable: true, type: 'number', getValue: (r) => r.ttl_hop_limit ?? 0, render: (r) => r.ttl_hop_limit ?? '—' },
      { key: 'i', header: 'Info', render: (r) => <span className="ct-text-xs">{r.dns_query ? `${r.dns_is_response ? 'DNS resp' : 'DNS query'} ${r.dns_qtype ?? ''} ${r.dns_query}` : r.tcp_flags ? `[${r.tcp_flags}] seq=${r.tcp_seq ?? '—'} win=${r.tcp_window ?? '—'}` : r.icmp_type != null ? `ICMP ${r.icmp_type}/${r.icmp_code}` : ''}</span> },
    ]}
  />
);

const PacketsSection: React.FC<{ rawCapture: boolean; onInvestigateIp: (ip: string) => void }> = ({ rawCapture, onInvestigateIp }) => {
  const [rows, setRows] = useState<PacketSample[] | null>(null);
  const [sel, setSel] = useState<PacketSample | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    api.getPackets({ limit: 500 }).then(setRows).catch((e: Error) => setErr(e.message));
  }, []);
  return (
    <section className="ct-card">
      <SectionHead title="Packet-level detail" icon={<Network size={16} />}>
        <Provenance kind="observed" source="AF_PACKET samples" />
      </SectionHead>
      {!rawCapture && (
        <div className="ct-notice ct-notice--warn">
          Raw packet capture is off, so the monitor only sees sockets (no packet headers). Enable it with
          <code> sudo setcap cap_net_raw,cap_net_admin=eip backend-rust/target/release/cybertrace-core</code> and restart, or
          import a PCAP file in the <strong>PCAP Import</strong> tab. Samples below (if any) are from earlier raw-capture runs.
        </div>
      )}
      {err && <ErrorBanner message={err} />}
      {!rows ? (
        <LoadingState label="Loading packet samples..." />
      ) : rows.length === 0 ? (
        <EmptyState title="No packet samples stored" description="Packet samples appear only when raw capture is enabled." />
      ) : (
        <PacketTable rows={rows} onSelect={setSel} />
      )}
      <PacketDetail packet={sel} onClose={() => setSel(null)} onInvestigateIp={onInvestigateIp} />
    </section>
  );
};

const ThreatsSection: React.FC<{ tf: TimeFilterState; onInvestigateIp: (ip: string) => void }> = ({ tf, onInvestigateIp }) => {
  const [events, setEvents] = useState<SecurityEvent[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    api.getSecurityEvents({ tf, limit: 200 }).then(setEvents).catch((e: Error) => setErr(e.message));
  }, [tf]);
  if (err) return <ErrorBanner message={err} />;
  if (!events) return <LoadingState label="Loading detections..." />;
  if (!events.length) return <EmptyState title="No suspicious activity detected" description="No security events were raised for this host in the selected time range." />;
  return (
    <section className="ct-card">
      <SectionHead title="Suspicious activity & threat severity" icon={<ShieldAlert size={16} />}>
        <Provenance kind="observed" source="correlator" />
        <Provenance kind="third_party" source="matched feeds" />
      </SectionHead>
      <DataTable
        caption="Security events for this host"
        rows={events}
        rowKey={(r) => r.id}
        columns={[
          { key: 't', header: 'Raised', sortable: true, getValue: (r) => r.created_at, render: (r) => <span className="ct-text-xs">{formatTimestamp(r.created_at)}</span> },
          { key: 's', header: 'Severity', sortable: true, getValue: (r) => r.severity, render: (r) => <SeverityBadge severity={r.severity} /> },
          { key: 'ti', header: 'Detection', render: (r) => (<div><strong className="ct-text-sm">{r.title}</strong><div className="ct-text-xs ct-muted">{r.detection_reason}</div></div>) },
          {
            key: 'ip',
            header: 'IP',
            sortable: true,
            getValue: (r) => r.primary_ip,
            render: (r) => (
              <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(r.primary_ip)}>
                <CountryFlag iso={r.country_iso} />
                <code>{r.primary_ip}</code>
              </button>
            ),
          },
          { key: 'c', header: 'Confidence', sortable: true, type: 'number', getValue: (r) => r.confidence_score, render: (r) => <span className="ct-text-xs">{r.confidence_level} ({r.confidence_score})</span> },
          { key: 'src', header: 'Evidence sources', render: (r) => <span className="ct-text-xs">{r.matched_sources.map((m) => m.source_name).join(', ') || 'behavioural rule (observed)'}</span> },
          { key: 'st', header: 'Status', sortable: true, getValue: (r) => r.status, render: (r) => <span className="ct-badge ct-badge--neutral">{r.status}</span> },
        ]}
      />
    </section>
  );
};
