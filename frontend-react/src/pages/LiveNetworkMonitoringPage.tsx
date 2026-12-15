import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowDownLeft,
  ArrowLeftRight,
  ArrowUpRight,
  Cpu,
  Pause,
  Play,
  Radio,
  Search,
  X,
} from 'lucide-react';
import { api } from '../api';
import type {
  ConnectionRecord,
  MonitorHealthSnapshot,
  ThroughputPoint,
} from '../types';
import { formatBytes, formatTimestamp } from '../utils/isoCountries';
import { CountryFlag } from '../components/CountryFlag';
import { EChartBox } from '../components/EChartBox';
import { DataTable, ErrorBanner, RiskMeter } from '../components/UiPrimitives';
import { GlobalInternetLive } from './GlobalInternetLive';
import { CountryLiveMonitor } from '../components/CountryLiveMonitor';
import { CountryInternetView } from '../components/CountryInternetView';
import { LanDevicesView } from '../components/LanDevicesView';

const MAX_ROWS = 500;

function rate(bytesPerSec?: number): string {
  if (bytesPerSec === undefined) return '—';
  return `${formatBytes(Math.round(bytesPerSec))}/s`;
}

function processLabel(c: ConnectionRecord): string {
  if (c.process_name) return c.process_name;
  if (c.process_user) return `uid ${c.process_user}`;
  return '';
}

export const DirectionBadge: React.FC<{ direction: string }> = ({ direction }) => {
  const meta: Record<string, { icon: React.ReactNode; label: string; cls: string }> = {
    inbound: { icon: <ArrowDownLeft size={12} />, label: 'IN', cls: 'ct-dir--in' },
    outbound: { icon: <ArrowUpRight size={12} />, label: 'OUT', cls: 'ct-dir--out' },
    internal: { icon: <ArrowLeftRight size={12} />, label: 'LAN', cls: 'ct-dir--lan' },
  };
  const m = meta[direction] || { icon: <ArrowLeftRight size={12} />, label: direction.toUpperCase(), cls: 'ct-dir--lan' };
  return (
    <span className={`ct-dir ${m.cls}`} title={`Direction: ${direction}`}>
      {m.icon}
      {m.label}
    </span>
  );
};

export const ProcessCell: React.FC<{ c: ConnectionRecord }> = ({ c }) => {
  if (!c.process_name && !c.process_user) {
    return <span className="ct-muted ct-text-xs">—</span>;
  }
  return (
    <span className="ct-proc" title={c.process_exe || c.process_cmdline || undefined}>
      <Cpu size={12} aria-hidden="true" />
      <span className="ct-proc__name">{c.process_name || 'other user'}</span>
      <span className="ct-proc__meta">
        {c.process_pid ? `pid ${c.process_pid}` : 'pid hidden'}
        {c.process_user ? ` · ${c.process_user}` : ''}
      </span>
    </span>
  );
};

const FIELD_HELP: Array<[keyof ConnectionRecord, string, string]> = [
  ['observed_at', 'Observed at', 'When the Rust monitor sampled this flow (UTC, 1-second resolution).'],
  ['interface_name', 'Interface', 'Network interface whose address the local socket uses.'],
  ['capture_mode', 'Capture mode', 'socket_diag = kernel NETLINK_SOCK_DIAG counters; af_packet = raw wire capture; proc_net = /proc/net tables.'],
  ['direction', 'Direction', 'inbound: remote host connected to a listening port here; outbound: this host opened the connection; internal: both ends private.'],
  ['protocol', 'Protocol', 'Transport protocol (DNS when either port is 53).'],
  ['ip_version', 'IP version', 'IPv4 or IPv6.'],
  ['connection_state', 'Socket state', 'Kernel TCP state (ESTABLISHED, TIME_WAIT, …) or UDP_CONNECTED.'],
  ['packet_count', 'Segments (interval)', 'TCP segments sent + received during this sampling interval.'],
  ['byte_count', 'Bytes (interval)', 'Bytes acknowledged + received during this sampling interval (kernel tcp_info).'],
  ['risk_score', 'Risk score', 'Remote endpoint risk 0-100 from intel.rs (feeds, policies, behaviour).'],
  ['is_suspicious', 'Suspicious', 'True when risk ≥ 30 or the behaviour detector flagged the flow.'],
  ['tcp_flags', 'TCP flags', 'Flags seen on the wire (raw capture mode only).'],
  ['dns_qname', 'DNS query', 'Query name parsed from the DNS wire payload (raw capture mode only).'],
];

const FlowDetail: React.FC<{
  flow: ConnectionRecord;
  onClose: () => void;
  onInvestigateIp: (ip: string) => void;
}> = ({ flow, onClose, onInvestigateIp }) => {
  const localIsSrc = flow.direction !== 'inbound';
  const remoteIp = localIsSrc ? flow.dst_ip : flow.src_ip;
  return (
    <aside className="ct-card ct-flow-detail" aria-label="Flow details">
      <div className="ct-row-between">
        <h3>Flow details</h3>
        <button type="button" className="ct-icon-btn" onClick={onClose} aria-label="Close flow details">
          <X size={16} />
        </button>
      </div>

      <div className="ct-flow-path">
        <div className="ct-flow-path__end">
          <span className="ct-label">{localIsSrc ? 'Local (this PC)' : 'Remote'}</span>
          <code>
            {flow.src_ip}:{flow.src_port}
          </code>
          <CountryFlag iso={flow.src_country_iso} />
          {flow.src_asn && <small className="ct-muted">{flow.src_asn}</small>}
        </div>
        <div className="ct-flow-path__arrow">
          <DirectionBadge direction={flow.direction} />
          <span className="ct-badge ct-badge--info">{flow.protocol}</span>
        </div>
        <div className="ct-flow-path__end">
          <span className="ct-label">{localIsSrc ? 'Remote' : 'Local (this PC)'}</span>
          <code>
            {flow.dst_ip}:{flow.dst_port}
          </code>
          <CountryFlag iso={flow.dst_country_iso} />
          {flow.dst_asn && <small className="ct-muted">{flow.dst_asn}</small>}
        </div>
      </div>

      <h4>Local program</h4>
      {flow.process_name || flow.process_user ? (
        <dl className="ct-kv-list">
          <div>
            <dt>Program</dt>
            <dd>{flow.process_name || 'Owned by another user (run as root to resolve)'}</dd>
          </div>
          <div>
            <dt>PID</dt>
            <dd>{flow.process_pid ?? '—'}</dd>
          </div>
          <div>
            <dt>User</dt>
            <dd>{flow.process_user || '—'}</dd>
          </div>
          <div>
            <dt>Executable</dt>
            <dd>
              <code className="ct-break">{flow.process_exe || '—'}</code>
            </dd>
          </div>
          <div>
            <dt>Command line</dt>
            <dd>
              <code className="ct-break">{flow.process_cmdline || '—'}</code>
            </dd>
          </div>
        </dl>
      ) : (
        <p className="ct-muted ct-text-sm">
          No process attribution: this capture mode does not expose socket owners.
        </p>
      )}

      <h4>All fields</h4>
      <dl className="ct-kv-list ct-kv-list--help">
        {FIELD_HELP.map(([key, label, help]) => {
          const v = flow[key];
          if (v === null || v === undefined || v === '') return null;
          let shown: React.ReactNode = String(v);
          if (key === 'observed_at') shown = formatTimestamp(String(v));
          if (key === 'byte_count') shown = `${formatBytes(Number(v))} (${Number(v).toLocaleString()} B)`;
          if (key === 'risk_score') shown = <RiskMeter score={Number(v)} />;
          return (
            <div key={key}>
              <dt>
                {label}
                <small>{help}</small>
              </dt>
              <dd>{shown}</dd>
            </div>
          );
        })}
      </dl>

      <button type="button" className="ct-btn ct-btn--primary ct-mt-sm" onClick={() => onInvestigateIp(remoteIp)}>
        <Search size={14} /> Investigate {remoteIp}
      </button>
    </aside>
  );
};

const ThisPcLiveMonitoring: React.FC<{
  liveConnections: ConnectionRecord[];
  monitorHealth: MonitorHealthSnapshot | null;
  onInvestigateIp: (ip: string) => void;
}> = ({ liveConnections, monitorHealth: streamedHealth, onInvestigateIp }) => {
  const [paused, setPaused] = useState(false);
  const [intervalMs, setIntervalMs] = useState(1000);
  const [protoFilter, setProtoFilter] = useState('');
  const [dirFilter, setDirFilter] = useState('');
  const [search, setSearch] = useState('');
  const [flows, setFlows] = useState<ConnectionRecord[]>([]);
  const [health, setHealth] = useState<MonitorHealthSnapshot | null>(streamedHealth);
  const [series, setSeries] = useState<ThroughputPoint[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [lastFetch, setLastFetch] = useState<Date | null>(null);
  const [selected, setSelected] = useState<ConnectionRecord | null>(null);
  const seenIds = useRef<Set<string>>(new Set());
  const [freshIds, setFreshIds] = useState<Set<string>>(new Set());
  const inFlight = useRef(false);

  const poll = useCallback(async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    try {
      const [status, rows, tp] = await Promise.all([
        api.getMonitorStatus(),
        api.getConnections({ limit: MAX_ROWS }),
        api.getMonitorThroughput(120),
      ]);
      setHealth(status);
      setSeries(tp);
      const fresh = new Set<string>();
      if (seenIds.current.size > 0) {
        for (const r of rows) if (!seenIds.current.has(r.id)) fresh.add(r.id);
      }
      seenIds.current = new Set(rows.map((r) => r.id));
      setFreshIds(fresh);
      setFlows(rows);
      setLastFetch(new Date());
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      inFlight.current = false;
    }
  }, []);

  useEffect(() => {
    void poll();
    if (paused) return;
    const id = window.setInterval(() => void poll(), intervalMs);
    return () => window.clearInterval(id);
  }, [poll, paused, intervalMs]);

  // Flows pushed over SSE between polls appear immediately.
  const merged = useMemo(() => {
    const source = paused ? flows : [...liveConnections, ...flows];
    const seen = new Set<string>();
    const out: ConnectionRecord[] = [];
    const q = search.trim().toLowerCase();
    for (const c of source) {
      if (seen.has(c.id)) continue;
      seen.add(c.id);
      if (protoFilter && c.protocol !== protoFilter) continue;
      if (dirFilter && c.direction !== dirFilter) continue;
      if (q) {
        const hay = [
          c.src_ip, c.dst_ip, String(c.src_port), String(c.dst_port), c.process_name, c.process_user,
          c.process_exe, c.dns_qname, c.src_asn, c.dst_asn, c.src_country_iso, c.dst_country_iso, c.protocol,
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) continue;
      }
      out.push(c);
      if (out.length >= MAX_ROWS) break;
    }
    return out;
  }, [paused, liveConnections, flows, protoFilter, dirFilter, search]);

  const topPrograms = useMemo(() => {
    const m = new Map<string, { name: string; pid: number | null; user: string | null; flows: number; bytes: number; remotes: Set<string> }>();
    for (const c of merged) {
      const label = processLabel(c);
      if (!label) continue;
      const key = `${label}|${c.process_pid ?? ''}`;
      const e = m.get(key) || { name: label, pid: c.process_pid ?? null, user: c.process_user ?? null, flows: 0, bytes: 0, remotes: new Set<string>() };
      e.flows += 1;
      e.bytes += c.byte_count;
      e.remotes.add(c.direction === 'inbound' ? c.src_ip : c.dst_ip);
      m.set(key, e);
    }
    return [...m.values()].sort((a, b) => b.bytes - a.bytes).slice(0, 8);
  }, [merged]);

  const totals = useMemo(() => {
    let inb = 0;
    let out = 0;
    let susp = 0;
    for (const c of merged) {
      if (c.direction === 'inbound') inb += 1;
      else out += 1;
      if (c.is_suspicious) susp += 1;
    }
    return { inb, out, susp };
  }, [merged]);

  const h = health || streamedHealth;
  const queuePct = h ? Math.round((h.queue_depth / Math.max(1, h.queue_capacity)) * 100) : 0;

  const chartOption = useMemo(
    () => ({
      backgroundColor: 'transparent',
      animation: false,
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#0b1222',
        borderColor: '#1e2d4a',
        textStyle: { color: '#e6eef8', fontSize: 12 },
        valueFormatter: (v: number) => `${formatBytes(Math.round(v))}/s`,
      },
      legend: { top: 0, right: 0, textStyle: { color: '#8ea3c3', fontSize: 11 }, itemWidth: 12, itemHeight: 8 },
      grid: { left: 64, right: 12, top: 28, bottom: 24 },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: series.map((p) => p.timestamp.slice(11, 19)),
        axisLabel: { color: '#6b80a3', fontSize: 10 },
        axisLine: { lineStyle: { color: '#1e2d4a' } },
      },
      yAxis: {
        type: 'value',
        axisLabel: { color: '#6b80a3', fontSize: 10, formatter: (v: number) => formatBytes(v) },
        splitLine: { lineStyle: { color: '#16223a' } },
      },
      series: [
        {
          name: 'Download (RX)',
          type: 'line',
          showSymbol: false,
          smooth: 0.3,
          lineStyle: { width: 1.6, color: '#38bdf8' },
          areaStyle: { color: 'rgba(56,189,248,0.18)' },
          data: series.map((p) => p.rx_bytes_per_sec),
        },
        {
          name: 'Upload (TX)',
          type: 'line',
          showSymbol: false,
          smooth: 0.3,
          lineStyle: { width: 1.6, color: '#a78bfa' },
          areaStyle: { color: 'rgba(167,139,250,0.14)' },
          data: series.map((p) => p.tx_bytes_per_sec),
        },
      ],
    }),
    [series],
  );

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>
            This PC — Live Network Monitoring{' '}
            <span className={`ct-live-pill ${paused ? 'is-paused' : ''}`}>
              <span className="ct-live-dot" aria-hidden="true" />
              {paused ? 'PAUSED' : 'LIVE'}
            </span>
          </h2>
          <p className="ct-muted">
            Every flow on this host, sampled by the Rust monitor and refreshed every{' '}
            {intervalMs / 1000}s{lastFetch ? ` · last update ${lastFetch.toLocaleTimeString()}` : ''}
          </p>
        </div>
        <div className="ct-header-controls">
          <label className="ct-inline-field">
            <span className="ct-text-xs ct-muted">Refresh</span>
            <select
              aria-label="Refresh interval"
              className="ct-select"
              value={intervalMs}
              onChange={(e) => setIntervalMs(Number(e.target.value))}
            >
              <option value={1000}>1 s</option>
              <option value={2000}>2 s</option>
              <option value={5000}>5 s</option>
            </select>
          </label>
          <button
            type="button"
            className={`ct-btn ct-btn--sm ${paused ? 'ct-btn--primary' : ''}`}
            onClick={() => setPaused((p) => !p)}
          >
            {paused ? <Play size={14} /> : <Pause size={14} />}
            {paused ? 'Resume' : 'Pause'}
          </button>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void poll()} />}

      <div className="ct-kpi-strip ct-kpi-strip--6">
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Download</span>
          <strong className="ct-kpi-card__val ct-c-rx">{rate(h?.rx_bytes_per_sec)}</strong>
          <small className="ct-muted">{h?.rx_packets_per_sec?.toFixed(0) ?? '—'} pkt/s</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Upload</span>
          <strong className="ct-kpi-card__val ct-c-tx">{rate(h?.tx_bytes_per_sec)}</strong>
          <small className="ct-muted">{h?.tx_packets_per_sec?.toFixed(0) ?? '—'} pkt/s</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Active flows</span>
          <strong className="ct-kpi-card__val">{h?.active_flows ?? '—'}</strong>
          <small className="ct-muted">
            {totals.inb} in · {totals.out} out · {totals.susp} suspicious
          </small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Capture engine</span>
          <strong className="ct-kpi-card__val ct-text-md">
            <Radio size={14} className="ct-pulse" /> {h?.capture_mode ?? '—'}
          </strong>
          <small className="ct-muted">{h?.active_interfaces.join(', ') || 'host'}</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Segments / correlated</span>
          <strong className="ct-kpi-card__val ct-text-md">
            {h ? `${h.packets_captured.toLocaleString()} / ${h.flows_processed.toLocaleString()}` : '—'}
          </strong>
          <small className="ct-muted">since monitor start</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Pipeline queue</span>
          <strong className="ct-kpi-card__val ct-text-md">
            {h ? `${h.queue_depth}/${h.queue_capacity}` : '—'} <small>({queuePct}%)</small>
          </strong>
          <small className="ct-muted">dropped: {h?.backpressure_drops ?? 0}</small>
        </div>
      </div>

      <div className="ct-grid ct-grid--live">
        <section className="ct-card">
          <h3>Throughput — last 2 minutes (per second)</h3>
          <EChartBox option={chartOption} height={220} />
        </section>
        <section className="ct-card">
          <h3>Top programs on this PC</h3>
          {topPrograms.length === 0 ? (
            <p className="ct-muted ct-text-sm">No process attribution yet.</p>
          ) : (
            <ol className="ct-rank-list">
              {topPrograms.map((p) => (
                <li key={`${p.name}-${p.pid}`}>
                  <div className="ct-rank-list__main">
                    <Cpu size={13} aria-hidden="true" />
                    <strong>{p.name}</strong>
                    <span className="ct-muted ct-text-xs">
                      {p.pid ? `pid ${p.pid}` : ''} {p.user ? `· ${p.user}` : ''}
                    </span>
                  </div>
                  <div className="ct-rank-list__stats ct-text-xs">
                    {p.flows} flows · {p.remotes.size} hosts · {formatBytes(p.bytes)}
                  </div>
                </li>
              ))}
            </ol>
          )}
        </section>
      </div>

      {h?.interfaces && h.interfaces.length > 0 && (
        <section className="ct-card">
          <h3>Interfaces</h3>
          <div className="ct-iface-grid">
            {h.interfaces.map((i) => (
              <div key={i.name} className="ct-iface">
                <div className="ct-row-between">
                  <code>{i.name}</code>
                  <span className={`ct-badge ${i.operstate === 'up' ? 'ct-badge--ok' : 'ct-badge--neutral'}`}>
                    {i.operstate}
                  </span>
                </div>
                <div className="ct-text-xs">
                  <span className="ct-c-rx">↓ {rate(i.rx_bytes_per_sec)}</span> ·{' '}
                  <span className="ct-c-tx">↑ {rate(i.tx_bytes_per_sec)}</span>
                </div>
                <div className="ct-text-xs ct-muted">
                  total {formatBytes(i.rx_bytes_total)} / {formatBytes(i.tx_bytes_total)} · err{' '}
                  {i.rx_errors + i.tx_errors} · drop {i.rx_drops + i.tx_drops}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      <div className={`ct-grid ${selected ? 'ct-grid--flows-detail' : ''}`}>
        <section className="ct-card">
          <div className="ct-row-between ct-wrap">
            <h3>
              Flows <span className="ct-muted ct-text-sm">({merged.length} shown, newest first)</span>
            </h3>
            <div className="ct-header-controls">
              <div className="ct-search-input">
                <Search size={14} aria-hidden="true" />
                <input
                  className="ct-input"
                  placeholder="IP, port, program, ASN, country…"
                  aria-label="Search flows"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
              <select aria-label="Filter by protocol" className="ct-select" value={protoFilter} onChange={(e) => setProtoFilter(e.target.value)}>
                <option value="">All protocols</option>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
                <option value="DNS">DNS</option>
                <option value="ICMP">ICMP</option>
              </select>
              <select aria-label="Filter by direction" className="ct-select" value={dirFilter} onChange={(e) => setDirFilter(e.target.value)}>
                <option value="">All directions</option>
                <option value="outbound">Outbound</option>
                <option value="inbound">Inbound</option>
                <option value="internal">Internal</option>
              </select>
            </div>
          </div>
          <DataTable
            caption="Live network flows"
            rows={merged}
            rowKey={(r) => r.id}
            selectedKey={selected?.id ?? null}
            onRowClick={(r) => setSelected(r)}
            rowClassName={(r) => [freshIds.has(r.id) ? 'is-fresh' : '', r.is_suspicious ? 'is-suspicious' : ''].join(' ')}
            emptyTitle="No flows match"
            emptyDescription="Adjust the filters or wait for traffic."
            columns={[
              {
                key: 'ts',
                header: 'Time',
                sortable: true,
                getValue: (r) => r.observed_at,
                render: (r) => <span className="ct-text-xs ct-mono">{r.observed_at.slice(11, 19)}</span>,
              },
              {
                key: 'dir',
                header: 'Dir',
                sortable: true,
                getValue: (r) => r.direction,
                render: (r) => <DirectionBadge direction={r.direction} />,
              },
              {
                key: 'proto',
                header: 'Proto',
                sortable: true,
                getValue: (r) => r.protocol,
                render: (r) => <span className="ct-badge ct-badge--info">{r.protocol}</span>,
              },
              {
                key: 'proc',
                header: 'Program (this PC)',
                sortable: true,
                getValue: (r) => r.process_name || '',
                render: (r) => <ProcessCell c={r} />,
              },
              {
                key: 'src',
                header: 'Source',
                sortable: true,
                getValue: (r) => r.src_ip,
                render: (r) => (
                  <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(r.src_ip)}>
                    <CountryFlag iso={r.src_country_iso} showCode={false} />
                    <code>
                      {r.src_ip}:{r.src_port}
                    </code>
                  </button>
                ),
              },
              {
                key: 'dst',
                header: 'Destination',
                sortable: true,
                getValue: (r) => r.dst_ip,
                render: (r) => (
                  <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(r.dst_ip)}>
                    <CountryFlag iso={r.dst_country_iso} showCode={false} />
                    <code>
                      {r.dst_ip}:{r.dst_port}
                    </code>
                  </button>
                ),
              },
              {
                key: 'asn',
                header: 'Remote ASN',
                sortable: true,
                getValue: (r) => (r.direction === 'inbound' ? r.src_asn : r.dst_asn) || '',
                render: (r) => (
                  <span className="ct-text-xs ct-muted">{(r.direction === 'inbound' ? r.src_asn : r.dst_asn) || '—'}</span>
                ),
              },
              {
                key: 'state',
                header: 'State',
                render: (r) => (
                  <span className="ct-text-xs ct-muted">
                    {r.dns_qname ? `DNS ${r.dns_qtype || ''} ${r.dns_qname}` : r.tcp_flags || r.connection_state || '—'}
                  </span>
                ),
              },
              {
                key: 'pkts',
                header: 'Segs',
                sortable: true,
                type: 'number',
                getValue: (r) => r.packet_count,
                render: (r) => <span className="ct-mono ct-text-xs">{r.packet_count}</span>,
              },
              {
                key: 'bytes',
                header: 'Bytes',
                sortable: true,
                type: 'number',
                getValue: (r) => r.byte_count,
                render: (r) => <span className="ct-mono ct-text-xs">{formatBytes(r.byte_count)}</span>,
              },
              {
                key: 'risk',
                header: 'Risk',
                sortable: true,
                type: 'number',
                getValue: (r) => r.risk_score,
                render: (r) => <RiskMeter score={r.risk_score} />,
              },
            ]}
          />
        </section>
        {selected && (
          <FlowDetail flow={selected} onClose={() => setSelected(null)} onInvestigateIp={onInvestigateIp} />
        )}
      </div>
    </div>
  );
};

type LiveView = 'global' | 'pc' | 'nepal' | 'lan';

/** Nepal: the whole country's networks & IPs, or this PC's live traffic with Nepal. */
const NepalLive: React.FC<{ onInvestigateIp: (ip: string) => void }> = ({ onInvestigateIp }) => {
  const [v, setV] = useState<'all' | 'pc'>(() => (localStorage.getItem('cybertrace_nepal_view') as 'all' | 'pc') || 'all');
  const pick = (x: 'all' | 'pc') => {
    localStorage.setItem('cybertrace_nepal_view', x);
    setV(x);
  };
  return (
    <div className="ct-stack">
      <div className="ct-segmented" role="tablist" aria-label="Nepal scope">
        <button type="button" role="tab" aria-selected={v === 'all'} className={v === 'all' ? 'is-active' : ''} onClick={() => pick('all')}>
          All of Nepal — every network &amp; IP
        </button>
        <button type="button" role="tab" aria-selected={v === 'pc'} className={v === 'pc' ? 'is-active' : ''} onClick={() => pick('pc')}>
          My PC ⇄ Nepal (live flows &amp; packets, 1 s)
        </button>
      </div>
      {v === 'all' ? <CountryInternetView iso="NP" onInvestigateIp={onInvestigateIp} /> : <CountryLiveMonitor iso="NP" onInvestigateIp={onInvestigateIp} />}
    </div>
  );
};

export const LiveNetworkMonitoringPage: React.FC<{
  liveConnections: ConnectionRecord[];
  monitorHealth: MonitorHealthSnapshot | null;
  onInvestigateIp: (ip: string) => void;
}> = (props) => {
  const [view, setView] = useState<LiveView>(() => (localStorage.getItem('cybertrace_live_view') as LiveView) || 'global');
  const choose = (v: LiveView) => {
    localStorage.setItem('cybertrace_live_view', v);
    setView(v);
  };
  return (
    <div className="ct-page">
      <div className="ct-segmented ct-segmented--lg" role="tablist" aria-label="Live monitoring scope">
        <button type="button" role="tab" aria-selected={view === 'global'} className={view === 'global' ? 'is-active' : ''} onClick={() => choose('global')}>
          🌍 Global Internet (live)
        </button>
        <button type="button" role="tab" aria-selected={view === 'pc'} className={view === 'pc' ? 'is-active' : ''} onClick={() => choose('pc')}>
          💻 This PC
        </button>
        <button type="button" role="tab" aria-selected={view === 'nepal'} className={view === 'nepal' ? 'is-active' : ''} onClick={() => choose('nepal')}>
          🇳🇵 Nepal live
        </button>
        <button type="button" role="tab" aria-selected={view === 'lan'} className={view === 'lan' ? 'is-active' : ''} onClick={() => choose('lan')}>
          🏠 My local network
        </button>
      </div>
      {view === 'global' ? (
        <GlobalInternetLive onInvestigateIp={props.onInvestigateIp} />
      ) : view === 'lan' ? (
        <LanDevicesView onInvestigateIp={props.onInvestigateIp} />
      ) : view === 'nepal' ? (
        <NepalLive onInvestigateIp={props.onInvestigateIp} />
      ) : (
        <ThisPcLiveMonitoring {...props} />
      )}
    </div>
  );
};
