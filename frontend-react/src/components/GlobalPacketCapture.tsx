import React, { useEffect, useMemo, useRef, useState } from 'react';
import type * as echarts from 'echarts';
import { Info, Pause, Play, Radio, ScanLine } from 'lucide-react';
import { api } from '../api';
import type { CountCell, GlobalPacket, PacketCaptureSnapshot } from '../types';
import { ISO_ALPHA2_NAMES } from '../utils/isoCountries';
import { CountryFlag } from './CountryFlag';
import { EChartBox } from './EChartBox';
import { DataTable } from './UiPrimitives';

const KEEP = 3000;
const SEV_COLOR: Record<string, string> = { critical: '#ef4444', high: '#f97316', medium: '#f59e0b', low: '#38bdf8' };

const barOption = (cells: CountCell[], color: string, label?: (k: string) => string): echarts.EChartsCoreOption => {
  const rows = cells.slice(0, 10).reverse();
  return {
    backgroundColor: 'transparent',
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
    grid: { left: 8, right: 30, top: 6, bottom: 6, containLabel: true },
    xAxis: { type: 'value', axisLabel: { color: '#8ea3c3' }, splitLine: { lineStyle: { color: '#1e2d4a' } } },
    yAxis: {
      type: 'category',
      data: rows.map((c) => (label ? label(c.key) : c.key)),
      axisLabel: { color: '#c7d7ee', width: 190, overflow: 'truncate' },
    },
    series: [{ type: 'bar', data: rows.map((c) => c.count), itemStyle: { color, borderRadius: [0, 4, 4, 0] }, label: { show: true, position: 'right', color: '#c7d7ee' } }],
  };
};

export const GlobalPacketCapture: React.FC<{ onOpenIp: (ip: string) => void; onOpenCountry: (iso: string) => void }> = ({ onOpenIp, onOpenCountry }) => {
  const [snap, setSnap] = useState<PacketCaptureSnapshot | null>(null);
  const [packets, setPackets] = useState<GlobalPacket[]>([]);
  const [paused, setPaused] = useState(false);
  const [intent, setIntent] = useState('');
  const [country, setCountry] = useState('');
  const [severity, setSeverity] = useState('');
  const [fresh, setFresh] = useState<Set<number>>(new Set());
  const after = useRef(0);
  const busy = useRef(false);

  useEffect(() => {
    if (paused) return;
    const tick = async () => {
      if (busy.current) return;
      busy.current = true;
      try {
        const s = await api.getGlobalPackets(after.current);
        setSnap(s);
        if (s.packets.length) {
          after.current = Math.max(after.current, ...s.packets.map((p) => p.seq));
          setFresh(new Set(s.packets.map((p) => p.seq)));
          setPackets((prev) => [...s.packets, ...prev].slice(0, KEEP));
        }
      } catch {
        /* retry next tick */
      } finally {
        busy.current = false;
      }
    };
    void tick();
    const id = window.setInterval(() => void tick(), 2000);
    return () => window.clearInterval(id);
  }, [paused]);

  const rows = useMemo(
    () =>
      packets.filter(
        (p) => (!intent || p.intent === intent) && (!country || p.country_iso === country) && (!severity || p.severity === severity),
      ),
    [packets, intent, country, severity],
  );

  const hourOption = useMemo<echarts.EChartsCoreOption | null>(() => {
    if (!snap || snap.by_hour.length === 0) return null;
    return {
      backgroundColor: 'transparent',
      tooltip: { trigger: 'axis' },
      grid: { left: 40, right: 12, top: 12, bottom: 28 },
      xAxis: { type: 'category', data: snap.by_hour.map((h) => h.key.slice(5).replace(' ', ' ') + 'h'), axisLabel: { color: '#8ea3c3' } },
      yAxis: { type: 'value', axisLabel: { color: '#8ea3c3' }, splitLine: { lineStyle: { color: '#1e2d4a' } } },
      series: [{ type: 'bar', data: snap.by_hour.map((h) => h.count), itemStyle: { color: '#ef4444' } }],
    };
  }, [snap]);

  const sev = (k: string) => snap?.by_severity.find((c) => c.key === k)?.count ?? 0;

  return (
    <div className="ct-stack">
      <div className="ct-notice">
        <Info size={15} aria-hidden="true" />
        <span className="ct-text-xs">{snap?.note || 'Starting the worldwide packet collector…'}</span>
      </div>

      <div className="ct-kpi-strip ct-kpi-strip--6">
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Packets captured</span>
          <strong className="ct-kpi-card__val ct-c-crit">{snap?.total_packets.toLocaleString() ?? '—'}</strong>
          <small className="ct-muted">by worldwide sensors</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Critical / high</span>
          <strong className="ct-kpi-card__val ct-c-warn">
            {sev('critical')} / {sev('high')}
          </strong>
          <small className="ct-muted">SMB, RDP, routers / SSH, Telnet…</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Attackers analysed</span>
          <strong className="ct-kpi-card__val">{snap?.attackers_processed ?? 0}</strong>
          <small className="ct-muted">{snap?.attackers_with_packets ?? 0} had captured packets</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Queue</span>
          <strong className="ct-kpi-card__val">{snap?.queue ?? 0}</strong>
          <small className="ct-muted">live attackers waiting · 1 per {snap?.seconds_per_attacker ?? 15}s</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Source countries</span>
          <strong className="ct-kpi-card__val">{snap?.by_country.length ?? 0}</strong>
          <small className="ct-muted">{snap?.by_country.slice(0, 3).map((c) => c.key).join(', ') || '—'}</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Collector</span>
          <strong className={`ct-kpi-card__val ct-text-md ${paused ? 'ct-muted' : 'ct-c-ok'}`}>
            <Radio size={13} className={paused ? '' : 'ct-pulse'} /> {paused ? 'PAUSED' : 'LIVE'}
          </strong>
          <small className="ct-muted">{snap?.last_error ? `retrying: ${snap.last_error.slice(0, 40)}` : 'refresh 2 s'}</small>
        </div>
      </div>

      <div className="ct-grid ct-grid--3">
        <section className="ct-card">
          <h3>What attackers are after</h3>
          {snap && snap.by_intent.length > 0 ? <EChartBox option={barOption(snap.by_intent, '#ef4444')} height={240} /> : <p className="ct-muted ct-text-sm">Collecting…</p>}
        </section>
        <section className="ct-card">
          <h3>Targeted ports & services</h3>
          {snap && snap.by_service.length > 0 ? <EChartBox option={barOption(snap.by_service, '#f59e0b')} height={240} /> : <p className="ct-muted ct-text-sm">Collecting…</p>}
        </section>
        <section className="ct-card">
          <h3>Scan techniques (TCP flags)</h3>
          {snap && snap.by_scan_type.length > 0 ? <EChartBox option={barOption(snap.by_scan_type, '#38bdf8')} height={240} /> : <p className="ct-muted ct-text-sm">Collecting…</p>}
        </section>
      </div>

      <div className="ct-grid ct-grid--2">
        <section className="ct-card">
          <h3>Packets by capture hour (UTC)</h3>
          {hourOption ? <EChartBox option={hourOption} height={200} /> : <p className="ct-muted ct-text-sm">Collecting…</p>}
        </section>
        <section className="ct-card">
          <h3>Source countries</h3>
          <ol className="ct-country-rank ct-facet">
            {(snap?.by_country ?? []).slice(0, 8).map((c) => (
              <li key={c.key}>
                <button type="button" className="ct-country-rank__row" onClick={() => onOpenCountry(c.key)}>
                  <span className="ct-country-rank__name">
                    <CountryFlag iso={c.key} countryName={ISO_ALPHA2_NAMES[c.key] || c.key} showName />
                  </span>
                  <span className="ct-country-rank__val">{c.count}</span>
                  <span className="ct-country-rank__bar" style={{ inlineSize: `${Math.max(3, (c.count / (snap?.by_country[0]?.count || 1)) * 100)}%` }} />
                </button>
              </li>
            ))}
          </ol>
        </section>
      </div>

      <section className="ct-card">
        <div className="ct-row-between ct-wrap">
          <h3>
            <ScanLine size={15} /> Live suspicious packet log ({rows.length.toLocaleString()})
          </h3>
          <div className="ct-btn-row ct-wrap">
            <select className="ct-select" value={intent} onChange={(e) => setIntent(e.target.value)} aria-label="Intent">
              <option value="">All intents</option>
              {snap?.by_intent.map((c) => (
                <option key={c.key} value={c.key}>
                  {c.key} ({c.count})
                </option>
              ))}
            </select>
            <select className="ct-select" value={country} onChange={(e) => setCountry(e.target.value)} aria-label="Country">
              <option value="">All countries</option>
              {snap?.by_country.map((c) => (
                <option key={c.key} value={c.key}>
                  {ISO_ALPHA2_NAMES[c.key] || c.key} ({c.count})
                </option>
              ))}
            </select>
            <select className="ct-select" value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity">
              <option value="">All severities</option>
              {['critical', 'high', 'medium', 'low'].map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
            <button type="button" className="ct-btn ct-btn--sm" onClick={() => setPaused((p) => !p)}>
              {paused ? <Play size={13} /> : <Pause size={13} />} {paused ? 'Resume' : 'Pause'}
            </button>
          </div>
        </div>
        <DataTable<GlobalPacket>
          caption="Suspicious packets captured by DShield sensors worldwide"
          rows={rows}
          rowKey={(p) => String(p.seq)}
          onRowClick={(p) => onOpenIp(p.ip)}
          rowClassName={(p) => (fresh.has(p.seq) ? 'ct-row-fresh' : '')}
          emptyTitle="Waiting for packets"
          emptyDescription="The collector pulls one live attacker's captured packets every 15 seconds. The first ones appear within a minute."
          columns={[
            { key: 't', header: 'Captured (UTC)', sortable: true, getValue: (p) => p.captured_at, render: (p) => <span className="ct-mono ct-text-xs">{p.captured_at}</span> },
            { key: 'sev', header: 'Severity', sortable: true, getValue: (p) => ['low', 'medium', 'high', 'critical'].indexOf(p.severity), render: (p) => <span className="ct-sev-dot" style={{ color: SEV_COLOR[p.severity] }}>● {p.severity}</span> },
            {
              key: 'src',
              header: 'Source (attacker)',
              render: (p) => (
                <span className="ct-ip-cell">
                  <CountryFlag iso={p.country_iso} showCode={false} />
                  <code>{p.ip}</code>
                  <span className="ct-muted ct-text-xs">:{p.source_port ?? '?'}</span>
                </span>
              ),
            },
            {
              key: 'dst',
              header: 'Target',
              render: (p) => (
                <span className="ct-mono ct-text-xs">
                  sensor:<strong className="ct-c-crit">{p.target_port ?? '?'}</strong>/{p.protocol} {p.service && <span className="ct-muted">{p.service}</span>}
                </span>
              ),
            },
            { key: 'fl', header: 'Flags', render: (p) => <code className="ct-text-xs">{p.flags || '—'}</code> },
            { key: 'scan', header: 'Technique', sortable: true, getValue: (p) => p.scan_type, render: (p) => <span className="ct-text-xs">{p.scan_type}</span> },
            { key: 'intent', header: 'Intent', sortable: true, getValue: (p) => p.intent, render: (p) => <strong className="ct-text-xs">{p.intent}</strong> },
            { key: 'net', header: 'Network', render: (p) => <span className="ct-text-xs ct-muted">{p.organization || p.asn_str || '—'}</span> },
          ]}
        />
        <p className="ct-text-xs ct-muted">Click a packet to open the attacker's full packet journey, route trace and feed evidence. Intent and technique are heuristics from the targeted port and TCP flags.</p>
      </section>
    </div>
  );
};
