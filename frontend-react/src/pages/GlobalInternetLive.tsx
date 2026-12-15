import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as echarts from 'echarts';
import { Activity, AlertTriangle, Globe2, Info, Pause, Play, Radio, Route, ShieldAlert } from 'lucide-react';
import { api } from '../api';
import type { AttackReport, AttackTypesSnapshot, BgpEvent, DdosSnapshot, GlobalLiveSnapshot } from '../types';
import { DdosPanel } from '../components/DdosPanel';
import { ATTACK_TYPE_META, AttackTypeFilter, AttackTypeTags, typeColor } from '../utils/attackTypes';
import { COUNTRY_CENTROIDS, ISO_ALPHA2_NAMES, formatTimestamp } from '../utils/isoCountries';
import { CountryFlag } from '../components/CountryFlag';
import { EChartBox } from '../components/EChartBox';
import { ensureWorldMapRegistered } from '../components/WorldThreatMap';
import { DataTable } from '../components/UiPrimitives';
import { CountryRouteTrace } from '../components/CountryRouteTrace';
import { CountryLiveModal } from '../components/CountryLiveModal';
import { IpJourneyModal } from '../components/IpJourneyModal';
import { AsnProfileModal } from '../components/AsnProfileModal';
import { GlobalPacketCapture } from '../components/GlobalPacketCapture';

const KEEP_BGP = 300;
const KEEP_ATTACKS = 500;

const PORT_SERVICES: Record<number, string> = {
  22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 123: 'NTP', 135: 'MS-RPC', 139: 'NetBIOS',
  143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 1433: 'MSSQL', 1723: 'PPTP', 2323: 'Telnet-alt', 3306: 'MySQL', 3389: 'RDP',
  5060: 'SIP', 5432: 'PostgreSQL', 5555: 'ADB', 5900: 'VNC', 6379: 'Redis', 8080: 'HTTP-alt', 8443: 'HTTPS-alt', 8888: 'HTTP-alt', 9200: 'Elasticsearch',
};

const countryLabel = (iso: string | null) => (iso ? ISO_ALPHA2_NAMES[iso] || iso : 'Unmapped');

const SourceChip: React.FC<{ s: GlobalLiveSnapshot['sources'][number] }> = ({ s }) => (
  <div className={`ct-source-chip ct-source-chip--${s.state}`} title={s.detail || undefined}>
    <span className="ct-source-chip__dot" aria-hidden="true" />
    <div>
      <div className="ct-source-chip__name">{s.name}</div>
      <div className="ct-source-chip__meta">
        {s.state.toUpperCase()} · {s.records_total.toLocaleString()} records
        {s.last_ok_at ? ` · ${new Date(s.last_ok_at).toLocaleTimeString()}` : ''}
      </div>
      {s.detail && <div className="ct-source-chip__detail">{s.detail}</div>}
    </div>
  </div>
);

const TopList: React.FC<{ title: string; rows: Array<{ key: string; label: string | null; count: number }>; flags?: boolean; unit: string }> = ({ title, rows, flags, unit }) => {
  const max = Math.max(1, ...rows.map((r) => r.count));
  return (
    <section className="ct-card">
      <h3>{title}</h3>
      {rows.length === 0 ? (
        <p className="ct-muted ct-text-sm">No data yet.</p>
      ) : (
        <ol className="ct-country-rank">
          {rows.map((r, i) => (
            <li key={r.key}>
              <div className="ct-country-rank__row">
                <span className="ct-country-rank__n">{i + 1}</span>
                {flags ? (
                  <CountryFlag iso={r.key} countryName={r.label || countryLabel(r.key)} showName />
                ) : (
                  <span className="ct-text-sm">
                    <code>{r.key}</code> <span className="ct-muted ct-text-xs">{r.label || ''}</span>
                  </span>
                )}
                <span className="ct-country-rank__v">
                  {r.count} <span className="ct-muted ct-text-xs">{unit}</span>
                </span>
                <span className="ct-country-rank__bar" style={{ inlineSize: `${Math.max(3, (r.count / max) * 100)}%` }} />
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
};

export const GlobalInternetLive: React.FC<{ onInvestigateIp: (ip: string) => void }> = ({ onInvestigateIp }) => {
  const [snap, setSnap] = useState<GlobalLiveSnapshot | null>(null);
  const [bgp, setBgp] = useState<BgpEvent[]>([]);
  const [attacks, setAttacks] = useState<AttackReport[]>([]);
  const [freshBgp, setFreshBgp] = useState<BgpEvent[]>([]);
  const [freshAttacks, setFreshAttacks] = useState<AttackReport[]>([]);
  const [paused, setPaused] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [bgpFilter, setBgpFilter] = useState<'all' | 'announce' | 'withdraw'>('all');
  const [focusIso, setFocusIso] = useState<string>('');
  const [focusView, setFocusView] = useState<'attacks' | 'routes'>('routes');
  // Drill-down: map country → every IP → its packets; any network (AS) → every route & IP.
  const [panelIso, setPanelIso] = useState<string | null>(null);
  const [panelIp, setPanelIp] = useState<string | null>(null);
  const [panelAsn, setPanelAsn] = useState<number | null>(null);
  const [section, setSection] = useState<'live' | 'packets'>(
    () => (localStorage.getItem('cybertrace_global_section') as 'live' | 'packets') || 'live',
  );
  const pickSection = (v: 'live' | 'packets') => {
    setSection(v);
    localStorage.setItem('cybertrace_global_section', v);
  };
  // Attack-type filter (DDoS, brute force, web, mail, bot, scan, malware) — applies to map, tables and country panel.
  const [attackType, setAttackType] = useState<string>('');
  const [typesSnap, setTypesSnap] = useState<AttackTypesSnapshot | null>(null);
  const [ddos, setDdos] = useState<DdosSnapshot | null>(null);
  const cursor = useRef({ bgp: 0, attack: 0 });
  const busy = useRef(false);

  useEffect(() => {
    if (paused) return;
    const tick = async () => {
      if (busy.current) return;
      busy.current = true;
      try {
        const s = await api.getGlobalLive(cursor.current.bgp, cursor.current.attack);
        const first = cursor.current.bgp === 0 && cursor.current.attack === 0;
        cursor.current = { bgp: Math.max(cursor.current.bgp, s.latest_bgp_seq), attack: Math.max(cursor.current.attack, s.latest_attack_seq) };
        setSnap(s);
        // On the first load only the backlog is shown; afterwards every new item animates on the map.
        setFreshBgp(first ? s.bgp_events.slice(0, 20) : s.bgp_events);
        setFreshAttacks(s.attacks);
        if (s.bgp_events.length) setBgp((prev) => [...s.bgp_events, ...prev].slice(0, KEEP_BGP));
        if (s.attacks.length) setAttacks((prev) => [...s.attacks, ...prev].slice(0, KEEP_ATTACKS));
        setError(null);
      } catch (e) {
        setError((e as Error).message);
      } finally {
        busy.current = false;
      }
    };
    void tick();
    const id = window.setInterval(() => void tick(), 1000);
    return () => window.clearInterval(id);
  }, [paused]);

  useEffect(() => {
    if (paused) return;
    const load = () => {
      void api.getGlobalAttackTypes().then(setTypesSnap).catch(() => undefined);
      void api.getGlobalDdos().then(setDdos).catch(() => undefined);
    };
    load();
    const id = window.setInterval(load, 30000);
    return () => window.clearInterval(id);
  }, [paused]);

  const ofType = (a: AttackReport) => !attackType || (a.attack_types || []).includes(attackType);
  const typedAttacks = useMemo(() => attacks.filter(ofType), [attacks, attackType]); // eslint-disable-line react-hooks/exhaustive-deps
  const typedFresh = useMemo(() => freshAttacks.filter(ofType), [freshAttacks, attackType]); // eslint-disable-line react-hooks/exhaustive-deps
  const typeCounts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const t of typesSnap?.types || []) c[t.key] = t.ips;
    if (ddos) c.ddos = Math.max(c.ddos || 0, ddos.ips.length);
    return c;
  }, [typesSnap, ddos]);
  const typeCountries = useMemo(() => {
    if (attackType === 'ddos') return (ddos?.by_country || []).map((c) => ({ iso: c.key, attack_type: 'ddos', ips: c.count }));
    return (typesSnap?.by_country || []).filter((r) => r.attack_type === (attackType || 'all')).slice(0, 100);
  }, [typesSnap, attackType, ddos]);

  // Country focus (e.g. Nepal): attacks are kept in full, so filtering them by GeoIP is exact.
  const focusAttacks = useMemo(() => (focusIso ? typedAttacks.filter((a) => a.country_iso === focusIso) : []), [typedAttacks, focusIso]);
  const focusBgp = useMemo(
    () => (focusIso ? bgp.filter((e) => e.origin_country === focusIso || e.peer_country === focusIso) : []),
    [bgp, focusIso],
  );
  const focusIsps = useMemo(() => {
    const m = new Map<string, { asn: string; org: string | null; attackIps: Set<string>; bgp: number }>();
    for (const a of focusAttacks) {
      if (!a.asn_str) continue;
      const e = m.get(a.asn_str) || { asn: a.asn_str, org: a.organization, attackIps: new Set<string>(), bgp: 0 };
      e.attackIps.add(a.ip);
      m.set(a.asn_str, e);
    }
    for (const b of focusBgp) {
      if (!b.origin_asn) continue;
      const key = `AS${b.origin_asn}`;
      const e = m.get(key) || { asn: key, org: b.origin_org, attackIps: new Set<string>(), bgp: 0 };
      e.bgp += 1;
      m.set(key, e);
    }
    return [...m.values()].sort((x, y) => y.attackIps.size - x.attackIps.size || y.bgp - x.bgp);
  }, [focusAttacks, focusBgp]);

  const lastSec = snap?.bgp_seconds[snap.bgp_seconds.length - 1];

  const mapOption = useMemo<echarts.EChartsCoreOption>(() => {
    ensureWorldMapRegistered();
    const routeLines: Array<Record<string, unknown>> = [];
    const originPulses: Array<Record<string, unknown>> = [];
    for (const e of freshBgp.slice(0, 40)) {
      const to = e.origin_country ? COUNTRY_CENTROIDS[e.origin_country] : undefined;
      const from = e.peer_country ? COUNTRY_CENTROIDS[e.peer_country] : undefined;
      const color = e.kind === 'withdraw' ? '#f59e0b' : '#34d399';
      const label = `${e.kind === 'withdraw' ? 'Withdrawn' : 'Announced'} ${e.prefixes[0] || ''}${e.prefix_count > 1 ? ` +${e.prefix_count - 1}` : ''} · origin ${e.origin_asn ? `AS${e.origin_asn}` : '?'} ${e.origin_org || ''} (${countryLabel(e.origin_country)}) · seen by AS${e.peer_asn ?? '?'} (${countryLabel(e.peer_country)}) at ${e.collector}`;
      if (from && to && e.peer_country !== e.origin_country) {
        routeLines.push({ coords: [from, to], lineStyle: { color }, label });
      } else if (to || from) {
        originPulses.push({ value: to || from, itemStyle: { color }, label });
      }
    }
    // Attack sources: every report of the last hour as a heat dot, new ones pulse.
    const heat = new Map<string, number>();
    for (const a of typedAttacks) if (a.country_iso) heat.set(a.country_iso, (heat.get(a.country_iso) || 0) + 1);
    // DDoS filter: Cloudflare Radar's worldwide origin shares (real, %), drawn as their own layer.
    const radarOrigin = attackType === 'ddos' ? ddos?.radar.l3_origin || [] : [];
    const radarDots = radarOrigin
      .filter((r) => COUNTRY_CENTROIDS[r.iso])
      .map((r) => ({ name: r.iso, value: [...COUNTRY_CENTROIDS[r.iso], r.pct], symbolSize: 6 + Math.min(30, Math.sqrt(r.pct) * 7), label: `${countryLabel(r.iso)}: ${r.pct.toFixed(2)}% of all network-layer DDoS attacks (Cloudflare Radar, ${ddos?.radar.date_range})` }));
    if (attackType === 'ddos') for (const d of ddos?.ips || []) if (d.country_iso) heat.set(d.country_iso, (heat.get(d.country_iso) || 0) + 1);
    const attackDots = [...heat.entries()]
      .filter(([iso]) => COUNTRY_CENTROIDS[iso])
      .map(([iso, n]) => ({ name: iso, value: [...COUNTRY_CENTROIDS[iso], n], symbolSize: 4 + Math.min(22, Math.sqrt(n) * 3) }));
    const attackNew = typedFresh
      .filter((a) => a.country_iso && COUNTRY_CENTROIDS[a.country_iso])
      .slice(0, 60)
      .map((a) => ({
        name: a.country_iso,
        value: COUNTRY_CENTROIDS[a.country_iso!],
        itemStyle: { color: typeColor(a.kind), shadowColor: typeColor(a.kind) },
        label: `${a.ip} · ${(a.attack_types || []).map((t) => ATTACK_TYPE_META[t]?.short || t).join(', ') || 'attack'} · ${a.organization || a.asn_str || ''} (${countryLabel(a.country_iso)})`,
      }));

    return {
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'item',
        backgroundColor: 'rgba(8,13,26,0.96)',
        borderColor: '#2a3d62',
        textStyle: { color: '#e6eef8', fontSize: 12 },
        formatter: (p: { seriesName?: string; name?: string; data?: { label?: string; value?: unknown } }) => {
          if (p.data?.label) return `<b>${p.seriesName}</b><br/>${p.data.label}`;
          if (p.seriesName === 'Attack sources (last hour)') {
            const v = p.data?.value as number[] | undefined;
            return `<b>${countryLabel(p.name || '')}</b><br/>${v?.[2] ?? 0} ${attackType ? ATTACK_TYPE_META[attackType]?.short + ' ' : ''}attacker IPs reported<br/><i>click for every IP</i>`;
          }
          return countryLabel(p.name || '');
        },
      },
      geo: {
        map: 'cybertrace-world',
        roam: true,
        triggerEvent: true,
        zoom: 1.2,
        center: [12, 18],
        scaleLimit: { min: 1, max: 12 },
        itemStyle: { areaColor: '#101a2d', borderColor: '#22345a', borderWidth: 0.6 },
        emphasis: { label: { show: false }, itemStyle: { areaColor: '#1a2f52' } },
      },
      series: [
        {
          name: 'BGP route update',
          type: 'lines',
          coordinateSystem: 'geo',
          zlevel: 3,
          animation: false,
          effect: { show: true, period: 1, trailLength: 0.5, symbol: 'circle', symbolSize: 3, loop: false },
          lineStyle: { width: 1, opacity: 0.35, curveness: 0.25 },
          data: routeLines,
        },
        {
          name: 'BGP update (same country)',
          type: 'effectScatter',
          coordinateSystem: 'geo',
          zlevel: 3,
          rippleEffect: { brushType: 'stroke', scale: 3, period: 1 },
          symbolSize: 4,
          data: originPulses,
        },
        {
          name: 'Attack sources (last hour)',
          type: 'scatter',
          coordinateSystem: 'geo',
          zlevel: 4,
          itemStyle: { color: attackType ? `${typeColor(attackType)}8c` : 'rgba(244,63,94,0.55)', borderColor: attackType ? typeColor(attackType) : '#f43f5e', borderWidth: 1 },
          data: attackDots,
        },
        {
          name: 'DDoS origin (Cloudflare Radar)',
          type: 'effectScatter',
          coordinateSystem: 'geo',
          zlevel: 4,
          rippleEffect: { brushType: 'stroke', scale: 2.5, period: 2 },
          itemStyle: { color: 'rgba(239,68,68,0.45)', borderColor: '#ef4444', borderWidth: 1 },
          data: radarDots,
        },
        {
          name: 'New attack report',
          type: 'effectScatter',
          coordinateSystem: 'geo',
          zlevel: 5,
          rippleEffect: { brushType: 'fill', scale: 5, period: 1.2 },
          symbolSize: 7,
          itemStyle: { color: '#f43f5e', shadowBlur: 10, shadowColor: '#f43f5e' },
          data: attackNew,
        },
      ],
    };
  }, [freshBgp, typedFresh, typedAttacks, attackType, ddos]);

  const rateOption = useMemo(() => {
    const secs = snap?.bgp_seconds || [];
    return {
      backgroundColor: 'transparent',
      animation: false,
      tooltip: { trigger: 'axis', backgroundColor: '#0b1222', borderColor: '#1e2d4a', textStyle: { color: '#e6eef8', fontSize: 12 } },
      legend: { top: 0, right: 0, textStyle: { color: '#8ea3c3', fontSize: 11 }, itemWidth: 12, itemHeight: 8 },
      grid: { left: 48, right: 10, top: 26, bottom: 24 },
      xAxis: { type: 'category', boundaryGap: false, data: secs.map((s) => new Date(s.ts * 1000).toLocaleTimeString()), axisLabel: { color: '#6b80a3', fontSize: 10 } },
      yAxis: { type: 'value', axisLabel: { color: '#6b80a3', fontSize: 10 }, splitLine: { lineStyle: { color: '#16223a' } } },
      series: [
        { name: 'UPDATE messages/s', type: 'line', showSymbol: false, data: secs.map((s) => s.messages), lineStyle: { color: '#38bdf8', width: 1.5 }, areaStyle: { color: 'rgba(56,189,248,.15)' } },
        { name: 'Prefixes announced/s', type: 'line', showSymbol: false, data: secs.map((s) => s.announced_prefixes), lineStyle: { color: '#34d399', width: 1.2 } },
        { name: 'Prefixes withdrawn/s', type: 'line', showSymbol: false, data: secs.map((s) => s.withdrawn_prefixes), lineStyle: { color: '#f59e0b', width: 1.2 } },
      ],
    };
  }, [snap]);

  const bgpRows = useMemo(() => (bgpFilter === 'all' ? bgp : bgp.filter((e) => e.kind === bgpFilter)), [bgp, bgpFilter]);
  const attackCountries = new Set(typedAttacks.map((a) => a.country_iso).filter(Boolean)).size;
  const lm = snap?.bgp_last_minute;

  return (
    <div className="ct-stack">
      <div className="ct-segmented ct-segmented--lg" role="tablist" aria-label="Global Internet section">
        <button type="button" role="tab" aria-selected={section === 'live'} className={section === 'live' ? 'is-active' : ''} onClick={() => pickSection('live')}>
          Live map, routes &amp; attacks
        </button>
        <button type="button" role="tab" aria-selected={section === 'packets'} className={section === 'packets' ? 'is-active' : ''} onClick={() => pickSection('packets')}>
          Suspicious packet capture (worldwide sensors)
        </button>
      </div>
      {section === 'packets' ? (
        <GlobalPacketCapture onOpenIp={setPanelIp} onOpenCountry={setPanelIso} />
      ) : (
      <>
      <div className="ct-row-between ct-wrap">
        <div>
          <h2 className="ct-h2-inline">
            <Globe2 size={20} aria-hidden="true" /> Global Internet — Live
            <span className={`ct-live-pill ${paused ? 'is-paused' : !snap?.streaming ? 'is-idle' : ''}`}>
              <span className="ct-live-dot" aria-hidden="true" />
              {paused ? 'PAUSED' : snap?.streaming ? 'LIVE' : 'CONNECTING'}
            </span>
          </h2>
          <p className="ct-muted ct-text-sm">
            Worldwide routing changes and attack reports, streamed by the Rust core and refreshed every second
            {snap ? ` · ${new Date(snap.now).toLocaleTimeString()}` : ''}
          </p>
        </div>
        <button type="button" className={`ct-btn ct-btn--sm ${paused ? 'ct-btn--primary' : ''}`} onClick={() => setPaused((p) => !p)}>
          {paused ? <Play size={14} /> : <Pause size={14} />}
          {paused ? 'Resume' : 'Pause'}
        </button>
      </div>

      {error && <div className="ct-error-banner">{error}</div>}

      <div className="ct-source-row">{snap?.sources.map((s) => <SourceChip key={s.name} s={s} />)}</div>

      <section className="ct-card">
        <div className="ct-row-between ct-wrap">
          <h3>
            <Globe2 size={15} /> Country focus{focusIso ? ` — ${countryLabel(focusIso)}` : ''}
          </h3>
          <label className="ct-inline-field">
            <span className="ct-text-xs ct-muted">Show one country (ISPs, attacks, routing)</span>
            <select className="ct-select" value={focusIso} onChange={(e) => setFocusIso(e.target.value)} aria-label="Country focus">
              <option value="">Whole world</option>
              <option value="NP">Nepal</option>
              <option value="IN">India</option>
              <option value="CN">China</option>
              <option value="US">United States</option>
              <option value="RU">Russia</option>
              <option value="__div" disabled>──────────</option>
              {Object.entries(ISO_ALPHA2_NAMES).sort((a, b) => a[1].localeCompare(b[1])).map(([iso, name]) => (
                <option key={iso} value={iso}>{name}</option>
              ))}
            </select>
          </label>
        </div>
        {!focusIso ? (
          <p className="ct-muted ct-text-sm">
            Pick a country to see the IP ranges (ISPs/ASNs) registered there that appear in live attack reports and routing
            updates, and where their traffic is seen. Example: Nepal&apos;s WorldLink, Vianet, Nepal Telecom.
          </p>
        ) : (
          <>
            <div className="ct-segmented" role="tablist" aria-label="Focus view">
              <button type="button" role="tab" aria-selected={focusView === 'routes'} className={focusView === 'routes' ? 'is-active' : ''} onClick={() => setFocusView('routes')}>
                Where its IPs travel (route trace)
              </button>
              <button type="button" role="tab" aria-selected={focusView === 'attacks'} className={focusView === 'attacks' ? 'is-active' : ''} onClick={() => setFocusView('attacks')}>
                Attacker IPs &amp; ISPs
              </button>
            </div>
            {focusView === 'routes' && <CountryRouteTrace iso={focusIso} onOpenAsn={setPanelAsn} />}
            <button type="button" className="ct-btn ct-btn--sm" onClick={() => setPanelIso(focusIso)}>
              Open full {countryLabel(focusIso)} panel (every IP, attacks, routes)
            </button>
            {focusView === 'attacks' && (
            <>
            <div className="ct-kpi-strip ct-kpi-strip--4">
              <div className="ct-kpi-card"><span className="ct-kpi-card__label">Attacker IPs from {countryLabel(focusIso)}</span><strong className="ct-kpi-card__val ct-c-crit">{focusAttacks.length}</strong><small className="ct-muted">in the last hour</small></div>
              <div className="ct-kpi-card"><span className="ct-kpi-card__label">Networks (ISPs/ASNs) involved</span><strong className="ct-kpi-card__val">{focusIsps.length}</strong><small className="ct-muted">attack + routing</small></div>
              <div className="ct-kpi-card"><span className="ct-kpi-card__label">Routing updates seen</span><strong className="ct-kpi-card__val">{focusBgp.length}</strong><small className="ct-muted">in the live BGP sample</small></div>
              <div className="ct-kpi-card"><span className="ct-kpi-card__label">Also on local feeds</span><strong className="ct-kpi-card__val">{focusAttacks.filter((a) => a.also_listed_by.length).length}</strong><small className="ct-muted">cross-matched IPs</small></div>
            </div>
            <h4>Networks registered in {countryLabel(focusIso)}</h4>
            {focusIsps.length === 0 ? (
              <p className="ct-muted ct-text-sm">No {countryLabel(focusIso)} network has appeared in the live window yet. Attack reports refresh each minute; leave the page open.</p>
            ) : (
              <DataTable
                caption={`${countryLabel(focusIso)} networks in the live window`}
                rows={focusIsps}
                rowKey={(r) => r.asn}
                columns={[
                  { key: 'asn', header: 'ASN', sortable: true, getValue: (r) => r.asn, render: (r) => <code>{r.asn}</code> },
                  { key: 'org', header: 'ISP / organisation', sortable: true, getValue: (r) => r.org || '', render: (r) => <span className="ct-text-sm">{r.org || '—'}</span> },
                  { key: 'att', header: 'Attacker IPs', sortable: true, type: 'number', getValue: (r) => r.attackIps.size, render: (r) => <span className="ct-mono ct-text-xs ct-c-crit">{r.attackIps.size}</span> },
                  { key: 'bgp', header: 'Routing updates', sortable: true, type: 'number', getValue: (r) => r.bgp, render: (r) => <span className="ct-mono ct-text-xs">{r.bgp}</span> },
                ]}
              />
            )}
            {focusAttacks.length > 0 && (
              <>
                <h4>Attacker IPs reported from {countryLabel(focusIso)} (last hour)</h4>
                <DataTable<AttackReport>
                  caption={`${countryLabel(focusIso)} attacker IPs`}
                  rows={focusAttacks}
                  rowKey={(a) => String(a.seq)}
                  columns={[
                    { key: 't', header: 'Reported', sortable: true, getValue: (a) => a.reported_at, render: (a) => <span className="ct-mono ct-text-xs">{new Date(a.reported_at).toLocaleTimeString()}</span> },
                    { key: 'ip', header: 'IP', render: (a) => <button type="button" className="ct-ip-link" onClick={() => setPanelIp(a.ip)}><code>{a.ip}</code></button> },
                    { key: 'o', header: 'Network', render: (a) => <span className="ct-text-xs">{a.organization || '—'} <span className="ct-muted">{a.asn_str || ''}</span></span> },
                    { key: 'n', header: 'Netblock', render: (a) => <code className="ct-text-xs">{a.network || '—'}</code> },
                    { key: 'f', header: 'Also listed by', render: (a) => <span className="ct-text-xs">{a.also_listed_by.join(', ') || <span className="ct-muted">—</span>}</span> },
                  ]}
                />
              </>
            )}
            </>
            )}
          </>
        )}
      </section>

      <div className="ct-kpi-strip ct-kpi-strip--6">
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">BGP updates / s</span><strong className="ct-kpi-card__val ct-c-rx">{lastSec?.messages ?? '—'}</strong><small className="ct-muted">worldwide, last second</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Prefixes announced</span><strong className="ct-kpi-card__val" style={{ color: '#34d399' }}>{lm ? lm.announced_prefixes.toLocaleString() : '—'}</strong><small className="ct-muted">last 60 s</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Prefixes withdrawn</span><strong className="ct-kpi-card__val" style={{ color: '#f59e0b' }}>{lm ? lm.withdrawn_prefixes.toLocaleString() : '—'}</strong><small className="ct-muted">last 60 s</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Attack reports</span><strong className="ct-kpi-card__val ct-c-crit">{snap?.attacks_last_hour ?? '—'}</strong><small className="ct-muted">attacker IPs, last hour</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Attacking countries</span><strong className="ct-kpi-card__val">{attackCountries}</strong><small className="ct-muted">by GeoIP of reported IPs</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Route collectors</span><strong className="ct-kpi-card__val">{snap?.bgp_collectors.length ?? '—'}</strong><small className="ct-muted">RIPE RIS, in sample</small></div>
      </div>

      <section className="ct-card">
        <div className="ct-row-between ct-wrap">
          <h3>
            <ShieldAlert size={15} /> Attack type — where DDoS, brute force &amp; other attacks come from
          </h3>
          <span className="ct-text-xs ct-muted">
            {typesSnap?.lists_updated_at ? `blocklist.de lists updated ${new Date(typesSnap.lists_updated_at).toLocaleTimeString()}` : typesSnap?.source.detail || 'loading attack-type lists…'}
          </span>
        </div>
        <AttackTypeFilter value={attackType} onChange={setAttackType} counts={typeCounts} />
        <p className="ct-text-xs ct-muted">
          {attackType ? ATTACK_TYPE_META[attackType]?.label : 'All attack types'} · counts = distinct IPs (48 h blocklist.de service lists + live reports + DShield sensor packets).
          The filter applies to the map, the live attack table and the country panel.
        </p>
        {typeCountries.length === 0 ? (
          <p className="ct-muted ct-text-sm">{attackType === 'ddos' ? 'No sensor-caught DDoS IP yet — see the worldwide Cloudflare Radar view below.' : 'No country has IPs of this type in the current data yet.'}</p>
        ) : (
          <div className="ct-atype-countries">
            {typeCountries.slice(0, 40).map((r) => (
              <button key={r.iso} type="button" className="ct-atype-country" onClick={() => setPanelIso(r.iso)} title={`Open every ${attackType ? ATTACK_TYPE_META[attackType]?.short : ''} IP from ${countryLabel(r.iso)}`}>
                <CountryFlag iso={r.iso} countryName={countryLabel(r.iso)} showName />
                <span className="ct-mono ct-text-xs" style={{ color: typeColor(attackType || undefined) }}>{r.ips.toLocaleString()}</span>
              </button>
            ))}
          </div>
        )}
      </section>

      {attackType === 'ddos' && <DdosPanel snap={ddos} onOpenCountry={setPanelIso} onOpenIp={setPanelIp} />}

      <section className="ct-card ct-card--flush">
        <div className="ct-map-frame">
          <EChartBox
            option={mapOption}
            height={560}
            onChartClick={(params) => {
              const raw = params as { name?: unknown; data?: { name?: unknown } };
              const iso = [raw.name, raw.data?.name].find((v): v is string => typeof v === 'string' && /^[A-Z]{2}$/.test(v));
              if (iso) setPanelIso(iso);
            }}
          />
          <p className="ct-text-xs ct-muted ct-map-hint">Click any country to see every IP tied to it, its live attacks, routes and networks.</p>
          <div className="ct-map-legend" aria-hidden="true">
            <span><i className="ct-swatch" style={{ background: '#34d399' }} /> BGP announce (peer → origin)</span>
            <span><i className="ct-swatch" style={{ background: '#f59e0b' }} /> BGP withdraw</span>
            <span><i className="ct-swatch ct-swatch--alert" /> Attack source (last hour)</span>
            <span><i className="ct-swatch ct-swatch--live-threat" /> New attack report</span>
          </div>
        </div>
        <div className="ct-live-strip" role="status">
          <span><Route size={13} /> this second: <b>{freshBgp.length}</b> sampled route updates drawn of <b>{lastSec?.messages ?? 0}</b> received</span>
          <span><ShieldAlert size={13} /> new attack reports: <b className="ct-c-crit">{freshAttacks.length}</b></span>
          <span className="ct-muted">Attack reports arrive in batches once a minute (blocklist.de API).</span>
        </div>
      </section>

      <section className="ct-card">
        <h3>
          <Activity size={15} /> Global BGP update rate (per second, last 2 minutes)
        </h3>
        <EChartBox option={rateOption} height={200} />
      </section>

      <div className="ct-grid ct-grid--2">
        <section className="ct-card">
          <div className="ct-row-between">
            <h3>
              <AlertTriangle size={15} /> Live attack reports ({typedAttacks.length}{attackType ? ` ${ATTACK_TYPE_META[attackType]?.short}` : ''})
            </h3>
          </div>
          <DataTable<AttackReport>
            caption="Live attack reports"
            rows={typedAttacks}
            rowKey={(a) => String(a.seq)}
            rowClassName={(a) => (freshAttacks.some((f) => f.seq === a.seq) ? 'is-fresh' : undefined)}
            emptyTitle="Waiting for attack reports"
            emptyDescription="The first batch arrives within a minute of opening this page."
            columns={[
              { key: 't', header: 'Reported', sortable: true, getValue: (a) => a.reported_at, render: (a) => <span className="ct-mono ct-text-xs">{new Date(a.reported_at).toLocaleTimeString()}</span> },
              { key: 'ip', header: 'Attacker IP', sortable: true, getValue: (a) => a.ip, render: (a) => <button type="button" className="ct-ip-link" onClick={() => setPanelIp(a.ip)}><code>{a.ip}</code></button> },
              { key: 'c', header: 'Country', sortable: true, getValue: (a) => a.country_iso || '', render: (a) => <CountryFlag iso={a.country_iso} countryName={a.country_name} showName /> },
              { key: 'o', header: 'Network', sortable: true, getValue: (a) => a.organization || '', render: (a) => <span className="ct-text-xs">{a.organization || '—'}<br /><span className="ct-muted">{a.asn_str || ''} {a.network ? `· ${a.network}` : ''}</span></span> },
              { key: 'ty', header: 'Attack type', sortable: true, getValue: (a) => a.kind || '', render: (a) => <AttackTypeTags types={a.attack_types} services={a.services} /> },
              { key: 'f', header: 'Also listed by', render: (a) => <span className="ct-text-xs">{a.also_listed_by.length ? a.also_listed_by.join(', ') : <span className="ct-muted">—</span>}</span> },
            ]}
          />
        </section>

        <section className="ct-card">
          <div className="ct-row-between ct-wrap">
            <h3>
              <Radio size={15} /> Live BGP updates (sample, {bgpRows.length})
            </h3>
            <div className="ct-segmented" role="group" aria-label="BGP update type">
              {(['all', 'announce', 'withdraw'] as const).map((k) => (
                <button key={k} type="button" className={bgpFilter === k ? 'is-active' : ''} aria-pressed={bgpFilter === k} onClick={() => setBgpFilter(k)}>
                  {k}
                </button>
              ))}
            </div>
          </div>
          <DataTable<BgpEvent>
            caption="Live BGP updates"
            rows={bgpRows}
            rowKey={(e) => String(e.seq)}
            emptyTitle="Waiting for BGP stream"
            emptyDescription="Connecting to RIPE RIS Live…"
            columns={[
              { key: 't', header: 'Time', sortable: true, getValue: (e) => e.timestamp, render: (e) => <span className="ct-mono ct-text-xs">{e.timestamp.slice(11, 19)}</span> },
              { key: 'k', header: 'Type', sortable: true, getValue: (e) => e.kind, render: (e) => <span className={`ct-bgp-kind ct-bgp-kind--${e.kind}`}>{e.kind.toUpperCase()}</span> },
              { key: 'p', header: 'Prefix', render: (e) => <code className="ct-text-xs">{e.prefixes[0]}{e.prefix_count > 1 ? ` +${e.prefix_count - 1}` : ''}</code> },
              { key: 'o', header: 'Origin network', sortable: true, getValue: (e) => e.origin_org || '', render: (e) => (
                <span className="ct-text-xs">
                  {e.origin_country && <CountryFlag iso={e.origin_country} showCode={false} />} {e.origin_asn ? `AS${e.origin_asn}` : '—'} <span className="ct-muted">{e.origin_org || ''}</span>
                </span>
              ) },
              { key: 'path', header: 'AS path', render: (e) => <code className="ct-text-xs ct-break">{e.as_path.join(' ')}</code> },
              { key: 'peer', header: 'Seen by', render: (e) => <span className="ct-text-xs">{e.peer_country && <CountryFlag iso={e.peer_country} showCode={false} />} AS{e.peer_asn ?? '?'} <span className="ct-muted">@{e.collector.replace('.ripe.net', '')}</span></span> },
            ]}
          />
        </section>
      </div>

      <div className="ct-grid ct-grid--4">
        <TopList title="Top attacking countries (1 h)" rows={snap?.attack_top_countries || []} flags unit="IPs" />
        <TopList title="Top attacking networks (1 h)" rows={snap?.attack_top_asns || []} unit="IPs" />
        <TopList title="Most active BGP origin countries" rows={snap?.bgp_top_origin_countries || []} flags unit="updates" />
        <TopList title="Most active BGP origin networks" rows={snap?.bgp_top_origin_asns || []} unit="updates" />
      </div>

      <div className="ct-grid ct-grid--2">
        <section className="ct-card">
          <h3>SANS ISC DShield — top attacking sources (all time totals)</h3>
          <DataTable
            caption="DShield top sources"
            rows={snap?.isc.top_sources || []}
            rowKey={(r) => r.ip}
            emptyTitle="Loading DShield data"
            emptyDescription="Refreshed every 30 minutes."
            columns={[
              { key: 'ip', header: 'Source IP', render: (r) => <button type="button" className="ct-ip-link" onClick={() => setPanelIp(r.ip)}><code>{r.ip}</code></button> },
              { key: 'c', header: 'Country', render: (r) => <CountryFlag iso={r.country_iso} showName /> },
              { key: 'o', header: 'Network', render: (r) => <span className="ct-text-xs">{r.organization || '—'} <span className="ct-muted">{r.asn_str || ''}</span></span> },
              { key: 'r', header: 'Reports', sortable: true, type: 'number', getValue: (r) => r.reports, render: (r) => <span className="ct-mono ct-text-xs">{r.reports.toLocaleString()}</span> },
              { key: 'tg', header: 'Targets', sortable: true, type: 'number', getValue: (r) => r.targets, render: (r) => <span className="ct-mono ct-text-xs">{r.targets.toLocaleString()}</span> },
              { key: 's', header: 'Active', render: (r) => <span className="ct-text-xs">{r.first_seen} → {r.last_seen}</span> },
            ]}
          />
        </section>
        <section className="ct-card">
          <h3>Most attacked ports worldwide {snap?.isc.date ? `(${snap.isc.date})` : ''}</h3>
          <DataTable
            caption="DShield top ports"
            rows={snap?.isc.top_ports || []}
            rowKey={(r) => String(r.port)}
            emptyTitle="Loading DShield port data"
            emptyDescription="Published daily by SANS ISC."
            columns={[
              { key: 'rk', header: '#', render: (r) => <span className="ct-mono">{r.rank}</span> },
              { key: 'p', header: 'Port', render: (r) => <span><code>{r.port}</code> <span className="ct-muted ct-text-xs">{PORT_SERVICES[r.port] || ''}</span></span> },
              { key: 'rec', header: 'Probes', sortable: true, type: 'number', getValue: (r) => r.records, render: (r) => <span className="ct-mono ct-text-xs">{r.records.toLocaleString()}</span> },
              { key: 'src', header: 'Sources', sortable: true, type: 'number', getValue: (r) => r.sources, render: (r) => <span className="ct-mono ct-text-xs">{r.sources.toLocaleString()}</span> },
              { key: 'tg', header: 'Targets', sortable: true, type: 'number', getValue: (r) => r.targets, render: (r) => <span className="ct-mono ct-text-xs">{r.targets.toLocaleString()}</span> },
            ]}
          />
        </section>
      </div>

      {snap?.note && (
        <div className="ct-notice">
          <Info size={15} aria-hidden="true" />
          <span className="ct-text-xs">
            {snap.note} Last update {formatTimestamp(snap.now)}.
          </span>
        </div>
      )}
      </>
      )}
      <CountryLiveModal ddos={ddos} initialType={attackType} iso={panelIso} onClose={() => setPanelIso(null)} onOpenIp={setPanelIp} onOpenAsn={setPanelAsn} />
      <AsnProfileModal key={`asn-${panelAsn ?? 0}`} asn={panelAsn} onClose={() => setPanelAsn(null)} onOpenIp={setPanelIp} onOpenAsn={setPanelAsn} />
      <IpJourneyModal key={`ip-${panelIp ?? ""}`} ip={panelIp} onClose={() => setPanelIp(null)} onInvestigateIp={onInvestigateIp} onOpenAsn={setPanelAsn} />
    </div>
  );
};
