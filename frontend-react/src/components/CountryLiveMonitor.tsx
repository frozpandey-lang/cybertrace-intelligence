import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Activity, AlertTriangle, ArrowDownLeft, ArrowRight, ArrowUpRight, Globe2, Info, Pause, Play, Server, ShieldAlert } from 'lucide-react';
import { api } from '../api';
import type { AttackReport, BgpEvent, CountryLiveMonitor as Snapshot, GlobalPacket, PacketLive, RemoteHostLive, TrackedFlow } from '../types';
import { formatBytes, formatTimestamp, ISO_ALPHA2_NAMES } from '../utils/isoCountries';
import { CountryFlag } from './CountryFlag';
import { EChartBox } from './EChartBox';
import { DataTable, ModalDialog, ReputationBadge, SeverityBadge } from './UiPrimitives';
import { AttackTypeTags } from '../utils/attackTypes';

type Tab = 'flows' | 'hosts' | 'packets' | 'alerts' | 'world';
const KEEP_WORLD = 500;
const WINDOWS: Array<[number, string]> = [
  [300, '5 min'],
  [900, '15 min'],
  [3600, '1 hour'],
  [86400, '24 hours'],
];

const isFlagged = (rep: string) => rep === 'suspicious' || rep === 'feed_matched';
const t = (s: string) => new Date(s).toLocaleTimeString();
const dur = (s: number) => (s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`);

const DirIcon: React.FC<{ d: string }> = ({ d }) =>
  d === 'inbound' ? (
    <span className="ct-dir ct-dir--in" title="Inbound: the remote host connected to this PC">
      <ArrowDownLeft size={13} /> IN
    </span>
  ) : (
    <span className="ct-dir ct-dir--out" title="Outbound: this PC connected to the remote host">
      <ArrowUpRight size={13} /> OUT
    </span>
  );

/** "This PC (program) → remote (org, city)" path of one flow. */
const FlowPath: React.FC<{ f: TrackedFlow; iso: string }> = ({ f, iso }) => {
  const local = (
    <div className="ct-path-node">
      <div className="ct-path-node__title">
        <Server size={13} /> This PC
      </div>
      <code>
        {f.local_ip}:{f.local_port}
      </code>
      <div className="ct-text-xs">{f.process_name ? `${f.process_name}${f.process_pid ? ` (PID ${f.process_pid})` : ''}` : <span className="ct-muted">program not readable</span>}</div>
      <div className="ct-text-xs ct-muted">
        {f.interface_name} · {f.capture_mode}
        {f.process_user ? ` · user ${f.process_user}` : ''}
      </div>
    </div>
  );
  const remote = (
    <div className={`ct-path-node ${isFlagged(f.reputation) ? 'ct-path-node--bad' : ''}`}>
      <div className="ct-path-node__title">
        <CountryFlag iso={iso} showCode={false} /> {f.remote_city || ISO_ALPHA2_NAMES[iso] || iso}
      </div>
      <code>
        {f.remote_ip}:{f.remote_port}
      </code>
      <div className="ct-text-xs">{f.remote_org || 'Unknown network'} <span className="ct-muted">{f.remote_asn || ''}</span></div>
      <div className="ct-text-xs ct-muted">{[f.remote_rdns, f.remote_network].filter(Boolean).join(' · ') || 'no PTR record'}</div>
    </div>
  );
  const link = (
    <div className="ct-path-link">
      <span className="ct-text-xs">
        {f.protocol}
        {f.service ? ` · ${f.service}` : ''}
      </span>
      <ArrowRight size={18} className={f.direction === 'inbound' ? 'ct-flip' : ''} />
      <span className="ct-text-xs ct-muted">{formatBytes(f.bytes)}</span>
    </div>
  );
  return <div className="ct-path">{f.direction === 'inbound' ? [remote, link, local] : [local, link, remote]}</div>;
};

export const CountryLiveMonitor: React.FC<{ iso?: string; onInvestigateIp: (ip: string) => void }> = ({ iso = 'NP', onInvestigateIp }) => {
  const name = ISO_ALPHA2_NAMES[iso] || iso;
  const [snap, setSnap] = useState<Snapshot | null>(null);
  const [paused, setPaused] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [latency, setLatency] = useState<number | null>(null);
  const [windowSecs, setWindowSecs] = useState(900);
  const [tab, setTab] = useState<Tab>('flows');
  const [only, setOnly] = useState<'all' | 'suspicious' | 'active'>('all');
  const [search, setSearch] = useState('');
  const [selFlow, setSelFlow] = useState<TrackedFlow | null>(null);
  const [selPacket, setSelPacket] = useState<PacketLive | null>(null);
  const [wAttacks, setWAttacks] = useState<AttackReport[]>([]);
  const [wPackets, setWPackets] = useState<GlobalPacket[]>([]);
  const [wBgp, setWBgp] = useState<BgpEvent[]>([]);
  const [freshKeys, setFreshKeys] = useState<Set<string>>(new Set());
  const cursor = useRef({ attack: 0, packet: 0, bgp: 0 });
  const seenFlows = useRef<Set<string>>(new Set());
  const busy = useRef(false);

  useEffect(() => {
    cursor.current = { attack: 0, packet: 0, bgp: 0 };
    seenFlows.current = new Set();
    setWAttacks([]);
    setWPackets([]);
    setWBgp([]);
  }, [iso]);

  useEffect(() => {
    if (paused) return;
    const tick = async () => {
      if (busy.current) return;
      busy.current = true;
      const t0 = performance.now();
      try {
        const s = await api.getLiveCountry(iso, windowSecs, cursor.current);
        setLatency(Math.round(performance.now() - t0));
        cursor.current = { attack: s.world.latest_attack_seq, packet: s.world.latest_packet_seq, bgp: s.world.latest_bgp_seq };
        if (s.world.attacks.length) setWAttacks((p) => [...s.world.attacks, ...p].slice(0, KEEP_WORLD));
        if (s.world.packets.length) setWPackets((p) => [...s.world.packets, ...p].slice(0, KEEP_WORLD));
        if (s.world.bgp_events.length) setWBgp((p) => [...s.world.bgp_events, ...p].slice(0, KEEP_WORLD));
        const fresh = new Set<string>();
        const first = seenFlows.current.size === 0;
        for (const f of s.flows) {
          if (!seenFlows.current.has(f.key)) {
            seenFlows.current.add(f.key);
            if (!first) fresh.add(f.key);
          }
        }
        setFreshKeys(fresh);
        setSnap(s);
        setSelFlow((cur) => (cur ? s.flows.find((f) => f.key === cur.key) || cur : cur));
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
  }, [paused, iso, windowSecs]);

  const q = search.trim().toLowerCase();
  const match = (...v: Array<string | null | undefined>) => !q || v.some((x) => (x || '').toLowerCase().includes(q));
  const flows = useMemo(
    () =>
      (snap?.flows || []).filter(
        (f) =>
          (only === 'all' || (only === 'active' ? f.active : isFlagged(f.reputation))) &&
          match(f.remote_ip, f.remote_org, f.remote_asn, f.process_name, f.service, f.remote_rdns, String(f.remote_port), String(f.local_port)),
      ),
    [snap, only, q], // eslint-disable-line react-hooks/exhaustive-deps
  );
  const hosts = useMemo(
    () => (snap?.hosts || []).filter((h) => (only !== 'suspicious' || isFlagged(h.reputation)) && (only !== 'active' || h.active_flows > 0) && match(h.ip, h.organization, h.asn_str, h.rdns, h.city)),
    [snap, only, q], // eslint-disable-line react-hooks/exhaustive-deps
  );
  const packets = useMemo(
    () => (snap?.packets || []).filter((p) => (only !== 'suspicious' || p.suspicious) && match(p.src_ip, p.dst_ip, p.remote_org, p.process_name, p.dns_query, p.service)),
    [snap, only, q], // eslint-disable-line react-hooks/exhaustive-deps
  );

  const chart = useMemo(() => {
    const pts = snap?.per_second || [];
    return {
      backgroundColor: 'transparent',
      animation: false,
      tooltip: { trigger: 'axis', backgroundColor: '#0b1222', borderColor: '#1e2d4a', textStyle: { color: '#e6eef8', fontSize: 12 } },
      legend: { top: 0, right: 0, textStyle: { color: '#8ea3c3', fontSize: 11 } },
      grid: { left: 60, right: 40, top: 26, bottom: 24 },
      xAxis: { type: 'category', boundaryGap: false, data: pts.map((p) => new Date(p.ts * 1000).toLocaleTimeString()), axisLabel: { color: '#6b80a3', fontSize: 10 } },
      yAxis: [
        { type: 'value', axisLabel: { color: '#6b80a3', fontSize: 10, formatter: (v: number) => formatBytes(v) }, splitLine: { lineStyle: { color: '#16223a' } } },
        { type: 'value', axisLabel: { color: '#6b80a3', fontSize: 10 }, splitLine: { show: false } },
      ],
      series: [
        { name: `Inbound flows (${name} → PC)`, type: 'line', showSymbol: false, data: pts.map((p) => p.bytes_in), lineStyle: { color: '#38bdf8', width: 1.5 }, areaStyle: { color: 'rgba(56,189,248,.15)' } },
        { name: `Outbound flows (PC → ${name})`, type: 'line', showSymbol: false, data: pts.map((p) => p.bytes_out), lineStyle: { color: '#a78bfa', width: 1.5 }, areaStyle: { color: 'rgba(167,139,250,.12)' } },
        { name: 'Flow records', type: 'bar', yAxisIndex: 1, data: pts.map((p) => p.flows), itemStyle: { color: 'rgba(148,163,184,.35)' } },
      ],
    };
  }, [snap, name]);

  const s = snap?.summary;
  const tabs: Array<[Tab, string, number | undefined]> = [
    ['flows', 'Every flow (tracked)', s?.flows_total],
    ['hosts', `${name} hosts`, s?.remote_hosts],
    ['packets', 'Wire packets', s?.wire_packets],
    ['alerts', 'Alerts', s?.security_events],
    ['world', `Worldwide: ${name} attacks & routes`, wAttacks.length + wPackets.length + wBgp.length],
  ];

  return (
    <div className="ct-stack">
      <div className="ct-row-between ct-wrap">
        <div>
          <h2 className="ct-h2-inline">
            <CountryFlag iso={iso} showCode={false} size="md" /> {name} — live traffic monitor
            <span className={`ct-live-pill ${paused ? 'is-paused' : error ? 'is-idle' : ''}`}>
              <span className="ct-live-dot" aria-hidden="true" />
              {paused ? 'PAUSED' : error ? 'RETRYING' : 'LIVE · 1 s'}
            </span>
          </h2>
          <p className="ct-muted ct-text-sm">
            Every flow and packet between this PC and {name}, tracked by the Rust monitor and fetched every second
            {snap ? ` · ${t(snap.now)}` : ''}
            {latency != null ? ` · ${latency} ms` : ''}
            {snap?.capture_modes.length ? ` · capture: ${snap.capture_modes.join(', ')}` : ''}
          </p>
        </div>
        <div className="ct-row ct-wrap">
          <select className="ct-select" value={windowSecs} onChange={(e) => setWindowSecs(Number(e.target.value))} aria-label="Time window">
            {WINDOWS.map(([v, l]) => (
              <option key={v} value={v}>
                Last {l}
              </option>
            ))}
          </select>
          <button type="button" className={`ct-btn ct-btn--sm ${paused ? 'ct-btn--primary' : ''}`} onClick={() => setPaused((p) => !p)}>
            {paused ? <Play size={14} /> : <Pause size={14} />}
            {paused ? 'Resume' : 'Pause'}
          </button>
        </div>
      </div>

      {error && <div className="ct-error-banner">{error}</div>}

      <div className="ct-kpi-strip ct-kpi-strip--6">
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Active flows now</span><strong className="ct-kpi-card__val ct-c-rx">{s?.flows_active ?? '—'}</strong><small className="ct-muted">{s ? `${s.flows_total} in window` : ''}</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Outbound flows (PC → {name})</span><strong className="ct-kpi-card__val">{s ? formatBytes(s.bytes_out) : '—'}</strong><small className="ct-muted">{s?.outbound_flows ?? 0} flows · bytes both ways</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Inbound flows ({name} → PC)</span><strong className="ct-kpi-card__val">{s ? formatBytes(s.bytes_in) : '—'}</strong><small className="ct-muted">{s?.inbound_flows ?? 0} flows · bytes both ways</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">{name} hosts</span><strong className="ct-kpi-card__val">{s?.remote_hosts ?? '—'}</strong><small className="ct-muted">{s?.networks ?? 0} networks · {s?.programs ?? 0} programs</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Suspicious flows</span><strong className={`ct-kpi-card__val ${s?.suspicious_flows ? 'ct-c-crit' : ''}`}>{s?.suspicious_flows ?? '—'}</strong><small className="ct-muted">{s?.feed_matched_hosts ?? 0} feed-matched hosts</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Worldwide attacks from {name}</span><strong className="ct-kpi-card__val ct-c-warn">{snap?.world.attacks_last_hour ?? '—'}</strong><small className="ct-muted">reported, last hour</small></div>
      </div>

      <section className="ct-card">
        <h3>
          <Activity size={15} /> Traffic with {name}, per second (last 2 minutes)
        </h3>
        <EChartBox option={chart} height={200} />
      </section>

      <section className="ct-card ct-stack">
        <div className="ct-tabs" role="tablist" aria-label={`${name} live sections`}>
          {tabs.map(([id, label, n]) => (
            <button key={id} type="button" role="tab" aria-selected={tab === id} className={`ct-tab ${tab === id ? 'is-active' : ''}`} onClick={() => setTab(id)}>
              {label}
              {n != null && <span className="ct-tab__count">{n.toLocaleString()}</span>}
            </button>
          ))}
        </div>
        {tab !== 'world' && tab !== 'alerts' && (
          <div className="ct-filter-bar ct-wrap">
            <div className="ct-segmented" role="group" aria-label="Show">
              {(['all', 'active', 'suspicious'] as const).map((k) => (
                <button key={k} type="button" className={only === k ? 'is-active' : ''} aria-pressed={only === k} onClick={() => setOnly(k)}>
                  {k === 'all' ? 'All' : k === 'active' ? 'Active now' : 'Suspicious only'}
                </button>
              ))}
            </div>
            <input className="ct-input" type="search" placeholder="Search IP, program, network, port, DNS…" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search" />
            <span className="ct-text-xs ct-muted">Click a row for every detail and where it went.</span>
          </div>
        )}

        {tab === 'flows' && (
          <DataTable<TrackedFlow>
            caption={`Flows between this PC and ${name}`}
            rows={flows}
            rowKey={(f) => f.key}
            onRowClick={setSelFlow}
            selectedKey={selFlow?.key}
            rowClassName={(f) => [freshKeys.has(f.key) ? 'is-fresh' : '', isFlagged(f.reputation) ? 'is-flagged' : ''].join(' ') || undefined}
            emptyTitle={`No traffic with ${name} in this window`}
            emptyDescription={`Open a ${name} site or service (for example a .np website) and its flows appear here within a second.`}
            columns={[
              { key: 'st', header: 'State', sortable: true, getValue: (f) => (f.active ? 1 : 0), render: (f) => (f.active ? <span className="ct-badge ct-badge--ok">ACTIVE</span> : <span className="ct-badge ct-badge--neutral">ended</span>) },
              { key: 'd', header: 'Dir', sortable: true, getValue: (f) => f.direction, render: (f) => <DirIcon d={f.direction} /> },
              { key: 'p', header: 'Program', sortable: true, getValue: (f) => f.process_name || '', render: (f) => <span className="ct-text-xs">{f.process_name || <span className="ct-muted">—</span>}{f.process_pid ? <span className="ct-muted"> #{f.process_pid}</span> : ''}</span> },
              { key: 'l', header: 'Local', render: (f) => <code className="ct-text-xs">{f.local_ip}:{f.local_port}</code> },
              { key: 'r', header: `${name} host`, sortable: true, getValue: (f) => f.remote_ip, render: (f) => (
                <div className="ct-text-xs">
                  <code>{f.remote_ip}:{f.remote_port}</code>
                  <div className="ct-muted">{f.remote_rdns || f.remote_org || ''}</div>
                </div>
              ) },
              { key: 'n', header: 'Network / city', sortable: true, getValue: (f) => f.remote_org || '', render: (f) => <span className="ct-text-xs">{f.remote_org || '—'} <span className="ct-muted">{f.remote_asn || ''}{f.remote_city ? ` · ${f.remote_city}` : ''}</span></span> },
              { key: 'sv', header: 'Service', sortable: true, getValue: (f) => f.service || '', render: (f) => <span className="ct-text-xs">{f.protocol} {f.service || ''}</span> },
              { key: 'b', header: 'Bytes', sortable: true, type: 'number', getValue: (f) => f.bytes, render: (f) => <span className="ct-mono ct-text-xs">{formatBytes(f.bytes)}</span> },
              { key: 'du', header: 'Duration', sortable: true, type: 'number', getValue: (f) => f.duration_secs, render: (f) => <span className="ct-mono ct-text-xs">{dur(f.duration_secs)}</span> },
              { key: 'ls', header: 'Last seen', sortable: true, getValue: (f) => f.last_seen, render: (f) => <span className="ct-mono ct-text-xs">{t(f.last_seen)}</span> },
              { key: 'rep', header: 'Verdict', sortable: true, getValue: (f) => f.reputation, render: (f) => <span title={f.reasons.join('\n')}><ReputationBadge status={f.reputation} /></span> },
            ]}
          />
        )}

        {tab === 'hosts' && (
          <DataTable<RemoteHostLive>
            caption={`${name} hosts`}
            rows={hosts}
            rowKey={(h) => h.ip}
            onRowClick={(h) => onInvestigateIp(h.ip)}
            emptyTitle={`No ${name} host in this window`}
            columns={[
              { key: 'ip', header: 'IP', sortable: true, getValue: (h) => h.ip, render: (h) => <div className="ct-text-xs"><code>{h.ip}</code><div className="ct-muted">{h.rdns || ''}</div></div> },
              { key: 'o', header: 'Network', sortable: true, getValue: (h) => h.organization || '', render: (h) => <span className="ct-text-xs">{h.organization || '—'} <span className="ct-muted">{h.asn_str || ''}<br />{[h.city, h.region, h.network].filter(Boolean).join(' · ')}</span></span> },
              { key: 'f', header: 'Flows', sortable: true, type: 'number', getValue: (h) => h.flows, render: (h) => <span className="ct-mono ct-text-xs">{h.flows} <span className="ct-muted">({h.active_flows} active)</span></span> },
              { key: 'in', header: 'In', sortable: true, type: 'number', getValue: (h) => h.bytes_in, render: (h) => <span className="ct-mono ct-text-xs">{formatBytes(h.bytes_in)}</span> },
              { key: 'out', header: 'Out', sortable: true, type: 'number', getValue: (h) => h.bytes_out, render: (h) => <span className="ct-mono ct-text-xs">{formatBytes(h.bytes_out)}</span> },
              { key: 'pt', header: 'Ports', render: (h) => <span className="ct-mono ct-text-xs">{h.ports.join(', ')}</span> },
              { key: 'pr', header: 'Programs', render: (h) => <span className="ct-text-xs">{h.programs.join(', ') || '—'}</span> },
              { key: 'fd', header: 'Feeds / alerts', render: (h) => <span className="ct-text-xs">{h.feeds.join(', ') || '—'}{h.events ? ` · ${h.events} alerts` : ''}</span> },
              { key: 'rep', header: 'Verdict', sortable: true, getValue: (h) => h.reputation, render: (h) => <ReputationBadge status={h.reputation} /> },
            ]}
          />
        )}

        {tab === 'packets' && (
          <>
            {snap && snap.summary.wire_packets === 0 && !snap.capture_modes.some((m) => m.includes('packet')) && (
              <div className="ct-notice">
                <Info size={15} aria-hidden="true" />
                <span className="ct-text-xs">
                  Wire packets need raw capture. Run <code>sudo setcap cap_net_raw,cap_net_admin=eip backend-rust/target/release/cybertrace-core</code> and start the release binary; until then every flow above
                  still comes from the kernel's socket table.
                </span>
              </div>
            )}
            <DataTable<PacketLive>
              caption={`Wire packets to/from ${name}`}
              rows={packets}
              rowKey={(p) => p.id}
              onRowClick={setSelPacket}
              rowClassName={(p) => (p.suspicious ? 'is-flagged' : undefined)}
              emptyTitle={`No wire packet with ${name} captured in this window`}
              columns={[
                { key: 't', header: 'Captured', sortable: true, getValue: (p) => p.captured_at, render: (p) => <span className="ct-mono ct-text-xs">{t(p.captured_at)}</span> },
                { key: 'd', header: 'Dir', render: (p) => <DirIcon d={p.direction} /> },
                { key: 'f', header: 'From → To (where it went)', render: (p) => <code className="ct-text-xs">{p.src_ip}:{p.src_port} → {p.dst_ip}:{p.dst_port}</code> },
                { key: 'pr', header: 'Protocol', render: (p) => <span className="ct-text-xs">{p.protocol} {p.service || ''} {p.tcp_flags ? <span className="ct-muted">[{p.tcp_flags}]</span> : ''}</span> },
                { key: 'l', header: 'Size', sortable: true, type: 'number', getValue: (p) => p.frame_len, render: (p) => <span className="ct-mono ct-text-xs">{p.frame_len} B</span> },
                { key: 'ttl', header: 'TTL', render: (p) => <span className="ct-mono ct-text-xs">{p.ttl_hop_limit ?? '—'}</span> },
                { key: 'dns', header: 'DNS', render: (p) => <span className="ct-text-xs">{p.dns_query ? `${p.dns_query} ${p.dns_qtype || ''} ${p.dns_rcode || ''}` : '—'}</span> },
                { key: 'o', header: 'Remote network', render: (p) => <span className="ct-text-xs">{p.remote_org || '—'} <span className="ct-muted">{p.remote_city || ''}</span></span> },
                { key: 'pg', header: 'Program', render: (p) => <span className="ct-text-xs">{p.process_name || '—'}</span> },
                { key: 's', header: 'Verdict', render: (p) => (p.suspicious ? <span className="ct-badge ct-badge--warn" title={p.reason || ''}>SUSPICIOUS</span> : <span className="ct-muted ct-text-xs">no indicators</span>) },
              ]}
            />
          </>
        )}

        {tab === 'alerts' && (
          <DataTable
            caption={`Alerts about ${name}`}
            rows={snap?.events || []}
            rowKey={(e) => e.id}
            onRowClick={(e) => onInvestigateIp(e.primary_ip)}
            emptyTitle={`No alert about ${name} in this window`}
            columns={[
              { key: 't', header: 'Time', sortable: true, getValue: (e) => e.created_at, render: (e) => <span className="ct-mono ct-text-xs">{formatTimestamp(e.created_at)}</span> },
              { key: 's', header: 'Severity', render: (e) => <SeverityBadge severity={e.severity} /> },
              { key: 'ti', header: 'Alert', render: (e) => <span className="ct-text-xs"><strong>{e.title}</strong><br /><span className="ct-muted">{e.detection_reason}</span></span> },
              { key: 'ip', header: 'IP', render: (e) => <code className="ct-text-xs">{e.primary_ip}{e.peer_ip ? ` ↔ ${e.peer_ip}` : ''}</code> },
              { key: 'p', header: 'Port', render: (e) => <span className="ct-mono ct-text-xs">{e.protocol || ''} {e.dst_port ?? ''}</span> },
              { key: 'st', header: 'Status', render: (e) => <span className="ct-text-xs">{e.status}</span> },
            ]}
          />
        )}

        {tab === 'world' && (
          <div className="ct-stack">
            <div className="ct-notice">
              <Globe2 size={15} aria-hidden="true" />
              <span className="ct-text-xs">
                Third-party data about {name}, not your traffic: attacker IPs registered in {name} reported live to blocklist.de, packets DShield's worldwide sensors captured from them, and live BGP route updates of {name} networks (RIPE RIS).
                {snap?.world.sources.map((x) => ` ${x.name}: ${x.state}.`).join('')}
              </span>
            </div>
            <h4>
              <ShieldAlert size={14} /> Live attack reports from {name} ({wAttacks.length})
            </h4>
            <DataTable<AttackReport>
              caption={`Attacks from ${name}`}
              rows={wAttacks}
              rowKey={(a) => String(a.seq)}
              onRowClick={(a) => onInvestigateIp(a.ip)}
              emptyTitle={`No live attack report from ${name} yet`}
              emptyDescription="Reports arrive in batches once a minute."
              columns={[
                { key: 't', header: 'Reported', sortable: true, getValue: (a) => a.reported_at, render: (a) => <span className="ct-mono ct-text-xs">{t(a.reported_at)}</span> },
                { key: 'ip', header: 'IP', render: (a) => <code>{a.ip}</code> },
                { key: 'o', header: 'Network', render: (a) => <span className="ct-text-xs">{a.organization || '—'} <span className="ct-muted">{a.asn_str || ''} {a.city ? `· ${a.city}` : ''}</span></span> },
                { key: 'ty', header: 'Attack type', render: (a) => <AttackTypeTags types={a.attack_types} services={a.services} /> },
              ]}
            />
            <h4>
              <AlertTriangle size={14} /> Sensor packets from {name} attackers ({wPackets.length})
            </h4>
            <DataTable<GlobalPacket>
              caption={`Sensor packets from ${name}`}
              rows={wPackets}
              rowKey={(p) => String(p.seq)}
              onRowClick={(p) => onInvestigateIp(p.ip)}
              emptyTitle="No sensor packet collected yet"
              emptyDescription="DShield is asked about one live attacker every 15 s."
              columns={[
                { key: 't', header: 'Captured', sortable: true, getValue: (p) => p.captured_at, render: (p) => <span className="ct-mono ct-text-xs">{p.captured_at}</span> },
                { key: 'ip', header: 'From', render: (p) => <code className="ct-text-xs">{p.ip}:{p.source_port ?? '?'}</code> },
                { key: 'to', header: 'To (sensor port)', render: (p) => <span className="ct-text-xs">{p.protocol} {p.target_port ?? '?'} {p.service || ''} {p.flags ? `[${p.flags}]` : ''}</span> },
                { key: 'k', header: 'What it was', render: (p) => <span className="ct-text-xs">{p.scan_type}<br /><span className="ct-muted">{p.intent}</span></span> },
                { key: 's', header: 'Severity', render: (p) => <SeverityBadge severity={p.severity} /> },
              ]}
            />
            <h4>
              <Globe2 size={14} /> BGP route updates of {name} networks ({wBgp.length})
            </h4>
            <DataTable<BgpEvent>
              caption={`BGP updates for ${name}`}
              rows={wBgp}
              rowKey={(e) => String(e.seq)}
              emptyTitle="No sampled BGP update for this country yet"
              columns={[
                { key: 't', header: 'Time', render: (e) => <span className="ct-mono ct-text-xs">{e.timestamp.slice(11, 19)}</span> },
                { key: 'k', header: 'Type', render: (e) => <span className={`ct-bgp-kind ct-bgp-kind--${e.kind}`}>{e.kind.toUpperCase()}</span> },
                { key: 'p', header: 'Prefix', render: (e) => <code className="ct-text-xs">{e.prefixes[0]}{e.prefix_count > 1 ? ` +${e.prefix_count - 1}` : ''}</code> },
                { key: 'o', header: 'Origin', render: (e) => <span className="ct-text-xs">{e.origin_asn ? `AS${e.origin_asn}` : '—'} <span className="ct-muted">{e.origin_org || ''}</span></span> },
                { key: 'path', header: 'AS path (route it travels)', render: (e) => <code className="ct-text-xs ct-break">{e.as_path.join(' → ')}</code> },
              ]}
            />
          </div>
        )}
      </section>

      {snap && (
        <div className="ct-notice">
          <Info size={15} aria-hidden="true" />
          <span className="ct-text-xs">{snap.note}</span>
        </div>
      )}

      <ModalDialog open={Boolean(selFlow)} onClose={() => setSelFlow(null)} title={selFlow ? `Flow ${selFlow.remote_ip}:${selFlow.remote_port} (${selFlow.protocol})` : 'Flow'} wide>
        {selFlow && (
          <div className="ct-stack">
            <FlowPath f={selFlow} iso={iso} />
            <div className="ct-row ct-wrap">
              <ReputationBadge status={selFlow.reputation} />
              {selFlow.active ? <span className="ct-badge ct-badge--ok">ACTIVE</span> : <span className="ct-badge ct-badge--neutral">ended</span>}
              <button type="button" className="ct-btn ct-btn--sm" onClick={() => onInvestigateIp(selFlow.remote_ip)}>
                Full IP investigation
              </button>
            </div>
            <h4>Why this verdict</h4>
            <ul className="ct-text-sm">
              {selFlow.reasons.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
            <dl className="ct-dl">
              {(
                [
                  ['Direction', selFlow.direction === 'inbound' ? `Inbound: ${selFlow.remote_ip} → this PC` : `Outbound: this PC → ${selFlow.remote_ip}`],
                  ['Protocol / service', `${selFlow.protocol} ${selFlow.service || ''}`],
                  ['First seen', formatTimestamp(selFlow.first_seen)],
                  ['Last seen', formatTimestamp(selFlow.last_seen)],
                  ['Duration', dur(selFlow.duration_secs)],
                  ['Bytes / packets', `${formatBytes(selFlow.bytes)} · ${selFlow.packets.toLocaleString()} packets · ${selFlow.observations} observations`],
                  ['Connection states', selFlow.states.join(', ') || '—'],
                  ['TCP flags seen', selFlow.tcp_flags.join(', ') || '—'],
                  ['DNS names', selFlow.dns_names.join(', ') || '—'],
                  ['Program', selFlow.process_name ? `${selFlow.process_name} (PID ${selFlow.process_pid ?? '?'}, user ${selFlow.process_user ?? '?'})` : 'not readable'],
                  ['Executable', selFlow.process_exe || '—'],
                  ['Command line', selFlow.process_cmdline || '—'],
                  ['Remote network', `${selFlow.remote_org || '—'} ${selFlow.remote_asn || ''} ${selFlow.remote_network || ''}`],
                  ['Remote PTR', selFlow.remote_rdns || '—'],
                  ['Risk score', String(selFlow.risk_score)],
                  ['Interface / capture', `${selFlow.interface_name} · ${selFlow.capture_mode}`],
                ] as Array<[string, string]>
              ).map(([k, v]) => (
                <React.Fragment key={k}>
                  <dt>{k}</dt>
                  <dd className="ct-break">{v}</dd>
                </React.Fragment>
              ))}
            </dl>
            {(snap?.packets || []).some((p) => p.src_ip === selFlow.remote_ip || p.dst_ip === selFlow.remote_ip) && (
              <>
                <h4>Wire packets of this host</h4>
                <ol className="ct-text-xs ct-mono">
                  {(snap?.packets || [])
                    .filter((p) => p.src_ip === selFlow.remote_ip || p.dst_ip === selFlow.remote_ip)
                    .slice(0, 50)
                    .map((p) => (
                      <li key={p.id}>
                        {t(p.captured_at)} {p.src_ip}:{p.src_port} → {p.dst_ip}:{p.dst_port} {p.protocol} {p.tcp_flags || ''} {p.frame_len}B
                      </li>
                    ))}
                </ol>
              </>
            )}
          </div>
        )}
      </ModalDialog>

      <ModalDialog open={Boolean(selPacket)} onClose={() => setSelPacket(null)} title="Packet details" wide>
        {selPacket && (
          <div className="ct-stack">
            <p className="ct-text-sm">
              <DirIcon d={selPacket.direction} /> <code>{selPacket.src_ip}:{selPacket.src_port}</code> → <code>{selPacket.dst_ip}:{selPacket.dst_port}</code> · {selPacket.protocol} {selPacket.service || ''} · {selPacket.frame_len} bytes ·{' '}
              {formatTimestamp(selPacket.captured_at)}
            </p>
            <p className="ct-text-sm">{selPacket.suspicious ? <span className="ct-c-crit">Suspicious: {selPacket.reason}</span> : 'No indicator for the remote IP.'}</p>
            <h4>Decoded headers</h4>
            <pre className="ct-pre ct-text-xs">{JSON.stringify(selPacket.headers, null, 2)}</pre>
          </div>
        )}
      </ModalDialog>
    </div>
  );
};
