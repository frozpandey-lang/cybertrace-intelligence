import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Activity, Building2, Eye, Globe2, History, Info, Search, ShieldAlert, Network } from 'lucide-react';
import { api } from '../../api';
import type {
  CountryActivity,
  CountryAnalyticsRow,
  CountryLiveView,
  GlobalCountriesSnapshot,
  TimeFilterState,
} from '../../types';
import { formatBytes, formatTimestamp, ISO_ALPHA2_NAMES } from '../../utils/isoCountries';
import { CountryFlag } from '../../components/CountryFlag';
import { EChartBox } from '../../components/EChartBox';
import { WorldThreatMap, type MapMetricMode } from '../../components/WorldThreatMap';
import { useGlobalDrilldown } from '../../components/GlobalDrilldown';
import { DataTable, EmptyState, ErrorBanner, LoadingState, ReputationBadge, RiskMeter, SeverityBadge } from '../../components/UiPrimitives';
import { AXIS_LABEL, C_IN, C_OUT, Kpi, Provenance, SectionHead, SPLIT_LINE, TOOLTIP_DARK, donutOption, formatNumber, hbarOption } from './shared';

type Section = 'observed' | 'sessions' | 'third_party';

export const WorldTab: React.FC<{
  timeFilter: TimeFilterState;
  live: boolean;
  onInvestigateIp: (ip: string) => void;
}> = ({ timeFilter, live, onInvestigateIp }) => {
  const tf = useMemo<TimeFilterState>(() => (live ? { range: '1h' } : timeFilter), [live, timeFilter]);
  const [observed, setObserved] = useState<CountryAnalyticsRow[]>([]);
  const [global, setGlobal] = useState<GlobalCountriesSnapshot | null>(null);
  const [iso, setIso] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [mode, setMode] = useState<MapMetricMode>('connections');
  const [err, setErr] = useState<string | null>(null);
  const drill = useGlobalDrilldown(onInvestigateIp);

  const loadIndex = useCallback(async () => {
    try {
      const [o, g] = await Promise.all([api.getCountries(tf), api.getGlobalCountries().catch(() => null)]);
      setObserved(o);
      setGlobal(g);
      setErr(null);
    } catch (e) {
      setErr((e as Error).message);
    }
  }, [tf]);

  useEffect(() => {
    void loadIndex();
    if (!live) return;
    const id = window.setInterval(() => void loadIndex(), 15000);
    return () => window.clearInterval(id);
  }, [loadIndex, live]);

  const obsByIso = useMemo(() => new Map(observed.map((c) => [c.country_iso, c])), [observed]);
  const feedByIso = useMemo(() => new Map((global?.countries ?? []).map((c) => [c.iso, c])), [global]);

  const list = useMemo(() => {
    const q = query.trim().toLowerCase();
    return Object.entries(ISO_ALPHA2_NAMES)
      .filter(([code, name]) => !q || code.toLowerCase() === q || name.toLowerCase().includes(q))
      .map(([code, name]) => ({
        code,
        name,
        flows: obsByIso.get(code)?.total_connections ?? 0,
        feed: feedByIso.get(code)?.attacker_ips ?? 0,
      }))
      .sort((a, b) => b.flows - a.flows || b.feed - a.feed || a.name.localeCompare(b.name));
  }, [query, obsByIso, feedByIso]);

  return (
    <div className="ct-stack">
      {err && <ErrorBanner message={err} onRetry={() => void loadIndex()} />}
      <div className="ct-notice">
        <Info size={15} aria-hidden="true" /> Selecting a country shows <strong>only</strong> (1) traffic this sensor actually
        observed between this host and IPs registered in that country, and (2) records about that country's IPs in verified
        third-party datasets. It does <strong>not</strong> show, and cannot show, the network connections inside that country.
      </div>

      <div className="ct-grid ct-grid--map">
        <section className="ct-card">
          <div className="ct-row-between ct-wrap ct-mb-sm">
            <h3 className="ct-h2-inline"><Globe2 size={16} /> Observed traffic by country</h3>
            <div className="ct-segmented" role="tablist" aria-label="Map metric">
              {(['connections', 'inbound', 'outbound', 'volume', 'suspicious'] as MapMetricMode[]).map((m) => (
                <button key={m} type="button" role="tab" aria-selected={mode === m} className={mode === m ? 'is-active' : ''} onClick={() => setMode(m)}>
                  {m}
                </button>
              ))}
            </div>
          </div>
          <WorldThreatMap countries={observed} mode={mode} height={420} selectedIso={iso} onSelectCountry={setIso} />
          <div className="ct-prov-row ct-mt-xs">
            <Provenance kind="observed" source="this sensor" />
            <Provenance kind="estimated" source="country of IP registration (DB-IP Lite)" />
            <span className="ct-text-xs ct-muted">Click any country — including ones with no observed traffic.</span>
          </div>
        </section>

        <section className="ct-card ct-map-side">
          <label className="ct-input-icon">
            <Search size={14} aria-hidden="true" />
            <input type="search" className="ct-input" placeholder="Search 249 countries (name or ISO)…" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Search countries" />
          </label>
          <ul className="ct-country-rank ct-mt-sm" aria-label="Countries">
            {list.map((c) => (
              <li key={c.code}>
                <button type="button" className={iso === c.code ? 'is-active' : ''} onClick={() => setIso(c.code)} aria-pressed={iso === c.code}>
                  <CountryFlag iso={c.code} showCode={false} />
                  <span className="ct-truncate">{c.name}</span>
                  <span className="ct-text-xs ct-muted" title="observed flows · feed-listed IPs">
                    {c.flows ? <span className="ct-c-in">{formatNumber(c.flows)}</span> : '0'} · {c.feed ? <span className="ct-c-warn">{formatNumber(c.feed)}</span> : '0'}
                  </span>
                </button>
              </li>
            ))}
          </ul>
          <p className="ct-text-xs ct-muted ct-mt-sm">Numbers: <span className="ct-c-in">observed flows</span> · <span className="ct-c-warn">IPs listed by threat feeds</span></p>
        </section>
      </div>

      {iso ? (
        <CountryIntel key={iso} iso={iso} tf={tf} live={live} onInvestigateIp={onInvestigateIp} onOpenWorldwide={() => drill.openCountry(iso)} />
      ) : (
        <EmptyState title="Select a country" description="Pick a country on the map or in the list, e.g. Nepal (NP), to see its network intelligence." action={<button type="button" className="ct-btn ct-btn--sm" onClick={() => setIso('NP')}>Show Nepal</button>} />
      )}
      {drill.modals}
    </div>
  );
};

// ---------------------------------------------------------------------------------------------

const CountryIntel: React.FC<{
  iso: string;
  tf: TimeFilterState;
  live: boolean;
  onInvestigateIp: (ip: string) => void;
  onOpenWorldwide: () => void;
}> = ({ iso, tf, live, onInvestigateIp, onOpenWorldwide }) => {
  const [act, setAct] = useState<CountryActivity | null>(null);
  const [feed, setFeed] = useState<CountryLiveView | null>(null);
  const [feedErr, setFeedErr] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [section, setSection] = useState<Section>('observed');

  const load = useCallback(async () => {
    try {
      setAct(await api.getCountryActivity(iso, tf));
      setErr(null);
    } catch (e) {
      setErr((e as Error).message);
    }
    api
      .getGlobalCountry(iso)
      .then((v) => (setFeed(v), setFeedErr(null)))
      .catch((e: Error) => setFeedErr(e.message));
  }, [iso, tf]);

  useEffect(() => {
    void load();
    if (!live) return;
    const id = window.setInterval(() => void load(), 15000);
    return () => window.clearInterval(id);
  }, [load, live]);

  const name = ISO_ALPHA2_NAMES[iso] || iso;
  const s = act?.summary;

  const protoEntries = useMemo(() => {
    const m = new Map<string, number>();
    for (const f of act?.flows ?? []) m.set(f.protocol, (m.get(f.protocol) ?? 0) + f.byte_count);
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [act]);

  const packets = useMemo(() => {
    let sent = 0;
    let recv = 0;
    for (const f of act?.flows ?? []) {
      if (f.direction === 'inbound') recv += f.packet_count;
      else sent += f.packet_count;
    }
    return { sent, recv };
  }, [act]);

  const timeline = useMemo(() => {
    const flows = act?.flows ?? [];
    if (!flows.length) return null;
    const ts = flows.map((f) => new Date(f.observed_at).getTime());
    const span = Math.max(1, (Math.max(...ts) - Math.min(...ts)) / 1000);
    const bucket = [60, 300, 900, 3600, 10800, 21600, 86400].find((b) => span / b <= 96) ?? 86400;
    const m = new Map<number, { i: number; o: number }>();
    flows.forEach((f, idx) => {
      const k = Math.floor(ts[idx] / 1000 / bucket) * bucket * 1000;
      const e = m.get(k) ?? { i: 0, o: 0 };
      if (f.direction === 'inbound') e.i += f.byte_count;
      else e.o += f.byte_count;
      m.set(k, e);
    });
    const pts = [...m.entries()].sort((a, b) => a[0] - b[0]);
    return {
      tooltip: { ...TOOLTIP_DARK, trigger: 'axis', valueFormatter: (v: number) => formatBytes(v) },
      legend: { top: 0, textStyle: { color: '#cbd5e1', fontSize: 11 } },
      grid: { left: 8, right: 8, top: 30, bottom: 8, containLabel: true },
      xAxis: { type: 'time', axisLabel: AXIS_LABEL },
      yAxis: { type: 'value', axisLabel: { ...AXIS_LABEL, formatter: (v: number) => formatBytes(v) }, splitLine: SPLIT_LINE },
      series: [
        { name: `${iso} → this host`, type: 'bar', stack: 'x', itemStyle: { color: C_IN }, data: pts.map(([k, v]) => [k, v.i]) },
        { name: `this host → ${iso}`, type: 'bar', stack: 'x', itemStyle: { color: C_OUT }, data: pts.map(([k, v]) => [k, v.o]) },
      ],
      _bucket: bucket,
    };
  }, [act, iso]);

  const suspicious = (act?.remote_hosts ?? []).filter((h) => h.risk_score >= 25 || h.threat_match_count > 0);

  return (
    <div className="ct-stack">
      <section className="ct-card">
        <div className="ct-row-between ct-wrap">
          <div>
            <h2 className="ct-h2-inline">
              <CountryFlag iso={iso} size="lg" showCode={false} /> Country: {name} <small className="ct-muted">({iso})</small>
            </h2>
            <p className="ct-text-xs ct-muted">
              Range {act?.range ?? tf.range} · generated {formatTimestamp(act?.generated_at)} · sensor host <code>{act?.local_hostname ?? '—'}</code>
            </p>
          </div>
          <button type="button" className="ct-btn ct-btn--sm" onClick={onOpenWorldwide}>
            <Globe2 size={14} /> Worldwide feed dossier (every listed IP, BGP, DShield)
          </button>
        </div>
        {err && <ErrorBanner message={err} />}
        {!act ? (
          <LoadingState label={`Collecting observed traffic for ${name}...`} />
        ) : (
          <>
            <div className="ct-kpi-strip ct-kpi-strip--6 ct-mt-sm">
              <Kpi label={`${iso} IPs seen`} value={formatNumber(s!.remote_ips)} sub={`${s!.asns} ASNs`} />
              <Kpi label="Sessions (flows)" value={formatNumber(s!.flows)} sub={`${s!.inbound_flows} in · ${s!.outbound_flows} out`} />
              <Kpi label={`Received from ${iso}`} value={formatBytes(s!.bytes_in)} sub={`${formatNumber(packets.recv)} packets`} tone={C_IN} />
              <Kpi label={`Sent to ${iso}`} value={formatBytes(s!.bytes_out)} sub={`${formatNumber(packets.sent)} packets`} tone={C_OUT} />
              <Kpi label="Total transferred" value={formatBytes(s!.bytes_in + s!.bytes_out)} sub={s!.first_seen ? `${formatTimestamp(s!.first_seen)} → ${formatTimestamp(s!.last_seen)}` : 'no traffic'} />
              <Kpi label="Suspicious IPs" value={formatNumber(s!.suspicious_ips)} sub={`${s!.security_events} security events`} tone={s!.suspicious_ips ? 'var(--ct-crit)' : undefined} />
            </div>
            <div className="ct-prov-row">
              <Provenance kind="observed" source="this sensor ↔ IPs registered in this country" updated={act.generated_at} />
              <span className="ct-text-xs ct-muted">{act.attribution_note}</span>
            </div>
          </>
        )}
      </section>

      <div className="ct-tabs" role="tablist" aria-label="Country sections">
        {(
          [
            ['observed', 'Observed by this sensor', <Eye size={14} key="o" />, s?.remote_ips ?? null],
            ['sessions', 'Network sessions & history', <History size={14} key="s" />, s?.flows ?? null],
            ['third_party', 'Threat intelligence (third-party)', <ShieldAlert size={14} key="t" />, feed?.ips_total ?? null],
          ] as Array<[Section, string, React.ReactNode, number | null]>
        ).map(([id, label, icon, count]) => (
          <button key={id} type="button" role="tab" aria-selected={section === id} className={`ct-tab ${section === id ? 'is-active' : ''}`} onClick={() => setSection(id)}>
            {icon} {label}
            {count != null && <span className="ct-tab__count">{formatNumber(count)}</span>}
          </button>
        ))}
      </div>

      {section === 'observed' && act && (
        act.summary.flows === 0 ? (
          <EmptyState
            title={`This sensor has not observed traffic with ${name} in this range`}
            description="That only means this host did not talk to IPs registered there. Check the third-party tab for what feeds report about the country."
          />
        ) : (
          <div className="ct-stack">
            <div className="ct-grid ct-grid--3">
              <section className="ct-card">
                <SectionHead title="Protocol distribution (bytes)" icon={<Activity size={16} />}><Provenance kind="observed" /></SectionHead>
                <EChartBox option={donutOption(protoEntries, formatBytes)} height={240} />
              </section>
              <section className="ct-card">
                <SectionHead title="ISPs / ASNs" icon={<Building2 size={16} />}><Provenance kind="estimated" /></SectionHead>
                <EChartBox
                  option={hbarOption(act.asns.slice(0, 10).map((a) => a.organization || a.asn_str), act.asns.slice(0, 10).map((a) => a.bytes), '#38bdf8', formatBytes)}
                  height={240}
                />
              </section>
              <section className="ct-card">
                <SectionHead title="Source / destination on this side" icon={<Network size={16} />}><Provenance kind="observed" /></SectionHead>
                <p className="ct-text-xs ct-muted">
                  The other end of every observed {iso} session is this host. Local endpoints and programs involved:
                </p>
                <ul className="ct-compact-list">
                  {act.inbound_targets.slice(0, 6).map((t) => (
                    <li key={`${t.local_ip}:${t.local_port}`}>
                      <code>{t.local_ip}:{t.local_port}</code> {t.service ? `(${t.service})` : ''} ← {t.remote_ips.length} {iso} IPs · {formatBytes(t.bytes)}
                    </li>
                  ))}
                  {act.programs.slice(0, 6).map((p) => (
                    <li key={`${p.program.name}-${p.program.pid}`}>
                      <strong>{p.program.name || 'unknown program'}</strong> → {p.remote_ips} IPs · {formatBytes(p.bytes)}
                    </li>
                  ))}
                  {!act.inbound_targets.length && !act.programs.length && <li className="ct-muted">No program attribution available.</li>}
                </ul>
              </section>
            </div>

            <section className="ct-card">
              <SectionHead title={`Source & destination IP addresses in ${name}`} icon={<Globe2 size={16} />}>
                <Provenance kind="observed" source="flows" />
                <Provenance kind="estimated" source="geo / ASN" />
                <Provenance kind="third_party" source="reputation" />
              </SectionHead>
              <DataTable
                caption={`IPs registered in ${name} that talked to this host`}
                rows={act.remote_hosts}
                rowKey={(r) => r.ip}
                columns={[
                  {
                    key: 'ip',
                    header: 'IP',
                    sortable: true,
                    getValue: (r) => r.ip,
                    render: (r) => (
                      <div>
                        <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(r.ip)}><code>{r.ip}</code></button>
                        {r.reverse_dns && <div className="ct-text-xs ct-muted ct-truncate">{r.reverse_dns}</div>}
                      </div>
                    ),
                  },
                  {
                    key: 'role',
                    header: 'Role',
                    sortable: true,
                    getValue: (r) => (r.inbound_flows > 0 ? 'source' : 'destination'),
                    render: (r) => (
                      <span className="ct-text-xs">
                        {r.inbound_flows > 0 && <span className="ct-dir ct-dir--in">source ({r.inbound_flows})</span>}{' '}
                        {r.outbound_flows > 0 && <span className="ct-dir ct-dir--out">destination ({r.outbound_flows})</span>}
                      </span>
                    ),
                  },
                  { key: 'isp', header: 'ISP / ASN', sortable: true, getValue: (r) => r.organization || '', render: (r) => (<div><div className="ct-truncate">{r.organization || <span className="ct-muted">unknown</span>}</div><div className="ct-text-xs ct-muted">{r.asn_str || '—'} · {r.network_range || ''}</div></div>) },
                  { key: 'b', header: 'Bytes', sortable: true, type: 'number', getValue: (r) => r.bytes, render: (r) => formatBytes(r.bytes) },
                  { key: 'svc', header: 'Ports / services', render: (r) => <span className="ct-text-xs">{r.protocols.join(', ')} · {(r.services.length ? r.services : r.remote_ports.map(String)).slice(0, 5).join(', ')}</span> },
                  { key: 'prog', header: 'Programs', render: (r) => <span className="ct-text-xs">{r.programs.map((p) => p.name).filter(Boolean).join(', ') || '—'}</span> },
                  { key: 'rep', header: 'Reputation', sortable: true, getValue: (r) => r.reputation_status || '', render: (r) => (r.reputation_status ? <ReputationBadge status={r.reputation_status} /> : '—') },
                  { key: 'risk', header: 'Risk', sortable: true, type: 'number', getValue: (r) => r.risk_score, render: (r) => <RiskMeter score={r.risk_score} /> },
                  { key: 'ls', header: 'Last seen', sortable: true, getValue: (r) => r.last_seen, render: (r) => <span className="ct-text-xs">{formatTimestamp(r.last_seen)}</span> },
                ]}
              />
            </section>

            {suspicious.length > 0 && (
              <section className="ct-card">
                <SectionHead title={`Suspicious IPs from ${name} seen by this sensor`} icon={<ShieldAlert size={16} />}>
                  <Provenance kind="third_party" source="feed matches" />
                </SectionHead>
                <ul className="ct-compact-list">
                  {suspicious.map((h) => (
                    <li key={h.ip}>
                      <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(h.ip)}><code>{h.ip}</code></button> — risk {h.risk_score}, {h.threat_match_count} feed matches, {h.security_events} events
                    </li>
                  ))}
                </ul>
              </section>
            )}

            {act.security_events.length > 0 && (
              <section className="ct-card">
                <SectionHead title="Security events" icon={<ShieldAlert size={16} />}><Provenance kind="observed" source="correlator" /></SectionHead>
                <ul className="ct-compact-list">
                  {act.security_events.slice(0, 30).map((e) => (
                    <li key={e.id}><SeverityBadge severity={e.severity} /> {formatTimestamp(e.created_at)} — {e.title} (<code>{e.primary_ip}</code>)</li>
                  ))}
                </ul>
              </section>
            )}
          </div>
        )
      )}

      {section === 'sessions' && act && (
        <div className="ct-stack">
          {timeline ? (
            <section className="ct-card">
              <SectionHead title={`Historical traffic with ${name} (${Math.round((timeline as { _bucket: number })._bucket / 60)}-min buckets)`} icon={<History size={16} />}>
                <Provenance kind="observed" />
              </SectionHead>
              <EChartBox option={timeline} height={260} />
            </section>
          ) : (
            <EmptyState title="No sessions in this range" description="Widen the time range to look further back." />
          )}
          {act.flows.length > 0 && (
            <section className="ct-card">
              <SectionHead title={`Network sessions (${act.flows.length})`} icon={<Activity size={16} />}><Provenance kind="observed" source="connection_records" /></SectionHead>
              <DataTable
                caption={`Sessions with ${name}`}
                rows={act.flows}
                rowKey={(r) => r.id}
                columns={[
                  { key: 't', header: 'Observed', sortable: true, getValue: (r) => r.observed_at, render: (r) => <span className="ct-text-xs">{formatTimestamp(r.observed_at)}</span> },
                  { key: 'd', header: 'Dir / proto', sortable: true, getValue: (r) => r.direction, render: (r) => <span><span className="ct-badge ct-badge--info">{r.protocol}</span> <small className="ct-muted">{r.direction}</small></span> },
                  { key: 's', header: 'Source', render: (r) => <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(r.src_ip)}><CountryFlag iso={r.src_country_iso} /><code>{r.src_ip}:{r.src_port}</code></button> },
                  { key: 'ds', header: 'Destination', render: (r) => <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(r.dst_ip)}><CountryFlag iso={r.dst_country_iso} /><code>{r.dst_ip}:{r.dst_port}</code></button> },
                  { key: 'p', header: 'Program', render: (r) => <span className="ct-text-xs">{r.process_name || '—'}</span> },
                  { key: 'pk', header: 'Pkts', sortable: true, type: 'number', getValue: (r) => r.packet_count, render: (r) => formatNumber(r.packet_count) },
                  { key: 'b', header: 'Bytes', sortable: true, type: 'number', getValue: (r) => r.byte_count, render: (r) => formatBytes(r.byte_count) },
                  { key: 'r', header: 'Risk', sortable: true, type: 'number', getValue: (r) => r.risk_score, render: (r) => <RiskMeter score={r.risk_score} /> },
                ]}
              />
            </section>
          )}
        </div>
      )}

      {section === 'third_party' && (
        <ThirdPartySection iso={iso} name={name} feed={feed} err={feedErr} onInvestigateIp={onInvestigateIp} onOpenWorldwide={onOpenWorldwide} />
      )}
    </div>
  );
};

const ThirdPartySection: React.FC<{
  iso: string;
  name: string;
  feed: CountryLiveView | null;
  err: string | null;
  onInvestigateIp: (ip: string) => void;
  onOpenWorldwide: () => void;
}> = ({ iso, name, feed, err, onInvestigateIp, onOpenWorldwide }) => {
  if (err) return <ErrorBanner message={`Third-party datasets unavailable: ${err}`} />;
  if (!feed) return <LoadingState label="Loading feed and community-sensor records..." />;
  return (
    <div className="ct-stack">
      <div className="ct-notice ct-notice--warn">
        These are <strong>claims by external sources</strong> about IPs registered in {name}, not traffic seen by this sensor.
        A listing means a feed reported the address (scanning, brute force, C2…); it is not proof that the address is malicious
        today. {feed.note}
      </div>
      <div className="ct-kpi-strip ct-kpi-strip--4">
        <Kpi label="IPs in feeds" value={formatNumber(feed.ips_total)} sub={`${formatNumber(feed.feed_attackers_total)} feed attacker records`} />
        <Kpi label="Live attack reports (1 h)" value={formatNumber(feed.live_attacks.length)} sub="blocklist.de" />
        <Kpi label="DShield top sources" value={formatNumber(feed.dshield_sources.length)} sub="SANS ISC" />
        <Kpi label="BGP updates sampled" value={formatNumber(feed.bgp_events.length)} sub="RIPE RIS" />
      </div>
      <div className="ct-prov-row">
        <Provenance kind="third_party" source="abuse.ch · Spamhaus · ET · CINS · blocklist.de · FireHOL · DShield · RIPE RIS" updated={feed.now} />
      </div>
      <div className="ct-grid ct-grid--2">
        <section className="ct-card">
          <SectionHead title="Threat categories" icon={<ShieldAlert size={16} />}><Provenance kind="third_party" /></SectionHead>
          {feed.categories.length ? (
            <EChartBox option={donutOption(feed.categories.slice(0, 8).map((c) => [c.label || c.key, c.count]), formatNumber)} height={240} />
          ) : (
            <p className="ct-muted ct-text-sm">No feed categories for {iso}.</p>
          )}
        </section>
        <section className="ct-card">
          <SectionHead title="Networks with listed IPs" icon={<Building2 size={16} />}><Provenance kind="third_party" /><Provenance kind="estimated" /></SectionHead>
          {feed.networks.length ? (
            <EChartBox option={hbarOption(feed.networks.slice(0, 10).map((n) => n.label || n.key), feed.networks.slice(0, 10).map((n) => n.count), C_OUT, formatNumber)} height={240} />
          ) : (
            <p className="ct-muted ct-text-sm">No networks.</p>
          )}
        </section>
      </div>
      <section className="ct-card">
        <SectionHead title={`IPs in ${name} reported by threat feeds (top ${Math.min(feed.ips.length, 500)})`} icon={<ShieldAlert size={16} />}>
          <Provenance kind="third_party" />
          <button type="button" className="ct-btn ct-btn--sm" onClick={onOpenWorldwide}>Open full dossier</button>
        </SectionHead>
        <DataTable
          caption={`Feed-listed IPs in ${name}`}
          rows={feed.ips.slice(0, 500)}
          rowKey={(r) => r.ip}
          columns={[
            { key: 'ip', header: 'IP', sortable: true, getValue: (r) => r.ip, render: (r) => <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(r.ip)}><code>{r.ip}</code></button> },
            { key: 'org', header: 'ISP / ASN', sortable: true, getValue: (r) => r.organization || '', render: (r) => (<div><div className="ct-truncate">{r.organization || '—'}</div><div className="ct-text-xs ct-muted">{r.asn_str || ''} {r.city ? `· ${r.city}` : ''}</div></div>) },
            { key: 'cat', header: 'Categories', render: (r) => <span className="ct-text-xs">{r.categories.join(', ') || '—'}</span> },
            { key: 'feeds', header: 'Reported by', render: (r) => <span className="ct-text-xs">{r.feeds.join(', ')}</span> },
            { key: 'seen', header: 'Seen by this sensor', sortable: true, getValue: (r) => (r.seen_by_sensor ? 1 : 0), render: (r) => (r.seen_by_sensor ? <span className="ct-badge ct-badge--crit">yes</span> : <span className="ct-muted">no</span>) },
            { key: 'risk', header: 'Risk', sortable: true, type: 'number', getValue: (r) => r.risk_score ?? 0, render: (r) => (r.risk_score != null ? <RiskMeter score={r.risk_score} /> : '—') },
            { key: 'ls', header: 'Last reported', sortable: true, getValue: (r) => r.last_seen || '', render: (r) => <span className="ct-text-xs">{formatTimestamp(r.last_seen)}</span> },
          ]}
        />
      </section>
    </div>
  );
};
