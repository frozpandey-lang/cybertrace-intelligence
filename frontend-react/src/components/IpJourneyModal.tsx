import React, { useEffect, useMemo, useState } from 'react';
import type * as echarts from 'echarts';
import { Crosshair, FileSearch, Network, Radar, Route, ShieldAlert, Waves } from 'lucide-react';
import { api } from '../api';
import type { IpJourney, IpLiveView, PacketRecord } from '../types';
import { formatTimestamp, ISO_ALPHA2_NAMES } from '../utils/isoCountries';
import { CountryFlag } from './CountryFlag';
import { EChartBox } from './EChartBox';
import { CopyButtons, DeviceCard, packetDetailText, packetLine } from './PacketPlainText';
import { RouteTracePanel } from './RouteTracePanel';
import { DataTable, ErrorBanner, LoadingState, ModalDialog, RiskMeter } from './UiPrimitives';

type Tab = 'packets' | 'targets' | 'route' | 'evidence';
type FeedEntry = IpJourney['feed_history'][number];
type PortEntry = IpJourney['targeted_ports'][number];
/** What the user clicked in "What it attacked": a targeted port, or a feed's per-service entry. */
type Selection = { kind: 'port'; port: number; protocol: string } | { kind: 'feed'; raw_key: string };

/** Ports behind DShield's named per-service feed keys (e.g. blocklist.de "ssh", "mail"). */
const NAMED_SERVICE_PORTS: Record<string, number[]> = {
  SSH: [22, 2222],
  'Mail (SMTP/POP/IMAP)': [25, 465, 587, 110, 995, 143, 993],
  'Web server (Apache)': [80, 443, 8080, 8443],
  'Web login brute force': [80, 443, 8080, 8443],
  'Web bots / spam bots': [80, 443, 8080, 8443],
  IMAP: [143, 993],
  POP3: [110, 995],
  SMTP: [25, 465, 587],
  'Web CMS login (WordPress/Joomla)': [80, 443, 8080, 8443],
  'Web server (HTTP)': [80, 443, 8080, 8443],
  Telnet: [23, 2323],
  RDP: [3389],
  VNC: [5900, 5901],
  MySQL: [3306],
  FTP: [20, 21],
  'SIP / VoIP': [5060, 5061],
  'Asterisk VoIP': [5060, 5061],
  'IRC bot': [6667, 6697],
};
const feedPorts = (f: FeedEntry): number[] => (f.port != null ? [f.port] : f.service ? NAMED_SERVICE_PORTS[f.service] ?? [] : []);
const flagSummary = (rows: PacketRecord[]) => {
  const m = new Map<string, { n: number; meaning: string | null }>();
  for (const p of rows) {
    const k = p.flags || (p.protocol === 'TCP' ? 'none' : p.protocol);
    const e = m.get(k) || { n: 0, meaning: p.flags_meaning };
    e.n += 1;
    m.set(k, e);
  }
  return Array.from(m.entries()).sort((a, b) => b[1].n - a[1].n);
};
const countryLabel = (iso: string | null | undefined) => (iso ? ISO_ALPHA2_NAMES[iso] || iso : 'Unknown');

export const IpJourneyModal: React.FC<{
  ip: string | null;
  onClose: () => void;
  onInvestigateIp: (ip: string) => void;
  onOpenAsn: (asn: number) => void;
}> = ({ ip, onClose, onInvestigateIp, onOpenAsn }) => {
  const [view, setView] = useState<IpLiveView | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>('packets');
  const [sel, setSel] = useState<Selection | null>(null);
  const [pkt, setPkt] = useState<PacketRecord | null>(null);
  const [plain, setPlain] = useState(false);

  useEffect(() => {
    if (!ip) return;
    setView(null);
    setTab('packets');
    setSel(null);
    setPkt(null);
    setLoading(true);
    setError(null);
    api
      .getGlobalIp(ip)
      .then(setView)
      .catch((e) => setError((e as Error).message))
      .finally(() => setLoading(false));
  }, [ip]);

  const j = view?.journey;
  const d = j?.dshield;
  const geo = view?.geo;

  // Packets per hour, stacked by targeted service: when and what it hit.
  const timeline = useMemo<echarts.EChartsCoreOption | null>(() => {
    if (!j || j.packets.length === 0) return null;
    const services = Array.from(new Set(j.targeted_ports.slice(0, 6).map((p) => `${p.port}${p.service ? ` ${p.service}` : ''}`)));
    const label = (p: PacketRecord) => {
      const key = `${p.target_port}${p.service ? ` ${p.service}` : ''}`;
      return services.includes(key) ? key : 'other';
    };
    const buckets = new Map<string, Map<string, number>>();
    for (const p of j.packets) {
      const hour = p.timestamp.slice(0, 13) + ':00';
      const m = buckets.get(hour) || new Map<string, number>();
      m.set(label(p), (m.get(label(p)) || 0) + 1);
      buckets.set(hour, m);
    }
    const hours = Array.from(buckets.keys()).sort();
    const all = [...services, ...(j.packets.some((p) => label(p) === 'other') ? ['other'] : [])];
    return {
      backgroundColor: 'transparent',
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      legend: { top: 0, textStyle: { color: '#c7d7ee' } },
      grid: { left: 40, right: 12, top: 34, bottom: 30 },
      xAxis: { type: 'category', data: hours.map((h) => h.slice(5)), axisLabel: { color: '#8ea3c3' } },
      yAxis: { type: 'value', name: 'packets', axisLabel: { color: '#8ea3c3' }, splitLine: { lineStyle: { color: '#1e2d4a' } } },
      series: all.map((s) => ({ name: s, type: 'bar', stack: 'p', data: hours.map((h) => buckets.get(h)?.get(s) || 0) })),
    };
  }, [j]);

  // Everything logged for the selected service: its packets and the feed history that covers it.
  const detail = useMemo(() => {
    if (!j || !sel) return null;
    let ports: number[];
    let protocol: string | null = null;
    let title: string;
    if (sel.kind === 'port') {
      ports = [sel.port];
      protocol = sel.protocol;
      const t = j.targeted_ports.find((p) => p.port === sel.port && p.protocol === sel.protocol);
      title = `${sel.port}/${sel.protocol}${t?.service ? ` · ${t.service}` : ''}`;
    } else {
      const f = j.feed_history.find((x) => x.raw_key === sel.raw_key);
      if (!f) return null;
      ports = feedPorts(f);
      title = `${f.feed} · ${f.service || (f.port != null ? `port ${f.port}` : 'general listing')}`;
    }
    const packets = j.packets.filter((p) => p.target_port != null && ports.includes(p.target_port) && (!protocol || p.protocol === protocol));
    const feeds = j.feed_history.filter((f) => (sel.kind === 'feed' ? f.raw_key === sel.raw_key : feedPorts(f).some((x) => ports.includes(x))));
    const general = sel.kind === 'port' ? j.feed_history.filter((f) => feedPorts(f).length === 0) : [];
    const srcPorts = new Set(packets.map((p) => p.source_port).filter((x) => x != null));
    const days = new Set(packets.map((p) => p.timestamp.slice(0, 10)));
    return { title, ports, packets, feeds, general, srcPorts: srcPorts.size, days: days.size, flags: flagSummary(packets) };
  }, [j, sel]);

  const tabs: Array<[Tab, string, React.ReactNode, number | null]> = [
    ['packets', 'Packets it sent', <Waves size={14} key="p" />, j?.packets_total ?? null],
    ['targets', 'What it attacked', <Crosshair size={14} key="t" />, j ? j.targeted_ports.length + j.feed_history.length : null],
    ['route', 'Route trace (BGP)', <Route size={14} key="r" />, null],
    ['evidence', 'Feed evidence', <ShieldAlert size={14} key="e" />, view ? view.indicators.length + view.live_reports.length : null],
  ];

  return (
    <ModalDialog open={Boolean(ip)} onClose={onClose} title={`IP packet journey — ${ip ?? ''}`} wide>
      {loading && <LoadingState label={`Collecting ${ip}'s packet log from DShield's worldwide sensors…`} />}
      {error && <ErrorBanner message={error} />}
      {view && j && geo && (
        <div className="ct-stack">
          <div className="ct-dossier__head">
            <div>
              <h3 className="ct-attacker-detail__title">
                <CountryFlag iso={geo.country_iso} countryName={geo.country_name} showName size="md" />
                <code>{view.ip}</code>
                {view.attacker && <RiskMeter score={view.attacker.risk_score} />}
              </h3>
              <div className="ct-muted ct-text-sm">
                {geo.organization || d?.as_name || 'Unknown network'} ·{' '}
                {geo.asn ? (
                  <button type="button" className="ct-ip-link" onClick={() => onOpenAsn(geo.asn!)}>
                    AS{geo.asn}
                  </button>
                ) : (
                  'ASN unknown'
                )}{' '}
                · <code>{d?.network || geo.network_range || 'no CIDR'}</code> · {[geo.city, countryLabel(geo.country_iso)].filter(Boolean).join(', ')}
              </div>
            </div>
            <div className="ct-btn-row">
              <button type="button" className="ct-btn ct-btn--sm ct-btn--primary" onClick={() => onInvestigateIp(view.ip)}>
                <Radar size={14} /> Full investigation + Nmap
              </button>
            </div>
          </div>

          <div className="ct-kpi-strip ct-kpi-strip--5">
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">DShield reports</span>
              <strong className="ct-kpi-card__val ct-c-crit">{d?.reports?.toLocaleString() ?? '—'}</strong>
              <small className="ct-muted">packets logged by sensors</small>
            </div>
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">Victims hit</span>
              <strong className="ct-kpi-card__val ct-c-warn">{d?.targets?.toLocaleString() ?? '—'}</strong>
              <small className="ct-muted">distinct target hosts</small>
            </div>
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">Active</span>
              <strong className="ct-kpi-card__val ct-text-md">{d?.first_seen ? `${d.first_seen} → ${d.last_seen ?? '?'}` : '—'}</strong>
              <small className="ct-muted">first → last report</small>
            </div>
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">Services targeted</span>
              <strong className="ct-kpi-card__val">{j.targeted_ports.length}</strong>
              <small className="ct-muted">{j.targeted_ports.slice(0, 3).map((p) => p.service || p.port).join(', ') || '—'}</small>
            </div>
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">Abuse contact</span>
              <strong className="ct-kpi-card__val ct-text-md">{d?.abuse_contact || '—'}</strong>
              <small className="ct-muted">report abuse to the network</small>
            </div>
          </div>

          <div className="ct-tabs" role="tablist" aria-label="IP journey sections">
            {tabs.map(([id, label, icon, count]) => (
              <button key={id} type="button" role="tab" aria-selected={tab === id} className={`ct-tab ${tab === id ? 'is-active' : ''}`} onClick={() => setTab(id)}>
                {icon}
                {label}
                {count !== null && <span className="ct-tab__count">{count}</span>}
              </button>
            ))}
          </div>

          {tab === 'packets' && (
            <div className="ct-stack" role="tabpanel">
              <div className="ct-notice">
                <FileSearch size={15} aria-hidden="true" />
                <span className="ct-text-xs">{j.note}</span>
              </div>
              {j.errors.length > 0 && <p className="ct-text-xs ct-c-warn">Partial data: {j.errors.join('; ')}</p>}
              <DeviceCard device={j.device} />
              {timeline && (
                <section className="ct-card">
                  <h4>Packets over time, by targeted service</h4>
                  <EChartBox option={timeline} height={220} />
                </section>
              )}
              <div className="ct-dossier__head">
                <h4>Packets it sent — click one for every detail</h4>
                <div className="ct-tabs" role="tablist" aria-label="Packet view">
                  <button type="button" role="tab" aria-selected={!plain} className={`ct-tab ${!plain ? 'is-active' : ''}`} onClick={() => setPlain(false)}>
                    Table
                  </button>
                  <button type="button" role="tab" aria-selected={plain} className={`ct-tab ${plain ? 'is-active' : ''}`} onClick={() => setPlain(true)}>
                    Plain text
                  </button>
                </div>
              </div>
              {plain ? (
                <section className="ct-card">
                  <CopyButtons text={j.packets.map((p) => packetLine(view.ip, p)).join('\n')} filename={`${view.ip}-packets.txt`} />
                  <pre className="ct-code-block ct-plain-log">{j.packets.length ? j.packets.map((p) => packetLine(view.ip, p)).join('\n') : 'No packet records.'}</pre>
                </section>
              ) : (
                <DataTable<PacketRecord>
                  caption={`Packets from ${view.ip} logged by DShield sensors`}
                  rows={j.packets}
                  rowKey={(p) => `${p.timestamp}-${p.source_port}-${p.target_port}`}
                  onRowClick={(p) => setPkt(p)}
                  selectedKey={pkt ? `${pkt.timestamp}-${pkt.source_port}-${pkt.target_port}` : null}
                  emptyTitle="No packet records"
                  emptyDescription={
                    d?.reports
                      ? `DShield's summary counts ${d.reports} reports (${d.first_seen ?? '?'} → ${d.last_seen ?? '?'}), but its per-packet log only keeps the most recent days, and this IP has sent nothing logged in that window. See "What it attacked" for its per-service feed history.`
                      : "DShield's sensors have not logged packets from this IP recently. That does not mean it is harmless."
                  }
                  columns={[
                    { key: 't', header: 'Time (UTC)', sortable: true, getValue: (p) => p.timestamp, render: (p) => <span className="ct-mono ct-text-xs">{p.timestamp}</span> },
                    { key: 'pr', header: 'Proto', sortable: true, getValue: (p) => p.protocol, render: (p) => <span className="ct-text-xs">{p.protocol}</span> },
                    {
                      key: 'flow',
                      header: 'Packet',
                      render: (p) => (
                        <span className="ct-mono ct-text-xs">
                          {view.ip}:{p.source_port ?? '?'} → <span className="ct-muted">sensor</span>:<strong className="ct-c-crit">{p.target_port ?? '?'}</strong>
                        </span>
                      ),
                    },
                    { key: 'svc', header: 'Targeted service', sortable: true, getValue: (p) => p.service || '', render: (p) => <strong>{p.service || (p.target_port != null ? `port ${p.target_port}` : '—')}</strong> },
                    { key: 'fl', header: 'TCP flags', render: (p) => <code className="ct-text-xs">{p.flags || '—'}</code> },
                    { key: 'st', header: 'Scan type', sortable: true, getValue: (p) => p.classification?.scan_type || '', render: (p) => <span className="ct-text-xs">{p.classification?.scan_type || '—'}</span> },
                    {
                      key: 'in',
                      header: 'What it was after',
                      sortable: true,
                      getValue: (p) => p.classification?.intent || '',
                      render: (p) =>
                        p.classification ? (
                          <span className="ct-text-xs">
                            <span className={`ct-badge ct-badge--${p.classification.severity === 'critical' ? 'crit' : p.classification.severity === 'high' ? 'high' : p.classification.severity === 'medium' ? 'warn' : 'neutral'}`}>
                              {p.classification.severity}
                            </span>{' '}
                            {p.classification.intent}
                          </span>
                        ) : (
                          '—'
                        ),
                    },
                  ]}
                />
              )}
              {pkt && !plain && (
                <section className="ct-card ct-attacker-detail">
                  <div className="ct-dossier__head">
                    <h3>Packet detail</h3>
                    <div className="ct-btn-row">
                      <CopyButtons text={packetDetailText(view.ip, pkt, j.packets, j.device)} filename={`${view.ip}-packet-${pkt.timestamp.replace(/[^0-9]/g, '')}.txt`} />
                      <button type="button" className="ct-btn ct-btn--sm" onClick={() => setPkt(null)}>
                        Close
                      </button>
                    </div>
                  </div>
                  <pre className="ct-code-block ct-plain-log">{packetDetailText(view.ip, pkt, j.packets, j.device)}</pre>
                </section>
              )}
              <p className="ct-text-xs ct-muted">
                Showing {j.packets.length} of {j.packets_total} records · {j.days_active} day(s) · fetched {formatTimestamp(j.fetched_at)} {j.cached && '(cached)'} · {j.source}
              </p>
            </div>
          )}

          {tab === 'targets' && (
            <div className="ct-stack" role="tabpanel">
              <p className="ct-text-xs ct-muted">Click a port or a feed entry to see every packet logged to that service and its full feed history.</p>
              <div className="ct-grid ct-grid--2">
                <section className="ct-card">
                  <h3>Ports & services its packets went to</h3>
                  <DataTable<PortEntry>
                    caption="Targeted ports"
                    rows={j.targeted_ports}
                    rowKey={(p) => `${p.protocol}-${p.port}`}
                    onRowClick={(p) => setSel({ kind: 'port', port: p.port, protocol: p.protocol })}
                    selectedKey={sel?.kind === 'port' ? `${sel.protocol}-${sel.port}` : null}
                    emptyTitle="No targeted ports logged"
                    columns={[
                      { key: 'p', header: 'Port', sortable: true, type: 'number', getValue: (p) => p.port, render: (p) => <code>{p.port}/{p.protocol}</code> },
                      { key: 's', header: 'Service', render: (p) => <strong>{p.service || '—'}</strong> },
                      { key: 'n', header: 'Packets', sortable: true, type: 'number', getValue: (p) => p.packets, render: (p) => p.packets },
                      {
                        key: 'h',
                        header: 'Feed history',
                        render: (p) => {
                          const n = j.feed_history.filter((f) => feedPorts(f).includes(p.port)).length;
                          return n ? <span className="ct-badge ct-badge--high">{n}</span> : <span className="ct-muted">—</span>;
                        },
                      },
                      { key: 'w', header: 'First → last', render: (p) => <span className="ct-text-xs ct-mono">{p.first.slice(5, 16)} → {p.last.slice(5, 16)}</span> },
                    ]}
                  />
                </section>
                <section className="ct-card">
                  <h3>Attack history by service (threat feeds)</h3>
                  <DataTable<FeedEntry>
                    caption="Per-service blocklist history"
                    rows={j.feed_history}
                    rowKey={(f) => f.raw_key}
                    onRowClick={(f) => setSel({ kind: 'feed', raw_key: f.raw_key })}
                    selectedKey={sel?.kind === 'feed' ? sel.raw_key : null}
                    emptyTitle="No per-service history"
                    columns={[
                      { key: 'f', header: 'Feed', render: (f) => f.feed },
                      { key: 's', header: 'Service attacked', render: (f) => <strong>{f.service || (f.port != null ? `port ${f.port}` : 'general')}</strong> },
                      {
                        key: 'n',
                        header: 'Packets logged',
                        render: (f) => {
                          const ps = feedPorts(f);
                          const n = j.packets.filter((p) => p.target_port != null && ps.includes(p.target_port)).length;
                          return ps.length ? n : <span className="ct-muted">n/a</span>;
                        },
                      },
                      { key: 'fs', header: 'First seen', sortable: true, getValue: (f) => f.first_seen || '', render: (f) => <span className="ct-text-xs">{f.first_seen || '—'}</span> },
                      { key: 'ls', header: 'Last seen', sortable: true, getValue: (f) => f.last_seen || '', render: (f) => <span className="ct-text-xs">{f.last_seen || '—'}</span> },
                    ]}
                  />
                </section>
              </div>

              {detail && (
                <section className="ct-card ct-attacker-detail">
                  <div className="ct-dossier__head">
                    <h3>
                      <Crosshair size={15} /> {detail.title}
                    </h3>
                    <button type="button" className="ct-btn ct-btn--sm" onClick={() => setSel(null)}>
                      Close
                    </button>
                  </div>
                  <dl className="ct-desc-grid">
                    <div>
                      <dt>Packets logged</dt>
                      <dd><strong className="ct-c-crit">{detail.packets.length}</strong>{j.packets_total > j.packets.length && <span className="ct-muted ct-text-xs"> (within the newest {j.packets.length})</span>}</dd>
                    </div>
                    <div>
                      <dt>Ports covered</dt>
                      <dd className="ct-mono ct-text-xs">{detail.ports.join(', ') || 'all services (general listing)'}</dd>
                    </div>
                    <div>
                      <dt>First → last packet</dt>
                      <dd className="ct-mono ct-text-xs">
                        {detail.packets.length ? `${detail.packets[detail.packets.length - 1].timestamp} → ${detail.packets[0].timestamp}` : '—'}
                      </dd>
                    </div>
                    <div>
                      <dt>Days · source ports</dt>
                      <dd>{detail.days} day(s) · {detail.srcPorts} distinct</dd>
                    </div>
                  </dl>
                  {detail.flags.length > 0 && (
                    <div className="ct-chip-row">
                      {detail.flags.map(([k, v]) => (
                        <span key={k} className="ct-chip" title={v.meaning || undefined}>
                          <code>{k}</code> × {v.n}{v.meaning ? ` — ${v.meaning}` : ''}
                        </span>
                      ))}
                    </div>
                  )}

                  <h4>Feed history for this service ({detail.feeds.length + detail.general.length})</h4>
                  {detail.feeds.length + detail.general.length === 0 ? (
                    <p className="ct-muted ct-text-sm">No threat feed lists this IP for this service. The packets below are DShield sensor logs only.</p>
                  ) : (
                    <DataTable<FeedEntry & { scope: string }>
                      caption="Feed history for the selected service"
                      rows={[...detail.feeds.map((f) => ({ ...f, scope: 'this service' })), ...detail.general.map((f) => ({ ...f, scope: 'all services' }))]}
                      rowKey={(f) => f.raw_key}
                      columns={[
                        { key: 'f', header: 'Feed', render: (f) => f.feed },
                        { key: 's', header: 'Listed for', render: (f) => <strong>{f.service || (f.port != null ? `port ${f.port}` : 'general')}</strong> },
                        { key: 'sc', header: 'Scope', render: (f) => <span className="ct-text-xs ct-muted">{f.scope}</span> },
                        { key: 'k', header: 'DShield key', render: (f) => <code className="ct-text-xs">{f.raw_key}</code> },
                        { key: 'fs', header: 'First seen', sortable: true, getValue: (f) => f.first_seen || '', render: (f) => <span className="ct-text-xs">{f.first_seen || '—'}</span> },
                        { key: 'ls', header: 'Last seen', sortable: true, getValue: (f) => f.last_seen || '', render: (f) => <span className="ct-text-xs">{f.last_seen || '—'}</span> },
                      ]}
                    />
                  )}

                  <h4>Every packet logged to this service ({detail.packets.length})</h4>
                  <DataTable<PacketRecord>
                    caption="Packet log for the selected service"
                    rows={detail.packets}
                    rowKey={(p) => `${p.timestamp}-${p.source_port}-${p.target_port}`}
                    emptyTitle="No packets logged to this service"
                    emptyDescription="DShield's recent packet window has no records for these ports. The feed history above is still the feed's own record."
                    columns={[
                      { key: 't', header: 'Time (UTC)', sortable: true, getValue: (p) => p.timestamp, render: (p) => <span className="ct-mono ct-text-xs">{p.timestamp}</span> },
                      { key: 'pr', header: 'Proto', render: (p) => <span className="ct-text-xs">{p.protocol}</span> },
                      {
                        key: 'flow',
                        header: 'Packet',
                        render: (p) => (
                          <span className="ct-mono ct-text-xs">
                            {view.ip}:{p.source_port ?? '?'} → <span className="ct-muted">sensor</span>:<strong className="ct-c-crit">{p.target_port ?? '?'}</strong>
                          </span>
                        ),
                      },
                      { key: 'svc', header: 'Service', render: (p) => <span className="ct-text-xs">{p.service || '—'}</span> },
                      { key: 'fl', header: 'TCP flags', render: (p) => <span className="ct-text-xs"><code>{p.flags || '—'}</code> {p.flags_meaning && <span className="ct-muted">{p.flags_meaning}</span>}</span> },
                    ]}
                  />
                  <p className="ct-text-xs ct-muted">
                    Packet headers only (time, ports, protocol, flags) as DShield sensors log them; payloads and victim addresses are not published.
                  </p>
                </section>
              )}
            </div>
          )}

          {tab === 'route' && (
            <div role="tabpanel">
              {geo.is_global_routable ? <RouteTracePanel ip={view.ip} /> : <p className="ct-muted">This address is {geo.scope} scope and is not routed on the Internet.</p>}
            </div>
          )}

          {tab === 'evidence' && (
            <div className="ct-stack" role="tabpanel">
              <section className="ct-card">
                <h3>
                  <Network size={15} /> Threat-feed listings ({view.indicators.length})
                </h3>
                <DataTable
                  caption="Feed indicators for this IP"
                  rows={view.indicators}
                  rowKey={(i) => i.id}
                  emptyTitle="Not listed in any synced feed"
                  columns={[
                    { key: 's', header: 'Feed', render: (i) => i.source_name },
                    { key: 'c', header: 'Category', render: (i) => i.threat_category.replace(/_/g, ' ') },
                    { key: 'v', header: 'Severity', render: (i) => i.severity },
                    { key: 'conf', header: 'Confidence', type: 'number', render: (i) => i.confidence },
                    { key: 'f', header: 'First seen', render: (i) => <span className="ct-text-xs">{formatTimestamp(i.first_seen)}</span> },
                    { key: 'l', header: 'Last seen', render: (i) => <span className="ct-text-xs">{formatTimestamp(i.last_seen)}</span> },
                    { key: 'r', header: 'Reference', render: (i) => (i.reference_url ? <a className="ct-link" href={i.reference_url} target="_blank" rel="noreferrer noopener">open</a> : '—') },
                  ]}
                />
              </section>
              <section className="ct-card">
                <h3>Live attack reports this hour ({view.live_reports.length})</h3>
                {view.live_reports.length === 0 ? (
                  <p className="ct-muted ct-text-sm">Not reported to blocklist.de in the last hour.</p>
                ) : (
                  <ul className="ct-text-sm">
                    {view.live_reports.map((r) => (
                      <li key={r.seq}>
                        {formatTimestamp(r.reported_at)} — reported by {r.source}
                        {r.also_listed_by.length > 0 && <span className="ct-muted"> · also in {r.also_listed_by.join(', ')}</span>}
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </div>
          )}
        </div>
      )}
    </ModalDialog>
  );
};
