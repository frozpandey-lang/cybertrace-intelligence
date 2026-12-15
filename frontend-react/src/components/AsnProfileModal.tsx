import React, { useEffect, useMemo, useState } from 'react';
import { ArrowRight, Boxes, GitBranch, Globe2, Info, Route, ShieldAlert, Skull, Waypoints } from 'lucide-react';
import { api } from '../api';
import type { AnnouncedPrefix, AsnAttacker, AsnLiveView, AsnNeighbour, BlocklistedRange } from '../types';
import { formatTimestamp, ISO_ALPHA2_NAMES } from '../utils/isoCountries';
import { CountryFlag } from './CountryFlag';
import { RouteTracePanel } from './RouteTracePanel';
import { DataTable, ErrorBanner, LoadingState, ModalDialog, RiskMeter } from './UiPrimitives';

type Tab = 'routes' | 'neighbours' | 'live' | 'attackers';

/** First usable address of a prefix, used to trace "this route" (any IP inside it works). */
const firstHost = (prefix: string) => {
  const [net] = prefix.split('/');
  if (net.includes(':')) return net.endsWith('::') ? `${net}1` : net;
  const o = net.split('.').map(Number);
  o[3] = Math.min(254, o[3] + 1);
  return o.join('.');
};

export const AsnProfileModal: React.FC<{
  asn: number | null;
  onClose: () => void;
  onOpenIp: (ip: string) => void;
  onOpenAsn: (asn: number) => void;
}> = ({ asn, onClose, onOpenIp, onOpenAsn }) => {
  const [view, setView] = useState<AsnLiveView | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>('routes');
  const [prefix, setPrefix] = useState<AnnouncedPrefix | null>(null);
  const [filter, setFilter] = useState('');
  const [picked, setPicked] = useState<AsnAttacker | null>(null);

  useEffect(() => {
    if (asn == null) return;
    setView(null);
    setPrefix(null);
    setPicked(null);
    setFilter('');
    setLoading(true);
    setError(null);
    api
      .getGlobalAsn(asn)
      .then((v) => {
        setView(v);
        // Open where the action is: a carrier's live routes, otherwise the ISP's own routes.
        setTab(v.live_routes.some((r) => r.role !== 'origin') ? 'live' : 'routes');
      })
      .catch((e) => setError((e as Error).message))
      .finally(() => setLoading(false));
  }, [asn]);

  const p = view?.profile;
  const prefixes = useMemo(
    () => (p?.prefixes ?? []).filter((x) => !filter || x.prefix.includes(filter.trim())),
    [p, filter],
  );
  const role = view?.live_routes.some((r) => r.role === 'origin') ? 'origin network (ISP)' : view?.live_routes.length ? 'transit carrier' : 'network';

  const tabs: Array<[Tab, string, React.ReactNode, number | null]> = [
    ['routes', 'Routes it announces', <Boxes size={14} key="r" />, p ? p.prefixes.length : null],
    ['live', 'Live routes through it', <Route size={14} key="l" />, view ? view.live_routes.length : null],
    ['neighbours', 'Upstreams & downstreams', <GitBranch size={14} key="n" />, p ? p.neighbours.length : null],
    ['attackers', 'Attacker IPs & ranges', <Skull size={14} key="a" />, p ? p.attacker_ips_total + p.blocklisted_ranges.length : null],
  ];

  const nbTable = (rel: string) => (
    <DataTable<AsnNeighbour>
      caption={`${rel} neighbours`}
      rows={(p?.neighbours ?? []).filter((n) => n.relation === rel)}
      rowKey={(n) => String(n.asn)}
      onRowClick={(n) => onOpenAsn(n.asn)}
      emptyTitle={`No ${rel} neighbours`}
      columns={[
        { key: 'a', header: 'Network', sortable: true, getValue: (n) => n.asn, render: (n) => <span><code>AS{n.asn}</code> <span className="ct-text-xs">{n.name || ''}</span></span> },
        { key: 'p', header: 'Path weight', sortable: true, type: 'number', getValue: (n) => n.power, render: (n) => n.power.toLocaleString() },
        { key: 'v4', header: 'IPv4 peers', sortable: true, type: 'number', getValue: (n) => n.v4_peers, render: (n) => n.v4_peers.toLocaleString() },
        { key: 'v6', header: 'IPv6 peers', sortable: true, type: 'number', getValue: (n) => n.v6_peers, render: (n) => n.v6_peers.toLocaleString() },
      ]}
    />
  );

  return (
    <ModalDialog open={asn != null} onClose={onClose} title={`Network AS${asn ?? ''}`} wide>
      {loading && <LoadingState label={`Fetching every route, neighbour and IP block of AS${asn} from RIPEstat (first load ~30 s)…`} />}
      {error && <ErrorBanner message={error} />}
      {view && p && (
        <div className="ct-stack">
          <div className="ct-dossier__head">
            <div>
              <h3 className="ct-attacker-detail__title">
                <Waypoints size={18} /> AS{p.asn} <span className="ct-muted ct-text-md">{p.holder || 'holder unknown'}</span>
              </h3>
              <div className="ct-muted ct-text-sm">
                {role} · {p.registry_block || 'registry unknown'} · {p.announced === false ? 'not announced' : 'announced'} · blocks located in{' '}
                {p.countries.map((c) => `${ISO_ALPHA2_NAMES[c.key] || c.key} (${c.count})`).join(', ') || '—'}
              </div>
            </div>
          </div>

          <div className="ct-kpi-strip ct-kpi-strip--5">
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">Routes announced</span>
              <strong className="ct-kpi-card__val">{p.prefixes.length}</strong>
              <small className="ct-muted">{p.v4_prefixes} IPv4 · {p.v6_prefixes} IPv6</small>
            </div>
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">IPv4 addresses</span>
              <strong className="ct-kpi-card__val">{p.ipv4_addresses.toLocaleString()}</strong>
              <small className="ct-muted">in those routes</small>
            </div>
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">Upstreams</span>
              <strong className="ct-kpi-card__val">{p.upstream_count}</strong>
              <small className="ct-muted">who carries its traffic</small>
            </div>
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">Downstreams</span>
              <strong className="ct-kpi-card__val">{p.downstream_count}</strong>
              <small className="ct-muted">networks it carries</small>
            </div>
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">Attacker IPs inside</span>
              <strong className={`ct-kpi-card__val ${p.attacker_ips_total ? 'ct-c-crit' : ''}`}>{p.attacker_ips_total}</strong>
              <small className="ct-muted">
                {p.blocklisted_ranges.length ? `+ ${p.blocklisted_ranges.length} blocklisted ranges` : 'from threat feeds'}
              </small>
            </div>
          </div>

          <div className="ct-tabs" role="tablist" aria-label="Network sections">
            {tabs.map(([id, label, icon, count]) => (
              <button key={id} type="button" role="tab" aria-selected={tab === id} className={`ct-tab ${tab === id ? 'is-active' : ''}`} onClick={() => setTab(id)}>
                {icon}
                {label}
                {count !== null && <span className="ct-tab__count">{count}</span>}
              </button>
            ))}
          </div>

          {tab === 'routes' && (
            <div className="ct-stack" role="tabpanel">
              <p className="ct-text-xs ct-muted">
                Every IP block (route) AS{p.asn} announces to the Internet. Click one to see the IPs inside it and trace how the world reaches it.
              </p>
              <input className="ct-input" type="search" placeholder="Filter prefixes (e.g. 202.70)" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filter prefixes" />
              <DataTable<AnnouncedPrefix>
                caption={`Routes announced by AS${p.asn}`}
                rows={prefixes}
                rowKey={(x) => x.prefix}
                onRowClick={(x) => setPrefix(x)}
                selectedKey={prefix?.prefix ?? null}
                columns={[
                  { key: 'p', header: 'Route (prefix)', sortable: true, getValue: (x) => x.prefix, render: (x) => <code>{x.prefix}</code> },
                  { key: 'v', header: 'Version', sortable: true, getValue: (x) => x.ip_version, render: (x) => <span className="ct-text-xs">{x.ip_version}</span> },
                  { key: 'n', header: 'IP addresses', sortable: true, type: 'number', getValue: (x) => (x.ip_version === 'IPv4' ? Number(x.addresses) : 0), render: (x) => <span className="ct-mono ct-text-xs">{x.ip_version === 'IPv4' ? Number(x.addresses).toLocaleString() : x.addresses}</span> },
                  { key: 'c', header: 'Located', render: (x) => <span className="ct-text-xs">{x.country_iso ? <CountryFlag iso={x.country_iso} showCode /> : '—'} {x.city || ''}</span> },
                  { key: 's', header: 'Announced since', sortable: true, getValue: (x) => x.announced_since || '', render: (x) => <span className="ct-text-xs">{x.announced_since ? formatTimestamp(x.announced_since + 'Z') : '—'}</span> },
                  { key: 'a', header: 'Attacker IPs', sortable: true, type: 'number', getValue: (x) => x.attacker_ips.length, render: (x) => (x.attacker_ips.length ? <strong className="ct-c-crit">{x.attacker_ips.length}</strong> : <span className="ct-muted">0</span>) },
                ]}
              />
              {prefix && (
                <section className="ct-card ct-attacker-detail">
                  <h3>
                    <Globe2 size={15} /> Route <code>{prefix.prefix}</code>
                  </h3>
                  <dl className="ct-desc-grid">
                    <div>
                      <dt>Addresses</dt>
                      <dd>{prefix.ip_version === 'IPv4' ? Number(prefix.addresses).toLocaleString() : prefix.addresses}</dd>
                    </div>
                    <div>
                      <dt>Range</dt>
                      <dd>
                        <code>{prefix.prefix.split('/')[0]}</code> /{prefix.prefix.split('/')[1]}
                      </dd>
                    </div>
                    <div>
                      <dt>Announced by</dt>
                      <dd>
                        AS{p.asn} {p.holder}
                      </dd>
                    </div>
                    <div>
                      <dt>Visible window</dt>
                      <dd className="ct-text-xs">
                        {prefix.announced_since || '?'} → {prefix.announced_until || 'now'}
                      </dd>
                    </div>
                  </dl>
                  <h4>IPs in this route reported by threat feeds ({prefix.attacker_ips.length})</h4>
                  {prefix.attacker_ips.length === 0 ? (
                    <p className="ct-muted ct-text-sm">No feed-reported attacker IPs inside this block.</p>
                  ) : (
                    <div className="ct-chip-row">
                      {prefix.attacker_ips.map((ip) => (
                        <button key={ip} type="button" className="ct-chip" onClick={() => onOpenIp(ip)}>
                          {ip} → packets
                        </button>
                      ))}
                    </div>
                  )}
                  <h4>How the Internet reaches this route</h4>
                  <RouteTracePanel ip={firstHost(prefix.prefix)} />
                </section>
              )}
            </div>
          )}

          {tab === 'live' && (
            <div className="ct-stack" role="tabpanel">
              {view.carried_origins.length > 0 && (
                <div className="ct-grid ct-grid--2">
                  <section className="ct-card">
                    <h3>Networks whose routes it carries</h3>
                    <ol className="ct-rank-list">
                      {view.carried_origins.map((c) => (
                        <li key={c.key}>
                          <button type="button" className="ct-ip-link" onClick={() => onOpenAsn(Number(c.key.slice(2)))}>
                            <code>{c.key}</code> {c.label}
                          </button>
                          <div className="ct-rank-list__stats">{c.count} routes</div>
                        </li>
                      ))}
                    </ol>
                  </section>
                  <section className="ct-card">
                    <h3>Next hop toward the origin</h3>
                    <ol className="ct-rank-list">
                      {view.next_hops_toward_origin.map((c) => (
                        <li key={c.key}>
                          <button type="button" className="ct-ip-link" onClick={() => onOpenAsn(Number(c.key.slice(2)))}>
                            <code>{c.key}</code>
                          </button>
                          <div className="ct-rank-list__stats">{c.count} routes</div>
                        </li>
                      ))}
                    </ol>
                  </section>
                </div>
              )}
              <DataTable
                caption={`Live routes involving AS${p.asn}`}
                rows={view.live_routes}
                rowKey={(r) => String(r.trace.seq)}
                emptyTitle="No live routes captured yet"
                emptyDescription="Routes appear here as the country focus captures them from the live BGP stream. Keep the route-trace view open for a minute."
                columns={[
                  { key: 't', header: 'Time', sortable: true, getValue: (r) => r.trace.timestamp, render: (r) => <span className="ct-mono ct-text-xs">{r.trace.timestamp.slice(11, 19)}</span> },
                  { key: 'role', header: 'Its role', render: (r) => <span className={`ct-hop ct-hop--${r.role}`}>{r.role}</span> },
                  { key: 'p', header: 'Route', render: (r) => <code className="ct-text-xs">{r.trace.prefix}</code> },
                  { key: 'o', header: 'Origin', render: (r) => <span className="ct-text-xs">AS{r.trace.origin_asn} {r.trace.origin_org || ''}</span> },
                  {
                    key: 'path',
                    header: 'AS path (collector → origin)',
                    render: (r) => (
                      <span className="ct-mono ct-text-xs">
                        {r.trace.hops.map((h, i) => (
                          <React.Fragment key={i}>
                            {i > 0 && <ArrowRight size={10} />}
                            {h.asn === p.asn ? <strong className="ct-c-warn">AS{h.asn}</strong> : `AS${h.asn}`}
                          </React.Fragment>
                        ))}
                      </span>
                    ),
                  },
                  { key: 's', header: 'Seen at', render: (r) => <span className="ct-text-xs">{r.trace.seen_by_country} · {r.trace.collector.replace('.ripe.net', '')}</span> },
                ]}
              />
              {view.bgp_events.length > 0 && (
                <p className="ct-text-xs ct-muted">Also in {view.bgp_events.length} sampled worldwide BGP updates in the last minutes.</p>
              )}
            </div>
          )}

          {tab === 'neighbours' && (
            <div className="ct-grid ct-grid--2" role="tabpanel">
              <section className="ct-card">
                <h3>Upstreams — carry its traffic to the world ({p.upstream_count})</h3>
                {nbTable('upstream')}
              </section>
              <section className="ct-card">
                <h3>Downstreams — networks it connects ({p.downstream_count})</h3>
                {nbTable('downstream')}
              </section>
            </div>
          )}

          {tab === 'attackers' && (
            <div className="ct-stack" role="tabpanel">
              <p className="ct-text-xs ct-muted">
                <Info size={12} /> {p.attacker_ips_total} IPs: {p.attackers_by_route} inside a route AS{p.asn} announces, {p.attackers_by_asn_record} registered to AS{p.asn} in
                the GeoIP ASN database. Each row is what public threat feeds reported: the behaviour category, the feeds, and when. Feeds do not publish the
                bytes an attacker sent, so packet contents are not available. Open an IP to see its DShield sensor packet log (target ports, protocols, counts)
                and its live BGP route.
              </p>
              <DataTable<AsnAttacker>
                caption={`Attacker IPs in AS${p.asn}`}
                rows={p.attackers}
                rowKey={(r) => r.ip}
                onRowClick={(r) => setPicked(r)}
                selectedKey={picked?.ip ?? null}
                emptyTitle="No feed-reported attacker IPs in this network"
                emptyDescription={`None of the ${p.prefixes.length} routes AS${p.asn} announces contain an IP from the loaded threat feeds, and no feed IP is registered to it. Ranges are listed below if any are blocklisted.`}
                columns={[
                  {
                    key: 'ip',
                    header: 'IP',
                    sortable: true,
                    getValue: (r) => r.ip,
                    render: (r) => (
                      <span>
                        <code>{r.ip}</code>
                        {r.seen_by_sensor && <span className="ct-badge ct-badge--crit" title="This PC has exchanged traffic with this IP"> this PC</span>}
                      </span>
                    ),
                  },
                  { key: 'loc', header: 'Located', sortable: true, getValue: (r) => r.country_iso || '', render: (r) => <span className="ct-text-xs">{r.country_iso ? <CountryFlag iso={r.country_iso} showCode /> : '—'} {r.city || ''}</span> },
                  {
                    key: 'route',
                    header: 'Route / match',
                    sortable: true,
                    getValue: (r) => r.route || r.network_range || '',
                    render: (r) => (
                      <span className="ct-text-xs">
                        <code>{r.route || r.network_range || '—'}</code>
                        <br />
                        <span className="ct-muted">{r.matched_by === 'route' ? `route only (GeoIP: AS${r.asn ?? '?'})` : r.matched_by === 'asn_record' ? 'ASN record only' : 'route + ASN record'}</span>
                      </span>
                    ),
                  },
                  { key: 'risk', header: 'Risk', sortable: true, type: 'number', getValue: (r) => r.risk_score, render: (r) => <RiskMeter score={r.risk_score} /> },
                  { key: 'c', header: 'What it did', sortable: true, getValue: (r) => r.categories.join(','), render: (r) => <span className="ct-text-xs">{r.categories.join(', ').replace(/_/g, ' ')}{r.malware_families.length ? ` · ${r.malware_families.join(', ')}` : ''}</span> },
                  { key: 'f', header: 'Feeds', sortable: true, type: 'number', getValue: (r) => r.sources.length, render: (r) => <span className="ct-text-xs" title={r.sources.join('\n')}>{r.sources.length}</span> },
                  { key: 'n', header: 'Sightings', sortable: true, type: 'number', getValue: (r) => r.sightings, render: (r) => r.sightings.toLocaleString() },
                  { key: 'l', header: 'Last reported', sortable: true, getValue: (r) => r.last_seen, render: (r) => <span className="ct-text-xs">{formatTimestamp(r.last_seen)}</span> },
                ]}
              />
              {p.attacker_ips_total > p.attackers.length && (
                <p className="ct-text-xs ct-muted">Showing the {p.attackers.length} highest-risk of {p.attacker_ips_total}. Use the Attackers page with an ASN filter for the full list.</p>
              )}

              {picked && (
                <section className="ct-card ct-attacker-detail">
                  <h3>
                    <Skull size={15} /> <code>{picked.ip}</code> <span className="ct-muted ct-text-sm">{picked.ip_version} · severity {picked.severity || '—'}</span>
                  </h3>
                  <dl className="ct-desc-grid">
                    <div>
                      <dt>Network</dt>
                      <dd>
                        {picked.asn != null ? (
                          <button type="button" className="ct-ip-link" onClick={() => onOpenAsn(picked.asn!)}>
                            AS{picked.asn}
                          </button>
                        ) : (
                          '—'
                        )}{' '}
                        {picked.organization || ''}
                      </dd>
                    </div>
                    <div>
                      <dt>Route in AS{p.asn}</dt>
                      <dd><code>{picked.route || 'not inside an announced route'}</code></dd>
                    </div>
                    <div>
                      <dt>GeoIP block</dt>
                      <dd><code>{picked.network_range || '—'}</code></dd>
                    </div>
                    <div>
                      <dt>Location (GeoIP estimate)</dt>
                      <dd>
                        {picked.country_iso ? <CountryFlag iso={picked.country_iso} showCode /> : '—'} {picked.country_name || ''} {picked.city ? `· ${picked.city}` : ''}
                      </dd>
                    </div>
                    <div>
                      <dt>Reported behaviour</dt>
                      <dd>{picked.categories.join(', ').replace(/_/g, ' ') || '—'}</dd>
                    </div>
                    <div>
                      <dt>Malware family</dt>
                      <dd>{picked.malware_families.join(', ') || 'none reported'}</dd>
                    </div>
                    <div>
                      <dt>First → last reported</dt>
                      <dd className="ct-text-xs">{formatTimestamp(picked.first_seen)} → {formatTimestamp(picked.last_seen)}</dd>
                    </div>
                    <div>
                      <dt>Sightings · confidence</dt>
                      <dd>{picked.sightings.toLocaleString()} · {picked.confidence}%</dd>
                    </div>
                    <div>
                      <dt>Traffic with this PC</dt>
                      <dd>{picked.seen_by_sensor ? <strong className="ct-c-crit">yes, observed by this sensor</strong> : 'none observed'}</dd>
                    </div>
                  </dl>
                  <h4>Reported by ({picked.sources.length})</h4>
                  <ul className="ct-text-sm">
                    {picked.sources.map((s) => <li key={s}>{s}</li>)}
                  </ul>
                  {picked.reference_urls.length > 0 && (
                    <>
                      <h4>Feed references</h4>
                      <ul className="ct-text-xs">
                        {picked.reference_urls.map((u) => (
                          <li key={u}><a href={u} target="_blank" rel="noreferrer noopener">{u}</a></li>
                        ))}
                      </ul>
                    </>
                  )}
                  <div className="ct-chip-row">
                    <button type="button" className="ct-chip" onClick={() => onOpenIp(picked.ip)}>
                      Packet log & route trace →
                    </button>
                  </div>
                  <p className="ct-text-xs ct-muted">A feed listing is evidence, not proof of active malice. Location is a GeoIP estimate of where the address is registered.</p>
                </section>
              )}

              <section className="ct-card">
                <h3>
                  <ShieldAlert size={15} /> Blocklisted ranges overlapping its routes ({p.blocklisted_ranges.length})
                </h3>
                <DataTable<BlocklistedRange>
                  caption={`Blocklisted ranges in AS${p.asn}`}
                  rows={p.blocklisted_ranges}
                  rowKey={(r) => r.cidr}
                  emptyTitle="No blocklisted ranges"
                  emptyDescription="No Spamhaus DROP / FireHOL / other range listing overlaps a route this network announces."
                  columns={[
                    { key: 'c', header: 'Range', sortable: true, getValue: (r) => r.cidr, render: (r) => <code>{r.cidr}</code> },
                    { key: 'a', header: 'Addresses', render: (r) => <span className="ct-mono ct-text-xs">{/^\d+$/.test(r.addresses) ? Number(r.addresses).toLocaleString() : r.addresses}</span> },
                    { key: 'r', header: 'Route', render: (r) => <span className="ct-text-xs"><code>{r.route}</code> <span className="ct-muted">{r.relation === 'inside_route' ? 'inside' : 'covers'}</span></span> },
                    { key: 'w', header: 'Listed as', render: (r) => <span className="ct-text-xs">{r.categories.join(', ').replace(/_/g, ' ')}{r.malware_families.length ? ` · ${r.malware_families.join(', ')}` : ''}</span> },
                    { key: 's', header: 'Feeds', render: (r) => <span className="ct-text-xs">{r.sources.join(', ')}</span> },
                    { key: 'l', header: 'Last listed', sortable: true, getValue: (r) => r.last_seen, render: (r) => <span className="ct-text-xs">{formatTimestamp(r.last_seen)}</span> },
                  ]}
                />
              </section>
            </div>
          )}
          <p className="ct-text-xs ct-muted">
            Fetched {formatTimestamp(p.fetched_at)} {p.cached && '(cached)'} · {p.source}
          </p>
        </div>
      )}
    </ModalDialog>
  );
};
