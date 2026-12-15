import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Activity, ArrowLeftRight, Info, Network, RefreshCw, Route, Skull } from 'lucide-react';
import { api } from '../api';
import type { CountryIp, CountryLiveView, DdosSnapshot } from '../types';
import { formatTimestamp, ISO_ALPHA2_NAMES } from '../utils/isoCountries';
import { CountryFlag } from './CountryFlag';
import { AttackTypeFilter, AttackTypeTags } from '../utils/attackTypes';
import { CountryCommsPanel } from './CountryCommsPanel';
import { CountryRouteTrace } from './CountryRouteTrace';
import { DataTable, ErrorBanner, LoadingState, ModalDialog, RiskMeter } from './UiPrimitives';

type Tab = 'comms' | 'ips' | 'live' | 'routes' | 'networks';

const EVIDENCE_LABEL: Record<string, string> = {
  'threat-feeds': 'Threat feeds',
  'blocklist.de-live': 'Live attack (1 h)',
  'dshield-top': 'DShield top attacker',
};

const asnOf = (s: string | null) => {
  const m = s?.match(/(\d+)/);
  return m ? Number(m[1]) : null;
};

export const CountryLiveModal: React.FC<{
  iso: string | null;
  onClose: () => void;
  onOpenIp: (ip: string) => void;
  onOpenAsn: (asn: number) => void;
  /** Attack type preselected by the caller (e.g. the Global Live filter). */
  initialType?: string;
  /** Worldwide DDoS data (Cloudflare Radar + sensor IPs), to show this country's share. */
  ddos?: DdosSnapshot | null;
}> = ({ iso, onClose, onOpenIp, onOpenAsn, initialType = '', ddos }) => {
  const [view, setView] = useState<CountryLiveView | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>('comms');
  const [search, setSearch] = useState('');
  const [evidence, setEvidence] = useState('');
  const [atype, setAtype] = useState('');

  const load = useCallback(async () => {
    if (!iso) return;
    setLoading(true);
    setError(null);
    try {
      setView(await api.getGlobalCountry(iso));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [iso]);

  useEffect(() => {
    setView(null);
    setTab('comms');
    setSearch('');
    setEvidence('');
    setAtype(initialType);
    if (initialType) setTab('ips');
    void load();
  }, [load]); // eslint-disable-line react-hooks/exhaustive-deps

  // Live attacks update every few seconds while the panel is open.
  useEffect(() => {
    if (!iso) return;
    const id = window.setInterval(() => void api.getGlobalCountry(iso).then(setView).catch(() => undefined), 10000);
    return () => window.clearInterval(id);
  }, [iso]);

  const name = iso ? ISO_ALPHA2_NAMES[iso] || iso : '';
  const ips = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (view?.ips ?? []).filter(
      (i) =>
        (!evidence || i.evidence.includes(evidence)) &&
        (!atype || (i.attack_types || []).includes(atype)) &&
        (!q || i.ip.includes(q) || (i.organization || '').toLowerCase().includes(q) || (i.asn_str || '').toLowerCase().includes(q)),
    );
  }, [view, search, evidence, atype]);
  const live = useMemo(() => (view?.live_attacks ?? []).filter((a) => !atype || (a.attack_types || []).includes(atype)), [view, atype]);
  const typeCounts = useMemo(() => Object.fromEntries((view?.attack_type_counts || []).map((c) => [c.key, c.count])), [view]);

  const tabs: Array<[Tab, string, React.ReactNode, number | null]> = [
    ['comms', 'My PC ⇄ this country', <ArrowLeftRight size={14} key="c" />, null],
    ['ips', 'Every reported IP (worldwide)', <Skull size={14} key="i" />, view ? (atype ? ips.length : view.ips_total) : null],
    ['live', 'Live attacks (1 h)', <Activity size={14} key="l" />, view ? live.length : null],
    ['routes', 'Routes & ISPs (BGP)', <Route size={14} key="r" />, null],
    ['networks', 'Networks', <Network size={14} key="n" />, view?.networks.length ?? null],
  ];

  return (
    <ModalDialog open={Boolean(iso)} onClose={onClose} title={`${name} — live Internet view`} wide>
      {loading && !view && <LoadingState label={`Collecting every IP tied to ${name}…`} />}
      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {view && iso && (
        <div className="ct-stack">
          <div className="ct-dossier__head">
            <h3 className="ct-attacker-detail__title">
              <CountryFlag iso={iso} countryName={name} showName size="lg" />
            </h3>
            <button type="button" className="ct-btn ct-btn--sm" onClick={() => void load()} disabled={loading}>
              <RefreshCw size={13} className={loading ? 'ct-spin' : ''} /> Refresh
            </button>
          </div>
          <div className="ct-notice">
            <Info size={15} aria-hidden="true" />
            <span className="ct-text-xs">{view.note}</span>
          </div>

          <div className="ct-kpi-strip ct-kpi-strip--5">
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">IPs reported</span>
              <strong className="ct-kpi-card__val ct-c-crit">{view.ips_total.toLocaleString()}</strong>
              <small className="ct-muted">{view.feed_attackers_total.toLocaleString()} in threat feeds</small>
            </div>
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">Live attacks (1 h)</span>
              <strong className="ct-kpi-card__val ct-c-warn">{view.live_attacks.length}</strong>
              <small className="ct-muted">blocklist.de reports</small>
            </div>
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">DShield top attackers</span>
              <strong className="ct-kpi-card__val">{view.dshield_sources.length}</strong>
              <small className="ct-muted">in today's top list</small>
            </div>
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">Networks</span>
              <strong className="ct-kpi-card__val">{view.networks.length}</strong>
              <small className="ct-muted">ASNs with attacker IPs</small>
            </div>
            <div className="ct-kpi-card">
              <span className="ct-kpi-card__label">BGP updates seen</span>
              <strong className="ct-kpi-card__val">{view.bgp_events.length}</strong>
              <small className="ct-muted">sampled, live</small>
            </div>
          </div>

          {atype === 'ddos' && ddos && (() => {
            const r = ddos.radar;
            const pick = (rows: { iso: string; pct: number; rank: number | null }[]) => rows.find((x) => x.iso === iso);
            const cells: Array<[string, { pct: number; rank: number | null } | undefined]> = [
              ['Network-layer DDoS from here', pick(r.l3_origin)],
              ['Network-layer DDoS aimed here', pick(r.l3_target)],
              ['HTTP DDoS from here', pick(r.l7_origin)],
              ['HTTP DDoS aimed here', pick(r.l7_target)],
            ];
            const sensorIps = ddos.ips.filter((d) => d.country_iso === iso).length;
            return (
              <div className="ct-kpi-strip ct-kpi-strip--5">
                {cells.map(([label, v]) => (
                  <div className="ct-kpi-card" key={label}>
                    <span className="ct-kpi-card__label">{label}</span>
                    <strong className="ct-kpi-card__val ct-c-crit">{v ? `${v.pct.toFixed(2)}%` : '—'}</strong>
                    <small className="ct-muted">{v ? `rank ${v.rank ?? '?'} · Cloudflare Radar ${r.date_range}` : r.l3_origin.length ? 'not in the top 20' : 'needs Radar token'}</small>
                  </div>
                ))}
                <div className="ct-kpi-card">
                  <span className="ct-kpi-card__label">DDoS IPs caught by sensors</span>
                  <strong className="ct-kpi-card__val">{sensorIps}</strong>
                  <small className="ct-muted">DShield, this session</small>
                </div>
              </div>
            );
          })()}

          <AttackTypeFilter value={atype} onChange={setAtype} counts={typeCounts} label={`Attack type from ${name}`} />

          <div className="ct-tabs" role="tablist" aria-label="Country sections">
            {tabs.map(([id, label, icon, count]) => (
              <button key={id} type="button" role="tab" aria-selected={tab === id} className={`ct-tab ${tab === id ? 'is-active' : ''}`} onClick={() => setTab(id)}>
                {icon}
                {label}
                {count !== null && <span className="ct-tab__count">{count.toLocaleString()}</span>}
              </button>
            ))}
          </div>

          {tab === 'comms' && (
            <div role="tabpanel">
              <CountryCommsPanel iso={iso} name={name} onOpenIp={onOpenIp} />
            </div>
          )}

          {tab === 'ips' && (
            <div className="ct-stack" role="tabpanel">
              <div className="ct-filter-bar ct-wrap">
                <input className="ct-input" type="search" placeholder="Search IP, network, ASN…" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search IPs" />
                <select className="ct-select" value={evidence} onChange={(e) => setEvidence(e.target.value)} aria-label="Evidence">
                  <option value="">All evidence</option>
                  {Object.entries(EVIDENCE_LABEL).map(([k, v]) => (
                    <option key={k} value={k}>
                      {v}
                    </option>
                  ))}
                </select>
                <span className="ct-text-xs ct-muted">Click an IP to see every packet it sent and where it went.</span>
              </div>
              <DataTable<CountryIp>
                caption={`IPs tied to ${name}`}
                rows={ips}
                rowKey={(i) => i.ip}
                onRowClick={(i) => onOpenIp(i.ip)}
                emptyTitle={`No reported IPs for ${name}`}
                emptyDescription="Public sources have not reported IPs from this country recently."
                columns={[
                  { key: 'ip', header: 'IP', sortable: true, getValue: (i) => i.ip, render: (i) => <span className="ct-ip-cell"><code>{i.ip}</code>{i.seen_by_sensor && <span className="ct-badge ct-badge--crit">MY NET</span>}</span> },
                  {
                    key: 'net',
                    header: 'Network',
                    sortable: true,
                    getValue: (i) => i.organization || '',
                    render: (i) => {
                      const a = asnOf(i.asn_str);
                      return (
                        <div className="ct-text-xs">
                          <strong>{i.organization || 'Unknown'}</strong>{' '}
                          {a != null && (
                            <button
                              type="button"
                              className="ct-ip-link"
                              onClick={(e) => {
                                e.stopPropagation();
                                onOpenAsn(a);
                              }}
                            >
                              AS{a}
                            </button>
                          )}
                          <div className="ct-muted">{[i.city, i.network].filter(Boolean).join(' · ')}</div>
                        </div>
                      );
                    },
                  },
                  { key: 'risk', header: 'Risk', sortable: true, type: 'number', getValue: (i) => i.risk_score ?? 0, render: (i) => (i.risk_score != null ? <RiskMeter score={i.risk_score} /> : <span className="ct-muted">live only</span>) },
                  { key: 'type', header: 'Attack type', sortable: true, getValue: (i) => (i.attack_types || [])[0] || '', render: (i) => <AttackTypeTags types={i.attack_types} services={i.services} /> },
                  { key: 'what', header: 'What it did', render: (i) => <span className="ct-text-xs">{i.categories.join(', ').replace(/_/g, ' ') || (i.live_reports ? 'attack reported to blocklist.de' : '—')}</span> },
                  {
                    key: 'ev',
                    header: 'Evidence',
                    render: (i) => (
                      <div className="ct-tag-row">
                        {i.evidence.map((e) => (
                          <span key={e} className={`ct-tag ${e === 'blocklist.de-live' ? 'ct-tag--brute_force_attacker' : e === 'dshield-top' ? 'ct-tag--botnet_c2' : ''}`}>
                            {EVIDENCE_LABEL[e] || e}
                          </span>
                        ))}
                      </div>
                    ),
                  },
                  { key: 'ds', header: 'DShield reports / victims', sortable: true, type: 'number', getValue: (i) => i.dshield_reports ?? 0, render: (i) => (i.dshield_reports != null ? `${i.dshield_reports.toLocaleString()} / ${i.dshield_targets?.toLocaleString()}` : '—') },
                  { key: 'last', header: 'Last seen', sortable: true, getValue: (i) => i.last_seen || '', render: (i) => <span className="ct-text-xs">{i.last_seen ? formatTimestamp(i.last_seen) : '—'}</span> },
                ]}
              />
              {view.feed_attackers_total > 500 && (
                <p className="ct-text-xs ct-muted">
                  Showing the 500 highest-risk feed IPs of {view.feed_attackers_total.toLocaleString()} plus every live report. The full list is on page 4 (IP Intelligence → Attacker IPs, country {iso}).
                </p>
              )}
            </div>
          )}

          {tab === 'live' && (
            <div role="tabpanel">
              <DataTable
                caption={`Live attacks from ${name}`}
                rows={live}
                rowKey={(a) => String(a.seq)}
                onRowClick={(a) => onOpenIp(a.ip)}
                emptyTitle="No live attack reports from this country in the last hour"
                columns={[
                  { key: 't', header: 'Reported', sortable: true, getValue: (a) => a.reported_at, render: (a) => <span className="ct-mono ct-text-xs">{formatTimestamp(a.reported_at)}</span> },
                  { key: 'ip', header: 'Attacker IP', render: (a) => <code>{a.ip}</code> },
                  { key: 'o', header: 'Network', render: (a) => <span className="ct-text-xs">{a.organization || '—'} <span className="ct-muted">{a.asn_str}</span></span> },
                  { key: 'n', header: 'Netblock', render: (a) => <code className="ct-text-xs">{a.network || '—'}</code> },
                  { key: 'ty', header: 'Attack type', render: (a) => <AttackTypeTags types={a.attack_types} services={a.services} /> },
                  { key: 'f', header: 'Also listed by', render: (a) => <span className="ct-text-xs">{a.also_listed_by.join(', ') || '—'}</span> },
                ]}
              />
            </div>
          )}

          {tab === 'routes' && (
            <div role="tabpanel">
              <CountryRouteTrace iso={iso} onOpenAsn={onOpenAsn} />
            </div>
          )}

          {tab === 'networks' && (
            <div className="ct-grid ct-grid--2" role="tabpanel">
              <section className="ct-card">
                <h3>Networks with reported IPs</h3>
                <ol className="ct-rank-list">
                  {view.networks.map((n) => (
                    <li key={n.key}>
                      <button type="button" className="ct-ip-link" onClick={() => onOpenAsn(Number(n.key.slice(2)))}>
                        <code>{n.key}</code> <strong>{n.label}</strong>
                      </button>
                      <div className="ct-rank-list__stats">{n.count} IPs</div>
                    </li>
                  ))}
                </ol>
              </section>
              <section className="ct-card">
                <h3>Networks announcing routes now (live BGP)</h3>
                {view.bgp_origin_networks.length === 0 ? (
                  <p className="ct-muted ct-text-sm">None in the sampled stream yet — the "Routes & ISPs" tab captures every one.</p>
                ) : (
                  <ol className="ct-rank-list">
                    {view.bgp_origin_networks.map((n) => (
                      <li key={n.key}>
                        <button type="button" className="ct-ip-link" onClick={() => onOpenAsn(Number(n.key.slice(2)))}>
                          <code>{n.key}</code> <strong>{n.label}</strong>
                        </button>
                        <div className="ct-rank-list__stats">{n.count} updates</div>
                      </li>
                    ))}
                  </ol>
                )}
              </section>
            </div>
          )}
        </div>
      )}
    </ModalDialog>
  );
};
