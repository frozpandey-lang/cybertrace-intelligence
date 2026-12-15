import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { ChevronLeft, ChevronRight, ExternalLink, Info, Radar, RefreshCw, Route, Search, ShieldAlert, Skull } from 'lucide-react';
import { api } from '../api';
import type { AttackerListResponse, AttackerRow, CountCell } from '../types';
import { CountryFlag } from '../components/CountryFlag';
import { RouteTracePanel } from '../components/RouteTracePanel';
import { DataTable, ErrorBanner, LoadingState, RiskMeter, SeverityBadge } from '../components/UiPrimitives';
import { ISO_ALPHA2_NAMES, formatTimestamp } from '../utils/isoCountries';

const PAGE = 100;

const CATEGORY_LABEL: Record<string, string> = {
  compromised_host: 'Compromised host',
  brute_force_attacker: 'Brute-force attacker',
  malicious_scanner: 'Malicious scanner',
  botnet_c2: 'Botnet C2 server',
  ssl_c2: 'Malware C2 (TLS)',
  hijacked: 'Hijacked netblock',
  malware: 'Malware distribution',
};
const catLabel = (c: string) => CATEGORY_LABEL[c] || c.replace(/_/g, ' ');
const countryLabel = (iso: string | null | undefined) => (iso ? ISO_ALPHA2_NAMES[iso] || iso : 'Unknown');

const ago = (iso: string) => {
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (!Number.isFinite(s)) return '—';
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
};

const FacetList: React.FC<{ title: string; cells: CountCell[]; active: string; onPick: (k: string) => void; render?: (c: CountCell) => React.ReactNode }> = ({
  title,
  cells,
  active,
  onPick,
  render,
}) => {
  const max = cells[0]?.count || 1;
  return (
    <section className="ct-card">
      <h3>{title}</h3>
      <ol className="ct-country-rank ct-facet">
        {cells.slice(0, 12).map((c) => (
          <li key={c.key}>
            <button type="button" className={`ct-country-rank__row ${active === c.key ? 'is-active' : ''}`} onClick={() => onPick(active === c.key ? '' : c.key)}>
              <span className="ct-country-rank__name">{render ? render(c) : c.label || c.key}</span>
              <span className="ct-country-rank__val">{c.count.toLocaleString()}</span>
              <span className="ct-country-rank__bar" style={{ inlineSize: `${Math.max(3, (c.count / max) * 100)}%` }} />
            </button>
          </li>
        ))}
      </ol>
    </section>
  );
};

export const AttackerIntelligence: React.FC<{ onInvestigateIp: (ip: string) => void }> = ({ onInvestigateIp }) => {
  const [data, setData] = useState<AttackerListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [debounced, setDebounced] = useState('');
  const [country, setCountry] = useState('');
  const [category, setCategory] = useState('');
  const [source, setSource] = useState('');
  const [asn, setAsn] = useState('');
  const [sort, setSort] = useState('risk');
  const [onlySeen, setOnlySeen] = useState(false);
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<AttackerRow | null>(null);
  const [showTrace, setShowTrace] = useState(false);

  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(search.trim()), 350);
    return () => window.clearTimeout(id);
  }, [search]);
  useEffect(() => setOffset(0), [debounced, country, category, source, asn, sort, onlySeen]);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listAttackers({
        search: debounced || undefined,
        country: country || undefined,
        category: category || undefined,
        source: source || undefined,
        asn: asn ? Number(asn.replace(/^AS/i, '')) : undefined,
        only_seen: onlySeen,
        sort: sort === 'risk' ? undefined : sort,
        limit: PAGE,
        offset,
      });
      setData(res);
      setSelected((cur) => res.items.find((r) => r.ip === cur?.ip) || res.items[0] || null);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [debounced, country, category, source, asn, sort, onlySeen, offset]);

  useEffect(() => {
    void load();
  }, [load]);
  useEffect(() => setShowTrace(false), [selected?.ip]);

  const activeFilters = useMemo(
    () =>
      [
        country && { k: 'country', label: `Country: ${countryLabel(country)}`, clear: () => setCountry('') },
        category && { k: 'cat', label: `Type: ${catLabel(category)}`, clear: () => setCategory('') },
        source && { k: 'src', label: `Feed: ${source}`, clear: () => setSource('') },
        asn && { k: 'asn', label: `Network: ${asn}`, clear: () => setAsn('') },
        onlySeen && { k: 'seen', label: 'Touched my network', clear: () => setOnlySeen(false) },
      ].filter(Boolean) as Array<{ k: string; label: string; clear: () => void }>,
    [country, category, source, asn, onlySeen],
  );

  if (loading && !data) return <LoadingState label="Building the attacker index from every threat feed (first load takes a few seconds)…" />;

  const matched = data?.matched ?? 0;
  const page = Math.floor(offset / PAGE) + 1;
  const pages = Math.max(1, Math.ceil(matched / PAGE));

  return (
    <div className="ct-stack">
      <div className="ct-notice">
        <Info size={15} aria-hidden="true" />
        <span className="ct-text-xs">{data?.note}</span>
      </div>

      <div className="ct-kpi-strip ct-kpi-strip--5">
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Attacker IPs tracked</span>
          <strong className="ct-kpi-card__val ct-c-crit">{data?.total_attackers.toLocaleString()}</strong>
          <small className="ct-muted">worldwide, all feeds</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Matching filters</span>
          <strong className="ct-kpi-card__val">{matched.toLocaleString()}</strong>
          <small className="ct-muted">{activeFilters.length ? `${activeFilters.length} filter(s)` : 'no filters'}</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Confirmed by 2+ feeds</span>
          <strong className="ct-kpi-card__val ct-c-warn">{data?.multi_source.toLocaleString()}</strong>
          <small className="ct-muted">independent sources agree</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Touched my network</span>
          <strong className="ct-kpi-card__val ct-c-crit">{data?.seen_by_sensor.toLocaleString()}</strong>
          <small className="ct-muted">also seen by this sensor</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Countries</span>
          <strong className="ct-kpi-card__val">{data?.facets.countries.length}</strong>
          <small className="ct-muted">index built {data ? ago(data.index_built_at) : '—'}</small>
        </div>
      </div>

      <div className="ct-filter-bar ct-wrap">
        <div className="ct-input-icon">
          <Search size={14} aria-hidden="true" />
          <input
            type="search"
            className="ct-input"
            placeholder="Search attacker IP, network, country, malware family…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Search attackers"
          />
        </div>
        <select className="ct-select" value={country} onChange={(e) => setCountry(e.target.value)} aria-label="Country">
          <option value="">All countries</option>
          {country && !data?.facets.countries.some((c) => c.key === country) && <option value={country}>{countryLabel(country)}</option>}
          {data?.facets.countries.map((c) => (
            <option key={c.key} value={c.key}>
              {countryLabel(c.key)} ({c.count})
            </option>
          ))}
        </select>
        <select className="ct-select" value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Attack type">
          <option value="">All attack types</option>
          {data?.facets.categories.map((c) => (
            <option key={c.key} value={c.key}>
              {catLabel(c.key)} ({c.count})
            </option>
          ))}
        </select>
        <select className="ct-select" value={source} onChange={(e) => setSource(e.target.value)} aria-label="Feed">
          <option value="">All feeds</option>
          {data?.facets.sources.map((c) => (
            <option key={c.key} value={c.key}>
              {c.key} ({c.count})
            </option>
          ))}
        </select>
        <select className="ct-select" value={sort} onChange={(e) => setSort(e.target.value)} aria-label="Sort">
          <option value="risk">Sort: highest risk</option>
          <option value="last_seen">Sort: most recent</option>
          <option value="sources">Sort: most feeds</option>
          <option value="sightings">Sort: most sightings</option>
          <option value="first_seen">Sort: oldest first</option>
        </select>
        <label className="ct-check">
          <input type="checkbox" checked={onlySeen} onChange={(e) => setOnlySeen(e.target.checked)} />
          <span>Only those that touched my network</span>
        </label>
        <button type="button" className="ct-btn ct-btn--sm" onClick={() => void load()} disabled={loading}>
          <RefreshCw size={13} className={loading ? 'ct-spin' : ''} /> Refresh
        </button>
      </div>
      {activeFilters.length > 0 && (
        <div className="ct-chip-row">
          {activeFilters.map((f) => (
            <button key={f.k} type="button" className="ct-chip" onClick={f.clear} title="Remove filter">
              {f.label} ×
            </button>
          ))}
        </div>
      )}

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}

      <div className="ct-attacker-layout">
        <div className="ct-stack">
          <section className="ct-card">
            <div className="ct-row-between ct-wrap">
              <h3>
                <Skull size={15} /> Attacker IPs
              </h3>
              <div className="ct-pager">
                <button type="button" className="ct-btn ct-btn--sm" disabled={offset === 0 || loading} onClick={() => setOffset(Math.max(0, offset - PAGE))} aria-label="Previous page">
                  <ChevronLeft size={14} />
                </button>
                <span className="ct-text-xs">
                  {matched === 0 ? 0 : offset + 1}–{Math.min(offset + PAGE, matched)} of {matched.toLocaleString()} · page {page}/{pages}
                </span>
                <button type="button" className="ct-btn ct-btn--sm" disabled={offset + PAGE >= matched || loading} onClick={() => setOffset(offset + PAGE)} aria-label="Next page">
                  <ChevronRight size={14} />
                </button>
              </div>
            </div>
            <DataTable<AttackerRow>
              caption="Attacker IPs from public threat feeds"
              rows={data?.items ?? []}
              rowKey={(r) => r.ip}
              onRowClick={(r) => setSelected(r)}
              selectedKey={selected?.ip ?? null}
              emptyTitle="No attackers match"
              emptyDescription="Clear a filter or change the search."
              columns={[
                {
                  key: 'ip',
                  header: 'Attacker IP',
                  sortable: true,
                  getValue: (r) => r.ip,
                  render: (r) => (
                    <span className="ct-ip-cell">
                      <CountryFlag iso={r.country_iso} countryName={r.country_name} showCode={false} />
                      <code>{r.ip}</code>
                      {r.seen_by_sensor && <span className="ct-badge ct-badge--crit" title="This sensor also exchanged traffic with this IP">MY NET</span>}
                    </span>
                  ),
                },
                { key: 'risk', header: 'Risk', sortable: true, type: 'number', getValue: (r) => r.risk_score, render: (r) => <RiskMeter score={r.risk_score} /> },
                {
                  key: 'what',
                  header: 'What it did',
                  render: (r) => (
                    <div className="ct-tag-row">
                      {r.categories.map((c) => (
                        <span key={c} className={`ct-tag ct-tag--${c}`}>
                          {catLabel(c)}
                        </span>
                      ))}
                      {r.malware_families.slice(0, 2).map((f) => (
                        <span key={f} className="ct-tag ct-tag--family">
                          {f}
                        </span>
                      ))}
                    </div>
                  ),
                },
                {
                  key: 'net',
                  header: 'Network / location',
                  sortable: true,
                  getValue: (r) => r.organization || '',
                  render: (r) => (
                    <div className="ct-text-xs">
                      <div>
                        <strong>{r.organization || 'Unknown network'}</strong>
                      </div>
                      <div className="ct-muted">
                        {r.asn_str || '—'} · {[r.city, countryLabel(r.country_iso)].filter(Boolean).join(', ')}
                      </div>
                    </div>
                  ),
                },
                { key: 'src', header: 'Feeds', sortable: true, type: 'number', getValue: (r) => r.sources.length, render: (r) => <span title={r.sources.join('\n')}>{r.sources.length}</span> },
                { key: 'seen', header: 'Last reported', sortable: true, getValue: (r) => r.last_seen, render: (r) => <span className="ct-text-xs">{ago(r.last_seen)}</span> },
              ]}
            />
          </section>

          {selected && (
            <section className="ct-card ct-attacker-detail">
              <div className="ct-row-between ct-wrap">
                <div>
                  <h3 className="ct-attacker-detail__title">
                    <CountryFlag iso={selected.country_iso} countryName={selected.country_name} showName />
                    <code>{selected.ip}</code>
                    <SeverityBadge severity={selected.severity} />
                  </h3>
                  <p className="ct-muted ct-text-sm">
                    {selected.organization || 'Unknown network'} · {selected.asn_str || 'ASN unknown'} · <code>{selected.network_range || 'no CIDR'}</code>
                  </p>
                </div>
                <div className="ct-btn-row">
                  <button type="button" className="ct-btn ct-btn--sm" onClick={() => setShowTrace((v) => !v)}>
                    <Route size={14} /> {showTrace ? 'Hide route trace' : 'Trace route (BGP)'}
                  </button>
                  <button type="button" className="ct-btn ct-btn--sm ct-btn--primary" onClick={() => onInvestigateIp(selected.ip)}>
                    <Radar size={14} /> Full investigation + Nmap
                  </button>
                </div>
              </div>

              <dl className="ct-desc-grid">
                <div>
                  <dt>Attack types</dt>
                  <dd>{selected.categories.map(catLabel).join(', ')}</dd>
                </div>
                <div>
                  <dt>Reported by</dt>
                  <dd>{selected.sources.join(', ')}</dd>
                </div>
                <div>
                  <dt>First reported</dt>
                  <dd>{formatTimestamp(selected.first_seen)}</dd>
                </div>
                <div>
                  <dt>Last reported</dt>
                  <dd>
                    {formatTimestamp(selected.last_seen)} ({ago(selected.last_seen)})
                  </dd>
                </div>
                <div>
                  <dt>Sightings</dt>
                  <dd>{selected.sightings}</dd>
                </div>
                <div>
                  <dt>Feed confidence</dt>
                  <dd>{selected.confidence}/100</dd>
                </div>
                <div>
                  <dt>Malware family</dt>
                  <dd>{selected.malware_families.join(', ') || '—'}</dd>
                </div>
                <div>
                  <dt>Touched my network</dt>
                  <dd className={selected.seen_by_sensor ? 'ct-c-crit' : ''}>{selected.seen_by_sensor ? 'Yes — this sensor exchanged traffic with it' : 'No'}</dd>
                </div>
                <div>
                  <dt>IP version</dt>
                  <dd>{selected.ip_version}</dd>
                </div>
                <div>
                  <dt>Geolocation</dt>
                  <dd>
                    {[selected.city, countryLabel(selected.country_iso)].filter(Boolean).join(', ')}
                    {selected.latitude != null && ` (${selected.latitude.toFixed(2)}, ${selected.longitude?.toFixed(2)})`}
                  </dd>
                </div>
              </dl>
              {selected.reference_urls.length > 0 && (
                <div className="ct-text-xs">
                  <span className="ct-label">Evidence</span>{' '}
                  {selected.reference_urls.map((u) => (
                    <a key={u} href={u} target="_blank" rel="noreferrer noopener" className="ct-link">
                      {new URL(u).hostname} <ExternalLink size={10} />
                    </a>
                  ))}
                </div>
              )}
              <p className="ct-text-xs ct-muted">
                <ShieldAlert size={11} /> Risk {selected.risk_score}/96 = worst attack type + 14 per extra independent feed + 10 if it touched this network. A feed listing is evidence, not proof.
              </p>
              {showTrace && <RouteTracePanel ip={selected.ip} />}
            </section>
          )}
        </div>

        <aside className="ct-stack">
          <FacetList
            title="Attackers by country"
            cells={data?.facets.countries ?? []}
            active={country}
            onPick={setCountry}
            render={(c) => <CountryFlag iso={c.key} countryName={countryLabel(c.key)} showName />}
          />
          <FacetList
            title="Top attacker networks (ASN)"
            cells={data?.facets.asns ?? []}
            active={asn}
            onPick={setAsn}
            render={(c) => (
              <span className="ct-text-xs">
                <code>{c.key}</code> {c.label}
              </span>
            )}
          />
          <FacetList title="Attack types" cells={data?.facets.categories ?? []} active={category} onPick={setCategory} render={(c) => catLabel(c.key)} />
          <FacetList title="Reporting feeds" cells={data?.facets.sources ?? []} active={source} onPick={setSource} render={(c) => <span className="ct-text-xs">{c.key}</span>} />
        </aside>
      </div>
    </div>
  );
};
