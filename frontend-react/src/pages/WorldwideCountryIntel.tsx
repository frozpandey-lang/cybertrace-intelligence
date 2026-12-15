import React, { useCallback, useEffect, useMemo, useState } from 'react';
import type * as echarts from 'echarts';
import { Globe2, Info, RefreshCw, Search } from 'lucide-react';
import { api } from '../api';
import type { GlobalCountriesSnapshot, GlobalCountryRow } from '../types';
import { CountryFlag } from '../components/CountryFlag';
import { EChartBox } from '../components/EChartBox';
import { ensureWorldMapRegistered } from '../components/WorldThreatMap';
import { DataTable, ErrorBanner, LoadingState } from '../components/UiPrimitives';
import { formatTimestamp, ISO_ALPHA2_NAMES } from '../utils/isoCountries';

type Metric = 'attacker_ips' | 'live_attacks_1h' | 'high_risk' | 'bgp_updates_sampled';
const METRIC_LABEL: Record<Metric, string> = {
  attacker_ips: 'Attacker IPs (threat feeds)',
  live_attacks_1h: 'Live attacks, last hour',
  high_risk: 'High-risk IPs (2+ feeds)',
  bgp_updates_sampled: 'Live BGP updates (sampled)',
};
const nameOf = (r: GlobalCountryRow) => ISO_ALPHA2_NAMES[r.iso] || r.name || r.iso;
const CATEGORY_LABEL: Record<string, string> = {
  compromised_host: 'Compromised hosts',
  brute_force_attacker: 'Brute-force attacks',
  malicious_scanner: 'Scanners',
  botnet_c2: 'Botnet C2',
};

export const WorldwideCountryIntel: React.FC<{ onOpenCountry: (iso: string) => void; onOpenAsn: (asn: number) => void }> = ({
  onOpenCountry,
  onOpenAsn,
}) => {
  const [data, setData] = useState<GlobalCountriesSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [metric, setMetric] = useState<Metric>('attacker_ips');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setError(null);
      setData(await api.getGlobalCountries());
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void api.getGlobalCountries().then(setData).catch(() => undefined), 30000);
    return () => window.clearInterval(id);
  }, [load]);

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (data?.countries ?? []).filter((r) => !q || nameOf(r).toLowerCase().includes(q) || r.iso.toLowerCase() === q);
  }, [data, search]);

  const mapOption = useMemo<echarts.EChartsCoreOption>(() => {
    ensureWorldMapRegistered();
    const values = (data?.countries ?? []).map((r) => ({ name: r.iso, value: r[metric] }));
    const max = Math.max(1, ...values.map((v) => v.value));
    return {
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'item',
        formatter: (p: { name: string; value?: number }) =>
          `<b>${ISO_ALPHA2_NAMES[p.name] || p.name}</b><br/>${METRIC_LABEL[metric]}: ${Number.isFinite(p.value) ? (p.value as number).toLocaleString() : 0}<br/><i>Click for every IP, attack and route</i>`,
      },
      visualMap: {
        type: 'continuous',
        min: 0,
        max,
        calculable: false,
        orient: 'horizontal',
        left: 'center',
        bottom: 6,
        textStyle: { color: '#8ea3c3' },
        inRange: { color: ['#13233f', '#7c2d12', '#ea580c', '#ef4444', '#fecaca'] },
        formatter: (v: number) => Math.round(v).toLocaleString(),
      },
      series: [
        {
          type: 'map',
          map: 'cybertrace-world',
          roam: true,
          zoom: 1.15,
          itemStyle: { areaColor: '#101a2d', borderColor: '#22345a', borderWidth: 0.5 },
          emphasis: { label: { show: false }, itemStyle: { areaColor: '#38bdf8' } },
          select: { disabled: true },
          data: values.map((v) => ({ ...v, value: v.value })),
        },
      ],
    };
  }, [data, metric]);

  const searchHit = rows.length === 1 ? rows[0] : rows.find((r) => r.iso.toLowerCase() === search.trim().toLowerCase() || nameOf(r).toLowerCase() === search.trim().toLowerCase());

  if (loading && !data) return <LoadingState label="Collecting worldwide data for every country…" />;

  return (
    <div className="ct-stack">
      <div className="ct-notice">
        <Info size={15} aria-hidden="true" />
        <span className="ct-text-xs">{data?.note}</span>
      </div>
      {error && <ErrorBanner message={error} onRetry={() => void load()} />}

      <form
        className="ct-filter-bar ct-wrap"
        onSubmit={(e) => {
          e.preventDefault();
          if (searchHit) onOpenCountry(searchHit.iso);
        }}
      >
        <div className="ct-input-icon">
          <Search size={14} aria-hidden="true" />
          <input
            type="search"
            className="ct-input"
            placeholder="Search any country (e.g. Nepal, India, CN) and press Enter for its worldwide data"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Search country"
          />
        </div>
        <button type="submit" className="ct-btn ct-btn--primary" disabled={!searchHit}>
          <Globe2 size={14} /> {searchHit ? `Open ${nameOf(searchHit)}` : 'Open country'}
        </button>
        <select className="ct-select" value={metric} onChange={(e) => setMetric(e.target.value as Metric)} aria-label="Map metric">
          {Object.entries(METRIC_LABEL).map(([k, v]) => (
            <option key={k} value={k}>
              Map: {v}
            </option>
          ))}
        </select>
        <button type="button" className="ct-btn ct-btn--sm" onClick={() => void load()} disabled={loading}>
          <RefreshCw size={13} className={loading ? 'ct-spin' : ''} /> Refresh
        </button>
      </form>

      {searchHit && search.trim() && (
        <section className="ct-card ct-attacker-detail">
          <div className="ct-row-between ct-wrap">
            <h3 className="ct-attacker-detail__title">
              <CountryFlag iso={searchHit.iso} countryName={nameOf(searchHit)} showName size="md" />
            </h3>
            <button type="button" className="ct-btn ct-btn--primary ct-btn--sm" onClick={() => onOpenCountry(searchHit.iso)}>
              Every IP, live attack, route &amp; network →
            </button>
          </div>
          <dl className="ct-desc-grid">
            <div>
              <dt>Attacker IPs registered here</dt>
              <dd className="ct-c-crit">{searchHit.attacker_ips.toLocaleString()}</dd>
            </div>
            <div>
              <dt>Confirmed by 2+ feeds</dt>
              <dd>{searchHit.multi_source.toLocaleString()}</dd>
            </div>
            <div>
              <dt>Live attacks (last hour)</dt>
              <dd>{searchHit.live_attacks_1h}</dd>
            </div>
            <div>
              <dt>Networks involved</dt>
              <dd>{searchHit.networks}</dd>
            </div>
            <div>
              <dt>Top attacker network</dt>
              <dd>
                {searchHit.top_network ? (
                  <button type="button" className="ct-ip-link" onClick={() => onOpenAsn(Number(searchHit.top_network!.key.replace(/\D/g, '')))}>
                    {searchHit.top_network.key} {searchHit.top_network.label} ({searchHit.top_network.count})
                  </button>
                ) : (
                  '—'
                )}
              </dd>
            </div>
            <div>
              <dt>Main activity</dt>
              <dd>{searchHit.top_category ? `${CATEGORY_LABEL[searchHit.top_category.key] || searchHit.top_category.key} (${searchHit.top_category.count})` : '—'}</dd>
            </div>
            <div>
              <dt>DShield top attackers today</dt>
              <dd>{searchHit.dshield_top_sources}</dd>
            </div>
            <div>
              <dt>Suspicious packets captured</dt>
              <dd>{searchHit.packets_captured}</dd>
            </div>
            <div>
              <dt>Live BGP updates (sampled)</dt>
              <dd>{searchHit.bgp_updates_sampled}</dd>
            </div>
            <div>
              <dt>Last reported</dt>
              <dd>{searchHit.last_reported ? formatTimestamp(searchHit.last_reported) : '—'}</dd>
            </div>
            <div>
              <dt>Touched my network</dt>
              <dd>{searchHit.seen_by_sensor}</dd>
            </div>
          </dl>
        </section>
      )}

      <section className="ct-card ct-card--flush">
        <EChartBox
          option={mapOption}
          height={420}
          onChartClick={(p) => {
            const n = (p as { name?: unknown }).name;
            if (typeof n === 'string' && /^[A-Z]{2}$/.test(n)) onOpenCountry(n);
          }}
        />
        <p className="ct-text-xs ct-muted ct-map-hint">
          Worldwide data from public sources — not your PC's traffic. Click a country for every IP, live attack, route and network.
        </p>
      </section>

      <section className="ct-card">
        <h3>
          Every country ({rows.length}) · {data?.total_attacker_ips.toLocaleString()} attacker IPs worldwide
        </h3>
        <DataTable<GlobalCountryRow>
          caption="Worldwide activity per country"
          rows={rows}
          rowKey={(r) => r.iso}
          onRowClick={(r) => onOpenCountry(r.iso)}
          columns={[
            { key: 'c', header: 'Country', sortable: true, getValue: (r) => nameOf(r), render: (r) => <CountryFlag iso={r.iso} countryName={nameOf(r)} showName /> },
            { key: 'a', header: 'Attacker IPs', sortable: true, type: 'number', getValue: (r) => r.attacker_ips, render: (r) => <strong className="ct-c-crit">{r.attacker_ips.toLocaleString()}</strong> },
            { key: 'm', header: '2+ feeds', sortable: true, type: 'number', getValue: (r) => r.multi_source, render: (r) => r.multi_source.toLocaleString() },
            { key: 'l', header: 'Live attacks 1 h', sortable: true, type: 'number', getValue: (r) => r.live_attacks_1h, render: (r) => (r.live_attacks_1h ? <strong className="ct-c-warn">{r.live_attacks_1h}</strong> : <span className="ct-muted">0</span>) },
            { key: 'n', header: 'Networks', sortable: true, type: 'number', getValue: (r) => r.networks, render: (r) => r.networks },
            { key: 't', header: 'Top attacker network', render: (r) => <span className="ct-text-xs">{r.top_network ? `${r.top_network.key} ${r.top_network.label || ''}` : '—'}</span> },
            { key: 'k', header: 'Main activity', render: (r) => <span className="ct-text-xs">{r.top_category ? CATEGORY_LABEL[r.top_category.key] || r.top_category.key : '—'}</span> },
            { key: 'p', header: 'Packets captured', sortable: true, type: 'number', getValue: (r) => r.packets_captured, render: (r) => r.packets_captured || <span className="ct-muted">0</span> },
            { key: 'b', header: 'BGP updates', sortable: true, type: 'number', getValue: (r) => r.bgp_updates_sampled, render: (r) => r.bgp_updates_sampled || <span className="ct-muted">0</span> },
          ]}
        />
      </section>
    </div>
  );
};
