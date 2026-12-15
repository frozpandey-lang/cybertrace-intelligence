import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Info, Search } from 'lucide-react';
import { api } from '../api';
import type {
  ConnectionRecord,
  AsnAnalyticsRow,
  CountryAnalyticsRow,
  IpRecord,
  TimeFilterState,
} from '../types';
import { formatBytes, formatTimestamp, ISO_ALPHA2_NAMES } from '../utils/isoCountries';
import { CountryFlag } from '../components/CountryFlag';
import { AttackerIntelligence } from './AttackerIntelligence';
import { WorldwideCountryIntel } from './WorldwideCountryIntel';
import { useGlobalDrilldown } from '../components/GlobalDrilldown';
import { formatMetric, LiveArc, MapMetricMode, metricValue, WorldThreatMap } from '../components/WorldThreatMap';
import {
  DataTable,
  ErrorBanner,
  LoadingState,
  ReputationBadge,
  RiskMeter,
  TimeRangeBar,
} from '../components/UiPrimitives';

const SENSOR_KEY = 'cybertrace_sensor_iso';

export const GlobalThreatMapPage: React.FC<{
  timeFilter: TimeFilterState;
  onTimeFilterChange: (tf: TimeFilterState) => void;
  onInvestigateIp: (ip: string) => void;
  onOpenCountryDossier: (iso: string) => void;
}> = ({ timeFilter, onTimeFilterChange, onInvestigateIp, onOpenCountryDossier }) => {
  const [countries, setCountries] = useState<CountryAnalyticsRow[]>([]);
  const [disclaimer, setDisclaimer] = useState('');
  const [mode, setMode] = useState<MapMetricMode>('connections');
  const [selectedIso, setSelectedIso] = useState<string | null>(null);
  const [countryIps, setCountryIps] = useState<IpRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null);
  const [sensorIso, setSensorIso] = useState<string | null>(() => localStorage.getItem(SENSOR_KEY));
  const [liveFilter, setLiveFilter] = useState<'inbound' | 'threats' | 'all' | 'off'>('all');
  const [liveArcs, setLiveArcs] = useState<LiveArc[]>([]);
  const [liveFeed, setLiveFeed] = useState<ConnectionRecord[]>([]);
  const [liveStats, setLiveStats] = useState({ inbound: 0, outbound: 0, threats: 0, windowStart: Date.now() });
  const seenFlowIds = useRef<Set<string> | null>(null);
  const livePolling = useRef(false);

  // Every second: fetch the newest real flows and fire one arc per flow not seen before.
  useEffect(() => {
    if (liveFilter === 'off') {
      setLiveArcs([]);
      return;
    }
    const tick = async () => {
      if (livePolling.current) return;
      livePolling.current = true;
      try {
        const rows = await api.getConnections({ limit: 300 });
        const seen = seenFlowIds.current;
        const fresh = seen ? rows.filter((r) => !seen.has(r.id)) : [];
        seenFlowIds.current = new Set(rows.map((r) => r.id));
        const relevant = fresh.filter((r) => {
          const threat = r.is_suspicious || r.risk_score >= 30;
          if (liveFilter === 'threats') return threat;
          if (liveFilter === 'inbound') return r.direction === 'inbound' || threat;
          return true;
        });
        setLiveArcs(
          relevant
            .map((r) => {
              const inbound = r.direction === 'inbound';
              const remoteIso = (inbound ? r.src_country_iso : r.dst_country_iso) || '';
              const remote = inbound ? `${r.src_ip}:${r.src_port}` : `${r.dst_ip}:${r.dst_port}`;
              const local = inbound ? `${r.dst_ip}:${r.dst_port}` : `${r.src_ip}:${r.src_port}`;
              return {
                id: r.id,
                remoteIso,
                direction: r.direction,
                suspicious: r.is_suspicious || r.risk_score >= 30,
                label: `${remote} → ${local} · ${r.protocol}${r.process_name ? ` · ${r.process_name}` : ''} · risk ${r.risk_score}`,
              };
            })
            .filter((a) => a.remoteIso),
        );
        if (relevant.length > 0) {
          setLiveFeed((prev) => [...relevant, ...prev].slice(0, 60));
        }
        setLiveStats((prev) => {
          const reset = Date.now() - prev.windowStart > 60_000;
          const base = reset ? { inbound: 0, outbound: 0, threats: 0, windowStart: Date.now() } : prev;
          return {
            ...base,
            inbound: base.inbound + fresh.filter((r) => r.direction === 'inbound').length,
            outbound: base.outbound + fresh.filter((r) => r.direction !== 'inbound').length,
            threats: base.threats + fresh.filter((r) => r.is_suspicious || r.risk_score >= 30).length,
          };
        });
      } catch {
        // transient; next tick retries
      } finally {
        livePolling.current = false;
      }
    };
    void tick();
    const id = window.setInterval(() => void tick(), 1000);
    return () => window.clearInterval(id);
  }, [liveFilter]);

  const load = useCallback(async () => {
    try {
      setError(null);
      const res = await api.getGlobalMap(timeFilter);
      setCountries(res.countries);
      setDisclaimer(res.attribution_disclaimer);
      setUpdatedAt(new Date());
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [timeFilter]);

  useEffect(() => {
    setLoading(true);
    void load();
  }, [load]);

  // Refresh the map every 15 s so it follows live traffic.
  useEffect(() => {
    const id = window.setInterval(() => void load(), 15000);
    return () => window.clearInterval(id);
  }, [load]);

  useEffect(() => {
    if (!selectedIso) {
      setCountryIps([]);
      return;
    }
    api
      .listIps({ country: selectedIso, limit: 30 })
      .then(setCountryIps)
      .catch(() => setCountryIps([]));
  }, [selectedIso]);

  const changeSensor = (iso: string) => {
    if (iso) localStorage.setItem(SENSOR_KEY, iso);
    else localStorage.removeItem(SENSOR_KEY);
    setSensorIso(iso || null);
  };

  const ranked = useMemo(
    () => [...countries].sort((a, b) => metricValue(b, mode) - metricValue(a, mode)).filter((c) => metricValue(c, mode) > 0),
    [countries, mode],
  );
  const topVal = ranked.length > 0 ? metricValue(ranked[0], mode) : 1;
  const totals = useMemo(
    () =>
      countries.reduce(
        (a, c) => ({
          ips: a.ips + c.unique_ips,
          inb: a.inb + c.inbound_connections,
          out: a.out + c.outbound_connections,
          bytes: a.bytes + c.total_bytes,
          alerts: a.alerts + c.security_events,
        }),
        { ips: 0, inb: 0, out: 0, bytes: 0, alerts: 0 },
      ),
    [countries],
  );
  const selectedRow = countries.find((c) => c.country_iso === selectedIso) || null;
  const sortedIsoNames = useMemo(
    () => Object.entries(ISO_ALPHA2_NAMES).sort((a, b) => a[1].localeCompare(b[1])),
    [],
  );

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>Global Threat Intelligence Map</h2>
          <p className="ct-muted">
            Where this host&apos;s traffic goes and comes from, by GeoIP registration of each remote network
            {updatedAt ? ` · updated ${updatedAt.toLocaleTimeString()}` : ''}
          </p>
        </div>
        <div className="ct-header-controls">
          <TimeRangeBar value={timeFilter} onChange={onTimeFilterChange} />
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}

      <div className="ct-kpi-strip ct-kpi-strip--5">
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Countries</span><strong className="ct-kpi-card__val">{countries.length}</strong><small className="ct-muted">with observed IPs</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Remote IPs</span><strong className="ct-kpi-card__val">{totals.ips.toLocaleString()}</strong><small className="ct-muted">geolocated</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Outbound / inbound</span><strong className="ct-kpi-card__val ct-text-md">{totals.out.toLocaleString()} / {totals.inb.toLocaleString()}</strong><small className="ct-muted">flows in window</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Volume</span><strong className="ct-kpi-card__val ct-text-md">{formatBytes(totals.bytes)}</strong><small className="ct-muted">all countries</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Alerts</span><strong className={`ct-kpi-card__val ${totals.alerts > 0 ? 'ct-c-crit' : ''}`}>{totals.alerts}</strong><small className="ct-muted">security events</small></div>
      </div>

      <div className="ct-map-toolbar">
        <div className="ct-segmented" role="group" aria-label="Map metric">
          {(
            [
              ['connections', 'All activity'],
              ['outbound', 'Outbound'],
              ['inbound', 'Inbound'],
              ['volume', 'Volume'],
              ['suspicious', 'Threats'],
            ] as Array<[MapMetricMode, string]>
          ).map(([m, label]) => (
            <button key={m} type="button" className={mode === m ? 'is-active' : ''} aria-pressed={mode === m} onClick={() => setMode(m)}>
              {label}
            </button>
          ))}
        </div>
        <div className="ct-segmented" role="group" aria-label="Live flow animation">
          {(
            [
              ['inbound', 'Live: incoming + threats'],
              ['threats', 'Live: threats only'],
              ['all', 'Live: all flows'],
              ['off', 'Live off'],
            ] as Array<[typeof liveFilter, string]>
          ).map(([m, label]) => (
            <button key={m} type="button" className={liveFilter === m ? 'is-active' : ''} aria-pressed={liveFilter === m} onClick={() => setLiveFilter(m)}>
              {label}
            </button>
          ))}
        </div>
        <label className="ct-inline-field">
          <span className="ct-text-xs ct-muted">Sensor location</span>
          <select className="ct-select" value={sensorIso || ''} onChange={(e) => changeSensor(e.target.value)} aria-label="Sensor location (draws flow corridors)">
            <option value="">Not set (no corridors)</option>
            {sortedIsoNames.map(([iso, name]) => (
              <option key={iso} value={iso}>
                {name}
              </option>
            ))}
          </select>
        </label>
      </div>

      <div className="ct-grid ct-grid--map">
        <section className="ct-card ct-card--flush">
          {loading && countries.length === 0 ? (
            <LoadingState label="Rendering global telemetry map..." />
          ) : (
            <WorldThreatMap
              countries={countries}
              mode={mode}
              height={540}
              selectedIso={selectedIso}
              sensorIso={sensorIso}
              onSelectCountry={(iso) => setSelectedIso(iso)}
              liveArcs={liveFilter === 'off' ? undefined : liveArcs}
            />
          )}
          {liveFilter !== 'off' && (
            <div className="ct-live-strip" role="status">
              <span className={`ct-live-pill ${liveArcs.length === 0 ? 'is-idle' : ''}`}>
                <span className="ct-live-dot" aria-hidden="true" /> LIVE
              </span>
              <span>this second: <b>{liveArcs.length}</b> flow{liveArcs.length === 1 ? '' : 's'}</span>
              <span>last 60 s: <b className="ct-c-in">{liveStats.inbound} incoming</b> · <b className="ct-c-tx">{liveStats.outbound} outgoing</b> · <b className={liveStats.threats > 0 ? 'ct-c-crit' : ''}>{liveStats.threats} threat</b></span>
              {liveFilter === 'inbound' && liveStats.inbound === 0 && (
                <span className="ct-muted">No host has connected <em>to</em> this PC in the last minute — nothing to animate.</span>
              )}
            </div>
          )}
          {!sensorIso && (
            <p className="ct-text-xs ct-muted ct-map-hint">
              Set the sensor location to draw inbound/outbound corridors. It is your own setting, not derived from GeoIP.
            </p>
          )}
        </section>

        <aside className="ct-card ct-map-side">
          {selectedIso ? (
            <div className="ct-stack">
              <div className="ct-row-between">
                <CountryFlag iso={selectedIso} countryName={selectedRow?.country_name || ISO_ALPHA2_NAMES[selectedIso]} showName size="lg" />
                <button type="button" className="ct-icon-btn" aria-label="Clear selection" onClick={() => setSelectedIso(null)}>
                  ×
                </button>
              </div>
              {selectedRow ? (
                <dl className="ct-kv-list">
                  <div><dt>Remote IPs</dt><dd>{selectedRow.unique_ips}</dd></div>
                  <div><dt>Outbound</dt><dd>{selectedRow.outbound_connections} flows · {formatBytes(selectedRow.outbound_bytes)}</dd></div>
                  <div><dt>Inbound</dt><dd>{selectedRow.inbound_connections} flows · {formatBytes(selectedRow.inbound_bytes)}</dd></div>
                  <div><dt>Suspicious / alerts</dt><dd>{selectedRow.suspicious_ips} / {selectedRow.security_events}</dd></div>
                  <div><dt>Top ASNs</dt><dd>{selectedRow.top_asns.join(', ') || '—'}</dd></div>
                </dl>
              ) : (
                <p className="ct-muted ct-text-sm">No traffic with {ISO_ALPHA2_NAMES[selectedIso] || selectedIso} in this window.</p>
              )}
              <button type="button" className="ct-btn ct-btn--primary" onClick={() => onOpenCountryDossier(selectedIso)}>
                Open full country dossier — IPs, hostnames, programs, logs
              </button>
              <h4>Observed IPs ({countryIps.length})</h4>
              {countryIps.length === 0 ? (
                <p className="ct-muted ct-text-xs">No observed IPs recorded for this country.</p>
              ) : (
                <ul className="ct-indicator-list ct-scroll-y">
                  {countryIps.slice(0, 30).map((ipRec) => (
                    <li key={ipRec.ip} className="ct-row-between">
                      <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(ipRec.ip)}>
                        <code>{ipRec.ip}</code>
                        <span className="ct-text-xs ct-muted">{ipRec.organization || ipRec.asn_str || ''}</span>
                      </button>
                      <RiskMeter score={ipRec.risk_score} />
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ) : (
            <div className="ct-stack">
              <h3>Top countries</h3>
              <p className="ct-text-xs ct-muted">Ranked by the selected metric. Click a row or the map.</p>
              <ol className="ct-country-rank">
                {ranked.slice(0, 15).map((c, i) => {
                  const v = metricValue(c, mode);
                  return (
                    <li key={c.country_iso}>
                      <button type="button" onClick={() => setSelectedIso(c.country_iso)}>
                        <span className="ct-country-rank__n">{i + 1}</span>
                        <CountryFlag iso={c.country_iso} countryName={c.country_name} showName />
                        <span className="ct-country-rank__v">{formatMetric(v, mode)}</span>
                        <span className="ct-country-rank__bar" style={{ inlineSize: `${Math.max(3, (v / Math.max(1, topVal)) * 100)}%` }} />
                      </button>
                    </li>
                  );
                })}
                {ranked.length === 0 && <li className="ct-muted ct-text-sm">No data for this metric.</li>}
              </ol>
            </div>
          )}
        </aside>
      </div>

      {liveFilter !== 'off' && (
        <section className="ct-card">
          <h3>
            Live event feed <span className="ct-muted ct-text-sm">— real flows as the map draws them (newest first)</span>
          </h3>
          {liveFeed.length === 0 ? (
            <p className="ct-muted ct-text-sm">
              Waiting for matching flows… {liveFilter === 'inbound' ? 'Switch to "Live: all flows" to see outgoing traffic too.' : ''}
            </p>
          ) : (
            <ol className="ct-live-feed">
              {liveFeed.map((r) => {
                const inbound = r.direction === 'inbound';
                const threat = r.is_suspicious || r.risk_score >= 30;
                const rip = inbound ? r.src_ip : r.dst_ip;
                const rport = inbound ? r.src_port : r.dst_port;
                const lport = inbound ? r.dst_port : r.src_port;
                return (
                  <li key={r.id} className={threat ? 'is-threat' : inbound ? 'is-in' : 'is-out'}>
                    <span className="ct-mono ct-text-xs">{r.observed_at.slice(11, 19)}</span>
                    <span className="ct-live-feed__tag">{threat ? 'THREAT' : inbound ? 'INCOMING' : 'OUTGOING'}</span>
                    <CountryFlag iso={inbound ? r.src_country_iso : r.dst_country_iso} />
                    <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(rip)}>
                      <code>{rip}:{rport}</code>
                    </button>
                    <span className="ct-text-xs ct-muted">
                      {inbound ? '→ local port' : '← from local port'} {lport} · {r.protocol}
                      {r.process_name ? ` · ${r.process_name}${r.process_pid ? ` (${r.process_pid})` : ''}` : ''}
                      {(inbound ? r.src_asn : r.dst_asn) ? ` · ${inbound ? r.src_asn : r.dst_asn}` : ''}
                    </span>
                    <RiskMeter score={r.risk_score} />
                  </li>
                );
              })}
            </ol>
          )}
        </section>
      )}

      {disclaimer && (
        <div className="ct-notice">
          <Info size={16} aria-hidden="true" />
          <span className="ct-text-xs">{disclaimer}</span>
        </div>
      )}
    </div>
  );
};

export const IpIntelligencePage: React.FC<{
  onInvestigateIp: (ip: string) => void;
}> = ({ onInvestigateIp }) => {
  const [rows, setRows] = useState<IpRecord[]>([]);
  const [search, setSearch] = useState('');
  const [reputation, setReputation] = useState('');
  const [directLookup, setDirectLookup] = useState('');
  const [view, setView] = useState<'attackers' | 'observed'>(
    () => (localStorage.getItem('cybertrace_ip_view') as 'attackers' | 'observed') || 'attackers',
  );
  const pickView = (v: 'attackers' | 'observed') => {
    setView(v);
    localStorage.setItem('cybertrace_ip_view', v);
  };
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const data = await api.listIps({
        search: search || undefined,
        reputation: reputation || undefined,
        limit: 400,
      });
      setRows(data);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [search, reputation]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleDirectSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (directLookup.trim()) {
      onInvestigateIp(directLookup.trim());
    }
  };

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>IP Intelligence Engine (IPv4 &amp; IPv6)</h2>
          <p className="ct-muted">
            Attacker IPs reported worldwide, plus every IP this sensor observed — GeoIP, ASN, live BGP route trace, controlled
            Nmap scanning and explainable risk
          </p>
        </div>
        <form className="ct-search-form" onSubmit={handleDirectSubmit}>
          <input
            type="search"
            className="ct-input"
            placeholder="Investigate any IPv4 or IPv6 (e.g. 1.1.1.1, 2606:4700::1111)"
            value={directLookup}
            onChange={(e) => setDirectLookup(e.target.value)}
            aria-label="Direct IPv4 or IPv6 lookup"
          />
          <button type="submit" className="ct-btn ct-btn--primary">
            <Search size={14} /> Investigate IP
          </button>
        </form>
      </div>

      <div className="ct-segmented" role="tablist" aria-label="IP view">
        <button type="button" role="tab" aria-selected={view === 'attackers'} className={view === 'attackers' ? 'is-active' : ''} onClick={() => pickView('attackers')}>
          Attacker IPs (worldwide threat feeds)
        </button>
        <button type="button" role="tab" aria-selected={view === 'observed'} className={view === 'observed' ? 'is-active' : ''} onClick={() => pickView('observed')}>
          IPs observed by this sensor
        </button>
      </div>

      {view === 'attackers' ? (
        <AttackerIntelligence onInvestigateIp={onInvestigateIp} />
      ) : (
      <>
      <div className="ct-filter-bar">
        <input
          type="search"
          className="ct-input"
          placeholder="Filter observed inventory by IP, ASN, or Organization..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          aria-label="Filter IP table"
        />
        <select
          className="ct-select"
          value={reputation}
          onChange={(e) => setReputation(e.target.value)}
          aria-label="Filter by reputation status"
        >
          <option value="">All Reputation States</option>
          <option value="confirmed_blocklisted">Confirmed Blocklisted</option>
          <option value="feed_matched">Feed Matched (Reported)</option>
          <option value="suspicious">Suspicious</option>
          <option value="observed_no_indicators">No Known Indicators</option>
          <option value="allowlisted">Allowlisted</option>
          <option value="unknown">Unknown (Unverified)</option>
          <option value="local_scope">Local RFC Scope</option>
        </select>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading && rows.length === 0 ? (
        <LoadingState label="Loading IP intelligence inventory..." />
      ) : (
        <section className="ct-card">
          <DataTable
            caption="Observed and investigated IP intelligence records"
            rows={rows}
            rowKey={(r) => r.ip}
            columns={[
              {
                key: 'ip',
                header: 'IP & Verified Flag',
                sortable: true,
                getValue: (r) => r.ip,
                render: (r) => (
                  <button
                    type="button"
                    className="ct-ip-link"
                    onClick={() => onInvestigateIp(r.ip)}
                  >
                    <CountryFlag iso={r.country_iso} countryName={r.country_name} scope={r.scope} />
                    <code>{r.ip}</code>
                  </button>
                ),
              },
              {
                key: 'ver',
                header: 'Version / Scope',
                sortable: true,
                getValue: (r) => `${r.ip_version}-${r.scope}`,
                render: (r) => (
                  <span className="ct-text-xs">
                    {r.ip_version} &bull; {r.scope}
                  </span>
                ),
              },
              {
                key: 'asn',
                header: 'ASN / Organization / Network',
                sortable: true,
                getValue: (r) => r.organization || r.asn_str || '',
                render: (r) => (
                  <div>
                    <div>
                      <code>{r.asn_str || 'Unverified'}</code> {r.organization || ''}
                    </div>
                    <small className="ct-muted">CIDR: {r.network_range || 'Unavailable'}</small>
                  </div>
                ),
              },
              {
                key: 'traffic',
                header: 'Connections / Volume',
                sortable: true,
                type: 'number',
                getValue: (r) => r.total_connections,
                render: (r) => (
                  <span>
                    {r.total_connections} flows ({formatBytes(r.total_bytes)})
                  </span>
                ),
              },
              {
                key: 'rep',
                header: 'Reputation',
                sortable: true,
                getValue: (r) => r.reputation_status,
                render: (r) => <ReputationBadge status={r.reputation_status} />,
              },
              {
                key: 'risk',
                header: 'Risk Score',
                sortable: true,
                type: 'number',
                getValue: (r) => r.risk_score,
                render: (r) => <RiskMeter score={r.risk_score} />,
              },
              {
                key: 'updated',
                header: 'Last Observed',
                sortable: true,
                getValue: (r) => r.last_observed,
                render: (r) => <span className="ct-text-xs">{formatTimestamp(r.last_observed)}</span>,
              },
            ]}
          />
        </section>
      )}
      </>
      )}
    </div>
  );
};

export const CountryIntelligencePage: React.FC<{
  timeFilter: TimeFilterState;
  onTimeFilterChange: (tf: TimeFilterState) => void;
  onSelectCountryForIps: (iso: string) => void;
  onOpenCountryDossier: (iso: string) => void;
  onInvestigateIp: (ip: string) => void;
}> = ({ timeFilter, onTimeFilterChange, onOpenCountryDossier, onInvestigateIp }) => {
  const drill = useGlobalDrilldown(onInvestigateIp);
  const [view, setView] = useState<'world' | 'sensor'>(
    () => (localStorage.getItem('cybertrace_country_view') as 'world' | 'sensor') || 'world',
  );
  const pickView = (v: 'world' | 'sensor') => {
    setView(v);
    localStorage.setItem('cybertrace_country_view', v);
  };
  const [rows, setRows] = useState<CountryAnalyticsRow[]>([]);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      setRows(await api.getCountries(timeFilter));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [timeFilter]);

  useEffect(() => {
    setLoading(true);
    void load();
  }, [load]);

  const filtered = rows.filter(
    (r) =>
      !search ||
      r.country_name.toLowerCase().includes(search.toLowerCase()) ||
      r.country_iso.toLowerCase().includes(search.toLowerCase()),
  );

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>Country Intelligence Analytics</h2>
          <p className="ct-muted">
            {view === 'world'
              ? 'What is happening in each country on the Internet: attacker IPs, live attacks, networks, routes and captured packets'
              : 'Verified GeoIP country distribution, directional bandwidth, and suspicious indicator density seen by this sensor'}
          </p>
        </div>
        {view === 'sensor' && <TimeRangeBar value={timeFilter} onChange={onTimeFilterChange} />}
      </div>

      <div className="ct-segmented" role="tablist" aria-label="Country data source">
        <button type="button" role="tab" aria-selected={view === 'world'} className={view === 'world' ? 'is-active' : ''} onClick={() => pickView('world')}>
          Worldwide (Internet)
        </button>
        <button type="button" role="tab" aria-selected={view === 'sensor'} className={view === 'sensor' ? 'is-active' : ''} onClick={() => pickView('sensor')}>
          Seen by this sensor (my traffic)
        </button>
      </div>
      {drill.modals}

      {view === 'world' ? (
        <WorldwideCountryIntel onOpenCountry={drill.openCountry} onOpenAsn={drill.openAsn} />
      ) : (
      <>

      <div className="ct-filter-bar">
        <input
          type="search"
          className="ct-input"
          placeholder="Search country name or ISO code..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          aria-label="Filter countries"
        />
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {rows.length > 0 && (
        <section className="ct-card ct-card--flush">
          <WorldThreatMap
            countries={rows}
            mode="connections"
            height={380}
            onSelectCountry={(iso) => onOpenCountryDossier(iso)}
          />
          <p className="ct-text-xs ct-muted ct-map-hint">Click any country (or a row below) to open its full dossier.</p>
        </section>
      )}
      {loading && rows.length === 0 ? (
        <LoadingState label="Computing country analytics..." />
      ) : (
        <section className="ct-card">
          <DataTable
            caption="Country-wise IP and traffic intelligence"
            rows={filtered}
            rowKey={(r) => r.country_iso}
            onRowClick={(r) => onOpenCountryDossier(r.country_iso)}
            columns={[
              {
                key: 'country',
                header: 'Country',
                sortable: true,
                getValue: (r) => r.country_name,
                render: (r) => (
                  <button
                    type="button"
                    className="ct-ip-link"
                    onClick={() => onOpenCountryDossier(r.country_iso)}
                  >
                    <CountryFlag iso={r.country_iso} countryName={r.country_name} showName />
                  </button>
                ),
              },
              {
                key: 'ips',
                header: 'Unique IPs',
                sortable: true,
                type: 'number',
                getValue: (r) => r.unique_ips,
                render: (r) => <strong>{r.unique_ips}</strong>,
              },
              {
                key: 'in',
                header: 'Incoming Traffic',
                sortable: true,
                type: 'number',
                getValue: (r) => r.inbound_bytes,
                render: (r) => (
                  <span>
                    {r.inbound_connections} flows ({formatBytes(r.inbound_bytes)})
                  </span>
                ),
              },
              {
                key: 'out',
                header: 'Outgoing Traffic',
                sortable: true,
                type: 'number',
                getValue: (r) => r.outbound_bytes,
                render: (r) => (
                  <span>
                    {r.outbound_connections} flows ({formatBytes(r.outbound_bytes)})
                  </span>
                ),
              },
              {
                key: 'susp',
                header: 'Suspicious IPs / Alerts',
                sortable: true,
                type: 'number',
                getValue: (r) => r.suspicious_ips + r.security_events,
                render: (r) => (
                  <span>
                    {r.suspicious_ips} IPs / {r.security_events} events
                  </span>
                ),
              },
              {
                key: 'risk',
                header: 'Avg Risk',
                sortable: true,
                type: 'number',
                getValue: (r) => r.avg_risk_score,
                render: (r) => <RiskMeter score={Math.round(r.avg_risk_score)} />,
              },
              {
                key: 'asns',
                header: 'Top ASNs',
                render: (r) => (
                  <span className="ct-text-xs ct-muted">{r.top_asns.join(', ') || 'N/A'}</span>
                ),
              },
            ]}
          />
        </section>
      )}
      </>
      )}
    </div>
  );
};

export const AsnIntelligencePage: React.FC<{
  onSearchAsnInIps: (asnStr: string) => void;
}> = ({ onSearchAsnInIps }) => {
  const [rows, setRows] = useState<AsnAnalyticsRow[]>([]);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getAsns()
      .then(setRows)
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  const filtered = rows.filter(
    (r) =>
      !search ||
      r.asn_str.toLowerCase().includes(search.toLowerCase()) ||
      r.organization.toLowerCase().includes(search.toLowerCase()),
  );

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>Autonomous System (ASN) Intelligence</h2>
          <p className="ct-muted">
            Routing organization telemetry, CIDR prefixes, observed endpoints, and network concentration
          </p>
        </div>
      </div>

      <div className="ct-filter-bar">
        <input
          type="search"
          className="ct-input"
          placeholder="Search ASN (e.g. AS13335) or ISP / Organization..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          aria-label="Search ASNs"
        />
      </div>

      {error && <ErrorBanner message={error} />}
      {loading ? (
        <LoadingState label="Aggregating ASN routing intelligence..." />
      ) : (
        <section className="ct-card">
          <DataTable
            caption="Autonomous System intelligence"
            rows={filtered}
            rowKey={(r) => r.asn_str}
            columns={[
              {
                key: 'asn',
                header: 'ASN',
                sortable: true,
                type: 'number',
                getValue: (r) => r.asn,
                render: (r) => (
                  <button
                    type="button"
                    className="ct-ip-link"
                    onClick={() => onSearchAsnInIps(r.asn_str)}
                  >
                    <CountryFlag iso={r.country_iso} />
                    <code>{r.asn_str}</code>
                  </button>
                ),
              },
              {
                key: 'org',
                header: 'Organization / ISP',
                sortable: true,
                getValue: (r) => r.organization,
                render: (r) => <strong>{r.organization}</strong>,
              },
              {
                key: 'prefixes',
                header: 'Observed Network Prefixes',
                render: (r) => (
                  <span className="ct-text-xs">
                    <code>{r.network_ranges.join(', ') || 'Unverified'}</code>
                  </span>
                ),
              },
              {
                key: 'ips',
                header: 'Observed IPs',
                sortable: true,
                type: 'number',
                getValue: (r) => r.unique_ips,
                render: (r) => <span>{r.unique_ips}</span>,
              },
              {
                key: 'vol',
                header: 'Flows / Volume',
                sortable: true,
                type: 'number',
                getValue: (r) => r.total_bytes,
                render: (r) => (
                  <span>
                    {r.total_connections} ({formatBytes(r.total_bytes)})
                  </span>
                ),
              },
              {
                key: 'susp',
                header: 'Suspicious IPs',
                sortable: true,
                type: 'number',
                getValue: (r) => r.suspicious_ips,
                render: (r) => <span>{r.suspicious_ips}</span>,
              },
              {
                key: 'risk',
                header: 'Max Risk',
                sortable: true,
                type: 'number',
                getValue: (r) => r.max_risk_score,
                render: (r) => <RiskMeter score={r.max_risk_score} />,
              },
            ]}
          />
        </section>
      )}
    </div>
  );
};
