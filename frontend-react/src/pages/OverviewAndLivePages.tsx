import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Database,
  Globe,
  Pause,
  Play,
  Radio,
  RefreshCw,
  ShieldAlert,
  Wifi,
} from 'lucide-react';
import { api } from '../api';
import type {
  ConnectionRecord,
  CountryAnalyticsRow,
  MonitorHealthSnapshot,
  NavPageId,
  OverviewPayload,
  TimeFilterState,
} from '../types';
import { formatBytes, formatTimestamp } from '../utils/isoCountries';
import { CountryFlag } from '../components/CountryFlag';
import { WorldThreatMap } from '../components/WorldThreatMap';
import {
  DataTable,
  ErrorBanner,
  LoadingState,
  ReputationBadge,
  RiskMeter,
  SeverityBadge,
  TimeRangeBar,
} from '../components/UiPrimitives';

export const GlobalOverviewPage: React.FC<{
  timeFilter: TimeFilterState;
  onTimeFilterChange: (tf: TimeFilterState) => void;
  onNavigate: (page: NavPageId) => void;
  onInvestigateIp: (ip: string) => void;
  liveTick: number;
}> = ({ timeFilter, onTimeFilterChange, onNavigate, onInvestigateIp, liveTick }) => {
  const [overview, setOverview] = useState<OverviewPayload | null>(null);
  const [countries, setCountries] = useState<CountryAnalyticsRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const [ov, ct] = await Promise.all([
        api.getOverview(timeFilter),
        api.getCountries(timeFilter),
      ]);
      setOverview(ov);
      setCountries(ct);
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

  useEffect(() => {
    if (liveTick > 0 && liveTick % 4 === 0) {
      void load();
    }
  }, [liveTick, load]);

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>Global SOC Intelligence Overview</h2>
          <p className="ct-muted">
            Automated threat feed synchronization, live host/network telemetry, and real-time IP correlation
          </p>
        </div>
        <div className="ct-header-controls">
          <TimeRangeBar value={timeFilter} onChange={onTimeFilterChange} />
          <button type="button" className="ct-btn ct-btn--sm" onClick={() => void load()}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </button>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading && !overview && <LoadingState label="Aggregating global SOC posture..." />}

      {overview && (
        <>
          <div className="ct-kpi-strip">
            <div className="ct-kpi-card" onClick={() => onNavigate('ip-intel')} role="button" tabIndex={0}>
              <div className="ct-row-between">
                <span className="ct-kpi-card__label">Observed Unique IPs</span>
                <Globe size={16} className="ct-accent" aria-hidden="true" />
              </div>
              <strong className="ct-kpi-card__val">{overview.kpis.observed_ips}</strong>
              <small className="ct-muted">{overview.kpis.high_risk_ips} high-risk correlated</small>
            </div>

            <div className="ct-kpi-card" onClick={() => onNavigate('live-monitor')} role="button" tabIndex={0}>
              <div className="ct-row-between">
                <span className="ct-kpi-card__label">Network Flows ({overview.range})</span>
                <Activity size={16} className="ct-accent" aria-hidden="true" />
              </div>
              <strong className="ct-kpi-card__val">{overview.kpis.connections_in_window}</strong>
              <small className="ct-muted">
                RX {formatBytes(overview.kpis.inbound_bytes)} &bull; TX{' '}
                {formatBytes(overview.kpis.outbound_bytes)}
              </small>
            </div>

            <div className="ct-kpi-card" onClick={() => onNavigate('security-events')} role="button" tabIndex={0}>
              <div className="ct-row-between">
                <span className="ct-kpi-card__label">Open Security Events</span>
                <ShieldAlert size={16} className="ct-danger-icon" aria-hidden="true" />
              </div>
              <strong className="ct-kpi-card__val">{overview.kpis.open_security_events}</strong>
              <small className="ct-muted">
                {overview.kpis.total_security_events} total in active window
              </small>
            </div>

            <div className="ct-kpi-card" onClick={() => onNavigate('sync-center')} role="button" tabIndex={0}>
              <div className="ct-row-between">
                <span className="ct-kpi-card__label">Synchronized Datasets</span>
                <Database size={16} className="ct-ok-icon" aria-hidden="true" />
              </div>
              <strong className="ct-kpi-card__val">
                {overview.kpis.healthy_sync_sources} / {overview.kpis.total_sync_sources}
              </strong>
              <small className="ct-muted">
                {overview.kpis.active_threat_indicators.toLocaleString()} active feed indicators
              </small>
            </div>
          </div>

          <div className="ct-status-ribbon">
            <span>
              <Wifi size={14} aria-hidden="true" /> Capture Engine:{' '}
              <code>{overview.monitor.capture_mode}</code> on{' '}
              <code>{overview.monitor.active_interfaces.join(', ') || 'host'}</code>
            </span>
            <span>
              GeoIP Country:{' '}
              <code>
                {overview.geoip.country_loaded
                  ? overview.geoip.country_version || 'Loaded'
                  : 'Syncing...'}
              </code>
            </span>
            <span>
              GeoIP ASN:{' '}
              <code>
                {overview.geoip.asn_loaded
                  ? overview.geoip.asn_version || 'Loaded'
                  : 'Syncing...'}
              </code>
            </span>
            <span>
              Backpressure Drops: <code>{overview.monitor.backpressure_drops}</code>
            </span>
          </div>

          <div className="ct-grid ct-grid--overview">
            <section className="ct-card">
              <div className="ct-row-between ct-mb-sm">
                <h3>Global Traffic &amp; Suspicious Activity Distribution</h3>
                <button
                  type="button"
                  className="ct-btn ct-btn--sm"
                  onClick={() => onNavigate('global-map')}
                >
                  Open Full Map
                </button>
              </div>
              <WorldThreatMap
                countries={countries}
                mode="connections"
                height={330}
                onSelectCountry={() => onNavigate('global-map')}
              />
              <p className="ct-disclaimer">
                Note: Geolocation reflects registered GeoIP/ASN infrastructure allocation and does
                not identify threat actor identity.
              </p>
            </section>

            <section className="ct-card">
              <div className="ct-row-between ct-mb-sm">
                <h3>Explainable Security Alerts</h3>
                <button
                  type="button"
                  className="ct-btn ct-btn--sm"
                  onClick={() => onNavigate('security-events')}
                >
                  View Queue
                </button>
              </div>
              {overview.recent_events.length === 0 ? (
                <p className="ct-muted ct-text-sm">
                  No open threat correlation alerts in the selected time window. Background monitoring is active.
                </p>
              ) : (
                <ul className="ct-indicator-list">
                  {overview.recent_events.slice(0, 6).map((ev) => (
                    <li key={ev.id}>
                      <div className="ct-row-between">
                        <button
                          type="button"
                          className="ct-ip-link"
                          onClick={() => onInvestigateIp(ev.primary_ip)}
                        >
                          <CountryFlag iso={ev.country_iso} />
                          <code>{ev.primary_ip}</code>
                        </button>
                        <SeverityBadge severity={ev.severity} />
                      </div>
                      <div className="ct-text-sm ct-fw-600">{ev.title}</div>
                      <div className="ct-text-xs ct-muted">
                        Confidence: {ev.confidence_level} ({ev.confidence_score}%) &bull;{' '}
                        {formatTimestamp(ev.created_at)}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>

          <section className="ct-card">
            <div className="ct-row-between ct-mb-sm">
              <h3>Highest-Risk Observed &amp; Investigated IPs</h3>
              <button
                type="button"
                className="ct-btn ct-btn--sm"
                onClick={() => onNavigate('ip-intel')}
              >
                Full IP Inventory
              </button>
            </div>
            <DataTable
              caption="Highest risk IP addresses"
              rows={overview.top_risk_ips}
              rowKey={(r) => r.ip}
              columns={[
                {
                  key: 'ip',
                  header: 'IP Address',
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
                  key: 'asn',
                  header: 'ASN / Organization',
                  sortable: true,
                  getValue: (r) => r.organization || r.asn_str || '',
                  render: (r) => (
                    <span>
                      <code>{r.asn_str || 'Unverified'}</code>{' '}
                      <span className="ct-muted">{r.organization || ''}</span>
                    </span>
                  ),
                },
                {
                  key: 'rep',
                  header: 'Reputation Status',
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
                  key: 'conns',
                  header: 'Flows / Volume',
                  sortable: true,
                  type: 'number',
                  getValue: (r) => r.total_connections,
                  render: (r) => (
                    <span>
                      {r.total_connections} ({formatBytes(r.total_bytes)})
                    </span>
                  ),
                },
                {
                  key: 'last',
                  header: 'Last Observed',
                  sortable: true,
                  getValue: (r) => r.last_observed,
                  render: (r) => <span className="ct-text-xs">{formatTimestamp(r.last_observed)}</span>,
                },
              ]}
            />
          </section>
        </>
      )}
    </div>
  );
};
