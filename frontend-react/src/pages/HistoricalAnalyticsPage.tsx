import React, { useCallback, useEffect, useState } from 'react';
import { Cpu, RefreshCw } from 'lucide-react';
import { api } from '../api';
import type { AnalyticsChartsPayload, TimeFilterState, UserAccount } from '../types';
import { formatBytes, formatTimestamp } from '../utils/isoCountries';
import { EChartBox } from '../components/EChartBox';
import { ErrorBanner, LoadingState, TimeRangeBar } from '../components/UiPrimitives';

const AXIS_LABEL = { color: '#94a3b8', fontSize: 11 };
const SPLIT_LINE = { lineStyle: { color: '#1e293b' } };
const TOOLTIP_DARK = {
  backgroundColor: '#0f172a',
  borderColor: '#334155',
  textStyle: { color: '#f1f5f9', fontSize: 12 },
};

export const HistoricalAnalyticsPage: React.FC<{
  timeFilter: TimeFilterState;
  onTimeFilterChange: (tf: TimeFilterState) => void;
  onInvestigateIp: (ip: string) => void;
  liveTick: number;
  currentUser: UserAccount | null;
}> = ({ timeFilter, onTimeFilterChange, onInvestigateIp, liveTick, currentUser }) => {
  const [data, setData] = useState<AnalyticsChartsPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [runningPy, setRunningPy] = useState(false);

  const load = useCallback(async () => {
    try {
      setError(null);
      const res = await api.getAnalyticsCharts(timeFilter);
      setData(res);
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

  // Auto-refresh analytics charts periodically as new telemetry arrives
  useEffect(() => {
    if (liveTick > 0 && liveTick % 5 === 0) {
      void load();
    }
  }, [liveTick, load]);

  const canRunAnalytics =
    currentUser?.role === 'admin' || currentUser?.role === 'analyst';

  const handleRunPython = async () => {
    setRunningPy(true);
    try {
      await api.runPythonAnalytics();
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setRunningPy(false);
    }
  };

  const pySummary = (data?.python_statistical_snapshot?.summary || {}) as Record<
    string,
    number
  >;

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>Historical Analytics &amp; Statistical Telemetry</h2>
          <p className="ct-muted">
            Live auto-updating Apache ECharts telemetry &amp; Python MAD statistical anomaly analysis
          </p>
        </div>
        <div className="ct-header-controls">
          <TimeRangeBar value={timeFilter} onChange={onTimeFilterChange} />
          {canRunAnalytics && (
            <button
              type="button"
              className="ct-btn ct-btn--primary ct-btn--sm"
              disabled={runningPy}
              onClick={handleRunPython}
            >
              <Cpu size={14} aria-hidden="true" />
              {runningPy ? 'Running MAD Engine...' : 'Run Python Statistical Engine'}
            </button>
          )}
          <button type="button" className="ct-btn ct-btn--sm" onClick={() => void load()}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </button>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading && !data && <LoadingState label="Computing 10 analytical chart series..." />}

      {data && (
        <>
          {data.python_statistical_snapshot && (
            <div className="ct-kpi-strip">
              <div className="ct-kpi-card">
                <span className="ct-kpi-card__label">Protocol Entropy</span>
                <strong className="ct-kpi-card__val">
                  {pySummary.protocol_entropy_bits ?? 0} bits
                </strong>
                <small className="ct-muted">Shannon diversity index</small>
              </div>
              <div className="ct-kpi-card">
                <span className="ct-kpi-card__label">Dest Port Entropy</span>
                <strong className="ct-kpi-card__val">
                  {pySummary.destination_port_entropy_bits ?? 0} bits
                </strong>
                <small className="ct-muted">Port scan dispersion</small>
              </div>
              <div className="ct-kpi-card">
                <span className="ct-kpi-card__label">Egress / Ingress Ratio</span>
                <strong className="ct-kpi-card__val">
                  {pySummary.egress_ingress_ratio ?? 1}x
                </strong>
                <small className="ct-muted">Exfiltration asymmetry metric</small>
              </div>
              <div className="ct-kpi-card">
                <span className="ct-kpi-card__label">Country / ASN HHI</span>
                <strong className="ct-kpi-card__val">
                  {pySummary.country_concentration_hhi ?? 0} / {pySummary.asn_concentration_hhi ?? 0}
                </strong>
                <small className="ct-muted">
                  Updated {formatTimestamp(data.python_statistical_snapshot.computed_at)}
                </small>
              </div>
            </div>
          )}

          <div className="ct-grid ct-grid--2">
            {/* 1. Country-wise traffic graph */}
            <section className="ct-card">
              <h3>1. Country-Wise Traffic Distribution</h3>
              <EChartBox
                height={270}
                option={{
                  tooltip: { ...TOOLTIP_DARK, trigger: 'axis' },
                  grid: { left: 50, right: 20, top: 24, bottom: 38 },
                  xAxis: {
                    type: 'category',
                    data: data.country_traffic.map((c) => `${c.country_iso}`),
                    axisLabel: AXIS_LABEL,
                  },
                  yAxis: { type: 'value', axisLabel: AXIS_LABEL, splitLine: SPLIT_LINE },
                  series: [
                    {
                      name: 'Connections',
                      type: 'bar',
                      data: data.country_traffic.map((c) => c.connections),
                      itemStyle: { color: '#38bdf8', borderRadius: [4, 4, 0, 0] },
                    },
                  ],
                }}
              />
            </section>

            {/* 2. IP activity timeline */}
            <section className="ct-card">
              <h3>2. IP Activity Timeline</h3>
              <EChartBox
                height={270}
                option={{
                  tooltip: { ...TOOLTIP_DARK, trigger: 'axis' },
                  legend: { textStyle: { color: '#cbd5e1' }, top: 0 },
                  grid: { left: 50, right: 20, top: 32, bottom: 38 },
                  xAxis: {
                    type: 'category',
                    data: data.ip_activity_timeline.map((t) => t.bucket.replace('T', ' ')),
                    axisLabel: AXIS_LABEL,
                  },
                  yAxis: { type: 'value', axisLabel: AXIS_LABEL, splitLine: SPLIT_LINE },
                  series: [
                    {
                      name: 'Total Flows',
                      type: 'line',
                      smooth: true,
                      areaStyle: { opacity: 0.16 },
                      data: data.ip_activity_timeline.map((t) => t.connections),
                      itemStyle: { color: '#22d3ee' },
                    },
                    {
                      name: 'Suspicious Flows',
                      type: 'line',
                      smooth: true,
                      data: data.ip_activity_timeline.map((t) => t.suspicious_connections),
                      itemStyle: { color: '#f43f5e' },
                    },
                  ],
                }}
              />
            </section>

            {/* 3. Protocol distribution chart */}
            <section className="ct-card">
              <h3>3. Protocol Distribution (TCP / UDP / ICMP / DNS)</h3>
              <EChartBox
                height={270}
                option={{
                  tooltip: { ...TOOLTIP_DARK, trigger: 'item' },
                  legend: { bottom: 0, textStyle: { color: '#cbd5e1' } },
                  series: [
                    {
                      name: 'Protocol',
                      type: 'pie',
                      radius: ['42%', '70%'],
                      label: { color: '#e2e8f0' },
                      data:
                        data.protocol_distribution.length > 0
                          ? data.protocol_distribution
                          : [{ name: 'Awaiting Traffic', value: 0 }],
                      color: ['#38bdf8', '#818cf8', '#34d399', '#fbbf24', '#f472b6'],
                    },
                  ],
                }}
              />
            </section>

            {/* 6. Threat category chart */}
            <section className="ct-card">
              <h3>4. Threat Intelligence Categories</h3>
              <EChartBox
                height={270}
                option={{
                  tooltip: { ...TOOLTIP_DARK, trigger: 'axis' },
                  grid: { left: 130, right: 24, top: 18, bottom: 28 },
                  xAxis: { type: 'value', axisLabel: AXIS_LABEL, splitLine: SPLIT_LINE },
                  yAxis: {
                    type: 'category',
                    data: data.threat_categories.map((t) => t.category),
                    axisLabel: AXIS_LABEL,
                  },
                  series: [
                    {
                      name: 'Indicators / Events',
                      type: 'bar',
                      data: data.threat_categories.map((t) => t.count),
                      itemStyle: { color: '#f97316', borderRadius: [0, 4, 4, 0] },
                    },
                  ],
                }}
              />
            </section>

            {/* 4. Top source IP chart */}
            <section className="ct-card">
              <h3>5. Top Source IPs (Click Bar to Investigate)</h3>
              <EChartBox
                height={270}
                onChartClick={(p) => {
                  if (typeof p.name === 'string' && p.name) onInvestigateIp(p.name);
                }}
                option={{
                  tooltip: { ...TOOLTIP_DARK, trigger: 'axis' },
                  grid: { left: 130, right: 24, top: 18, bottom: 28 },
                  xAxis: { type: 'value', axisLabel: AXIS_LABEL, splitLine: SPLIT_LINE },
                  yAxis: {
                    type: 'category',
                    data: data.top_source_ips.map((s) => s.ip),
                    axisLabel: AXIS_LABEL,
                  },
                  series: [
                    {
                      name: 'Connections',
                      type: 'bar',
                      data: data.top_source_ips.map((s) => s.connections),
                      itemStyle: { color: '#60a5fa', borderRadius: [0, 4, 4, 0] },
                    },
                  ],
                }}
              />
            </section>

            {/* 5. Top destination IP chart */}
            <section className="ct-card">
              <h3>6. Top Destination IPs (Click Bar to Investigate)</h3>
              <EChartBox
                height={270}
                onChartClick={(p) => {
                  if (typeof p.name === 'string' && p.name) onInvestigateIp(p.name);
                }}
                option={{
                  tooltip: { ...TOOLTIP_DARK, trigger: 'axis' },
                  grid: { left: 130, right: 24, top: 18, bottom: 28 },
                  xAxis: { type: 'value', axisLabel: AXIS_LABEL, splitLine: SPLIT_LINE },
                  yAxis: {
                    type: 'category',
                    data: data.top_destination_ips.map((s) => s.ip),
                    axisLabel: AXIS_LABEL,
                  },
                  series: [
                    {
                      name: 'Connections',
                      type: 'bar',
                      data: data.top_destination_ips.map((s) => s.connections),
                      itemStyle: { color: '#a78bfa', borderRadius: [0, 4, 4, 0] },
                    },
                  ],
                }}
              />
            </section>

            {/* 7. Daily security event chart */}
            <section className="ct-card">
              <h3>7. Daily Security Event Distribution</h3>
              <EChartBox
                height={270}
                option={{
                  tooltip: { ...TOOLTIP_DARK, trigger: 'axis' },
                  legend: { textStyle: { color: '#cbd5e1' }, top: 0 },
                  grid: { left: 48, right: 20, top: 32, bottom: 36 },
                  xAxis: {
                    type: 'category',
                    data: data.daily_security_events.map((d) => d.date),
                    axisLabel: AXIS_LABEL,
                  },
                  yAxis: { type: 'value', axisLabel: AXIS_LABEL, splitLine: SPLIT_LINE },
                  series: [
                    {
                      name: 'High / Critical',
                      type: 'bar',
                      stack: 'events',
                      data: data.daily_security_events.map((d) => d.high_critical),
                      itemStyle: { color: '#ef4444' },
                    },
                    {
                      name: 'Medium',
                      type: 'bar',
                      stack: 'events',
                      data: data.daily_security_events.map((d) => d.medium),
                      itemStyle: { color: '#f59e0b' },
                    },
                    {
                      name: 'Low',
                      type: 'bar',
                      stack: 'events',
                      data: data.daily_security_events.map((d) => d.low),
                      itemStyle: { color: '#38bdf8' },
                    },
                  ],
                }}
              />
            </section>

            {/* 8. Incoming vs outgoing traffic */}
            <section className="ct-card">
              <h3>8. Incoming vs Outgoing Traffic Volume</h3>
              <EChartBox
                height={270}
                option={{
                  tooltip: {
                    ...TOOLTIP_DARK,
                    trigger: 'axis',
                    valueFormatter: (v: number) => formatBytes(Number(v || 0)),
                  },
                  legend: { textStyle: { color: '#cbd5e1' }, top: 0 },
                  grid: { left: 60, right: 20, top: 32, bottom: 36 },
                  xAxis: {
                    type: 'category',
                    data: data.incoming_vs_outgoing.map((b) => b.bucket.replace('T', ' ')),
                    axisLabel: AXIS_LABEL,
                  },
                  yAxis: {
                    type: 'value',
                    axisLabel: {
                      ...AXIS_LABEL,
                      formatter: (val: number) => formatBytes(val),
                    },
                    splitLine: SPLIT_LINE,
                  },
                  series: [
                    {
                      name: 'Incoming (RX)',
                      type: 'line',
                      smooth: true,
                      areaStyle: { opacity: 0.2 },
                      data: data.incoming_vs_outgoing.map((b) => b.inbound_bytes),
                      itemStyle: { color: '#34d399' },
                    },
                    {
                      name: 'Outgoing (TX)',
                      type: 'line',
                      smooth: true,
                      areaStyle: { opacity: 0.2 },
                      data: data.incoming_vs_outgoing.map((b) => b.outbound_bytes),
                      itemStyle: { color: '#818cf8' },
                    },
                  ],
                }}
              />
            </section>

            {/* 9. ASN distribution */}
            <section className="ct-card">
              <h3>9. Autonomous System (ASN) Traffic Distribution</h3>
              <EChartBox
                height={270}
                option={{
                  tooltip: { ...TOOLTIP_DARK, trigger: 'axis' },
                  grid: { left: 85, right: 24, top: 18, bottom: 34 },
                  xAxis: {
                    type: 'category',
                    data: data.asn_distribution.map((a) => a.asn_str),
                    axisLabel: AXIS_LABEL,
                  },
                  yAxis: { type: 'value', axisLabel: AXIS_LABEL, splitLine: SPLIT_LINE },
                  series: [
                    {
                      name: 'Connections',
                      type: 'bar',
                      data: data.asn_distribution.map((a) => a.connections),
                      itemStyle: { color: '#14b8a6', borderRadius: [4, 4, 0, 0] },
                    },
                  ],
                }}
              />
            </section>

            {/* 10. Historical risk trends */}
            <section className="ct-card">
              <h3>10. Historical Risk Score &amp; Suspicious Trend</h3>
              <EChartBox
                height={270}
                option={{
                  tooltip: { ...TOOLTIP_DARK, trigger: 'axis' },
                  legend: { textStyle: { color: '#cbd5e1' }, top: 0 },
                  grid: { left: 50, right: 20, top: 32, bottom: 36 },
                  xAxis: {
                    type: 'category',
                    data: data.historical_risk_trends.map((r) => r.bucket.replace('T', ' ')),
                    axisLabel: AXIS_LABEL,
                  },
                  yAxis: { type: 'value', axisLabel: AXIS_LABEL, splitLine: SPLIT_LINE },
                  series: [
                    {
                      name: 'Avg Flow Risk Score',
                      type: 'line',
                      smooth: true,
                      data: data.historical_risk_trends.map((r) => r.avg_risk_score),
                      itemStyle: { color: '#fbbf24' },
                    },
                    {
                      name: 'Suspicious Flow Count',
                      type: 'bar',
                      data: data.historical_risk_trends.map((r) => r.suspicious_flows),
                      itemStyle: { color: '#ef4444' },
                    },
                  ],
                }}
              />
            </section>
          </div>
        </>
      )}
    </div>
  );
};
