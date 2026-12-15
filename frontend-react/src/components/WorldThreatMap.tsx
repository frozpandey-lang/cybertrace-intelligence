import React, { useMemo } from 'react';
import * as echarts from 'echarts';
import * as topojson from 'topojson-client';
import worldTopology from 'world-atlas/countries-110m.json';
import type { CountryAnalyticsRow } from '../types';
import {
  COUNTRY_CENTROIDS,
  formatBytes,
  ISO_ALPHA2_NAMES,
  ISO_NUMERIC_TO_ALPHA2,
  isoToRegionalFlagEmoji,
} from '../utils/isoCountries';
import { EChartBox } from './EChartBox';

/** One real flow observed in the last polling interval, drawn as an animated arc. */
export interface LiveArc {
  id: string;
  remoteIso: string;
  direction: string; // inbound | outbound | internal
  suspicious: boolean;
  label: string;
}

export type MapMetricMode = 'connections' | 'inbound' | 'outbound' | 'suspicious' | 'volume';

let worldRegistered = false;

export function ensureWorldMapRegistered(): void {
  if (worldRegistered) return;
  const topo = worldTopology as unknown as { type: 'Topology'; objects: { countries: unknown } };
  const geo = topojson.feature(topo as never, topo.objects.countries as never) as unknown as {
    type: 'FeatureCollection';
    features: Array<{ id?: string | number; properties: Record<string, unknown>; geometry: unknown }>;
  };
  // Name each Natural Earth polygon by its verified ISO-3166-1 alpha-2 code.
  for (const feat of geo.features) {
    const numId = String(feat.id ?? '').padStart(3, '0');
    const alpha2 = ISO_NUMERIC_TO_ALPHA2[numId];
    if (alpha2) {
      feat.properties = {
        ...feat.properties,
        name: alpha2,
        iso_alpha2: alpha2,
        country_label: ISO_ALPHA2_NAMES[alpha2] || feat.properties?.name || alpha2,
      };
    }
  }
  echarts.registerMap('cybertrace-world', geo as never);
  worldRegistered = true;
}

export function metricValue(c: CountryAnalyticsRow, mode: MapMetricMode): number {
  switch (mode) {
    case 'inbound':
      return c.inbound_connections;
    case 'outbound':
      return c.outbound_connections;
    case 'suspicious':
      return c.suspicious_ips + c.security_events;
    case 'volume':
      return c.total_bytes;
    default:
      return c.total_connections;
  }
}

export function formatMetric(v: number, mode: MapMetricMode): string {
  return mode === 'volume' ? formatBytes(v) : v.toLocaleString();
}

const PALETTES: Record<MapMetricMode, string[]> = {
  connections: ['#0e2a47', '#0b4f7c', '#0a7bb8', '#22a6e0', '#7dd3fc'],
  inbound: ['#0f2f3a', '#0e5a63', '#0d8c8a', '#2dd4bf', '#99f6e4'],
  outbound: ['#23194a', '#3b2a7a', '#5b45b0', '#8b7cf0', '#c4b5fd'],
  suspicious: ['#3a1620', '#6b1d2c', '#a3263a', '#e5484d', '#fca5a5'],
  volume: ['#1c2a1a', '#2f5a24', '#4a8a2f', '#84cc16', '#d9f99d'],
};

export const WorldThreatMap: React.FC<{
  countries: CountryAnalyticsRow[];
  mode: MapMetricMode;
  height?: number;
  selectedIso?: string | null;
  /** Country where this sensor sits; flow arcs are drawn only when it is known. */
  sensorIso?: string | null;
  onSelectCountry?: (iso: string) => void;
  /** Real flows from the last second; when given, aggregate corridors are drawn static and faint. */
  liveArcs?: LiveArc[];
}> = ({ countries, mode, height = 470, selectedIso, sensorIso, onSelectCountry, liveArcs }) => {
  ensureWorldMapRegistered();

  const byIso = useMemo(() => new Map(countries.map((c) => [c.country_iso, c])), [countries]);

  const option = useMemo<echarts.EChartsCoreOption>(() => {
    // Log scale keeps a single busy country (e.g. a CDN's home) from washing out the rest.
    const mapData = countries.map((c) => {
      const raw = metricValue(c, mode);
      return {
        name: c.country_iso,
        value: raw > 0 ? Math.log10(1 + raw) : 0,
        raw,
        selected: c.country_iso === selectedIso,
      };
    });
    const maxLog = Math.max(0.0001, ...mapData.map((d) => d.value));

    const sensor = sensorIso ? COUNTRY_CENTROIDS[sensorIso] : undefined;
    const ranked = [...countries].sort((a, b) => metricValue(b, mode) - metricValue(a, mode));
    const maxBytes = Math.max(1, ...countries.map((c) => c.total_bytes));

    const flowLines: Array<Record<string, unknown>> = [];
    const bubbles: Array<Record<string, unknown>> = [];
    const alerts: Array<Record<string, unknown>> = [];

    for (const c of ranked.slice(0, 40)) {
      const coords = COUNTRY_CENTROIDS[c.country_iso];
      if (!coords) continue;
      const v = metricValue(c, mode);
      if (v > 0) {
        bubbles.push({
          name: c.country_iso,
          value: [...coords, v],
          symbolSize: 4 + 14 * Math.sqrt(Math.log10(1 + v) / maxLog),
        });
      }
      if (sensor && c.country_iso !== sensorIso) {
        const width = 0.8 + 3.2 * Math.sqrt(c.total_bytes / maxBytes);
        if ((mode === 'connections' || mode === 'inbound' || mode === 'volume') && c.inbound_connections > 0) {
          flowLines.push({ coords: [coords, sensor], lineStyle: { color: '#2dd4bf', width }, fromIso: c.country_iso, dir: 'Inbound' });
        }
        if ((mode === 'connections' || mode === 'outbound' || mode === 'volume') && c.outbound_connections > 0) {
          flowLines.push({ coords: [sensor, coords], lineStyle: { color: '#8b7cf0', width }, fromIso: c.country_iso, dir: 'Outbound' });
        }
      }
      if (c.suspicious_ips > 0 || c.security_events > 0) {
        alerts.push({ name: c.country_iso, value: [...coords, c.suspicious_ips + c.security_events] });
      }
    }

    // Live layer: one comet per real flow seen in the last interval (1 s travel time).
    const liveLines: Array<Record<string, unknown>> = [];
    const liveImpacts: Array<Record<string, unknown>> = [];
    if (sensor && liveArcs) {
      const perCountry = new Map<string, number>();
      for (const a of liveArcs) {
        const coords = COUNTRY_CENTROIDS[a.remoteIso];
        if (!coords || a.remoteIso === sensorIso) continue;
        // Cap comets per country so one busy CDN does not hide the rest.
        const n = (perCountry.get(a.remoteIso + a.direction) || 0) + 1;
        perCountry.set(a.remoteIso + a.direction, n);
        if (n > 4) continue;
        const inbound = a.direction === 'inbound';
        const color = a.suspicious ? '#f43f5e' : inbound ? '#22d3ee' : '#a78bfa';
        liveLines.push({
          coords: inbound ? [coords, sensor] : [sensor, coords],
          lineStyle: { color, width: a.suspicious ? 2.2 : 1.4, opacity: inbound || a.suspicious ? 0.55 : 0.3 },
          fromIso: a.remoteIso,
          dir: inbound ? 'Live inbound' : 'Live outbound',
          label: a.label,
        });
        if (inbound || a.suspicious) {
          liveImpacts.push({ name: a.remoteIso, value: coords, itemStyle: { color } });
        }
      }
    }
    const hasLive = Boolean(liveArcs);

    const tooltipFor = (iso: string) => {
      const row = byIso.get(iso);
      const cname = row?.country_name || ISO_ALPHA2_NAMES[iso] || iso || 'Unmapped region';
      const flag = isoToRegionalFlagEmoji(iso) || '';
      if (!row) {
        return `<div class="ct-map-tip"><b>${flag} ${cname}</b><div class="ct-map-tip__muted">No observed traffic in this window</div></div>`;
      }
      const rows: Array<[string, string]> = [
        ['Remote IPs', String(row.unique_ips)],
        ['Inbound flows', `${row.inbound_connections} · ${formatBytes(row.inbound_bytes)}`],
        ['Outbound flows', `${row.outbound_connections} · ${formatBytes(row.outbound_bytes)}`],
        ['Suspicious IPs', String(row.suspicious_ips)],
        ['Security events', String(row.security_events)],
        ['Avg risk', String(Math.round(row.avg_risk_score))],
        ['Top ASNs', row.top_asns.slice(0, 3).join(', ') || '—'],
      ];
      return `<div class="ct-map-tip"><b>${flag} ${cname} <span class="ct-map-tip__muted">${row.country_iso}</span></b>
        <table>${rows.map(([k, v]) => `<tr><td>${k}</td><td>${v}</td></tr>`).join('')}</table>
        <div class="ct-map-tip__muted">Click for the full country dossier</div></div>`;
    };

    return {
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'item',
        backgroundColor: 'rgba(8,13,26,0.96)',
        borderColor: '#2a3d62',
        borderWidth: 1,
        padding: 10,
        textStyle: { color: '#e6eef8', fontSize: 12 },
        extraCssText: 'box-shadow:0 8px 24px rgba(0,0,0,.45);border-radius:8px;',
        formatter: (p: { name?: string; seriesType?: string; data?: { fromIso?: string; dir?: string; label?: string } }) => {
          if (p.seriesType === 'lines' && p.data?.label) {
            return `<div class="ct-map-tip"><b>${p.data.dir}</b><div>${p.data.label}</div></div>`;
          }
          if (p.seriesType === 'lines' && p.data?.fromIso) {
            return `${p.data.dir} corridor — ${tooltipFor(p.data.fromIso)}`;
          }
          return tooltipFor(p.name || '');
        },
      },
      visualMap: {
        type: 'continuous',
        min: 0,
        max: maxLog,
        seriesIndex: 0,
        left: 14,
        bottom: 14,
        itemWidth: 10,
        itemHeight: 110,
        calculable: false,
        text: [formatMetric(Math.round(10 ** maxLog - 1), mode), '0'],
        textStyle: { color: '#8ea3c3', fontSize: 10 },
        inRange: { color: PALETTES[mode] },
        outOfRange: { color: '#111b2e' },
      },
      geo: {
        map: 'cybertrace-world',
        roam: true,
        zoom: 1.2,
        center: [12, 18],
        scaleLimit: { min: 1, max: 12 },
        silent: false,
        itemStyle: { areaColor: '#111b2e', borderColor: '#24365a', borderWidth: 0.6 },
        emphasis: {
          label: { show: false },
          itemStyle: { areaColor: '#1f4f8f', borderColor: '#9bd5ff', borderWidth: 1.1 },
        },
        select: {
          label: { show: false },
          itemStyle: { areaColor: '#f59e0b', borderColor: '#fde68a', borderWidth: 1.2 },
        },
        selectedMode: 'single',
      },
      series: [
        {
          name: 'Activity',
          type: 'map',
          geoIndex: 0,
          data: mapData,
        },
        {
          name: 'Flow corridors',
          type: 'lines',
          coordinateSystem: 'geo',
          zlevel: 2,
          effect: hasLive
            ? { show: false }
            : { show: true, period: 5, trailLength: 0.35, symbol: 'circle', symbolSize: 2.6, color: '#e0f2fe' },
          lineStyle: { opacity: hasLive ? 0.12 : 0.45, curveness: 0.28 },
          data: flowLines,
        },
        {
          name: 'Live flows',
          type: 'lines',
          coordinateSystem: 'geo',
          zlevel: 6,
          animation: false,
          effect: { show: true, period: 1, trailLength: 0.55, symbol: 'circle', symbolSize: 4, loop: false },
          lineStyle: { curveness: 0.3 },
          data: liveLines,
        },
        {
          name: 'Live impacts',
          type: 'effectScatter',
          coordinateSystem: 'geo',
          zlevel: 6,
          rippleEffect: { brushType: 'stroke', scale: 4, period: 1 },
          symbolSize: 5,
          data: liveImpacts,
        },
        {
          name: 'Activity hubs',
          type: 'scatter',
          coordinateSystem: 'geo',
          zlevel: 3,
          itemStyle: { color: 'rgba(125,211,252,0.85)', borderColor: '#0b1222', borderWidth: 1 },
          label: {
            show: true,
            formatter: (p: { name: string; dataIndex: number }) => (p.dataIndex < 6 ? p.name : ''),
            position: 'right',
            color: '#cfe3ff',
            fontSize: 10,
            fontWeight: 600,
            textBorderColor: '#070c18',
            textBorderWidth: 2,
          },
          data: bubbles,
        },
        {
          name: 'Alerts',
          type: 'effectScatter',
          coordinateSystem: 'geo',
          zlevel: 4,
          rippleEffect: { brushType: 'stroke', scale: 3.5, period: 3 },
          symbolSize: 7,
          itemStyle: { color: '#f43f5e' },
          data: alerts,
        },
        ...(sensor
          ? [
              {
                name: 'This sensor',
                type: 'effectScatter',
                coordinateSystem: 'geo',
                zlevel: 5,
                rippleEffect: { brushType: 'fill', scale: 4, period: 2.5 },
                symbol: 'diamond',
                symbolSize: 11,
                itemStyle: { color: '#f59e0b', shadowBlur: 12, shadowColor: '#f59e0b' },
                label: { show: true, formatter: 'SENSOR', position: 'top', color: '#fcd34d', fontSize: 10, fontWeight: 700 },
                tooltip: { formatter: () => `<b>This sensor</b><br/>Location configured as ${ISO_ALPHA2_NAMES[sensorIso!] || sensorIso}` },
                data: [{ name: sensorIso, value: sensor }],
              },
            ]
          : []),
      ],
    };
  }, [countries, mode, byIso, selectedIso, sensorIso, liveArcs]);

  return (
    <div className="ct-map-frame">
      <EChartBox
        option={option}
        height={height}
        onChartClick={(params) => {
          const raw = params as { name?: unknown; data?: { fromIso?: string } };
          const iso = raw.data?.fromIso || (typeof raw.name === 'string' ? raw.name : '');
          if (iso.length === 2 && onSelectCountry) onSelectCountry(iso);
        }}
      />
      <div className="ct-map-legend" aria-hidden="true">
        {sensorIso && liveArcs && (
          <>
            <span><i className="ct-swatch ct-swatch--live-in" /> Live inbound</span>
            <span><i className="ct-swatch ct-swatch--live-threat" /> Live threat</span>
          </>
        )}
        {sensorIso && (
          <>
            <span><i className="ct-swatch ct-swatch--in" /> Inbound corridor</span>
            <span><i className="ct-swatch ct-swatch--out" /> Outbound corridor</span>
            <span><i className="ct-swatch ct-swatch--sensor" /> Sensor</span>
          </>
        )}
        <span><i className="ct-swatch ct-swatch--hub" /> Activity hub</span>
        <span><i className="ct-swatch ct-swatch--alert" /> Alerts</span>
        <span className="ct-muted">Scroll to zoom · drag to pan</span>
      </div>
    </div>
  );
};
