import React from 'react';
import { Eye, MapPin, ShieldAlert, FileArchive } from 'lucide-react';
import { formatTimestamp } from '../../utils/isoCountries';

export const AXIS_LABEL = { color: '#94a3b8', fontSize: 11 };
export const SPLIT_LINE = { lineStyle: { color: '#1e293b' } };
export const TOOLTIP_DARK = {
  backgroundColor: '#0f172a',
  borderColor: '#334155',
  textStyle: { color: '#f1f5f9', fontSize: 12 },
};
export const C_IN = '#2dd4bf';
export const C_OUT = '#8b7cf0';
export const C_WARN = '#f59e0b';
export const PALETTE = ['#38bdf8', '#2dd4bf', '#8b7cf0', '#f59e0b', '#f472b6', '#a3e635', '#fb7185', '#94a3b8'];

/**
 * What kind of evidence a panel shows. Kept visually distinct everywhere so analysts never
 * confuse a measurement with an estimate or a third-party claim.
 */
export type ProvenanceKind = 'observed' | 'estimated' | 'third_party' | 'imported';

const PROV: Record<ProvenanceKind, { label: string; icon: React.ReactNode; cls: string; help: string }> = {
  observed: {
    label: 'Observed',
    icon: <Eye size={12} aria-hidden="true" />,
    cls: 'ct-prov--observed',
    help: 'Measured directly by this CyberTrace sensor on this host.',
  },
  estimated: {
    label: 'Estimated geolocation',
    icon: <MapPin size={12} aria-hidden="true" />,
    cls: 'ct-prov--estimated',
    help: 'Country, city, ASN and ISP come from the DB-IP Lite dataset. They are estimates of where an address is registered, not where a device physically is.',
  },
  third_party: {
    label: 'Third-party intelligence',
    icon: <ShieldAlert size={12} aria-hidden="true" />,
    cls: 'ct-prov--third',
    help: 'Reported by external feeds or community sensors (abuse.ch, Spamhaus, blocklist.de, DShield, RIPE…). A listing is a lead, not proof of malice.',
  },
  imported: {
    label: 'PCAP import',
    icon: <FileArchive size={12} aria-hidden="true" />,
    cls: 'ct-prov--imported',
    help: 'Parsed from a capture file you uploaded. Not live data from this host.',
  },
};

export const Provenance: React.FC<{
  kind: ProvenanceKind;
  source?: string | null;
  updated?: string | null;
}> = ({ kind, source, updated }) => {
  const p = PROV[kind];
  return (
    <span className={`ct-prov ${p.cls}`} title={p.help}>
      {p.icon}
      <span className="ct-prov__label">{p.label}</span>
      {source && <span className="ct-prov__meta">· {source}</span>}
      {updated && <span className="ct-prov__meta">· updated {formatTimestamp(updated)}</span>}
    </span>
  );
};

export const ProvenanceLegend: React.FC = () => (
  <div className="ct-prov-legend" aria-label="Data provenance legend">
    <span className="ct-text-xs ct-muted">Every panel is labelled:</span>
    <Provenance kind="observed" />
    <Provenance kind="estimated" />
    <Provenance kind="third_party" />
    <Provenance kind="imported" />
  </div>
);

export const SectionHead: React.FC<{
  title: string;
  icon?: React.ReactNode;
  children?: React.ReactNode;
}> = ({ title, icon, children }) => (
  <div className="ct-row-between ct-wrap ct-mb-sm">
    <h3 className="ct-h2-inline">
      {icon} {title}
    </h3>
    <div className="ct-prov-row">{children}</div>
  </div>
);

export const Kpi: React.FC<{ label: string; value: React.ReactNode; sub?: React.ReactNode; icon?: React.ReactNode; tone?: string }> = ({
  label,
  value,
  sub,
  icon,
  tone,
}) => (
  <div className="ct-kpi-card">
    <div className="ct-row-between">
      <span className="ct-kpi-card__label">{label}</span>
      {icon}
    </div>
    <strong className="ct-kpi-card__val" style={tone ? { color: tone } : undefined}>
      {value}
    </strong>
    {sub && <small className="ct-muted">{sub}</small>}
  </div>
);

export function formatNumber(n: number): string {
  return new Intl.NumberFormat().format(n);
}

export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return '—';
  if (seconds < 60) return `${seconds.toFixed(1)} s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ${Math.round(seconds % 60)} s`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ${Math.round((seconds % 3600) / 60)} min`;
  return `${(seconds / 86400).toFixed(1)} days`;
}

/** Donut chart option for a {name: value} map. */
export function donutOption(entries: Array<[string, number]>, valueFmt: (v: number) => string) {
  return {
    tooltip: { ...TOOLTIP_DARK, trigger: 'item', formatter: (p: { name: string; value: number; percent: number }) => `${p.name}: ${valueFmt(p.value)} (${p.percent}%)` },
    legend: { bottom: 0, textStyle: { color: '#cbd5e1', fontSize: 11 }, type: 'scroll' },
    color: PALETTE,
    series: [
      {
        type: 'pie',
        radius: ['45%', '70%'],
        center: ['50%', '44%'],
        itemStyle: { borderColor: '#0b1220', borderWidth: 2 },
        label: { show: false },
        data: entries.map(([name, value]) => ({ name, value })),
      },
    ],
  };
}

/** Horizontal bar chart option. */
export function hbarOption(labels: string[], values: number[], color: string, valueFmt: (v: number) => string) {
  return {
    tooltip: { ...TOOLTIP_DARK, trigger: 'axis', axisPointer: { type: 'shadow' }, valueFormatter: valueFmt },
    grid: { left: 8, right: 24, top: 8, bottom: 8, containLabel: true },
    xAxis: { type: 'value', axisLabel: { ...AXIS_LABEL, formatter: valueFmt }, splitLine: SPLIT_LINE },
    yAxis: { type: 'category', inverse: true, data: labels, axisLabel: { ...AXIS_LABEL, width: 140, overflow: 'truncate' } },
    series: [{ type: 'bar', data: values, itemStyle: { color, borderRadius: [0, 4, 4, 0] }, barMaxWidth: 16 }],
  };
}
