import React, { useEffect, useRef, useState } from 'react';
import { ArrowRight, Radio, Route, Waypoints } from 'lucide-react';
import { api } from '../api';
import type { PathTrace, TraceSnapshot } from '../types';
import { ISO_ALPHA2_NAMES } from '../utils/isoCountries';
import { CountryFlag } from './CountryFlag';
import { DataTable } from './UiPrimitives';

const KEEP = 400;
const countryLabel = (iso: string | null) => (iso ? ISO_ALPHA2_NAMES[iso] || iso : '—');

const HopChain: React.FC<{ t: PathTrace; onOpenAsn?: (asn: number) => void }> = ({ t, onOpenAsn }) => (
  <div className="ct-hopchain" title={`AS path, origin on the right: ${t.hops.map((h) => 'AS' + h.asn).join(' ← ')}`}>
    {t.hops.map((h, i) => (
      <React.Fragment key={`${h.asn}-${i}`}>
        <button type="button" className={`ct-hop ct-hop--${h.role} ct-hop--btn`} onClick={() => onOpenAsn?.(h.asn)} title={`Open AS${h.asn} — every route, neighbour and IP`}>
          AS{h.asn}
          <small>{h.role === 'origin' ? 'origin' : h.role === 'peer' ? 'collector' : 'transit'}</small>
        </button>
        {i < t.hops.length - 1 && <ArrowRight size={12} className="ct-hop-arrow" aria-hidden="true" />}
      </React.Fragment>
    ))}
  </div>
);

export const CountryRouteTrace: React.FC<{ iso: string; onOpenAsn?: (asn: number) => void }> = ({ iso, onOpenAsn }) => {
  const [snap, setSnap] = useState<TraceSnapshot | null>(null);
  const [traces, setTraces] = useState<PathTrace[]>([]);
  const [selected, setSelected] = useState<PathTrace | null>(null);
  const after = useRef(0);
  const busy = useRef(false);

  useEffect(() => {
    setTraces([]);
    setSelected(null);
    after.current = 0;
    const tick = async () => {
      if (busy.current) return;
      busy.current = true;
      try {
        const s = await api.getGlobalTrace(iso, after.current);
        setSnap(s);
        if (s.traces.length) {
          after.current = Math.max(after.current, ...s.traces.map((t) => t.seq));
          setTraces((prev) => {
            const seen = new Set(prev.map((p) => p.seq));
            return [...s.traces.filter((t) => !seen.has(t.seq)), ...prev].slice(0, KEEP);
          });
        }
      } catch {
        /* retry next tick */
      } finally {
        busy.current = false;
      }
    };
    void tick();
    const id = window.setInterval(() => void tick(), 1500);
    return () => window.clearInterval(id);
  }, [iso]);

  const name = countryLabel(iso);

  return (
    <div className="ct-stack">
      <div className="ct-notice">
        <Route size={15} aria-hidden="true" />
        <span className="ct-text-xs">
          Each row is a real route a {name} network announced to the Internet, and the chain of networks (AS path) it
          crosses. Read it right-to-left: <b>origin</b> ({name}) → transit carriers → the <b>collector</b> that saw it.
          This is live BGP from RIPE RIS — public routing data, not packet capture.
        </span>
      </div>

      <div className="ct-kpi-strip ct-kpi-strip--4">
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Routes captured</span>
          <strong className="ct-kpi-card__val">{snap?.total_captured ?? 0}</strong>
          <small className="ct-muted">{name} origin, this session</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Origin networks</span>
          <strong className="ct-kpi-card__val">{snap?.origin_networks.length ?? 0}</strong>
          <small className="ct-muted">{name} ISPs/ASNs</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Transit networks</span>
          <strong className="ct-kpi-card__val">{snap?.top_transit_asns.length ?? 0}</strong>
          <small className="ct-muted">carriers on the paths</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Capture</span>
          <strong className={`ct-kpi-card__val ct-text-md ${snap?.capturing ? '' : 'ct-muted'}`}>
            <Radio size={13} className={snap?.capturing ? 'ct-pulse' : ''} /> {snap?.capturing ? 'LIVE' : snap?.streaming ? 'waiting' : 'offline'}
          </strong>
          <small className="ct-muted">refresh 1.5 s</small>
        </div>
      </div>

      {selected && (
        <div className="ct-card ct-card--inner">
          <div className="ct-row-between ct-wrap">
            <h4>
              <Waypoints size={14} /> {selected.kind === 'withdraw' ? 'Withdrawn' : 'Announced'} <code>{selected.prefix}</code>
              {selected.prefix_count > 1 ? ` (+${selected.prefix_count - 1} more)` : ''}
            </h4>
            <span className="ct-text-xs ct-muted">{new Date(selected.timestamp).toLocaleTimeString()} · {selected.as_path_len} hops · seen at {selected.collector}</span>
          </div>
          <HopChain t={selected} onOpenAsn={onOpenAsn} />
          <div className="ct-text-xs ct-muted">
            Origin: AS{selected.origin_asn} {selected.origin_org || ''} ({countryLabel(selected.origin_country)})
            {' · '}reached the collector in {countryLabel(selected.seen_by_country)} (AS{selected.seen_by_asn})
            {selected.next_hop ? ` · next-hop ${selected.next_hop}` : ''}
          </div>
        </div>
      )}

      <div className="ct-grid ct-grid--2">
        <section className="ct-card">
          <h3>{name} networks announcing routes (ISPs){onOpenAsn && <small className="ct-muted"> · click for every route &amp; IP</small>}</h3>
          {(snap?.origin_networks.length ?? 0) === 0 ? (
            <p className="ct-muted ct-text-sm">Waiting for {name} routes… rare countries can take a minute.</p>
          ) : (
            <ol className="ct-rank-list">
              {snap!.origin_networks.map((n) => (
                <li key={n.key}>
                  <button type="button" className="ct-rank-list__main ct-rank-btn" onClick={() => onOpenAsn?.(Number(n.key.slice(2)))} disabled={!onOpenAsn}>
                    <code>{n.key}</code> <strong>{n.label || 'network'}</strong>
                  </button>
                  <div className="ct-rank-list__stats">{n.count} routes</div>
                </li>
              ))}
            </ol>
          )}
        </section>
        <section className="ct-card">
          <h3>Transit carriers these routes cross{onOpenAsn && <small className="ct-muted"> · click for full detail</small>}</h3>
          {(snap?.top_transit_asns.length ?? 0) === 0 ? (
            <p className="ct-muted ct-text-sm">No path data yet.</p>
          ) : (
            <ol className="ct-rank-list">
              {snap!.top_transit_asns.map((n) => (
                <li key={n.key}>
                  <button type="button" className="ct-rank-list__main ct-rank-btn" onClick={() => onOpenAsn?.(Number(n.key.slice(2)))} disabled={!onOpenAsn}>
                    <code>{n.key}</code> <span className="ct-muted ct-text-xs">open carrier →</span>
                  </button>
                  <div className="ct-rank-list__stats">on {n.count} paths</div>
                </li>
              ))}
            </ol>
          )}
        </section>
      </div>

      <section className="ct-card">
        <h3>
          <Route size={15} /> Live route traces from {name} ({traces.length})
        </h3>
        <DataTable<PathTrace>
          caption={`${name} BGP route traces`}
          rows={traces}
          rowKey={(t) => String(t.seq)}
          onRowClick={(t) => setSelected(t)}
          selectedKey={selected ? String(selected.seq) : null}
          emptyTitle={`Waiting for ${name} routes`}
          emptyDescription="Live BGP updates from this country appear here as they are observed."
          columns={[
            { key: 't', header: 'Time', sortable: true, getValue: (t) => t.timestamp, render: (t) => <span className="ct-mono ct-text-xs">{t.timestamp.slice(11, 19)}</span> },
            { key: 'k', header: 'Type', sortable: true, getValue: (t) => t.kind, render: (t) => <span className={`ct-bgp-kind ct-bgp-kind--${t.kind}`}>{t.kind.toUpperCase()}</span> },
            { key: 'p', header: 'Prefix', render: (t) => <code className="ct-text-xs">{t.prefix}</code> },
            { key: 'o', header: 'Origin ISP', sortable: true, getValue: (t) => t.origin_org || '', render: (t) => <span className="ct-text-xs">AS{t.origin_asn} <span className="ct-muted">{t.origin_org || ''}</span></span> },
            { key: 'path', header: 'AS path (origin → collector)', render: (t) => <span className="ct-mono ct-text-xs">{t.hops.map((h) => `AS${h.asn}`).join(' → ')}</span> },
            { key: 'len', header: 'Hops', sortable: true, type: 'number', getValue: (t) => t.as_path_len, render: (t) => <span className="ct-mono ct-text-xs">{t.as_path_len}</span> },
            { key: 's', header: 'Seen at', render: (t) => <span className="ct-text-xs">{t.seen_by_country && <CountryFlag iso={t.seen_by_country} showCode={false} />} {t.collector.replace('.ripe.net', '')}</span> },
          ]}
        />
      </section>
    </div>
  );
};
