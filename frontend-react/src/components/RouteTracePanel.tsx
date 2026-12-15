import React, { useCallback, useEffect, useState } from 'react';
import { ArrowRight, Globe2, MapPin, RefreshCw, Route, ShieldCheck } from 'lucide-react';
import { api } from '../api';
import type { RouteTrace } from '../types';
import { formatTimestamp } from '../utils/isoCountries';
import { DataTable, ErrorBanner, LoadingState } from './UiPrimitives';

const asLabel = (t: RouteTrace, asn: number) => t.asn_names[String(asn)];

/** Hop chain left→right: the collector's network first, the attacker's origin network last. */
const PathChain: React.FC<{ t: RouteTrace; path: number[] }> = ({ t, path }) => {
  const origins = new Set(t.origin_asns);
  return (
    <div className="ct-hopchain">
      {path.map((asn, i) => {
        const role = origins.has(asn) && i === path.length - 1 ? 'origin' : i === 0 ? 'peer' : 'transit';
        const name = asLabel(t, asn);
        return (
          <React.Fragment key={`${asn}-${i}`}>
            <span className={`ct-hop ct-hop--${role}`} title={name || `AS${asn}`}>
              AS{asn}
              <small>{role === 'origin' ? 'attacker network' : role === 'peer' ? 'observer' : name ? name.split(' ')[0].slice(0, 14) : 'transit'}</small>
            </span>
            {i < path.length - 1 && <ArrowRight size={12} className="ct-hop-arrow" aria-hidden="true" />}
          </React.Fragment>
        );
      })}
    </div>
  );
};

export const RouteTracePanel: React.FC<{ ip: string }> = ({ ip }) => {
  const [trace, setTrace] = useState<RouteTrace | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setTrace(await api.getRouteTrace(ip));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [ip]);

  useEffect(() => {
    setTrace(null);
    void load();
  }, [load]);

  if (loading && !trace) return <LoadingState label={`Fetching live BGP routes for ${ip} from RIPE's 20+ global collectors…`} />;
  if (error && !trace) return <ErrorBanner message={error} onRetry={() => void load()} />;
  if (!trace) return null;

  const visibility =
    trace.ris_peers_seeing != null && trace.total_ris_peers ? Math.round((trace.ris_peers_seeing / trace.total_ris_peers) * 100) : null;
  const flatPaths = trace.collectors.flatMap((c) => c.paths.map((p) => ({ ...p, rrc: c.rrc, location: c.location })));

  return (
    <div className="ct-stack">
      <div className="ct-notice">
        <Route size={15} aria-hidden="true" />
        <span className="ct-text-xs">
          How the Internet reaches <code>{ip}</code>: the announced block it sits in, the network that owns it, and the chain of
          networks (AS path) traffic crosses to get there, as seen right now by RIPE's route collectors worldwide. Read each path
          left → right: <b>observer</b> → transit carriers → <b>attacker network</b>. Live public routing data, not a packet trace.
        </span>
      </div>

      <div className="ct-kpi-strip ct-kpi-strip--4">
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Announced prefix</span>
          <strong className="ct-kpi-card__val ct-text-md ct-mono">{trace.prefix || '—'}</strong>
          <small className="ct-muted">{trace.more_specifics > 0 ? `${trace.more_specifics} more-specific routes` : 'block containing the IP'}</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Origin network</span>
          <strong className="ct-kpi-card__val ct-text-md">{trace.origin_asns.map((a) => `AS${a}`).join(', ') || '—'}</strong>
          <small className="ct-muted">{trace.origin_asns.map((a) => asLabel(trace, a)).filter(Boolean).join(', ') || 'holder unknown'}</small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Global visibility</span>
          <strong className="ct-kpi-card__val">{visibility != null ? `${visibility}%` : '—'}</strong>
          <small className="ct-muted">
            {trace.ris_peers_seeing ?? '?'} / {trace.total_ris_peers ?? '?'} RIS peers see it
          </small>
        </div>
        <div className="ct-kpi-card">
          <span className="ct-kpi-card__label">Paths observed</span>
          <strong className="ct-kpi-card__val">{trace.total_paths}</strong>
          <small className="ct-muted">
            {trace.collectors.length} collectors · avg {trace.avg_path_len.toFixed(1)} hops
          </small>
        </div>
      </div>

      <div className="ct-row-between ct-wrap ct-text-xs ct-muted">
        <span>
          <ShieldCheck size={12} /> Routed since {trace.routing_first_seen ? formatTimestamp(trace.routing_first_seen) : 'unknown'}
          {trace.route_objects.length > 0 && <> · IRR route objects: {trace.route_objects.join(', ')}</>}
        </span>
        <span>
          Fetched {formatTimestamp(trace.fetched_at)} {trace.cached && '(cached)'}{' '}
          <button type="button" className="ct-btn ct-btn--sm" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={12} className={loading ? 'ct-spin' : ''} /> Refresh
          </button>
        </span>
      </div>
      {trace.errors.length > 0 && <p className="ct-text-xs ct-c-warn">Partial data: {trace.errors.join('; ')}</p>}

      <div className="ct-grid ct-grid--2">
        <section className="ct-card">
          <h3>Upstream providers (who carries traffic into the attacker's network)</h3>
          {trace.upstreams.length === 0 ? (
            <p className="ct-muted ct-text-sm">No upstream seen (origin peers directly with collectors).</p>
          ) : (
            <ol className="ct-rank-list">
              {trace.upstreams.map((u) => (
                <li key={u.key}>
                  <div className="ct-rank-list__main">
                    <code>{u.key}</code> <strong>{u.label || ''}</strong>
                  </div>
                  <div className="ct-rank-list__stats">{u.count} paths</div>
                </li>
              ))}
            </ol>
          )}
        </section>
        <section className="ct-card">
          <h3>Transit networks on the way</h3>
          <ol className="ct-rank-list">
            {trace.transit.slice(0, 10).map((u) => (
              <li key={u.key}>
                <div className="ct-rank-list__main">
                  <code>{u.key}</code> <span className="ct-text-xs">{u.label || ''}</span>
                </div>
                <div className="ct-rank-list__stats">{u.count} paths</div>
              </li>
            ))}
          </ol>
        </section>
      </div>

      <section className="ct-card">
        <h3>
          <Globe2 size={15} /> Distinct routes to {trace.prefix || ip} ({trace.unique_paths.length})
        </h3>
        <ul className="ct-path-list">
          {trace.unique_paths.map((u, i) => (
            <li key={i}>
              <div className="ct-row-between ct-wrap">
                <span className="ct-text-xs ct-muted">
                  <MapPin size={11} /> {u.locations.slice(0, 4).join(' · ') || 'collector'}
                  {u.locations.length > 4 && ` +${u.locations.length - 4}`}
                </span>
                <span className="ct-text-xs">
                  seen by {u.seen_count} peer{u.seen_count === 1 ? '' : 's'} · {u.as_path.length} hops
                </span>
              </div>
              <PathChain t={trace} path={u.as_path} />
            </li>
          ))}
        </ul>
      </section>

      <section className="ct-card">
        <h3>Raw collector log ({flatPaths.length} peer paths)</h3>
        <DataTable
          caption={`Per-peer BGP paths to ${ip}`}
          rows={flatPaths}
          rowKey={(p) => `${p.rrc}-${p.peer_ip}`}
          columns={[
            { key: 'rrc', header: 'Collector', sortable: true, getValue: (p) => p.rrc, render: (p) => <span className="ct-text-xs"><code>{p.rrc}</code> {p.location}</span> },
            { key: 'peer', header: 'Peer router', render: (p) => <code className="ct-text-xs">{p.peer_ip}</code> },
            { key: 'path', header: 'AS path', render: (p) => <span className="ct-mono ct-text-xs">{p.as_path.join(' ')}</span> },
            { key: 'len', header: 'Hops', type: 'number', sortable: true, getValue: (p) => p.as_path.length, render: (p) => <span className="ct-mono">{p.as_path.length}</span> },
            { key: 'upd', header: 'Route last changed', sortable: true, getValue: (p) => p.last_updated || '', render: (p) => <span className="ct-text-xs">{p.last_updated ? formatTimestamp(p.last_updated + 'Z') : '—'}</span> },
          ]}
        />
        <p className="ct-text-xs ct-muted">Source: {trace.source}</p>
      </section>
    </div>
  );
};
