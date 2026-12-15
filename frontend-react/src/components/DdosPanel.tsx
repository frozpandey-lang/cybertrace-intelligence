import React, { useMemo, useState } from 'react';
import { Info, KeyRound, Zap } from 'lucide-react';
import type { DdosIp, DdosSnapshot, RadarLocation } from '../types';
import { ISO_ALPHA2_NAMES, formatTimestamp } from '../utils/isoCountries';
import { CountryFlag } from './CountryFlag';
import { DataTable } from './UiPrimitives';

const name = (iso: string, n?: string | null) => n || ISO_ALPHA2_NAMES[iso] || iso;

const ShareList: React.FC<{ title: string; rows: RadarLocation[]; onOpenCountry: (iso: string) => void; color: string }> = ({ title, rows, onOpenCountry, color }) => {
  const max = Math.max(0.0001, ...rows.map((r) => r.pct));
  return (
    <section className="ct-card">
      <h4>{title}</h4>
      {rows.length === 0 ? (
        <p className="ct-muted ct-text-sm">No data.</p>
      ) : (
        <ol className="ct-country-rank">
          {rows.slice(0, 12).map((r, i) => (
            <li key={r.iso}>
              <button type="button" className="ct-country-rank__row ct-ddos-row" onClick={() => onOpenCountry(r.iso)} title={`Open ${name(r.iso, r.name)}`}>
                <span className="ct-country-rank__n">{r.rank ?? i + 1}</span>
                <CountryFlag iso={r.iso} countryName={name(r.iso, r.name)} showName />
                <span className="ct-country-rank__v">{r.pct.toFixed(2)}%</span>
                <span className="ct-country-rank__bar" style={{ inlineSize: `${Math.max(3, (r.pct / max) * 100)}%`, background: color }} />
              </button>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
};

const RADAR_STATE: Record<string, string> = {
  ok: 'LIVE',
  partial: 'PARTIAL',
  error: 'ERROR',
  auth_failed: 'TOKEN REJECTED',
  rate_limited: 'RATE LIMITED',
  awaiting_credentials: 'NEEDS TOKEN',
};

export const DdosPanel: React.FC<{
  snap: DdosSnapshot | null;
  onOpenCountry: (iso: string) => void;
  onOpenIp: (ip: string) => void;
}> = ({ snap, onOpenCountry, onOpenIp }) => {
  const [layer, setLayer] = useState<'l3' | 'l7'>('l3');
  const r = snap?.radar;
  const hasRadar = Boolean(r && (r.l3_origin.length || r.l7_origin.length));
  const vectors = useMemo(() => (r?.l3_vector || []).slice(0, 8), [r]);

  return (
    <section className="ct-card ct-stack">
      <div className="ct-row-between ct-wrap">
        <h3>
          <Zap size={15} /> DDoS attacks — real data
        </h3>
        {r && (
          <span className={`ct-source-chip ct-source-chip--${r.state === 'ok' ? 'ok' : r.state === 'partial' ? 'connecting' : 'error'}`} title={r.detail || undefined}>
            <span className="ct-source-chip__dot" aria-hidden="true" />
            <span className="ct-text-xs">
              Cloudflare Radar · {RADAR_STATE[r.state] || r.state.toUpperCase()}
              {r.fetched_at ? ` · ${new Date(r.fetched_at).toLocaleTimeString()}` : ''}
            </span>
          </span>
        )}
      </div>

      {!snap && <p className="ct-muted ct-text-sm">Loading DDoS data…</p>}

      {r && !hasRadar && (
        <div className="ct-notice">
          <KeyRound size={15} aria-hidden="true" />
          <span className="ct-text-xs">
            {r.state === 'awaiting_credentials' ? (
              <>
                Worldwide DDoS statistics come from Cloudflare Radar, which needs a <b>free</b> API token: dash.cloudflare.com → My Profile → API Tokens →
                Create Token. Then save it in <b>System Settings → Secrets</b> as <code>cloudflare_radar_token</code>, or start the server with{' '}
                <code>CLOUDFLARE_RADAR_TOKEN=…</code>. Until then only the sensor-captured DDoS IPs below are shown.
              </>
            ) : (
              r.detail || 'Cloudflare Radar returned no data.'
            )}
          </span>
        </div>
      )}

      {hasRadar && r && (
        <>
          <div className="ct-segmented" role="tablist" aria-label="DDoS layer">
            <button type="button" role="tab" aria-selected={layer === 'l3'} className={layer === 'l3' ? 'is-active' : ''} onClick={() => setLayer('l3')}>
              Network floods (L3/L4: SYN, UDP, ACK…)
            </button>
            <button type="button" role="tab" aria-selected={layer === 'l7'} className={layer === 'l7' ? 'is-active' : ''} onClick={() => setLayer('l7')}>
              HTTP floods (L7)
            </button>
          </div>
          <div className="ct-grid ct-grid--2">
            <ShareList title={`Where DDoS attacks come from (share of all, last ${r.date_range})`} rows={layer === 'l3' ? r.l3_origin : r.l7_origin} onOpenCountry={onOpenCountry} color="rgba(239,68,68,.35)" />
            <ShareList title={`Which countries are hit (share of all, last ${r.date_range})`} rows={layer === 'l3' ? r.l3_target : r.l7_target} onOpenCountry={onOpenCountry} color="rgba(56,189,248,.3)" />
          </div>
          {layer === 'l3' && (vectors.length > 0 || r.l3_protocol.length > 0) && (
            <div className="ct-grid ct-grid--2">
              <section className="ct-card">
                <h4>Attack method (vector)</h4>
                <div className="ct-tag-row">
                  {vectors.map((v) => (
                    <span key={v.name} className="ct-atype-tag" style={{ borderColor: '#ef4444', color: '#fca5a5' }}>
                      {v.name} {v.pct.toFixed(1)}%
                    </span>
                  ))}
                </div>
              </section>
              <section className="ct-card">
                <h4>Protocol</h4>
                <div className="ct-tag-row">
                  {r.l3_protocol.map((v) => (
                    <span key={v.name} className="ct-tag">
                      {v.name} {v.pct.toFixed(1)}%
                    </span>
                  ))}
                </div>
              </section>
            </div>
          )}
        </>
      )}

      {snap && (
        <>
          <h4>
            IPs caught sending DDoS traffic ({snap.ips.length}){' '}
            <span className="ct-muted ct-text-xs">
              DShield sensors · {snap.ddos_packets} DDoS packets of {snap.attackers_checked} attackers checked · {snap.packet_queue} queued, one every {snap.seconds_per_attacker} s
            </span>
          </h4>
          <DataTable<DdosIp>
            caption="IPs seen sending DDoS traffic"
            rows={snap.ips}
            rowKey={(i) => i.ip}
            onRowClick={(i) => onOpenIp(i.ip)}
            emptyTitle="No DDoS packet caught yet"
            emptyDescription="Sensor packets of live attackers are checked one every 15 s while this page is open; flood backscatter and reflector probes appear here as soon as one is found."
            columns={[
              { key: 'ip', header: 'IP', sortable: true, getValue: (i) => i.ip, render: (i) => <code>{i.ip}</code> },
              { key: 'c', header: 'Country', sortable: true, getValue: (i) => i.country_iso || '', render: (i) => <CountryFlag iso={i.country_iso} showName /> },
              { key: 'o', header: 'Network', render: (i) => <span className="ct-text-xs">{i.organization || '—'} <span className="ct-muted">{i.asn_str || ''}</span></span> },
              { key: 'p', header: 'Packets', sortable: true, type: 'number', getValue: (i) => i.packets, render: (i) => <span className="ct-mono ct-text-xs">{i.packets}</span> },
              { key: 'k', header: 'What sensors saw', render: (i) => <span className="ct-text-xs">{i.scan_types.join(', ')}<br /><span className="ct-muted">{i.intents.join(', ')}</span></span> },
              { key: 'pt', header: 'Ports', render: (i) => <span className="ct-mono ct-text-xs">{i.protocols.join('/')} {i.target_ports.join(', ')}</span> },
              { key: 't', header: 'Last captured', sortable: true, getValue: (i) => i.last_captured, render: (i) => <span className="ct-text-xs">{formatTimestamp(i.last_captured)}</span> },
            ]}
          />
          <div className="ct-notice">
            <Info size={15} aria-hidden="true" />
            <span className="ct-text-xs">{snap.note}</span>
          </div>
        </>
      )}
    </section>
  );
};
