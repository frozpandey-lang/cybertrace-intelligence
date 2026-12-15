import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Home, Info, Laptop, Radar, Router, Search, Smartphone, Wifi } from 'lucide-react';
import { api } from '../api';
import type { LanDevice, LanSnapshot } from '../types';
import { formatTimestamp } from '../utils/isoCountries';
import { DataTable, ModalDialog } from './UiPrimitives';

const ipNum = (ip: string) => ip.split('.').reduce((a, o) => a * 256 + Number(o), 0);
const ago = (iso: string, now: string) => {
  const s = Math.max(0, Math.round((new Date(now).getTime() - new Date(iso).getTime()) / 1000));
  return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.floor(s / 60)}m ago` : `${Math.floor(s / 3600)}h ago`;
};

const DeviceIcon: React.FC<{ d: LanDevice }> = ({ d }) => {
  if (d.is_gateway) return <Router size={18} aria-label="Router" />;
  if (d.is_this_pc) return <Laptop size={18} aria-label="This PC" />;
  if (d.mac_randomized || d.open_ports.includes(62078)) return <Smartphone size={18} aria-label="Phone or laptop" />;
  return <Wifi size={18} aria-label="Device" />;
};

const label = (d: LanDevice) => d.hostname || (d.is_gateway ? 'Router' : d.is_this_pc ? 'This PC' : d.vendor || (d.mac_randomized ? 'Private-MAC device' : 'Unknown device'));

export const LanDevicesView: React.FC<{ onInvestigateIp: (ip: string) => void }> = ({ onInvestigateIp }) => {
  const [snap, setSnap] = useState<LanSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [subnet, setSubnet] = useState('');
  const [scanMsg, setScanMsg] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [onlyOnline, setOnlyOnline] = useState(false);
  const [sel, setSel] = useState<LanDevice | null>(null);
  const busy = useRef(false);

  useEffect(() => {
    const tick = async () => {
      if (busy.current) return;
      busy.current = true;
      try {
        const s = await api.getLanDevices();
        setSnap(s);
        setSel((cur) => (cur ? s.devices.find((d) => d.ip === cur.ip) || cur : cur));
        setError(null);
      } catch (e) {
        setError((e as Error).message);
      } finally {
        busy.current = false;
      }
    };
    void tick();
    const id = window.setInterval(() => void tick(), 1000);
    return () => window.clearInterval(id);
  }, []);

  useEffect(() => {
    if (!subnet && snap?.subnets.length) setSubnet((snap.subnets.find((s) => s.gateway && s.scannable) || snap.subnets.find((s) => s.scannable) || snap.subnets[0]).cidr);
  }, [snap, subnet]);

  const scan = async () => {
    setScanMsg(null);
    try {
      const r = await api.startLanScan(subnet);
      setScanMsg(`Scanning ${r.subnet.cidr} (${r.subnet.addresses} addresses)…`);
    } catch (e) {
      setScanMsg((e as Error).message);
    }
  };

  const devices = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (snap?.devices || [])
      .filter((d) => (!onlyOnline || d.in_arp_table || d.is_this_pc) && (!q || [d.ip, d.mac, d.vendor, d.hostname, ...d.device_hints].some((x) => (x || '').toLowerCase().includes(q))))
      .sort((a, b) => ipNum(a.ip) - ipNum(b.ip));
  }, [snap, search, onlyOnline]);

  const sc = snap?.scan;
  const net = snap?.subnets.find((s) => s.cidr === subnet);
  const others = (snap?.devices || []).filter((d) => !d.is_this_pc);
  const pct = sc && sc.hosts_total ? Math.round((sc.hosts_probed / sc.hosts_total) * 100) : 0;

  return (
    <div className="ct-stack">
      <div className="ct-row-between ct-wrap">
        <div>
          <h2 className="ct-h2-inline">
            <Home size={20} /> My local network — connected devices
            <span className={`ct-live-pill ${error ? 'is-idle' : ''}`}>
              <span className="ct-live-dot" aria-hidden="true" />
              {error ? 'RETRYING' : 'LIVE · 1 s'}
            </span>
          </h2>
          <p className="ct-muted ct-text-sm">
            Every device on the same network as {snap?.hostname || 'this PC'}
            {net ? ` (${net.cidr} on ${net.interface}, router ${net.gateway || 'unknown'})` : ''}, from the kernel neighbour table and on-demand network scans
          </p>
        </div>
        <div className="ct-row ct-wrap">
          <select className="ct-select" value={subnet} onChange={(e) => setSubnet(e.target.value)} aria-label="Subnet">
            {(snap?.subnets || []).map((s) => (
              <option key={s.cidr} value={s.cidr} disabled={!s.scannable}>
                {s.cidr} · {s.interface}
                {s.gateway ? ` · router ${s.gateway}` : ''}
              </option>
            ))}
          </select>
          <button type="button" className="ct-btn ct-btn--primary ct-btn--sm" onClick={() => void scan()} disabled={!subnet || sc?.running || !snap?.enabled}>
            <Radar size={14} className={sc?.running ? 'ct-spin' : ''} /> {sc?.running ? `Scanning… ${pct}%` : 'Scan network'}
          </button>
        </div>
      </div>

      {error && <div className="ct-error-banner">{error}</div>}
      {scanMsg && !sc?.running && <p className="ct-text-xs ct-muted">{scanMsg}</p>}
      {sc?.running && (
        <div className="ct-progress" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label="Scan progress">
          <span style={{ inlineSize: `${pct}%` }} />
        </div>
      )}

      <div className="ct-kpi-strip ct-kpi-strip--5">
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Devices found</span><strong className="ct-kpi-card__val ct-c-rx">{others.length}</strong><small className="ct-muted">besides this PC</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Online now</span><strong className="ct-kpi-card__val">{others.filter((d) => d.in_arp_table).length}</strong><small className="ct-muted">in the ARP table</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Private-MAC devices</span><strong className="ct-kpi-card__val">{others.filter((d) => d.mac_randomized).length}</strong><small className="ct-muted">usually phones / laptops</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Devices with open services</span><strong className="ct-kpi-card__val">{others.filter((d) => d.open_ports.length).length}</strong><small className="ct-muted">from the last scan</small></div>
        <div className="ct-kpi-card"><span className="ct-kpi-card__label">Last scan</span><strong className="ct-kpi-card__val ct-text-sm">{sc?.finished_at ? new Date(sc.finished_at).toLocaleTimeString() : sc?.running ? 'running' : 'never'}</strong><small className="ct-muted">{sc?.finished_at ? `${sc.devices_found} devices · ${sc.subnet}` : 'press “Scan network”'}</small></div>
      </div>

      <section className="ct-card">
        <h3>Network map</h3>
        <div className="ct-lan-map">
          {(snap?.devices || [])
            .filter((d) => d.is_gateway)
            .map((g) => (
              <button key={g.ip} type="button" className="ct-lan-node ct-lan-node--gw" onClick={() => setSel(g)}>
                <DeviceIcon d={g} />
                <strong>{label(g)}</strong>
                <code>{g.ip}</code>
              </button>
            ))}
          <div className="ct-lan-ring">
            {(snap?.devices || [])
              .filter((d) => !d.is_gateway)
              .sort((a, b) => ipNum(a.ip) - ipNum(b.ip))
              .map((d) => (
                <button key={d.ip} type="button" className={`ct-lan-node ${d.is_this_pc ? 'ct-lan-node--me' : ''} ${d.in_arp_table || d.is_this_pc ? '' : 'is-offline'}`} onClick={() => setSel(d)} title={d.device_hints.join('\n')}>
                  <DeviceIcon d={d} />
                  <strong>{label(d)}</strong>
                  <code>{d.ip}</code>
                </button>
              ))}
          </div>
        </div>
      </section>

      <section className="ct-card ct-stack">
        <div className="ct-filter-bar ct-wrap">
          <Search size={14} aria-hidden="true" />
          <input className="ct-input" type="search" placeholder="Search IP, MAC, vendor, name…" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search devices" />
          <label className="ct-check">
            <input type="checkbox" checked={onlyOnline} onChange={(e) => setOnlyOnline(e.target.checked)} /> Online now only
          </label>
        </div>
        <DataTable<LanDevice>
          caption="Devices on the local network"
          rows={devices}
          rowKey={(d) => d.ip}
          onRowClick={setSel}
          selectedKey={sel?.ip}
          emptyTitle="No device seen yet"
          emptyDescription="Press “Scan network” to look for every device on your subnet."
          columns={[
            { key: 'ic', header: '', render: (d) => <DeviceIcon d={d} /> },
            { key: 'ip', header: 'IP address', sortable: true, type: 'number', getValue: (d) => ipNum(d.ip), render: (d) => <code>{d.ip}</code> },
            { key: 'n', header: 'Name / type', sortable: true, getValue: (d) => label(d), render: (d) => <span className="ct-text-xs"><strong>{label(d)}</strong>{d.is_gateway && <span className="ct-badge ct-badge--info">ROUTER</span>}{d.is_this_pc && <span className="ct-badge ct-badge--ok">THIS PC</span>}</span> },
            { key: 'mac', header: 'MAC address', sortable: true, getValue: (d) => d.mac || '', render: (d) => <span className="ct-text-xs"><code>{d.mac || '—'}</code>{d.mac_randomized && <span className="ct-muted"> (private)</span>}</span> },
            { key: 'v', header: 'Vendor', sortable: true, getValue: (d) => d.vendor || '', render: (d) => <span className="ct-text-xs">{d.vendor || <span className="ct-muted">—</span>}</span> },
            { key: 'p', header: 'Open services', render: (d) => <span className="ct-mono ct-text-xs">{d.open_ports.join(', ') || '—'}</span> },
            { key: 'rtt', header: 'Ping', sortable: true, type: 'number', getValue: (d) => d.rtt_ms ?? 9999, render: (d) => <span className="ct-mono ct-text-xs">{d.rtt_ms != null ? `${d.rtt_ms} ms` : '—'}</span> },
            { key: 'st', header: 'Status', sortable: true, getValue: (d) => (d.in_arp_table || d.is_this_pc ? 1 : 0), render: (d) => (d.in_arp_table || d.is_this_pc ? <span className="ct-badge ct-badge--ok">ONLINE</span> : <span className="ct-badge ct-badge--neutral">not in ARP</span>) },
            { key: 'ls', header: 'Last seen', sortable: true, getValue: (d) => d.last_seen, render: (d) => <span className="ct-text-xs">{snap ? ago(d.last_seen, snap.now) : ''}</span> },
          ]}
        />
      </section>

      {snap && (
        <div className="ct-notice">
          <Info size={15} aria-hidden="true" />
          <span className="ct-text-xs">
            {snap.note} {snap.vendor_db ? `Vendor database: ${snap.vendor_db}.` : 'No MAC vendor database found on this system.'}
          </span>
        </div>
      )}

      <ModalDialog open={Boolean(sel)} onClose={() => setSel(null)} title={sel ? `${label(sel)} — ${sel.ip}` : 'Device'} wide>
        {sel && (
          <div className="ct-stack">
            <dl className="ct-dl">
              {(
                [
                  ['IP address', sel.ip],
                  ['Hostname (PTR)', sel.hostname || '—'],
                  ['MAC address', `${sel.mac || '—'}${sel.mac_randomized ? ' (locally administered / private — no vendor)' : ''}`],
                  ['Vendor (IEEE OUI)', sel.vendor || '—'],
                  ['Interface', sel.interface || '—'],
                  ['Role', sel.is_gateway ? 'Default gateway (router)' : sel.is_this_pc ? 'This PC' : 'Client device'],
                  ['Open services', sel.open_ports.map((p) => `${p}`).join(', ') || 'none found (or firewalled)'],
                  ['Ping', sel.rtt_ms != null ? `${sel.rtt_ms} ms` : 'no answer / not pinged'],
                  ['Seen by', sel.seen_by.join(', ') || '—'],
                  ['In ARP table now', sel.in_arp_table || sel.is_this_pc ? 'yes' : 'no'],
                  ['First seen', formatTimestamp(sel.first_seen)],
                  ['Last seen', formatTimestamp(sel.last_seen)],
                ] as Array<[string, string]>
              ).map(([k, v]) => (
                <React.Fragment key={k}>
                  <dt>{k}</dt>
                  <dd className="ct-break">{v}</dd>
                </React.Fragment>
              ))}
            </dl>
            {sel.device_hints.length > 0 && (
              <>
                <h4>What it probably is (hints)</h4>
                <ul className="ct-text-sm">
                  {sel.device_hints.map((h) => (
                    <li key={h}>{h}</li>
                  ))}
                </ul>
              </>
            )}
            <div className="ct-row ct-wrap">
              <button type="button" className="ct-btn ct-btn--sm" onClick={() => onInvestigateIp(sel.ip)}>
                Traffic between this PC and {sel.ip}
              </button>
              {sel.open_ports.some((p) => p === 80 || p === 8080 || p === 443) && (
                <a className="ct-btn ct-btn--sm" href={`${sel.open_ports.includes(443) ? 'https' : 'http'}://${sel.ip}${sel.open_ports.includes(8080) && !sel.open_ports.includes(80) && !sel.open_ports.includes(443) ? ':8080' : ''}/`} target="_blank" rel="noreferrer noopener">
                  Open its web interface
                </a>
              )}
            </div>
          </div>
        )}
      </ModalDialog>
    </div>
  );
};
