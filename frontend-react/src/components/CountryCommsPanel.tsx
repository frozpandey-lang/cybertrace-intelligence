import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { ArrowLeftRight, ArrowRight, Cpu, Laptop, Network, RefreshCw, Server, ShieldAlert } from 'lucide-react';
import { api } from '../api';
import type { ConnectionRecord, CountryActivity, ProgramRef, RemoteHostActivity, TimeRangePreset } from '../types';
import { formatTimestamp } from '../utils/isoCountries';
import { CountryFlag } from './CountryFlag';
import { CopyButtons } from './PacketPlainText';
import { DataTable, EmptyState, ErrorBanner, LoadingState, RiskMeter } from './UiPrimitives';

type View = 'hosts' | 'flows' | 'programs' | 'inbound' | 'events';

/** Address scope, so private (local network) and public (Internet) IPs are never confused. */
export const ipScope = (ip: string): { label: string; kind: 'private' | 'public' | 'special' } => {
  if (ip.includes(':')) {
    const l = ip.toLowerCase();
    if (l === '::1') return { label: 'loopback', kind: 'special' };
    if (l.startsWith('fe80')) return { label: 'link-local', kind: 'special' };
    if (l.startsWith('fc') || l.startsWith('fd')) return { label: 'private (ULA)', kind: 'private' };
    return { label: 'public', kind: 'public' };
  }
  const [a, b] = ip.split('.').map(Number);
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return { label: 'private (RFC 1918)', kind: 'private' };
  if (a === 100 && b >= 64 && b <= 127) return { label: 'CGNAT (ISP-shared)', kind: 'private' };
  if (a === 127) return { label: 'loopback', kind: 'special' };
  if (a === 169 && b === 254) return { label: 'link-local', kind: 'special' };
  return { label: 'public', kind: 'public' };
};

const ScopeBadge: React.FC<{ ip: string }> = ({ ip }) => {
  const s = ipScope(ip);
  return <span className={`ct-scope ct-scope--${s.kind}`}>{s.kind === 'public' ? 'PUBLIC' : s.kind === 'private' ? 'PRIVATE' : s.label.toUpperCase()}</span>;
};

const bytes = (n: number) => {
  if (!n) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(u.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  return `${(n / 1024 ** i).toFixed(i ? 1 : 0)} ${u[i]}`;
};
const prog = (p: ProgramRef | null | undefined) => (p ? `${p.name || '?'}${p.pid != null ? ` (pid ${p.pid})` : ''}${p.user ? ` · ${p.user}` : ''}` : 'unknown');

/** Local side of a flow: the destination when it came in, the source otherwise. */
const sides = (f: ConnectionRecord) =>
  f.direction === 'inbound'
    ? { localIp: f.dst_ip, localPort: f.dst_port, remoteIp: f.src_ip, remotePort: f.src_port }
    : { localIp: f.src_ip, localPort: f.src_port, remoteIp: f.dst_ip, remotePort: f.dst_port };

const pad = (k: string) => k.padEnd(20, ' ');

const flowText = (f: ConnectionRecord, country: string, org: string | null) => {
  const s = sides(f);
  return [
    `FLOW ${f.id}`,
    '='.repeat(64),
    `${pad('Observed (local)')}: ${formatTimestamp(f.observed_at)}  [${f.observed_at}]`,
    `${pad('Direction')}: ${f.direction === 'inbound' ? `INBOUND — ${country} host connected to this PC` : `OUTBOUND — this PC connected to ${country}`}`,
    `${pad('This PC')}: ${s.localIp}:${s.localPort}  (${ipScope(s.localIp).label})`,
    `${pad('Remote host')}: ${s.remoteIp}:${s.remotePort}  (${ipScope(s.remoteIp).label}, ${country})`,
    `${pad('Remote network')}: ${(f.direction === 'inbound' ? f.src_asn : f.dst_asn) || 'unknown ASN'}${org ? ` ${org}` : ''}`,
    `${pad('Protocol')}: ${f.protocol} over ${f.ip_version}`,
    `${pad('Connection state')}: ${f.connection_state || '—'}`,
    `${pad('TCP flags')}: ${f.tcp_flags || '—'}`,
    f.icmp_type != null ? `${pad('ICMP type/code')}: ${f.icmp_type}/${f.icmp_code ?? '—'}` : null,
    f.dns_qname ? `${pad('DNS query')}: ${f.dns_qname} ${f.dns_qtype || ''} → ${f.dns_rcode || '—'}` : null,
    `${pad('Packets')}: ${f.packet_count.toLocaleString()}`,
    `${pad('Bytes')}: ${f.byte_count.toLocaleString()} (${bytes(f.byte_count)})`,
    `${pad('Interface')}: ${f.interface_name} · capture: ${f.capture_mode}`,
    '',
    'PROGRAM ON THIS PC',
    '-'.repeat(64),
    `${pad('Name')}: ${f.process_name || 'not readable (needs same user or root)'}`,
    `${pad('PID / user')}: ${f.process_pid ?? '—'} / ${f.process_user || '—'}`,
    `${pad('Executable')}: ${f.process_exe || '—'}`,
    `${pad('Command line')}: ${f.process_cmdline || '—'}`,
    '',
    'ASSESSMENT',
    '-'.repeat(64),
    `${pad('Risk score')}: ${f.risk_score}/100${f.is_suspicious ? '  — FLAGGED SUSPICIOUS' : ''}`,
    'Country comes from GeoIP of the remote address (registration, not physical proof).',
    'Payload is not stored: only connection metadata is recorded.',
  ]
    .filter((l): l is string => l !== null)
    .join('\n');
};

const hostText = (h: RemoteHostActivity, country: string, flows: ConnectionRecord[]) =>
  [
    `REMOTE HOST ${h.ip}  (${ipScope(h.ip).label}, ${country})`,
    '='.repeat(64),
    `${pad('Reverse DNS (PTR)')}: ${h.reverse_dns || 'none published'}`,
    `${pad('Network')}: ${h.asn_str || 'unknown ASN'} ${h.organization || ''}`,
    `${pad('IP block')}: ${h.network_range || '—'}`,
    `${pad('Reputation')}: ${h.reputation_status || 'unknown'} · risk ${h.risk_score}/100 · ${h.threat_match_count} feed match(es)`,
    `${pad('First → last seen')}: ${formatTimestamp(h.first_seen)} → ${formatTimestamp(h.last_seen)}`,
    `${pad('Flows')}: ${h.flows} (${h.outbound_flows} outbound, ${h.inbound_flows} inbound)`,
    `${pad('Bytes')}: ${h.bytes.toLocaleString()} (${bytes(h.bytes)})`,
    `${pad('Protocols')}: ${h.protocols.join(', ') || '—'}`,
    `${pad('Remote ports')}: ${h.remote_ports.join(', ') || '—'}`,
    `${pad('Services')}: ${h.services.join(', ') || '—'}`,
    `${pad('Security events')}: ${h.security_events}`,
    '',
    'THIS PC ENDPOINTS THAT TALKED TO IT',
    '-'.repeat(64),
    ...(h.local_endpoints.length
      ? [
          ...h.local_endpoints.slice(0, 25).map((e) => `  ${e}  (${ipScope(e.replace(/:\d+$/, '').replace(/^\[|\]$/g, '')).label})`),
          ...(h.local_endpoints.length > 25 ? [`  … +${h.local_endpoints.length - 25} more local ports`] : []),
        ]
      : ['  —']),
    '',
    'PROGRAMS',
    '-'.repeat(64),
    ...(h.programs.length ? h.programs.map((p) => `  ${prog(p)}${p.exe ? `  ${p.exe}` : ''}`) : ['  not readable']),
    '',
    `FLOWS (${flows.length} in this window)`,
    '-'.repeat(64),
    ...flows.map((f) => {
      const s = sides(f);
      return `  ${f.observed_at.slice(0, 19)}  ${f.direction === 'inbound' ? 'IN ' : 'OUT'} ${f.protocol.padEnd(4)} ${s.localIp}:${s.localPort} ${f.direction === 'inbound' ? '<-' : '->'} ${s.remoteIp}:${s.remotePort}  ${f.connection_state || ''} ${f.packet_count}p ${bytes(f.byte_count)} ${f.process_name || ''}`;
    }),
  ].join('\n');

export const CountryCommsPanel: React.FC<{ iso: string; name: string; onOpenIp: (ip: string) => void }> = ({ iso, name, onOpenIp }) => {
  const [range, setRange] = useState<TimeRangePreset>('24h');
  const [data, setData] = useState<CountryActivity | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [view, setView] = useState<View>('hosts');
  const [host, setHost] = useState<RemoteHostActivity | null>(null);
  const [flow, setFlow] = useState<ConnectionRecord | null>(null);
  const [q, setQ] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await api.getCountryActivity(iso, { range }));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [iso, range]);

  useEffect(() => {
    setHost(null);
    setFlow(null);
    void load();
  }, [load]);

  const localIps = useMemo(() => {
    const m = new Map<string, number>();
    for (const f of data?.flows ?? []) {
      const ip = sides(f).localIp;
      m.set(ip, (m.get(ip) || 0) + 1);
    }
    return Array.from(m.entries()).sort((a, b) => b[1] - a[1]);
  }, [data]);

  const match = (s: string) => !q.trim() || s.toLowerCase().includes(q.trim().toLowerCase());
  const hosts = (data?.remote_hosts ?? []).filter((h) => match([h.ip, h.reverse_dns, h.organization, h.asn_str, ...h.programs.map((p) => p.name)].join(' ')));
  const flows = (data?.flows ?? []).filter((f) => match([f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.protocol, f.process_name, f.dns_qname, f.connection_state].join(' ')));
  const orgOf = useMemo(() => new Map((data?.remote_hosts ?? []).map((h) => [h.ip, h.organization])), [data]);
  const flowOrg = (f: ConnectionRecord) => orgOf.get(sides(f).remoteIp) ?? null;
  const hostFlows = host ? (data?.flows ?? []).filter((f) => sides(f).remoteIp === host.ip) : [];

  if (loading && !data) return <LoadingState label={`Reading this PC's traffic with ${name}…`} />;
  if (error) return <ErrorBanner message={error} onRetry={() => void load()} />;
  if (!data) return null;
  const s = data.summary;

  const views: Array<[View, string, number]> = [
    ['hosts', 'Conversations (public IPs)', data.remote_hosts.length],
    ['flows', 'Every flow', data.flows.length],
    ['programs', 'Programs on this PC', data.programs.length],
    ['inbound', 'Inbound to my services', data.inbound_targets.length],
    ['events', 'Security events', data.security_events.length],
  ];

  return (
    <div className="ct-stack">
      <div className="ct-filter-bar ct-wrap">
        <div className="ct-tabs" role="tablist" aria-label="Time range">
          {(['15m', '1h', '24h', '7d', '30d'] as TimeRangePreset[]).map((r) => (
            <button key={r} type="button" role="tab" aria-selected={range === r} className={`ct-tab ${range === r ? 'is-active' : ''}`} onClick={() => setRange(r)}>
              {r}
            </button>
          ))}
        </div>
        <input className="ct-input" type="search" placeholder="Filter IP, port, program, PTR…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter communication" />
        <button type="button" className="ct-btn ct-btn--sm" onClick={() => void load()} disabled={loading}>
          <RefreshCw size={13} className={loading ? 'ct-spin' : ''} /> Refresh
        </button>
      </div>

      {/* This PC ⇄ country at a glance */}
      <div className="ct-comm-diagram">
        <div className="ct-comm-node">
          <div className="ct-comm-node__title">
            <Laptop size={16} /> This PC <span className="ct-muted ct-text-xs">{data.local_hostname}</span>
          </div>
          <ul className="ct-comm-iplist">
            {localIps.length === 0 && <li className="ct-muted ct-text-xs">no flows</li>}
            {localIps.slice(0, 6).map(([ip, n]) => (
              <li key={ip}>
                <code>{ip}</code> <ScopeBadge ip={ip} /> <span className="ct-muted ct-text-xs">{n} flows</span>
              </li>
            ))}
          </ul>
        </div>
        <div className="ct-comm-link">
          <div className="ct-comm-link__row ct-c-rx">
            <ArrowRight size={14} /> {s.outbound_flows.toLocaleString()} out · {bytes(s.bytes_out)}
          </div>
          <ArrowLeftRight size={26} className="ct-comm-link__icon" />
          <div className="ct-comm-link__row ct-c-warn">
            <ArrowRight size={14} style={{ transform: 'scaleX(-1)' }} /> {s.inbound_flows.toLocaleString()} in · {bytes(s.bytes_in)}
          </div>
        </div>
        <div className="ct-comm-node">
          <div className="ct-comm-node__title">
            <CountryFlag iso={iso} countryName={name} showName />
          </div>
          <ul className="ct-comm-iplist">
            <li>
              <strong>{s.remote_ips}</strong> public IPs · <strong>{s.asns}</strong> networks
            </li>
            <li>
              <strong className={s.suspicious_ips ? 'ct-c-crit' : ''}>{s.suspicious_ips}</strong> suspicious · <strong>{s.security_events}</strong> events
            </li>
            <li className="ct-text-xs ct-muted">
              {s.first_seen ? `${formatTimestamp(s.first_seen)} → ${formatTimestamp(s.last_seen || s.first_seen)}` : 'no traffic in this window'}
            </li>
          </ul>
        </div>
      </div>

      {s.flows === 0 ? (
        <EmptyState
          title={`This PC has not communicated with ${name} in the last ${range}`}
          description="Try a longer range. The other tabs show worldwide activity from this country (public sources); private IPs of other networks are never visible from the Internet."
        />
      ) : (
        <>
          <div className="ct-tabs" role="tablist" aria-label="Communication views">
            {views.map(([id, label, n]) => (
              <button key={id} type="button" role="tab" aria-selected={view === id} className={`ct-tab ${view === id ? 'is-active' : ''}`} onClick={() => setView(id)}>
                {label} <span className="ct-tab__count">{n}</span>
              </button>
            ))}
          </div>

          {view === 'hosts' && (
            <DataTable<RemoteHostActivity>
              caption={`Public IPs in ${name} this PC talked to`}
              rows={hosts}
              rowKey={(h) => h.ip}
              onRowClick={(h) => {
                setHost(h);
                setFlow(null);
              }}
              selectedKey={host?.ip ?? null}
              columns={[
                {
                  key: 'ip',
                  header: 'Remote public IP',
                  sortable: true,
                  getValue: (h) => h.ip,
                  render: (h) => (
                    <div>
                      <code>{h.ip}</code> <ScopeBadge ip={h.ip} />
                      <div className="ct-muted ct-text-xs">{h.reverse_dns || 'no PTR'}</div>
                    </div>
                  ),
                },
                { key: 'n', header: 'Network', sortable: true, getValue: (h) => h.organization || '', render: (h) => <span className="ct-text-xs"><strong>{h.organization || '—'}</strong> <span className="ct-muted">{h.asn_str}</span></span> },
                { key: 'l', header: 'This PC side', render: (h) => <span className="ct-mono ct-text-xs">{h.local_endpoints.slice(0, 2).join(', ')}{h.local_endpoints.length > 2 ? ` +${h.local_endpoints.length - 2}` : ''}</span> },
                { key: 'p', header: 'Program', render: (h) => <span className="ct-text-xs">{Array.from(new Set(h.programs.map((p) => p.name).filter(Boolean))).join(', ') || '—'}</span> },
                { key: 's', header: 'Services', render: (h) => <span className="ct-text-xs">{h.services.join(', ') || h.remote_ports.slice(0, 4).join(', ')}</span> },
                { key: 'f', header: 'Flows out / in', sortable: true, type: 'number', getValue: (h) => h.flows, render: (h) => <span className="ct-mono ct-text-xs">{h.outbound_flows} / {h.inbound_flows}</span> },
                { key: 'b', header: 'Bytes', sortable: true, type: 'number', getValue: (h) => h.bytes, render: (h) => <span className="ct-mono ct-text-xs">{bytes(h.bytes)}</span> },
                { key: 'r', header: 'Risk', sortable: true, type: 'number', getValue: (h) => h.risk_score, render: (h) => <RiskMeter score={h.risk_score} /> },
                { key: 't', header: 'Last seen', sortable: true, getValue: (h) => h.last_seen, render: (h) => <span className="ct-text-xs">{formatTimestamp(h.last_seen)}</span> },
              ]}
            />
          )}

          {view === 'flows' && s.flows > data.flows.length && (
            <p className="ct-text-xs ct-muted">
              Showing the newest {data.flows.length.toLocaleString()} of {s.flows.toLocaleString()} flows. Pick a shorter range to see older ones in detail; Conversations covers all of them.
            </p>
          )}
          {view === 'flows' && (
            <DataTable<ConnectionRecord>
              caption={`Every flow between this PC and ${name}`}
              rows={flows}
              rowKey={(f) => f.id}
              onRowClick={(f) => {
                setFlow(f);
                setHost(null);
              }}
              selectedKey={flow?.id ?? null}
              columns={[
                { key: 't', header: 'Time', sortable: true, getValue: (f) => f.observed_at, render: (f) => <span className="ct-mono ct-text-xs">{formatTimestamp(f.observed_at)}</span> },
                { key: 'd', header: 'Dir', sortable: true, getValue: (f) => f.direction, render: (f) => <span className={`ct-dir ct-dir--${f.direction === 'inbound' ? 'in' : f.direction === 'outbound' ? 'out' : 'lan'}`}>{f.direction === 'inbound' ? 'IN' : f.direction === 'outbound' ? 'OUT' : 'LAN'}</span> },
                {
                  key: 'pair',
                  header: 'This PC (private/public) ⇄ remote',
                  render: (f) => {
                    const x = sides(f);
                    return (
                      <span className="ct-mono ct-text-xs">
                        {x.localIp}:{x.localPort} <ScopeBadge ip={x.localIp} /> {f.direction === 'inbound' ? '←' : '→'} {x.remoteIp}:{x.remotePort} <ScopeBadge ip={x.remoteIp} />
                      </span>
                    );
                  },
                },
                { key: 'p', header: 'Proto / state', render: (f) => <span className="ct-text-xs">{f.protocol} {f.connection_state ? `· ${f.connection_state}` : ''}</span> },
                { key: 'pr', header: 'Program', sortable: true, getValue: (f) => f.process_name || '', render: (f) => <span className="ct-text-xs">{f.process_name || '—'}</span> },
                { key: 'pk', header: 'Packets', sortable: true, type: 'number', getValue: (f) => f.packet_count, render: (f) => f.packet_count.toLocaleString() },
                { key: 'b', header: 'Bytes', sortable: true, type: 'number', getValue: (f) => f.byte_count, render: (f) => <span className="ct-mono ct-text-xs">{bytes(f.byte_count)}</span> },
                { key: 'r', header: 'Risk', sortable: true, type: 'number', getValue: (f) => f.risk_score, render: (f) => (f.is_suspicious ? <span className="ct-badge ct-badge--crit">{f.risk_score}</span> : <span className="ct-muted">{f.risk_score}</span>) },
              ]}
            />
          )}

          {view === 'programs' && (
            <DataTable
              caption={`Programs on this PC that talked to ${name}`}
              rows={data.programs}
              rowKey={(p) => `${p.program.name}-${p.program.pid}`}
              columns={[
                { key: 'n', header: 'Program', render: (p) => <span><Cpu size={12} /> <strong>{p.program.name || 'unknown'}</strong> <span className="ct-muted ct-text-xs">pid {p.program.pid ?? '—'} · {p.program.user || '—'}</span></span> },
                { key: 'e', header: 'Executable', render: (p) => <code className="ct-text-xs">{p.program.exe || '—'}</code> },
                { key: 'i', header: 'Remote IPs', type: 'number', render: (p) => p.remote_ips },
                { key: 'f', header: 'Flows', type: 'number', render: (p) => p.flows },
                { key: 'b', header: 'Bytes', render: (p) => <span className="ct-mono ct-text-xs">{bytes(p.bytes)}</span> },
              ]}
            />
          )}

          {view === 'inbound' && (
            <DataTable
              caption={`Services on this PC that ${name} connected to`}
              rows={data.inbound_targets}
              rowKey={(t) => `${t.local_ip}:${t.local_port}`}
              emptyTitle="No inbound connections"
              emptyDescription={`No host in ${name} opened a connection to this PC in this window.`}
              columns={[
                { key: 'l', header: 'This PC endpoint', render: (t) => <span className="ct-mono ct-text-xs">{t.local_ip}:{t.local_port} <ScopeBadge ip={t.local_ip} /></span> },
                { key: 's', header: 'Service', render: (t) => <strong>{t.service || `port ${t.local_port}`}</strong> },
                { key: 'p', header: 'Listening program', render: (t) => <span className="ct-text-xs">{prog(t.program)}</span> },
                { key: 'r', header: 'From', render: (t) => <span className="ct-mono ct-text-xs">{t.remote_ips.slice(0, 4).join(', ')}{t.remote_ips.length > 4 ? ` +${t.remote_ips.length - 4}` : ''}</span> },
                { key: 'f', header: 'Flows', type: 'number', render: (t) => t.flows },
                { key: 'w', header: 'First → last', render: (t) => <span className="ct-text-xs">{formatTimestamp(t.first_seen)} → {formatTimestamp(t.last_seen)}</span> },
              ]}
            />
          )}

          {view === 'events' && (
            <DataTable
              caption={`Security events involving ${name}`}
              rows={data.security_events}
              rowKey={(e) => e.id}
              emptyTitle="No security events"
              columns={[
                { key: 't', header: 'Time', render: (e) => <span className="ct-text-xs">{formatTimestamp(e.created_at)}</span> },
                { key: 's', header: 'Severity', render: (e) => <span className={`ct-badge ct-badge--${e.severity === 'critical' ? 'crit' : e.severity === 'high' ? 'high' : e.severity === 'medium' ? 'warn' : 'neutral'}`}>{e.severity}</span> },
                { key: 'ti', header: 'Event', render: (e) => <span className="ct-text-sm"><strong>{e.title}</strong><div className="ct-muted ct-text-xs">{e.detection_reason}</div></span> },
                { key: 'ip', header: 'IP', render: (e) => <code className="ct-text-xs">{e.primary_ip}</code> },
                { key: 'st', header: 'Status', render: (e) => <span className="ct-text-xs">{e.status}</span> },
              ]}
            />
          )}
        </>
      )}

      {host && (
        <section className="ct-card ct-attacker-detail">
          <div className="ct-dossier__head">
            <h3>
              <Server size={15} /> {host.ip} <ScopeBadge ip={host.ip} />
            </h3>
            <div className="ct-btn-row">
              <button type="button" className="ct-btn ct-btn--sm ct-btn--primary" onClick={() => onOpenIp(host.ip)}>
                <Network size={13} /> Worldwide packet journey
              </button>
              <CopyButtons text={hostText(host, name, hostFlows)} filename={`${iso}-${host.ip}.txt`} />
              <button type="button" className="ct-btn ct-btn--sm" onClick={() => setHost(null)}>
                Close
              </button>
            </div>
          </div>
          <pre className="ct-code-block ct-plain-log">{hostText(host, name, hostFlows)}</pre>
        </section>
      )}

      {flow && (
        <section className="ct-card ct-attacker-detail">
          <div className="ct-dossier__head">
            <h3>
              {flow.is_suspicious && <ShieldAlert size={15} className="ct-c-crit" />} Flow detail
            </h3>
            <div className="ct-btn-row">
              <button type="button" className="ct-btn ct-btn--sm ct-btn--primary" onClick={() => onOpenIp(sides(flow).remoteIp)}>
                <Network size={13} /> Remote IP journey
              </button>
              <CopyButtons text={flowText(flow, name, flowOrg(flow))} filename={`${iso}-flow-${flow.id}.txt`} />
              <button type="button" className="ct-btn ct-btn--sm" onClick={() => setFlow(null)}>
                Close
              </button>
            </div>
          </div>
          <pre className="ct-code-block ct-plain-log">{flowText(flow, name, flowOrg(flow))}</pre>
        </section>
      )}

      <p className="ct-text-xs ct-muted">{data.attribution_note}</p>
    </div>
  );
};
