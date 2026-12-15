import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Activity, FileArchive, FileSearch, Globe2, Network, Server, ShieldAlert, Upload } from 'lucide-react';
import { api } from '../../api';
import type { CountryAnalyticsRow, PacketSample, PcapAnalysis, PcapSummary, UserAccount } from '../../types';
import { formatBytes, formatTimestamp } from '../../utils/isoCountries';
import { CountryFlag } from '../../components/CountryFlag';
import { EChartBox } from '../../components/EChartBox';
import { WorldThreatMap } from '../../components/WorldThreatMap';
import { DataTable, EmptyState, ErrorBanner, LoadingState } from '../../components/UiPrimitives';
import { AXIS_LABEL, Kpi, Provenance, SectionHead, SPLIT_LINE, TOOLTIP_DARK, donutOption, formatDuration, formatNumber, hbarOption } from './shared';
import { PacketDetail, PacketTable } from './ThisPcTab';

type Section = 'summary' | 'endpoints' | 'flows' | 'dns' | 'packets';

export const PcapTab: React.FC<{ currentUser: UserAccount | null; onInvestigateIp: (ip: string) => void }> = ({ currentUser, onInvestigateIp }) => {
  const canImport = currentUser?.role === 'admin' || currentUser?.role === 'analyst';
  const [imports, setImports] = useState<PcapSummary[]>([]);
  const [analysis, setAnalysis] = useState<PcapAnalysis | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const fileRef = useRef<HTMLInputElement | null>(null);

  const refresh = useCallback(() => api.listPcapImports().then(setImports).catch(() => undefined), []);
  useEffect(() => {
    void refresh();
  }, [refresh]);

  const upload = async (file: File) => {
    if (file.size > 64 * 1024 * 1024) {
      setErr('File is larger than the 64 MiB import limit. Split it first, e.g. editcap -c 200000 big.pcap part.pcap');
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      setAnalysis(await api.importPcap(file));
      void refresh();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const open = async (id: string) => {
    setBusy(true);
    setErr(null);
    try {
      setAnalysis(await api.getPcapImport(id));
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="ct-stack">
      <div className="ct-grid ct-grid--2">
        <section
          className={`ct-card ct-dropzone ${dragOver ? 'is-over' : ''}`}
          onDragOver={(e) => {
            e.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragOver(false);
            const f = e.dataTransfer.files[0];
            if (f && canImport) void upload(f);
          }}
        >
          <SectionHead title="Import a capture file" icon={<Upload size={16} />}>
            <Provenance kind="imported" />
          </SectionHead>
          <p className="ct-text-sm ct-muted">
            Drop a <code>.pcap</code> / <code>.pcapng</code> / <code>.cap</code> file (Wireshark, tcpdump, dumpcap) up to 64 MiB. Supported link types:
            Ethernet, raw IP, Linux cooked (SLL/SLL2), BSD loopback. The file is hashed (SHA-256), parsed in memory, and its endpoints are
            enriched with GeoIP and feed matches. Nothing is mixed into live monitoring data.
          </p>
          <input
            ref={fileRef}
            type="file"
            accept=".pcap,.pcapng,.cap,application/vnd.tcpdump.pcap"
            className="ct-sr-only"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void upload(f);
              e.target.value = '';
            }}
          />
          <button type="button" className="ct-btn ct-btn--primary" disabled={!canImport || busy} onClick={() => fileRef.current?.click()}>
            <FileArchive size={15} /> {busy ? 'Parsing capture…' : 'Choose capture file'}
          </button>
          {!canImport && <p className="ct-text-xs ct-muted ct-mt-xs">Importing needs the Analyst or Admin role. Viewers can open earlier imports.</p>}
          {err && <ErrorBanner message={err} />}
        </section>

        <section className="ct-card">
          <SectionHead title="Recent imports (kept in memory, newest 8)" icon={<FileSearch size={16} />} />
          {imports.length === 0 ? (
            <p className="ct-muted ct-text-sm">No captures imported since the server started.</p>
          ) : (
            <ul className="ct-rank-list">
              {imports.map((i) => (
                <li key={i.id}>
                  <button type="button" className={`ct-rank-btn ${analysis?.id === i.id ? 'is-active' : ''}`} onClick={() => void open(i.id)}>
                    <div className="ct-rank-list__main">
                      <strong className="ct-truncate">{i.file_name}</strong>
                      <span className="ct-text-xs ct-muted">
                        {formatNumber(i.parsed_packets)}/{formatNumber(i.total_packets)} packets · {formatBytes(i.file_size)} · by {i.imported_by} · {formatTimestamp(i.imported_at)}
                      </span>
                    </div>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      {busy && !analysis && <LoadingState label="Parsing packets and enriching endpoints..." />}
      {analysis && <AnalysisView key={analysis.id} a={analysis} onInvestigateIp={onInvestigateIp} />}
    </div>
  );
};

const AnalysisView: React.FC<{ a: PcapAnalysis; onInvestigateIp: (ip: string) => void }> = ({ a, onInvestigateIp }) => {
  const [section, setSection] = useState<Section>('summary');
  const [sel, setSel] = useState<PacketSample | null>(null);
  const [epQ, setEpQ] = useState('');

  const flagged = a.endpoints.filter((e) => e.feed_matches.length > 0);
  const mapRows = useMemo<CountryAnalyticsRow[]>(
    () =>
      a.countries.map((c) => ({
        country_iso: c.iso,
        country_name: c.name,
        unique_ips: c.endpoints,
        total_connections: c.packets,
        inbound_connections: 0,
        outbound_connections: 0,
        inbound_bytes: 0,
        outbound_bytes: 0,
        total_bytes: c.bytes,
        suspicious_ips: a.endpoints.filter((e) => e.country_iso === c.iso && e.feed_matches.length).length,
        security_events: 0,
        avg_risk_score: 0,
        top_asns: [],
      })),
    [a],
  );

  const timeline = useMemo(
    () => ({
      tooltip: { ...TOOLTIP_DARK, trigger: 'axis' },
      legend: { top: 0, textStyle: { color: '#cbd5e1', fontSize: 11 } },
      grid: { left: 8, right: 8, top: 30, bottom: 8, containLabel: true },
      xAxis: { type: 'time', axisLabel: AXIS_LABEL },
      yAxis: [
        { type: 'value', axisLabel: { ...AXIS_LABEL, formatter: (v: number) => formatBytes(v) }, splitLine: SPLIT_LINE },
        { type: 'value', axisLabel: AXIS_LABEL, splitLine: { show: false } },
      ],
      series: [
        { name: 'Bytes', type: 'bar', itemStyle: { color: '#38bdf8' }, data: a.timeline.map((b) => [b.t, b.bytes]) },
        { name: 'Packets', type: 'line', yAxisIndex: 1, showSymbol: false, smooth: true, lineStyle: { color: '#f59e0b' }, itemStyle: { color: '#f59e0b' }, data: a.timeline.map((b) => [b.t, b.packets]) },
      ],
    }),
    [a],
  );

  const endpoints = a.endpoints.filter((e) => {
    const q = epQ.trim().toLowerCase();
    return !q || e.ip.includes(q) || (e.organization || '').toLowerCase().includes(q) || (e.asn_str || '').toLowerCase().includes(q) || (e.country_iso || '').toLowerCase() === q;
  });

  const sections: Array<[Section, string, React.ReactNode, number | null]> = [
    ['summary', 'Summary', <Activity size={14} key="s" />, null],
    ['endpoints', 'Endpoints (IPs)', <Server size={14} key="e" />, a.endpoints.length],
    ['flows', 'Conversations', <Network size={14} key="f" />, a.flows.length],
    ['dns', 'DNS', <Globe2 size={14} key="d" />, a.dns.length],
    ['packets', 'Packets', <FileSearch size={14} key="p" />, a.packets.length],
  ];

  return (
    <div className="ct-stack">
      <section className="ct-card">
        <SectionHead title={`Capture: ${a.file_name}`} icon={<FileArchive size={16} />}>
          <Provenance kind="imported" source={a.format} updated={a.imported_at} />
        </SectionHead>
        <dl className="ct-kv-list">
          <dt>SHA-256</dt>
          <dd><code className="ct-break">{a.file_sha256}</code></dd>
          <dt>Size / format / link</dt>
          <dd>{formatBytes(a.file_size)} · {a.format} · {a.link_types.join(', ')}</dd>
          <dt>Captured</dt>
          <dd>{a.first_packet_at ? `${formatTimestamp(a.first_packet_at)} → ${formatTimestamp(a.last_packet_at)} (${formatDuration(a.duration_seconds)})` : 'No timestamps in file'}</dd>
          <dt>Imported</dt>
          <dd>{formatTimestamp(a.imported_at)} by {a.imported_by}</dd>
        </dl>
        <div className="ct-kpi-strip ct-kpi-strip--6 ct-mt-sm">
          <Kpi label="Packets" value={formatNumber(a.total_packets)} sub={`${formatNumber(a.parsed_packets)} parsed · ${formatNumber(a.skipped_packets)} skipped (non-IP)`} />
          <Kpi label="Bytes on wire" value={formatBytes(a.total_bytes)} />
          <Kpi label="Endpoints" value={formatNumber(a.endpoints.length)} sub={a.truncated.endpoints ? 'top 2000 by bytes' : undefined} />
          <Kpi label="Conversations" value={formatNumber(a.flows.length)} sub={a.truncated.flows ? 'first 5000' : undefined} />
          <Kpi label="Countries" value={formatNumber(a.countries.length)} sub="estimated" />
          <Kpi label="Feed-listed IPs" value={formatNumber(flagged.length)} tone={flagged.length ? 'var(--ct-crit)' : undefined} sub="third-party" />
        </div>
        <ul className="ct-compact-list ct-mt-sm">
          {a.notes.map((n) => (
            <li key={n} className="ct-text-xs ct-muted">{n}</li>
          ))}
        </ul>
      </section>

      <div className="ct-tabs" role="tablist" aria-label="Capture sections">
        {sections.map(([id, label, icon, count]) => (
          <button key={id} type="button" role="tab" aria-selected={section === id} className={`ct-tab ${section === id ? 'is-active' : ''}`} onClick={() => setSection(id)}>
            {icon} {label}
            {count != null && <span className="ct-tab__count">{formatNumber(count)}</span>}
          </button>
        ))}
      </div>

      {section === 'summary' && (
        <div className="ct-stack">
          {a.timeline.length > 0 && (
            <section className="ct-card">
              <SectionHead title={`Traffic over capture time (${a.timeline_bucket_seconds}s buckets)`} icon={<Activity size={16} />}><Provenance kind="imported" /></SectionHead>
              <EChartBox option={timeline} height={260} />
            </section>
          )}
          <div className="ct-grid ct-grid--2">
            <section className="ct-card">
              <SectionHead title="Protocols (bytes)" icon={<Network size={16} />}><Provenance kind="imported" /></SectionHead>
              <EChartBox option={donutOption(Object.entries(a.protocols).map(([k, v]) => [k, v.bytes]), formatBytes)} height={250} />
            </section>
            <section className="ct-card">
              <SectionHead title="Top talkers (bytes)" icon={<Server size={16} />}><Provenance kind="imported" /></SectionHead>
              <EChartBox
                option={hbarOption(a.endpoints.slice(0, 10).map((e) => e.ip), a.endpoints.slice(0, 10).map((e) => e.bytes_sent + e.bytes_received), '#2dd4bf', formatBytes)}
                height={250}
              />
            </section>
          </div>
          {a.countries.length > 0 && (
            <section className="ct-card">
              <SectionHead title="Endpoint countries" icon={<Globe2 size={16} />}>
                <Provenance kind="imported" source="traffic" />
                <Provenance kind="estimated" source="DB-IP Lite" />
              </SectionHead>
              <WorldThreatMap countries={mapRows} mode="volume" height={360} />
              <p className="ct-disclaimer">Country = registration country of each public IP in the capture (estimate). Private addresses are not geolocated.</p>
            </section>
          )}
          {flagged.length > 0 && (
            <section className="ct-card">
              <SectionHead title="Endpoints listed by threat feeds" icon={<ShieldAlert size={16} />}><Provenance kind="third_party" /></SectionHead>
              <ul className="ct-compact-list">
                {flagged.map((e) => (
                  <li key={e.ip}>
                    <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(e.ip)}><CountryFlag iso={e.country_iso} /><code>{e.ip}</code></button>{' '}
                    {e.feed_matches.map((m) => `${m.source_name} (${m.category}, ${m.indicator})`).join('; ')}
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
      )}

      {section === 'endpoints' && (
        <section className="ct-card">
          <SectionHead title="Endpoints in the capture" icon={<Server size={16} />}>
            <Provenance kind="imported" source="counts" />
            <Provenance kind="estimated" source="geo / ASN" />
            <Provenance kind="third_party" source="feed matches" />
          </SectionHead>
          <div className="ct-filter-bar">
            <input type="search" className="ct-input" placeholder="Filter by IP, ISP, ASN, ISO…" value={epQ} onChange={(e) => setEpQ(e.target.value)} aria-label="Filter endpoints" />
            <span className="ct-text-xs ct-muted">Inspecting an IP opens its live-intel page (current dataset, not the capture date).</span>
          </div>
          <DataTable
            caption="Capture endpoints"
            rows={endpoints}
            rowKey={(r) => r.ip}
            columns={[
              { key: 'ip', header: 'IP', sortable: true, getValue: (r) => r.ip, render: (r) => <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(r.ip)}><CountryFlag iso={r.country_iso} scope={r.scope} /><code>{r.ip}</code></button> },
              { key: 'isp', header: 'ISP / ASN', sortable: true, getValue: (r) => r.organization || '', render: (r) => (<div><div className="ct-truncate">{r.organization || <span className="ct-muted">{r.scope === 'global' ? 'unknown' : r.scope}</span>}</div><div className="ct-text-xs ct-muted">{r.asn_str || '—'} {r.network_range ? `· ${r.network_range}` : ''}</div></div>) },
              { key: 'tx', header: 'Sent', sortable: true, type: 'number', getValue: (r) => r.bytes_sent, render: (r) => <span>{formatBytes(r.bytes_sent)} <small className="ct-muted">{formatNumber(r.packets_sent)} pk</small></span> },
              { key: 'rx', header: 'Received', sortable: true, type: 'number', getValue: (r) => r.bytes_received, render: (r) => <span>{formatBytes(r.bytes_received)} <small className="ct-muted">{formatNumber(r.packets_received)} pk</small></span> },
              { key: 'peers', header: 'Peers', sortable: true, type: 'number', getValue: (r) => r.peers, render: (r) => r.peers },
              { key: 'ports', header: 'Ports', render: (r) => <span className="ct-text-xs">{r.ports.slice(0, 8).join(', ')}{r.ports.length > 8 ? '…' : ''}</span> },
              { key: 'feed', header: 'Feeds', sortable: true, type: 'number', getValue: (r) => r.feed_matches.length, render: (r) => (r.feed_matches.length ? <span className="ct-badge ct-badge--crit" title={r.feed_matches.map((m) => `${m.source_name}: ${m.category} (last seen ${m.last_seen})`).join('\n')}>{r.feed_matches.length} match</span> : <span className="ct-muted">—</span>) },
              { key: 'seen', header: 'First → last', sortable: true, getValue: (r) => r.first_seen, render: (r) => <span className="ct-text-xs">{formatTimestamp(r.first_seen)} → {formatTimestamp(r.last_seen)}</span> },
            ]}
          />
        </section>
      )}

      {section === 'flows' && (
        <section className="ct-card">
          <SectionHead title="Conversations (bidirectional 5-tuples)" icon={<Network size={16} />}><Provenance kind="imported" /></SectionHead>
          <DataTable
            caption="Capture conversations"
            rows={a.flows}
            rowKey={(r) => `${r.protocol}|${r.src_ip}:${r.src_port}|${r.dst_ip}:${r.dst_port}`}
            columns={[
              { key: 'p', header: 'Proto', sortable: true, getValue: (r) => r.protocol, render: (r) => <span className="ct-badge ct-badge--info">{r.protocol}</span> },
              { key: 's', header: 'Initiator', sortable: true, getValue: (r) => r.src_ip, render: (r) => <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(r.src_ip)}><code>{r.src_ip}:{r.src_port}</code></button> },
              { key: 'd', header: 'Responder', sortable: true, getValue: (r) => r.dst_ip, render: (r) => <button type="button" className="ct-ip-link" onClick={() => onInvestigateIp(r.dst_ip)}><code>{r.dst_ip}:{r.dst_port}</code></button> },
              { key: 'dir', header: 'Direction', sortable: true, getValue: (r) => r.direction, render: (r) => <small className="ct-muted">{r.direction}</small> },
              { key: 'pk', header: 'Packets', sortable: true, type: 'number', getValue: (r) => r.packets, render: (r) => formatNumber(r.packets) },
              { key: 'b', header: 'Bytes', sortable: true, type: 'number', getValue: (r) => r.bytes, render: (r) => formatBytes(r.bytes) },
              { key: 'f', header: 'TCP flags / DNS', render: (r) => <span className="ct-text-xs">{r.tcp_flags.join(' ')}{r.dns_queries.length ? ` ${r.dns_queries.slice(0, 3).join(', ')}` : ''}</span> },
              { key: 't', header: 'First → last', sortable: true, getValue: (r) => r.first_seen, render: (r) => <span className="ct-text-xs">{formatTimestamp(r.first_seen)} → {formatTimestamp(r.last_seen)}</span> },
            ]}
          />
        </section>
      )}

      {section === 'dns' &&
        (a.dns.length ? (
          <section className="ct-card">
            <SectionHead title="DNS names queried" icon={<Globe2 size={16} />}><Provenance kind="imported" /></SectionHead>
            <DataTable
              caption="DNS queries in capture"
              rows={a.dns}
              rowKey={(r) => r.qname}
              columns={[
                { key: 'q', header: 'Name', sortable: true, getValue: (r) => r.qname, render: (r) => <code>{r.qname}</code> },
                { key: 't', header: 'Type', sortable: true, getValue: (r) => r.qtype || '', render: (r) => r.qtype || '—' },
                { key: 'n', header: 'Queries', sortable: true, type: 'number', getValue: (r) => r.queries, render: (r) => r.queries },
                { key: 'r', header: 'Responses', sortable: true, type: 'number', getValue: (r) => r.responses, render: (r) => r.responses },
                { key: 'rc', header: 'RCODEs', render: (r) => r.rcodes.join(', ') || '—' },
              ]}
            />
          </section>
        ) : (
          <EmptyState title="No DNS traffic in this capture" description="No UDP/TCP port 53 packets with a parsable DNS header were found." />
        ))}

      {section === 'packets' && (
        <section className="ct-card">
          <SectionHead title={`Packets${a.truncated.packets ? ' (first 2000)' : ''}`} icon={<FileSearch size={16} />}><Provenance kind="imported" /></SectionHead>
          <PacketTable rows={a.packets} onSelect={setSel} />
          <PacketDetail packet={sel} onClose={() => setSel(null)} onInvestigateIp={onInvestigateIp} />
        </section>
      )}
    </div>
  );
};
