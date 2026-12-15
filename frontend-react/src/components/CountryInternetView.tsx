import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { ChevronLeft, ChevronRight, Database, Globe2, Info, Network, RefreshCw, Search, ShieldAlert } from 'lucide-react';
import { api } from '../api';
import type { AsnFootprint, CountryIp, CountryLiveView, CountryNetwork, CountryProfile, ExplorerIp, IpExplorerPage } from '../types';
import { formatTimestamp, ISO_ALPHA2_NAMES } from '../utils/isoCountries';
import { AttackTypeFilter, AttackTypeTags } from '../utils/attackTypes';
import { CountryFlag } from './CountryFlag';
import { EChartBox } from './EChartBox';
import { DataTable, ErrorBanner, LoadingState, ModalDialog, ReputationBadge, RiskMeter } from './UiPrimitives';
import { AsnProfileModal } from './AsnProfileModal';
import { IpJourneyModal } from './IpJourneyModal';

const n = (v: number) => v.toLocaleString();
const compact = (v: number) => (v >= 1e6 ? `${(v / 1e6).toFixed(2)} M` : v >= 1e3 ? `${(v / 1e3).toFixed(1)} K` : String(v));

const ipv4ToInt = (s: string): number | null => {
  const m = s.trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  if (o.some((x) => x > 255)) return null;
  return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
};
const cidrRange = (c: string): [number, number] | null => {
  const [a, l] = c.split('/');
  const base = ipv4ToInt(a);
  const len = Number(l);
  if (base == null || !(len >= 0 && len <= 32)) return null;
  return [base, base + 2 ** (32 - len) - 1];
};
const sizeOf = (net: CountryNetwork) => (net.ip_version === 'IPv4' ? 2 ** (32 - net.prefix_len) : 0);

const EVIDENCE_LABEL: Record<string, string> = {
  'threat-feeds': 'Threat feeds',
  'blocklist.de-live': 'Live attack (1 h)',
  'blocklist.de-48h': 'blocklist.de 48 h',
  'dshield-top': 'DShield top attacker',
};

/** Every address of one prefix, paged, with all evidence per address. */
const PrefixExplorer: React.FC<{
  iso: string;
  cidr: string;
  startPage: number;
  onClose: () => void;
  onOpenIp: (ip: string) => void;
  focusIp?: string | null;
}> = ({ iso, cidr, startPage, onClose, onOpenIp, focusIp }) => {
  const [page, setPage] = useState(startPage);
  const [onlyReported, setOnlyReported] = useState(false);
  const [rdns, setRdns] = useState(false);
  const [data, setData] = useState<IpExplorerPage | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await api.getCountryIps(iso, cidr, page, onlyReported, rdns));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [iso, cidr, page, onlyReported, rdns]);
  useEffect(() => void load(), [load]);

  return (
    <ModalDialog open onClose={onClose} title={`${cidr} — every IP address`} wide>
      <div className="ct-stack">
        {data && (
          <div className="ct-kpi-strip ct-kpi-strip--4">
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">Network owner</span><strong className="ct-kpi-card__val ct-text-sm">{data.organization || '—'}</strong><small className="ct-muted">{data.asn ? `AS${data.asn}` : 'no ASN record'}</small></div>
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">Addresses in prefix</span><strong className="ct-kpi-card__val">{n(data.total_addresses)}</strong><small className="ct-muted">{data.pages} pages of {data.page_size}</small></div>
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">Reported on this page</span><strong className={`ct-kpi-card__val ${data.reported_on_page ? 'ct-c-crit' : ''}`}>{data.reported_on_page}</strong><small className="ct-muted">feeds, attacks, sensors</small></div>
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">Country</span><strong className="ct-kpi-card__val"><CountryFlag iso={iso} showName /></strong><small className="ct-muted">DB-IP registration</small></div>
          </div>
        )}
        <div className="ct-filter-bar ct-wrap">
          <div className="ct-pager">
            <button type="button" className="ct-btn ct-btn--sm" disabled={loading || page <= 0} onClick={() => setPage((p) => Math.max(0, p - 1))} aria-label="Previous page">
              <ChevronLeft size={14} />
            </button>
            <span className="ct-text-sm ct-mono">
              Page {(data?.page ?? page) + 1} / {data?.pages ?? '…'}
            </span>
            <button type="button" className="ct-btn ct-btn--sm" disabled={loading || (data ? page >= data.pages - 1 : true)} onClick={() => setPage((p) => p + 1)} aria-label="Next page">
              <ChevronRight size={14} />
            </button>
          </div>
          <label className="ct-check">
            <input type="checkbox" checked={onlyReported} onChange={(e) => { setOnlyReported(e.target.checked); setPage(0); }} /> Only reported IPs
          </label>
          <label className="ct-check">
            <input type="checkbox" checked={rdns} onChange={(e) => setRdns(e.target.checked)} /> Resolve PTR names
          </label>
          <button type="button" className="ct-btn ct-btn--sm" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={13} className={loading ? 'ct-spin' : ''} /> Refresh
          </button>
        </div>
        {error && <ErrorBanner message={error} onRetry={() => void load()} />}
        {loading && !data && <LoadingState label="Checking every address…" />}
        {data && (
          <DataTable<ExplorerIp>
            caption={`Addresses of ${cidr}`}
            rows={data.ips}
            rowKey={(i) => i.ip}
            selectedKey={focusIp || undefined}
            onRowClick={(i) => onOpenIp(i.ip)}
            rowClassName={(i) => (i.reputation === 'feed_matched' || i.reputation === 'suspicious' ? 'is-flagged' : undefined)}
            emptyTitle={onlyReported ? 'No address of this prefix has a public report' : 'No address'}
            columns={[
              { key: 'ip', header: 'IP address', sortable: true, getValue: (i) => ipv4ToInt(i.ip) ?? 0, type: 'number', render: (i) => <div className="ct-text-xs"><code>{i.ip}</code>{i.seen_by_this_pc && <span className="ct-badge ct-badge--info">MY PC</span>}<div className="ct-muted">{i.rdns || ''}</div></div> },
              { key: 'loc', header: 'Location', sortable: true, getValue: (i) => i.city || '', render: (i) => <span className="ct-text-xs">{[i.city, i.region].filter(Boolean).join(', ') || '—'}</span> },
              { key: 'net', header: 'ISP / ASN', render: (i) => <span className="ct-text-xs">{i.organization || '—'} <span className="ct-muted">{i.asn_str || ''}</span></span> },
              { key: 'rep', header: 'Verdict', sortable: true, getValue: (i) => i.reputation, render: (i) => (i.reputation === 'unknown' ? <span className="ct-muted ct-text-xs">No public report</span> : <ReputationBadge status={i.reputation} />) },
              { key: 'ty', header: 'Attack type', render: (i) => (i.attack_types.length || i.services.length ? <AttackTypeTags types={i.attack_types} services={i.services} /> : <span className="ct-muted ct-text-xs">—</span>) },
              { key: 'ev', header: 'Evidence', render: (i) => <span className="ct-text-xs">{i.evidence.join(' · ') || <span className="ct-muted">—</span>}</span> },
            ]}
          />
        )}
        {data && (
          <div className="ct-notice">
            <Info size={15} aria-hidden="true" />
            <span className="ct-text-xs">{data.note}</span>
          </div>
        )}
      </div>
    </ModalDialog>
  );
};

export const CountryInternetView: React.FC<{ iso?: string; onInvestigateIp: (ip: string) => void }> = ({ iso = 'NP', onInvestigateIp }) => {
  const name = ISO_ALPHA2_NAMES[iso] || iso;
  const [profile, setProfile] = useState<CountryProfile | null>(null);
  const [live, setLive] = useState<CountryLiveView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [selAsn, setSelAsn] = useState<number | null | undefined>(undefined);
  const [prefixSearch, setPrefixSearch] = useState('');
  const [ipVersion, setIpVersion] = useState<'IPv4' | 'IPv6'>('IPv4');
  const [explore, setExplore] = useState<{ cidr: string; page: number; focus?: string } | null>(null);
  const [lookup, setLookup] = useState('');
  const [lookupMsg, setLookupMsg] = useState<string | null>(null);
  const [atype, setAtype] = useState('');
  const [ipSearch, setIpSearch] = useState('');
  const [panelAsn, setPanelAsn] = useState<number | null>(null);
  const [panelIp, setPanelIp] = useState<string | null>(null);

  const loadProfile = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setProfile(await api.getCountryProfile(iso));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [iso]);
  useEffect(() => void loadProfile(), [loadProfile]);

  // Reported IPs + live attacks refresh every 5 s (the server's live sources update at most every few seconds).
  useEffect(() => {
    const load = () => void api.getGlobalCountry(iso).then(setLive).catch(() => undefined);
    load();
    const id = window.setInterval(load, 5000);
    return () => window.clearInterval(id);
  }, [iso]);

  const asns = profile?.asns || [];
  const prefixes = useMemo(() => {
    const q = prefixSearch.trim();
    return (profile?.networks || [])
      .filter((p) => p.ip_version === ipVersion && (selAsn === undefined || p.asn === selAsn) && (!q || p.cidr.startsWith(q) || (p.organization || '').toLowerCase().includes(q.toLowerCase())))
      .sort((a, b) => (ipv4ToInt(a.cidr.split('/')[0]) ?? 0) - (ipv4ToInt(b.cidr.split('/')[0]) ?? 0));
  }, [profile, selAsn, prefixSearch, ipVersion]);
  const reportedPerAsn = useMemo(() => {
    const m = new Map<string, number>();
    for (const i of live?.ips || []) if (i.asn_str) m.set(i.asn_str, (m.get(i.asn_str) || 0) + 1);
    return m;
  }, [live]);
  const reportedIps = useMemo(() => {
    const q = ipSearch.trim().toLowerCase();
    return (live?.ips || []).filter(
      (i) => (!atype || (i.attack_types || []).includes(atype)) && (!q || i.ip.includes(q) || (i.organization || '').toLowerCase().includes(q) || (i.city || '').toLowerCase().includes(q)),
    );
  }, [live, atype, ipSearch]);
  const typeCounts = useMemo(() => Object.fromEntries((live?.attack_type_counts || []).map((c) => [c.key, c.count])), [live]);

  const ispChart = useMemo(() => {
    const top = asns.filter((a) => a.ipv4_addresses > 0).slice(0, 15).reverse();
    return {
      backgroundColor: 'transparent',
      animation: false,
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' }, backgroundColor: '#0b1222', borderColor: '#1e2d4a', textStyle: { color: '#e6eef8', fontSize: 12 } },
      grid: { left: 190, right: 60, top: 10, bottom: 20 },
      xAxis: { type: 'value', axisLabel: { color: '#6b80a3', fontSize: 10, formatter: (v: number) => compact(v) }, splitLine: { lineStyle: { color: '#16223a' } } },
      yAxis: { type: 'category', data: top.map((a) => `${a.organization.slice(0, 26)} (${a.asn_str})`), axisLabel: { color: '#c9d6ea', fontSize: 10 } },
      series: [{ type: 'bar', name: 'IPv4 addresses', data: top.map((a) => a.ipv4_addresses), itemStyle: { color: '#38bdf8' }, label: { show: true, position: 'right', color: '#8ea3c3', fontSize: 10, formatter: (p: { dataIndex: number }) => `${top[p.dataIndex].share_of_country_ipv4_pct}%` } }],
    };
  }, [asns]);

  const doLookup = () => {
    setLookupMsg(null);
    const v = lookup.trim();
    if (!v) return;
    if (v.includes('/')) {
      const r = cidrRange(v);
      const owner = r && (profile?.networks || []).find((p) => { const pr = cidrRange(p.cidr); return pr && pr[0] <= r[0] && pr[1] >= r[1]; });
      if (owner) setExplore({ cidr: v, page: 0 });
      else setLookupMsg(`${v} is not inside ${name}'s address space (DB-IP).`);
      return;
    }
    const ipInt = ipv4ToInt(v);
    if (ipInt == null) {
      // IPv6 or hostname-like input: open the full investigation.
      setPanelIp(v);
      return;
    }
    const owner = (profile?.networks || []).find((p) => { const r = cidrRange(p.cidr); return r && r[0] <= ipInt && ipInt <= r[1]; });
    if (!owner) {
      setLookupMsg(`${v} is not registered in ${name} in the loaded DB-IP dataset.`);
      return;
    }
    const base = cidrRange(owner.cidr)![0];
    setExplore({ cidr: owner.cidr, page: Math.floor((ipInt - base) / 256), focus: v });
  };

  const selAsnRow = selAsn === undefined ? null : asns.find((a) => a.asn === selAsn) || null;

  return (
    <div className="ct-stack">
      <div className="ct-row-between ct-wrap">
        <div>
          <h2 className="ct-h2-inline">
            <CountryFlag iso={iso} showCode={false} size="md" /> {name} Internet — every network &amp; IP address
          </h2>
          <p className="ct-muted ct-text-sm">
            All address space registered in {name}, every ISP that holds it, and every address one by one with what public sources report about it
            {profile ? ` · ${profile.country_dataset_version || 'DB-IP'} / ${profile.asn_dataset_version || 'DB-IP ASN'}` : ''}
          </p>
        </div>
        <button type="button" className="ct-btn ct-btn--sm" onClick={() => void loadProfile()} disabled={loading}>
          <RefreshCw size={13} className={loading ? 'ct-spin' : ''} /> Refresh
        </button>
      </div>

      <form className="ct-filter-bar ct-wrap ct-lookup" onSubmit={(e) => { e.preventDefault(); doLookup(); }}>
        <Search size={15} aria-hidden="true" />
        <input className="ct-input ct-input--wide" type="search" placeholder={`Look up any ${name} IP or prefix, e.g. 202.70.94.69 or 103.10.28.0/24`} value={lookup} onChange={(e) => setLookup(e.target.value)} aria-label="IP or prefix lookup" />
        <button type="submit" className="ct-btn ct-btn--primary ct-btn--sm">Look up</button>
        {lookupMsg && <span className="ct-text-xs ct-c-warn">{lookupMsg}</span>}
      </form>

      {error && <ErrorBanner message={error} onRetry={() => void loadProfile()} />}
      {loading && !profile && <LoadingState label={`Enumerating every network registered in ${name}…`} />}

      {profile && (
        <>
          <div className="ct-kpi-strip ct-kpi-strip--6">
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">IPv4 addresses</span><strong className="ct-kpi-card__val ct-c-rx">{compact(profile.ipv4_address_count)}</strong><small className="ct-muted">{n(profile.ipv4_address_count)} exact</small></div>
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">IPv4 prefixes</span><strong className="ct-kpi-card__val">{n(profile.ipv4_prefix_count)}</strong><small className="ct-muted">networks</small></div>
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">IPv6 prefixes</span><strong className="ct-kpi-card__val">{n(profile.ipv6_prefix_count)}</strong><small className="ct-muted">{compact(profile.ipv6_slash48_count)} × /48 sites</small></div>
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">ISPs / networks (ASNs)</span><strong className="ct-kpi-card__val">{n(profile.asn_count)}</strong><small className="ct-muted">holding {name} space</small></div>
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">Reported IPs</span><strong className="ct-kpi-card__val ct-c-crit">{live ? n(live.ips_total) : '—'}</strong><small className="ct-muted">{n(profile.threat_indicator_count)} feed indicators</small></div>
            <div className="ct-kpi-card"><span className="ct-kpi-card__label">Live attacks (1 h)</span><strong className="ct-kpi-card__val ct-c-warn">{live ? live.live_attacks.length : '—'}</strong><small className="ct-muted">from {name} IPs</small></div>
          </div>

          <div className="ct-grid ct-grid--2">
            <section className="ct-card">
              <h3><Network size={15} /> ISPs by share of {name}&apos;s IPv4 space</h3>
              <EChartBox option={ispChart} height={360} />
            </section>
            <section className="ct-card">
              <h3><Database size={15} /> Every ISP / network ({asns.length})</h3>
              <DataTable<AsnFootprint>
                caption={`${name} networks`}
                rows={asns}
                rowKey={(a) => a.asn_str}
                selectedKey={selAsnRow?.asn_str}
                onRowClick={(a) => setSelAsn(selAsn === a.asn ? undefined : a.asn)}
                columns={[
                  { key: 'asn', header: 'ASN', sortable: true, getValue: (a) => a.asn ?? 0, type: 'number', render: (a) => <code className="ct-text-xs">{a.asn_str}</code> },
                  { key: 'org', header: 'Organisation', sortable: true, getValue: (a) => a.organization, render: (a) => <span className="ct-text-xs">{a.organization}</span> },
                  { key: 'v4', header: 'IPv4 addresses', sortable: true, type: 'number', getValue: (a) => a.ipv4_addresses, render: (a) => <span className="ct-mono ct-text-xs">{n(a.ipv4_addresses)} <span className="ct-muted">({a.share_of_country_ipv4_pct}%)</span></span> },
                  { key: 'px', header: 'Prefixes v4 / v6', sortable: true, type: 'number', getValue: (a) => a.ipv4_prefixes + a.ipv6_prefixes, render: (a) => <span className="ct-mono ct-text-xs">{a.ipv4_prefixes} / {a.ipv6_prefixes}</span> },
                  { key: 'rep', header: 'Reported IPs', sortable: true, type: 'number', getValue: (a) => reportedPerAsn.get(a.asn_str) || 0, render: (a) => { const r = reportedPerAsn.get(a.asn_str) || 0; return <span className={`ct-mono ct-text-xs ${r ? 'ct-c-crit' : 'ct-muted'}`}>{r}</span>; } },
                ]}
              />
            </section>
          </div>

          <section className="ct-card ct-stack">
            <div className="ct-row-between ct-wrap">
              <h3>
                <Globe2 size={15} /> {selAsnRow ? `${selAsnRow.organization} (${selAsnRow.asn_str})` : `Every ${name} network`} — {n(prefixes.length)} {ipVersion} prefixes
              </h3>
              <div className="ct-row ct-wrap">
                {selAsnRow && selAsnRow.asn != null && (
                  <button type="button" className="ct-btn ct-btn--sm" onClick={() => setPanelAsn(selAsnRow.asn)}>Live routes &amp; peers of {selAsnRow.asn_str}</button>
                )}
                {selAsn !== undefined && <button type="button" className="ct-btn ct-btn--sm" onClick={() => setSelAsn(undefined)}>All ISPs</button>}
                <div className="ct-segmented" role="group" aria-label="IP version">
                  {(['IPv4', 'IPv6'] as const).map((v) => (
                    <button key={v} type="button" className={ipVersion === v ? 'is-active' : ''} aria-pressed={ipVersion === v} onClick={() => setIpVersion(v)}>{v}</button>
                  ))}
                </div>
                <input className="ct-input" type="search" placeholder="Filter prefix, e.g. 202.70" value={prefixSearch} onChange={(e) => setPrefixSearch(e.target.value)} aria-label="Filter prefixes" />
              </div>
            </div>
            <DataTable<CountryNetwork>
              caption={`${name} prefixes`}
              rows={prefixes.slice(0, 2000)}
              rowKey={(p) => p.cidr}
              onRowClick={(p) => (p.ip_version === 'IPv4' ? setExplore({ cidr: p.cidr, page: 0 }) : setPanelAsn(p.asn))}
              emptyTitle="No prefix matches"
              columns={[
                { key: 'c', header: 'Prefix', sortable: true, getValue: (p) => ipv4ToInt(p.cidr.split('/')[0]) ?? 0, type: 'number', render: (p) => <code className="ct-text-xs">{p.cidr}</code> },
                { key: 's', header: 'Addresses', sortable: true, type: 'number', getValue: (p) => sizeOf(p), render: (p) => <span className="ct-mono ct-text-xs">{p.ip_version === 'IPv4' ? n(sizeOf(p)) : `/${p.prefix_len}`}</span> },
                { key: 'o', header: 'ISP', sortable: true, getValue: (p) => p.organization || '', render: (p) => <span className="ct-text-xs">{p.organization || '—'} <span className="ct-muted">{p.asn ? `AS${p.asn}` : ''}</span></span> },
                { key: 'a', header: '', render: (p) => <span className="ct-text-xs ct-link">{p.ip_version === 'IPv4' ? 'List every IP →' : 'Routes →'}</span> },
              ]}
            />
            {prefixes.length > 2000 && <p className="ct-text-xs ct-muted">Showing the first 2,000 prefixes; filter or pick an ISP to narrow down.</p>}
          </section>
        </>
      )}

      <section className="ct-card ct-stack">
        <div className="ct-row-between ct-wrap">
          <h3>
            <ShieldAlert size={15} /> Every reported {name} IP ({live ? n(reportedIps.length) : '…'})
          </h3>
          <input className="ct-input" type="search" placeholder="Search IP, ISP, city…" value={ipSearch} onChange={(e) => setIpSearch(e.target.value)} aria-label="Search reported IPs" />
        </div>
        <AttackTypeFilter value={atype} onChange={setAtype} counts={typeCounts} label={`Attack type from ${name}`} />
        <DataTable<CountryIp>
          caption={`Reported ${name} IPs`}
          rows={reportedIps}
          rowKey={(i) => i.ip}
          onRowClick={(i) => setPanelIp(i.ip)}
          emptyTitle={live ? `No reported ${name} IP for this filter` : 'Loading…'}
          columns={[
            { key: 'ip', header: 'IP', sortable: true, getValue: (i) => ipv4ToInt(i.ip) ?? 0, type: 'number', render: (i) => <span className="ct-ip-cell"><code>{i.ip}</code>{i.seen_by_sensor && <span className="ct-badge ct-badge--info">MY PC</span>}</span> },
            { key: 'net', header: 'ISP / city', sortable: true, getValue: (i) => i.organization || '', render: (i) => <span className="ct-text-xs">{i.organization || '—'} <span className="ct-muted">{i.asn_str || ''}<br />{[i.city, i.network].filter(Boolean).join(' · ')}</span></span> },
            { key: 'ty', header: 'Attack type', render: (i) => <AttackTypeTags types={i.attack_types} services={i.services} /> },
            { key: 'risk', header: 'Risk', sortable: true, type: 'number', getValue: (i) => i.risk_score ?? 0, render: (i) => (i.risk_score != null ? <RiskMeter score={i.risk_score} /> : <span className="ct-muted ct-text-xs">live only</span>) },
            { key: 'ev', header: 'Evidence', render: (i) => <div className="ct-tag-row">{i.evidence.map((e) => <span key={e} className="ct-tag">{EVIDENCE_LABEL[e] || e}</span>)}</div> },
            { key: 'ds', header: 'DShield reports', sortable: true, type: 'number', getValue: (i) => i.dshield_reports ?? 0, render: (i) => <span className="ct-mono ct-text-xs">{i.dshield_reports != null ? n(i.dshield_reports) : '—'}</span> },
            { key: 'last', header: 'Last seen', sortable: true, getValue: (i) => i.last_seen || '', render: (i) => <span className="ct-text-xs">{i.last_seen ? formatTimestamp(i.last_seen) : '—'}</span> },
          ]}
        />
      </section>

      {profile && (
        <div className="ct-notice">
          <Info size={15} aria-hidden="true" />
          <span className="ct-text-xs">
            {profile.methodology.join(' ')} Traffic between other people&apos;s devices in {name} is not visible to any public source; this view shows the address space, who holds it and what is publicly reported about each address.
          </span>
        </div>
      )}

      {explore && <PrefixExplorer key={`${explore.cidr}-${explore.page}`} iso={iso} cidr={explore.cidr} startPage={explore.page} focusIp={explore.focus} onClose={() => setExplore(null)} onOpenIp={setPanelIp} />}
      <AsnProfileModal key={`asn-${panelAsn ?? 0}`} asn={panelAsn} onClose={() => setPanelAsn(null)} onOpenIp={setPanelIp} onOpenAsn={setPanelAsn} />
      <IpJourneyModal key={`ip-${panelIp ?? ''}`} ip={panelIp} onClose={() => setPanelIp(null)} onInvestigateIp={onInvestigateIp} onOpenAsn={setPanelAsn} />
    </div>
  );
};
