import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, Loader2, Play, Radar, Terminal, XCircle } from 'lucide-react';
import { api } from '../api';
import type { NmapPort, NmapStatus, ScanJob } from '../types';
import { formatTimestamp } from '../utils/isoCountries';
import { DataTable, ErrorBanner } from './UiPrimitives';

const stateClass = (s: string) => (s === 'open' ? 'ct-c-crit' : s.includes('filtered') ? 'ct-c-warn' : 'ct-muted');

const JobStatus: React.FC<{ job: ScanJob }> = ({ job }) => {
  if (job.status === 'completed') return <span className="ct-badge ct-badge--ok"><CheckCircle2 size={12} /> completed</span>;
  if (job.status === 'failed') return <span className="ct-badge ct-badge--crit"><XCircle size={12} /> failed</span>;
  return <span className="ct-badge ct-badge--info"><Loader2 size={12} className="ct-spin" /> {job.status}</span>;
};

export const NmapScanPanel: React.FC<{ ip: string; isPublic: boolean; canScan: boolean }> = ({ ip, isPublic, canScan }) => {
  const [status, setStatus] = useState<NmapStatus | null>(null);
  const [jobs, setJobs] = useState<ScanJob[]>([]);
  const [selected, setSelected] = useState<ScanJob | null>(null);
  const [profile, setProfile] = useState('quick');
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const selectedId = useRef<string | null>(null);

  const refresh = useCallback(async () => {
    const list = await api.listNmapScans(ip);
    setJobs(list);
    const cur = list.find((j) => j.id === selectedId.current) || list[0] || null;
    selectedId.current = cur?.id ?? null;
    setSelected(cur);
  }, [ip]);

  useEffect(() => {
    setAuthorized(false);
    selectedId.current = null;
    void api.nmapStatus().then(setStatus).catch((e) => setError((e as Error).message));
    void refresh().catch(() => undefined);
  }, [refresh]);

  const running = jobs.some((j) => j.status === 'running' || j.status === 'queued');
  useEffect(() => {
    if (!running) return;
    const id = window.setInterval(() => void refresh().catch(() => undefined), 2000);
    return () => window.clearInterval(id);
  }, [running, refresh]);

  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      const job = await api.startNmapScan({ target: ip, profile, authorized });
      selectedId.current = job.id;
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const r = selected?.result;
  const open = r?.ports.filter((p) => p.state === 'open') ?? [];
  const prof = status?.profiles.find((p) => p.id === profile);

  return (
    <div className="ct-stack">
      <div className="ct-notice ct-notice--warn">
        <AlertTriangle size={15} aria-hidden="true" />
        <span className="ct-text-xs">
          <b>Active scan.</b> Nmap sends real packets to {ip}. Scanning systems you do not own or have written permission to test
          can be illegal and is often against your ISP's terms. {status?.policy}
        </span>
      </div>

      {status && !status.available && (
        <ErrorBanner message={status.enabled ? 'nmap is not installed on the server. Install the "nmap" package and restart.' : 'Nmap scanning is disabled (CYBERTRACE_NMAP=0).'} />
      )}

      {status?.available && (
        <section className="ct-card">
          <div className="ct-row-between ct-wrap">
            <h3>
              <Radar size={15} /> New scan of <code>{ip}</code>
            </h3>
            <span className="ct-text-xs ct-muted">{status.version} · unprivileged TCP connect scan</span>
          </div>
          <div className="ct-nmap-form">
            <label className="ct-field">
              <span className="ct-label">Profile</span>
              <select className="ct-select" value={profile} onChange={(e) => setProfile(e.target.value)} aria-label="Scan profile">
                {status.profiles.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.label}
                  </option>
                ))}
              </select>
            </label>
            <div className="ct-text-xs ct-muted ct-nmap-form__desc">{prof?.description}</div>
            {isPublic && (
              <label className="ct-check">
                <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
                <span>I own {ip} or have written permission to scan it. This is recorded in the audit log.</span>
              </label>
            )}
            <button
              type="button"
              className="ct-btn ct-btn--primary"
              disabled={!canScan || busy || running || (isPublic && !authorized)}
              onClick={() => void start()}
              title={!canScan ? 'Analyst or Admin role required' : undefined}
            >
              {busy || running ? <Loader2 size={14} className="ct-spin" /> : <Play size={14} />} {running ? 'Scan running…' : 'Start scan'}
            </button>
          </div>
          {!canScan && <p className="ct-text-xs ct-muted">Viewer accounts can read scan results but not start scans.</p>}
          {error && <p className="ct-text-xs ct-c-crit">{error}</p>}
        </section>
      )}

      {selected && (
        <section className="ct-card">
          <div className="ct-row-between ct-wrap">
            <h3>
              Scan {selected.id} · {selected.profile}
            </h3>
            <span className="ct-text-xs">
              <JobStatus job={selected} /> {selected.elapsed_ms != null && `${(selected.elapsed_ms / 1000).toFixed(1)} s`} · by{' '}
              {selected.requested_by} · {formatTimestamp(selected.requested_at)}
            </span>
          </div>
          <pre className="ct-code-block">
            <Terminal size={12} /> {selected.command}
          </pre>
          {selected.error && <p className="ct-c-crit ct-text-sm">{selected.error}</p>}
          {(selected.status === 'running' || selected.status === 'queued') && (
            <p className="ct-muted ct-text-sm">
              <Loader2 size={13} className="ct-spin" /> Nmap is probing {ip}… results appear here automatically.
            </p>
          )}

          {r && (
            <>
              <div className="ct-kpi-strip ct-kpi-strip--4">
                <div className="ct-kpi-card">
                  <span className="ct-kpi-card__label">Host</span>
                  <strong className={`ct-kpi-card__val ct-text-md ${r.host_state === 'up' ? 'ct-c-ok' : 'ct-muted'}`}>{r.host_state || '—'}</strong>
                  <small className="ct-muted">reason: {r.host_reason || '—'}</small>
                </div>
                <div className="ct-kpi-card">
                  <span className="ct-kpi-card__label">Open ports</span>
                  <strong className="ct-kpi-card__val ct-c-crit">{open.length}</strong>
                  <small className="ct-muted">{r.extraports.map(([s, c]) => `${c} ${s}`).join(', ') || 'none hidden'}</small>
                </div>
                <div className="ct-kpi-card">
                  <span className="ct-kpi-card__label">Latency (SRTT)</span>
                  <strong className="ct-kpi-card__val">{r.srtt_ms != null ? `${r.srtt_ms} ms` : '—'}</strong>
                  <small className="ct-muted">{r.distance ? `${r.distance} hops` : 'round-trip'}</small>
                </div>
                <div className="ct-kpi-card">
                  <span className="ct-kpi-card__label">Hostnames</span>
                  <strong className="ct-kpi-card__val ct-text-md">{r.hostnames[0]?.[0] || '—'}</strong>
                  <small className="ct-muted">{r.hostnames.length > 1 ? `+${r.hostnames.length - 1} more` : r.hostnames[0]?.[1] || 'no PTR'}</small>
                </div>
              </div>

              <DataTable<NmapPort>
                caption={`Ports found on ${ip}`}
                rows={r.ports}
                rowKey={(p) => `${p.protocol}-${p.port}`}
                emptyTitle="No ports reported"
                emptyDescription="Every probed port was closed or filtered (see counts above)."
                columns={[
                  { key: 'port', header: 'Port', sortable: true, type: 'number', getValue: (p) => p.port, render: (p) => <code>{p.port}/{p.protocol}</code> },
                  { key: 'state', header: 'State', sortable: true, getValue: (p) => p.state, render: (p) => <strong className={stateClass(p.state)}>{p.state}</strong> },
                  { key: 'reason', header: 'Reason', render: (p) => <span className="ct-text-xs">{p.reason}{p.reason_ttl && p.reason_ttl !== '0' ? ` (ttl ${p.reason_ttl})` : ''}</span> },
                  { key: 'svc', header: 'Service', sortable: true, getValue: (p) => p.service || '', render: (p) => <span>{p.tunnel ? `${p.tunnel}/` : ''}{p.service || '—'}</span> },
                  {
                    key: 'ver',
                    header: 'Product / version',
                    render: (p) => (
                      <div className="ct-text-xs">
                        <strong>{[p.product, p.version].filter(Boolean).join(' ') || '—'}</strong>
                        {p.extrainfo && <div className="ct-muted">{p.extrainfo}</div>}
                        {p.ostype && <div className="ct-muted">OS: {p.ostype}</div>}
                      </div>
                    ),
                  },
                  { key: 'cpe', header: 'CPE', render: (p) => <span className="ct-mono ct-text-xs">{p.cpes.join(' ') || '—'}</span> },
                  { key: 'conf', header: 'Detection', render: (p) => <span className="ct-text-xs ct-muted">{p.method || '—'}{p.confidence ? ` · conf ${p.confidence}/10` : ''}</span> },
                ]}
              />

              {(r.ports.some((p) => p.scripts.length) || r.host_scripts.length > 0) && (
                <div className="ct-stack">
                  <h4>NSE script output</h4>
                  {r.ports.flatMap((p) =>
                    p.scripts.map((s) => (
                      <details key={`${p.port}-${s.id}`} className="ct-script" open>
                        <summary>
                          <code>{p.port}/{p.protocol}</code> · {s.id}
                        </summary>
                        <pre className="ct-code-block">{s.output.trim()}</pre>
                      </details>
                    )),
                  )}
                  {r.host_scripts.map((s) => (
                    <details key={`host-${s.id}`} className="ct-script" open>
                      <summary>host · {s.id}</summary>
                      <pre className="ct-code-block">{s.output.trim()}</pre>
                    </details>
                  ))}
                </div>
              )}
              <p className="ct-text-xs ct-muted">{r.summary}</p>
            </>
          )}
        </section>
      )}

      {jobs.length > 1 && (
        <section className="ct-card">
          <h4>Scan history for {ip}</h4>
          <DataTable<ScanJob>
            caption="Previous scans"
            rows={jobs}
            rowKey={(j) => j.id}
            onRowClick={(j) => {
              selectedId.current = j.id;
              setSelected(j);
            }}
            selectedKey={selected?.id ?? null}
            columns={[
              { key: 'id', header: 'Scan', render: (j) => <code>{j.id}</code> },
              { key: 'p', header: 'Profile', render: (j) => j.profile },
              { key: 's', header: 'Status', render: (j) => <JobStatus job={j} /> },
              { key: 'o', header: 'Open ports', type: 'number', render: (j) => j.result?.ports.filter((p) => p.state === 'open').length ?? '—' },
              { key: 't', header: 'Requested', render: (j) => <span className="ct-text-xs">{formatTimestamp(j.requested_at)} · {j.requested_by}</span> },
            ]}
          />
        </section>
      )}
    </div>
  );
};
