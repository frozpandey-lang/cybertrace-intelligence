import React, { useCallback, useEffect, useState } from 'react';
import {
  Archive,
  CheckCircle2,
  Download,
  FileText,
  KeyRound,
  Play,
  RefreshCw,
  ShieldCheck,
  Trash2,
  UserPlus,
} from 'lucide-react';
import { api, getStoredToken } from '../api';
import type {
  AuditLogEntry,
  BackupRecord,
  GeneratedReport,
  IpPolicy,
  SyncRun,
  SyncSource,
  UserAccount,
} from '../types';
import { formatBytes, formatTimestamp } from '../utils/isoCountries';
import { DataTable, ErrorBanner, LoadingState } from '../components/UiPrimitives';

export const SynchronizationCenterPage: React.FC<{
  currentUser: UserAccount | null;
  liveTick: number;
}> = ({ currentUser, liveTick }) => {
  const [sources, setSources] = useState<SyncSource[]>([]);
  const [runs, setRuns] = useState<SyncRun[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const [s, r] = await Promise.all([api.getSyncSources(), api.getSyncRuns()]);
      setSources(s);
      setRuns(r);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, liveTick]);

  const canTrigger = currentUser?.role === 'admin' || currentUser?.role === 'analyst';

  const triggerOne = async (id: string, name: string) => {
    try {
      await api.triggerSync(id);
      setNotice(`Dispatched background synchronization for ${name}.`);
      setTimeout(() => void load(), 1200);
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const triggerAll = async () => {
    try {
      const res = await api.triggerAllSyncs();
      setNotice(`Dispatched ${res.dispatched_count} non-blocking background jobs.`);
      setTimeout(() => void load(), 1200);
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>Automated Synchronization Center</h2>
          <p className="ct-muted">
            Non-blocking Rust scheduler for GeoIP MMDB, ASN MMDB, public threat feeds, DB maintenance, and Python analytics
          </p>
        </div>
        <div className="ct-header-controls">
          {canTrigger && (
            <button type="button" className="ct-btn ct-btn--primary ct-btn--sm" onClick={triggerAll}>
              <Play size={14} /> Synchronize All Due Sources
            </button>
          )}
          <button type="button" className="ct-btn ct-btn--sm" onClick={() => void load()}>
            <RefreshCw size={14} /> Refresh
          </button>
        </div>
      </div>

      {error && <ErrorBanner message={error} />}
      {notice && (
        <div className="ct-notice ct-notice--ok">
          <CheckCircle2 size={16} />
          <span>{notice}</span>
        </div>
      )}

      {loading && sources.length === 0 ? (
        <LoadingState label="Querying scheduler job status..." />
      ) : (
        <>
          <section className="ct-card">
            <h3>Scheduled Data Sources &amp; Background Services ({sources.length})</h3>
            <DataTable
              caption="Automated background synchronization jobs"
              rows={sources}
              rowKey={(r) => r.id}
              columns={[
                {
                  key: 'name',
                  header: 'Source Name',
                  sortable: true,
                  getValue: (r) => r.name,
                  render: (r) => (
                    <div>
                      <strong>{r.name}</strong>
                      <div className="ct-text-xs ct-muted">
                        <code>{r.category}</code> &bull; Interval: {Math.round(r.interval_seconds / 60)}m
                        {r.dataset_version ? ` • Ver: ${r.dataset_version}` : ''}
                      </div>
                    </div>
                  ),
                },
                {
                  key: 'status',
                  header: 'Current Status',
                  sortable: true,
                  getValue: (r) => r.current_status,
                  render: (r) => (
                    <span
                      className={`ct-badge ${
                        r.current_status === 'succeeded' || r.current_status === 'up_to_date'
                          ? 'ct-badge--ok'
                          : r.current_status === 'running'
                            ? 'ct-badge--info'
                            : r.current_status === 'failed'
                              ? 'ct-badge--crit'
                              : 'ct-badge--neutral'
                      }`}
                    >
                      {r.current_status}
                    </span>
                  ),
                },
                {
                  key: 'last',
                  header: 'Last Successful Update',
                  sortable: true,
                  getValue: (r) => r.last_success_at || '',
                  render: (r) => <span className="ct-text-xs">{formatTimestamp(r.last_success_at)}</span>,
                },
                {
                  key: 'next',
                  header: 'Next Scheduled Update',
                  sortable: true,
                  getValue: (r) => r.next_scheduled_at || '',
                  render: (r) => <span className="ct-text-xs">{formatTimestamp(r.next_scheduled_at)}</span>,
                },
                {
                  key: 'counts',
                  header: 'Downloaded / Processed / Failed',
                  sortable: true,
                  type: 'number',
                  getValue: (r) => r.records_processed,
                  render: (r) => (
                    <span className="ct-text-xs">
                      {r.records_downloaded.toLocaleString()} /{' '}
                      <strong>{r.records_processed.toLocaleString()}</strong> /{' '}
                      <span className={r.records_failed > 0 ? 'ct-text-danger' : ''}>
                        {r.records_failed}
                      </span>
                    </span>
                  ),
                },
                {
                  key: 'err',
                  header: 'Checksum / Error Details',
                  render: (r) =>
                    r.last_error ? (
                      <span className="ct-text-xs ct-text-danger">{r.last_error}</span>
                    ) : r.checksum_sha256 ? (
                      <code className="ct-text-xs" title={r.checksum_sha256}>
                        SHA256:{r.checksum_sha256.slice(0, 12)}…
                      </code>
                    ) : (
                      <span className="ct-text-xs ct-muted">Healthy</span>
                    ),
                },
                {
                  key: 'act',
                  header: 'Action',
                  render: (r) =>
                    canTrigger ? (
                      <button
                        type="button"
                        className="ct-btn ct-btn--xs"
                        disabled={r.current_status === 'running'}
                        onClick={() => void triggerOne(r.id, r.name)}
                      >
                        Sync Now
                      </button>
                    ) : (
                      <span className="ct-text-xs ct-muted">Read-only</span>
                    ),
                },
              ]}
            />
          </section>

          <section className="ct-card">
            <h3>Recent Synchronization Execution History ({runs.length})</h3>
            <DataTable
              caption="Historical synchronization run logs"
              rows={runs.slice(0, 40)}
              rowKey={(r) => r.id}
              columns={[
                {
                  key: 'start',
                  header: 'Started At',
                  sortable: true,
                  getValue: (r) => r.started_at,
                  render: (r) => <span className="ct-text-xs">{formatTimestamp(r.started_at)}</span>,
                },
                {
                  key: 'src',
                  header: 'Source ID',
                  sortable: true,
                  getValue: (r) => r.source_id,
                  render: (r) => <code>{r.source_id}</code>,
                },
                {
                  key: 'st',
                  header: 'Status / HTTP',
                  render: (r) => (
                    <span>
                      <code>{r.status}</code> {r.http_status ? `(HTTP ${r.http_status})` : ''}
                    </span>
                  ),
                },
                {
                  key: 'stats',
                  header: 'Processed (Duplicates)',
                  render: (r) => (
                    <span>
                      {r.records_processed.toLocaleString()} ({r.records_duplicate.toLocaleString()} dup)
                    </span>
                  ),
                },
                {
                  key: 'dur',
                  header: 'Duration',
                  sortable: true,
                  type: 'number',
                  getValue: (r) => r.duration_ms,
                  render: (r) => <span>{r.duration_ms} ms</span>,
                },
                {
                  key: 'err',
                  header: 'Details',
                  render: (r) => (
                    <span className="ct-text-xs ct-muted">
                      {r.error_details || r.dataset_version || 'OK'}
                    </span>
                  ),
                },
              ]}
            />
          </section>
        </>
      )}
    </div>
  );
};

export const ReportsPage: React.FC<{
  currentUser: UserAccount | null;
}> = ({ currentUser }) => {
  const [reports, setReports] = useState<GeneratedReport[]>([]);
  const [title, setTitle] = useState('Executive Cyber Threat & Network Forensics Briefing');
  const [reportType, setReportType] = useState('executive_soc');
  const [timeRange, setTimeRange] = useState('24h');
  const [format, setFormat] = useState('html');
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setReports(await api.getReports());
    } catch (err) {
      setError((err as Error).message);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const canCreate = currentUser?.role === 'admin' || currentUser?.role === 'analyst';

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setGenerating(true);
    setError(null);
    try {
      await api.createReport({ title, report_type: reportType, time_range: timeRange, format });
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setGenerating(false);
    }
  };

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>Intelligence &amp; Forensic Reports</h2>
          <p className="ct-muted">
            Python-generated executive briefings and forensic dossiers with SHA-256 integrity digests
          </p>
        </div>
      </div>

      {error && <ErrorBanner message={error} />}

      {canCreate && (
        <section className="ct-card">
          <h3>Generate New Intelligence Report</h3>
          <form className="ct-report-form" onSubmit={handleGenerate}>
            <input
              required
              className="ct-input"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Report title"
              aria-label="Report title"
            />
            <select
              className="ct-select"
              value={reportType}
              onChange={(e) => setReportType(e.target.value)}
              aria-label="Report type"
            >
              <option value="executive_soc">Executive SOC Briefing</option>
              <option value="network_forensics">Network Forensics Dossier</option>
              <option value="threat_feed_summary">Threat Feed Attribution Summary</option>
            </select>
            <select
              className="ct-select"
              value={timeRange}
              onChange={(e) => setTimeRange(e.target.value)}
              aria-label="Report time window"
            >
              <option value="1h">Last 1 Hour</option>
              <option value="24h">Last 24 Hours</option>
              <option value="7d">Last 7 Days</option>
              <option value="30d">Last 30 Days</option>
            </select>
            <select
              className="ct-select"
              value={format}
              onChange={(e) => setFormat(e.target.value)}
              aria-label="Report format"
            >
              <option value="html">HTML Report (.html)</option>
              <option value="markdown">Markdown (.md)</option>
              <option value="json">Structured JSON (.json)</option>
            </select>
            <button type="submit" className="ct-btn ct-btn--primary" disabled={generating}>
              <FileText size={14} /> {generating ? 'Generating...' : 'Generate Report'}
            </button>
          </form>
        </section>
      )}

      <section className="ct-card">
        <h3>Generated Report Archive ({reports.length})</h3>
        <DataTable
          caption="Generated forensic and executive reports"
          rows={reports}
          rowKey={(r) => r.id}
          columns={[
            {
              key: 'ts',
              header: 'Generated At',
              sortable: true,
              getValue: (r) => r.created_at,
              render: (r) => <span className="ct-text-xs">{formatTimestamp(r.created_at)}</span>,
            },
            {
              key: 'title',
              header: 'Title & Summary',
              render: (r) => (
                <div>
                  <strong>{r.title}</strong>
                  <div className="ct-text-xs ct-muted">{r.summary}</div>
                </div>
              ),
            },
            {
              key: 'fmt',
              header: 'Type / Format',
              render: (r) => (
                <span>
                  <code>{r.report_type}</code> &bull; <code>{r.format.toUpperCase()}</code>
                </span>
              ),
            },
            {
              key: 'sha',
              header: 'SHA-256 Digest',
              render: (r) => (
                <code className="ct-text-xs" title={r.checksum_sha256}>
                  {r.checksum_sha256.slice(0, 16)}…
                </code>
              ),
            },
            {
              key: 'dl',
              header: 'Artifact',
              render: (r) => (
                <a
                  className="ct-btn ct-btn--xs ct-btn--primary"
                  href={`/api/v1/reports/${encodeURIComponent(r.id)}/download?access_token=${encodeURIComponent(getStoredToken() ?? '')}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  <Download size={12} /> View / Download
                </a>
              ),
            },
          ]}
        />
      </section>
    </div>
  );
};

export const AuditLogsPage: React.FC = () => {
  const [entries, setEntries] = useState<AuditLogEntry[]>([]);
  const [chainValid, setChainValid] = useState<boolean>(true);
  const [verifiedCount, setVerifiedCount] = useState<number>(0);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await api.getAuditLogs();
      setEntries(res.entries);
      setChainValid(res.chain_valid);
      setVerifiedCount(res.total_verified);
    } catch (err) {
      setError((err as Error).message);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const runVerify = async () => {
    setVerifying(true);
    try {
      const v = await api.verifyAuditChain();
      setChainValid(v.chain_valid);
      setVerifiedCount(v.verified_entries);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>Tamper-Evident Cryptographic Audit Logs</h2>
          <p className="ct-muted">
            SHA-256 hash-chained ledger of authentication, RBAC operations, feed syncs, triage, and backups
          </p>
        </div>
        <button
          type="button"
          className="ct-btn ct-btn--primary ct-btn--sm"
          disabled={verifying}
          onClick={runVerify}
        >
          <ShieldCheck size={14} />{' '}
          {verifying ? 'Verifying SHA-256 Chain...' : 'Verify Cryptographic Chain'}
        </button>
      </div>

      {error && <ErrorBanner message={error} />}

      <div className={`ct-notice ${chainValid ? 'ct-notice--ok' : ''}`}>
        <ShieldCheck size={18} />
        <span>
          <strong>Hash Chain Integrity:</strong>{' '}
          {chainValid
            ? `VERIFIED — All ${verifiedCount} audit records form an unbroken SHA-256 chain from GENESIS.`
            : 'INTEGRITY ALERT — Chain mismatch detected!'}
        </span>
      </div>

      <section className="ct-card">
        <DataTable
          caption="Cryptographic hash-chained audit logs"
          rows={entries}
          rowKey={(r) => r.id}
          columns={[
            {
              key: 'ts',
              header: 'Timestamp',
              sortable: true,
              getValue: (r) => r.created_at,
              render: (r) => <span className="ct-text-xs">{formatTimestamp(r.created_at)}</span>,
            },
            {
              key: 'actor',
              header: 'Actor (Role)',
              sortable: true,
              getValue: (r) => r.actor,
              render: (r) => (
                <span>
                  <strong>{r.actor}</strong> <small className="ct-muted">({r.actor_role})</small>
                </span>
              ),
            },
            {
              key: 'action',
              header: 'Action',
              sortable: true,
              getValue: (r) => r.action,
              render: (r) => <code>{r.action}</code>,
            },
            {
              key: 'res',
              header: 'Resource',
              render: (r) => (
                <span className="ct-text-xs">
                  {r.resource_type} {r.resource_id ? `(${r.resource_id})` : ''}
                </span>
              ),
            },
            {
              key: 'details',
              header: 'Details',
              render: (r) => (
                <code className="ct-text-xs">{JSON.stringify(r.details)}</code>
              ),
            },
            {
              key: 'hash',
              header: 'Prev -> Entry SHA-256',
              render: (r) => (
                <code className="ct-text-xs" title={`${r.prev_hash} -> ${r.entry_hash}`}>
                  {r.prev_hash.slice(0, 8)}… → {r.entry_hash.slice(0, 10)}…
                </code>
              ),
            },
          ]}
        />
      </section>
    </div>
  );
};

export const SystemSettingsPage: React.FC<{
  currentUser: UserAccount | null;
}> = ({ currentUser }) => {
  const [policies, setPolicies] = useState<IpPolicy[]>([]);
  const [users, setUsers] = useState<UserAccount[]>([]);
  const [backups, setBackups] = useState<BackupRecord[]>([]);
  const [settings, setSettings] = useState<
    Array<{ key: string; value: string; is_secret: boolean; updated_at: string }>
  >([]);

  const [polTarget, setPolTarget] = useState('');
  const [polType, setPolType] = useState<'allowlist' | 'blocklist'>('blocklist');
  const [polReason, setPolReason] = useState('');

  const [secretKey, setSecretKey] = useState('abusech_auth_key');
  const [secretVal, setSecretVal] = useState('');

  const [newUser, setNewUser] = useState({
    username: '',
    display_name: '',
    role: 'analyst',
    password: '',
  });

  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const isAdmin = currentUser?.role === 'admin';
  const canWritePolicy = isAdmin || currentUser?.role === 'analyst';

  const load = useCallback(async () => {
    try {
      setError(null);
      const pols = await api.getPolicies();
      setPolicies(pols);
      if (currentUser) {
        const [u, b, s] = await Promise.all([
          api.getUsers(),
          api.getBackups(),
          api.getSettings(),
        ]);
        setUsers(u);
        setBackups(b);
        setSettings(s);
      }
    } catch (err) {
      setError((err as Error).message);
    }
  }, [currentUser]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleAddPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.upsertPolicy({ target: polTarget, list_type: polType, reason: polReason });
      setPolTarget('');
      setPolReason('');
      setNotice('Updated internal IP/CIDR policy.');
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleSaveSecret = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.saveSetting({ key: secretKey, value: secretVal, is_secret: true });
      setSecretVal('');
      setNotice(`Encrypted and stored credential '${secretKey}' with AES-256-GCM.`);
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.createUser(newUser);
      setNewUser({ username: '', display_name: '', role: 'analyst', password: '' });
      setNotice('Created RBAC user account.');
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleBackup = async () => {
    try {
      const b = await api.createBackup();
      setNotice(`Verified backup saved (${formatBytes(b.size_bytes)}, SHA-256: ${b.checksum_sha256.slice(0, 16)}…).`);
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div className="ct-page">
      <div className="ct-page__header">
        <div>
          <h2>System Settings, RBAC, Credential Vault &amp; Backups</h2>
          <p className="ct-muted">
            Role-based access control, AES-256-GCM credential protection, allowlists/blocklists, and verified backups
          </p>
        </div>
        {isAdmin && (
          <button type="button" className="ct-btn ct-btn--primary ct-btn--sm" onClick={handleBackup}>
            <Archive size={14} /> Create Verified SHA-256 Backup
          </button>
        )}
      </div>

      {error && <ErrorBanner message={error} />}
      {notice && (
        <div className="ct-notice ct-notice--ok">
          <CheckCircle2 size={16} />
          <span>{notice}</span>
        </div>
      )}

      <div className="ct-grid ct-grid--2">
        <section className="ct-card">
          <h3>Internal IP / CIDR Allowlists &amp; Blocklists ({policies.length})</h3>
          {canWritePolicy && (
            <form className="ct-form-inline ct-mb-sm" onSubmit={handleAddPolicy}>
              <input
                required
                className="ct-input"
                placeholder="IP or CIDR (e.g. 203.0.113.5 or 10.20.0.0/16)"
                value={polTarget}
                onChange={(e) => setPolTarget(e.target.value)}
              />
              <select
                className="ct-select"
                value={polType}
                onChange={(e) => setPolType(e.target.value as 'allowlist' | 'blocklist')}
              >
                <option value="blocklist">Confirmed Blocklist</option>
                <option value="allowlist">Internal Allowlist</option>
              </select>
              <input
                required
                className="ct-input"
                placeholder="Justification"
                value={polReason}
                onChange={(e) => setPolReason(e.target.value)}
              />
              <button type="submit" className="ct-btn ct-btn--primary ct-btn--sm">
                Save Rule
              </button>
            </form>
          )}
          <DataTable
            caption="Internal allowlist and blocklist policies"
            rows={policies}
            rowKey={(r) => r.id}
            columns={[
              {
                key: 'target',
                header: 'Target IP/CIDR',
                render: (r) => <code>{r.target}</code>,
              },
              {
                key: 'type',
                header: 'Policy',
                render: (r) => (
                  <span
                    className={`ct-badge ${
                      r.list_type === 'blocklist' ? 'ct-badge--crit' : 'ct-badge--info'
                    }`}
                  >
                    {r.list_type}
                  </span>
                ),
              },
              {
                key: 'reason',
                header: 'Reason',
                render: (r) => <span className="ct-text-xs">{r.reason}</span>,
              },
              {
                key: 'del',
                header: '',
                render: (r) =>
                  canWritePolicy ? (
                    <button
                      type="button"
                      className="ct-icon-btn"
                      aria-label={`Delete policy ${r.target}`}
                      onClick={() => void api.deletePolicy(r.id).then(load)}
                    >
                      <Trash2 size={14} />
                    </button>
                  ) : null,
              },
            ]}
          />
        </section>

        <section className="ct-card">
          <h3>AES-256-GCM Optional Feed Credential Vault</h3>
          <p className="ct-text-xs ct-muted ct-mb-sm">
            All core feeds operate without API keys. Optional free keys (e.g. Abuse.ch Auth-Key or MaxMind License Key) are encrypted at rest and masked in API responses.
          </p>
          {isAdmin && (
            <form className="ct-form-inline ct-mb-sm" onSubmit={handleSaveSecret}>
              <select
                className="ct-select"
                value={secretKey}
                onChange={(e) => setSecretKey(e.target.value)}
              >
                <option value="abusech_auth_key">abusech_auth_key</option>
                <option value="maxmind_license_key">maxmind_license_key</option>
                <option value="cloudflare_radar_token">cloudflare_radar_token (DDoS data)</option>
              </select>
              <input
                required
                type="password"
                className="ct-input"
                placeholder="Enter secret token (encrypted at rest)"
                value={secretVal}
                onChange={(e) => setSecretVal(e.target.value)}
              />
              <button type="submit" className="ct-btn ct-btn--primary ct-btn--sm">
                <KeyRound size={14} /> Encrypt &amp; Store
              </button>
            </form>
          )}
          <ul className="ct-indicator-list">
            {settings.length === 0 ? (
              <li className="ct-muted ct-text-xs">No optional credentials configured (zero-key public mode active).</li>
            ) : (
              settings.map((s) => (
                <li key={s.key} className="ct-row-between">
                  <code>{s.key}</code>
                  <span className="ct-text-xs ct-muted">
                    {s.value} &bull; {formatTimestamp(s.updated_at)}
                  </span>
                </li>
              ))
            )}
          </ul>
        </section>

        <section className="ct-card">
          <h3>Role-Based Access Control (RBAC) Accounts ({users.length})</h3>
          {isAdmin && (
            <form className="ct-form-inline ct-mb-sm" onSubmit={handleCreateUser}>
              <input
                required
                className="ct-input"
                placeholder="Username"
                value={newUser.username}
                onChange={(e) => setNewUser({ ...newUser, username: e.target.value })}
              />
              <input
                required
                className="ct-input"
                placeholder="Display Name"
                value={newUser.display_name}
                onChange={(e) => setNewUser({ ...newUser, display_name: e.target.value })}
              />
              <select
                className="ct-select"
                value={newUser.role}
                onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}
              >
                <option value="admin">Admin</option>
                <option value="analyst">Analyst</option>
                <option value="viewer">Viewer</option>
              </select>
              <input
                required
                type="password"
                minLength={10}
                className="ct-input"
                placeholder="Password (min 10 chars)"
                value={newUser.password}
                onChange={(e) => setNewUser({ ...newUser, password: e.target.value })}
              />
              <button type="submit" className="ct-btn ct-btn--primary ct-btn--sm">
                <UserPlus size={14} /> Add User
              </button>
            </form>
          )}
          <DataTable
            caption="RBAC user accounts"
            rows={users}
            rowKey={(r) => r.id}
            columns={[
              {
                key: 'u',
                header: 'Username',
                render: (r) => <strong>{r.username}</strong>,
              },
              {
                key: 'd',
                header: 'Display Name',
                render: (r) => <span>{r.display_name}</span>,
              },
              {
                key: 'r',
                header: 'Role',
                render: (r) => <span className="ct-badge ct-badge--info">{r.role.toUpperCase()}</span>,
              },
              {
                key: 'l',
                header: 'Last Login',
                render: (r) => <span className="ct-text-xs">{formatTimestamp(r.last_login_at)}</span>,
              },
            ]}
          />
        </section>

        <section className="ct-card">
          <h3>Verified Database Backups ({backups.length})</h3>
          <DataTable
            caption="Verified SHA-256 database backups"
            rows={backups}
            rowKey={(r) => r.id}
            columns={[
              {
                key: 'ts',
                header: 'Created At',
                render: (r) => <span className="ct-text-xs">{formatTimestamp(r.created_at)}</span>,
              },
              {
                key: 'size',
                header: 'Size',
                render: (r) => <span>{formatBytes(r.size_bytes)}</span>,
              },
              {
                key: 'sha',
                header: 'Verified SHA-256',
                render: (r) => (
                  <code className="ct-text-xs" title={r.checksum_sha256}>
                    {r.checksum_sha256.slice(0, 14)}… ({r.verified_status})
                  </code>
                ),
              },
            ]}
          />
        </section>
      </div>
    </div>
  );
};
