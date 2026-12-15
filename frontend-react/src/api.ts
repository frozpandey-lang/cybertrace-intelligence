import type {
  AnalyticsChartsPayload,
  AsnAnalyticsRow,
  AuditLogEntry,
  BackupRecord,
  ConnectionRecord,
  CountryActivity,
  GlobalLiveSnapshot,
  TraceSnapshot,
  AttackerListResponse,
  CountryLiveView,
  PacketCaptureSnapshot,
  GlobalCountriesSnapshot,
  AttackTypesSnapshot,
  DdosSnapshot,
  CountryLiveMonitor,
  LanSnapshot,
  LanSubnet,
  CountryProfile,
  IpExplorerPage,
  IpLiveView,
  AsnLiveView,
  AttackerDetail,
  RouteTrace,
  NmapStatus,
  ScanJob,
  CountryAnalyticsRow,
  GeneratedReport,
  IpInvestigationDetail,
  IpPolicy,
  IpRecord,
  MonitorHealthSnapshot,
  OverviewPayload,
  PacketSample,
  SecurityEvent,
  SyncRun,
  SyncSource,
  ThreatIndicator,
  ThroughputPoint,
  TimeFilterState,
  UserAccount,
  HostIdentity,
  HostTrafficSummary,
  PublicIpInfo,
  PcapAnalysis,
  PcapSummary,
} from './types';

export const AUTH_EXPIRED_EVENT = 'cybertrace:auth-expired';

const TOKEN_KEY = 'cybertrace_auth_token';
const USER_KEY = 'cybertrace_auth_user';

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function getStoredUser(): UserAccount | null {
  const raw = localStorage.getItem(USER_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as UserAccount;
  } catch {
    return null;
  }
}

export function setAuthSession(token: string, user: UserAccount): void {
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function clearAuthSession(): void {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

function buildTimeParams(tf?: TimeFilterState): URLSearchParams {
  const params = new URLSearchParams();
  if (!tf) return params;
  params.set('range', tf.range);
  if (tf.range === 'custom') {
    if (tf.since) params.set('since', new Date(tf.since).toISOString());
    if (tf.until) params.set('until', new Date(tf.until).toISOString());
  }
  return params;
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init?.headers || {});
  if (!headers.has('Content-Type') && init?.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const resp = await fetch(`/api/v1${path}`, {
    ...init,
    headers,
  });

  if (resp.status === 401 && path !== '/auth/login' && token) {
    clearAuthSession();
    window.dispatchEvent(new Event(AUTH_EXPIRED_EVENT));
  }

  if (!resp.ok) {
    let errMsg = `HTTP ${resp.status}`;
    try {
      const data = (await resp.json()) as { error?: string };
      if (data.error) errMsg = data.error;
    } catch {
      // ignore json parse error
    }
    throw new Error(errMsg);
  }
  return (await resp.json()) as T;
}

export const api = {
  login: (username: string, password: string) =>
    apiFetch<{ user: UserAccount; token: string }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),

  /** Password-less admin session; succeeds only when the server runs with CYBERTRACE_AUTH_DISABLED=1 on loopback. */
  localSession: () => apiFetch<{ user: UserAccount; token: string }>('/auth/local-session'),

  getHealth: () => apiFetch<Record<string, unknown>>('/health'),

  getOverview: (tf: TimeFilterState) => {
    const q = buildTimeParams(tf).toString();
    return apiFetch<OverviewPayload>(`/overview?${q}`);
  },

  getMonitorStatus: () => apiFetch<MonitorHealthSnapshot>('/monitor/status'),

  getCountryActivity: (iso: string, tf: TimeFilterState) => {
    const q = buildTimeParams(tf).toString();
    return apiFetch<CountryActivity>(`/countries/${encodeURIComponent(iso)}/activity?${q}`);
  },

  getGlobalLive: (afterBgp: number, afterAttack: number) =>
    apiFetch<GlobalLiveSnapshot>(`/global/live?after_bgp=${afterBgp}&after_attack=${afterAttack}`),

  listAttackers: (p: { search?: string; country?: string; category?: string; source?: string; asn?: number; only_seen?: boolean; sort?: string; limit?: number; offset?: number }) => {
    const qs = new URLSearchParams();
    Object.entries(p).forEach(([k, v]) => {
      if (v !== undefined && v !== '' && v !== false) qs.set(k, String(v));
    });
    return apiFetch<AttackerListResponse>(`/attackers?${qs.toString()}`);
  },
  getAttacker: (ip: string) => apiFetch<AttackerDetail>(`/attackers/${encodeURIComponent(ip)}`),
  getRouteTrace: (ip: string) => apiFetch<RouteTrace>(`/attackers/${encodeURIComponent(ip)}/trace`),
  nmapStatus: () => apiFetch<NmapStatus>('/scan/nmap/status'),
  listNmapScans: (ip?: string) => apiFetch<ScanJob[]>(`/scan/nmap${ip ? `?ip=${encodeURIComponent(ip)}` : ''}`),
  getNmapScan: (id: string) => apiFetch<ScanJob>(`/scan/nmap/${encodeURIComponent(id)}`),
  startNmapScan: (body: { target: string; profile: string; authorized: boolean }) =>
    apiFetch<ScanJob>('/scan/nmap', { method: 'POST', body: JSON.stringify(body) }),

  getGlobalPackets: (after: number) => apiFetch<PacketCaptureSnapshot>(`/global/packets?after=${after}`),
  getCountryProfile: (iso: string) => apiFetch<CountryProfile>(`/countries/${encodeURIComponent(iso)}/profile`),
  getCountryIps: (iso: string, cidr: string, page: number, onlyReported: boolean, rdns: boolean) =>
    apiFetch<IpExplorerPage>(
      `/countries/${encodeURIComponent(iso)}/ips?cidr=${encodeURIComponent(cidr)}&page=${page}&page_size=256&only_reported=${onlyReported}&rdns=${rdns}`,
    ),
  getLanDevices: () => apiFetch<LanSnapshot>('/lan/devices'),
  startLanScan: (cidr?: string) => apiFetch<{ ok: boolean; subnet: LanSubnet }>('/lan/scan', { method: 'POST', body: JSON.stringify({ cidr: cidr || null }) }),
  getLiveCountry: (iso: string, window: number, c: { attack: number; packet: number; bgp: number }) =>
    apiFetch<CountryLiveMonitor>(
      `/live/country/${encodeURIComponent(iso)}?window=${window}&after_attack=${c.attack}&after_packet=${c.packet}&after_bgp=${c.bgp}`,
    ),
  getGlobalDdos: () => apiFetch<DdosSnapshot>('/global/ddos'),
  getGlobalAttackTypes: () => apiFetch<AttackTypesSnapshot>('/global/attack-types'),
  getGlobalCountries: () => apiFetch<GlobalCountriesSnapshot>('/global/countries'),
  getGlobalCountry: (iso: string) => apiFetch<CountryLiveView>(`/global/country/${encodeURIComponent(iso)}`),
  getGlobalIp: (ip: string) => apiFetch<IpLiveView>(`/global/ip/${encodeURIComponent(ip)}`),
  getGlobalAsn: (asn: number) => apiFetch<AsnLiveView>(`/global/asn/${asn}`),

  getGlobalTrace: (iso: string, after: number) =>
    apiFetch<TraceSnapshot>(`/global/trace?iso=${encodeURIComponent(iso)}&after=${after}`),

  getMonitorThroughput: (seconds = 120) =>
    apiFetch<ThroughputPoint[]>(`/monitor/throughput?seconds=${seconds}`),

  listIps: (params: { search?: string; country?: string; reputation?: string; limit?: number }) => {
    const q = new URLSearchParams();
    if (params.search) q.set('search', params.search);
    if (params.country) q.set('country', params.country);
    if (params.reputation) q.set('reputation', params.reputation);
    if (params.limit) q.set('limit', String(params.limit));
    return apiFetch<IpRecord[]>(`/ips?${q.toString()}`);
  },

  investigateIp: (ip: string) =>
    apiFetch<IpInvestigationDetail>(`/ips/${encodeURIComponent(ip.trim())}`),

  getCountries: (tf: TimeFilterState) =>
    apiFetch<CountryAnalyticsRow[]>(`/countries?${buildTimeParams(tf).toString()}`),

  getGlobalMap: (tf: TimeFilterState) =>
    apiFetch<{
      range: string;
      attribution_disclaimer: string;
      countries: CountryAnalyticsRow[];
    }>(`/map/global?${buildTimeParams(tf).toString()}`),

  getAsns: () => apiFetch<AsnAnalyticsRow[]>('/asns'),

  getConnections: (params: {
    ip?: string;
    protocol?: string;
    country?: string;
    direction?: string;
    min_bytes?: number;
    suspicious_only?: boolean;
    tf?: TimeFilterState;
    limit?: number;
  }) => {
    const q = buildTimeParams(params.tf);
    if (params.ip) q.set('ip', params.ip);
    if (params.protocol) q.set('protocol', params.protocol);
    if (params.country) q.set('country', params.country);
    if (params.direction) q.set('direction', params.direction);
    if (params.min_bytes) q.set('min_bytes', String(params.min_bytes));
    if (params.suspicious_only) q.set('suspicious_only', 'true');
    if (params.limit) q.set('limit', String(params.limit));
    return apiFetch<ConnectionRecord[]>(`/connections?${q.toString()}`);
  },

  getForensicsHost: () => apiFetch<HostIdentity>('/forensics/host'),
  getHostTraffic: (tf: TimeFilterState) =>
    apiFetch<HostTrafficSummary>(`/forensics/host/traffic?${buildTimeParams(tf).toString()}`),
  lookupPublicIp: () => apiFetch<PublicIpInfo>('/forensics/public-ip', { method: 'POST' }),
  listPcapImports: () => apiFetch<PcapSummary[]>('/forensics/pcap'),
  getPcapImport: (id: string) => apiFetch<PcapAnalysis>(`/forensics/pcap/${encodeURIComponent(id)}`),
  importPcap: (file: File) =>
    file.arrayBuffer().then((buf) =>
      apiFetch<PcapAnalysis>(`/forensics/pcap?filename=${encodeURIComponent(file.name)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: buf,
      }),
    ),

  getPackets: (params: { protocol?: string; ip?: string; limit?: number }) => {
    const q = new URLSearchParams();
    if (params.protocol) q.set('protocol', params.protocol);
    if (params.ip) q.set('ip', params.ip);
    if (params.limit) q.set('limit', String(params.limit));
    return apiFetch<PacketSample[]>(`/packets?${q.toString()}`);
  },

  getFeedIndicators: (params: {
    query?: string;
    category?: string;
    source_id?: string;
    limit?: number;
  }) => {
    const q = new URLSearchParams();
    if (params.query) q.set('query', params.query);
    if (params.category) q.set('category', params.category);
    if (params.source_id) q.set('source_id', params.source_id);
    if (params.limit) q.set('limit', String(params.limit));
    return apiFetch<ThreatIndicator[]>(`/feeds/indicators?${q.toString()}`);
  },

  addCustomFeed: (body: {
    name: string;
    url: string;
    format: string;
    interval_seconds: number;
    attribution: string;
    license_notes: string;
  }) =>
    apiFetch<SyncSource>('/feeds/sources', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  getPolicies: () => apiFetch<IpPolicy[]>('/policies'),

  upsertPolicy: (body: { target: string; list_type: string; reason: string }) =>
    apiFetch<IpPolicy>('/policies', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  deletePolicy: (id: string) =>
    apiFetch<{ deleted: string }>(`/policies/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  getSecurityEvents: (params: {
    ip?: string;
    severity?: string;
    status?: string;
    tf?: TimeFilterState;
    limit?: number;
  }) => {
    const q = buildTimeParams(params.tf);
    if (params.ip) q.set('ip', params.ip);
    if (params.severity) q.set('severity', params.severity);
    if (params.status) q.set('status', params.status);
    if (params.limit) q.set('limit', String(params.limit));
    return apiFetch<SecurityEvent[]>(`/events?${q.toString()}`);
  },

  triageEvent: (id: string, body: { status: string; assigned_to?: string; resolution_notes?: string }) =>
    apiFetch<{ ok: boolean }>(`/events/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),

  getAnalyticsCharts: (tf: TimeFilterState) =>
    apiFetch<AnalyticsChartsPayload>(`/analytics/charts?${buildTimeParams(tf).toString()}`),

  runPythonAnalytics: () =>
    apiFetch<Record<string, unknown>>('/analytics/run', { method: 'POST' }),

  getSyncSources: () => apiFetch<SyncSource[]>('/sync/sources'),

  updateSyncSource: (id: string, body: { enabled: boolean; interval_seconds: number }) =>
    apiFetch<{ ok: boolean }>(`/sync/sources/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),

  getSyncRuns: () => apiFetch<SyncRun[]>('/sync/runs'),

  triggerSync: (id: string) =>
    apiFetch<{ dispatched: boolean }>(`/sync/trigger/${encodeURIComponent(id)}`, {
      method: 'POST',
    }),

  triggerAllSyncs: () =>
    apiFetch<{ dispatched_count: number }>('/sync/trigger-all', { method: 'POST' }),

  getReports: () => apiFetch<GeneratedReport[]>('/reports'),

  createReport: (body: {
    title: string;
    report_type: string;
    time_range: string;
    format: string;
  }) =>
    apiFetch<GeneratedReport>('/reports', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  getAuditLogs: () =>
    apiFetch<{
      chain_valid: boolean;
      total_verified: number;
      entries: AuditLogEntry[];
    }>('/audit'),

  verifyAuditChain: () =>
    apiFetch<{ chain_valid: boolean; verified_entries: number; verified_at: string }>(
      '/audit/verify',
    ),

  getSettings: () =>
    apiFetch<
      Array<{
        key: string;
        value: string;
        is_secret: boolean;
        updated_by: string;
        updated_at: string;
      }>
    >('/settings'),

  saveSetting: (body: { key: string; value: string; is_secret: boolean }) =>
    apiFetch<{ ok: boolean }>('/settings', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  getUsers: () => apiFetch<UserAccount[]>('/users'),

  createUser: (body: {
    username: string;
    display_name: string;
    role: string;
    password: string;
  }) =>
    apiFetch<UserAccount>('/users', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  getBackups: () => apiFetch<BackupRecord[]>('/backups'),

  createBackup: () => apiFetch<BackupRecord>('/backups', { method: 'POST' }),
};
