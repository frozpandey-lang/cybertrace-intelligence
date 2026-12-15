import React, { useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  Cpu,
  FileSearch,
  FileText,
  Flag,
  Globe,
  LayoutDashboard,
  Lock,
  LogIn,
  LogOut,
  Network,
  Radio,
  RefreshCw,
  Search,
  Settings,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import {
  api,
  AUTH_EXPIRED_EVENT,
  clearAuthSession,
  getStoredToken,
  getStoredUser,
  setAuthSession,
} from './api';
import type {
  ConnectionRecord,
  LiveStreamMessage,
  MonitorHealthSnapshot,
  NavPageId,
  TimeFilterState,
  UserAccount,
} from './types';
import { IpInvestigationModal } from './components/IpInvestigationModal';
import { CountryDossierModal } from './components/CountryDossierModal';
import { LiveNetworkMonitoringPage } from './pages/LiveNetworkMonitoringPage';
import { ModalDialog } from './components/UiPrimitives';
import {
  GlobalOverviewPage,
} from './pages/OverviewAndLivePages';
import {
  AsnIntelligencePage,
  CountryIntelligencePage,
  GlobalThreatMapPage,
  IpIntelligencePage,
} from './pages/MapIpCountryAsnPages';
import {
  PacketAnalyzerPage,
  SecurityEventsPage,
  ThreatIntelligenceFeedsPage,
} from './pages/PacketFeedsEventsForensicsPages';
import { NetworkForensicsPage } from './pages/NetworkForensicsPage';
import { HistoricalAnalyticsPage } from './pages/HistoricalAnalyticsPage';
import {
  AuditLogsPage,
  ReportsPage,
  SynchronizationCenterPage,
  SystemSettingsPage,
} from './pages/SyncReportsAuditSettingsPages';

const NAV_ITEMS: Array<{ id: NavPageId; label: string; icon: React.ReactNode }> = [
  { id: 'overview', label: '1. Global Overview', icon: <LayoutDashboard size={16} /> },
  { id: 'live-monitor', label: '2. Live Monitoring (Global + PC)', icon: <Activity size={16} /> },
  { id: 'global-map', label: '3. Global Threat Map', icon: <Globe size={16} /> },
  { id: 'ip-intel', label: '4. IP Intelligence', icon: <Search size={16} /> },
  { id: 'country-intel', label: '5. Country Intelligence', icon: <Flag size={16} /> },
  { id: 'asn-intel', label: '6. ASN Intelligence', icon: <Network size={16} /> },
  { id: 'packet-analyzer', label: '7. Packet Analyzer', icon: <Cpu size={16} /> },
  { id: 'threat-feeds', label: '8. Threat Intel Feeds', icon: <Radio size={16} /> },
  { id: 'security-events', label: '9. Security Events', icon: <ShieldAlert size={16} /> },
  { id: 'network-forensics', label: '10. Network Forensics', icon: <FileSearch size={16} /> },
  { id: 'historical-analytics', label: '11. Historical Analytics', icon: <BarChart3 size={16} /> },
  { id: 'sync-center', label: '12. Synchronization Center', icon: <RefreshCw size={16} /> },
  { id: 'reports', label: '13. Reports', icon: <FileText size={16} /> },
  { id: 'audit-logs', label: '14. Audit Logs', icon: <Lock size={16} /> },
  { id: 'system-settings', label: '15. System Settings', icon: <Settings size={16} /> },
];

export const App: React.FC = () => {
  const [activePage, setActivePage] = useState<NavPageId>('overview');
  const [timeFilter, setTimeFilter] = useState<TimeFilterState>({ range: '24h' });
  const [investigateIp, setInvestigateIp] = useState<string | null>(null);
  const [quickIp, setQuickIp] = useState('');
  const [dossierIso, setDossierIso] = useState<string | null>(null);

  const [currentUser, setCurrentUser] = useState<UserAccount | null>(() => getStoredUser());
  const [loginOpen, setLoginOpen] = useState(() => !getStoredToken());
  const [loginUser, setLoginUser] = useState('admin');
  const [loginPass, setLoginPass] = useState('');
  const [loginError, setLoginError] = useState<string | null>(null);

  const [streamConnected, setStreamConnected] = useState(false);
  const [liveConnections, setLiveConnections] = useState<ConnectionRecord[]>([]);
  const [monitorHealth, setMonitorHealth] = useState<MonitorHealthSnapshot | null>(null);
  const [liveTick, setLiveTick] = useState(0);

  // Connect to Real-Time SSE telemetry broadcast
  useEffect(() => {
    let es: EventSource | null = null;
    let retryTimer: number | undefined;

    const connect = () => {
      const token = getStoredToken();
      if (!token) return; // the stream requires a session; reconnects after sign-in
      es = new EventSource(`/api/v1/stream/live?access_token=${encodeURIComponent(token)}`);
      es.onopen = () => setStreamConnected(true);
      es.addEventListener('telemetry', (evt) => {
        try {
          const msg = JSON.parse((evt as MessageEvent).data) as LiveStreamMessage;
          if (msg.event_kind === 'Connection') {
            setLiveConnections((prev) => [msg.payload, ...prev].slice(0, 180));
            setLiveTick((t) => t + 1);
          } else if (msg.event_kind === 'MonitorTelemetry') {
            setMonitorHealth(msg.payload);
          } else if (msg.event_kind === 'SyncStatus' || msg.event_kind === 'SecurityAlert') {
            setLiveTick((t) => t + 1);
          }
        } catch {
          // ignore malformed event
        }
      });
      es.onerror = () => {
        setStreamConnected(false);
        es?.close();
        retryTimer = window.setTimeout(connect, 4000);
      };
    };

    connect();
    if (getStoredToken()) api.getMonitorStatus().then(setMonitorHealth).catch(() => {});

    return () => {
      es?.close();
      if (retryTimer) window.clearTimeout(retryTimer);
    };
  }, [currentUser]);

  // An expired or invalid session makes every API call fail with 401: drop it and ask to sign in.
  useEffect(() => {
    const onExpired = () => {
      setCurrentUser(null);
      setStreamConnected(false);
      setLoginError('Your session expired or is invalid. Please sign in again.');
      setLoginOpen(true);
    };
    window.addEventListener(AUTH_EXPIRED_EVENT, onExpired);
    return () => window.removeEventListener(AUTH_EXPIRED_EVENT, onExpired);
  }, []);

  // Local no-password mode: if the server allows it, sign in automatically.
  useEffect(() => {
    if (getStoredToken()) return;
    api
      .localSession()
      .then((res) => {
        setAuthSession(res.token, res.user);
        setCurrentUser(res.user);
        setLoginError(null);
        setLoginOpen(false);
      })
      .catch(() => {
        // disabled on the server: keep the normal sign-in form
      });
  }, [currentUser]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError(null);
    try {
      const res = await api.login(loginUser, loginPass);
      setAuthSession(res.token, res.user);
      setCurrentUser(res.user);
      setLoginOpen(false);
    } catch (err) {
      setLoginError((err as Error).message);
    }
  };

  const handleQuickSearch = (e: React.FormEvent) => {
    e.preventDefault();
    if (quickIp.trim()) {
      setInvestigateIp(quickIp.trim());
    }
  };

  return (
    <div className="ct-shell">
      <aside className="ct-sidebar">
        <div className="ct-brand">
          <div className="ct-brand__logo">
            <Shield size={22} aria-hidden="true" />
          </div>
          <div>
            <div className="ct-brand__title">CYBERTRACE</div>
            <div className="ct-brand__sub">GLOBAL THREAT SOC v2.0</div>
          </div>
        </div>

        <nav className="ct-nav" aria-label="Primary SOC Navigation">
          {NAV_ITEMS.map((item) => {
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`ct-nav__item ${active ? 'is-active' : ''}`}
                aria-current={active ? 'page' : undefined}
                onClick={() => setActivePage(item.id)}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="ct-sidebar__footer">
          <div className="ct-stream-pill">
            <span
              className={`ct-dot ${streamConnected ? 'ct-dot--online' : 'ct-dot--offline'}`}
            />
            <span>{streamConnected ? 'SSE Telemetry Online' : 'Reconnecting Stream...'}</span>
          </div>
        </div>
      </aside>

      <div className="ct-main">
        <header className="ct-topbar">
          <form className="ct-global-search" onSubmit={handleQuickSearch}>
            <Search size={15} className="ct-muted" aria-hidden="true" />
            <input
              type="search"
              className="ct-global-search__input"
              placeholder="Quick Investigate IPv4 / IPv6 (e.g. 1.1.1.1, 8.8.8.8, 2606:4700::1111)..."
              value={quickIp}
              onChange={(e) => setQuickIp(e.target.value)}
              aria-label="Global IP investigation lookup"
            />
            <button type="submit" className="ct-btn ct-btn--xs ct-btn--primary">
              Investigate
            </button>
          </form>

          <div className="ct-topbar__right">
            {currentUser ? (
              <div className="ct-user-box">
                <span className="ct-badge ct-badge--info">
                  RBAC: {currentUser.role.toUpperCase()}
                </span>
                <span className="ct-text-sm">{currentUser.display_name}</span>
                <button
                  type="button"
                  className="ct-btn ct-btn--xs"
                  onClick={() => {
                    clearAuthSession();
                    setCurrentUser(null);
                    setLoginOpen(true);
                  }}
                >
                  <LogOut size={13} /> Sign Out
                </button>
              </div>
            ) : (
              <button
                type="button"
                className="ct-btn ct-btn--sm ct-btn--primary"
                onClick={() => setLoginOpen(true)}
              >
                <LogIn size={14} /> Operator RBAC Sign In
              </button>
            )}
          </div>
        </header>

        <main className="ct-content">
          {activePage === 'overview' && (
            <GlobalOverviewPage
              timeFilter={timeFilter}
              onTimeFilterChange={setTimeFilter}
              onNavigate={setActivePage}
              onInvestigateIp={setInvestigateIp}
              liveTick={liveTick}
            />
          )}
          {activePage === 'live-monitor' && (
            <LiveNetworkMonitoringPage
              liveConnections={liveConnections}
              monitorHealth={monitorHealth}
              onInvestigateIp={setInvestigateIp}
            />
          )}
          {activePage === 'global-map' && (
            <GlobalThreatMapPage
              timeFilter={timeFilter}
              onTimeFilterChange={setTimeFilter}
              onInvestigateIp={setInvestigateIp}
              onOpenCountryDossier={setDossierIso}
            />
          )}
          {activePage === 'ip-intel' && (
            <IpIntelligencePage onInvestigateIp={setInvestigateIp} />
          )}
          {activePage === 'country-intel' && (
            <CountryIntelligencePage
              timeFilter={timeFilter}
              onTimeFilterChange={setTimeFilter}
              onSelectCountryForIps={() => setActivePage('ip-intel')}
              onOpenCountryDossier={setDossierIso}
              onInvestigateIp={setInvestigateIp}
            />
          )}
          {activePage === 'asn-intel' && (
            <AsnIntelligencePage onSearchAsnInIps={() => setActivePage('ip-intel')} />
          )}
          {activePage === 'packet-analyzer' && (
            <PacketAnalyzerPage onInvestigateIp={setInvestigateIp} />
          )}
          {activePage === 'threat-feeds' && (
            <ThreatIntelligenceFeedsPage
              onInvestigateIp={setInvestigateIp}
              currentUser={currentUser}
            />
          )}
          {activePage === 'security-events' && (
            <SecurityEventsPage
              timeFilter={timeFilter}
              onTimeFilterChange={setTimeFilter}
              onInvestigateIp={setInvestigateIp}
              currentUser={currentUser}
            />
          )}
          {activePage === 'network-forensics' && (
            <NetworkForensicsPage
              timeFilter={timeFilter}
              onTimeFilterChange={setTimeFilter}
              onInvestigateIp={setInvestigateIp}
              currentUser={currentUser}
            />
          )}
          {activePage === 'historical-analytics' && (
            <HistoricalAnalyticsPage
              timeFilter={timeFilter}
              onTimeFilterChange={setTimeFilter}
              onInvestigateIp={setInvestigateIp}
              liveTick={liveTick}
              currentUser={currentUser}
            />
          )}
          {activePage === 'sync-center' && (
            <SynchronizationCenterPage currentUser={currentUser} liveTick={liveTick} />
          )}
          {activePage === 'reports' && <ReportsPage currentUser={currentUser} />}
          {activePage === 'audit-logs' && <AuditLogsPage />}
          {activePage === 'system-settings' && (
            <SystemSettingsPage currentUser={currentUser} />
          )}
        </main>
      </div>

      <CountryDossierModal
        iso={dossierIso}
        timeFilter={timeFilter}
        onClose={() => setDossierIso(null)}
        onInvestigateIp={setInvestigateIp}
      />

      <IpInvestigationModal
        ip={investigateIp}
        onClose={() => setInvestigateIp(null)}
        currentUser={currentUser}
        onPolicyChanged={() => setLiveTick((t) => t + 1)}
      />

      <ModalDialog
        open={loginOpen}
        onClose={() => setLoginOpen(false)}
        title="SOC Role-Based Access Control (RBAC) Sign In"
      >
        <form className="ct-form-stack" onSubmit={handleLogin}>
          {loginError && <div className="ct-error-banner">{loginError}</div>}
          <p className="ct-text-xs ct-muted">
            Sign in to view telemetry and unlock write/admin operations. On first start the server writes
            the administrator&apos;s password to <code>data/initial-admin-password.txt</code>; change it after
            signing in, then delete that file.
          </p>
          <label>
            <span>Username</span>
            <input
              required
              autoFocus
              className="ct-input"
              value={loginUser}
              onChange={(e) => setLoginUser(e.target.value)}
            />
          </label>
          <label>
            <span>Password</span>
            <input
              required
              type="password"
              className="ct-input"
              value={loginPass}
              onChange={(e) => setLoginPass(e.target.value)}
            />
          </label>
          <button type="submit" className="ct-btn ct-btn--primary">
            Authenticate Operator
          </button>
        </form>
      </ModalDialog>
    </div>
  );
};
