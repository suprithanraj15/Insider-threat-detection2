import { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from './AuthContext';
import EmployeeDashboardInsights from './EmployeeDashboardInsights';

const RISK_COLORS = { HIGH: '#991B1B', MEDIUM: '#92400E', LOW: '#166534' };
const RISK_BACKGROUNDS = { HIGH: '#FEE2E2', MEDIUM: '#FEF3C7', LOW: '#DCFCE7' };
const STATUS_COLORS = {
  OPEN: '#5B3FD6', INVESTIGATING: '#92400E',
  RESOLVED: '#166534', FALSE_POSITIVE: '#374151',
};
const STATUS_BACKGROUNDS = {
  OPEN: '#EDE9FE', INVESTIGATING: '#FEF3C7',
  RESOLVED: '#DCFCE7', FALSE_POSITIVE: '#E5E7EB',
};
const AGENT_LABELS = {
  rule: 'Rule Agent (XGBoost)',
  login: 'Login Agent',
  file: 'File Agent',
  device: 'Device Agent',
  network: 'Network Agent',
};
const LOGIN_AGENT_COLUMNS = [
  ['day', 'Date'],
  ['logon_events', 'Events'],
  ['logon_logins', 'Logins'],
  ['logon_logoffs', 'Logoffs'],
  ['after_hours_logons', 'After-hours logins'],
  ['login_agent_score', 'Agent score'],
  ['login_agent_status', 'Agent status'],
];

function StatCard({ label, value, color = '#6366f1', icon }) {
  return (
    <div style={{
      background: '#fff', borderRadius: '14px', padding: '20px 24px',
      boxShadow: '0 2px 12px rgba(0,0,0,0.06)', flex: '1', minWidth: '130px',
      borderLeft: `4px solid ${color}`,
    }}>
      <div style={{ fontSize: '24px', marginBottom: '4px' }}>{icon}</div>
      <div style={{ fontSize: '28px', fontWeight: '800', color: '#172033' }}>{value}</div>
      <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px' }}>{label}</div>
    </div>
  );
}

export default function EmployeeDashboard() {
  const { user, logout, authFetch } = useAuth();
  const navigate = useNavigate();
  const [profile, setProfile] = useState(null);
  const [stats, setStats] = useState(null);
  const [incidents, setIncidents] = useState([]);
  const [loginEvents, setLoginEvents] = useState([]);
  const [loginEventsNote, setLoginEventsNote] = useState('');
  const [loginEventsError, setLoginEventsError] = useState('');
  const [deviceNetworkEvents, setDeviceNetworkEvents] = useState([]);
  const [deviceNetworkEventsNote, setDeviceNetworkEventsNote] = useState('');
  const [deviceNetworkEventsError, setDeviceNetworkEventsError] = useState('');
  const [deviceNetworkEventsLoading, setDeviceNetworkEventsLoading] = useState(false);
  const [fileEvents, setFileEvents] = useState([]);
  const [fileEventsNote, setFileEventsNote] = useState('');
  const [fileEventsError, setFileEventsError] = useState('');
  const [fileEventsLoading, setFileEventsLoading] = useState(false);
  const [notifications, setNotifications] = useState([]);
  const [notificationError, setNotificationError] = useState('');
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [certAnalysis, setCertAnalysis] = useState(null);
  const [certLoading, setCertLoading] = useState(false);
  const [certAnalysisError, setCertAnalysisError] = useState('');
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState('dashboard');
  const [statusFilter, setStatusFilter] = useState('');
  const [error, setError] = useState('');

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      const deviceNetworkRequest = authFetch('/api/employee/device-network-events?limit=50')
        .catch(err => {
          setDeviceNetworkEventsError(`Unable to load device and network activity: ${err.message}`);
          return null;
        });
      const [profileRes, statsRes, incRes, loginRes, deviceNetworkRes] = await Promise.all([
        authFetch('/api/employee/profile'),
        authFetch('/api/employee/stats'),
        authFetch(`/api/employee/incidents?limit=100${statusFilter ? '&inc_status=' + statusFilter : ''}`),
        authFetch('/api/employee/login-events?limit=50'),
        deviceNetworkRequest,
      ]);
      if (profileRes.ok) setProfile(await profileRes.json());
      if (statsRes.ok) setStats(await statsRes.json());
      if (incRes.ok) {
        const d = await incRes.json();
        setIncidents(d.incidents || []);
      }
      if (loginRes.ok) {
        const d = await loginRes.json();
        setLoginEvents(d.events || []);
        setLoginEventsNote(d.note || '');
        setLoginEventsError('');
      } else {
        setLoginEventsError(`Unable to load login activity (HTTP ${loginRes.status}).`);
      }
      if (deviceNetworkRes?.ok) {
        const data = await deviceNetworkRes.json();
        setDeviceNetworkEvents(data.events || []);
        setDeviceNetworkEventsNote(data.note || '');
        setDeviceNetworkEventsError('');
      } else if (deviceNetworkRes) {
        setDeviceNetworkEventsError(
          `Unable to load device and network activity (HTTP ${deviceNetworkRes.status}).`,
        );
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
      setDeviceNetworkEventsLoading(false);
    }
  }, [authFetch, statusFilter]);

  useEffect(() => { loadData(); }, [loadData]);

  const loadDeviceNetworkEvents = useCallback(async () => {
    setDeviceNetworkEventsLoading(true);
    try {
      const response = await authFetch('/api/employee/device-network-events?limit=50');
      if (!response.ok) {
        throw new Error(`Unable to load device and network activity (HTTP ${response.status}).`);
      }
      const data = await response.json();
      setDeviceNetworkEvents(data.events || []);
      setDeviceNetworkEventsNote(data.note || '');
      setDeviceNetworkEventsError('');
    } catch (err) {
      setDeviceNetworkEventsError(err.message);
    } finally {
      setDeviceNetworkEventsLoading(false);
    }
  }, [authFetch]);

  useEffect(() => {
    if (profile?.account_type !== 'live') return undefined;
    const interval = window.setInterval(loadDeviceNetworkEvents, 30000);
    return () => window.clearInterval(interval);
  }, [profile?.account_type, loadDeviceNetworkEvents]);

  const loadFileEvents = useCallback(async () => {
    setFileEventsLoading(true);
    try {
      const response = await authFetch('/api/employee/file-events?limit=50');
      if (!response.ok) throw new Error(`Unable to load file activity (HTTP ${response.status}).`);
      const data = await response.json();
      setFileEvents(data.events || []);
      setFileEventsNote(data.note || '');
      setFileEventsError('');
    } catch (err) {
      setFileEventsError(err.message);
    } finally {
      setFileEventsLoading(false);
    }
  }, [authFetch]);

  useEffect(() => {
    if (profile?.account_type !== 'live') return undefined;
    loadFileEvents();
    const interval = window.setInterval(loadFileEvents, 30000);
    return () => window.clearInterval(interval);
  }, [profile?.account_type, loadFileEvents]);

  const loadNotifications = useCallback(async () => {
    const res = await authFetch('/api/employee/notifications?limit=50');
    if (!res.ok) throw new Error(`Unable to load admin updates (HTTP ${res.status}).`);
    const data = await res.json();
    setNotifications(data.notifications || []);
    setNotificationError('');
  }, [authFetch]);

  useEffect(() => {
    const refresh = () => loadNotifications().catch(err => setNotificationError(err.message));
    refresh();
    const interval = window.setInterval(refresh, 30000);
    return () => window.clearInterval(interval);
  }, [loadNotifications]);

  // Load CERT analysis when profile reveals account_type=cert
  useEffect(() => {
    if (profile?.account_type === 'cert' && !certAnalysis) {
      setCertLoading(true);
      authFetch('/api/employee/cert-analysis')
        .then(res => {
          if (!res.ok) throw new Error(`Unable to load historical analysis (HTTP ${res.status}).`);
          return res.json();
        })
        .then(data => { if (data) setCertAnalysis(data); })
        .catch(err => setCertAnalysisError(err.message))
        .finally(() => setCertLoading(false));
    }
  }, [profile, authFetch, certAnalysis]);

  async function openIncident(id) {
    try {
      const res = await authFetch(`/api/employee/incidents/${id}`);
      if (res.ok) { setSelectedIncident(await res.json()); setActiveTab('detail'); }
    } catch {}
  }

  function handleLogout() { logout(); navigate('/login'); }

  const isCert = profile?.account_type === 'cert';
  const loginHistory = certAnalysis?.agents?.login;
  const loginHistoryColumns = LOGIN_AGENT_COLUMNS.filter(([column]) =>
    loginHistory?.recent_days?.some(row => Object.prototype.hasOwnProperty.call(row, column))
  );

  const riskBadge = (level) => (
    <span style={{
      background: RISK_BACKGROUNDS[level] || '#E5E7EB', color: RISK_COLORS[level] || '#374151',
      padding: '3px 10px', borderRadius: '20px', fontSize: '11px', fontWeight: '700',
    }}>{level}</span>
  );
  const statusBadge = (s) => (
    <span style={{
      background: STATUS_BACKGROUNDS[s] || '#E5E7EB',
      color: STATUS_COLORS[s] || '#374151',
      padding: '3px 10px', borderRadius: '20px', fontSize: '11px', fontWeight: '700',
    }}>{s?.replace('_', ' ')}</span>
  );

  const typeBadge = (t) => {
    const isC = t === 'cert';
    return (
      <span style={{
        background: isC ? '#6366f120' : '#16a34a20',
        color: isC ? '#6366f1' : '#16a34a',
        padding: '3px 10px', borderRadius: '20px', fontSize: '11px', fontWeight: '700',
      }}>{isC ? 'CERT HISTORICAL' : 'LIVE'}</span>
    );
  };

  // Available tabs
  const tabs = [
    ['dashboard', '📊 My Dashboard'],
    ['incidents', '🚨 My Incidents'],
    ['notifications', `🔔 Admin Updates${notifications.length ? ` (${notifications.length})` : ''}`],
    ...(isCert ? [['cert-analysis', '🔬 Historical Analysis']] : []),
    ['profile', '👤 Profile'],
  ];

  return (
    <div className="employee-dashboard" style={{ minHeight: '100vh', background: '#F5F7FB', fontFamily: "'Inter', system-ui, sans-serif" }}>
      {/* Top Nav */}
      <nav style={{
        background: '#fff', borderBottom: '1px solid #E2E8F0',
        padding: '0 32px', display: 'flex', alignItems: 'center',
        height: '60px', boxShadow: '0 1px 4px rgba(0,0,0,0.05)',
      }}>
        <span style={{ fontSize: '20px', marginRight: '10px' }}>🛡️</span>
        <span style={{ fontWeight: '700', color: '#172033', fontSize: '16px' }}>Security Portal</span>
        {isCert && (
          <span style={{
            marginLeft: '12px', background: '#6366f115', color: '#6366f1',
            padding: '3px 10px', borderRadius: '8px', fontSize: '10px', fontWeight: '700',
            border: '1px solid #6366f130',
          }}>CERT HISTORICAL VIEW</span>
        )}
        <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: '16px' }}>
          <span style={{ color: '#64748b', fontSize: '13px' }}>👤 {profile?.full_name || user?.full_name || user?.username}</span>
          {typeBadge(profile?.account_type || 'live')}
          <button
            onClick={handleLogout}
            style={{
              background: 'none', border: '1px solid #E2E8F0', borderRadius: '8px',
              padding: '6px 14px', cursor: 'pointer', color: '#64748b', fontSize: '13px',
            }}
          >Logout</button>
        </div>
      </nav>

      <div style={{ maxWidth: '1200px', margin: '0 auto', padding: '32px 24px' }}>
        {/* Tab Nav */}
        <div style={{ display: 'flex', gap: '8px', marginBottom: '28px' }}>
          {tabs.map(([tab, label]) => (
            <button
              key={tab}
              onClick={() => { setActiveTab(tab); setSelectedIncident(null); }}
              style={{
                padding: '10px 20px', borderRadius: '10px', border: 'none',
                background: activeTab === tab ? '#6366f1' : '#fff',
                color: activeTab === tab ? '#fff' : '#64748b',
                fontWeight: '600', fontSize: '13px', cursor: 'pointer',
                boxShadow: activeTab === tab ? '0 4px 12px rgba(99,102,241,0.3)' : '0 1px 3px rgba(0,0,0,0.08)',
                transition: 'all 0.2s',
              }}
            >{label}</button>
          ))}
        </div>

        {loading && <div style={{ textAlign: 'center', color: '#64748b', padding: '40px' }}>Loading…</div>}
        {error && <div style={{ color: '#dc2626', padding: '12px', background: '#fef2f2', borderRadius: '10px', marginBottom: '20px' }}>⚠ {error}</div>}

        {/* ── DASHBOARD TAB ── */}
        {!loading && activeTab === 'dashboard' && (
          <>
            <div style={{ marginBottom: '28px' }}>
              <h2 style={{ color: '#172033', fontSize: '20px', fontWeight: '700', margin: '0 0 4px' }}>
                Welcome, {profile?.full_name || user?.full_name || user?.username}
              </h2>
              <p style={{ color: '#64748b', fontSize: '14px', margin: 0 }}>
                {isCert
                  ? `CMU CERT Historical Account · User ID: ${profile?.cert_user_id}`
                  : `Your personal security activity overview${profile?.employee_id ? ` · Employee ID: ${profile.employee_id}` : ''}`
                }
              </p>
            </div>

            {isCert && (
              <div style={{
                background: '#eff6ff', border: '1px solid #93c5fd', borderRadius: '12px',
                padding: '14px 20px', marginBottom: '20px', display: 'flex', alignItems: 'center', gap: '10px',
              }}>
                <span style={{ fontSize: '20px' }}>📋</span>
                <div>
                  <div style={{ fontWeight: '700', color: '#1e40af', fontSize: '13px' }}>CMU CERT Historical Analysis</div>
                  <div style={{ fontSize: '12px', color: '#3b82f6' }}>This dashboard shows historical analysis from the CMU CERT r4.1 dataset. This is NOT live monitoring data.</div>
                </div>
              </div>
            )}

            {stats && (
              <div style={{ display: 'flex', gap: '16px', flexWrap: 'wrap', marginBottom: '28px' }}>
                <StatCard label="My Alerts" value={stats.total_alerts ?? stats.total} icon="🛡️" color="#6366f1" />
                <StatCard label="Open Alerts" value={stats.open_alerts ?? stats.open} icon="🔴" color="#dc2626" />
                <StatCard label="Tracked Incidents" value={stats.total_incidents ?? 0} icon="📋" color="#6366f1" />
                <StatCard label="Open Incidents" value={stats.open_incidents ?? 0} icon="⭕" color="#dc2626" />
                <StatCard label="Under Review" value={stats.investigating_incidents ?? 0} icon="🔍" color="#d97706" />
                <StatCard label="Resolved Incidents" value={stats.resolved_incidents ?? 0} icon="✅" color="#16a34a" />
              </div>
            )}

            {!isCert && <EmployeeDashboardInsights />}

            {notifications.length > 0 && (
              <div role="status" style={{ background: '#eff6ff', border: '1px solid #93c5fd', borderRadius: '12px', padding: '16px 20px', marginBottom: '20px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '16px' }}>
                <div>
                  <strong style={{ color: '#1e40af', fontSize: '13px' }}>🔔 {notifications[0].title}</strong>
                  <div style={{ color: '#3b82f6', fontSize: '12px', marginTop: '4px' }}>{notifications[0].message}</div>
                </div>
                <button onClick={() => setActiveTab('notifications')} style={{ flexShrink: 0, border: '1px solid #93c5fd', background: '#fff', color: '#1d4ed8', borderRadius: '8px', padding: '7px 12px', cursor: 'pointer', fontSize: '12px', fontWeight: '600' }}>
                  View update
                </button>
              </div>
            )}

            {isCert ? (
              <section style={{ background: '#fff', borderRadius: '14px', boxShadow: '0 2px 12px rgba(0,0,0,0.06)', overflow: 'hidden', marginBottom: '24px' }}>
                <div style={{ padding: '20px 24px', borderBottom: '1px solid #E2E8F0' }}>
                  <h3 style={{ color: '#172033', margin: 0, fontWeight: '700' }}>Login Agent Activity</h3>
                  <p style={{ color: '#64748b', fontSize: '12px', margin: '5px 0 0' }}>
                    Historical daily login analysis for CERT user {profile?.cert_user_id}.
                  </p>
                </div>
                {certLoading && <div style={{ padding: '20px 24px', color: '#64748b', fontSize: '13px' }}>Loading Login Agent history…</div>}
                {certAnalysisError && <div style={{ padding: '16px 24px', color: '#dc2626', fontSize: '13px' }}>{certAnalysisError}</div>}
                {loginHistory?.error && <div style={{ padding: '16px 24px', color: '#dc2626', fontSize: '13px' }}>Login Agent data unavailable: {loginHistory.error}</div>}
                {!certLoading && !certAnalysisError && loginHistory && !loginHistory.error && loginHistoryColumns.length > 0 && (
                  <div style={{ overflowX: 'auto' }}>
                    <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                      <thead>
                        <tr style={{ background: '#F8FAFC' }}>
                          {loginHistoryColumns.map(([column, label]) => (
                            <th key={column} style={{ padding: '10px 14px', textAlign: 'left', color: '#64748b', fontWeight: '600', whiteSpace: 'nowrap' }}>{label}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {loginHistory.recent_days.slice(0, 5).map((row, index) => (
                          <tr key={`${row.day || 'day'}-${index}`} style={{ borderTop: '1px solid #F1F5F9' }}>
                            {loginHistoryColumns.map(([column]) => (
                              <td key={column} style={{ padding: '10px 14px', color: '#172033', whiteSpace: 'nowrap' }}>
                                {row[column] == null ? '—' : String(row[column])}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
                {!certLoading && !certAnalysisError && loginHistory && !loginHistory.error && loginHistoryColumns.length === 0 && (
                  <div style={{ padding: '20px 24px', color: '#64748b', fontSize: '13px' }}>No Login Agent records are available for this CERT user.</div>
                )}
              </section>
            ) : (
              <section style={{ background: '#fff', borderRadius: '14px', boxShadow: '0 2px 12px rgba(0,0,0,0.06)', overflow: 'hidden', marginBottom: '24px' }}>
                <div style={{ padding: '20px 24px', borderBottom: '1px solid #E2E8F0' }}>
                  <h3 style={{ color: '#172033', margin: 0, fontWeight: '700' }}>Recent Login Activity</h3>
                  <p style={{ color: '#64748b', fontSize: '12px', margin: '5px 0 0' }}>
                    Live Windows logon events (4624/4625), including routine activity that does not create an incident.
                  </p>
                </div>
                {loginEventsError && <div style={{ padding: '16px 24px', color: '#dc2626', fontSize: '13px' }}>{loginEventsError}</div>}
                {!loginEventsError && loginEvents.length === 0 && (
                  <div style={{ padding: '20px 24px', color: '#64748b', fontSize: '13px' }}>{loginEventsNote || 'No collected Windows logon events are available.'}</div>
                )}
                {!loginEventsError && loginEvents.length > 0 && (
                  <div style={{ overflowX: 'auto' }}>
                    <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                      <thead>
                        <tr style={{ background: '#F8FAFC' }}>
                          {['Time', 'Result', 'Host', 'Event ID'].map(label => (
                            <th key={label} style={{ padding: '10px 14px', textAlign: 'left', color: '#64748b', fontWeight: '600' }}>{label}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {loginEvents.slice(0, 10).map(event => (
                          <tr key={event.event_id} style={{ borderTop: '1px solid #F1F5F9' }}>
                            <td style={{ padding: '10px 14px', color: '#64748b', whiteSpace: 'nowrap' }}>
                              {event.event_timestamp ? new Date(event.event_timestamp).toLocaleString(undefined, { timeZone: 'Asia/Kolkata' }) : 'N/A'}
                            </td>
                            <td style={{ padding: '10px 14px', color: event.event_code === '4624' ? '#16a34a' : '#dc2626', fontWeight: '600' }}>{event.result}</td>
                            <td style={{ padding: '10px 14px', color: '#172033' }}>{event.host_name || '—'}</td>
                            <td style={{ padding: '10px 14px', color: '#64748b' }}>{event.event_code}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            )}

            {!isCert && (
              <section style={{ background: '#fff', borderRadius: '14px', boxShadow: '0 2px 12px rgba(0,0,0,0.06)', overflow: 'hidden', marginBottom: '24px' }}>
                <div style={{ padding: '20px 24px', borderBottom: '1px solid #E2E8F0', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px' }}>
                  <div>
                    <h3 style={{ color: '#172033', margin: 0, fontWeight: '700' }}>Recent Device &amp; Network Activity</h3>
                    <p style={{ color: '#64748b', fontSize: '12px', margin: '5px 0 0' }}>
                      Windows events attributed to your monitored account. Unattributed network events are not assigned to you.
                    </p>
                  </div>
                  <button
                    onClick={loadDeviceNetworkEvents}
                    disabled={deviceNetworkEventsLoading}
                    style={{ background: '#fff', border: '1px solid #E2E8F0', borderRadius: '8px', padding: '7px 12px', cursor: deviceNetworkEventsLoading ? 'wait' : 'pointer', color: '#475569', fontSize: '12px' }}
                  >
                    {deviceNetworkEventsLoading ? 'Refreshing…' : '↻ Refresh'}
                  </button>
                </div>
                {deviceNetworkEventsError && <div style={{ padding: '16px 24px', color: '#dc2626', fontSize: '13px' }}>{deviceNetworkEventsError}</div>}
                {!deviceNetworkEventsError && deviceNetworkEventsLoading && deviceNetworkEvents.length === 0 && (
                  <div style={{ padding: '20px 24px', color: '#64748b', fontSize: '13px' }}>Loading your device and network activity…</div>
                )}
                {!deviceNetworkEventsError && !deviceNetworkEventsLoading && deviceNetworkEvents.length === 0 && (
                  <div style={{ padding: '20px 24px', color: '#64748b', fontSize: '13px' }}>
                    {deviceNetworkEventsNote || 'No device or network events are available for your account yet.'}
                  </div>
                )}
                {deviceNetworkEvents.length > 0 && (
                  <div style={{ overflowX: 'auto' }}>
                    <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                      <thead>
                        <tr style={{ background: '#F8FAFC' }}>
                          {['Time', 'Type', 'Activity', 'Device / Network details', 'Risk'].map(label => (
                            <th key={label} style={{ padding: '10px 14px', textAlign: 'left', color: '#64748b', fontWeight: '600', whiteSpace: 'nowrap' }}>{label}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {deviceNetworkEvents.slice(0, 10).map(event => {
                          const details = event.details || {};
                          const isDevice = event.event_category === 'DEVICE_ACTIVITY';
                          const detailText = isDevice
                            ? [
                              details.device_vendor,
                              details.device_product,
                              details.device_description,
                              details.device_type,
                            ].filter(Boolean).join(' ') || 'Device details not included'
                            : [
                              details.application,
                              [details.source_address, details.source_port].filter(Boolean).join(':'),
                              [details.destination_address, details.destination_port].filter(Boolean).join(':'),
                            ].filter(Boolean).join(' · ') || 'Connection details not included';
                          const activity = isDevice
                            ? details.device_action || `Device event ${event.event_code || ''}`.trim()
                            : details.connection_action
                              || (event.event_category === 'NETWORK_BLOCKED' ? 'Blocked connection' : 'Permitted connection');
                          const category = isDevice
                            ? 'Device'
                            : event.event_category === 'NETWORK_BLOCKED' ? 'Network · Blocked' : 'Network · Permitted';
                          const risk = event.risk_level
                            ? `${event.risk_level}${event.risk_score == null ? '' : ` · ${Number(event.risk_score).toFixed(0)}`}`
                            : isDevice ? 'Not scored' : 'Telemetry only';

                          return (
                            <tr key={event.event_id} style={{ borderTop: '1px solid #F1F5F9' }}>
                              <td style={{ padding: '10px 14px', color: '#64748b', whiteSpace: 'nowrap' }}>
                                {event.event_timestamp ? new Date(event.event_timestamp).toLocaleString(undefined, { timeZone: 'Asia/Kolkata' }) : '—'}
                              </td>
                              <td style={{ padding: '10px 14px', color: '#172033' }}>{category}</td>
                              <td style={{ padding: '10px 14px', color: '#172033' }}>{activity}</td>
                              <td title={detailText} style={{ padding: '10px 14px', color: '#172033', maxWidth: '360px', whiteSpace: 'normal', overflowWrap: 'anywhere' }}>
                                {detailText}
                              </td>
                              <td style={{ padding: '10px 14px', color: '#64748b' }}>{risk}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            )}

            {!isCert && (
              <section style={{ background: '#fff', borderRadius: '14px', boxShadow: '0 2px 12px rgba(0,0,0,0.06)', overflow: 'hidden', marginBottom: '24px' }}>
                <div style={{ padding: '20px 24px', borderBottom: '1px solid #E2E8F0', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px' }}>
                  <div>
                    <h3 style={{ color: '#172033', margin: 0, fontWeight: '700' }}>Recent File Activity</h3>
                    <p style={{ color: '#64748b', fontSize: '12px', margin: '5px 0 0' }}>
                      Live file events attributed to your monitored Windows account.
                    </p>
                  </div>
                  <button
                    onClick={loadFileEvents}
                    disabled={fileEventsLoading}
                    style={{ background: '#fff', border: '1px solid #E2E8F0', borderRadius: '8px', padding: '7px 12px', cursor: fileEventsLoading ? 'wait' : 'pointer', color: '#475569', fontSize: '12px' }}
                  >
                    {fileEventsLoading ? 'Refreshing…' : '↻ Refresh'}
                  </button>
                </div>
                {fileEventsError && <div style={{ padding: '16px 24px', color: '#dc2626', fontSize: '13px' }}>{fileEventsError}</div>}
                {!fileEventsError && fileEventsLoading && fileEvents.length === 0 && (
                  <div style={{ padding: '20px 24px', color: '#64748b', fontSize: '13px' }}>Loading your file activity…</div>
                )}
                {!fileEventsError && !fileEventsLoading && fileEvents.length === 0 && (
                  <div style={{ padding: '20px 24px', color: '#64748b', fontSize: '13px' }}>
                    {fileEventsNote || 'No live file activity is available for your account yet.'}
                  </div>
                )}
                {fileEvents.length > 0 && (
                  <div style={{ overflowX: 'auto' }}>
                    <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                      <thead>
                        <tr style={{ background: '#F8FAFC' }}>
                          {['Time', 'Operation', 'File', 'Risk', 'Status'].map(label => (
                            <th key={label} style={{ padding: '10px 14px', textAlign: 'left', color: '#64748b', fontWeight: '600', whiteSpace: 'nowrap' }}>{label}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {fileEvents.slice(0, 10).map(event => (
                          <tr key={event.event_id} style={{ borderTop: '1px solid #F1F5F9' }}>
                            <td style={{ padding: '10px 14px', color: '#64748b', whiteSpace: 'nowrap' }}>
                              {event.event_timestamp ? new Date(event.event_timestamp).toLocaleString(undefined, { timeZone: 'Asia/Kolkata' }) : '—'}
                            </td>
                            <td style={{ padding: '10px 14px', color: '#172033' }}>{event.operation || 'File access'}</td>
                            <td title={event.file_path || ''} style={{ padding: '10px 14px', color: '#172033', maxWidth: '360px', whiteSpace: 'normal', overflowWrap: 'anywhere' }}>
                              {event.file_path || 'Path not included'}
                            </td>
                            <td style={{ padding: '10px 14px' }}>
                              {event.risk_level ? riskBadge(event.risk_level) : '—'}
                            </td>
                            <td style={{ padding: '10px 14px', color: event.processing_status === 'PENDING' ? '#d97706' : '#64748b' }}>
                              {event.processing_status || 'Pending'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            )}

            {stats && stats.total === 0 && (
              <div style={{
                background: '#fff', borderRadius: '14px', padding: '48px',
                textAlign: 'center', boxShadow: '0 2px 12px rgba(0,0,0,0.06)',
              }}>
                <div style={{ fontSize: '48px', marginBottom: '12px' }}>✅</div>
                <h3 style={{ color: '#172033', margin: '0 0 8px' }}>No Security Incidents</h3>
                <p style={{ color: '#64748b', margin: 0 }}>No incidents associated with your account have been detected.</p>
              </div>
            )}

            {incidents.length > 0 && (
              <div style={{ background: '#fff', borderRadius: '14px', boxShadow: '0 2px 12px rgba(0,0,0,0.06)', overflow: 'hidden' }}>
                <div style={{ padding: '20px 24px', borderBottom: '1px solid #E2E8F0' }}>
                  <h3 style={{ color: '#172033', margin: 0, fontWeight: '700' }}>Recent Incidents</h3>
                </div>
                <div className="employee-dashboard-table-wrap">
                <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                  <thead>
                    <tr style={{ background: '#F8FAFC' }}>
                      {['Date', 'Incident Type', 'Severity', 'Status', 'Action'].map(h => (
                        <th key={h} style={{ padding: '12px 20px', textAlign: 'left', fontSize: '12px', color: '#64748b', fontWeight: '600', borderBottom: '1px solid #E2E8F0' }}>{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {incidents.slice(0, 5).map((inc, i) => (
                      <tr key={inc.alert_id} style={{ borderBottom: i < 4 ? '1px solid #F1F5F9' : 'none' }}>
                        <td style={{ padding: '14px 20px', fontSize: '13px', color: '#64748b' }}>
                          {inc.detected_at ? new Date(inc.detected_at).toLocaleDateString(undefined, { timeZone: 'Asia/Kolkata' }) : 'N/A'}
                        </td>
                        <td style={{ padding: '14px 20px', fontSize: '13px', color: '#172033', fontWeight: '500' }}>
                          {inc.incident_type || inc.explanation?.slice(0, 40) || 'Security Event'}
                        </td>
                        <td style={{ padding: '14px 20px' }}>{riskBadge(inc.risk_level)}</td>
                        <td style={{ padding: '14px 20px' }}>{statusBadge(inc.status)}</td>
                        <td style={{ padding: '14px 20px' }}>
                          <button
                            onClick={() => openIncident(inc.alert_id)}
                            style={{
                              background: '#6366f110', color: '#6366f1', border: 'none',
                              borderRadius: '8px', padding: '6px 12px', cursor: 'pointer',
                              fontSize: '12px', fontWeight: '600',
                            }}
                          >View Details</button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                </div>
              </div>
            )}
          </>
        )}

        {/* ── INCIDENTS TAB ── */}
        {!loading && activeTab === 'incidents' && (
          <>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px' }}>
              <h2 style={{ color: '#172033', fontSize: '20px', fontWeight: '700', margin: 0 }}>My Security Incidents</h2>
              <select
                value={statusFilter}
                onChange={e => setStatusFilter(e.target.value)}
                style={{
                  padding: '8px 14px', borderRadius: '8px', border: '1px solid #E2E8F0',
                  background: '#fff', fontSize: '13px', color: '#172033',
                }}
              >
                <option value="">All Statuses</option>
                <option value="OPEN">Open</option>
                <option value="INVESTIGATING">Under Review</option>
                <option value="RESOLVED">Resolved</option>
                <option value="FALSE_POSITIVE">False Positive</option>
              </select>
            </div>

            {incidents.length === 0 ? (
              <div style={{ textAlign: 'center', color: '#64748b', padding: '48px' }}>No incidents found.</div>
            ) : (
              <div style={{ background: '#fff', borderRadius: '14px', boxShadow: '0 2px 12px rgba(0,0,0,0.06)', overflow: 'hidden' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                  <thead>
                    <tr style={{ background: '#F8FAFC' }}>
                      {['ID', 'Date', 'Incident', 'Severity', 'Score', 'Status', ''].map(h => (
                        <th key={h} style={{ padding: '12px 20px', textAlign: 'left', fontSize: '12px', color: '#64748b', fontWeight: '600', borderBottom: '1px solid #E2E8F0' }}>{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {incidents.map((inc, i) => (
                      <tr key={inc.alert_id} style={{ borderBottom: i < incidents.length - 1 ? '1px solid #F1F5F9' : 'none', transition: 'background 0.15s' }}
                          onMouseEnter={e => e.currentTarget.style.background = '#F8FAFC'}
                          onMouseLeave={e => e.currentTarget.style.background = 'transparent'}
                      >
                        <td style={{ padding: '14px 20px', fontSize: '12px', color: '#4B5563' }}>#{inc.alert_id}</td>
                        <td style={{ padding: '14px 20px', fontSize: '13px', color: '#64748b' }}>
                          {inc.detected_at ? new Date(inc.detected_at).toLocaleString(undefined, { timeZone: 'Asia/Kolkata' }) : 'N/A'}
                        </td>
                        <td style={{ padding: '14px 20px', fontSize: '13px', color: '#172033', fontWeight: '500', maxWidth: '220px' }}>
                          {inc.incident_type}
                          {inc.host_name && <div style={{ fontSize: '11px', color: '#4B5563', marginTop: '2px' }}>Host: {inc.host_name}</div>}
                        </td>
                        <td style={{ padding: '14px 20px' }}>{riskBadge(inc.risk_level)}</td>
                        <td style={{ padding: '14px 20px', fontWeight: '700', color: RISK_COLORS[inc.risk_level] || '#172033' }}>{inc.risk_score}</td>
                        <td style={{ padding: '14px 20px' }}>{statusBadge(inc.status)}</td>
                        <td style={{ padding: '14px 20px' }}>
                          <button
                            onClick={() => openIncident(inc.alert_id)}
                            style={{
                              background: '#6366f110', color: '#6366f1', border: 'none',
                              borderRadius: '8px', padding: '6px 12px', cursor: 'pointer', fontSize: '12px', fontWeight: '600',
                            }}
                          >Details</button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}

        {!loading && activeTab === 'notifications' && (
          <section style={{ background: '#fff', borderRadius: '14px', boxShadow: '0 2px 12px rgba(0,0,0,0.06)', overflow: 'hidden' }}>
            <div style={{ padding: '20px 24px', borderBottom: '1px solid #E2E8F0' }}>
              <h2 style={{ color: '#172033', margin: 0, fontSize: '20px', fontWeight: '700' }}>Admin Updates</h2>
              <p style={{ color: '#64748b', fontSize: '12px', margin: '5px 0 0' }}>Incident resolution messages are refreshed automatically.</p>
            </div>
            {notificationError && <div style={{ padding: '16px 24px', color: '#dc2626', fontSize: '13px' }}>{notificationError}</div>}
            {!notificationError && notifications.length === 0 && (
              <div style={{ padding: '36px 24px', textAlign: 'center', color: '#64748b', fontSize: '13px' }}>No incident resolution updates from your administrator yet.</div>
            )}
            {!notificationError && notifications.map(notification => (
              <div key={notification.notification_id} style={{ padding: '18px 24px', borderBottom: '1px solid #F1F5F9', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '16px' }}>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <strong style={{ color: '#172033', fontSize: '13px' }}>{notification.title}</strong>
                    <span style={{ background: '#DCFCE7', color: '#166534', padding: '2px 8px', borderRadius: '12px', fontSize: '10px', fontWeight: '700' }}>RESOLVED</span>
                    {riskBadge(notification.risk_level)}
                  </div>
                  <div style={{ color: '#475569', fontSize: '13px', marginTop: '6px' }}>{notification.message}</div>
                  <div style={{ color: '#4B5563', fontSize: '11px', marginTop: '5px' }}>
                    {notification.incident_type}{notification.event_code ? ` · Event ${notification.event_code}` : ''}
                    {notification.resolved_by ? ` · Resolved by ${notification.resolved_by}` : ''}
                    {notification.resolved_at ? ` · ${new Date(notification.resolved_at).toLocaleString(undefined, { timeZone: 'Asia/Kolkata' })}` : ''}
                  </div>
                </div>
                <button onClick={() => openIncident(notification.alert_id)} style={{ flexShrink: 0, background: '#6366f110', color: '#6366f1', border: 'none', borderRadius: '8px', padding: '7px 12px', cursor: 'pointer', fontSize: '12px', fontWeight: '600' }}>
                  View incident
                </button>
              </div>
            ))}
          </section>
        )}

        {/* ── CERT HISTORICAL ANALYSIS TAB ── */}
        {!loading && activeTab === 'cert-analysis' && isCert && (
          <>
            <div style={{ marginBottom: '20px' }}>
              <h2 style={{ color: '#172033', fontSize: '20px', fontWeight: '700', margin: '0 0 4px' }}>
                CERT Historical Analysis — {profile?.cert_user_id}
              </h2>
              <p style={{ color: '#64748b', fontSize: '13px', margin: 0 }}>
                CMU CERT r4.1 Dataset · {profile?.full_name} · This is NOT live monitoring data.
              </p>
            </div>

            <div style={{
              background: '#fffbeb', border: '1px solid #fcd34d', borderRadius: '12px',
              padding: '12px 20px', marginBottom: '20px', fontSize: '12px', color: '#92400e',
            }}>
              ⚠️ <strong>Historical Data Notice:</strong> All data shown below is from the CMU CERT Insider Threat r4.1 dataset (2009–2011). It represents research data from a simulated organization and does NOT reflect live monitoring.
            </div>

            {certLoading && <div style={{ textAlign: 'center', color: '#64748b', padding: '40px' }}>Loading historical analysis…</div>}

            {certAnalysis && (
              <>
                {/* Summary cards */}
                <div style={{ display: 'flex', gap: '16px', flexWrap: 'wrap', marginBottom: '28px' }}>
                  {Object.entries(certAnalysis.agents || {}).map(([name, data]) => (
                    <StatCard
                      key={name}
                      label={AGENT_LABELS[name] || name}
                      value={data.rows || 0}
                      icon={name === 'rule' ? '📊' : name === 'login' ? '🔑' : name === 'file' ? '📁' : name === 'device' ? '💾' : '🌐'}
                      color={data.total_flagged_days > 10 ? '#dc2626' : data.total_flagged_days > 0 ? '#d97706' : '#16a34a'}
                    />
                  ))}
                </div>

                {/* Per-agent analysis */}
                {Object.entries(certAnalysis.agents || {}).map(([name, data]) => (
                  <div key={name} style={{ background: '#fff', borderRadius: '14px', boxShadow: '0 2px 12px rgba(0,0,0,0.06)', marginBottom: '20px', overflow: 'hidden' }}>
                    <div style={{ padding: '16px 24px', borderBottom: '1px solid #E2E8F0', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <div>
                        <h3 style={{ margin: 0, color: '#172033', fontSize: '15px', fontWeight: '700' }}>
                          {AGENT_LABELS[name] || name}
                        </h3>
                        <span style={{ fontSize: '12px', color: '#64748b' }}>
                          {data.rows} days analyzed · {data.total_flagged_days || 0} flagged days
                        </span>
                      </div>
                      {data.total_flagged_days > 0 && (
                        <span style={{
                          background: data.total_flagged_days > 10 ? '#dc262620' : '#d9770620',
                          color: data.total_flagged_days > 10 ? '#dc2626' : '#d97706',
                          padding: '3px 10px', borderRadius: '20px', fontSize: '11px', fontWeight: '700',
                        }}>
                          {data.total_flagged_days} FLAGGED
                        </span>
                      )}
                    </div>

                    {data.risk_columns && data.risk_columns.length > 0 && (
                      <div style={{ padding: '12px 24px', background: '#F8FAFC', fontSize: '12px', color: '#64748b' }}>
                        <strong>Risk Indicators:</strong> {data.risk_columns.join(', ')}
                      </div>
                    )}

                    {data.recent_days && data.recent_days.length > 0 && (
                      <div style={{ overflowX: 'auto', maxHeight: '300px', overflowY: 'auto' }}>
                        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                          <thead>
                            <tr style={{ background: '#F8FAFC', position: 'sticky', top: 0 }}>
                              {Object.keys(data.recent_days[0]).slice(0, 10).map(col => (
                                <th key={col} style={{ padding: '8px 12px', textAlign: 'left', color: '#64748b', fontWeight: '600', borderBottom: '1px solid #E2E8F0', whiteSpace: 'nowrap' }}>
                                  {col.replace(/_/g, ' ')}
                                </th>
                              ))}
                            </tr>
                          </thead>
                          <tbody>
                            {data.recent_days.slice(0, 15).map((row, i) => (
                              <tr key={i} style={{ borderBottom: '1px solid #F1F5F9' }}>
                                {Object.values(row).slice(0, 10).map((val, j) => (
                                  <td key={j} style={{ padding: '6px 12px', color: '#172033', whiteSpace: 'nowrap' }}>
                                    {typeof val === 'number' ? (Number.isInteger(val) ? val : val.toFixed(3)) : String(val)}
                                  </td>
                                ))}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}

                    {data.error && (
                      <div style={{ padding: '16px 24px', color: '#dc2626', fontSize: '13px' }}>
                        Error: {data.error}
                      </div>
                    )}
                  </div>
                ))}
              </>
            )}
          </>
        )}

        {/* ── PROFILE TAB ── */}
        {!loading && activeTab === 'profile' && profile && (
          <div style={{ display: 'flex', gap: '24px' }}>
            <div style={{ flex: '1', background: '#fff', borderRadius: '14px', boxShadow: '0 2px 12px rgba(0,0,0,0.06)', padding: '28px' }}>
              <h2 style={{ color: '#172033', fontSize: '20px', fontWeight: '700', margin: '0 0 24px' }}>My Profile</h2>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '20px' }}>
                <ProfileField label="Full Name" value={profile.full_name} />
                <ProfileField label="Username" value={profile.username} mono />
                <ProfileField label="Email" value={profile.email} />
                <ProfileField label="Role" value={profile.role?.toUpperCase()} />
                <ProfileField label="Account Type" value={<span>{typeBadge(profile.account_type)}</span>} />
                <ProfileField label="Department" value={profile.department} />
                <ProfileField label="Job Role" value={profile.job_role} />
                {profile.account_type === 'live' && (
                  <>
                    <ProfileField label="Employee ID" value={profile.employee_id} mono />
                    <ProfileField label="Monitored Username" value={profile.monitored_username} mono />
                  </>
                )}
                {profile.account_type === 'cert' && (
                  <ProfileField label="CERT User ID" value={profile.cert_user_id} mono />
                )}
              </div>
            </div>

            {/* Quick stats */}
            {stats && (
              <div style={{ width: '280px', flexShrink: 0 }}>
                <div style={{ background: '#fff', borderRadius: '14px', boxShadow: '0 2px 12px rgba(0,0,0,0.06)', padding: '24px' }}>
                  <h3 style={{ color: '#172033', fontSize: '15px', fontWeight: '700', margin: '0 0 16px' }}>Security Summary</h3>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                    <SummaryRow label="Total Incidents" value={stats.total} />
                    <SummaryRow label="High Risk" value={stats.high} color="#dc2626" />
                    <SummaryRow label="Medium Risk" value={stats.medium} color="#d97706" />
                    <SummaryRow label="Low Risk" value={stats.low} color="#16a34a" />
                    <SummaryRow label="Open" value={stats.open} color="#6366f1" />
                    <SummaryRow label="Resolved" value={stats.resolved} color="#16a34a" />
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* ── INCIDENT DETAIL ── */}
        {activeTab === 'detail' && selectedIncident && (
          <>
            <button
              onClick={() => { setActiveTab('incidents'); setSelectedIncident(null); }}
              style={{
                background: '#fff', border: '1px solid #E2E8F0', borderRadius: '8px',
                padding: '8px 16px', cursor: 'pointer', marginBottom: '20px',
                color: '#6366f1', fontSize: '13px', fontWeight: '600',
              }}
            >← Back to Incidents</button>

            <div style={{ background: '#fff', borderRadius: '14px', boxShadow: '0 2px 12px rgba(0,0,0,0.06)', overflow: 'hidden' }}>
              <div style={{ padding: '24px 28px', borderBottom: '1px solid #E2E8F0', display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                <div>
                  <h2 style={{ color: '#172033', margin: '0 0 6px', fontSize: '18px', fontWeight: '700' }}>
                    Incident #{selectedIncident.alert_id}
                  </h2>
                  <p style={{ color: '#64748b', margin: 0, fontSize: '13px' }}>
                    Detected: {selectedIncident.detected_at ? new Date(selectedIncident.detected_at).toLocaleString(undefined, { timeZone: 'Asia/Kolkata' }) : 'N/A'}
                  </p>
                </div>
                <div style={{ display: 'flex', gap: '10px' }}>
                  {riskBadge(selectedIncident.risk_level)}
                  {statusBadge(selectedIncident.status)}
                </div>
              </div>

              <div style={{ padding: '28px', display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '20px' }}>
                <Section title="Event Information">
                  <Field label="Incident Type" value={selectedIncident.incident_type} />
                  <Field label="Event Code" value={selectedIncident.event_code} />
                  <Field label="Host" value={selectedIncident.host_name} />
                  <Field label="Source" value={selectedIncident.event_source} />
                  <Field label="Timestamp" value={selectedIncident.event_timestamp ? new Date(selectedIncident.event_timestamp).toLocaleString(undefined, { timeZone: 'Asia/Kolkata' }) : null} />
                </Section>

                <Section title="Risk Assessment">
                  <Field label="Risk Score" value={selectedIncident.risk_score} />
                  <Field label="Risk Level" value={selectedIncident.risk_level} />
                  <Field label="Priority" value={selectedIncident.priority} />
                  <Field label="Detection Reason" value={selectedIncident.explanation} />
                </Section>

                {selectedIncident.recommended_action && (
                  <div style={{ gridColumn: '1 / -1' }}>
                    <Section title="Recommended Action">
                      <p style={{ margin: 0, color: '#172033', fontSize: '13px', lineHeight: '1.6' }}>
                        {selectedIncident.recommended_action}
                      </p>
                    </Section>
                  </div>
                )}

                {selectedIncident.resolution && (
                  <div style={{ gridColumn: '1 / -1' }}>
                    <div style={{
                      background: '#f0fdf4', border: '1px solid #bbf7d0',
                      borderRadius: '12px', padding: '20px 24px',
                    }}>
                      <h4 style={{ color: '#15803d', margin: '0 0 16px', fontSize: '14px', fontWeight: '700' }}>
                        ✅ Investigation Complete
                      </h4>
                      <Field label="Decision" value={selectedIncident.resolution.decision} />
                      <Field label="Resolution Date" value={selectedIncident.resolution.resolved_at ? new Date(selectedIncident.resolution.resolved_at).toLocaleString(undefined, { timeZone: 'Asia/Kolkata' }) : null} />
                      <Field label="Resolved By" value={selectedIncident.resolution.resolved_by} />
                      {selectedIncident.resolution.employee_comment && (
                        <div style={{ marginTop: '12px' }}>
                          <label style={{ fontSize: '12px', color: '#64748b', fontWeight: '600' }}>Administrator Comment:</label>
                          <div style={{
                            marginTop: '6px', padding: '12px 16px',
                            background: '#fff', borderRadius: '8px', border: '1px solid #bbf7d0',
                            color: '#172033', fontSize: '13px', lineHeight: '1.6',
                          }}>
                            {selectedIncident.resolution.employee_comment}
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function Section({ title, children }) {
  return (
    <div style={{ background: '#F8FAFC', borderRadius: '12px', padding: '16px 20px' }}>
      <h4 style={{ color: '#172033', margin: '0 0 14px', fontSize: '13px', fontWeight: '700', textTransform: 'uppercase', letterSpacing: '0.5px' }}>{title}</h4>
      <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>{children}</div>
    </div>
  );
}

function Field({ label, value }) {
  return (
    <div>
      <span style={{ fontSize: '11px', color: '#4B5563', fontWeight: '600', display: 'block', marginBottom: '2px' }}>{label}</span>
      <span style={{ fontSize: '13px', color: value ? '#172033' : '#4B5563', fontWeight: value ? '500' : '400' }}>
        {value ?? 'Not available'}
      </span>
    </div>
  );
}

function ProfileField({ label, value, mono }) {
  return (
    <div>
      <div style={{ fontSize: '11px', color: '#4B5563', fontWeight: '600', marginBottom: '4px', textTransform: 'uppercase', letterSpacing: '0.5px' }}>{label}</div>
      <div style={{ fontSize: '14px', color: value ? '#172033' : '#4B5563', fontWeight: '500', fontFamily: mono ? 'monospace' : 'inherit' }}>
        {value ?? '—'}
      </div>
    </div>
  );
}

function SummaryRow({ label, value, color = '#172033' }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
      <span style={{ fontSize: '13px', color: '#64748b' }}>{label}</span>
      <span style={{ fontSize: '16px', fontWeight: '800', color }}>{value}</span>
    </div>
  );
}
