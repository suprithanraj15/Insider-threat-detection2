import { useCallback, useEffect, useRef, useState } from 'react';
import { useAuth } from './AuthContext';
import './AdminUserIntelligence.css';

const LEVELS = ['HIGH', 'MEDIUM', 'LOW'];
const STATUSES = ['OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'];
const AGENTS = [
  ['rule', 'Rule Agent'],
  ['login', 'Login Agent'],
  ['file', 'File Agent'],
  ['device', 'Device Agent'],
  ['network', 'Network Agent'],
];

function scoreLinePath(rows, x, yForScore) {
  let drawing = false;
  return rows.map((row, index) => {
    if (row.score == null) {
      drawing = false;
      return '';
    }
    const command = drawing ? 'L' : 'M';
    drawing = true;
    return `${command}${x(index)},${yForScore(row.score)}`;
  }).filter(Boolean).join(' ');
}

function formattedDate(value, dateOnly = false) {
  if (!value) return '—';
  return new Date(value).toLocaleString(undefined, dateOnly
    ? { year: 'numeric', month: 'short', day: 'numeric', timeZone: 'Asia/Kolkata' }
    : { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'Asia/Kolkata' });
}

const RISK_COLORS = { HIGH: '#dc2626', MEDIUM: '#d97706', LOW: '#16a34a' };

function RiskDistributionBars({ distribution, emptyMessage }) {
  const total = Object.values(distribution || {}).reduce((sum, count) => sum + (Number(count) || 0), 0);
  if (!total) return <p className="intel-empty">{emptyMessage || 'No assessed risk records are available.'}</p>;
  return (
    <div className="intel-risk-distribution">
      {LEVELS.map(level => {
        const count = Number(distribution?.[level] ?? 0);
        const pct = total ? ((count / total) * 100).toFixed(1) : '0.0';
        return (
          <div className="intel-risk-row" key={level}>
            <span className="intel-risk-label" style={{ color: RISK_COLORS[level] }}>{level}</span>
            <div className="intel-risk-track">
              <span style={{ width: `${(count / total) * 100}%`, background: RISK_COLORS[level] }} />
            </div>
            <strong>{count} <small>({pct}%)</small></strong>
          </div>
        );
      })}
    </div>
  );
}

function HourlyActivityBars({ rows = [] }) {
  if (!rows?.length) return <p className="intel-empty">No hourly activity records are available.</p>;
  const max = Math.max(1, ...rows.map(r => r.count ?? 0));
  const total = rows.reduce((sum, r) => sum + (r.count ?? 0), 0);
  if (!total) return <p className="intel-empty">No attributed events recorded in the last 30 days.</p>;
  return (
    <div className="intel-hourly-bars" role="img" aria-label="Activity by hour in Asia/Kolkata">
      {rows.map(item => {
        const isWorkHour = item.hour >= 9 && item.hour < 18;
        return (
          <div className="intel-hourly-bar-item" key={item.hour}>
            <div
              className={`intel-hourly-bar ${isWorkHour ? 'work' : 'off'}`}
              style={{ height: `${Math.max(3, ((item.count ?? 0) / max) * 76)}px` }}
              title={`${String(item.hour).padStart(2, '0')}:00 IST (${isWorkHour ? 'Work hours' : 'Off-hours'}): ${item.count} event(s)`}
            />
            <span>{item.hour % 3 === 0 ? String(item.hour).padStart(2, '0') : ''}</span>
          </div>
        );
      })}
    </div>
  );
}

function EmployeeProfileCard({ profile }) {
  if (!profile) return null;
  const accountIdentity = [
    profile.username,
    profile.account_type ? String(profile.account_type).toUpperCase() : null,
  ].filter(Boolean).join(' · ');

  return (
    <article className="intel-card intel-profile-card">
      <div className="intel-card-heading">
        <div>
          <h3>Employee Profile</h3>
          <p>Verified account identity and organizational attributes</p>
        </div>
        <span className={`intel-agent-status ${profile.is_active === false ? 'processing-error' : ''}`}>
          {profile.is_active === false ? 'INACTIVE' : 'ACTIVE ACCOUNT'}
        </span>
      </div>
      <div className="intel-profile-grid">
        <div className="intel-profile-field">
          <span>Full Name</span>
          <strong>{profile.full_name || profile.username || 'Unavailable'}</strong>
        </div>
        <div className="intel-profile-field">
          <span>Employee ID</span>
          <strong>{profile.employee_id || 'Unavailable'}</strong>
        </div>
        <div className="intel-profile-field">
          <span>Department</span>
          <strong>{profile.department || 'Unavailable'}</strong>
        </div>
        <div className="intel-profile-field">
          <span>Job Role</span>
          <strong>{profile.job_role || 'Unavailable'}</strong>
        </div>
        <div className="intel-profile-field">
          <span>Account Identity</span>
          <strong>{accountIdentity || 'Unavailable'}</strong>
        </div>
        <div className="intel-profile-field">
          <span>Monitored Windows Account</span>
          <strong>{profile.monitored_username || 'Not linked'}</strong>
        </div>
        <div className="intel-profile-field">
          <span>Mapped CERT User ID</span>
          <strong>{profile.cert_user_id || 'Not mapped'}</strong>
        </div>
        <div className="intel-profile-field">
          <span>Supervisor</span>
          <strong>{profile.supervisor || 'Unavailable'}</strong>
        </div>
      </div>
    </article>
  );
}

function TrendChart({ rows = [] }) {
  const width = 780;
  const height = 250;
  const left = 44;
  const right = 42;
  const top = 18;
  const bottom = 38;
  const chartWidth = width - left - right;
  const chartHeight = height - top - bottom;
  const maxAlerts = Math.max(1, ...rows.map(row => row.alert_count ?? 0));
  const x = index => left + (rows.length <= 1 ? chartWidth / 2 : (index / (rows.length - 1)) * chartWidth);
  const scoreY = score => top + chartHeight - (score / 100) * chartHeight;
  const alertY = count => top + chartHeight - (count / maxAlerts) * chartHeight;
  const scorePath = scoreLinePath(rows, x, scoreY);
  const alertPath = rows
    .map((row, index) => `${index ? 'L' : 'M'}${x(index)},${alertY(row.alert_count ?? 0)}`)
    .join(' ');

  if (!rows.length) return <p className="intel-empty">No daily risk data is available.</p>;
  return (
    <div className="intel-chart-scroll">
      <svg viewBox={`0 0 ${width} ${height}`} className="intel-trend-chart" role="img" aria-label="Thirty-day employee risk score and alerts">
        {[0, 25, 50, 75, 100].map(value => (
          <g key={value}>
            <line x1={left} x2={width - right} y1={scoreY(value)} y2={scoreY(value)} className="intel-grid-line" />
            <text x={left - 8} y={scoreY(value) + 4} textAnchor="end" className="intel-axis-label">{value}</text>
          </g>
        ))}
        <path d={scorePath} className="intel-score-line" />
        <path d={alertPath} className="intel-alert-line" />
        {rows.map((row, index) => (
          <g key={row.date}>
            {row.score != null && (
              <circle cx={x(index)} cy={scoreY(row.score)} r="3.5" className="intel-score-point">
                <title>{`${row.date} · Score ${Number(row.score).toFixed(1)} · ${row.alert_count} alerts`}</title>
              </circle>
            )}
            <circle cx={x(index)} cy={alertY(row.alert_count ?? 0)} r="2.5" className="intel-alert-point">
              <title>{`${row.date} · Score ${row.score == null ? 'unavailable' : Number(row.score).toFixed(1)} · ${row.alert_count} alerts`}</title>
            </circle>
            {index % 5 === 0 && (
              <text x={x(index)} y={height - 12} textAnchor="middle" className="intel-axis-label">
                {new Date(`${row.date}T00:00:00Z`).toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'Asia/Kolkata' })}
              </text>
            )}
          </g>
        ))}
        <text x={width - right + 8} y={top + 5} className="intel-axis-label">Alerts</text>
      </svg>
      <div className="intel-legend"><span><i />Daily mean risk score</span><span><i />Alerts (right scale)</span></div>
    </div>
  );
}

function Metric({ label, value, note, tone }) {
  return (
    <article className={`intel-metric ${tone || ''}`}>
      <span>{label}</span>
      <strong>{value == null || value === '' ? 'Data unavailable' : value}</strong>
      {note && <small>{note}</small>}
    </article>
  );
}

function Indicator({ label, data }) {
  const value = data?.status === 'insufficient_data' || data?.value == null
    ? 'Insufficient data'
    : `${data.value}%`;
  return (
    <div className="intel-indicator" title={data?.calculation || ''}>
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{data?.calculation || 'No calculation available.'}</small>
    </div>
  );
}

function statusClass(status) {
  return String(status || 'NO MATCHING USER')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');
}

function AgentFindings({ agents }) {
  return (
    <article className="intel-card">
      <div className="intel-card-heading">
        <div><h3>Five-Agent Findings</h3><p>Historical CERT results and live Windows outputs are kept separate.</p></div>
      </div>
      <div className="intel-agent-list">
        {AGENTS.map(([key, label]) => {
          const agent = agents?.[key];
          return (
            <section className="intel-agent" key={key}>
              <div>
                <strong>{label}</strong>
                <span className={`intel-agent-status ${statusClass(agent?.status)}`}>
                  {agent?.status || 'NO MATCHING USER'}
                </span>
              </div>
              {(agent?.sources || []).map((source, sourceIndex) => (
                <div className="intel-agent-source" key={`${key}-${source.classification}-${sourceIndex}`}>
                  <div>
                    <strong>{source.classification}</strong>
                    <span className={`intel-agent-status ${statusClass(source.status)}`}>{source.status}</span>
                  </div>
                  <p>{source.source}</p>
                  {source.reason && <small>{source.reason}</small>}
                  {source.finding_count != null && (
                    <small>
                      {source.shown_findings != null && source.shown_findings < source.finding_count
                        ? `Showing ${source.shown_findings} of ${source.finding_count} actual finding(s).`
                        : `${source.finding_count} actual finding(s).`}
                    </small>
                  )}
                  {source.observed_event_count != null && (
                    <small>
                      {source.observed_event_count} related events observed in the last {source.event_window_days} days; these are not agent findings.
                    </small>
                  )}
                  {source.record_count != null && (
                    <small>{source.record_count} user-day records matched.</small>
                  )}
                  {source.date_range && (
                    <small>
                      Data dates: {source.date_range.start} – {source.date_range.end}
                    </small>
                  )}
                  {source.missing_features?.length > 0 && (
                    <small>
                      Unavailable features: {source.missing_features.join(', ')}
                    </small>
                  )}
                  {source.unattributed_host_telemetry && (
                    <small>
                      Host unattributed WFP telemetry (30d): {Number(source.unattributed_host_telemetry.total_unattributed_30d || 0).toLocaleString()} events ({Number(source.unattributed_host_telemetry.blocked_count_30d || 0).toLocaleString()} blocked, {Number(source.unattributed_host_telemetry.permitted_count_30d || 0).toLocaleString()} permitted).
                    </small>
                  )}
                  {source.findings?.length > 0 && (
                    <details className="intel-agent-findings">
                      <summary>View actual findings and evidence</summary>
                      {source.findings.map((finding, findingIndex) => (
                        <div className="intel-agent-finding" key={`${finding.date || finding.timestamp}-${findingIndex}`}>
                          <strong>
                            {finding.date
                              ? formattedDate(finding.date, true)
                              : formattedDate(finding.timestamp)}
                            {' · '}
                            {finding.score != null
                              ? `Score ${Number(finding.score).toFixed(1)}`
                              : finding.risk_score != null
                                ? `Risk ${Number(finding.risk_score).toFixed(1)}`
                                : 'Score unavailable'}
                          </strong>
                          {(finding.status || finding.prediction != null || finding.risk_level || finding.priority) && (
                            <span>
                              {[
                                finding.status || finding.risk_level || (finding.prediction === true ? 'Triggered' : null),
                                finding.risk_level && finding.status && finding.risk_level !== finding.status ? `Risk ${finding.risk_level}` : null,
                                finding.priority ? `Priority ${finding.priority}` : null,
                                finding.prediction === true ? 'triggered' : null,
                              ].filter(Boolean).join(' · ')}
                            </span>
                          )}
                          {finding.description && <p>{finding.description}</p>}
                          {finding.evidence && Object.keys(finding.evidence).length > 0 && (
                            <pre>{JSON.stringify(finding.evidence, null, 2)}</pre>
                          )}
                        </div>
                      ))}
                    </details>
                  )}
                </div>
              ))}
            </section>
          );
        })}
      </div>
    </article>
  );
}

export default function AdminUserIntelligence({ onOpenIncident, initialEmployeeId }) {
  const { authFetch } = useAuth();
  const [employees, setEmployees] = useState([]);
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState('');
  const [intelligence, setIntelligence] = useState(null);
  const [threats, setThreats] = useState([]);
  const [threatTotal, setThreatTotal] = useState(0);
  const [incidents, setIncidents] = useState([]);
  const [incidentTotal, setIncidentTotal] = useState(0);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [source, setSource] = useState('');
  const [offset, setOffset] = useState(0);
  const [incidentOffset, setIncidentOffset] = useState(0);
  const [timelineOffset, setTimelineOffset] = useState(0);
  const [loadingEmployees, setLoadingEmployees] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [error, setError] = useState('');
  const requestId = useRef(0);
  const pageSize = 100;

  useEffect(() => {
    if (initialEmployeeId != null) {
      setSelectedId(String(initialEmployeeId));
      setIntelligence(null);
      setThreats([]);
      setIncidents([]);
    }
  }, [initialEmployeeId]);

  const loadEmployees = useCallback(async (query = '') => {
    try {
      const params = new URLSearchParams({ limit: '500' });
      if (query.trim()) params.set('search', query.trim());
      const response = await authFetch(`/api/admin/employees?${params}`);
      if (!response.ok) throw new Error(`Employee search failed (HTTP ${response.status}).`);
      const result = await response.json();
      setEmployees(result.employees || []);
      setError('');
    } catch (loadError) {
      setError(loadError.message);
    } finally {
      setLoadingEmployees(false);
    }
  }, [authFetch]);

  useEffect(() => {
    const timer = window.setTimeout(() => loadEmployees(search), search ? 250 : 0);
    return () => window.clearTimeout(timer);
  }, [loadEmployees, search]);

  const loadSelectedEmployee = useCallback(async () => {
    if (!selectedId) return;
    const currentRequest = ++requestId.current;
    setLoadingDetail(true);
    setError('');
    const params = new URLSearchParams({ limit: String(pageSize), offset: String(offset) });
    const incidentParams = new URLSearchParams({
      limit: String(pageSize),
      offset: String(incidentOffset),
    });
    const timelineParams = new URLSearchParams({
      limit: String(pageSize),
      offset: String(timelineOffset),
    });
    if (severity) params.set('severity', severity);
    if (status) params.set('alert_status', status);
    if (dateFrom) params.set('date_from', dateFrom);
    if (dateTo) params.set('date_to', dateTo);
    if (source.trim()) params.set('source', source.trim());
    try {
      const [intelResponse, threatsResponse, incidentsResponse] = await Promise.all([
        authFetch(`/api/admin/employees/${selectedId}/intelligence?${timelineParams}`),
        authFetch(`/api/admin/employees/${selectedId}/threats?${params}`),
        authFetch(`/api/admin/employees/${selectedId}/incidents?${incidentParams}`),
      ]);
      for (const response of [intelResponse, threatsResponse, incidentsResponse]) {
        if (!response.ok) {
          const body = await response.json().catch(() => ({}));
          throw new Error(body.detail || `Employee investigation failed (HTTP ${response.status}).`);
        }
      }
      const [intelData, threatData, incidentData] = await Promise.all([
        intelResponse.json(),
        threatsResponse.json(),
        incidentsResponse.json(),
      ]);
      if (currentRequest !== requestId.current) return;
      setIntelligence(intelData);
      setThreats(threatData.threats || []);
      setThreatTotal(threatData.count || 0);
      setIncidents(incidentData.incidents || []);
      setIncidentTotal(incidentData.count || 0);
      setError('');
    } catch (loadError) {
      if (currentRequest === requestId.current) setError(loadError.message);
    } finally {
      if (currentRequest === requestId.current) setLoadingDetail(false);
    }
  }, [
    authFetch,
    dateFrom,
    dateTo,
    incidentOffset,
    offset,
    selectedId,
    severity,
    source,
    status,
    timelineOffset,
  ]);

  useEffect(() => {
    const timer = window.setTimeout(loadSelectedEmployee, 0);
    return () => window.clearTimeout(timer);
  }, [loadSelectedEmployee]);

  function employeePickerLabel(employee) {
    return `${employee.full_name || employee.username} · ${employee.employee_id || employee.cert_user_id || employee.monitored_username || employee.user_id}`;
  }

  function selectEmployeeId(nextId) {
    requestId.current += 1;
    setSelectedId(String(nextId || ''));
    setIntelligence(null);
    setThreats([]);
    setIncidents([]);
    setThreatTotal(0);
    setIncidentTotal(0);
    setOffset(0);
    setIncidentOffset(0);
    setTimelineOffset(0);
  }

  function chooseEmployee(event) {
    selectEmployeeId(event.target.value);
  }

  function handleSearchChange(event) {
    const value = event.target.value;
    const matched = employees.find(employee => employeePickerLabel(employee) === value);
    if (matched) {
      setSearch('');
      selectEmployeeId(matched.user_id);
      return;
    }
    setSearch(value);
  }

  const profile = intelligence?.profile;
  const summary = intelligence?.summary;
  const behaviour = intelligence?.behavioural_patterns || {};
  const historicalRisk = intelligence?.historical_risk;
  const networkTelemetry = intelligence?.network_telemetry;
  const employeeOptions = employees.some(employee => String(employee.user_id) === String(selectedId))
    ? employees
    : [...employees, ...(profile ? [profile] : [])];

  return (
    <section className="admin-intelligence">
      <div className="intel-page-heading">
        <div>
          <span className="intel-eyebrow">EMPLOYEE INVESTIGATION</span>
          <h2>User Intelligence</h2>
          <p>Behaviour, assessed risk, five-agent findings and evidence for the selected employee.</p>
        </div>
        <label className="intel-employee-picker">
          <span>Search and select employee</span>
          <input
            type="search"
            value={search}
            onChange={handleSearchChange}
            placeholder="Search name or employee ID"
            list="employee-intelligence-options"
            aria-label="Search employees"
          />
          <datalist id="employee-intelligence-options">
            {employees.map(employee => (
              <option
                key={employee.user_id}
                value={employeePickerLabel(employee)}
              />
            ))}
          </datalist>
          <select value={selectedId} onChange={chooseEmployee} aria-label="Selected employee">
            <option value="">{loadingEmployees ? 'Loading employees…' : 'Choose an employee'}</option>
            {employeeOptions.map(employee => (
              <option key={employee.user_id} value={employee.user_id}>
                {employeePickerLabel(employee)}
              </option>
            ))}
          </select>
        </label>
      </div>

      {error && <div className="intel-error" role="alert">{error}</div>}
      {!selectedId && !loadingEmployees && (
        <div className="intel-empty-state">Select an employee to view their actual profile, behavioural history, threats and incidents.</div>
      )}
      {loadingDetail && <div className="intel-loading">Loading selected employee records…</div>}

      {!loadingDetail && intelligence?.available === false && (
        <>
          <EmployeeProfileCard profile={profile} />
          <article className="intel-card">
            <h3>Live Telemetry Unavailable</h3>
            <p>{intelligence.note}</p>
            <p>Source: {intelligence.source}</p>
          </article>
          {historicalRisk?.available && (
            <div className="intel-columns">
              <article className="intel-card">
                <div className="intel-card-heading">
                  <div>
                    <h3>Historical CERT Risk Trend</h3>
                    <p>{historicalRisk.source} · {historicalRisk.date_range?.start} to {historicalRisk.date_range?.end}</p>
                  </div>
                  <span className="intel-agent-status historical-only">{historicalRisk.classification}</span>
                </div>
                <TrendChart rows={historicalRisk.risk_trend} />
              </article>
              <article className="intel-card">
                <div className="intel-card-heading">
                  <div>
                    <h3>Historical Risk Distribution</h3>
                    <p>{historicalRisk.record_count} user-day(s) · Peak {Number(historicalRisk.max_score).toFixed(1)} · Mean {Number(historicalRisk.mean_score).toFixed(1)}</p>
                  </div>
                </div>
                <RiskDistributionBars
                  distribution={historicalRisk.risk_distribution}
                  emptyMessage="No historical risk distribution records available."
                />
              </article>
            </div>
          )}
          <AgentFindings agents={intelligence.agents} />
          {intelligence.supervisor_assessment && (
            <article className="intel-card">
              <div className="intel-card-heading"><div><h3>Supervisor Assessment</h3><p>Historical CERT source only</p></div></div>
              {intelligence.supervisor_assessment.available ? (
                <div className="intel-behaviour-counts">
                  <span>Date: <b>{intelligence.supervisor_assessment.date}</b></span>
                  <span>Score: <b>{Number(intelligence.supervisor_assessment.score).toFixed(1)}</b></span>
                  <span>Threat: <b>{intelligence.supervisor_assessment.status}</b></span>
                  {intelligence.supervisor_assessment.existing_agent_score != null && (
                    <span>Agent fusion: <b>{Number(intelligence.supervisor_assessment.existing_agent_score).toFixed(1)}</b></span>
                  )}
                  {intelligence.supervisor_assessment.ml_model_score != null && (
                    <span>ML fusion: <b>{Number(intelligence.supervisor_assessment.ml_model_score).toFixed(1)}</b></span>
                  )}
                  <span>Mode: <b>{intelligence.supervisor_assessment.scoring_mode}</b></span>
                </div>
              ) : <p className="intel-empty">{intelligence.supervisor_assessment.reason}</p>}
            </article>
          )}
        </>
      )}

      {!loadingDetail && intelligence?.available && (
        <>
          <div className="intel-data-note">
            Source: {intelligence.source} · Timestamps and daily groupings: Asia/Kolkata.
            {intelligence.note && <span> {intelligence.note}</span>}
          </div>
          <EmployeeProfileCard profile={profile} />
          <div className="intel-metrics-grid">
            <Metric label="Employee" value={profile?.full_name || profile?.username} note={profile?.job_role || 'Role unavailable'} />
            <Metric label="User ID" value={profile?.employee_id || profile?.cert_user_id || profile?.monitored_username || profile?.user_id} note={profile?.department || 'Department unavailable'} tone="blue" />
            <Metric label="ITS / Risk Score" value={summary?.current_risk_score == null ? null : Number(summary.current_risk_score).toFixed(1)} note={`Latest event · 30-day mean ${summary?.mean_risk_score_30d == null ? 'unavailable' : Number(summary.mean_risk_score_30d).toFixed(1)}`} tone="green" />
            <Metric label="Risk Level" value={summary?.current_risk_level} tone="orange" />
            <Metric label="Active Threats" value={summary?.active_threats} note="Open or investigating" tone="red" />
          </div>

          {intelligence.live_supervisor_assessment && (
            <article className="intel-card">
              <div className="intel-card-heading">
                <div>
                  <h3>Live Domain-Agent Supervisor Assessment</h3>
                  <p>{intelligence.live_supervisor_assessment.available ? intelligence.live_supervisor_assessment.source : 'Live Windows domain-rule fusion'}</p>
                </div>
                <span className="intel-agent-status">
                  {intelligence.live_supervisor_assessment.available ? 'LIVE DOMAIN RULES' : 'UNAVAILABLE'}
                </span>
              </div>
              {intelligence.live_supervisor_assessment.available ? (
                <>
                  <div className="intel-behaviour-counts">
                    <span>Date (IST): <b>{intelligence.live_supervisor_assessment.date}</b></span>
                    <span>Score: <b>{Number(intelligence.live_supervisor_assessment.score).toFixed(1)}</b></span>
                    <span>Risk: <b>{intelligence.live_supervisor_assessment.risk_level}</b></span>
                    <span>Priority: <b>{intelligence.live_supervisor_assessment.priority}</b></span>
                    <span>Mode: <b>{intelligence.live_supervisor_assessment.scoring_mode}</b></span>
                    <span>ML inference: <b>Not running live (0 models)</b></span>
                  </div>
                  {intelligence.live_supervisor_assessment.component_scores && (
                    <div className="intel-behaviour-counts">
                      {Object.entries(intelligence.live_supervisor_assessment.component_scores).map(([agentKey, comp]) => (
                        <span key={agentKey}>
                          {agentKey}: <b>{Number(comp.score).toFixed(1)}</b> ({Math.round((comp.weight_applied || 0) * 100)}% wt)
                        </span>
                      ))}
                    </div>
                  )}
                  {intelligence.live_supervisor_assessment.excluded_agents?.length > 0 && (
                    <p className="intel-network-note">
                      Excluded (not treated as zero risk): {intelligence.live_supervisor_assessment.excluded_agents.map(e => `${e.agent} (${e.reason})`).join(' · ')}
                    </p>
                  )}
                  {intelligence.live_supervisor_assessment.note && (
                    <p className="intel-network-note">{intelligence.live_supervisor_assessment.note}</p>
                  )}
                </>
              ) : (
                <p className="intel-empty">{intelligence.live_supervisor_assessment.reason}</p>
              )}
            </article>
          )}

          {intelligence.supervisor_assessment && (
            <article className="intel-card">
              <div className="intel-card-heading">
                <div><h3>Historical CERT Supervisor Assessment</h3><p>{intelligence.supervisor_assessment.available ? intelligence.supervisor_assessment.source : 'Verified historical source only'}</p></div>
                {intelligence.supervisor_assessment.available && (
                  <span className="intel-agent-status historical-only">HISTORICAL CERT DATA</span>
                )}
              </div>
              {intelligence.supervisor_assessment.available ? (
                <div className="intel-behaviour-counts">
                  <span>Date: <b>{intelligence.supervisor_assessment.date}</b></span>
                  <span>Score: <b>{Number(intelligence.supervisor_assessment.score).toFixed(1)}</b></span>
                  <span>Threat: <b>{intelligence.supervisor_assessment.status}</b></span>
                  {intelligence.supervisor_assessment.existing_agent_score != null && (
                    <span>Agent fusion: <b>{Number(intelligence.supervisor_assessment.existing_agent_score).toFixed(1)}</b></span>
                  )}
                  {intelligence.supervisor_assessment.ml_model_score != null && (
                    <span>ML fusion: <b>{Number(intelligence.supervisor_assessment.ml_model_score).toFixed(1)}</b></span>
                  )}
                  <span>Mode: <b>{intelligence.supervisor_assessment.scoring_mode}</b></span>
                  <span>ML models available: <b>{intelligence.supervisor_assessment.ml_models_available}</b></span>
                </div>
              ) : (
                <p className="intel-empty">{intelligence.supervisor_assessment.reason}</p>
              )}
            </article>
          )}

          <div className="intel-columns">
            <article className="intel-card">
              <div className="intel-card-heading"><div><h3>Risk Trend — Last 30 Days</h3><p>Daily mean assessed risk score and alert count</p></div></div>
              <TrendChart rows={intelligence.risk_trend_30_days} />
            </article>
            <article className="intel-card">
              <div className="intel-card-heading"><div><h3>Risk Distribution</h3><p>Assessed live Windows events by risk category</p></div></div>
              <RiskDistributionBars
                distribution={intelligence.risk_distribution}
                emptyMessage="No assessed live events are available for this employee."
              />
              {historicalRisk?.available && (
                <div className="intel-subblock">
                  <div className="intel-subblock-heading">
                    <strong>Historical CERT Risk Distribution</strong>
                    <span className="intel-agent-status historical-only">{historicalRisk.classification}</span>
                  </div>
                  <RiskDistributionBars
                    distribution={historicalRisk.risk_distribution}
                    emptyMessage="No historical risk distribution available."
                  />
                </div>
              )}
            </article>
          </div>

          {historicalRisk?.available && (
            <article className="intel-card">
              <div className="intel-card-heading">
                <div>
                  <h3>Historical CERT Risk Trend</h3>
                  <p>{historicalRisk.source} · {historicalRisk.date_range?.start} to {historicalRisk.date_range?.end} · Latest {Number(historicalRisk.latest?.score).toFixed(1)} ({historicalRisk.latest?.threat_level}{historicalRisk.latest?.priority ? ` · ${historicalRisk.latest.priority}` : ''})</p>
                </div>
                <span className="intel-agent-status historical-only">{historicalRisk.classification}</span>
              </div>
              <TrendChart rows={historicalRisk.risk_trend} />
            </article>
          )}

          <div className="intel-columns">
            <article className="intel-card">
              <div className="intel-card-heading"><div><h3>Behavioural Patterns (Asia/Kolkata)</h3><p>Only measures supported by attributed events</p></div></div>
              <div className="intel-activity-summary">
                <div><span>Logins (30d)</span><strong>{behaviour.login_events_30_days ?? 0}</strong></div>
                <div><span>File (30d)</span><strong>{behaviour.file_events_30_days ?? 0}</strong></div>
                <div><span>Device (30d)</span><strong>{behaviour.device_events_30_days ?? 0}</strong></div>
                <div><span>Network (30d)</span><strong>{behaviour.network_events_30_days ?? 0}</strong></div>
              </div>
              <div className="intel-indicators">
                <Indicator label="Off-hours login activity" data={behaviour.off_hours_login_percentage} />
                <Indicator label="Work-hour event share" data={behaviour.work_hour_activity_percentage} />
                <Indicator label="Elevated assessed activity" data={behaviour.unusual_activity_percentage} />
                <Indicator label="7-day activity change" data={behaviour.activity_change_vs_previous_7_days} />
              </div>
            </article>
            <article className="intel-card">
              <div className="intel-card-heading"><div><h3>Hourly Activity (IST · 30 Days)</h3><p>Purple = work hours (09:00–17:59 IST) · Amber = off-hours</p></div></div>
              <HourlyActivityBars rows={intelligence.activity_by_hour_ist} />
              {networkTelemetry && (
                <div className="intel-subblock">
                  <div className="intel-subblock-heading">
                    <strong>Network Telemetry &amp; Scoring Status</strong>
                    <span className="intel-agent-status not-implemented-for-live-data">LIVE TELEMETRY</span>
                  </div>
                  <div className="intel-behaviour-counts">
                    <span>Attributed (30d): <b>{networkTelemetry.attributed_count_30d ?? 0}</b></span>
                    <span>System unattributed WFP: <b>{(networkTelemetry.unattributed_system_count ?? 0).toLocaleString()}</b></span>
                    <span>Live scoring: <b>Not configured</b></span>
                  </div>
                  <p className="intel-network-note">{networkTelemetry.explanation}</p>
                </div>
              )}
            </article>
          </div>

          <div className="intel-columns">
            <article className="intel-card">
              <div className="intel-card-heading"><div><h3>Top Anomalies</h3><p>Actual HIGH or MEDIUM employee alerts</p></div></div>
              {!intelligence.top_anomalies?.length ? <p className="intel-empty">No qualifying employee alerts are available.</p> : (
                <div className="intel-anomalies">
                  {intelligence.top_anomalies.map(anomaly => (
                    <div className="intel-anomaly" key={anomaly.alert_id}>
                      <div><strong>{anomaly.description || 'Security alert'}</strong><span>Alert #{anomaly.alert_id} · {formattedDate(anomaly.timestamp)}</span></div>
                      <div className="intel-anomaly-badges">
                        <span className={`intel-badge ${String(anomaly.risk_level).toLowerCase()}`}>{anomaly.risk_level} · {Number(anomaly.risk_score).toFixed(1)}</span>
                        {anomaly.priority && <span className="intel-badge priority">{anomaly.priority}</span>}
                      </div>
                      <small>Source: {anomaly.source || 'Unavailable'} · Event {anomaly.event_code || '—'}</small>
                      <pre>{JSON.stringify(anomaly.evidence || {}, null, 2)}</pre>
                    </div>
                  ))}
                </div>
              )}
            </article>
            <AgentFindings agents={intelligence.agents} />
          </div>

          <article className="intel-card">
            <div className="intel-card-heading"><div><h3>Employee Threats</h3><p>{threatTotal} total matching alerts · page size {pageSize}</p></div></div>
            <div className="intel-filters">
              <select value={severity} onChange={event => { setSeverity(event.target.value); setOffset(0); }} aria-label="Filter severity">
                <option value="">All severities</option>{LEVELS.map(level => <option key={level}>{level}</option>)}
              </select>
              <select value={status} onChange={event => { setStatus(event.target.value); setOffset(0); }} aria-label="Filter status">
                <option value="">All statuses</option>{STATUSES.map(value => <option key={value}>{value}</option>)}
              </select>
              <input type="date" value={dateFrom} onChange={event => { setDateFrom(event.target.value); setOffset(0); }} aria-label="From date" />
              <input type="date" value={dateTo} onChange={event => { setDateTo(event.target.value); setOffset(0); }} aria-label="To date" />
              <input type="search" value={source} onChange={event => { setSource(event.target.value); setOffset(0); }} placeholder="Filter source" aria-label="Filter source" />
            </div>
            {!threats.length ? <p className="intel-empty">No alerts match the selected filters.</p> : (
              <div className="intel-table-wrap">
                <table className="intel-table">
                  <thead><tr><th>Alert ID</th><th>Title / description</th><th>Severity</th><th>Priority</th><th>Risk</th><th>Source agent</th><th>Timestamp (IST)</th><th>Status</th><th>Evidence</th></tr></thead>
                  <tbody>{threats.map(threat => (
                    <tr key={threat.alert_id}>
                      <td>#{threat.alert_id}</td>
                      <td><strong>{threat.title}</strong><small>{threat.description}</small></td>
                      <td><span className={`intel-badge ${String(threat.severity).toLowerCase()}`}>{threat.severity}</span></td>
                      <td>{threat.priority || '—'}</td>
                      <td>{threat.risk_score == null ? '—' : Number(threat.risk_score).toFixed(1)}</td>
                      <td>{threat.source_agent || 'Unavailable'}</td>
                      <td>{formattedDate(threat.timestamp)}</td>
                      <td>{threat.status}</td>
                      <td><details><summary>View</summary><pre>{JSON.stringify(threat.evidence, null, 2)}</pre></details></td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            )}
            <div className="intel-pagination">
              <button type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - pageSize))}>Previous</button>
              <span>{threatTotal ? `${offset + 1}–${Math.min(offset + threats.length, threatTotal)} of ${threatTotal}` : '0 alerts'}</span>
              <button type="button" disabled={offset + pageSize >= threatTotal} onClick={() => setOffset(offset + pageSize)}>Next</button>
            </div>
          </article>

          <article className="intel-card">
            <div className="intel-card-heading"><div><h3>Employee Incidents</h3><p>{incidentTotal} total incidents · page size {pageSize}. Alerts are the incident records in the current schema.</p></div></div>
            {!incidents.length ? <p className="intel-empty">No incidents are available for this employee.</p> : (
              <div className="intel-table-wrap">
                <table className="intel-table">
                  <thead><tr><th>Incident ID</th><th>Title / description</th><th>Severity</th><th>Status</th><th>Investigator</th><th>Created</th><th>Updated</th><th /></tr></thead>
                  <tbody>{incidents.map(incident => (
                    <tr key={incident.incident_id}>
                      <td>#{incident.incident_id}</td><td><strong>{incident.title}</strong><small>{incident.description}</small></td>
                      <td>{incident.severity || '—'}</td><td>{incident.status}</td><td>{incident.assigned_investigator || 'Unassigned'}</td>
                      <td>{formattedDate(incident.created_at)}</td><td>{formattedDate(incident.updated_at)}</td>
                      <td><button type="button" className="intel-action" onClick={() => onOpenIncident?.(incident.alert_id)}>Open investigation</button></td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            )}
            <div className="intel-pagination">
              <button type="button" disabled={incidentOffset === 0} onClick={() => setIncidentOffset(Math.max(0, incidentOffset - pageSize))}>Previous</button>
              <span>{incidentTotal ? `${incidentOffset + 1}–${Math.min(incidentOffset + incidents.length, incidentTotal)} of ${incidentTotal}` : '0 incidents'}</span>
              <button type="button" disabled={incidentOffset + pageSize >= incidentTotal} onClick={() => setIncidentOffset(incidentOffset + pageSize)}>Next</button>
            </div>
          </article>

          <article className="intel-card">
            <div className="intel-card-heading"><div><h3>Employee Activity Timeline</h3><p>{intelligence.timeline_count} total events · page size {pageSize}. {intelligence.timeline_note}</p></div></div>
            {!intelligence.timeline?.length ? <p className="intel-empty">No attributable security events are available.</p> : (
              <ol className="intel-timeline">
                {intelligence.timeline.map(item => (
                  <li key={item.id}>
                    <time>{formattedDate(item.timestamp)}</time>
                    <div className="intel-timeline-body">
                      <strong>{item.activity_type || item.kind}</strong>
                      <p>{item.description}</p>
                      <small>Source: {item.source || 'Unavailable'} · Event #{item.event_id} · {item.event_code || '—'}{item.signal_status ? ` · ${item.signal_status}` : ''}</small>
                      {item.risk_level && (
                        <span className={`intel-badge ${item.risk_level.toLowerCase()}`}>
                          {item.risk_level} · {item.risk_score ?? 'score unavailable'}{item.priority ? ` · ${item.priority}` : ''}
                        </span>
                      )}
                      {item.alert && <small>Related alert #{item.alert.alert_id} · {item.alert.status}</small>}
                      {item.incident && <small>Investigation #{item.incident.investigation_id} · {item.incident.status} · {item.incident.investigator || 'Investigator unavailable'}</small>}
                      {item.evidence && Object.keys(item.evidence).length > 0 && <details><summary>Evidence</summary><pre>{JSON.stringify(item.evidence, null, 2)}</pre></details>}
                    </div>
                  </li>
                ))}
              </ol>
            )}
            <div className="intel-pagination">
              <button type="button" disabled={timelineOffset === 0} onClick={() => setTimelineOffset(Math.max(0, timelineOffset - pageSize))}>Previous</button>
              <span>{intelligence.timeline_count ? `${timelineOffset + 1}–${Math.min(timelineOffset + intelligence.timeline.length, intelligence.timeline_count)} of ${intelligence.timeline_count}` : '0 events'}</span>
              <button type="button" disabled={timelineOffset + pageSize >= intelligence.timeline_count} onClick={() => setTimelineOffset(timelineOffset + pageSize)}>Next</button>
            </div>
          </article>
        </>
      )}
    </section>
  );
}
