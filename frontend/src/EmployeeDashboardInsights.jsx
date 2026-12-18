import { useCallback, useEffect, useState } from 'react';
import { useAuth } from './AuthContext';
import './EmployeeDashboardInsights.css';

const RISK_COLORS = { HIGH: '#dc2626', MEDIUM: '#d97706', LOW: '#16a34a' };

function displayValue(value) {
  return value == null || value === '' ? 'Data unavailable' : value;
}

function scoreLinePath(points, x, yForScore) {
  let drawing = false;
  return points.map((point, index) => {
    if (point.score == null) {
      drawing = false;
      return '';
    }
    const command = drawing ? 'L' : 'M';
    drawing = true;
    return `${command}${x(index)},${yForScore(point.score)}`;
  }).filter(Boolean).join(' ');
}

function dateLabel(date) {
  return new Date(`${date}T00:00:00Z`).toLocaleDateString(undefined, {
    month: 'short',
    day: 'numeric',
    timeZone: 'Asia/Kolkata',
  });
}

function TrendChart({ points = [] }) {
  const width = 720;
  const height = 250;
  const left = 44;
  const right = 42;
  const top = 18;
  const bottom = 38;
  const chartWidth = width - left - right;
  const chartHeight = height - top - bottom;
  const maxAlerts = Math.max(1, ...points.map(point => point.alert_count ?? 0));
  const x = index => left + (points.length <= 1 ? chartWidth / 2 : (index / (points.length - 1)) * chartWidth);
  const scoreY = score => top + chartHeight - (score / 100) * chartHeight;
  const alertY = count => top + chartHeight - (count / maxAlerts) * chartHeight;
  const scorePath = scoreLinePath(points, x, scoreY);
  const alertPath = points
    .map((point, index) => `${index ? 'L' : 'M'}${x(index)},${alertY(point.alert_count ?? 0)}`)
    .join(' ');

  if (!points.length) return <p className="employee-empty">No daily records are available.</p>;

  return (
    <div className="employee-chart-scroll">
      <svg className="employee-trend-chart" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Seven-day risk score and alert trend">
        {[0, 25, 50, 75, 100].map(value => {
          const y = scoreY(value);
          return (
            <g key={value}>
              <line x1={left} x2={width - right} y1={y} y2={y} className="employee-grid-line" />
              <text x={left - 8} y={y + 4} textAnchor="end" className="employee-axis-label">{value}</text>
            </g>
          );
        })}
        <path d={scorePath} className="employee-score-line" />
        <path d={alertPath} className="employee-alert-line" />
        {points.map((point, index) => (
          <g key={point.date}>
            {point.score != null && (
              <circle cx={x(index)} cy={scoreY(point.score)} r="4" className="employee-score-point">
                <title>{`${point.date} · Score ${Number(point.score).toFixed(1)} · ${point.alert_count} alerts`}</title>
              </circle>
            )}
            <circle cx={x(index)} cy={alertY(point.alert_count ?? 0)} r="3" className="employee-alert-point">
              <title>{`${point.date} · Score ${point.score == null ? 'unavailable' : Number(point.score).toFixed(1)} · ${point.alert_count} alerts`}</title>
            </circle>
            <text x={x(index)} y={height - 12} textAnchor="middle" className="employee-axis-label">{dateLabel(point.date)}</text>
          </g>
        ))}
        <text x={width - right + 8} y={top + 5} className="employee-axis-label">Alerts</text>
      </svg>
      <div className="employee-chart-legend">
        <span><i className="employee-legend-score" />ITS / risk score (0–100)</span>
        <span><i className="employee-legend-alert" />Alerts per day (right scale)</span>
      </div>
    </div>
  );
}

function MetricCard({ label, value, note, color = 'purple' }) {
  return (
    <article className={`employee-metric-card ${color}`}>
      <div className="employee-metric-label">{label}</div>
      <strong>{value}</strong>
      {note && <span>{note}</span>}
    </article>
  );
}

function RiskDistribution({ distribution }) {
  const total = Object.values(distribution || {}).reduce((sum, count) => sum + count, 0);
  if (!total) return <p className="employee-empty">No employee assessment records are available.</p>;
  return (
    <div className="employee-risk-distribution">
      {['HIGH', 'MEDIUM', 'LOW'].map(level => {
        const count = distribution[level] ?? 0;
        return (
          <div className="employee-risk-row" key={level}>
            <span className="employee-risk-label" style={{ color: RISK_COLORS[level] }}>{level}</span>
            <div className="employee-risk-track">
              <span style={{ width: `${(count / total) * 100}%`, background: RISK_COLORS[level] }} />
            </div>
            <strong>{count}</strong>
          </div>
        );
      })}
    </div>
  );
}

function ActivityBars({ values, labelKey, countKey, emptyMessage }) {
  if (!values?.length) return <p className="employee-empty">{emptyMessage}</p>;
  const max = Math.max(1, ...values.map(value => value[countKey] ?? 0));
  return (
    <div className="employee-activity-bars">
      {values.map(value => (
        <div className="employee-activity-bar-item" key={value[labelKey]}>
          <div
            className="employee-activity-bar"
            style={{ height: `${Math.max(3, ((value[countKey] ?? 0) / max) * 96)}px` }}
            title={`${value[labelKey]}: ${value[countKey] ?? 0}`}
          />
          <span>{value[labelKey]}</span>
        </div>
      ))}
    </div>
  );
}

export default function EmployeeDashboardInsights() {
  const { authFetch } = useAuth();
  const [data, setData] = useState(null);
  const [health, setHealth] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [alertsError, setAlertsError] = useState('');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');

  const load = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    else setLoading(true);
    try {
      const [dashboardResponse, healthResponse] = await Promise.all([
        authFetch('/api/employee/dashboard'),
        fetch('/api/system/health'),
      ]);
      if (!dashboardResponse.ok) {
        throw new Error(`Employee dashboard unavailable (HTTP ${dashboardResponse.status}).`);
      }
      setData(await dashboardResponse.json());
      if (!healthResponse.ok) throw new Error(`System health unavailable (HTTP ${healthResponse.status}).`);
      setHealth(await healthResponse.json());
      try {
        const alertsResponse = await authFetch('/api/employee/incidents?limit=50');
        if (!alertsResponse.ok) throw new Error(`My alerts unavailable (HTTP ${alertsResponse.status}).`);
        const alertsData = await alertsResponse.json();
        setAlerts(alertsData.incidents || []);
        setAlertsError('');
      } catch (alertsLoadError) {
        setAlerts([]);
        setAlertsError(alertsLoadError.message);
      }
      setError('');
    } catch (loadError) {
      setError(loadError.message);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [authFetch]);

  useEffect(() => {
    const initialLoad = window.setTimeout(() => load(), 0);
    const timer = window.setInterval(() => load(true), 30000);
    return () => {
      window.clearTimeout(initialLoad);
      window.clearInterval(timer);
    };
  }, [load]);

  if (loading) return <div className="employee-insights-state">Loading your live activity…</div>;
  if (error && !data) return <div className="employee-insights-error" role="alert">{error}</div>;

  const summary = data?.summary;
  const profile = data?.profile;
  const collector = health?.components?.collector;
  const collectorLabel = collector?.status === 'Operational'
    ? 'Collector operational'
    : collector?.status === 'Degraded'
      ? 'Collector partially operational'
      : collector?.status === 'Offline'
        ? 'Collector unavailable'
        : 'Collector status unavailable';
  const serviceLabel = health?.overall_status
    ? `System ${health.overall_status.toLowerCase()} · ${collectorLabel.toLowerCase()}`
    : 'System health unavailable';

  return (
    <section className="employee-insights">
      <div className="employee-insights-heading">
        <div>
          <span className="employee-eyebrow">PERSONAL SECURITY</span>
          <h2>My Activity Overview</h2>
          <p>Live Windows event records attributed to your authenticated account. Charts use Asia/Kolkata dates and times.</p>
        </div>
        <div className="employee-heading-actions">
          <span className={`employee-health-pill ${health?.overall_status?.toLowerCase() || 'unknown'}`}>
            <i />{serviceLabel}
          </span>
          <button type="button" className="employee-refresh" onClick={() => load(true)} disabled={refreshing}>
            {refreshing ? 'Refreshing…' : 'Refresh'}
          </button>
        </div>
      </div>
      {error && <div className="employee-insights-error" role="alert">{error}</div>}
      {!data?.available && <div className="employee-insights-empty">{data?.note || 'Live dashboard data is unavailable.'}</div>}

      {data?.available && (
        <>
          <div className="employee-metrics-grid">
            <MetricCard label="My Profile" value={displayValue(profile?.full_name || profile?.username)} note={profile?.job_role || 'Employee'} />
            <MetricCard label="My Risk Level" value={displayValue(summary?.current_risk_level)} color="orange" />
            <MetricCard label="My Alerts" value={displayValue(summary?.total_alerts)} note="All statuses" color="blue" />
            <MetricCard
              label="Latest ITS Score"
              value={summary?.current_risk_score == null ? 'Data unavailable' : Number(summary.current_risk_score).toFixed(1)}
              note={`Latest assessed event; 30-day mean ${summary?.mean_risk_score_30d == null ? 'unavailable' : Number(summary.mean_risk_score_30d).toFixed(1)}`}
              color="green"
            />
            <MetricCard label="Active Threat Signals" value={displayValue(summary?.active_threats)} note="OPEN or INVESTIGATING alerts" color="red" />
          </div>

          <div className="employee-insights-grid">
            <article className="employee-card employee-trend-card">
              <div className="employee-card-heading">
                <div><h3>ITS Score Trend — Last 7 IST Dates</h3><p>Daily mean latest-assessment score; gaps mean no assessed events</p></div>
              </div>
              <TrendChart points={data.trend_7_days} />
            </article>
            <article className="employee-card">
              <div className="employee-card-heading"><div><h3>Assessment Risk Distribution</h3><p>All employee assessments with no date restriction</p></div></div>
              <RiskDistribution distribution={data.risk_distribution} />
            </article>
          </div>

          <div className="employee-insights-grid">
            <article className="employee-card">
              <div className="employee-card-heading"><div><h3>My Profile &amp; Activities</h3><p>Authenticated employee profile and latest activity</p></div></div>
              <dl className="employee-profile-list">
                <div><dt>Employee</dt><dd>{displayValue(profile?.full_name || profile?.username)}</dd></div>
                <div><dt>User ID</dt><dd>{displayValue(profile?.employee_id || profile?.user_id)}</dd></div>
                <div><dt>Department</dt><dd>{displayValue(profile?.department)}</dd></div>
                <div><dt>Job role</dt><dd>{displayValue(profile?.job_role)}</dd></div>
                <div><dt>Risk score</dt><dd>{summary?.current_risk_score == null ? 'Data unavailable' : Number(summary.current_risk_score).toFixed(1)}</dd></div>
                <div><dt>Risk category</dt><dd>{displayValue(summary?.current_risk_level)}</dd></div>
                <div><dt>Last activity (IST)</dt><dd>{summary?.last_activity_at ? new Date(summary.last_activity_at).toLocaleString(undefined, { timeZone: 'Asia/Kolkata' }) : 'Data unavailable'}</dd></div>
              </dl>
            </article>
            <article className="employee-card">
              <div className="employee-card-heading"><div><h3>Activity by Type</h3><p>All attributed security_events in the last 30 IST dates</p></div></div>
              {data.activity?.categories_30_days?.length ? (
                <div className="employee-category-list">
                  {data.activity.categories_30_days.map(item => (
                    <div className="employee-category-row" key={item.category}>
                      <span>{item.category}</span><strong>{item.count}</strong>
                    </div>
                  ))}
                </div>
              ) : <p className="employee-empty">No activity records in this period.</p>}
              <div className="employee-suspicious-summary">
                <span>Assessed event outcomes (30 IST dates; includes unprocessed/missing assessments)</span>
                <strong>{data.activity?.suspicious_vs_normal_30_days?.suspicious ?? 0} suspicious</strong>
                <strong>{data.activity?.suspicious_vs_normal_30_days?.normal ?? 0} normal</strong>
                <span>{data.activity?.suspicious_vs_normal_30_days?.unscored ?? 0} unscored</span>
              </div>
            </article>
          </div>

          <div className="employee-insights-grid">
            <article className="employee-card">
              <div className="employee-card-heading"><div><h3>Daily Activity Volume</h3><p>Actual events over the last 7 Asia/Kolkata dates</p></div></div>
              <ActivityBars values={data.activity?.daily_volume_7_days} labelKey="date" countKey="count" emptyMessage="No daily event records are available." />
            </article>
            <article className="employee-card">
              <div className="employee-card-heading"><div><h3>Activity by Hour (IST)</h3><p>Event counts in the last 30 days</p></div></div>
              <ActivityBars values={data.activity?.by_hour_ist_30_days} labelKey="hour" countKey="count" emptyMessage="No hourly event records are available." />
            </article>
          </div>

          <div className="employee-insights-grid">
            <article className="employee-card">
              <div className="employee-card-heading">
                <div><h3>Behavioural Indicators</h3><p>Asia/Kolkata 09:00–18:00 work window</p></div>
              </div>
              {data.activity?.behavioural_indicators ? (
                <dl className="employee-profile-list">
                  {[
                    ['Off-hours login share', data.activity.behavioural_indicators.off_hours_login_percentage],
                    ['Work-hour event share', data.activity.behavioural_indicators.work_hour_event_share],
                  ].map(([label, indicator]) => (
                    <div key={label}>
                      <dt>{label}</dt>
                      <dd>
                        {indicator.status === 'insufficient_data'
                          ? 'Insufficient data'
                          : `${indicator.value}%${indicator.numerator != null ? ` — ${indicator.numerator} of ${indicator.denominator}` : ''}`}
                        {indicator.status === 'low_sample' ? ' (low sample)' : ''}
                      </dd>
                      <dd><small>{indicator.calculation}</small></dd>
                    </div>
                  ))}
                  <div><dt>Login frequency (30d)</dt><dd>{data.activity.behavioural_indicators.login_frequency_30d}</dd></div>
                  <div><dt>File frequency (30d)</dt><dd>{data.activity.behavioural_indicators.file_frequency_30d}</dd></div>
                  <div><dt>Device frequency (30d)</dt><dd>{data.activity.behavioural_indicators.device_frequency_30d}</dd></div>
                  <div><dt>Network frequency (30d)</dt><dd>{data.activity.behavioural_indicators.network_frequency_30d}</dd></div>
                  <div>
                    <dt>Activity change vs prior 7d</dt>
                    <dd>
                      {data.activity.behavioural_indicators.activity_change_vs_previous_7_days.status === 'available'
                        ? `${data.activity.behavioural_indicators.activity_change_vs_previous_7_days.value}%`
                        : 'Insufficient data'}
                    </dd>
                  </div>
                </dl>
              ) : <p className="employee-empty">Behavioural indicators are unavailable.</p>}
            </article>
            <article className="employee-card">
              <div className="employee-card-heading">
                <div>
                  <h3>My Alerts</h3>
                  <p>
                    {data.alert_count_7_days == null
                      ? 'Security alerts attributed only to this employee'
                      : `${data.alert_count_7_days} alerts in the last 7 IST dates; table shows the ${data.recent_alert_limit ?? 50} most recent records`}
                  </p>
                </div>
              </div>
              {alertsError ? <p className="employee-empty">{alertsError}</p> :
                !alerts.length ? <p className="employee-empty">No alerts are associated with this account.</p> :
                <div className="employee-table-wrap">
                  <table className="employee-activity-table">
                    <thead><tr><th>Alert</th><th>Timestamp (IST)</th><th>Severity</th><th>Status</th><th>Evidence</th></tr></thead>
                    <tbody>
                      {alerts.slice(0, 10).map(alert => (
                        <tr key={alert.alert_id}>
                          <td>#{alert.alert_id}</td>
                          <td>{alert.detected_at ? new Date(alert.detected_at).toLocaleString(undefined, { timeZone: 'Asia/Kolkata' }) : '—'}</td>
                          <td>{alert.risk_level || '—'}{alert.risk_score == null ? '' : ` · ${Number(alert.risk_score).toFixed(1)}`}</td>
                          <td>{alert.status || '—'}</td>
                          <td title={alert.explanation}>{alert.explanation || '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>}
            </article>
          </div>

          <article className="employee-card employee-recent-card">
            <div className="employee-card-heading"><div><h3>Recent Activity</h3><p>Latest employee-attributed Windows events</p></div></div>
            {!data.recent_events?.length ? <p className="employee-empty">No recent events are available for this account.</p> : (
              <div className="employee-table-wrap">
                <table className="employee-activity-table">
                  <thead><tr><th>Timestamp (IST)</th><th>Activity type</th><th>Description</th><th>Source</th><th>Risk score</th><th>Risk level</th><th>Status</th></tr></thead>
                  <tbody>
                    {data.recent_events.map(event => (
                      <tr key={event.event_id}>
                        <td>{event.timestamp ? new Date(event.timestamp).toLocaleString(undefined, { timeZone: 'Asia/Kolkata' }) : '—'}</td>
                        <td>{event.activity_type || '—'}</td>
                        <td title={event.description}>{event.description || '—'}</td>
                        <td>{event.source || '—'}</td>
                        <td>{event.risk_score == null ? '—' : Number(event.risk_score).toFixed(1)}</td>
                        <td>{event.risk_level ? <span className={`employee-risk-badge ${event.risk_level.toLowerCase()}`}>{event.risk_level}</span> : '—'}</td>
                        <td>{event.status || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </article>
        </>
      )}
    </section>
  );
}
