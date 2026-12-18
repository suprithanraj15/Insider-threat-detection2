import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { useAuth } from "./AuthContext";
import AdminEmployeeManager from "./AdminEmployeeManager";
import AdminIncidentManager from "./AdminIncidentManager";
import AdminUserIntelligence from "./AdminUserIntelligence";
import "./App.css";

const API = {
  health: "/health",
  systemHealth: "/api/system/health",
  systemChannels: "/api/system/channels",
  summary: "/api/summary",
  alerts: "/api/alerts/db",
  assess: "/api/live/assess",
  modelAnalytics: "/api/analytics/models",
  agentAnalytics: "/api/analytics/agents",
  userIntelligence: "/api/users/intelligence",
  liveEvents: "/api/live/events",
  fileActivity: "/api/live/events?event_category=FILE_ACTIVITY&limit=100",
  chartStats: "/api/charts/summary-stats",
  chartDistribution: "/api/charts/alert-distribution",
  chartTimeline: "/api/charts/alert-timeline",
  chartEventTimeline: "/api/charts/event-timeline",
  chartCategories: "/api/charts/event-categories",
  chartRiskHist: "/api/charts/risk-score-distribution",
  liveAssessments: "/api/charts/live-assessments?limit=12",
  adminStats: "/api/admin/stats",
};

/* ============================================================
   MINI CHART PRIMITIVES (no external deps)
   ============================================================ */

function DonutChart({ segments, size = 120, strokeWidth = 18, label, sublabel }) {
  const r = (size - strokeWidth) / 2;
  const cx = size / 2;
  const cy = size / 2;
  const circumference = 2 * Math.PI * r;
  const total = segments.reduce((s, seg) => s + seg.value, 0) || 1;

  let offset = 0;
  const arcs = segments.map((seg) => {
    const dash = (seg.value / total) * circumference;
    const arc = { ...seg, dash, gap: circumference - dash, offset };
    offset += dash;
    return arc;
  });

  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
      <circle cx={cx} cy={cy} r={r} fill="none" stroke="#E5E7EB" strokeWidth={strokeWidth} />
      {arcs.map((arc, i) => (
        <circle
          key={i}
          cx={cx}
          cy={cy}
          r={r}
          fill="none"
          stroke={arc.color}
          strokeWidth={strokeWidth}
          strokeDasharray={`${arc.dash} ${arc.gap}`}
          strokeDashoffset={-arc.offset}
          strokeLinecap="butt"
          transform={`rotate(-90 ${cx} ${cy})`}
          style={{ transition: "stroke-dasharray 0.6s ease" }}
        />
      ))}
      {label != null && (
        <>
          <text x={cx} y={cy - 6} textAnchor="middle" fill="#111827" fontSize="15" fontWeight="700">
            {label}
          </text>
          <text x={cx} y={cy + 12} textAnchor="middle" fill="#4B5563" fontSize="9">
            {sublabel}
          </text>
        </>
      )}
    </svg>
  );
}

function Sparkline({ data = [], width = 200, height = 48, color = "#5B3FD6", fill = true }) {
  if (data.length < 2) return <svg width={width} height={height} />;
  const max = Math.max(...data, 1);
  const min = Math.min(...data);
  const range = max - min || 1;
  const pts = data.map((v, i) => {
    const x = (i / (data.length - 1)) * width;
    const y = height - ((v - min) / range) * (height - 4) - 2;
    return `${x},${y}`;
  });
  const polyline = pts.join(" ");
  const fillPath = `M${pts[0]} L${pts.join(" L")} L${width},${height} L0,${height} Z`;

  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} style={{ overflow: "visible" }}>
      {fill && (
        <path d={fillPath} fill={color} fillOpacity={0.15} />
      )}
      <polyline
        points={polyline}
        fill="none"
        stroke={color}
        strokeWidth="2"
        strokeLinejoin="round"
        strokeLinecap="round"
      />
    </svg>
  );
}

function BarChart({ bars = [], maxVal, height = 80, showLabels = true }) {
  const max = maxVal || Math.max(...bars.map((b) => b.value), 1);
  return (
    <div className="bar-chart">
      {bars.map((bar, i) => (
        <div key={i} className="bar-item">
          <div
            className="bar-fill"
            style={{
              height: `${Math.max((bar.value / max) * height, bar.value > 0 ? 4 : 0)}px`,
              background: bar.color || "#7957ef",
              transition: "height 0.5s ease",
            }}
            title={`${bar.label}: ${bar.value}`}
          />
          {showLabels && (
            <div className="bar-label">{bar.shortLabel || bar.label}</div>
          )}
        </div>
      ))}
    </div>
  );
}

function HorizontalBar({ label, value, max, color, note }) {
  const pct = max ? Math.max((value / max) * 100, value > 0 ? 1 : 0) : 0;
  return (
    <div className="h-bar-row">
      <div className="h-bar-label">{label}</div>
      <div className="h-bar-track">
        <div
          className="h-bar-fill"
          style={{ width: `${pct}%`, background: color || "#7957ef", transition: "width 0.5s ease" }}
        />
      </div>
      <div className="h-bar-value">{value}</div>
      {note && <div className="h-bar-note">{note}</div>}
    </div>
  );
}

function RiskScoreTimeline({ alerts = [], height = 90 }) {
  const max = 100;
  if (!alerts.length) return <div className="empty-state" style={{ padding: "20px" }}>No alert timeline data.</div>;

  const width = 100;
  const pts = alerts.map((a, i) => {
    const x = (i / (alerts.length - 1 || 1)) * width;
    const y = height - (a.risk_score / max) * (height - 10) - 5;
    return { x, y, ...a };
  });

  const colorFor = (level) =>
    level === "HIGH" ? "#ff6f8f" : level === "MEDIUM" ? "#ffb45e" : "#55d6ad";

  const polyline = pts.map((p) => `${p.x},${p.y}`).join(" ");
  const fillPts = `M${pts[0]?.x},${height} ${pts.map((p) => `${p.x},${p.y}`).join(" ")} ${pts[pts.length - 1]?.x},${height} Z`;

  return (
    <div className="risk-timeline-wrap">
      <svg
        viewBox={`0 0 100 ${height}`}
        preserveAspectRatio="none"
        style={{ width: "100%", height: `${height}px` }}
      >
        {/* threshold lines */}
        <line x1="0" y1={height - (60 / max) * (height - 10) - 5} x2="100" y2={height - (60 / max) * (height - 10) - 5} stroke="#ff6f8f" strokeWidth="0.3" strokeDasharray="2,2" />
        <line x1="0" y1={height - (30 / max) * (height - 10) - 5} x2="100" y2={height - (30 / max) * (height - 10) - 5} stroke="#ffb45e" strokeWidth="0.3" strokeDasharray="2,2" />
        <path d={fillPts} fill="#5B3FD6" fillOpacity={0.1} />
        <polyline points={polyline} fill="none" stroke="#5B3FD6" strokeWidth="0.8" strokeLinejoin="round" />
        {pts.map((p, i) => (
          <circle key={i} cx={p.x} cy={p.y} r="1.2" fill={colorFor(p.risk_level)} />
        ))}
      </svg>
      <div className="timeline-thresholds">
        <span style={{ color: "#991B1B" }}>HIGH &gt;60</span>
        <span style={{ color: "#92400E" }}>MEDIUM 30–60</span>
      </div>
    </div>
  );
}

/* ============================================================
   UTILITY
   ============================================================ */
function Metric({ label, value, note, color = "purple", trend }) {
  return (
    <article className="metric">
      <span className={`metric-icon ${color}`}>■</span>
      <p>{label}</p>
      <h2>{value ?? "—"}</h2>
      <small>{note}</small>
      {trend !== undefined && (
        <div className="metric-trend">
          <Sparkline data={trend} width={80} height={24} color={
            color === "red" ? "#ff6f8f" : color === "orange" ? "#ffb45e" : "#a58aff"
          } />
        </div>
      )}
    </article>
  );
}

function LiveDot({ active = true }) {
  return (
    <span
      className="live-dot"
      style={{ background: active ? "#55d6ad" : "#ff6f8f" }}
    />
  );
}

/* ============================================================
   MAIN APP
   ============================================================ */
function App() {
  const { logout, user, authFetch } = useAuth();
  const [health, setHealth] = useState(null);
  const [summary, setSummary] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [chartStats, setChartStats] = useState(null);
  const [adminStats, setAdminStats] = useState(null);
  const [errors, setErrors] = useState([]);
  const [loading, setLoading] = useState(true);
  const [assessing, setAssessing] = useState(false);
  const [assessMessage, setAssessMessage] = useState("");
  const [assessMessageType, setAssessMessageType] = useState("info");
  const [page, setPage] = useState("Overview");
  const [pendingResolveAlertId, setPendingResolveAlertId] = useState(null);
  const [lastRefresh, setLastRefresh] = useState(null);
  const [activityRefreshKey, setActivityRefreshKey] = useState(0);
  const [selectedEmployeeId, setSelectedEmployeeId] = useState(null);
  const autoRefreshRef = useRef(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    const problems = [];

    const requests = [
      ["health", API.health],
      ["summary", API.summary],
      ["alerts", `${API.alerts}?limit=100`],
      ["chartStats", API.chartStats],
      ["adminStats", API.adminStats],
    ];

    const results = await Promise.all(
      requests.map(async ([name, url]) => {
        try {
          const requiresAuth = name === "alerts" || name === "adminStats";
          const response = requiresAuth ? await authFetch(url) : await fetch(url);
          if (!response.ok) {
            if (response.status === 401) throw new Error("Authentication required or session expired. Please log in again.");
            if (response.status === 403) throw new Error("You do not have permission to access this information.");
            if (response.status >= 500) throw new Error(`Backend error (HTTP ${response.status}).`);
            throw new Error(`HTTP ${response.status}`);
          }
          return [name, await response.json(), null];
        } catch (error) {
          return [name, null, `${name}: ${error.message}`];
        }
      })
    );

    for (const [name, data, error] of results) {
      if (error) { problems.push(error); continue; }
      if (name === "health") setHealth(data);
      if (name === "summary") setSummary(data);
      if (name === "alerts") setAlerts(data.alerts ?? []);
      if (name === "chartStats") setChartStats(data);
      if (name === "adminStats") setAdminStats(data);
    }

    setErrors(problems);
    setLoading(false);
    setLastRefresh(new Date());
    setActivityRefreshKey((key) => key + 1);
  }, [authFetch]);

  const triggerLiveAssessment = async () => {
    setAssessing(true);
    setAssessMessage("");
    try {
    const resp = await authFetch("/api/live/collect", { method: "POST" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      const s = data.assessment_summary ?? {};
      const collector = data.collector ?? {};
      const hasStageFailure = ["partial", "failed"].includes(collector.status)
        || data.processor_status !== "completed"
        || data.assessment_status !== "completed"
        || data.database_status !== "completed";
      setAssessMessageType(hasStageFailure ? "warning" : "info");
      setAssessMessage(
        `Collector ${collector.status ?? "unknown"}: ${collector.message ?? "No collector status returned"} (${data.new_events_collected ?? 0} new events). Processor ${data.processor_status ?? "unknown"} (${data.new_events_processed ?? 0} classified; ${data.pending_event_count ?? "unknown"} pending). Assessment ${data.assessment_status ?? "unknown"} (${s.alerts_persisted ?? 0} new alerts). File events in DB: ${data.file_event_count ?? "unknown"}.`
      );
      await refresh();
    } catch (err) {
      setAssessMessageType("warning");
      setAssessMessage(`Assessment error: ${err.message}`);
    } finally {
      setAssessing(false);
    }
  };

  useEffect(() => {
    refresh();
    // Auto-refresh every 15 seconds
    autoRefreshRef.current = setInterval(refresh, 15000);
    return () => clearInterval(autoRefreshRef.current);
  }, [refresh]);

  const riskCounts = summary?.risk_level_counts ?? {};
  const historicalTotal = summary?.total_records;
  const dbAlertCount = alerts.length;

  const navItems = [
    ["Overview", "▦"],
    ["All Monitored Users", "◎"],
    ["Threat Alerts", "🛡️"],
    ["Incident Management", "⚖️"],
    ["User Intelligence", "◉"],
    ["Model Analytics", "🔬"],
    ["Simulation Dashboard", "◇"],
    ["System Status", "⚙️"],
    ["Employee Management", "👥"],
    ["Incident Review", "📋"],
  ];

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark">S</span>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <strong>Sentinel<span>IQ</span></strong>
              <span style={{
                background: "#EDE9FE",
                color: "#4527A0",
                border: "1px solid #DDD6FE",
                padding: "2px 7px",
                borderRadius: "10px",
                fontSize: "10px",
                fontWeight: "700",
                letterSpacing: "0.5px"
              }}>ADMIN</span>
            </div>
            <small>INSIDER THREAT ANALYTICS</small>
          </div>
        </div>

        <div className="nav-label">WORKSPACE</div>
        <nav>
          {navItems.map(([name, icon]) => (
            <button
              key={name}
              className={`nav-item ${page === name ? "active" : ""}`}
              onClick={() => setPage(name)}
            >
              <span>{icon}</span>{name}
            </button>
          ))}
        </nav>

        <div className="sidebar-stats">
          <div className="sidebar-stat-row">
            <span>Live Events</span>
            <strong>{chartStats?.total_events ?? health?.live_events_count ?? "—"}</strong>
          </div>
          <div className="sidebar-stat-row">
            <span>Open Alerts</span>
            <strong style={{ color: "#991B1B" }}>{chartStats?.open_alerts ?? "—"}</strong>
          </div>
          <div className="sidebar-stat-row">
            <span>Review Signals</span>
            <strong style={{ color: "#92400E" }}>{chartStats?.review_signals ?? "—"}</strong>
          </div>
        </div>

        <div className="sidebar-bottom">
          <LiveDot active={health?.status === "healthy"} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <strong>API connection</strong>
            <small>
              {health?.status === "healthy" ? "Connected (Port 5434 DB)" : "Connecting..."}
            </small>
            {lastRefresh && (
              <small style={{ color: "#4B5563" }}>
                Updated {lastRefresh.toLocaleTimeString()}
              </small>
            )}
            {user && (
              <small style={{ color: "#4527A0", marginTop: "6px", display: "block", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                👤 {user.full_name || user.username}
              </small>
            )}
            <button
              id="sidebar-logout-btn"
              onClick={() => { logout(); window.location.href = '/login'; }}
              style={{
                marginTop: "10px",
                width: "100%",
                background: "#FEF2F2",
                border: "1px solid #FECACA",
                color: "#991B1B",
                borderRadius: "6px",
                padding: "6px 10px",
                fontSize: "11px",
                cursor: "pointer",
                fontWeight: "600",
                textAlign: "center"
              }}
            >
              Sign Out
            </button>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <div className="eyebrow">SECURITY OPERATIONS / CERT R4.1 PIPELINE</div>
            <h1>{page}</h1>
            <p>Multi-Agent Insider Threat Detection and Behavioral Telemetry</p>
          </div>
          <div style={{ display: "flex", gap: "10px", alignItems: "center" }}>
            {loading && <span className="loading-pulse">Refreshing…</span>}
            <button
              className="refresh-button"
              style={{ background: "#5B3FD6", borderColor: "#5B3FD6" }}
              onClick={triggerLiveAssessment}
              disabled={assessing}
            >
              {assessing ? "Collecting & Scoring…" : "⚡ Collect & Assess"}
            </button>
            <button className="refresh-button" onClick={refresh} disabled={loading}>
              ↻ Refresh
            </button>
            {user && (
              <span style={{ color: "#4527A0", fontSize: "12px", display: "flex", alignItems: "center", gap: "4px" }}>
                <span>👤</span>
                <strong>{user.full_name || user.username}</strong>
              </span>
            )}
            <button
              id="topbar-logout-btn"
              className="refresh-button"
              style={{ background: "#FEF2F2", borderColor: "#FECACA", color: "#991B1B" }}
              onClick={() => { logout(); window.location.href = '/login'; }}
              title="Sign out of admin session"
            >
              Logout
            </button>
          </div>
        </header>

        {assessMessage && (
          <div className={`notice ${assessMessageType}`}>{assessMessage}</div>
        )}

        {errors.length > 0 && (
          <div className="notice warning">
            <strong>Some API endpoints unavailable.</strong>
            <p>{errors.join(" | ")}</p>
            <small>
              Authentication issues require signing in again; backend or database failures are reported separately.
            </small>
          </div>
        )}

        {page === "Overview" && (
          <OverviewTab
            health={health}
            summary={summary}
            riskCounts={riskCounts}
            historicalTotal={historicalTotal}
            dbAlertCount={dbAlertCount}
            alerts={alerts}
            chartStats={chartStats}
            adminStats={adminStats}
            onAssess={triggerLiveAssessment}
            assessing={assessing}
          />
        )}

        {page === "Threat Alerts" && (
          <ThreatAlertsTab alerts={alerts} onRefresh={refresh} />
        )}

        {page === "All Monitored Users" && (
          <AdminEmployeeManager
            onOpenEmployee={(employee) => {
              setSelectedEmployeeId(employee.user_id);
              setPage("User Intelligence");
            }}
          />
        )}

        {page === "User Intelligence" && (
          <AdminUserIntelligence
            initialEmployeeId={selectedEmployeeId}
            onOpenIncident={(alertId) => {
              setPendingResolveAlertId(alertId);
              setPage("Incident Review");
            }}
          />
        )}

        {page === "Incident Management" && (
          <IncidentManagementTab
            alerts={alerts}
            onRefresh={refresh}
            fileActivityRefreshKey={activityRefreshKey}
            onResolve={(alertId) => {
              setPendingResolveAlertId(alertId);
              setPage("Incident Review");
            }}
          />
        )}

        {page === "Simulation Dashboard" && <SimulationDashboardTab />}

        {page === "Model Analytics" && <ModelAnalyticsTab />}

        {page === "System Status" && (
          <SystemStatusTab health={health} onAssess={triggerLiveAssessment} assessing={assessing} />
        )}

        {page === "Employee Management" && (
          <AdminEmployeeManager
            onOpenEmployee={(employee) => {
              setSelectedEmployeeId(employee.user_id);
              setPage("User Intelligence");
            }}
          />
        )}

        {page === "Incident Review" && (
          <AdminIncidentManager
            initialAlertId={pendingResolveAlertId}
            onInitialIncidentHandled={() => setPendingResolveAlertId(null)}
          />
        )}

        <footer>
          <span>SENTINEL-IQ INSIDER THREAT DETECTION SYSTEM</span>
          <span>Verified CMU CERT r4.1 Multi-Agent Architecture | Live Windows System Monitor</span>
        </footer>
      </main>
    </div>
  );
}

/* ============================================================
   TAB: OVERVIEW (with charts)
   ============================================================ */
function OverviewTab({ health, summary, riskCounts, historicalTotal, dbAlertCount, alerts, chartStats, adminStats, onAssess, assessing }) {
  const [dist, setDist] = useState(null);
  const [alertTimeline, setAlertTimeline] = useState(null);
  const [cats, setCats] = useState(null);
  const [hist, setHist] = useState(null);
  const [systemHealth, setSystemHealth] = useState(null);

  useEffect(() => {
    const load = async () => {
      try {
        const [d, t, c, h, s] = await Promise.all([
          fetch(API.chartDistribution).then(r => r.ok ? r.json() : null),
          fetch(API.chartTimeline).then(r => r.ok ? r.json() : null),
          fetch(API.chartCategories).then(r => r.ok ? r.json() : null),
          fetch(API.chartRiskHist).then(r => r.ok ? r.json() : null),
          fetch(API.systemHealth).then(r => r.ok ? r.json() : null),
        ]);
        setDist(d);
        setAlertTimeline(t);
        setCats(c);
        setHist(h);
        setSystemHealth(s);
      } catch (_) {}
    };
    load();
  }, []);

  const levelColors = { HIGH: "#ff6f8f", MEDIUM: "#ffb45e", LOW: "#55d6ad" };
  const statusColors = {
    OPEN: "#ff6f8f", INVESTIGATING: "#ffb45e",
    RESOLVED: "#55d6ad", FALSE_POSITIVE: "#858da8",
  };

  const donutSegments = (dist?.by_level ?? []).map((s) => ({
    value: s.count,
    color: levelColors[s.label] || "#7957ef",
    label: s.label,
  }));

  const statusSegments = (dist?.by_status ?? []).map((s) => ({
    value: s.count,
    color: statusColors[s.label] || "#7957ef",
    label: s.label,
  }));

  const histBars = (hist?.buckets ?? []).map((b) => ({
    label: b.label,
    shortLabel: b.start.toString(),
    value: b.count,
    color: b.start >= 65 ? "#ff6f8f" : b.start >= 30 ? "#ffb45e" : "#55d6ad",
  }));

  const catBars = (cats?.categories ?? []).map((c) => ({
    label: c.label,
    shortLabel: c.label.replace("SERVICE_", "SVC_").replace("UNCLASSIFIED", "UNCLASS"),
    value: c.count,
    color: c.label === "SERVICE_INSTALLED" ? "#ff6f8f"
      : c.label === "SERVICE_START_TYPE_CHANGED" ? "#ffb45e" : "#7957ef",
  }));

  const riskTimelineData = (alertTimeline?.alerts ?? []).map(a => a.risk_score);

  return (
    <>
      {/* Status Banner */}
      <section className="status-banner">
        <div>
          <span className="live-indicator" style={{ background: health?.status === "healthy" ? "#55d6ad" : health?.status === "degraded" ? "#ffb45e" : "#a58aff" }} />
          <strong>System Status: {health?.status ? health.status.charAt(0).toUpperCase() + health.status.slice(1) : "Connecting…"}</strong>
          <p>
            Historical multi-agent fusion active across{" "}
            {historicalTotal?.toLocaleString() ?? "342,706"} user-days.
            Live Windows telemetry pipeline: {health?.live_events_count ?? 0} events ingested,{" "}
            {dbAlertCount} persisted alert(s) in database.
          </p>
        </div>
        <span className="status-tag" style={{
          background: health?.status === "healthy" ? "#DCFCE7" : health?.status === "degraded" ? "#FEF3C7" : "#EDE9FE",
          color: health?.status === "healthy" ? "#166534" : health?.status === "degraded" ? "#92400E" : "#4527A0",
        }}>
          {health?.status ? health.status.toUpperCase() : "PENDING"}
        </span>
      </section>

      {/* KPI Cards */}
      <section className="metrics-grid">
        <Metric
          label="Monitored Users"
          value={adminStats?.monitored_users ?? "—"}
          note="Active employee accounts"
          color="blue"
        />
        <Metric
          label="Live Events Ingested"
          value={(chartStats?.total_events ?? health?.live_events_count ?? "—").toLocaleString?.() ?? (chartStats?.total_events ?? "—")}
          note="Records in PostgreSQL"
          color="blue"
        />
        <Metric
          label="Open Alerts"
          value={adminStats?.open_alerts ?? chartStats?.open_alerts ?? "—"}
          note="Security detections awaiting review"
          color="red"
        />
        <Metric
          label="Open Incidents"
          value={adminStats?.open_incidents ?? "—"}
          note="Tracked investigation records"
          color="orange"
        />
        <Metric
          label="Review Signals"
          value={chartStats?.review_signals ?? "—"}
          note="Service lifecycle events (7040/7045)"
          color="orange"
        />
        <Metric
          label="Avg Risk Score"
          value={chartStats?.avg_risk_score ?? "—"}
          note={`Max: ${chartStats?.max_risk_score ?? "—"} / 100`}
        />
      </section>

      {/* Component Health Status */}
      {systemHealth && (
        <section className="panel" style={{ marginBottom: "16px" }}>
          <div className="panel-heading">
            <div>
              <h2>Component Health</h2>
              <p>Per-component operational status from live system checks.</p>
            </div>
            <span className="pill">LIVE SYSTEM</span>
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "12px" }}>
            {Object.entries(systemHealth.components || {}).map(([key, c]) => {
              const statusColor =
                c.status === "Operational" ? "#166534" :
                c.status === "Degraded" ? "#92400E" :
                c.status === "Offline" ? "#991B1B" :
                c.status === "Not configured" ? "#4B5563" : "#4527A0";
              return (
                <div
                  key={key}
                  style={{
                    flex: "1 1 200px",
                    background: "#FFFFFF",
                    borderRadius: "8px",
                    padding: "12px",
                    border: "1px solid #D1D5DB",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "4px" }}>
                    <strong style={{ fontSize: "13px" }}>{c.name}</strong>
                    <span
                      style={{
                        background: statusColor + "20",
                        color: statusColor,
                        padding: "2px 8px",
                        borderRadius: "10px",
                        fontSize: "10px",
                        fontWeight: "700",
                      }}
                    >
                      {c.status}
                    </span>
                  </div>
                  <div style={{ fontSize: "12px", color: "#374151", marginBottom: "4px" }}>{c.metric}</div>
                  <div style={{ fontSize: "11px", color: "#4B5563" }}>{c.description}</div>
                  {c.last_check && (
                    <div style={{ fontSize: "10px", color: "#4B5563", marginTop: "4px" }}>
                      Last checked: {new Date(c.last_check).toLocaleTimeString()}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* Charts Row 1: Donut + Risk Score Timeline */}
      <section className="content-grid chart-row">
        {/* Alert Distribution Donut */}
        <article className="panel">
          <div className="panel-heading">
            <div>
              <h2>Alert Risk Distribution</h2>
              <p>Breakdown by threat level (live DB)</p>
            </div>
            <span className="pill">LIVE DB</span>
          </div>
          <div className="donut-layout">
            <DonutChart
              segments={donutSegments.length ? donutSegments : [{ value: 1, color: "#E5E7EB" }]}
              size={130}
              strokeWidth={22}
              label={dist?.total ?? dbAlertCount}
              sublabel="Total Alerts"
            />
            <div className="donut-legend">
              {(dist?.by_level ?? []).map((seg) => (
                <div key={seg.label} className="legend-row">
                  <span className="legend-dot" style={{ background: levelColors[seg.label] || "#7957ef" }} />
                  <span>{seg.label}</span>
                  <strong style={{ marginLeft: "auto" }}>{seg.count}</strong>
                </div>
              ))}
              {(dist?.by_status ?? []).map((seg) => (
                <div key={seg.label} className="legend-row" style={{ opacity: 0.7 }}>
                  <span className="legend-dot" style={{ background: statusColors[seg.label] || "#555" }} />
                  <span style={{ fontSize: "10px" }}>{seg.label}</span>
                  <strong style={{ marginLeft: "auto", fontSize: "10px" }}>{seg.count}</strong>
                </div>
              ))}
            </div>
          </div>
        </article>

        {/* Risk Score Timeline Sparkline */}
        <article className="panel">
          <div className="panel-heading">
            <div>
              <h2>Risk Score Timeline</h2>
              <p>Alert scores chronologically (latest 100)</p>
            </div>
            <span className="pill">LIVE ALERTS</span>
          </div>
          <RiskScoreTimeline alerts={alertTimeline?.alerts ?? []} height={90} />
          <div className="timeline-legend">
            {(alertTimeline?.alerts ?? []).slice(-5).reverse().map((a, i) => (
              <div key={i} className="tl-row">
                <span className={`badge ${a.risk_level?.toLowerCase()}`} style={{ fontSize: "9px", padding: "3px 6px" }}>
                  {a.risk_level}
                </span>
                <span style={{ fontSize: "10px", color: "#4B5563" }}>
                  Score: <strong>{a.risk_score}</strong>
                </span>
                <span style={{ fontSize: "9px", color: "#4B5563" }}>
                  {a.detected_at ? new Date(a.detected_at).toLocaleDateString() : ""}
                </span>
              </div>
            ))}
          </div>
        </article>
      </section>

      {/* Charts Row 2: Risk Histogram + Event Categories */}
      <section className="content-grid chart-row">
        {/* Risk Score Histogram */}
        <article className="panel">
          <div className="panel-heading">
            <div>
              <h2>Risk Score Distribution</h2>
              <p>Histogram of alert score buckets (0–100)</p>
            </div>
          </div>
          <div style={{ paddingTop: "8px" }}>
            <BarChart bars={histBars} height={80} />
            <div className="chart-x-labels">
              <span>0</span>
              <span>30</span>
              <span>60</span>
              <span>100</span>
            </div>
            <div className="chart-legend-row">
              <span><span className="risk-dot low" />&nbsp;LOW ≤25</span>
              <span><span className="risk-dot medium" />&nbsp;MEDIUM 30–60</span>
              <span><span className="risk-dot high" />&nbsp;HIGH &gt;60</span>
            </div>
          </div>
        </article>

        {/* Event Category Bar Chart */}
        <article className="panel">
          <div className="panel-heading">
            <div>
              <h2>Event Categories</h2>
              <p>Live event classification breakdown</p>
            </div>
            <span className="pill">LIVE PROCESSOR</span>
          </div>
          <BarChart bars={catBars} height={80} />
          <div style={{ marginTop: "12px" }}>
            {(cats?.top_codes ?? []).slice(0, 5).map((c) => (
              <div key={c.code} className="system-row" style={{ padding: "7px 0" }}>
                <span style={{ fontFamily: "monospace", fontSize: "11px" }}>Code {c.code}</span>
                <div style={{ flex: 1, margin: "0 12px" }}>
                  <div style={{
                    height: "4px", borderRadius: "4px", background: "#E5E7EB",
                    overflow: "hidden",
                  }}>
                    <div style={{
                      height: "100%",
                      width: `${(c.count / (cats?.total || 1)) * 100}%`,
                      background: "#7957ef",
                      transition: "width 0.5s",
                    }} />
                  </div>
                </div>
                <strong style={{ fontSize: "11px", minWidth: "28px", textAlign: "right" }}>{c.count}</strong>
              </div>
            ))}
          </div>
        </article>
      </section>

      {/* Historical Risk Distribution + System Health */}
      <section className="content-grid">
        <article className="panel">
          <div className="panel-heading">
            <div>
              <h2>Historical Risk Distribution</h2>
              <p>Supervisor agent risk fusion results</p>
            </div>
            <span className="pill">HISTORICAL BATCH</span>
          </div>

          {summary ? (
            <div className="risk-list">
              {["HIGH", "MEDIUM", "LOW"].map((level) => {
                const count = Number(riskCounts[level] ?? 0);
                const total = Number(historicalTotal ?? 0);
                const percent = total ? (count / total) * 100 : 0;
                return (
                  <div className="risk-row" key={level}>
                    <div>
                      <span className={`risk-dot ${level.toLowerCase()}`} />
                      <strong>{level} Threat</strong>
                      <span className="risk-count">{count.toLocaleString()} rows ({percent.toFixed(2)}%)</span>
                    </div>
                    <div className="progress-track">
                      <div
                        className={`progress-fill ${level.toLowerCase()}`}
                        style={{ width: `${Math.max(percent, 0.5)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
              <small className="muted">
                Source: {summary.data_source ?? "data/outputs/alert_explanations.parquet"}
              </small>
            </div>
          ) : (
            <div className="empty-state">Historical summary is unavailable.</div>
          )}
        </article>

        <article className="panel">
          <div className="panel-heading">
            <div>
              <h2>Runtime Services Health</h2>
              <p>Active pipeline daemon and storage components</p>
            </div>
          </div>
          <div className="system-row">
            <span>FastAPI Server</span>
            <strong style={{ color: health ? "#166534" : "#991B1B" }}>
              {health ? "Operational" : "Unavailable"}
            </strong>
          </div>
          <div className="system-row">
            <span>PostgreSQL (Port 5434)</span>
            <strong style={{ color: health?.database === "connected" ? "#166534" : "#991B1B" }}>
              {health?.database === "connected" ? "Connected" : "Disconnected"}
            </strong>
          </div>
          <div className="system-row">
            <span>Windows Event Collector</span>
            <strong style={{
              color: health?.collector_status === "operational"
                ? "#166534"
                : health?.collector_status === "degraded" ? "#92400E" : "#991B1B",
            }}>
              {health?.collector_status
                ? health.collector_status.charAt(0).toUpperCase() + health.collector_status.slice(1)
                : "Unknown"}
            </strong>
          </div>
          <div className="system-row">
            <span>Live Events Ingested</span>
            <strong>{health?.live_events_count ?? 0} events</strong>
          </div>
          <div className="system-row">
            <span>Live Events Processed</span>
            <strong>{health?.live_processed_count ?? 0} events</strong>
          </div>
          <div className="system-row">
            <span>Unique Hosts Seen</span>
            <strong>{chartStats?.unique_hosts ?? "—"}</strong>
          </div>
          <div className="system-row">
            <span>Live Risk Scoring & Persistence</span>
            <strong style={{
              color: health?.live_scoring_status === "operational"
                ? "#166534"
                : health?.live_scoring_status === "degraded" ? "#991B1B" : "#92400E",
            }}>
              {health?.live_scoring_status
                ? health.live_scoring_status.replaceAll("_", " ")
                  .replace(/\b\w/g, letter => letter.toUpperCase())
                : "Unknown"}
            </strong>
          </div>
        </article>
      </section>

      {/* Recent DB Alerts */}
      <section className="panel alerts-panel">
        <div className="panel-heading">
          <div>
            <h2>Recent Database Alerts</h2>
            <p>Persisted security alerts from live Windows System event correlation</p>
          </div>
          <span className="pill">LIVE POSTGRESQL</span>
        </div>
        <AlertTable alerts={alerts.slice(0, 5)} />
      </section>
    </>
  );
}

/* ============================================================
   HUMAN-READABLE ALERT EVIDENCE
   ============================================================ */
function AlertEvidenceDetails({ alert }) {
  const evidence = alert?.agent_evidence && typeof alert.agent_evidence === "object"
    ? alert.agent_evidence
    : {};
  const rules = Array.isArray(evidence.triggered_rules) ? evidence.triggered_rules : [];
  const correlations = Array.isArray(evidence.correlated_events) ? evidence.correlated_events : [];
  const scoring = evidence.scoring_breakdown && typeof evidence.scoring_breakdown === "object"
    ? evidence.scoring_breakdown
    : {};
  const extracted = evidence.extracted_evidence && typeof evidence.extracted_evidence === "object"
    ? evidence.extracted_evidence
    : {};
  const mapping = getEventAgentMapping(
    evidence.source_event_code || alert?.event_code,
    alert?.event_source || "",
    evidence
  );
  const knownKeys = new Set([
    "detection_source", "scoring_mode", "signal_status", "event_category",
    "source_event_code", "triggered_rules", "correlated_events",
    "scoring_breakdown", "extracted_evidence", "multimodal_cert_agents",
  ]);
  const additionalEvidence = Object.entries(evidence).filter(([key, value]) =>
    !knownKeys.has(key) && value !== null && value !== undefined && value !== ""
  );
  const label = (value) => String(value ?? "—").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());

  return (
    <div className="evidence-box alert-evidence-readable">
      <h4>Supporting Evidence</h4>

      <section className="alert-evidence-section">
        <h5>Detection context</h5>
        <div className="incident-evidence-grid">
          <div className="incident-evidence-field"><span>Detection source</span><strong>{evidence.detection_source || evidence.scoring_mode || "Not supplied"}</strong></div>
          <div className="incident-evidence-field"><span>Detection engine</span><strong>{getActualDetectionEngine(evidence)}</strong></div>
          <div className="incident-evidence-field"><span>Event category</span><strong>{label(evidence.event_category || alert?.event_category)}</strong></div>
          <div className="incident-evidence-field"><span>Windows event code</span><strong>{evidence.source_event_code || alert?.event_code || "—"}</strong></div>
          <div className="incident-evidence-field"><span>Signal status</span><strong>{label(evidence.signal_status)}</strong></div>
          <div className="incident-evidence-field"><span>Agent / event domain</span><strong>{mapping.label}</strong></div>
        </div>
        <p className="alert-evidence-note">{mapping.basis}</p>
      </section>

      <section className="alert-evidence-section">
        <h5>Triggered rules <span className="evidence-count">{rules.length}</span></h5>
        {rules.length ? (
          <div className="triggered-rule-list">
            {rules.map((rule, index) => (
              <div className="triggered-rule" key={`${rule.rule || "rule"}-${index}`}>
                <div><strong>{label(rule.rule || `Rule ${index + 1}`)}</strong><p>{rule.description || "No rule description supplied."}</p></div>
                <span>{Number(rule.score ?? 0) >= 0 ? "+" : ""}{Number(rule.score ?? 0).toFixed(1)}</span>
              </div>
            ))}
          </div>
        ) : <p className="alert-evidence-empty">No triggered-rule details were supplied for this alert.</p>}
      </section>

      <div className="alert-evidence-two-column">
        <section className="alert-evidence-section">
          <h5>Scoring breakdown</h5>
          {Object.keys(scoring).length ? <EvidenceValue value={scoring} /> : <p className="alert-evidence-empty">No scoring breakdown supplied.</p>}
        </section>
        <section className="alert-evidence-section">
          <h5>Extracted event evidence</h5>
          {Object.keys(extracted).length ? <EvidenceValue value={extracted} /> : <p className="alert-evidence-empty">No extracted event fields supplied.</p>}
        </section>
      </div>

      <section className="alert-evidence-section">
        <h5>Correlated events <span className="evidence-count">{correlations.length}</span></h5>
        {correlations.length ? <EvidenceValue value={correlations} /> : <p className="alert-evidence-empty">No correlated events recorded.</p>}
      </section>

      {evidence.multimodal_cert_agents && (
        <section className="alert-evidence-section">
          <h5>Historical CERT agent availability</h5>
          <p className="alert-evidence-note">{String(evidence.multimodal_cert_agents).replace(/_/g, " ")}</p>
        </section>
      )}

      {additionalEvidence.length > 0 && (
        <section className="alert-evidence-section">
          <h5>Additional evidence</h5>
          <div className="incident-evidence-grid">
            {additionalEvidence.map(([key, value]) => (
              <div className="incident-evidence-field" key={key}><span>{label(key)}</span><strong><EvidenceValue value={value} /></strong></div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

/* ============================================================
   ALERT TABLE COMPONENT
   ============================================================ */
function AlertTable({ alerts = [], onStatusUpdate }) {
  const [expandedId, setExpandedId] = useState(null);

  if (alerts.length === 0) {
    return (
      <div className="empty-state">
        <span>✓</span>
        <strong>No active security alerts</strong>
        <p>No security alerts are currently recorded in the PostgreSQL database.</p>
      </div>
    );
  }

  return (
    <div className="table-wrap alert-table-wrap">
      <table className="alert-table">
        <colgroup>
          <col className="alert-col-id" />
          <col className="alert-col-time" />
          <col className="alert-col-user" />
          <col className="alert-col-event" />
          <col className="alert-col-score" />
          <col className="alert-col-level" />
          <col className="alert-col-priority" />
          <col className="alert-col-status" />
          <col className="alert-col-description" />
          <col className="alert-col-evidence" />
        </colgroup>
        <thead>
          <tr>
            <th>Alert ID</th>
            <th>Detected At</th>
            <th>User</th>
            <th>Event / Alert</th>
            <th>Risk Score</th>
            <th>Risk Level</th>
            <th>Priority</th>
            <th>Status</th>
            <th>Description</th>
            <th>Evidence</th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((a) => {
            const isExpanded = expandedId === a.alert_id;
            return (
              <Fragment key={a.alert_id}>
              <tr className="alert-table-row" style={{ verticalAlign: "top" }}>
                <td><strong>#{a.alert_id}</strong></td>
                <td className="alert-timestamp">{a.detected_at ? new Date(a.detected_at).toLocaleString(undefined, { timeZone: "Asia/Kolkata" }) : "—"}</td>
                <td><code>{a.user_name || "SYSTEM"}</code></td>
                <td>
                  <div>{a.event_category || a.event_code || a.event_source || "Security alert"}</div>
                  <small style={{ color: "#4527A0", fontWeight: "700" }}>
                    {getEventAgentMapping(a.event_code, a.event_source || "", a.agent_evidence || {}).label}
                  </small>
                </td>
                <td>
                  {a.risk_score == null
                    ? <span title="The live or historical output did not provide a verified numeric score">Score unavailable</span>
                    : <><strong>{typeof a.risk_score === "number" ? a.risk_score.toFixed(1) : a.risk_score}</strong> / 100</>}
                </td>
                <td>
                  <span className={`badge ${String(a.risk_level).toLowerCase()}`}>
                    {a.risk_level}
                  </span>
                </td>
                <td>
                  <span className="badge priority-badge">
                    {a.priority}
                  </span>
                </td>
                <td>
                  <span className={`badge ${String(a.status).toLowerCase()}`}>
                    {a.status}
                  </span>
                </td>
                <td className="alert-description">
                  <p>{a.explanation || "No description provided."}</p>
                  {a.recommended_action && (
                    <small>Action: {a.recommended_action}</small>
                  )}
                </td>
                <td className="alert-evidence-action">
                  <button
                    className="evidence-toggle"
                    onClick={() => setExpandedId(isExpanded ? null : a.alert_id)}
                  >
                    {isExpanded ? "Hide" : "Evidence"}
                  </button>
                </td>
              </tr>
              {isExpanded && (
                <tr className="alert-evidence-row">
                  <td colSpan={10}><AlertEvidenceDetails alert={a} /></td>
                </tr>
              )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/* ============================================================
   TAB: THREAT ALERTS
   ============================================================ */
function ThreatAlertsTab({ alerts = [], onRefresh }) {
  const { authFetch } = useAuth();
  const [levelFilter, setLevelFilter] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [priorityFilter, setPriorityFilter] = useState("ALL");
  const [agentFilter, setAgentFilter] = useState("ALL");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [sortField, setSortField] = useState("detected_at");
  const [sortDir, setSortDir] = useState("desc");
  const [dist, setDist] = useState(null);
  const [alertTimeline, setAlertTimeline] = useState(null);
  const [liveAssessments, setLiveAssessments] = useState([]);
  const [assessmentError, setAssessmentError] = useState("");

  useEffect(() => {
    Promise.all([
      fetch(API.chartDistribution).then(r => r.ok ? r.json() : null),
      fetch(API.chartTimeline).then(r => r.ok ? r.json() : null),
    ]).then(([d, t]) => { setDist(d); setAlertTimeline(t); });

    fetch(API.liveAssessments)
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      })
      .then((data) => {
        setLiveAssessments(Array.isArray(data.assessments) ? data.assessments : []);
        setAssessmentError("");
      })
      .catch((err) => setAssessmentError(`Could not load live assessments: ${err.message}`));
  }, [alerts]);

  const filtered = alerts.filter((a) => {
    if (levelFilter !== "ALL" && a.risk_level !== levelFilter) return false;
    if (statusFilter !== "ALL" && a.status !== statusFilter) return false;
    if (priorityFilter !== "ALL" && a.priority !== priorityFilter) return false;
    if (agentFilter !== "ALL") {
      const mapping = getEventAgentMapping(a.event_code, a.event_source || "", a.agent_evidence || {});
      if (!mapping.label.toLowerCase().includes(agentFilter.toLowerCase())) return false;
    }
    if (dateFrom && a.detected_at && new Date(a.detected_at) < new Date(`${dateFrom}T00:00:00+05:30`)) return false;
    if (dateTo && a.detected_at && new Date(a.detected_at) > new Date(`${dateTo}T23:59:59+05:30`)) return false;
    return true;
  }).sort((a, b) => {
    const va = a[sortField] ?? 0;
    const vb = b[sortField] ?? 0;
    return sortDir === "asc" ? (va > vb ? 1 : -1) : (va < vb ? 1 : -1);
  });

  const levelColors = { HIGH: "#ff6f8f", MEDIUM: "#ffb45e", LOW: "#55d6ad" };

  return (
    <section className="agent-page">
      {/* Summary cards at top */}
      <div className="metrics-grid">
        {["HIGH", "MEDIUM", "LOW"].map(lvl => {
          const count = alerts.filter(a => a.risk_level === lvl).length;
          return (
            <Metric
              key={lvl}
              label={`${lvl} Risk`}
              value={count}
              note={`${alerts.length ? ((count / alerts.length) * 100).toFixed(1) : 0}% of alerts`}
              color={lvl === "HIGH" ? "red" : lvl === "MEDIUM" ? "orange" : "blue"}
            />
          );
        })}
        <Metric
          label="Total Alerts"
          value={alerts.length}
          note="All risk levels combined"
        />
      </div>

      <article className="panel">
        <div className="panel-heading">
          <div>
            <h2>Recent Live Event Assessments</h2>
            <p>Current scores for recent events, including Low-risk activity that is not raised as an alert.</p>
          </div>
          <span className="pill">LIVE SCORES</span>
        </div>
        {assessmentError ? (
          <div className="empty-state"><strong>{assessmentError}</strong></div>
        ) : liveAssessments.length === 0 ? (
          <div className="empty-state">
            <strong>No live assessments available</strong>
            <p>Scores will appear here after the event processor assesses new events.</p>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Assessed At</th>
                  <th>Event</th>
                  <th>Category</th>
                  <th>User</th>
                  <th>Risk Score</th>
                  <th>Risk Level</th>
                  <th>Reason</th>
                </tr>
              </thead>
              <tbody>
                {liveAssessments.map((assessment) => (
                  <tr key={assessment.assessment_id}>
                    <td>{assessment.assessed_at ? new Date(assessment.assessed_at).toLocaleString() : "—"}</td>
                    <td>
                      <strong>{assessment.event_code || "—"}</strong>
                      <small style={{ display: "block", color: "#4B5563" }}>{assessment.event_source || "Unknown source"}</small>
                    </td>
                    <td>{String(assessment.event_category || "—").replace(/_/g, " ")}</td>
                    <td><code>{assessment.user_name || "SYSTEM"}</code></td>
                    <td><strong>{assessment.risk_score ?? "—"}</strong> / 100</td>
                    <td>
                      <span className={`badge ${String(assessment.risk_level || "unknown").toLowerCase()}`}>
                        {assessment.risk_level || "UNKNOWN"}
                      </span>
                    </td>
                    <td style={{ maxWidth: "320px", whiteSpace: "normal" }}>
                      {assessment.scoring_reason || "No scoring explanation supplied."}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </article>

      {/* Timeline chart */}
      {alertTimeline?.alerts?.length > 0 && (
        <article className="panel">
          <div className="panel-heading">
            <div><h2>Alert Risk Score Timeline</h2><p>Chronological view of scored alerts</p></div>
          </div>
          <RiskScoreTimeline alerts={alertTimeline.alerts} height={80} />
        </article>
      )}

      <div className="status-banner">
        <div>
          <strong>Live Threat Alerts Repository</strong>
          <p>Persisted alerts generated from Windows System events, correlation rules, and heuristic risk scoring.</p>
        </div>
        <span className="status-tag">{filtered.length} ALERTS MATCHED</span>
      </div>

      <div className="tab-filter-bar">
        <span style={{ fontSize: "11px", color: "#374151", alignSelf: "center", marginRight: "8px" }}>Threat Level:</span>
        {["ALL", "HIGH", "MEDIUM", "LOW"].map((lvl) => (
          <button
            key={lvl}
            className={`filter-btn ${levelFilter === lvl ? "active" : ""}`}
            onClick={() => setLevelFilter(lvl)}
          >
            {lvl}
          </button>
        ))}

        <span style={{ fontSize: "11px", color: "#374151", alignSelf: "center", margin: "0 8px 0 16px" }}>Status:</span>
        {["ALL", "OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"].map((st) => (
          <button
            key={st}
            className={`filter-btn ${statusFilter === st ? "active" : ""}`}
            onClick={() => setStatusFilter(st)}
          >
            {st}
          </button>
        ))}

        <select
          aria-label="Priority"
          value={priorityFilter}
          onChange={(event) => setPriorityFilter(event.target.value)}
          className="search-input"
          style={{ maxWidth: "130px", marginLeft: "12px" }}
        >
          {["ALL", "P1", "P2", "P3", "UNASSESSED"].map((priority) => (
            <option key={priority} value={priority}>{priority === "ALL" ? "All priorities" : priority}</option>
          ))}
        </select>
        <select
          aria-label="Source agent"
          value={agentFilter}
          onChange={(event) => setAgentFilter(event.target.value)}
          className="search-input"
          style={{ maxWidth: "170px", marginLeft: "8px" }}
        >
          {["ALL", "Rule", "Login", "File", "Device", "Network"].map((agent) => (
            <option key={agent} value={agent}>{agent === "ALL" ? "All agents" : `${agent} Agent`}</option>
          ))}
        </select>
        <input type="date" value={dateFrom} onChange={(event) => setDateFrom(event.target.value)} aria-label="Date from" style={{ marginLeft: "8px" }} />
        <input type="date" value={dateTo} onChange={(event) => setDateTo(event.target.value)} aria-label="Date to" style={{ marginLeft: "8px" }} />

        <span style={{ fontSize: "11px", color: "#374151", alignSelf: "center", margin: "0 8px 0 16px" }}>Sort:</span>
        <button
          className={`filter-btn ${sortField === "risk_score" ? "active" : ""}`}
          onClick={() => { setSortField("risk_score"); setSortDir(d => d === "desc" ? "asc" : "desc"); }}
        >
          Score {sortField === "risk_score" ? (sortDir === "desc" ? "↓" : "↑") : ""}
        </button>
        <button
          className={`filter-btn ${sortField === "detected_at" ? "active" : ""}`}
          onClick={() => { setSortField("detected_at"); setSortDir(d => d === "desc" ? "asc" : "desc"); }}
        >
          Date {sortField === "detected_at" ? (sortDir === "desc" ? "↓" : "↑") : ""}
        </button>
      </div>

      <article className="panel alerts-panel">
        <AlertTable alerts={filtered} />
      </article>
    </section>
  );
}

/* ============================================================
   TAB: USER INTELLIGENCE
   ============================================================ */
function UserIntelligenceTab() {
  const { authFetch } = useAuth();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [selectedUser, setSelectedUser] = useState(null);
  const [userDetail, setUserDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [search, setSearch] = useState("");

  useEffect(() => {
    authFetch(`${API.userIntelligence}?limit=50`)
      .then((r) => r.json())
      .then(setData)
      .catch((err) => console.error("User intel fetch error:", err))
      .finally(() => setLoading(false));
  }, [authFetch]);

  const viewUserDetail = async (userId) => {
    setSelectedUser(userId);
    setDetailLoading(true);
    try {
      const resp = await authFetch(`/api/users/intelligence/${userId}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      setUserDetail(await resp.json());
    } catch (err) {
      console.error(err);
    } finally {
      setDetailLoading(false);
    }
  };

  const users = (data?.users ?? []).filter(u =>
    !search || u.user.toLowerCase().includes(search.toLowerCase())
  );

  // Build sparkline trend for top users
  const topUsers = users.slice(0, 8);

  return (
    <section className="agent-page">
      <div className="status-banner">
        <div>
          <strong>User Behavioral Intelligence</strong>
          <p>Aggregated profile metrics across 1,000 users in the CMU CERT r4.1 dataset ranked by maximum risk score.</p>
        </div>
        <span className="status-tag">1,000 PROFILES MONITORED</span>
      </div>

      <div className="metrics-grid">
        <Metric label="Total Users Monitored" value={data?.total_users ?? 1000} note="Full CERT cohort" />
        <Metric label="True Malicious Users" value="4 / 4" note="100% captured in top risk ranks" color="red" />
        <Metric label="Users with HIGH Risk" value="2" note="Peak score ≥ 60.0 (ABB0427, HFC0492)" color="orange" />
        <Metric label="Users with MEDIUM Risk" value="51" note="Peak score ≥ 25.0" color="blue" />
      </div>

      {/* Top Users Horizontal Bars */}
      <article className="panel">
        <div className="panel-heading">
          <div><h2>Top User Risk Profiles</h2><p>Highest-risk users by peak score</p></div>
        </div>
        {topUsers.map(u => (
          <HorizontalBar
            key={u.user}
            label={u.user}
            value={u.max_risk_score.toFixed(1)}
            max={100}
            color={u.max_risk_score >= 60 ? "#ff6f8f" : u.max_risk_score >= 25 ? "#ffb45e" : "#55d6ad"}
            note={u.is_malicious ? "⚠ MALICIOUS" : ""}
          />
        ))}
      </article>

      <div className="content-grid" style={{ gridTemplateColumns: selectedUser ? "1.2fr 1fr" : "1fr" }}>
        <article className="panel">
          <div className="panel-heading">
            <div>
              <h2>Top Users by Behavioral Risk</h2>
              <p>Click any user to inspect their historical incident timeline</p>
            </div>
            <span className="pill">SORTED BY MAX RISK</span>
          </div>

          <div className="tab-filter-bar" style={{ marginBottom: "12px" }}>
            <input
              type="text"
              placeholder="Search user ID…"
              value={search}
              onChange={e => setSearch(e.target.value)}
              className="search-input"
            />
          </div>

          {loading ? (
            <p>Loading user intelligence...</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>User ID</th>
                    <th>Max Risk</th>
                    <th>Avg Risk</th>
                    <th>Threat Level</th>
                    <th>High Days</th>
                    <th>Med Days</th>
                    <th>CERT Ground Truth</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => (
                    <tr
                      key={u.user}
                      style={{ background: selectedUser === u.user ? "#F3F0FF" : "transparent" }}
                    >
                      <td><strong>{u.user}</strong></td>
                      <td>
                        <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                          <strong style={{ color: u.max_risk_score >= 60 ? "#991B1B" : u.max_risk_score >= 25 ? "#92400E" : "#166534" }}>
                            {u.max_risk_score.toFixed(1)}
                          </strong>
                          <div style={{ flex: 1, height: "3px", borderRadius: "3px", background: "#E5E7EB", overflow: "hidden", minWidth: "40px" }}>
                            <div style={{ height: "100%", width: `${u.max_risk_score}%`, background: u.max_risk_score >= 60 ? "#ff8da5" : u.max_risk_score >= 25 ? "#ffc37e" : "#55d6ad" }} />
                          </div>
                        </div>
                      </td>
                      <td>{u.avg_risk_score.toFixed(2)}</td>
                      <td>
                        <span className={`badge ${u.max_threat_level.toLowerCase()}`}>
                          {u.max_threat_level}
                        </span>
                      </td>
                      <td>{u.high_risk_days}</td>
                      <td>{u.medium_risk_days}</td>
                      <td>
                        {u.is_malicious ? (
                          <span className="badge high" style={{ fontWeight: "700" }}>MALICIOUS INSIDER</span>
                        ) : (
                          <span className="badge low">NORMAL USER</span>
                        )}
                      </td>
                      <td>
                        <button
                          className="filter-btn"
                          style={{ padding: "4px 8px" }}
                          onClick={() => viewUserDetail(u.user)}
                        >
                          {selectedUser === u.user ? "Selected" : "Timeline"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </article>

        {selectedUser && (
          <article className="panel">
            <div className="panel-heading">
              <div>
                <h2>User Profile: {selectedUser}</h2>
                <p>Elevated risk incidents and agent explanation timeline</p>
              </div>
              <button className="filter-btn" onClick={() => setSelectedUser(null)}>✕ Close</button>
            </div>

            {detailLoading ? (
              <p>Loading timeline...</p>
            ) : userDetail ? (
              <div>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px", marginBottom: "16px" }}>
                  <div className="system-row">
                    <span>Total Days:</span>
                    <strong>{userDetail.total_days_recorded}</strong>
                  </div>
                  <div className="system-row">
                    <span>Elevated Days:</span>
                    <strong style={{ color: "#991B1B" }}>{userDetail.elevated_risk_days}</strong>
                  </div>
                  <div className="system-row">
                    <span>Max Risk:</span>
                    <strong>{userDetail.max_risk_score}</strong>
                  </div>
                  <div className="system-row">
                    <span>Avg Risk:</span>
                    <strong>{userDetail.avg_risk_score}</strong>
                  </div>
                </div>

                {/* Sparkline for user's risk over time */}
                {userDetail.timeline?.length > 0 && (
                  <div style={{ marginBottom: "16px" }}>
                    <p style={{ fontSize: "10px", color: "#4B5563", marginBottom: "6px" }}>Risk score trend</p>
                    <Sparkline
                      data={userDetail.timeline.map(t => Number(t.supervisor_risk_score) || 0)}
                      width={260}
                      height={48}
                      color="#5B3FD6"
                    />
                  </div>
                )}

                <h3>Incident Timeline</h3>
                {userDetail.timeline?.length === 0 ? (
                  <p className="muted">No elevated risk days recorded for this user.</p>
                ) : (
                  <div style={{ display: "grid", gap: "12px", maxHeight: "420px", overflowY: "auto" }}>
                    {userDetail.timeline.map((item, idx) => (
                      <div key={idx} className="evidence-box">
                        <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "4px" }}>
                          <strong>{item.day ? new Date(item.day).toLocaleDateString() : `Day ${idx + 1}`}</strong>
                          <span className={`badge ${String(item.risk_level).toLowerCase()}`}>
                            {item.risk_level} ({Number(item.supervisor_risk_score).toFixed(1)}/100)
                          </span>
                        </div>
                        <p style={{ margin: "4px 0", fontSize: "11px", color: "#374151" }}>{item.explanation}</p>
                        <small style={{ color: "#4527A0" }}>{item.recommended_action}</small>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <p>No detail data.</p>
            )}
          </article>
        )}
      </div>
    </section>
  );
}

/* ============================================================
   TAB: INCIDENT MANAGEMENT
   ============================================================ */
function getEventAgentMapping(eventCode, eventSource = "", evidence = {}) {
  const code = String(eventCode ?? "");
  const source = String(eventSource ?? "").toLowerCase();
  const attachedAgentKeys = Object.keys(evidence || {}).filter((key) =>
    /(rule|login|file|device|network).*agent|agent.*(rule|login|file|device|network)/i.test(key)
  );
  if (attachedAgentKeys.length) {
    return {
      label: attachedAgentKeys.map((key) => key.replace(/_/g, " ")).join(", "),
      basis: "Agent-specific evidence is attached to this alert.",
      verified: true,
    };
  }
  if (["7045", "7040"].includes(code)) {
    return { label: "Rule Agent", basis: "Service lifecycle / rule-based event domain. The recorded live detector is the Windows rule engine, not the historical CERT Rule Agent output.", verified: false };
  }
  if (["4624", "4625", "4768", "4769", "4771", "4776"].includes(code) || source.includes("logon") || source.includes("login")) {
    return { label: "Login Agent", basis: "Login event-domain mapping only; it does not prove that the historical CERT Login Agent model ran for this alert.", verified: false };
  }
  if (["6416", "20001", "20003"].includes(code) || source.includes("device") || source.includes("usb")) {
    return { label: "Device Agent", basis: "Device / removable-media event-domain mapping only; no separate CERT Device Agent output is attached.", verified: false };
  }
  if (["4663", "4656", "4660"].includes(code) || source.includes("file")) {
    return { label: "Live File Activity", basis: "Windows file/object access event mapped to the live rule engine; this is separate from historical CERT File Agent output.", verified: false };
  }
  if (["5156", "5157", "5158"].includes(code) || source.includes("network") || source.includes("http") || source.includes("email")) {
    return { label: "Network Agent", basis: "Network / HTTP / email event-domain mapping only; no separate CERT Network Agent output is attached.", verified: false };
  }
  return { label: "Not identified", basis: "The event record does not provide enough information to map it to a specific agent domain.", verified: false };
}

function getActualDetectionEngine(evidence = {}) {
  const source = evidence.detection_source || evidence.scoring_mode || "";
  if (String(source).includes("SIMULATION_USING_LIVE_RULE_ENGINE")) return "Live Windows Rule Engine (simulation)";
  if (String(source).includes("LIVE_WINDOWS_SERVICE_RULE")) return "Live Windows Rule-Based Risk Engine";
  return source || "Detection engine not specified in the alert record";
}

function EvidenceValue({ value }) {
  if (value === null || value === undefined || value === "") return <span className="incident-muted">—</span>;
  if (Array.isArray(value)) {
    if (!value.length) return <span className="incident-muted">No records</span>;
    return (
      <div className="incident-evidence-list">
        {value.map((item, index) => (
          <div className="incident-evidence-list-item" key={index}>
            {typeof item === "object" && item !== null ? <EvidenceValue value={item} /> : String(item)}
          </div>
        ))}
      </div>
    );
  }
  if (typeof value === "object") {
    const entries = Object.entries(value);
    if (!entries.length) return <span className="incident-muted">No details available</span>;
    return (
      <div className="incident-evidence-grid">
        {entries.map(([key, item]) => (
          <div className="incident-evidence-field" key={key}>
            <span>{key.replace(/_/g, " ")}</span>
            <strong>{typeof item === "object" && item !== null ? <EvidenceValue value={item} /> : String(item ?? "—")}</strong>
          </div>
        ))}
      </div>
    );
  }
  return <>{String(value)}</>;
}

function IncidentManagementTab({ alerts = [], onRefresh, onResolve, fileActivityRefreshKey }) {
  const { authFetch } = useAuth();
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [updatingId, setUpdatingId] = useState(null);
  const [expandedId, setExpandedId] = useState(null);

  const updateStatus = async (alertId, newStatus) => {
    setUpdatingId(alertId);
    try {
      const resp = await authFetch(`/api/alerts/db/${alertId}/status`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: newStatus }),
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      if (onRefresh) onRefresh();
    } catch (err) {
      alert(`Failed to update status: ${err.message}`);
    } finally {
      setUpdatingId(null);
    }
  };

  const statusCounts = {
    OPEN: alerts.filter((a) => a.status === "OPEN").length,
    INVESTIGATING: alerts.filter((a) => a.status === "INVESTIGATING").length,
    RESOLVED: alerts.filter((a) => a.status === "RESOLVED").length,
    FALSE_POSITIVE: alerts.filter((a) => a.status === "FALSE_POSITIVE").length,
  };

  const filtered = alerts.filter((a) => statusFilter === "ALL" || a.status === statusFilter);
  const labelFor = (key) => String(key).replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
  const agentKeyPattern = /(rule|login|file|device|network).*agent|agent.*(rule|login|file|device|network)/i;

  return (
    <section className="agent-page incident-page">
      <div className="status-banner incident-banner">
        <div>
          <strong>Incident Triage & Investigation Management</strong>
          <p>Review evidence here. Use Resolve & Notify to record an employee-visible message and private admin notes.</p>
        </div>
        <span className="status-tag">ACTIVE WORKFLOW</span>
      </div>

      <div className="metrics-grid">
        <Metric label="Open Alerts" value={statusCounts.OPEN} note="Awaiting review" color="red" />
        <Metric label="Investigating" value={statusCounts.INVESTIGATING} note="Under analyst review" color="orange" />
        <Metric label="Resolved" value={statusCounts.RESOLVED} note="Marked resolved" color="blue" />
        <Metric label="False Positives" value={statusCounts.FALSE_POSITIVE} note="Marked as benign" />
      </div>

      <article className="panel incident-status-panel">
        <div className="incident-status-chart">
          <DonutChart
            size={112}
            strokeWidth={18}
            segments={[
              { value: statusCounts.OPEN, color: "#f06b83" },
              { value: statusCounts.INVESTIGATING, color: "#e9a64d" },
              { value: statusCounts.RESOLVED, color: "#42b99a" },
              { value: statusCounts.FALSE_POSITIVE, color: "#8996aa" },
            ]}
            label={alerts.length}
            sublabel="Incidents"
          />
        </div>
        <div className="incident-status-bars">
          {[ ["OPEN", "#f06b83"], ["INVESTIGATING", "#e9a64d"], ["RESOLVED", "#42b99a"], ["FALSE_POSITIVE", "#8996aa"] ].map(([st, color]) => (
            <HorizontalBar key={st} label={labelFor(st)} value={statusCounts[st]} max={alerts.length || 1} color={color} />
          ))}
        </div>
      </article>

      <LiveFileActivityPanel refreshToken={fileActivityRefreshKey} />

      <div className="tab-filter-bar incident-filters">
        { ["ALL", "OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"].map((st) => (
          <button key={st} className={`filter-btn ${statusFilter === st ? "active" : ""}`} onClick={() => setStatusFilter(st)}>
            {labelFor(st)} ({st === "ALL" ? alerts.length : statusCounts[st] ?? 0})
          </button>
        )) }
      </div>

      <article className="panel alerts-panel incident-queue-panel">
        <div className="panel-heading">
          <div>
            <h2>Incident Investigation Queue</h2>
            <p>Select an incident to inspect its detection source, scoring evidence and related events.</p>
          </div>
          <span className="pill">{filtered.length} MATCHED</span>
        </div>

        {filtered.length === 0 ? (
          <div className="empty-state"><span>✓</span><strong>No incidents in queue</strong><p>No alerts match the selected status filter.</p></div>
        ) : (
          <div className="incident-list">
            {filtered.map((a) => {
              const evidence = a.agent_evidence && typeof a.agent_evidence === "object" ? a.agent_evidence : {};
              const isExpanded = expandedId === a.alert_id;
              const triggeredRules = Array.isArray(evidence.triggered_rules) ? evidence.triggered_rules : [];
              const correlatedEvents = Array.isArray(evidence.correlated_events) ? evidence.correlated_events : [];
              const scoring = evidence.scoring_breakdown && typeof evidence.scoring_breakdown === "object" ? evidence.scoring_breakdown : null;
              const extracted = evidence.extracted_evidence && typeof evidence.extracted_evidence === "object" ? evidence.extracted_evidence : null;
              const agentEntries = Object.entries(evidence).filter(([key, value]) => agentKeyPattern.test(key) && value !== null && value !== undefined);
              const knownKeys = new Set(["triggered_rules", "correlated_events", "scoring_breakdown", "extracted_evidence", "detection_source", "scoring_mode", "signal_status", "event_category", "source_event_code", "multimodal_cert_agents"]);
              const otherEvidence = Object.fromEntries(Object.entries(evidence).filter(([key]) => !knownKeys.has(key) && !agentKeyPattern.test(key)));
              const score = Math.max(0, Math.min(100, Number(a.risk_score) || 0));
              const severity = String(a.risk_level || "UNKNOWN").toLowerCase();

              return (
                <article className={`incident-card ${isExpanded ? "expanded" : ""}`} key={a.alert_id}>
                  <div className="incident-card-main">
                    <div className="incident-id-block">
                      <span className="incident-id">INCIDENT #{a.alert_id}</span>
                      <span className={`badge ${severity}`}>{a.risk_level || "UNKNOWN"}</span>
                      <span className={`badge status-${String(a.status).toLowerCase()}`}>{labelFor(a.status || "UNKNOWN")}</span>
                    </div>
                    <div className="incident-summary-grid">
                      <div className="incident-summary-primary">
                        <h3>{evidence.event_category || a.event_category ? labelFor(evidence.event_category || a.event_category) : "Security alert"}</h3>
                        <p>{a.explanation || "No explanation was supplied for this alert."}</p>
                        <div className="incident-meta-line">
                          <span><b>User</b> {a.user_name || "SYSTEM"}</span>
                          <span><b>Event ID</b> {a.event_id ?? "—"}</span>
                          <span><b>Detected</b> {a.detected_at ? new Date(a.detected_at).toLocaleString() : "—"}</span>
                        </div>
                      </div>
                      <div className="incident-risk-block">
                        <div className="incident-risk-number"><strong>{score.toFixed(0)}</strong><span>/100</span></div>
                        <div className="incident-risk-track"><span className={`risk-fill ${severity}`} style={{ width: `${score}%` }} /></div>
                        <span className="incident-priority">Priority {a.priority || "—"}</span>
                      </div>
                    </div>
                    <div className="incident-card-footer">
                      <span className="incident-source-label">{evidence.detection_source || evidence.scoring_mode || "Detection source not provided"}</span>
                      <button className="incident-details-btn" onClick={() => setExpandedId(isExpanded ? null : a.alert_id)} aria-expanded={isExpanded}>
                        {isExpanded ? "Hide investigation details ↑" : "Investigate details ↓"}
                      </button>
                    </div>
                    <div className="incident-actions">
                      {a.status !== "INVESTIGATING" && <button className="btn-sm btn-investigate" disabled={updatingId === a.alert_id} onClick={() => updateStatus(a.alert_id, "INVESTIGATING")}>Investigate</button>}
                      {a.status !== "RESOLVED" && <button className="btn-sm btn-resolve" disabled={updatingId === a.alert_id} onClick={() => onResolve?.(a.alert_id)}>Resolve & Notify</button>}
                      {a.status !== "FALSE_POSITIVE" && <button className="btn-sm btn-fp" disabled={updatingId === a.alert_id} onClick={() => updateStatus(a.alert_id, "FALSE_POSITIVE")}>False Positive</button>}
                      {a.status !== "OPEN" && <button className="btn-sm btn-reopen" disabled={updatingId === a.alert_id} onClick={() => updateStatus(a.alert_id, "OPEN")}>Reopen</button>}
                    </div>
                  </div>

                  {isExpanded && (
                    <div className="incident-investigation">
                      <div className="investigation-heading"><div><span className="eyebrow">INVESTIGATION WORKSPACE</span><h3>Evidence & detection context</h3></div><span className="pill">ALERT #{a.alert_id}</span></div>
                      <div className="investigation-grid">
                        <section className="investigation-section">
                          <h4>Detection source</h4>
                          <p className="source-value">{evidence.detection_source || evidence.scoring_mode || "Not supplied by alert record"}</p>
                          <div className="incident-evidence-field"><span>Signal status</span><strong>{evidence.signal_status || "—"}</strong></div>
                          <div className="incident-evidence-field"><span>Event category</span><strong>{evidence.event_category || "—"}</strong></div>
                          <div className="incident-evidence-field"><span>Source event code</span><strong>{evidence.source_event_code || "—"}</strong></div>
                        </section>

                        <section className="investigation-section">
                          <h4>Risk assessment</h4>
                          <div className="investigation-score"><strong>{score.toFixed(1)}</strong><span>/ 100 · {a.risk_level || "UNKNOWN"}</span></div>
                          {scoring ? <EvidenceValue value={scoring} /> : <p className="incident-muted">No scoring breakdown was supplied.</p>}
                        </section>

                        <section className="investigation-section investigation-wide">
                          <h4>Triggered rules <span>{triggeredRules.length}</span></h4>
                          {triggeredRules.length ? (
                            <div className="triggered-rule-list">
                              {triggeredRules.map((rule, index) => (
                                <div className="triggered-rule" key={`${rule.rule || "rule"}-${index}`}>
                                  <div><strong>{rule.rule || `Rule ${index + 1}`}</strong><p>{rule.description || "No rule description supplied."}</p></div>
                                  <span>+{Number(rule.score ?? 0).toFixed(1)}</span>
                                </div>
                              ))}
                            </div>
                          ) : <p className="incident-muted">No triggered-rule details were supplied.</p>}
                        </section>

                        <section className="investigation-section investigation-wide">
                          <h4>Extracted event evidence</h4>
                          {extracted ? <EvidenceValue value={extracted} /> : <p className="incident-muted">No extracted event fields were supplied.</p>}
                        </section>

                        <section className="investigation-section investigation-wide">
                          <h4>Correlated events <span>{correlatedEvents.length}</span></h4>
                          {correlatedEvents.length ? <EvidenceValue value={correlatedEvents} /> : <p className="incident-muted">No correlated events were attached to this alert.</p>}
                        </section>

                        <section className="investigation-section investigation-wide">
                          <h4>Agent-specific evidence</h4>
                          {(() => {
                            const mapping = getEventAgentMapping(a.event_code || evidence.source_event_code, a.event_source || "", {
                              ...evidence,
                              event_category: evidence.event_category || a.event_category,
                            });
                            return (
                              <div className="agent-attribution-grid">
                                <div className="agent-evidence-card">
                                  <div className="agent-attribution-title">
                                    <h5>{mapping.label}</h5>
                                    <span className={`badge ${mapping.verified ? "low" : "medium"}`}>{mapping.verified ? "EVIDENCE ATTACHED" : "FUNCTIONAL MAPPING"}</span>
                                  </div>
                                  <p>{mapping.basis}</p>
                                </div>
                                <div className="agent-evidence-card">
                                  <h5>Actual detection engine</h5>
                                  <p>{getActualDetectionEngine(evidence)}</p>
                                  <p className="agent-attribution-note">A functional event-domain mapping is not proof that a separate historical CMU CERT agent model was executed.</p>
                                </div>
                              </div>
                            );
                          })()}
                          {agentEntries.length > 0 && agentEntries.map(([key, value]) => (
                            <div className="agent-evidence-card" key={key}><h5>Attached output · {labelFor(key)}</h5><EvidenceValue value={value} /></div>
                          ))}
                          {evidence.multimodal_cert_agents && (
                            <div className="agent-availability-note">
                              <strong>CERT agent availability</strong>
                              <p>{evidence.multimodal_cert_agents}</p>
                            </div>
                          )}
                        </section>

                        {Object.keys(otherEvidence).length > 0 && (
                          <section className="investigation-section investigation-wide">
                            <h4>Additional recorded evidence</h4>
                            <EvidenceValue value={otherEvidence} />
                          </section>
                        )}

                        <section className="investigation-section investigation-wide recommendation-section">
                          <h4>Recommended analyst action</h4>
                          <p>{a.recommended_action || "No recommended action was supplied."}</p>
                        </section>
                      </div>
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </article>
    </section>
  );
}

/* ============================================================
   TAB: SIMULATION DASHBOARD
   ============================================================ */
function SimulationDashboardTab() {
  const [runs, setRuns] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [detail, setDetail] = useState(null);
  const [loadingRuns, setLoadingRuns] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [riskFilter, setRiskFilter] = useState("ALL");
  const [scenarioKey, setScenarioKey] = useState("suspicious_service_install");
  const [hostName, setHostName] = useState("MY-WINDOWS-PC");
  const [userName, setUserName] = useState("test.user");

  const scenarios = [
    { key: "suspicious_service_install", name: "Suspicious Service Installation", level: "HIGH", description: "Suspicious service executable, user-writable path and non-standard account." },
    { key: "correlated_service_persistence", name: "Correlated Service Persistence", level: "MEDIUM", description: "Correlated service changes score 40, within the Medium band." },
    { key: "unusual_hours_login", name: "Unusual Hours Login", level: "MEDIUM", description: "Synthetic successful login at 02:15 IST; configured as a 60-point medium-priority review signal." },
    { key: "removable_device", name: "Removable Device Recognition", level: "LOW", description: "A single device-recognition event does not prove file transfer." },
    { key: "failed_login", name: "Failed Login Attempt", level: "LOW", description: "Single synthetic failed login attempt." },
  ];

  const loadRuns = async (preferredId = null) => {
    setLoadingRuns(true);
    setError("");
    try {
      const response = await fetch("/api/simulation/runs?limit=100");
      if (!response.ok) throw new Error(`Could not load simulation history (HTTP ${response.status})`);
      const data = await response.json();
      const items = Array.isArray(data.runs) ? data.runs : [];
      setRuns(items);
      const nextId = preferredId ?? selectedId ?? items[0]?.simulation_id ?? null;
      if (nextId && items.some((item) => Number(item.simulation_id) === Number(nextId))) setSelectedId(Number(nextId));
      else if (items.length) setSelectedId(Number(items[0].simulation_id));
      else { setSelectedId(null); setDetail(null); }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoadingRuns(false);
    }
  };

  useEffect(() => { loadRuns(); }, []);

  useEffect(() => {
    if (!selectedId) { setDetail(null); return; }
    let cancelled = false;
    const loadDetail = async () => {
      setLoadingDetail(true);
      try {
        const response = await fetch(`/api/simulation/runs/${selectedId}`);
        if (!response.ok) throw new Error(`Could not load simulation #${selectedId} (HTTP ${response.status})`);
        const data = await response.json();
        if (!cancelled) setDetail(data);
      } catch (err) {
        if (!cancelled) setError(err.message);
      } finally {
        if (!cancelled) setLoadingDetail(false);
      }
    };
    loadDetail();
    return () => { cancelled = true; };
  }, [selectedId]);

  const runScenario = async (event) => {
    event.preventDefault();
    setRunning(true);
    setError("");
    setMessage("");
    try {
      const response = await fetch("/api/simulation/run", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ scenario_key: scenarioKey, host_name: hostName.trim() || "SIMULATED-WINDOWS-HOST", user_name: userName.trim() || "simulated.user" }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || `Simulation failed (HTTP ${response.status})`);
      const matched = data.actual_result?.expected_result_matched;
      setMessage(`Simulation #${data.simulation_id} ${data.status}. Expected ${data.expected_result}; actual ${data.actual_result?.actual_risk_levels?.join(", ") || "not classified"}. ${matched ? "Expected result matched." : "Expected result did not match."}`);
      await loadRuns(data.simulation_id);
      setSelectedId(Number(data.simulation_id));
    } catch (err) {
      setError(err.message);
    } finally {
      setRunning(false);
    }
  };

  const visibleRuns = runs.filter((run) => {
    if (riskFilter === "ALL") return true;
    const levels = run.actual_result?.actual_risk_levels || [];
    const expected = run.expected_result?.expected_risk_level || run.expected_result;
    return levels.includes(riskFilter) || expected === riskFilter;
  });
  const totalEvents = runs.reduce((sum, run) => sum + Number(run.actual_result?.events_generated || 0), 0);
  const passedRuns = runs.filter((run) => run.actual_result?.expected_result_matched === true).length;
  const highRuns = runs.filter((run) => (run.actual_result?.actual_risk_levels || []).includes("HIGH")).length;
  const mediumRuns = runs.filter((run) => (run.actual_result?.actual_risk_levels || []).includes("MEDIUM")).length;
  const lowRuns = runs.filter((run) => (run.actual_result?.actual_risk_levels || []).includes("LOW")).length;
  const events = detail?.events || [];
  const simulation = detail?.simulation || {};
  const levelClass = (level) => String(level || "unknown").toLowerCase();
  const labelFor = (value) => String(value ?? "—").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
  const formatDate = (value) => value ? new Date(value).toLocaleString() : "—";

  return (
    <section className="agent-page simulation-page">
      <div className="status-banner simulation-banner">
        <div>
          <strong>Attack Simulation & Validation</strong>
          <p>Run safe synthetic Windows-event scenarios, review risk classifications and inspect the evidence produced by the live rule engine. Simulation records remain separate from real security incidents.</p>
        </div>
        <span className="status-tag">SYNTHETIC TEST ENVIRONMENT</span>
      </div>

      {error && <div className="notice warning"><strong>Simulation API issue</strong><p>{error}</p></div>}
      {message && <div className="notice info">{message}</div>}

      <div className="metrics-grid">
        <Metric label="Simulation Runs" value={runs.length} note="Stored test executions" color="blue" />
        <Metric label="Expected Results Matched" value={`${passedRuns}/${runs.length}`} note="Completed runs with matching classifications" color="blue" />
        <Metric label="Synthetic Events" value={totalEvents} note="Events generated across loaded runs" color="orange" />
        <Metric label="Risk-Level Coverage" value={`${[highRuns > 0, mediumRuns > 0, lowRuns > 0].filter(Boolean).length}/3`} note={`HIGH ${highRuns} · MEDIUM ${mediumRuns} · LOW ${lowRuns}`} color="red" />
      </div>

      <article className="panel simulation-launch-panel">
        <div className="panel-heading">
          <div><h2>Run a simulation scenario</h2><p>Uses the existing POST /api/simulation/run endpoint. Events are synthetic and are not inserted into the live security event or alert tables.</p></div>
          <span className="pill">SAFE SIMULATION</span>
        </div>
        <form className="simulation-form" onSubmit={runScenario}>
          <label>Scenario
            <select value={scenarioKey} onChange={(e) => setScenarioKey(e.target.value)}>
              {scenarios.map((scenario) => <option key={scenario.key} value={scenario.key}>{scenario.name} · Expected {scenario.level}</option>)}
            </select>
          </label>
          <label>Host name
            <input value={hostName} onChange={(e) => setHostName(e.target.value)} placeholder="MY-WINDOWS-PC" />
          </label>
          <label>User name
            <input value={userName} onChange={(e) => setUserName(e.target.value)} placeholder="test.user" />
          </label>
          <button className="refresh-button simulation-run-button" type="submit" disabled={running}>{running ? "Running scenario…" : "▶ Run simulation"}</button>
        </form>
        <p className="simulation-scenario-note">{scenarios.find((scenario) => scenario.key === scenarioKey)?.description}</p>
      </article>

      <article className="panel simulation-history-panel">
        <div className="panel-heading">
          <div><h2>Simulation history</h2><p>Select a run to inspect its event-level detection evidence.</p></div>
          <div className="simulation-history-actions">
            <select value={riskFilter} onChange={(e) => setRiskFilter(e.target.value)} aria-label="Filter simulations by risk level">
              <option value="ALL">All risk levels</option><option value="HIGH">HIGH</option><option value="MEDIUM">MEDIUM</option><option value="LOW">LOW</option>
            </select>
            <button className="refresh-button" onClick={() => loadRuns()} disabled={loadingRuns}>{loadingRuns ? "Refreshing…" : "↻ Refresh history"}</button>
          </div>
        </div>
        {loadingRuns ? <p className="muted">Loading simulation runs…</p> : visibleRuns.length === 0 ? (
          <div className="empty-state"><span>i</span><strong>No simulation runs found</strong><p>Run a scenario above or change the risk filter.</p></div>
        ) : (
          <div className="simulation-run-list">
            {visibleRuns.map((run) => {
              const expected = run.expected_result?.expected_risk_level || run.expected_result || "—";
              const actualLevels = run.actual_result?.actual_risk_levels || [];
              const actual = [...new Set(actualLevels)].join(", ") || "—";
              const matched = run.actual_result?.expected_result_matched === true;
              return (
                <button type="button" key={run.simulation_id} className={`simulation-run-row ${Number(selectedId) === Number(run.simulation_id) ? "selected" : ""}`} onClick={() => setSelectedId(Number(run.simulation_id))}>
                  <span className="simulation-run-id">#{run.simulation_id}</span>
                  <span className="simulation-run-info"><strong>{run.scenario_name || labelFor(run.scenario_key)}</strong><small>{run.host_name || "—"} · {run.user_name || "—"} · {formatDate(run.started_at)}</small></span>
                  <span className={`badge ${levelClass(actualLevels[0] || expected)}`}>{actual}</span>
                  <span className={`simulation-match ${matched ? "matched" : "mismatch"}`}>{matched ? "✓ MATCH" : "✕ MISMATCH"}</span>
                </button>
              );
            })}
          </div>
        )}
      </article>

      <article className="panel simulation-detail-panel">
        <div className="panel-heading">
          <div><h2>Run investigation</h2><p>{simulation.simulation_id ? `Simulation #${simulation.simulation_id} · ${simulation.scenario_name || "Scenario"}` : "Detailed event-level evidence"}</p></div>
          {simulation.status && <span className={`badge ${simulation.status === "COMPLETED" ? "low" : "medium"}`}>{simulation.status}</span>}
        </div>
        {loadingDetail ? <p className="muted">Loading run details…</p> : !simulation.simulation_id ? (
          <div className="empty-state"><span>↗</span><strong>Select a simulation run</strong><p>Risk scores, triggered rules, extracted evidence and correlations will appear here.</p></div>
        ) : (
          <>
            <div className="simulation-run-summary">
              <div><span>Expected risk</span><strong>{simulation.expected_result?.expected_risk_level || "—"}</strong></div>
              <div><span>Events generated</span><strong>{simulation.actual_result?.events_generated ?? events.length}</strong></div>
              <div><span>Events detected</span><strong>{simulation.actual_result?.events_detected ?? 0}</strong></div>
              <div><span>Result validation</span><strong className={simulation.actual_result?.expected_result_matched ? "text-success" : "text-warning"}>{simulation.actual_result?.expected_result_matched ? "MATCHED" : "NOT MATCHED"}</strong></div>
            </div>
            <div className="simulation-event-list">
              {events.map((event) => {
                const evidence = event.detection_evidence || {};
                const mapping = getEventAgentMapping(event.event_code, event.event_source, evidence);
                const score = Math.max(0, Math.min(100, Number(event.detected_risk_score) || 0));
                const rules = evidence.triggered_rules || [];
                const breakdown = evidence.scoring_breakdown || {};
                const extracted = evidence.extracted_evidence || {};
                const correlations = evidence.correlated_events || [];
                return (
                  <section className="simulation-event-card" key={event.sim_event_id}>
                    <div className="simulation-event-heading">
                      <div><span className="simulation-event-code">WINDOWS EVENT {event.event_code}</span><h3>{event.event_source || event.event_type}</h3><p>{event.host_name} · {event.user_name} · {formatDate(event.event_timestamp)}</p></div>
                      <div className="simulation-event-risk"><strong>{score}</strong><span>/100</span><span className={`badge ${levelClass(event.detected_risk_level)}`}>{event.detected_risk_level || "UNKNOWN"}</span></div>
                    </div>
                    <div className="simulation-score-track"><span className={`risk-fill ${levelClass(event.detected_risk_level)}`} style={{ width: `${score}%` }} /></div>
                    <div className="simulation-evidence-grid">
                      <div className="simulation-evidence-block"><h4>Agent / event-domain mapping</h4><strong>{mapping.label}</strong><p>{mapping.basis}</p></div>
                      <div className="simulation-evidence-block"><h4>Actual detection engine</h4><strong>{getActualDetectionEngine(evidence)}</strong><p>{evidence.assessment_status || "Assessment status not supplied"}</p></div>
                      <div className="simulation-evidence-block simulation-evidence-wide"><h4>Detection explanation</h4><p>{evidence.scoring_reason || "No scoring explanation supplied."}</p></div>
                      <div className="simulation-evidence-block simulation-evidence-wide"><h4>Triggered rules <span>{rules.length}</span></h4>
                        {rules.length ? <div className="simulation-rule-list">{rules.map((rule, index) => <div className="simulation-rule-row" key={`${rule.rule}-${index}`}><div><strong>{labelFor(rule.rule)}</strong><p>{rule.description}</p></div><b>+{Number(rule.score || 0)}</b></div>)}</div> : <p>No triggered-rule details supplied.</p>}
                      </div>
                      <div className="simulation-evidence-block"><h4>Scoring breakdown</h4>
                        {Object.keys(breakdown).length ? <div className="simulation-breakdown-list">{Object.entries(breakdown).map(([key, value]) => <div key={key}><span>{labelFor(key)}</span><strong>+{value}</strong></div>)}</div> : <p>No scoring breakdown supplied.</p>}
                      </div>
                      <div className="simulation-evidence-block"><h4>Extracted evidence</h4>
                        {Object.keys(extracted).length ? <EvidenceValue value={extracted} /> : <p>No extracted fields supplied for this event.</p>}
                      </div>
                      <div className="simulation-evidence-block simulation-evidence-wide"><h4>Correlated events <span>{correlations.length}</span></h4>
                        {correlations.length ? <EvidenceValue value={correlations} /> : <p>No correlated events recorded for this event.</p>}
                      </div>
                      <div className="simulation-evidence-block simulation-evidence-wide"><h4>Raw event message</h4><pre className="simulation-raw-message">{event.details?.message || "No event message supplied."}</pre></div>
                    </div>
                  </section>
                );
              })}
            </div>
          </>
        )}
      </article>
      <p className="simulation-footnote">Simulation data is stored in simulation_runs / sim_events. These synthetic events are not live security_events and are not added to the Incident Management queue.</p>
    </section>
  );
}

/* ============================================================
   TAB: MODEL ANALYTICS
   ============================================================ */
function ModelAnalyticsTab() {
  const [modelData, setModelData] = useState(null);
  const [agentData, setAgentData] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      fetch(API.modelAnalytics).then((r) => r.json()),
      fetch(API.agentAnalytics).then((r) => r.json()),
    ])
      .then(([m, a]) => { setModelData(m); setAgentData(a); })
      .catch((err) => console.error(err))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <section className="panel">Loading model analytics...</section>;

  const coverage = modelData?.model_coverage ?? {};
  const fusion = modelData?.supervisor_fusion ?? {};

  const modelCards = [
    {
      name: "Isolation Forest",
      sub: "Unsupervised Anomaly Detector",
      badge: "CHRONOLOGICAL TEST",
      count: coverage.isolation_forest?.heldout_test_rows?.toLocaleString() ?? "66,813",
      rows: [
        ["Contamination", coverage.isolation_forest?.contamination ?? 0.001],
        ["Score Mapping", "Continuous 0-100 anomaly intensity"],
        ["Split Type", "Latest 20% of dates"],
      ],
      note: coverage.isolation_forest?.note,
      metrics: null,
    },
    {
      name: "Random Forest Classifier",
      sub: "Supervised Ensemble",
      badge: "STRATIFIED HOLDOUT",
      count: coverage.random_forest?.heldout_test_rows?.toLocaleString() ?? "68,542",
      rows: [
        ["Test Malicious Rows", coverage.random_forest?.test_malicious_rows ?? 6],
      ],
      metrics: coverage.random_forest?.evaluation_metrics ?? { precision: 0.40, recall: 0.67, f1: 0.50 },
    },
    {
      name: "LSTM Temporal Agent",
      sub: "Sequence Neural Network",
      badge: "SEQUENCE WINDOW",
      count: coverage.lstm?.heldout_test_rows?.toLocaleString() ?? "62,545",
      rows: [
        ["Test Malicious Rows", coverage.lstm?.test_malicious_rows ?? 6],
      ],
      metrics: coverage.lstm?.evaluation_metrics ?? { precision: 0.38, recall: 0.50, f1: 0.43 },
    },
  ];

  return (
    <section className="agent-page">
      <div className="status-banner">
        <div>
          <strong>Model Analytics & Evaluation Benchmark</strong>
          <p>Rigorous evaluation metrics, split methodology, and multi-agent fusion weights.</p>
        </div>
        <span className="status-tag">EVALUATION VERIFIED</span>
      </div>

      <div className="coverage-grid">
        {modelCards.map((card) => (
          <article key={card.name} className="panel">
            <div className="panel-heading">
              <div><h2>{card.name}</h2><p>{card.sub}</p></div>
              <span className="pill">{card.badge}</span>
            </div>
            <div className="agent-count">{card.count}</div>
            <p className="muted">Test user-days</p>

            {card.metrics && (
              <div className="metrics-bar-group">
                {[["Precision", card.metrics.precision], ["Recall", card.metrics.recall], ["F1-Score", card.metrics.f1]].map(([label, val]) => (
                  <div key={label}>
                    <div style={{ display: "flex", justifyContent: "space-between", fontSize: "10px", marginBottom: "3px" }}>
                      <span style={{ color: "#4B5563" }}>{label}</span>
                      <strong style={{ color: label === "Recall" ? "#166534" : label === "Precision" ? "#1D4ED8" : "#111827" }}>
                        {(val * 100).toFixed(1)}%
                      </strong>
                    </div>
                    <div style={{ height: "5px", background: "#E5E7EB", borderRadius: "4px", overflow: "hidden", marginBottom: "8px" }}>
                      <div style={{
                        height: "100%",
                        width: `${val * 100}%`,
                        background: label === "Recall" ? "#55d6ad" : label === "Precision" ? "#7dbbff" : "#a58aff",
                        transition: "width 0.6s ease",
                      }} />
                    </div>
                  </div>
                ))}
              </div>
            )}

            {card.rows && card.rows.map(([k, v]) => (
              <div key={k} className="system-row">
                <span>{k}:</span>
                <strong>{String(v)}</strong>
              </div>
            ))}

            {card.note && <p className="muted" style={{ marginTop: "10px", lineHeight: "1.5" }}>{card.note}</p>}
          </article>
        ))}
      </div>

      <section className="content-grid">
        <article className="panel">
          <div className="panel-heading">
            <div><h2>Multi-Agent & ML Fusion Weights</h2><p>Configured supervisor weight distribution</p></div>
          </div>
          <h3>Domain Agent Weights (Sum: 1.0)</h3>
          {[["Rule Agent (XGBoost)", 40], ["Login Behavioral Agent", 15], ["File Access Agent", 15], ["Device (USB) Agent", 15], ["Network (HTTP) Agent", 15]].map(([name, pct]) => (
            <div key={name}>
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: "11px", marginBottom: "3px" }}>
                <span style={{ color: "#374151" }}>{name}</span>
                <strong>{pct}%</strong>
              </div>
              <div style={{ height: "4px", background: "#E5E7EB", borderRadius: "4px", overflow: "hidden", marginBottom: "8px" }}>
                <div style={{ height: "100%", width: `${pct}%`, background: "#7957ef", transition: "width 0.6s" }} />
              </div>
            </div>
          ))}
          <h3 style={{ marginTop: "16px" }}>ML Ensemble Weights</h3>
          {[["Isolation Forest (Anomaly)", 40, "#55d6ad"], ["Random Forest (Classifier)", 30, "#7dbbff"], ["LSTM (Temporal Sequence)", 30, "#a58aff"]].map(([name, pct, color]) => (
            <div key={name}>
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: "11px", marginBottom: "3px" }}>
                <span style={{ color: "#374151" }}>{name}</span>
                <strong>{pct}%</strong>
              </div>
              <div style={{ height: "4px", background: "#E5E7EB", borderRadius: "4px", overflow: "hidden", marginBottom: "8px" }}>
                <div style={{ height: "100%", width: `${pct}%`, background: color, transition: "width 0.6s" }} />
              </div>
            </div>
          ))}
          <p className="muted" style={{ marginTop: "14px", lineHeight: "1.6" }}>
            Fusion Policy: 50% Domain Agents + 50% Available ML Models when ML is available.
            Falls back to 100% Domain Agent score when user-day was not part of ML holdout test splits.
          </p>
        </article>

        <article className="panel">
          <div className="panel-heading">
            <div><h2>Supervisor Ground Truth Recall</h2><p>Performance on 32 true malicious days</p></div>
            <span className="pill" style={{ color: "#166534", background: "#DCFCE7" }}>100% RECALL</span>
          </div>
          <div className="system-row"><span>Total Malicious Days in Dataset:</span><strong>32 user-days</strong></div>
          <div className="system-row"><span>Flagged as HIGH Threat (score ≥ 60):</span><strong style={{ color: "#991B1B" }}>9 user-days</strong></div>
          <div className="system-row"><span>Flagged as MEDIUM Threat (score ≥ 25):</span><strong style={{ color: "#92400E" }}>23 user-days</strong></div>
          <div className="system-row"><span>Missed as LOW Threat (&lt; 25):</span><strong style={{ color: "#166534" }}>0 user-days (0%)</strong></div>
          <div className="system-row"><span>Total Evaluated Union Coverage:</span><strong>161,628 user-days</strong></div>
          <div className="system-row"><span>Fallback Domain-Only Days:</span><strong>181,078 user-days</strong></div>

          {/* Recall donut */}
          <div style={{ display: "flex", justifyContent: "center", marginTop: "16px" }}>
            <div style={{ textAlign: "center" }}>
              <DonutChart
                size={100}
                strokeWidth={16}
                segments={[
                  { value: 9, color: "#ff6f8f" },
                  { value: 23, color: "#ffb45e" },
                  { value: 0, color: "#55d6ad" },
                ]}
                label="32/32"
                sublabel="RECALL 100%"
              />
            </div>
          </div>
        </article>
      </section>

      <AgentIntelligence agents={agentData} />
    </section>
  );
}

function AgentIntelligence({ agents }) {
  const results = agents?.results ?? {};

  return (
    <article className="panel">
      <div className="panel-heading">
        <div>
          <h2>Historical Artifact Inspector</h2>
          <p>Verified parquet artifact row counts and schema from data/outputs</p>
        </div>
      </div>

      <div className="agent-grid">
        {Object.entries(results).map(([name, result]) => (
          <div className="panel agent-card" key={name} style={{ background: "#FFFFFF" }}>
            <div className="panel-heading">
              <h2>{name}</h2>
              <span className={`pill ${result.available ? "" : "unavailable"}`}>
                {result.available ? "VERIFIED" : "UNAVAILABLE"}
              </span>
            </div>

            {result.available ? (
              <>
                <div className="agent-count">{Number(result.row_count).toLocaleString()}</div>
                <p className="muted">Rows in {result.file}</p>

                <details>
                  <summary>View schema & sample record</summary>
                  <h3>Columns ({result.columns?.length})</h3>
                  <p className="column-list">{result.columns?.join(", ")}</p>
                  <h3>Sample record</h3>
                  <pre className="agent-json">
                    {JSON.stringify(result.sample_records?.[0] ?? {}, null, 2)}
                  </pre>
                </details>
              </>
            ) : (
              <p className="muted">{result.message}</p>
            )}
          </div>
        ))}
      </div>
    </article>
  );
}

function LiveFileActivityPanel({ refreshToken }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const response = await fetch(API.fileActivity);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      setData(await response.json());
      setError("");
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load, refreshToken]);

  const events = data?.events ?? [];
  const pendingEvents = events.filter((event) => !event.processed_at).length;
  const isDownload = (event) => {
    const evidence = event.extracted_evidence || {};
    return String(evidence.file_operation || "").toUpperCase() === "DOWNLOADED"
      || evidence.is_browser_download === true;
  };
  const downloads = events.filter(isDownload).length;
  const mediumOrHigh = events.filter((event) =>
    ["MEDIUM", "HIGH"].includes(event.risk_level)
  ).length;

  return (
    <article className="panel incident-file-activity-panel">
      <div className="panel-heading">
        <div>
          <h2>Live File Activity</h2>
          <p>File telemetry and scored file incidents are reviewed alongside the incident queue. This is separate from historical CERT File Agent output.</p>
        </div>
        <button className="refresh-button" onClick={load} disabled={loading}>↻ Refresh activity</button>
      </div>

      {error && <div className="notice warning">Could not load file activity: {error}</div>}

      <div className="metrics-grid">
        <Metric label="File Events" value={data?.count ?? "—"} note="Collected Windows file/object events" color="blue" />
        <Metric label="Downloads Identified" value={downloads} note="Only when a file write/download is supported by evidence" color="purple" />
        <Metric label="Medium / High" value={mediumOrHigh} note="Current live assessments" color="orange" />
      </div>

      {pendingEvents > 0 && (
        <div className="notice warning">
          {pendingEvents} displayed file event(s) are awaiting classification and scoring. Use the main <strong>Collect &amp; Assess</strong> button; Refresh activity only reloads this list.
        </div>
      )}

      {loading ? (
        <div className="empty-state"><strong>Loading file activity…</strong></div>
      ) : events.length === 0 ? (
        <div className="empty-state">
          <span>📁</span>
          <strong>No file-audit events are in the database</strong>
          <p>A Security collector heartbeat means the log is being polled; it does not mean Windows is auditing file access. Enable Audit File System and add an auditing SACL for write/create access on the folder you monitor, then download again. Windows does not backfill downloads made before auditing was configured.</p>
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>User</th>
                <th>Host</th>
                <th>Operation</th>
                <th>File Path</th>
                <th>Score</th>
                <th>Risk</th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => {
                const details = event.details || {};
                const evidence = event.extracted_evidence || {};
                const filePath = evidence.file_path || details.file_path || details.ObjectName || "";
                const operation = evidence.file_operation || details.file_operation || "File access";
                return (
                  <tr key={event.event_id}>
                    <td style={{ whiteSpace: "nowrap" }}>{event.event_timestamp ? new Date(event.event_timestamp).toLocaleString() : "—"}</td>
                    <td><code>{event.user_name || "—"}</code></td>
                    <td><code>{event.host_name || "—"}</code></td>
                    <td>{operation}</td>
                    <td title={filePath || "Path not included in event"} style={{ maxWidth: "360px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {filePath || "Path not included"}
                    </td>
                    <td>{event.risk_score == null ? "Not scored" : `${Number(event.risk_score).toFixed(0)} / 100`}</td>
                    <td>
                      <span className={`badge ${String(event.risk_level || "unknown").toLowerCase()}`}>
                        {event.risk_level || "Pending"}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </article>
  );
}

/* ============================================================
   SERVICE HEALTH PANEL — real data from /api/system/health
   ============================================================ */
function ServiceHealthPanel() {
  const [sysHealth, setSysHealth] = useState(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState("");

  const load = useCallback(async () => {
    try {
      const r = await fetch(API.systemHealth);
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      setSysHealth(await r.json());
      setErr("");
    } catch (e) {
      setErr(e.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
    const t = setInterval(load, 30000);
    return () => clearInterval(t);
  }, [load]);

  const statusClass = (s) => s === "Operational" ? "operational" : s === "Idle" ? "idle" : s === "Degraded" ? "degraded" : s === "Offline" ? "offline" : "unknown";

  const componentOrder = ["backend_api", "postgresql", "collector", "event_processor", "risk_engine", "frontend"];

  if (loading) return <div className="muted" style={{ padding: "16px" }}>Loading service health…</div>;
  if (err) return <div className="notice warning">System health unavailable: {err}</div>;
  if (!sysHealth) return null;

  const components = sysHealth.components ?? {};

  return (
    <article className="panel system-status-panel">
      <div className="panel-heading system-status-heading">
        <div>
          <span className="system-section-kicker">SYSTEM OVERVIEW</span>
          <h2>Service Health</h2>
          <p>Current state of the backend, database, collector, and processing services.</p>
        </div>
        <span className={`system-overall-badge ${statusClass(sysHealth.overall_status)}`}>
          <span className="system-overall-dot" />
          {sysHealth.overall_status ?? "Unknown"}
        </span>
      </div>
      <div className="health-components-grid">
        {componentOrder.map((key) => {
          const c = components[key];
          if (!c) return null;
          const channels = key === "collector" ? c.active_channels ?? [] : [];
          return (
            <section key={key} className={`health-component-card ${statusClass(c.status)}`}>
              <div className="health-comp-header">
                <div className="health-comp-title">
                  <span className="health-status-dot" />
                  <h3 className="health-comp-name">{c.name}</h3>
                </div>
                <span className="health-comp-badge">{c.status ?? "Unknown"}</span>
              </div>
              <div className="health-comp-metric">{c.metric ?? "No details available"}</div>
              <p className="health-comp-desc">{c.description}</p>
              {c.error && <div className="health-comp-error">{c.error}</div>}
              {channels.length > 0 && (
                <div className="health-comp-channels" aria-label="Collector channels currently polling">
                  <span className="health-comp-channels-label">Channels currently polling</span>
                  {channels.map((ch) => (
                    <span key={ch} className="channel-tag">{ch}</span>
                  ))}
                </div>
              )}
            </section>
          );
        })}
      </div>
      <div className="health-checked-at">
        <span className="health-refresh-dot" />
        Last checked {sysHealth.checked_at ? new Date(sysHealth.checked_at).toLocaleTimeString() : "time unavailable"}
      </div>
    </article>
  );
}

/* ============================================================
   CHANNEL STATUS GRID — real data from /api/system/channels
   ============================================================ */
function ChannelStatusGrid() {
  const [channelData, setChannelData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState("");
  const [commandFeedback, setCommandFeedback] = useState("");
  const collectorCommand = "powershell -NoProfile -ExecutionPolicy Bypass -File .\\src\\collector\\collect_events.ps1";

  const load = useCallback(async () => {
    try {
      const r = await fetch(API.systemChannels);
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      setChannelData(await r.json());
      setErr("");
    } catch (e) {
      setErr(e.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
    const t = setInterval(load, 30000);
    return () => clearInterval(t);
  }, [load]);

  const statusLabel = (s) => ({
    monitoring: "Monitoring",
    delayed: "Delayed",
    recent_activity: "Recent activity",
    stopped: "Collector stopped",
    requires_admin: "Requires admin",
    not_running: "Not running",
    unknown: "Status unknown",
  }[s] ?? "Status unknown");
  const ageLabel = (channel) => {
    if (!channel.checkpoint_exists) return "No event checkpoint recorded yet";
    if (channel.age_minutes == null) return "Checkpoint timestamp unavailable";
    if (channel.age_minutes < 1) return "Checkpoint advanced less than a minute ago";
    if (channel.age_minutes < 60) return `Checkpoint last advanced ${Math.round(channel.age_minutes)}m ago`;
    return `Checkpoint last advanced ${Math.round(channel.age_minutes / 60)}h ago`;
  };
  const statusClass = (s) => ({
    monitoring: "monitoring",
    delayed: "delayed",
    recent_activity: "recent-activity",
    stopped: "stopped",
    requires_admin: "requires-admin",
    not_running: "not-running",
  }[s] ?? "unknown");
  const copyCollectorCommand = async () => {
    try {
      await navigator.clipboard.writeText(collectorCommand);
      setCommandFeedback("Copied. Paste into an elevated PowerShell opened at the project root.");
    } catch (copyError) {
      const reason = copyError instanceof Error ? copyError.message : "Clipboard access is unavailable.";
      setCommandFeedback(`Could not copy the command: ${reason}`);
    }
  };

  if (loading) return <div className="muted system-loading">Loading collector channels…</div>;
  if (err) return <div className="notice warning">Channel status unavailable: {err}</div>;
  if (!channelData) return null;

  return (
    <article className="panel system-status-panel">
      <div className="panel-heading system-status-heading">
        <div>
          <span className="system-section-kicker">COLLECTION</span>
          <h2>Collector Channels</h2>
          <p>Checkpoint presence and freshness for each monitored Windows event channel.</p>
        </div>
        <div className="channel-summary">
          <span className="channel-summary-badge">
            {channelData.monitoring_channels ?? 0} of {channelData.total_channels} channels polling
          </span>
          <span className="channel-checkpoint-summary">
            {channelData.active_channels} checkpoints found
          </span>
        </div>
      </div>
      {(channelData.monitoring_channels ?? 0) < channelData.total_channels && (
        <div className="collector-guidance">
          <div>
            <strong>Continuous collection is not active on every channel</strong>
            <p>Start the backend first, then run this command in PowerShell opened at the project root. Use an Administrator account for the Security log, and keep the terminal open while collecting.</p>
          </div>
          <div className="collector-command">
            <code>{collectorCommand}</code>
            <button type="button" className="refresh-button" onClick={copyCollectorCommand}>
              Copy command
            </button>
            {commandFeedback && <span className="collector-command-feedback" role="status">{commandFeedback}</span>}
          </div>
        </div>
      )}
      <div className="channel-grid">
        {(channelData.channels ?? []).map((ch) => {
          const collectorStatus = ch.status ?? "unknown";
          return (
            <section key={ch.name} className={`channel-card ${statusClass(collectorStatus)}`}>
              <div className="channel-card-header">
                <div className="channel-title-wrap">
                  <h3 className="channel-name">{ch.name}</h3>
                  {ch.needs_admin && <span className="channel-admin-badge">Admin access</span>}
                </div>
                <span className={`channel-state ${statusClass(collectorStatus)}`}>
                  <span className="channel-status-dot" />
                  {statusLabel(collectorStatus)}
                </span>
              </div>
              <p className="channel-desc">{ch.description}</p>
              <div className="channel-age">{ageLabel(ch)}</div>
              {ch.checkpoint_exists ? (
                <div className="channel-checkpoint">
                  <span>Latest checkpoint</span>
                  <strong>{ch.checkpoint_value == null ? "Value unavailable" : `#${ch.checkpoint_value.toLocaleString()}`}</strong>
                </div>
              ) : (
                <div className="channel-no-checkpoint">
                  <strong>No checkpoint recorded</strong>
                  <span>{ch.needs_admin ? "The Security log requires administrator access." : collectorStatus === "monitoring" ? "Collector is polling; no matching event has advanced the checkpoint yet." : "This channel has not reported a checkpoint yet."}</span>
                </div>
              )}
              {ch.event_ids?.length > 0 && (
                <div className="channel-event-ids">
                  <span className="channel-events-label">Tracked event IDs</span>
                  <div className="channel-event-tags">
                    {ch.event_ids.map((id) => <span key={id}>{id}</span>)}
                  </div>
                </div>
              )}
            </section>
          );
        })}
      </div>
      <div className="health-checked-at">
        <span className="health-refresh-dot" />
        Last checked {channelData.checked_at ? new Date(channelData.checked_at).toLocaleTimeString() : "time unavailable"}
      </div>
    </article>
  );
}

/* ============================================================
   TAB: SYSTEM STATUS & LIVE MONITOR
   ============================================================ */
function SystemStatusTab({ health, onAssess, assessing }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [eventTimeline, setEventTimeline] = useState(null);
  const [eventCategory, setEventCategory] = useState("ALL");

  const loadEvents = useCallback(async () => {
    try {
      const eventUrl = eventCategory === "ALL"
        ? `${API.liveEvents}?limit=100`
        : `${API.liveEvents}?event_category=${encodeURIComponent(eventCategory)}&limit=100`;
      const [evRes, tlRes] = await Promise.all([
        fetch(eventUrl),
        fetch(API.chartEventTimeline),
      ]);
      if (!evRes.ok) throw new Error(`HTTP ${evRes.status}`);
      setData(await evRes.json());
      if (tlRes.ok) setEventTimeline(await tlRes.json());
      setError("");
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [eventCategory]);

  useEffect(() => {
    loadEvents();
    const timer = setInterval(loadEvents, 10000);
    return () => clearInterval(timer);
  }, [loadEvents]);

  const events = data?.events ?? [];

  // Build event timeline bars
  const tlBars = (eventTimeline?.timeline ?? []).slice(-24).map((t) => ({
    label: t.hour ? new Date(t.hour).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "",
    shortLabel: t.hour ? new Date(t.hour).getHours() + "h" : "",
    value: t.total,
    color: t.service_events > 0 ? "#ffb45e" : "#7957ef",
  }));

  return (
    <section className="agent-page">
      <div className="status-banner">
        <div>
          <strong>Windows Security Event Monitor &amp; Daemon Status</strong>
          <p>Real-time per-component health from live API endpoints. No hardcoded status values.</p>
        </div>
        <div style={{ display: "flex", gap: "8px" }}>
          <button className="refresh-button" onClick={onAssess} disabled={assessing}>
            {assessing ? "Scoring…" : "⚡ Run Assessment"}
          </button>
        </div>
      </div>

      {error && (
        <div className="notice warning">Could not load live events: {error}</div>
      )}

      <div className="metrics-grid">
        <Metric label="Events Ingested" value={data?.count ?? "—"} note="Fetched records from PostgreSQL" />
        <Metric label="Categorized" value={events.filter((e) => e.processed_at).length} note="Processed by live event classifier" color="blue" />
        <Metric label="Review Signals" value={events.filter((e) => e.signal_status === "REVIEW_SIGNAL").length} note="7040 / 7045 / device / logon" color="orange" />
        <Metric label="Persisted Alerts" value={health?.live_alerts_count ?? "—"} note="MEDIUM + HIGH in alerts table" color="red" />
      </div>

      {/* Real service health cards */}
      <ServiceHealthPanel />

      {/* Per-channel checkpoint status */}
      <ChannelStatusGrid />

      {/* Event ingestion timeline */}
      {tlBars.length > 0 && (
        <article className="panel">
          <div className="panel-heading">
            <div><h2>Event Ingestion Timeline</h2><p>Hourly event volume (last 24h). Orange = service lifecycle events.</p></div>
          </div>
          <BarChart bars={tlBars} height={70} showLabels={false} />
          <div className="chart-x-labels">
            {tlBars.filter((_, i) => i % 6 === 0).map((b, i) => (
              <span key={i}>{b.shortLabel}</span>
            ))}
          </div>
        </article>
      )}

      <section className="panel alerts-panel">
        <div className="panel-heading">
          <div>
            <h2>Collected Windows Events</h2>
            <p>
              Source: PostgreSQL <code>security_events</code> + <code>live_event_processing</code>
              {eventCategory === "ALL"
                ? " (latest 100 overall)"
                : ` (latest 100 ${eventCategory.replace(/_/g, " ").toLowerCase()} events)`}
            </p>
          </div>
          <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
            <select
              className="refresh-button"
              aria-label="Filter collected Windows events"
              value={eventCategory}
              onChange={(event) => setEventCategory(event.target.value)}
              style={{ background: "#5B3FD6", borderColor: "#5B3FD6", cursor: "pointer" }}
            >
              <option value="ALL">All events</option>
              <option value="DEVICE_ACTIVITY">Device activity</option>
              <option value="FILE_ACTIVITY">File activity</option>
            </select>
            <button className="refresh-button" onClick={loadEvents}>↻ Refresh</button>
          </div>
        </div>

        {loading ? (
          <p className="muted">Loading events…</p>
        ) : events.length === 0 ? (
          <div className="empty-state">
            <span>📡</span>
            <strong>No events in database</strong>
            <p>
              No Windows events have been collected yet. Start the collector:<br />
              <code>powershell -ExecutionPolicy Bypass -File src\collector\collect_events.ps1</code>
            </p>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Event ID</th>
                  <th>Timestamp</th>
                  <th>Host</th>
                  <th>User</th>
                  <th>Source</th>
                  <th>Code</th>
                  <th>Category</th>
                  <th>Signal</th>
                  {eventCategory === "DEVICE_ACTIVITY" && <th>Device / Action</th>}
                  {eventCategory === "DEVICE_ACTIVITY" && <th>Risk</th>}
                </tr>
              </thead>
              <tbody>
                {events.map((event) => {
                  const evidence = event.extracted_evidence || {};
                  const details = event.details || {};
                  const deviceName = [
                    evidence.device_vendor || details.device_vendor,
                    evidence.device_product || details.device_product,
                  ].filter(Boolean).join(" ")
                    || details.device_description
                    || evidence.device_type
                    || details.device_type
                    || "External device";
                  const deviceAction = evidence.device_action
                    || details.device_action
                    || (String(event.event_code) === "6416" ? "Recognized" : `Event ${event.event_code}`);

                  return (
                    <tr key={event.event_id}>
                      <td><strong>#{event.event_id}</strong></td>
                      <td style={{ whiteSpace: "nowrap" }}>{event.event_timestamp ? new Date(event.event_timestamp).toLocaleString() : "—"}</td>
                      <td><code>{event.host_name ?? "—"}</code></td>
                      <td><code>{event.user_name ?? "—"}</code></td>
                      <td style={{ fontSize: "10px", color: "#374151", maxWidth: "180px", overflowWrap: "anywhere" }} title={event.event_source ?? ""}>{event.event_source ?? "—"}</td>
                      <td><strong>{event.event_code ?? "—"}</strong></td>
                      <td style={{ fontSize: "10px" }}>{event.event_category ?? <span className="muted">Pending</span>}</td>
                      <td>
                        <span className={`badge ${event.signal_status === "REVIEW_SIGNAL" ? "medium" : event.signal_status === "UNCLASSIFIED" ? "false_positive" : "low"}`}>
                          {event.signal_status ?? "Pending"}
                        </span>
                      </td>
                      {eventCategory === "DEVICE_ACTIVITY" && (
                        <>
                          <td>{deviceName}<br /><small>{deviceAction}</small></td>
                          <td>
                            {event.risk_level
                              ? `${event.risk_level}${event.risk_score == null ? "" : ` · ${Number(event.risk_score).toFixed(0)}`}`
                              : "Pending"}
                          </td>
                        </>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </section>
  );
}

export default App;
