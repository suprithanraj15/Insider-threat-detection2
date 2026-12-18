import { useState, useEffect, useCallback } from 'react';
import { useAuth } from './AuthContext';

export default function AdminIncidentManager({ initialAlertId, onInitialIncidentHandled }) {
  const { authFetch } = useAuth();
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [selected, setSelected] = useState(null);
  const [history, setHistory] = useState([]);
  const [empFilter, setEmpFilter] = useState('');
  const [riskFilter, setRiskFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  // Investigation form
  const [invForm, setInvForm] = useState({
    new_status: '', resolution_decision: '',
    employee_visible_comment: '', internal_notes: '',
  });

  const load = useCallback(async () => {
    try {
      setLoading(true);
      let url = '/api/admin/incidents?limit=200';
      if (empFilter) url += `&employee_id=${encodeURIComponent(empFilter)}`;
      if (riskFilter) url += `&risk_level=${riskFilter}`;
      if (statusFilter) url += `&inc_status=${statusFilter}`;
      const res = await authFetch(url);
      if (!res.ok) throw new Error(`Unable to load incidents (HTTP ${res.status}).`);
      const d = await res.json();
      setIncidents(d.incidents || []);
      setErr('');
    } catch (e) { setErr(e.message); }
    finally { setLoading(false); }
  }, [authFetch, empFilter, riskFilter, statusFilter]);

  useEffect(() => { load(); }, [load]);

  const loadHistory = useCallback(async (alertId) => {
    setHistoryLoading(true);
    try {
      const res = await authFetch(`/api/admin/incidents/${alertId}/history`);
      if (!res.ok) throw new Error(`Unable to load investigation history (HTTP ${res.status}).`);
      const d = await res.json();
      setHistory(d.history || []);
    } finally {
      setHistoryLoading(false);
    }
  }, [authFetch]);

  const selectIncident = useCallback(async (inc) => {
    setSelected(inc);
    setHistory([]);
    setInvForm({ new_status: inc.status, resolution_decision: '', employee_visible_comment: '', internal_notes: '' });
    setErr('');
    try {
      await loadHistory(inc.alert_id);
    } catch (e) {
      setErr(e.message);
    }
  }, [loadHistory]);

  useEffect(() => {
    if (!initialAlertId || loading) return;
    const incident = incidents.find(item => Number(item.alert_id) === Number(initialAlertId));
    if (incident) {
      selectIncident(incident);
      onInitialIncidentHandled?.();
    }
  }, [initialAlertId, loading, incidents, selectIncident, onInitialIncidentHandled]);

  async function submitInvestigation(e) {
    e.preventDefault();
    if (!selected) return;
    setErr(''); setMsg('');
    setSaving(true);
    try {
      const body = { ...invForm };
      for (const key of ['resolution_decision', 'employee_visible_comment', 'internal_notes']) {
        if (typeof body[key] === 'string') body[key] = body[key].trim();
      }
      Object.keys(body).forEach(k => { if (!body[k]) delete body[k]; });
      if (!body.new_status) { setErr('Status is required.'); return; }
      const isResolving = body.new_status === 'RESOLVED' && selected.status !== 'RESOLVED';
      if (isResolving && !body.employee_visible_comment) {
        setErr('Add an employee-visible comment before resolving this incident.');
        return;
      }
      const alertId = selected.alert_id;
      const res = await authFetch(`/api/admin/incidents/${selected.alert_id}/investigate`, {
        method: 'POST', body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Investigation failed.');
      const notifiedEmployee = body.new_status === 'RESOLVED'
        && Boolean(body.employee_visible_comment || body.resolution_decision);
      setSelected(current => current ? { ...current, status: body.new_status } : current);
      setMsg(`Incident #${alertId} updated to ${body.new_status}.${notifiedEmployee ? ' The employee-visible update is saved; internal notes remain admin-only.' : ''}`);
      await Promise.all([load(), loadHistory(alertId)]);
    } catch (e) { setErr(e.message); }
    finally { setSaving(false); }
  }

  const riskBadge = (level) => (
    <span className={`severity-badge severity-${String(level || 'unknown').toLowerCase()}`}>{level || 'UNKNOWN'}</span>
  );
  const statusBadge = (s) => (
    <span className={`status-badge status-${String(s || 'unknown').toLowerCase()}`}>{s?.replace('_', ' ') || 'UNKNOWN'}</span>
  );

  const inputStyle = {
    width: '100%', padding: '8px 12px', borderRadius: '8px', border: '1px solid #D1D5DB',
    background: '#FFFFFF', color: '#111827', fontSize: '13px', boxSizing: 'border-box', outline: 'none',
  };

  return (
    <div className={`admin-incident-manager ${selected ? 'has-selection' : ''}`}>
      {/* LEFT: Incident List */}
      <div className="incident-list-pane">
        <div className="incident-notice">
          Resolve incidents here to save the employee-visible message and a separate admin-only note.
        </div>
        {/* Filters */}
        <div style={{ display: 'flex', gap: '10px', marginBottom: '16px', alignItems: 'center', flexWrap: 'wrap' }}>
          <input placeholder="Filter by user/employee ID..." value={empFilter} onChange={e => setEmpFilter(e.target.value)}
            style={{ ...inputStyle, flex: '1 1 180px', maxWidth: '220px' }} />
          <select value={riskFilter} onChange={e => setRiskFilter(e.target.value)} style={{ ...inputStyle, width: 'auto', minWidth: '100px' }}>
            <option value="">All Risk</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
          <select value={statusFilter} onChange={e => setStatusFilter(e.target.value)} style={{ ...inputStyle, width: 'auto', minWidth: '130px' }}>
            <option value="">All Status</option>
            <option value="OPEN">Open</option>
            <option value="INVESTIGATING">Investigating</option>
            <option value="RESOLVED">Resolved</option>
            <option value="FALSE_POSITIVE">False Positive</option>
          </select>
          <button className="incident-refresh-button" onClick={load}>↻ Refresh</button>
        </div>

        {msg && <div className="incident-message success">{msg} <button type="button" onClick={() => setMsg('')} aria-label="Dismiss message">×</button></div>}
        {err && <div className="incident-message error">{err} <button type="button" onClick={() => setErr('')} aria-label="Dismiss error">×</button></div>}

        {loading ? (
          <div className="incident-empty-state">Loading incidents…</div>
        ) : incidents.length === 0 ? (
          <div className="incident-empty-state">
            <div style={{ fontSize: '36px', marginBottom: '8px' }}>🛡️</div>
            No incidents found matching filters.
          </div>
        ) : (
          <div className="incident-admin-table-wrap">
            <table className="incident-admin-table">
              <thead>
                <tr>
                  {['ID', 'Timestamp', 'User', 'Event / Incident', 'Description', 'Risk Score', 'Severity', 'Priority', 'Status', 'Evidence'].map(h => (
                    <th key={h}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {incidents.map(inc => (
                  <tr key={inc.alert_id}
                    onClick={() => selectIncident(inc)}
                    className={selected?.alert_id === inc.alert_id ? 'selected' : ''}
                  >
                    <td className="incident-id-cell">#{inc.alert_id}</td>
                    <td className="incident-date-cell">{inc.detected_at ? new Date(inc.detected_at).toLocaleString() : '—'}</td>
                    <td className="incident-user-cell">{inc.user_name || '—'}</td>
                    <td>{inc.incident_type || 'Security alert'}</td>
                    <td className="incident-description-cell">{inc.explanation || 'No description provided.'}</td>
                    <td className="incident-score-cell">{inc.risk_score ?? '—'}</td>
                    <td>{riskBadge(inc.risk_level)}</td>
                    <td><span className="badge priority-badge">{inc.priority || '—'}</span></td>
                    <td>{statusBadge(inc.status)}</td>
                    <td>
                      <button className="incident-investigate-button" onClick={e => { e.stopPropagation(); selectIncident(inc); }}>
                        Investigate
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="incident-result-count">
          Showing {incidents.length} incident{incidents.length !== 1 ? 's' : ''}
        </div>
      </div>

      {/* RIGHT: Investigation Panel */}
      {selected && (
        <div className="incident-detail-panel">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '16px' }}>
            <div>
              <div className="incident-detail-title">Incident #{selected.alert_id}</div>
              <div className="incident-detail-time">{selected.detected_at ? new Date(selected.detected_at).toLocaleString() : ''}</div>
            </div>
            <button className="incident-close-button" onClick={() => setSelected(null)} aria-label="Close incident details">✕</button>
          </div>
          <div style={{ display: 'flex', gap: '8px', marginBottom: '14px' }}>{riskBadge(selected.risk_level)}{statusBadge(selected.status)}</div>

          {/* Incident Info */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginBottom: '18px' }}>
            <DField label="User" value={selected.user_name} />
            <DField label="Type" value={selected.incident_type} />
            <DField label="Risk Score" value={selected.risk_score} />
            <DField label="Host" value={selected.host_name} />
            <DField label="Event Code" value={selected.event_code} />
            <DField label="Explanation" value={selected.explanation} />
            <DField label="Recommended Action" value={selected.recommended_action} />
          </div>

          {/* Existing Resolution */}
          {selected.resolution && (
            <div className="incident-resolution">
              <div className="incident-resolution-title">✅ Previous Resolution</div>
              <DField label="Decision" value={selected.resolution.decision} />
              <DField label="Employee Comment" value={selected.resolution.employee_comment} />
              <DField label="Internal Notes" value={selected.resolution.internal_notes} />
              <DField label="Resolved By" value={selected.resolution.resolved_by} />
              <DField label="Resolved At" value={selected.resolution.resolved_at ? new Date(selected.resolution.resolved_at).toLocaleString() : null} />
            </div>
          )}

          {/* Investigation Form */}
          <form className="incident-investigation-form" onSubmit={submitInvestigation}>
            <div className="incident-form-title">📝 Investigation Form</div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              <div>
                <label className="incident-form-label">New Status *</label>
                <select value={invForm.new_status} onChange={e => setInvForm({...invForm, new_status: e.target.value})}
                  style={inputStyle} required>
                  <option value="OPEN">OPEN</option>
                  <option value="INVESTIGATING">INVESTIGATING</option>
                  <option value="RESOLVED">RESOLVED</option>
                  <option value="FALSE_POSITIVE">FALSE POSITIVE</option>
                </select>
              </div>
              <div>
                <label className="incident-form-label">Resolution Decision</label>
                <select value={invForm.resolution_decision} onChange={e => setInvForm({...invForm, resolution_decision: e.target.value})} style={inputStyle}>
                  <option value="">— Select —</option>
                  <option value="Confirmed legitimate">Confirmed legitimate</option>
                  <option value="False positive">False positive</option>
                  <option value="Policy violation confirmed">Policy violation confirmed</option>
                  <option value="Escalated to management">Escalated to management</option>
                  <option value="Under continued monitoring">Under continued monitoring</option>
                  <option value="Other">Other</option>
                </select>
              </div>
              <div>
                <label className="incident-form-label">
                  Employee-Visible Comment {invForm.new_status === 'RESOLVED' && selected.status !== 'RESOLVED' && <span className="incident-form-hint">* required to resolve · visible to employee</span>}
                </label>
                <textarea value={invForm.employee_visible_comment} onChange={e => setInvForm({...invForm, employee_visible_comment: e.target.value})}
                  rows={3} style={{ ...inputStyle, resize: 'vertical' }} placeholder="This comment will be shown to the employee..." />
              </div>
              <div>
                <label className="incident-form-label">
                  Internal Notes <span className="incident-private-hint">🔒 Admin only — NOT shown to employee</span>
                </label>
                <textarea value={invForm.internal_notes} onChange={e => setInvForm({...invForm, internal_notes: e.target.value})}
                  rows={3} style={{ ...inputStyle, resize: 'vertical', borderColor: 'rgba(239,68,68,0.2)' }} placeholder="Internal investigation notes (confidential)..." />
              </div>
              <div style={{ display: 'flex', gap: '8px' }}>
                <button className="incident-save-button" type="submit" disabled={saving}>{saving ? 'Saving…' : 'Save Investigation'}</button>
                <button className="incident-cancel-button" type="button" onClick={() => setSelected(null)}>Cancel</button>
              </div>

              {/* Warning about original scores */}
              <div className="incident-score-note">
                ⚠️ Original risk score ({selected.risk_score}) and risk level ({selected.risk_level}) are preserved. Investigation only changes the status and adds resolution records.
              </div>
            </div>
          </form>

          {/* Investigation History */}
          {historyLoading ? (
            <div className="incident-history-loading">Loading investigation history…</div>
          ) : history.length > 0 && (
            <div className="incident-history">
              <div className="incident-history-heading">📋 Investigation History ({history.length})</div>
              {history.map((h, i) => (
                <div key={h.investigation_id || i} className="incident-history-entry">
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                    <span className="incident-history-user">{h.investigated_by}</span>
                    <span className="incident-history-time">{h.resolved_at ? new Date(h.resolved_at).toLocaleString() : ''}</span>
                  </div>
                  <div className="incident-history-status">{h.previous_status} → <strong>{h.new_status}</strong></div>
                  {h.resolution_decision && <div className="incident-history-detail">Decision: {h.resolution_decision}</div>}
                  {h.employee_visible_comment && <div className="incident-history-comment">👁 {h.employee_visible_comment}</div>}
                  {h.internal_notes && <div className="incident-history-private">🔒 {h.internal_notes}</div>}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function DField({ label, value }) {
  return (
    <div className="incident-detail-field">
      <span>{label}: </span>
      <strong>{value ?? '—'}</strong>
    </div>
  );
}
