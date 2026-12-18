import { useState, useEffect, useCallback } from 'react';
import { useAuth } from './AuthContext';
import LiveTelemetryActivityPanel from './LiveTelemetryActivityPanel';

const BADGE = {
  live: { bg: '#DCFCE7', color: '#166534', text: 'LIVE' },
  cert: { bg: '#EDE9FE', color: '#5B3FD6', text: 'CERT' },
};

export default function AdminEmployeeManager({ onOpenEmployee }) {
  const { authFetch } = useAuth();
  const [employees, setEmployees] = useState([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [activeFilter, setActiveFilter] = useState('');
  const [selected, setSelected] = useState(null);
  const [showCreate, setShowCreate] = useState(false);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [certUserIdDraft, setCertUserIdDraft] = useState('');
  const [savingCertUserId, setSavingCertUserId] = useState(false);

  // Create form
  const [form, setForm] = useState({
    username: '', email: '', full_name: '', password: '',
    account_type: 'live', employee_id: '', monitored_username: '',
    cert_user_id: '', department: '', job_role: '', supervisor: '',
  });

  const load = useCallback(async () => {
    try {
      setLoading(true);
      let url = '/api/admin/employees?limit=300';
      if (typeFilter) url += `&account_type=${typeFilter}`;
      if (activeFilter !== '') url += `&is_active=${activeFilter}`;
      if (search) url += `&search=${encodeURIComponent(search)}`;
      const res = await authFetch(url);
      if (res.ok) { const d = await res.json(); setEmployees(d.employees || []); }
    } catch (e) { setErr(e.message); }
    finally { setLoading(false); }
  }, [authFetch, typeFilter, activeFilter, search]);

  useEffect(() => { load(); }, [load]);

  async function handleCreate(e) {
    e.preventDefault();
    setErr(''); setMsg('');
    try {
      const body = { ...form };
      // Clean out irrelevant fields
      if (body.account_type === 'cert') { delete body.employee_id; delete body.monitored_username; }
      Object.keys(body).forEach(k => { if (body[k] === '') delete body[k]; });
      // Ensure required fields
      if (!body.username || !body.email || !body.full_name || !body.password || !body.account_type) {
        setErr('Please fill all required fields.'); return;
      }
      if (body.password.length < 8) { setErr('Password must be at least 8 characters.'); return; }

      const res = await authFetch('/api/admin/employees', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Creation failed.');
      setMsg(`Account created: ${data.username} (${data.account_type})`);
      setShowCreate(false);
      setForm({ username: '', email: '', full_name: '', password: '', account_type: 'live',
        employee_id: '', monitored_username: '', cert_user_id: '', department: '', job_role: '', supervisor: '' });
      load();
    } catch (e) { setErr(e.message); }
  }

  async function toggleActive(emp) {
    try {
      const res = await authFetch(`/api/admin/employees/${emp.user_id}`, {
        method: 'PATCH',
        body: JSON.stringify({ is_active: !emp.is_active }),
      });
      if (res.ok) { setMsg(`${emp.username} ${emp.is_active ? 'deactivated' : 'activated'}.`); load(); }
    } catch (e) { setErr(e.message); }
  }

  async function saveCertUserMapping() {
    if (!selected) return;
    const certUserId = certUserIdDraft.trim() || null;
    if (certUserId === (selected.cert_user_id || null)) return;

    setErr('');
    setMsg('');
    setSavingCertUserId(true);
    try {
      const res = await authFetch(`/api/admin/employees/${selected.user_id}`, {
        method: 'PATCH',
        body: JSON.stringify({ cert_user_id: certUserId }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'CERT identity mapping update failed.');

      const updatedEmployee = { ...selected, cert_user_id: certUserId };
      setSelected(updatedEmployee);
      setEmployees(current => current.map(employee => (
        employee.user_id === selected.user_id ? updatedEmployee : employee
      )));
      setMsg('CERT identity mapping saved. Historical findings will use this explicit CERT ID.');
    } catch (error) {
      setErr(error.message);
    } finally {
      setSavingCertUserId(false);
    }
  }

  async function resetPassword(emp) {
    const pw = prompt(`Enter new password for ${emp.username} (min 8 chars):`);
    if (!pw || pw.length < 8) { setErr('Password must be at least 8 characters.'); return; }
    try {
      const res = await authFetch(`/api/admin/employees/${emp.user_id}`, {
        method: 'PATCH',
        body: JSON.stringify({ new_password: pw }),
      });
      if (res.ok) setMsg(`Password reset for ${emp.username}.`);
    } catch (e) { setErr(e.message); }
  }

  const typeBadge = (t) => {
    const b = BADGE[t] || BADGE.live;
    return <span style={{ background: b.bg, color: b.color, padding: '2px 8px', borderRadius: '10px', fontSize: '10px', fontWeight: '700', letterSpacing: '0.5px' }}>{b.text}</span>;
  };

  const statusDot = (active) => (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', fontSize: '12px', color: active ? '#166534' : '#4B5563' }}>
      <span style={{ width: 7, height: 7, borderRadius: '50%', background: active ? '#16a34a' : '#6B7280', display: 'inline-block' }} />
      {active ? 'Active' : 'Inactive'}
    </span>
  );

  const inputStyle = {
    width: '100%', padding: '8px 12px', borderRadius: '8px', border: '1px solid #D1D5DB',
    background: '#FFFFFF', color: '#111827', fontSize: '13px', boxSizing: 'border-box', outline: 'none',
  };
  const labelStyle = { display: 'block', color: '#374151', fontSize: '11px', fontWeight: '600', marginBottom: '4px', letterSpacing: '0.3px' };

  return (
    <>
      <LiveTelemetryActivityPanel />
      <div className={`admin-employee-manager ${selected ? 'has-selection' : ''}`}>
      {/* LEFT: Employee List */}
      <div className="employee-manager-list">
        {/* Toolbar */}
        <div style={{ display: 'flex', gap: '10px', marginBottom: '16px', alignItems: 'center', flexWrap: 'wrap' }}>
          <input
            placeholder="Search employees..."
            value={search}
            onChange={e => setSearch(e.target.value)}
            style={{ ...inputStyle, flex: '1 1 200px', maxWidth: '280px' }}
          />
          <select value={typeFilter} onChange={e => setTypeFilter(e.target.value)}
            style={{ ...inputStyle, width: 'auto', minWidth: '110px' }}>
            <option value="">All Types</option>
            <option value="live">Live</option>
            <option value="cert">CERT</option>
          </select>
          <select value={activeFilter} onChange={e => setActiveFilter(e.target.value)}
            style={{ ...inputStyle, width: 'auto', minWidth: '110px' }}>
            <option value="">All Status</option>
            <option value="true">Active</option>
            <option value="false">Inactive</option>
          </select>
          <button onClick={() => setShowCreate(!showCreate)}
            style={{ padding: '8px 16px', borderRadius: '8px', border: 'none', background: '#5B3FD6', color: '#fff',
              fontSize: '13px', fontWeight: '600', cursor: 'pointer', whiteSpace: 'nowrap' }}>
            + New Employee
          </button>
          <button onClick={load}
            style={{ padding: '8px 14px', borderRadius: '8px', border: '1px solid #D1D5DB',
              background: '#FFFFFF', color: '#374151', fontSize: '13px', cursor: 'pointer' }}>
            ↻ Refresh
          </button>
        </div>

        {msg && <div style={{ background: '#F0FDF4', border: '1px solid #BBF7D0', borderRadius: '8px', padding: '8px 14px', color: '#166534', fontSize: '12px', marginBottom: '12px' }}>{msg} <span style={{cursor:'pointer', marginLeft: 8}} onClick={() => setMsg('')}>✕</span></div>}
        {err && <div style={{ background: '#FEF2F2', border: '1px solid #FECACA', borderRadius: '8px', padding: '8px 14px', color: '#B42318', fontSize: '12px', marginBottom: '12px' }}>{err} <span style={{cursor:'pointer', marginLeft: 8}} onClick={() => setErr('')}>✕</span></div>}

        {/* Create form */}
        {showCreate && (
          <form onSubmit={handleCreate} style={{ background: '#FFFFFF', border: '1px solid #D1D5DB', borderRadius: '12px', padding: '20px', marginBottom: '16px' }}>
            <div style={{ fontWeight: '700', color: '#111827', fontSize: '14px', marginBottom: '14px' }}>Create Employee Account</div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '12px' }}>
              <div><label style={labelStyle}>Full Name *</label><input style={inputStyle} value={form.full_name} onChange={e => setForm({...form, full_name: e.target.value})} required /></div>
              <div><label style={labelStyle}>Username *</label><input style={inputStyle} value={form.username} onChange={e => setForm({...form, username: e.target.value})} required /></div>
              <div><label style={labelStyle}>Email *</label><input style={inputStyle} type="email" value={form.email} onChange={e => setForm({...form, email: e.target.value})} required /></div>
              <div><label style={labelStyle}>Password *</label><input style={inputStyle} type="password" value={form.password} onChange={e => setForm({...form, password: e.target.value})} required minLength={8} /></div>
              <div>
                <label style={labelStyle}>Account Type *</label>
                <div style={{ display: 'flex', gap: '10px', marginTop: '4px' }}>
                  <label style={{ color: '#374151', fontSize: '13px', display: 'flex', alignItems: 'center', gap: '5px', cursor: 'pointer' }}>
                    <input type="radio" name="account_type" value="live" checked={form.account_type === 'live'} onChange={() => setForm({...form, account_type: 'live'})} /> Live Employee
                  </label>
                  <label style={{ color: '#374151', fontSize: '13px', display: 'flex', alignItems: 'center', gap: '5px', cursor: 'pointer' }}>
                    <input type="radio" name="account_type" value="cert" checked={form.account_type === 'cert'} onChange={() => setForm({...form, account_type: 'cert'})} /> CERT User
                  </label>
                </div>
              </div>
              <div><label style={labelStyle}>Department</label><input style={inputStyle} value={form.department} onChange={e => setForm({...form, department: e.target.value})} /></div>
              {form.account_type === 'live' && (
                <>
                  <div><label style={labelStyle}>Employee ID</label><input style={inputStyle} value={form.employee_id} onChange={e => setForm({...form, employee_id: e.target.value})} /></div>
                  <div><label style={labelStyle}>Monitored Windows Username</label><input style={inputStyle} placeholder="CORP\username" value={form.monitored_username} onChange={e => setForm({...form, monitored_username: e.target.value})} /></div>
                  <div>
                    <label style={labelStyle}>Verified CERT User ID (optional)</label>
                    <input style={inputStyle} placeholder="Only enter an independently verified mapping" value={form.cert_user_id} onChange={e => setForm({...form, cert_user_id: e.target.value})} />
                  </div>
                </>
              )}
              {form.account_type === 'cert' && (
                <div><label style={labelStyle}>CERT User ID</label><input style={inputStyle} placeholder="e.g. AAB0224" value={form.cert_user_id} onChange={e => setForm({...form, cert_user_id: e.target.value})} /></div>
              )}
              <div><label style={labelStyle}>Job Role</label><input style={inputStyle} value={form.job_role} onChange={e => setForm({...form, job_role: e.target.value})} /></div>
            </div>
            <div style={{ display: 'flex', gap: '10px', marginTop: '16px' }}>
              <button type="submit" style={{ padding: '8px 20px', borderRadius: '8px', border: 'none', background: '#5B3FD6', color: '#fff', fontSize: '13px', fontWeight: '600', cursor: 'pointer' }}>Create Account</button>
              <button type="button" onClick={() => setShowCreate(false)} style={{ padding: '8px 20px', borderRadius: '8px', border: '1px solid #D1D5DB', background: '#FFFFFF', color: '#374151', fontSize: '13px', cursor: 'pointer' }}>Cancel</button>
            </div>
          </form>
        )}

        {/* Table */}
        {loading ? (
          <div style={{ textAlign: 'center', color: '#4B5563', padding: '40px' }}>Loading employees…</div>
        ) : employees.length === 0 ? (
          <div style={{ textAlign: 'center', color: '#4B5563', padding: '40px', background: '#FFFFFF', borderRadius: '12px' }}>
            <div style={{ fontSize: '36px', marginBottom: '8px' }}>👥</div>
            No employee accounts found. Click "+ New Employee" to create one.
          </div>
        ) : (
          <div style={{ overflowX: 'auto', borderRadius: '12px', border: '1px solid #D1D5DB' }}>
            <table style={{ width: '100%', minWidth: '900px', borderCollapse: 'collapse', fontSize: '13px', whiteSpace: 'normal' }}>
              <thead>
                <tr style={{ background: '#EEF1F7' }}>
                  {['Name', 'User ID', 'Department', 'Job Role', 'ITS Score', 'Risk', 'Alerts', 'Open Incidents', 'Last Activity', 'Actions'].map(h => (
                    <th key={h} style={{ padding: '10px 14px', textAlign: 'left', color: '#374151', fontWeight: '600', fontSize: '11px', letterSpacing: '0.5px', borderBottom: '1px solid #D1D5DB' }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {employees.map(emp => (
                  <tr key={emp.user_id}
                    onClick={() => { setSelected(emp); setCertUserIdDraft(emp.cert_user_id || ''); }}
                    style={{ cursor: 'pointer', borderBottom: '1px solid #E5E7EB', background: selected?.user_id === emp.user_id ? '#F3F0FF' : 'transparent', transition: 'background 0.15s' }}
                    onMouseEnter={e => { if (selected?.user_id !== emp.user_id) e.currentTarget.style.background = '#F9FAFB'; }}
                    onMouseLeave={e => { if (selected?.user_id !== emp.user_id) e.currentTarget.style.background = selected?.user_id === emp.user_id ? '#F3F0FF' : 'transparent'; }}
                  >
                    <td style={{ padding: '10px 14px', color: '#111827', fontWeight: '500' }}>{emp.full_name}</td>
                    <td style={{ padding: '10px 14px', color: '#374151', fontFamily: 'monospace' }}>{emp.employee_id || emp.cert_user_id || emp.username}</td>
                    <td style={{ padding: '10px 14px', color: '#374151' }}>{emp.department || '—'}</td>
                    <td style={{ padding: '10px 14px', color: '#374151' }}>{emp.job_role || '—'}</td>
                    <td style={{ padding: '10px 14px', color: '#111827', fontWeight: '700' }}>{emp.its_score == null ? '—' : emp.its_score.toFixed(1)}</td>
                    <td style={{ padding: '10px 14px', color: '#374151' }}>{emp.risk_level || '—'}</td>
                    <td style={{ padding: '10px 14px', color: '#374151' }}>{emp.alert_count ?? 0}</td>
                    <td style={{ padding: '10px 14px', color: emp.open_incident_count > 0 ? '#92400E' : '#374151', fontWeight: emp.open_incident_count > 0 ? '700' : '400' }}>{emp.open_incident_count ?? 0}</td>
                    <td style={{ padding: '10px 14px', color: '#374151', fontSize: '12px' }}>{emp.last_activity_at ? new Date(emp.last_activity_at).toLocaleString(undefined, { timeZone: 'Asia/Kolkata' }) : 'No activity'}</td>
                    <td style={{ padding: '10px 14px' }}>
                      <div style={{ display: 'flex', gap: '6px' }}>
                        {onOpenEmployee && (
                          <button onClick={e => { e.stopPropagation(); onOpenEmployee(emp); }}
                            style={{ padding: '4px 10px', borderRadius: '6px', border: '1px solid #C4B5FD', background: '#F5F3FF', color: '#5B3FD6', fontSize: '11px', cursor: 'pointer', fontWeight: '700' }}>
                            View
                          </button>
                        )}
                        <button onClick={e => { e.stopPropagation(); toggleActive(emp); }}
                          style={{ padding: '4px 10px', borderRadius: '6px', border: '1px solid #D1D5DB', background: '#FFFFFF', color: emp.is_active ? '#B42318' : '#166534', fontSize: '11px', cursor: 'pointer' }}>
                          {emp.is_active ? 'Deactivate' : 'Activate'}
                        </button>
                        <button onClick={e => { e.stopPropagation(); resetPassword(emp); }}
                          style={{ padding: '4px 10px', borderRadius: '6px', border: '1px solid #D1D5DB', background: '#FFFFFF', color: '#374151', fontSize: '11px', cursor: 'pointer' }}>
                          Reset PW
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div style={{ color: '#4B5563', fontSize: '12px', marginTop: '8px' }}>
          Showing {employees.length} employee{employees.length !== 1 ? 's' : ''}
        </div>
      </div>

      {/* RIGHT: Detail Panel */}
      {selected && (
        <div className="employee-manager-detail">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '16px' }}>
            <div>
              <div style={{ fontWeight: '700', color: '#111827', fontSize: '15px' }}>{selected.full_name}</div>
              <div style={{ color: '#374151', fontSize: '12px', fontFamily: 'monospace' }}>{selected.username}</div>
            </div>
            <button onClick={() => setSelected(null)} style={{ background: 'none', border: 'none', color: '#4B5563', cursor: 'pointer', fontSize: '16px' }}>✕</button>
          </div>
          <div style={{ display: 'flex', gap: '8px', alignItems: 'center', marginBottom: '16px', flexWrap: 'wrap' }}>
            {typeBadge(selected.account_type)}
            {statusDot(selected.is_active)}
            {onOpenEmployee && (
              <button
                type="button"
                onClick={() => onOpenEmployee(selected)}
                style={{
                  marginLeft: 'auto',
                  padding: '5px 10px',
                  borderRadius: '6px',
                  border: '1px solid #C4B5FD',
                  background: '#F5F3FF',
                  color: '#5B3FD6',
                  fontSize: '11px',
                  fontWeight: '700',
                  cursor: 'pointer',
                }}
              >
                Open User Intelligence →
              </button>
            )}
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <DetailField label="Email" value={selected.email} />
            <DetailField label="Department" value={selected.department} />
            <DetailField label="Job Role" value={selected.job_role} />
            <DetailField label="Supervisor" value={selected.supervisor} />
            {selected.account_type === 'live' && (
              <>
                <DetailField label="Employee ID" value={selected.employee_id} />
                <DetailField label="Monitored Username" value={selected.monitored_username} />
                <div>
                  <label style={labelStyle}>Verified CERT User ID (optional)</label>
                  <input
                    style={inputStyle}
                    value={certUserIdDraft}
                    onChange={event => setCertUserIdDraft(event.target.value)}
                    placeholder="Enter only from an authoritative identity crosswalk"
                  />
                  <small style={{ display: 'block', marginTop: '5px', color: '#4B5563', lineHeight: 1.4 }}>
                    Do not infer this from the Windows username or Employee ID.
                  </small>
                  <button
                    type="button"
                    onClick={saveCertUserMapping}
                    disabled={savingCertUserId}
                    style={{ marginTop: '8px', padding: '6px 12px', borderRadius: '6px', border: '1px solid #D1D5DB', background: '#FFFFFF', color: '#374151', cursor: savingCertUserId ? 'wait' : 'pointer' }}
                  >
                    {savingCertUserId ? 'Saving…' : 'Save CERT mapping'}
                  </button>
                </div>
              </>
            )}
            {selected.account_type === 'cert' && (
              <DetailField label="CERT User ID" value={selected.cert_user_id} mono />
            )}
            <DetailField label="Incidents" value={selected.incident_count} />
            <DetailField label="Created" value={selected.created_at ? new Date(selected.created_at).toLocaleDateString() : null} />
            <DetailField label="Last Login" value={selected.last_login_at ? new Date(selected.last_login_at).toLocaleString() : 'Never'} />
          </div>
        </div>
      )}
      </div>
    </>
  );
}

function DetailField({ label, value, mono }) {
  return (
    <div>
      <div style={{ fontSize: '10px', color: '#4B5563', fontWeight: '600', letterSpacing: '0.4px', marginBottom: '2px' }}>{label}</div>
      <div style={{ fontSize: '13px', color: value ? '#111827' : '#4B5563', fontFamily: mono ? 'monospace' : 'inherit' }}>{value ?? '—'}</div>
    </div>
  );
}
