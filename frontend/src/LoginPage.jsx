import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from './AuthContext';

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Login failed.');
      login(data.access_token, {
        user_id: data.user_id,
        username: data.username,
        role: data.role,
        full_name: data.full_name,
        employee_id: data.employee_id,
      });
      if (data.role === 'admin') navigate('/admin');
      else navigate('/employee');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="login-page">
      <div className="login-layout">
        <section className="login-info">
          <div className="login-brand">
            <span className="login-brand-icon" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none">
                <path d="M12 2.5 20 5.7v5.6c0 5-3.4 8.7-8 10.2-4.6-1.5-8-5.2-8-10.2V5.7l8-3.2Z" />
              </svg>
            </span>
            <span>
              <strong>SentinelIQ</strong>
              <small>Insider Threat Detection</small>
            </span>
          </div>

          <div className="login-intro">
            <h1>Welcome Back!</h1>
            <p>Sign in to access your security dashboard and monitor threats in real-time.</p>
          </div>
        </section>

        <section className="login-card" aria-labelledby="login-title">
          <div className="login-heading">
            <h2 id="login-title">Login</h2>
            <p>Access your security dashboard</p>
          </div>

          <form onSubmit={handleSubmit}>
            <div className="login-field">
              <label htmlFor="login-username">Username</label>
              <div className="login-input-wrap">
                <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
                  <circle cx="12" cy="8" r="3.2" />
                  <path d="M5.5 20v-1.2a6.5 6.5 0 0 1 13 0V20" />
                </svg>
                <input
                  id="login-username"
                  type="text"
                  value={username}
                  onChange={e => setUsername(e.target.value)}
                  required
                  autoComplete="username"
                  placeholder="Enter your username"
                />
              </div>
            </div>
            <div className="login-field">
              <label htmlFor="login-password">Password</label>
              <div className="login-input-wrap">
                <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
                  <rect x="5" y="10" width="14" height="10" rx="2" />
                  <path d="M8 10V7a4 4 0 0 1 8 0v3" />
                </svg>
                <input
                  id="login-password"
                  type="password"
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  required
                  autoComplete="current-password"
                  placeholder="Enter your password"
                />
              </div>
            </div>

            {error && <div className="login-error" role="alert">⚠ {error}</div>}

            <button
              id="login-submit"
              className="login-submit"
              type="submit"
              disabled={loading}
            >
              {loading ? 'Signing in…' : <>Login <span aria-hidden="true">→</span></>}
            </button>
          </form>

          <p className="login-security-note">Contact your security administrator for login credentials</p>
          <button className="login-back" type="button" onClick={() => navigate('/')}>
            <span aria-hidden="true">←</span> Back to Home
          </button>
        </section>
      </div>
    </main>
  );
}
