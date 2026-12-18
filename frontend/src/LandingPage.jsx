import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';

export default function LandingPage() {
  const navigate = useNavigate();
  const [health, setHealth] = useState(null);
  const [healthError, setHealthError] = useState('');

  useEffect(() => {
    const controller = new AbortController();

    async function loadHealth() {
      try {
        const response = await fetch('/api/system/health', {
          signal: controller.signal,
        });
        if (!response.ok) {
          throw new Error(`System health request failed (HTTP ${response.status}).`);
        }
        setHealth(await response.json());
      } catch (error) {
        if (!controller.signal.aborted) setHealthError(error.message);
      }
    }

    loadHealth();
    return () => controller.abort();
  }, []);

  const healthClass = (status) => {
    const value = String(status || '').toLowerCase();
    if (value === 'operational' || value === 'healthy') return 'green';
    if (value === 'degraded' || value === 'delayed') return 'orange';
    return 'purple';
  };
  const components = health?.components || {};
  const serviceRows = [
    { key: 'collector', name: 'Windows Event Collector', icon: '◉', color: 'purple' },
    { key: 'risk_engine', name: 'Live Risk Engine', icon: '⌁', color: 'orange' },
    { key: 'postgresql', name: 'PostgreSQL Database', icon: '▦', color: 'green' },
  ];

  return (
    <main className="landing-page">
      <nav className="landing-nav" aria-label="Primary navigation">
        <button className="landing-brand" onClick={() => navigate('/')}>
          <span className="landing-brand-mark">S</span>
          <span>
            <strong>Sentinel<span>IQ</span></strong>
            <small>INSIDER THREAT ANALYTICS</small>
          </span>
        </button>
        <button className="landing-login" onClick={() => navigate('/login')}>Sign in</button>
      </nav>

      <section className="landing-hero">
        <div className="landing-copy">
          <span className="landing-kicker">AI-POWERED SECURITY PLATFORM</span>
          <h1>Detect Insider Threats <span>Before They Strike</span></h1>
          <p>
            SentinelIQ combines behavioral analytics and specialized agents to identify
            unusual activity, prioritize risk, and support faster investigations.
          </p>
          <div className="landing-actions">
            <button className="landing-primary" onClick={() => navigate('/login')}>
              Get Started <span>→</span>
            </button>
            <button className="landing-secondary" onClick={() => document.querySelector('#platform-stats')?.scrollIntoView({ behavior: 'smooth' })}>
              View platform
            </button>
          </div>
        </div>

        <aside className="landing-threat-panel" aria-label="Live threat overview">
          <div className="landing-panel-top">
            <div>
              <small>LIVE THREAT DETECTION</small>
              <strong>Current system health</strong>
            </div>
            <span className={`landing-live ${healthClass(health?.overall_status)}`}>
              <i />{health ? health.overall_status : healthError ? 'Unavailable' : 'Checking'}
            </span>
          </div>
          {serviceRows.map((service) => {
            const component = components[service.key];
            return (
              <div className="landing-alert-row" key={service.key}>
                <span className={`landing-alert-icon ${service.color}`} aria-hidden="true">
                  {service.icon}
                </span>
                <div>
                  <strong>{service.name}</strong>
                  <small>
                    {component?.metric || component?.error || (healthError || 'Checking service status…')}
                  </small>
                  {component?.error && component?.metric && (
                    <small className="landing-health-error">{component.error}</small>
                  )}
                </div>
                <b className={healthClass(component?.status)}>
                  {component?.status || (healthError ? 'Unavailable' : 'Checking')}
                </b>
              </div>
            );
          })}
          {healthError && (
            <p className="landing-health-error" role="status">
              Service health unavailable: {healthError}
            </p>
          )}
        </aside>
      </section>

      <section className="landing-stats" id="platform-stats">
        <div><strong>AI-assisted</strong><span>Multi-agent analysis</span></div>
        <div><strong>Role-based</strong><span>Secure access</span></div>
        <div><strong>Real-time</strong><span>Live telemetry</span></div>
      </section>
    </main>
  );
}
