import { useEffect, useState } from 'react';
import { NavLink, Route, Routes, useNavigate } from 'react-router-dom';
import { api, ApiError } from './api';
import { Dashboard } from './pages/Dashboard';
import { IncidentPage } from './pages/Incident';
import { ServerPage } from './pages/Server';
import { Settings } from './pages/Settings';
import { Setup } from './pages/Setup';
import { Login } from './pages/Login';

export interface Meta {
  name: string;
  vapidPublicKey: string | null;
  channels: string[];
  ai: { provider: string; model: string } | null;
  configured: boolean;
}

function Icon({ d }: { d: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={d} />
    </svg>
  );
}

export function App() {
  const [user, setUser] = useState<string | null | undefined>(undefined);
  const [configError, setConfigError] = useState<string | null>(null);
  const [meta, setMeta] = useState<Meta | null>(null);
  const nav = useNavigate();

  useEffect(() => {
    api.get<Meta>('/api/meta').then(setMeta).catch(() => undefined);
    api
      .get<{ user: string }>('/api/me')
      .then((r) => setUser(r.user))
      .catch((e) => setUser(e instanceof ApiError && e.status === 401 ? null : null));
  }, []);

  // After sign-in, ask the server whether redroom.config.json loaded (only shown to the logged-in admin).
  useEffect(() => {
    if (!user) return;
    api.get<{ configError: string | null }>('/api/me').then((r) => setConfigError(r.configError)).catch(() => undefined);
  }, [user]);

  if (user === undefined) return <div className="center muted">Loading…</div>;
  if (user === null) return <Login meta={meta} onLogin={(u) => setUser(u)} />;

  const logout = async () => {
    await api.post('/api/logout');
    setUser(null);
    nav('/');
  };

  return (
    <div className="shell">
      <header className="top">
        <NavLink to="/" className="brand">
          <span className="dot" /> Redroom
        </NavLink>
        <nav className="tabs" aria-label="Main">
          <NavLink to="/" end><Icon d="M3 12l9-8 9 8M5 10v10h5v-6h4v6h5V10" />Overview</NavLink>
          <NavLink to="/setup"><Icon d="M4 6h16M4 12h16M4 18h16M8 4v4M16 10v4M10 16v4" />Setup</NavLink>
          <NavLink to="/settings"><Icon d="M12 15a3 3 0 100-6 3 3 0 000 6zM19.4 15a1.7 1.7 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.8-.3 1.7 1.7 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.7 1.7 0 00-1.1-1.5 1.7 1.7 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.8 1.7 1.7 0 00-1.5-1H3a2 2 0 110-4h.1a1.7 1.7 0 001.5-1.1 1.7 1.7 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.8.3H9a1.7 1.7 0 001-1.5V3a2 2 0 114 0v.1a1.7 1.7 0 001 1.5 1.7 1.7 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.8V9a1.7 1.7 0 001.5 1H21a2 2 0 110 4h-.1a1.7 1.7 0 00-1.5 1z" />Settings</NavLink>
        </nav>
        <button className="link small logout" onClick={logout}>Log out</button>
      </header>
      <main>
        {configError && (
          <div className="notice error small">
            <p className="error"><b>redroom.config.json has a problem</b>, so its servers are not loaded. Servers added in Setup still work. Fix the file and restart Redroom.</p>
            <pre className="detail">{configError}</pre>
          </div>
        )}
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/incidents/:id" element={<IncidentPage meta={meta} />} />
          <Route path="/servers/:id" element={<ServerPage />} />
          <Route path="/setup" element={<Setup />} />
          <Route path="/settings" element={<Settings meta={meta} />} />
          <Route path="*" element={<p className="muted">Not found.</p>} />
        </Routes>
      </main>
    </div>
  );
}
