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

export function App() {
  const [user, setUser] = useState<string | null | undefined>(undefined);
  const [meta, setMeta] = useState<Meta | null>(null);
  const nav = useNavigate();

  useEffect(() => {
    api.get<Meta>('/api/meta').then(setMeta).catch(() => undefined);
    api
      .get<{ user: string }>('/api/me')
      .then((r) => setUser(r.user))
      .catch((e) => setUser(e instanceof ApiError && e.status === 401 ? null : null));
  }, []);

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
        <nav>
          <NavLink to="/" end>Overview</NavLink>
          <NavLink to="/setup">Setup</NavLink>
          <NavLink to="/settings">Settings</NavLink>
          <button className="link" onClick={logout}>Log out</button>
        </nav>
      </header>
      <main>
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
