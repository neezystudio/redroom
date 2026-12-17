import { useState, type FormEvent } from 'react';
import { api } from '../api';
import type { Meta } from '../App';

export function Login({ meta, onLogin }: { meta: Meta | null; onLogin: (u: string) => void }) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<{ user: string }>('/api/login', { username, password });
      onLogin(r.user);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="center">
      <form className="card login" onSubmit={submit}>
        <h1><span className="dot" /> Redroom</h1>
        {meta && !meta.configured && (
          <p className="warn">No admin password is set on the server yet. Run <code>npm run hash-password -- "…"</code> and put the result in <code>.env</code>.</p>
        )}
        <label>Username<input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" /></label>
        <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" autoFocus /></label>
        {error && <p className="error">{error}</p>}
        <button className="primary" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
      </form>
    </div>
  );
}
