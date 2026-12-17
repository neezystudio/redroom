import { useState, type FormEvent } from 'react';
import { api } from '../api';
import type { Meta } from '../App';

export function Login({ meta, onLogin }: { meta: Meta | null; onLogin: (u: string) => void }) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [ticket, setTicket] = useState<string | null>(null);
  const [code, setCode] = useState('');

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (ticket) {
        const r = await api.post<{ user: string; recoveryLeft?: number }>('/api/login/2fa', { ticket, code });
        if (r.recoveryLeft !== undefined) alert(`Recovery code used. ${r.recoveryLeft} left. Make new ones in Settings if you are running low.`);
        onLogin(r.user);
        return;
      }
      const r = await api.post<{ user?: string; twoFactor?: boolean; ticket?: string }>('/api/login', { username, password });
      if (r.twoFactor && r.ticket) {
        setTicket(r.ticket);
        setPassword('');
      } else if (r.user) {
        onLogin(r.user);
      }
    } catch (err) {
      setError((err as Error).message);
      if (ticket && /again/.test((err as Error).message)) {
        setTicket(null);
        setCode('');
      }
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
        {ticket ? (
          <>
            <label>
              Code from your authenticator app
              <input className="mono" style={{ letterSpacing: '0.2em', fontSize: '1.1rem', textAlign: 'center' }} value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" autoFocus placeholder="123456" />
              <span className="muted small">Lost your phone? Enter one of your recovery codes instead.</span>
            </label>
            {error && <p className="error small">{error}</p>}
            <button className="primary" disabled={busy || !code}>{busy ? 'Checking…' : 'Verify'}</button>
            <button type="button" className="link" onClick={() => { setTicket(null); setCode(''); setError(null); }}>Back</button>
          </>
        ) : (
          <>
            <label>Username<input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" /></label>
            <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" autoFocus /></label>
            {error && <p className="error small">{error}</p>}
            <button className="primary" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
          </>
        )}
      </form>
    </div>
  );
}
