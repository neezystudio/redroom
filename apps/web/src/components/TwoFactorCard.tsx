import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';

interface Status { enabled: boolean; enabledAt: string | null; recoveryLeft: number }

/** Settings card: turn TOTP two-factor login on or off, and renew recovery codes. */
export function TwoFactorCard() {
  const [status, setStatus] = useState<Status | null>(null);
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [setup, setSetup] = useState<{ secret: string; qr: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const load = useCallback(() => api.get<Status>('/api/2fa').then(setStatus).catch((e) => setMsg((e as Error).message)), []);
  useEffect(() => void load(), [load]);

  const act = async (fn: () => Promise<void>) => {
    setMsg(null);
    try {
      await fn();
    } catch (e) {
      setMsg((e as Error).message);
    }
  };

  const start = () => act(async () => {
    setSetup(await api.post<{ secret: string; qr: string }>('/api/2fa/setup', { password }));
    setPassword('');
  });
  const enable = () => act(async () => {
    const r = await api.post<{ recoveryCodes: string[] }>('/api/2fa/enable', { code });
    setCodes(r.recoveryCodes);
    setSetup(null);
    setCode('');
    await load();
  });
  const disable = () => act(async () => {
    if (!confirm('Turn off two-factor login? Anyone with your password could then sign in.')) return;
    await api.post('/api/2fa/disable', { password, code });
    setPassword('');
    setCode('');
    setCodes(null);
    await load();
  });
  const renew = () => act(async () => {
    const r = await api.post<{ recoveryCodes: string[] }>('/api/2fa/recovery-codes', { password, code });
    setCodes(r.recoveryCodes);
    setPassword('');
    setCode('');
    await load();
  });

  if (!status) return null;

  return (
    <section className="card" style={{ margin: 0 }}>
      <div className="section-head" style={{ marginBottom: 4 }}>
        <h3>Two-factor login</h3>
        <span className={`pill ${status.enabled ? 's-ok' : 's-warning'}`}>{status.enabled ? 'on' : 'off'}</span>
      </div>
      {codes && (
        <div className="notice warn small">
          <p className="warn"><b>Save these recovery codes now.</b> Each works once if you lose your phone. They will not be shown again.</p>
          <pre className="codes">{codes.join('\n')}</pre>
          <div className="row">
            <button className="sm" onClick={() => void navigator.clipboard?.writeText(codes.join('\n'))}>Copy</button>
            <button className="sm subtle" onClick={() => setCodes(null)}>I saved them</button>
          </div>
        </div>
      )}

      {status.enabled ? (
        <>
          <p className="small muted">Sign-in asks for a code from your authenticator app. {status.recoveryLeft} recovery code(s) left.</p>
          <div className="row wrap">
            <input type="password" aria-label="Password" placeholder="Password" value={password} onChange={(e) => setPassword(e.target.value)} />
            <input aria-label="Current code" placeholder="Current code" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} style={{ flexBasis: 140 }} />
          </div>
          <div className="row wrap" style={{ marginTop: 8 }}>
            <button className="sm" onClick={renew} disabled={!password || !code}>New recovery codes</button>
            <button className="sm ghost-danger" onClick={disable} disabled={!password || !code}>Turn off</button>
          </div>
        </>
      ) : setup ? (
        <>
          <p className="small">1. Scan this with an authenticator app (Aegis, Google Authenticator, 1Password, Bitwarden…).</p>
          <img src={setup.qr} alt="QR code for your authenticator app" width={200} height={200} style={{ background: '#fff', borderRadius: 8 }} />
          <details className="small">
            <summary>Can't scan? Enter this key by hand</summary>
            <code className="mono" style={{ wordBreak: 'break-all' }}>{setup.secret.replace(/(.{4})/g, '$1 ').trim()}</code>
          </details>
          <label>
            2. Enter the 6-digit code it shows
            <input className="mono" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} style={{ maxWidth: 160, letterSpacing: '0.2em' }} />
          </label>
          <div className="row">
            <button className="primary" onClick={enable} disabled={code.length < 6}>Turn on</button>
            <button className="subtle" onClick={() => { setSetup(null); setCode(''); }}>Cancel</button>
          </div>
        </>
      ) : (
        <>
          <p className="small muted">Redroom holds keys to your servers. Turn this on so a stolen password is not enough.</p>
          <div className="row wrap">
            <input type="password" aria-label="Password" placeholder="Password" value={password} onChange={(e) => setPassword(e.target.value)} />
            <button className="primary" onClick={start} disabled={!password}>Set up two-factor login</button>
          </div>
        </>
      )}
      {msg && <p className="error small">{msg}</p>}
      <p className="muted tiny" style={{ marginBottom: 0 }}>Locked out? On the Redroom host run <code>npm run reset-2fa</code>.</p>
    </section>
  );
}
