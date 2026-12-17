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
    <section className="card">
      <h3>Two-factor login</h3>
      {codes && (
        <div className="warn small">
          <p><b>Save these recovery codes now.</b> Each works once if you lose your phone. They will not be shown again.</p>
          <pre className="mono">{codes.join('\n')}</pre>
          <button onClick={() => void navigator.clipboard?.writeText(codes.join('\n'))}>Copy</button>{' '}
          <button className="subtle" onClick={() => setCodes(null)}>I saved them</button>
        </div>
      )}

      {status.enabled ? (
        <>
          <p className="small ok">On. Sign-in asks for a code from your authenticator app. {status.recoveryLeft} recovery code(s) left.</p>
          <div className="row wrap">
            <input type="password" placeholder="password" value={password} onChange={(e) => setPassword(e.target.value)} style={{ maxWidth: 220 }} />
            <input placeholder="current code" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} style={{ maxWidth: 160 }} />
          </div>
          <div className="row wrap">
            <button onClick={renew} disabled={!password || !code}>New recovery codes</button>
            <button className="danger" onClick={disable} disabled={!password || !code}>Turn off</button>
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
            <input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} style={{ maxWidth: 160 }} />
          </label>
          <div className="row">
            <button className="primary" onClick={enable} disabled={code.length < 6}>Turn on</button>
            <button className="subtle" onClick={() => { setSetup(null); setCode(''); }}>Cancel</button>
          </div>
        </>
      ) : (
        <>
          <p className="small warn">Off. Redroom holds keys to your servers: turn this on.</p>
          <div className="row wrap">
            <input type="password" placeholder="password" value={password} onChange={(e) => setPassword(e.target.value)} style={{ maxWidth: 220 }} />
            <button className="primary" onClick={start} disabled={!password}>Set up two-factor login</button>
          </div>
        </>
      )}
      {msg && <p className="error small">{msg}</p>}
      <p className="muted small">Locked out? On the Redroom host run <code>npm run reset-2fa</code>.</p>
    </section>
  );
}
