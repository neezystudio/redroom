import { useState } from 'react';
import { api } from '../api';
import type { Meta } from '../App';
import { TwoFactorCard } from '../components/TwoFactorCard';

function urlBase64ToUint8Array(b64: string): Uint8Array {
  const padding = '='.repeat((4 - (b64.length % 4)) % 4);
  const raw = atob((b64 + padding).replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from([...raw].map((c) => c.charCodeAt(0)));
}

export function Settings({ meta }: { meta: Meta | null }) {
  const [msg, setMsg] = useState<string | null>(null);

  const enablePush = async () => {
    try {
      if (!meta?.vapidPublicKey) throw new Error('The server has no VAPID keys. Run npm run vapid and add them to .env.');
      if (!('serviceWorker' in navigator) || !('PushManager' in window)) throw new Error('This browser does not support push. On iPhone, add Redroom to the home screen first.');
      const perm = await Notification.requestPermission();
      if (perm !== 'granted') throw new Error('Notifications were not allowed.');
      const reg = await navigator.serviceWorker.ready;
      const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: urlBase64ToUint8Array(meta.vapidPublicKey) as BufferSource });
      await api.post('/api/push/subscribe', sub.toJSON());
      setMsg('This device will now get alerts.');
    } catch (e) {
      setMsg((e as Error).message);
    }
  };

  const test = async () => {
    try {
      const r = await api.post<Record<string, string>>('/api/push/test');
      setMsg(Object.keys(r).length ? Object.entries(r).map(([k, v]) => `${k}: ${v}`).join(' · ') : 'No alert channels configured.');
    } catch (e) {
      setMsg((e as Error).message);
    }
  };

  const report = async () => {
    try {
      const r = await api.post<Record<string, string>>('/api/reports/send-now');
      setMsg(Object.keys(r).length ? Object.entries(r).map(([k, v]) => `${k}: ${v}`).join(' · ') : 'No report channels configured.');
    } catch (e) {
      setMsg((e as Error).message);
    }
  };

  return (
    <>
      <div className="page-head"><h2>Settings</h2></div>
      <div className="stack">
      <TwoFactorCard />
      <section className="card">
        <h3>Alerts</h3>
        <p className="small">Channels: {meta?.channels.length ? meta.channels.map((c) => <span key={c} className="badge" style={{ marginRight: 6 }}>{c}</span>) : <span className="muted">none</span>}</p>
        <p className="small muted">WhatsApp, Messenger and Signal go through CallMeBot (keys in the server's .env). They get medium+ alerts and the daily report.</p>
        <div className="row wrap">
          <button className="primary" onClick={enablePush}>Get alerts on this device</button>
          <button onClick={test}>Send a test alert</button>
          <button onClick={report}>Send the daily report now</button>
        </div>
        {msg && <p className="notice small">{msg}</p>}
      </section>
      <section className="card">
        <h3>AI analyst</h3>
        <p className="small">{meta?.ai ? <span className="pill s-ok">{meta.ai.provider} · {meta.ai.model}</span> : <span className="pill">off</span>}</p>
        <p className="small muted">
          Set <code>AI_PROVIDER</code> (anthropic, gemini or openai) and its key in the server's <code>.env</code>. Keys never reach this app.
          Data is scrubbed of secrets before it is sent, and the AI can only suggest: every action needs your approval.
        </p>
      </section>
      </div>
    </>
  );
}
