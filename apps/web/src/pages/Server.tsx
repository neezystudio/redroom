import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import type { RepoCommit, ServerSummary } from '@redroom/shared';
import { api, ago } from '../api';
import { ActionDialog, type ActionRequest } from '../components/ActionDialog';
import { Pill } from '../components/Pill';

interface Snapshot {
  takenAt: string;
  host: { hostname: string; uptimeSince: string; cpus: number; load1: number; kernel: string };
  memPercent: number | null;
  disks: { mount: string; percent: number }[];
  keys: { user: string; fingerprint: string; comment: string }[];
  listening: { proto: string; local: string; process: string }[];
  acceptedLogins: { user: string; ip: string; method: string; count: number }[];
  deployments: { path: string; head: string | null; dirty: string[] }[];
  files?: { path: string; hash: string; mode: string; owner: string }[] | null;
  processes: { pid: number; user: string; cpu: number; comm: string }[];
}

export function ServerPage() {
  const { id } = useParams();
  const [server, setServer] = useState<ServerSummary | null>(null);
  const [snap, setSnap] = useState<{ latest: Snapshot | null; baseline: Snapshot | null } | null>(null);
  const [commits, setCommits] = useState<RepoCommit[]>([]);
  const [action, setAction] = useState<ActionRequest | null>(null);
  const [password, setPassword] = useState('');
  const [msg, setMsg] = useState<string | null>(null);

  const load = async () => {
    const all = await api.get<ServerSummary[]>('/api/servers');
    setServer(all.find((s) => s.id === id) ?? null);
    setSnap(await api.get(`/api/servers/${id}/snapshot`));
    setCommits(await api.get<RepoCommit[]>(`/api/servers/${id}/commits`).catch(() => []));
  };
  useEffect(() => {
    void load();
  }, [id]);

  const acceptBaseline = async () => {
    try {
      await api.post(`/api/servers/${id}/baseline`, { password });
      setMsg('Baseline updated: the current state is now "normal".');
    } catch (e) {
      setMsg((e as Error).message);
    } finally {
      setPassword('');
    }
  };

  if (!server) return <p className="muted">Loading…</p>;
  const s = snap?.latest;
  const dep = s?.deployments[0];

  return (
    <>
      <Link to="/" className="back">← Overview</Link>
      <div className="page-head">
        <div className="grow">
          <h2>{server.name} <Pill status={server.status} isolated={server.isolated} /></h2>
          <p className="meta muted small">{server.connector.toUpperCase()}{server.tags.length ? ` · ${server.tags.join(', ')}` : ''} · scanned {ago(server.lastScanAt)}</p>
        </div>
        <div className="row wrap">
          <button onClick={() => setAction({ serverId: server.id, kind: 'snapshot', params: {} })}>Preserve evidence</button>
          {server.isolated
            ? <button onClick={() => setAction({ serverId: server.id, kind: 'release-isolation', params: {} })}>Release isolation</button>
            : <button className="danger" onClick={() => setAction({ serverId: server.id, kind: 'isolate', params: {} })}>Isolate</button>}
        </div>
      </div>
      {!s && <p className="empty">No successful scan yet. Host details appear here after the first one.</p>}

      {s && (
        <section className="grid">
          <div className="card">
            <h3>Host</h3>
            <p className="small mono">{s.host.hostname} · {s.host.kernel}</p>
            <p className="small">Load {s.host.load1} on {s.host.cpus} CPU · memory {s.memPercent ?? '?'}%</p>
            <p className="small">{s.disks.map((d) => `${d.mount} ${d.percent}%`).join(' · ')}</p>
          </div>
          <div className="card">
            <h3>SSH keys ({s.keys.length})</h3>
            <ul className="small mono">{s.keys.map((k, i) => <li key={i}>{k.user}: {k.comment || k.fingerprint.slice(0, 20)}</li>)}</ul>
          </div>
          <div className="card">
            <h3>Recent logins</h3>
            <ul className="small mono">{s.acceptedLogins.slice(0, 10).map((l, i) => <li key={i}>{l.user} from {l.ip} ({l.method}) ×{l.count}</li>)}</ul>
          </div>
          <div className="card">
            <h3>Listening</h3>
            <ul className="small mono">{s.listening.slice(0, 15).map((l, i) => <li key={i}>{l.proto} {l.local} {l.process}</li>)}</ul>
          </div>
          {s.files && (
            <div className="card">
              <h3>Watched files ({s.files.length})</h3>
              <ul className="small mono">
                {s.files.map((f) => {
                  const b = snap?.baseline?.files?.find((x) => x.path === f.path);
                  const changed = !b || b.hash !== f.hash || b.mode !== f.mode || b.owner !== f.owner;
                  return <li key={f.path} className={changed ? 'error' : undefined}>{f.path} {f.mode} {f.owner}{changed && (b ? ' · changed' : ' · new')}</li>;
                })}
              </ul>
            </div>
          )}
        </section>
      )}

      {dep && (
        <section>
          <div className="section-head"><h3>Deployment <span className="mono muted small">{dep.path}</span></h3></div>
          <p className="small mono">running {dep.head?.slice(0, 9) ?? 'unknown'} {dep.dirty.length > 0 && <span className="error">· {dep.dirty.length} changed file(s) on server</span>}</p>
          <ul className="list">
            {commits.map((c) => (
              <li key={c.sha} className="item">
                <span className="mono small">{c.shortSha}</span>
                <div className="grow small">{c.subject} <span className="muted">· {c.author} · {ago(c.date)}</span></div>
                {c.sha === dep.head && <span className="badge">running</span>}
                {c.knownGood && <span className="badge green">known good</span>}
                {c.sha !== dep.head && (
                  <button className={`sm ${c.knownGood ? '' : 'subtle'}`} onClick={() => setAction({ serverId: server.id, kind: 'rollback', params: { path: dep.path, commit: c.sha } })}>Roll back here</button>
                )}
              </li>
            ))}
          </ul>
          {commits.length === 0 && <p className="muted small">Repository not synced yet (or not configured).</p>}
        </section>
      )}

      <section>
        <div className="card">
          <h3>Baseline</h3>
          <p className="small muted">What "normal" looks like: keys, users, ports, logins, cron, config files. Current baseline: {snap?.baseline ? ago(snap.baseline.takenAt) : 'none yet'}. Accept the latest scan only after you have checked every finding.</p>
          <div className="row wrap">
            <input type="password" aria-label="Password" placeholder="Password" value={password} onChange={(e) => setPassword(e.target.value)} />
            <button onClick={acceptBaseline} disabled={!password}>Accept latest scan as baseline</button>
          </div>
          {msg && <p className="small">{msg}</p>}
        </div>
      </section>

      {action && <ActionDialog request={action} onClose={() => setAction(null)} onDone={() => void load()} />}
    </>
  );
}
