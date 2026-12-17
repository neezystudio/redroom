import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ATTACKS, type Incident, type ServerSummary } from '@redroom/shared';
import { api, ago } from '../api';
import { Severity } from '../components/Severity';

type IncidentRow = Omit<Incident, 'findings' | 'timeline'>;

export function Dashboard() {
  const [servers, setServers] = useState<ServerSummary[]>([]);
  const [incidents, setIncidents] = useState<IncidentRow[]>([]);
  const [showClosed, setShowClosed] = useState(false);
  const [scanning, setScanning] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [s, i] = await Promise.all([api.get<ServerSummary[]>('/api/servers'), api.get<IncidentRow[]>('/api/incidents')]);
      setServers(s);
      setIncidents(i);
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);

  useEffect(() => {
    void load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, [load]);

  const scan = async (id: string) => {
    setScanning(id);
    try {
      await api.post(`/api/servers/${id}/scan`);
      await load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setScanning(null);
    }
  };

  const open = incidents.filter((i) => i.status === 'open' || i.status === 'contained');
  const shown = showClosed ? incidents : open;

  return (
    <>
      {error && <p className="error">{error}</p>}
      <section>
        <div className="row between">
          <h2>Incidents {open.length > 0 && <span className="badge red">{open.length} open</span>}</h2>
          <label className="small"><input type="checkbox" checked={showClosed} onChange={(e) => setShowClosed(e.target.checked)} /> show closed</label>
        </div>
        {shown.length === 0 && <p className="muted">No {showClosed ? '' : 'open '}incidents. 🎉</p>}
        <ul className="list">
          {shown.map((i) => (
            <li key={i.id}>
              <Link to={`/incidents/${i.id}`} className="item">
                <Severity value={i.severity} />
                <div className="grow">
                  <div className="title">{i.title}</div>
                  <div className="muted small">
                    {i.serverName} · {i.kinds.map((k) => ATTACKS[k]?.title ?? k).join(', ')} · {i.status} · updated {ago(i.updatedAt)}
                  </div>
                </div>
              </Link>
            </li>
          ))}
        </ul>
      </section>

      <section>
        <h2>Servers</h2>
        {servers.length === 0 && <p className="muted">No servers yet. <Link to="/setup">Add one in Setup</Link>, or in <code>redroom.config.json</code> for bigger setups.</p>}
        <div className="grid">
          {servers.map((s) => (
            <div key={s.id} className={`card server ${s.status}`}>
              <div className="row between">
                <Link to={`/servers/${s.id}`} className="title">{s.name}</Link>
                <span className={`status ${s.status}`}>{s.isolated ? 'isolated' : s.status}</span>
              </div>
              <div className="muted small">{s.connector.toUpperCase()} · {s.tags.join(', ') || 'no tags'}</div>
              <div className="small">Scanned {ago(s.lastScanAt)}</div>
              {s.deployedCommit && (
                <div className="small mono">
                  running {s.deployedCommit.slice(0, 9)}
                  {s.knownGoodCommit && s.knownGoodCommit !== s.deployedCommit && <> · safe {s.knownGoodCommit.slice(0, 9)}</>}
                </div>
              )}
              <div className="row">
                {s.openIncidents > 0 && <span className="badge red">{s.openIncidents} incident(s)</span>}
                <button onClick={() => scan(s.id)} disabled={scanning === s.id}>{scanning === s.id ? 'Scanning…' : 'Scan now'}</button>
              </div>
            </div>
          ))}
        </div>
      </section>
    </>
  );
}
