import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ATTACKS, SEVERITY_RANK, type Incident, type ServerSummary } from '@redroom/shared';
import { api, ago } from '../api';
import { Severity } from '../components/Severity';
import { Pill } from '../components/Pill';
import { ScanOrb, summarise, type OrbState, type ScanResult } from '../components/ScanOrb';

type IncidentRow = Omit<Incident, 'findings' | 'timeline'>;

export function Dashboard() {
  const [servers, setServers] = useState<ServerSummary[]>([]);
  const [incidents, setIncidents] = useState<IncidentRow[]>([]);
  const [showClosed, setShowClosed] = useState(false);
  const [scanning, setScanning] = useState<string | null>(null);
  const [orb, setOrb] = useState<OrbState>({ phase: 'idle' });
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

  // One scan at a time from this screen; the big circle shows progress and the result.
  const runScans = async (targets: ServerSummary[]) => {
    if (!targets.length || orb.phase === 'running') return;
    const startedAt = Date.now();
    const results: { name: string; r: ScanResult | null; error?: string }[] = [];
    for (const [i, s] of targets.entries()) {
      setScanning(s.id);
      setOrb({ phase: 'running', label: s.name, done: i, total: targets.length, startedAt });
      try {
        results.push({ name: s.name, r: await api.post<ScanResult>(`/api/servers/${s.id}/scan`) });
      } catch (e) {
        results.push({ name: s.name, r: null, error: (e as Error).message });
      }
    }
    setScanning(null);
    setOrb({ phase: 'running', label: targets.length > 1 ? 'all servers' : targets[0]!.name, done: targets.length, total: targets.length, startedAt });
    await load();
    setOrb(summarise(results));
  };
  const scan = (id: string) => runScans(servers.filter((s) => s.id === id));
  const dismissOrb = useCallback(() => setOrb({ phase: 'idle' }), []);
  const lastScan = servers.reduce<string | null>((m, s) => (s.lastScanAt && (!m || s.lastScanAt > m) ? s.lastScanAt : m), null);

  const open = incidents.filter((i) => i.status === 'open' || i.status === 'contained');
  const shown = (showClosed ? incidents : open)
    .slice()
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.updatedAt.localeCompare(a.updatedAt));
  const down = servers.filter((s) => s.status === 'unreachable' || s.status === 'incident').length;
  const critical = open.filter((i) => i.severity === 'critical').length;

  return (
    <>
      {error && <p className="notice error small">{error}</p>}

      <div className="overview-top">
      <ScanOrb state={orb} lastScan={ago(lastScan)} disabled={servers.length === 0} onScanAll={() => void runScans(servers)} onDismiss={dismissOrb} />

      <div className="stats">
        <div className={`stat ${open.length ? 'alert' : ''}`}><b>{open.length}</b><span>open incidents</span></div>
        <div className={`stat ${critical ? 'alert' : ''}`}><b>{critical}</b><span>critical</span></div>
        <div className="stat"><b>{servers.length}</b><span>servers watched</span></div>
        <div className={`stat ${down ? 'alert' : ''}`}><b>{down}</b><span>need attention</span></div>
      </div>
      </div>

      <section>
        <div className="section-head">
          <h2>Incidents</h2>
          <label className="check small"><input type="checkbox" checked={showClosed} onChange={(e) => setShowClosed(e.target.checked)} /> Show closed</label>
        </div>
        {shown.length === 0 && <p className="empty">No {showClosed ? '' : 'open '}incidents. All quiet.</p>}
        <ul className="list">
          {shown.map((i) => (
            <li key={i.id}>
              <Link to={`/incidents/${i.id}`} className={`item sev-${i.severity}`}>
                <Severity value={i.severity} />
                <div className="grow">
                  <span className="title">{i.title}</span>
                  <div className="sub">
                    {i.serverName} · {i.kinds.map((k) => ATTACKS[k]?.title ?? k).join(', ')}
                  </div>
                </div>
                <div className="small muted" style={{ textAlign: 'right' }}>
                  {i.status !== 'open' && <div>{i.status}</div>}
                  {ago(i.updatedAt)}
                </div>
              </Link>
            </li>
          ))}
        </ul>
      </section>

      <section>
        <div className="section-head">
          <h2>Servers</h2>
          <Link to="/setup" className="small muted">Add a server</Link>
        </div>
        {servers.length === 0 && (
          <p className="empty">No servers yet. <Link to="/setup">Add one in Setup</Link>, or in <code>redroom.config.json</code> for bigger setups.</p>
        )}
        <div className="grid">
          {servers.map((s) => (
            <div key={s.id} className={`card server s-${s.status} ${scanning === s.id ? 'is-scanning' : ''}`}>
              <div className="row between">
                <Link to={`/servers/${s.id}`} className="title">{s.name}</Link>
                <Pill status={s.status} isolated={s.isolated} />
              </div>
              <div className="sub">{s.connector.toUpperCase()}{s.tags.length ? ` · ${s.tags.join(', ')}` : ''}</div>
              {s.deployedCommit && (
                <div className="tiny mono muted">
                  running {s.deployedCommit.slice(0, 9)}
                  {s.knownGoodCommit && s.knownGoodCommit !== s.deployedCommit && <> · safe {s.knownGoodCommit.slice(0, 9)}</>}
                </div>
              )}
              <div className="foot">
                <span className="small muted">
                  {s.openIncidents > 0 ? <span className="badge red">{s.openIncidents} open</span> : <>scanned {ago(s.lastScanAt)}</>}
                </span>
                <button className="sm" onClick={() => void scan(s.id)} disabled={orb.phase === 'running'}>
                  {scanning === s.id ? <><span className="spinner" aria-hidden="true" /> Scanning</> : 'Scan now'}
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>
    </>
  );
}
