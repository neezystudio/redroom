import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ATTACKS, type ActionKind, type ActionRun, type Incident, type IncidentStatus } from '@redroom/shared';
import { api, ago } from '../api';
import { Severity } from '../components/Severity';
import { ActionDialog, type ActionRequest } from '../components/ActionDialog';
import type { Meta } from '../App';

interface Suggestion { kind: ActionKind; label: string; params: Record<string, string>; why: string }
interface AnalysisEntry {
  at: string; provider: string; model: string; error: string | null;
  analysis: null | {
    attackKind: string; confidence: number; summary: string; explanation: string; likelyEntryPoint: string;
    indicators: string[]; recommendedActions: { action: string; target: string; why: string }[]; urgency: string; falsePositiveLikelihood: string;
  };
}
interface Detail { incident: Incident; suggestions: Suggestion[]; analyses: AnalysisEntry[]; actions: ActionRun[]; isolated: boolean }

export function IncidentPage({ meta }: { meta: Meta | null }) {
  const { id } = useParams();
  const [d, setD] = useState<Detail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [action, setAction] = useState<ActionRequest | null>(null);
  const [note, setNote] = useState('');
  const [analyzing, setAnalyzing] = useState(false);

  const load = useCallback(async () => {
    try {
      setD(await api.get<Detail>(`/api/incidents/${id}`));
    } catch (e) {
      setError((e as Error).message);
    }
  }, [id]);

  useEffect(() => {
    void load();
    const t = setInterval(load, 20000);
    return () => clearInterval(t);
  }, [load]);

  if (error) return <p className="error">{error}</p>;
  if (!d) return <p className="muted">Loading…</p>;
  const inc = d.incident;

  const setStatus = async (status: IncidentStatus) => {
    await api.post(`/api/incidents/${inc.id}/status`, { status });
    await load();
  };
  const addNote = async () => {
    if (!note.trim()) return;
    await api.post(`/api/incidents/${inc.id}/notes`, { text: note });
    setNote('');
    await load();
  };
  const analyze = async () => {
    setAnalyzing(true);
    try {
      await api.post(`/api/incidents/${inc.id}/analyze`);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setAnalyzing(false);
      await load();
    }
  };
  const latest = d.analyses[0];

  return (
    <>
      <Link to="/" className="back">← Overview</Link>
      <div className="page-head">
        <div className="grow">
          <h2><Severity value={inc.severity} /> {inc.title}</h2>
          <p className="meta muted small">
            <Link to={`/servers/${inc.serverId}`}>{inc.serverName}</Link> · opened {ago(inc.openedAt)} {d.isolated && <span className="badge red">isolated</span>}
          </p>
        </div>
        <select aria-label="Incident status" value={inc.status} onChange={(e) => setStatus(e.target.value as IncidentStatus)}>
          <option value="open">Open</option>
          <option value="contained">Contained</option>
          <option value="resolved">Resolved</option>
          <option value="false-positive">False positive</option>
        </select>
      </div>

      <section>
        <div className="section-head"><h3>What kind of attack</h3></div>
        <div className="kinds">
          {inc.kinds.map((k) => (
            <div key={k} className="card kind">
              <div className="row between"><b>{ATTACKS[k]?.title ?? k}</b>{ATTACKS[k]?.mitre && <span className="badge mono">{ATTACKS[k].mitre}</span>}</div>
              <p className="small muted">{ATTACKS[k]?.explain}</p>
            </div>
          ))}
        </div>
      </section>

      <section>
        <div className="section-head">
          <h3>AI analyst</h3>
          {meta?.ai ? (
            <button className="sm" onClick={analyze} disabled={analyzing}>{analyzing ? 'Analysing…' : latest ? 'Re-analyse' : 'Analyse'}</button>
          ) : (
            <span className="muted small">Off · set <code>AI_PROVIDER</code> in .env</span>
          )}
        </div>
        {latest?.error && <p className="error small">{latest.error}</p>}
        {latest?.analysis && (
          <div className="card">
            <p><b>{latest.analysis.attackKind}</b> · confidence {Math.round(latest.analysis.confidence * 100)}% · urgency <b>{latest.analysis.urgency}</b> · false-positive likelihood {latest.analysis.falsePositiveLikelihood}</p>
            <p>{latest.analysis.summary}</p>
            <details><summary>Reasoning</summary><p className="small">{latest.analysis.explanation}</p><p className="small">Likely entry point: {latest.analysis.likelyEntryPoint}</p></details>
            {latest.analysis.indicators.length > 0 && <p className="small mono">IOCs: {latest.analysis.indicators.join(' · ')}</p>}
            {latest.analysis.recommendedActions.length > 0 && (
              <ol className="small">{latest.analysis.recommendedActions.map((a, i) => <li key={i}><b>{a.action}</b> {a.target && <span className="mono">{a.target}</span>}: {a.why}</li>)}</ol>
            )}
            <p className="muted small">{latest.provider} / {latest.model} · {ago(latest.at)} · suggestions only: every action below still needs your approval.</p>
          </div>
        )}
      </section>

      <section>
        <div className="section-head"><h3>Respond</h3></div>
        {d.suggestions.length === 0 && <p className="empty small">No automatic suggestions. Check the findings below.</p>}
        <div className="actions">
          {d.suggestions.map((s, i) => (
            <button key={i} className={s.kind === 'isolate' || s.kind === 'rollback' ? 'danger' : ''} title={s.why}
              onClick={() => setAction({ serverId: inc.serverId, kind: s.kind, params: s.params, incidentId: inc.id })}>
              {s.label}
            </button>
          ))}
        </div>
      </section>

      <section>
        <div className="section-head"><h3>Findings</h3><span className="muted small">{inc.findings.length}</span></div>
        <ul className="list">
          {inc.findings.map((f) => (
            <li key={f.id} className="item column">
              <div className="row"><Severity value={f.severity} /><span className="title grow">{f.title}</span><span className="muted small">{ago(f.lastSeenAt)}</span></div>
              {f.detail && <pre className="detail">{f.detail}</pre>}
            </li>
          ))}
        </ul>
      </section>

      {d.actions.length > 0 && (
        <section>
          <div className="section-head"><h3>Actions taken</h3></div>
          <ul className="list">
            {d.actions.map((a) => (
              <li key={a.id} className="item column">
                <div className="row"><span className="title grow">{a.kind}</span><span className={`small ${a.status === 'succeeded' ? 'ok' : a.status === 'failed' ? 'error' : 'muted'}`}>{a.status}</span><span className="muted small">{a.actor} · {ago(a.startedAt)}</span></div>
                <details><summary className="small">output</summary><pre className="output">{a.output}</pre></details>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section>
        <div className="section-head"><h3>Timeline</h3></div>
        <ul className="timeline card">
          {inc.timeline.map((t, i) => (
            <li key={i}>
              <time dateTime={t.at} title={new Date(t.at).toLocaleString()}>{clock(t.at)}</time>
              <span className={`tl ${t.type}`}>{t.type}</span>
              <span>{t.text} {t.actor && <span className="muted small">· {t.actor}</span>}</span>
            </li>
          ))}
        </ul>
        <div className="row">
          <input className="grow" aria-label="Note" placeholder="Add a note (what you checked, who you called…)" value={note} onChange={(e) => setNote(e.target.value)} />
          <button onClick={addNote} disabled={!note.trim()}>Add note</button>
        </div>
      </section>

      {action && <ActionDialog request={action} onClose={() => setAction(null)} onDone={() => void load()} />}
    </>
  );
}

/** Time of day for today, short date otherwise. */
function clock(iso: string): string {
  const d = new Date(iso);
  const sameDay = d.toDateString() === new Date().toDateString();
  return sameDay ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : d.toLocaleDateString([], { day: 'numeric', month: 'short' });
}
