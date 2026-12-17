import { useEffect, useState, type FormEvent } from 'react';
import type { ActionKind, ActionPlan, ActionRun } from '@redroom/shared';
import { api } from '../api';

export interface ActionRequest {
  serverId: string;
  kind: ActionKind;
  params: Record<string, string>;
  incidentId?: string | null;
}

/** Shows the server-side plan, then runs it only after the admin re-enters their password. */
export function ActionDialog({ request, onClose, onDone }: { request: ActionRequest; onClose: () => void; onDone: (run: ActionRun) => void }) {
  const [plan, setPlan] = useState<ActionPlan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [run, setRun] = useState<ActionRun | null>(null);

  useEffect(() => {
    api.post<ActionPlan>('/api/actions/plan', request).then(setPlan).catch((e) => setError((e as Error).message));
  }, [request]);

  const execute = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<ActionRun>('/api/actions/execute', { ...request, password });
      setRun(r);
      onDone(r);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
      setPassword('');
    }
  };

  return (
    <div className="overlay" role="dialog" aria-modal="true">
      <div className="card dialog">
        <div className="row between">
          <h3>{plan?.title ?? request.kind}</h3>
          <button className="link" onClick={onClose}>Close</button>
        </div>
        {!plan && !error && <p className="muted">Planning…</p>}
        {plan && !run && (
          <form onSubmit={execute}>
            <p className="small">
              Risk: <b className={`risk ${plan.risk}`}>{plan.risk}</b> · {plan.reversible ? 'reversible' : 'not reversible'}
            </p>
            <ol className="steps">{plan.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
            {plan.warnings.length > 0 && <ul className="warn">{plan.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>}
            <label>
              Confirm with your password
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
            </label>
            <button className={plan.risk === 'high' ? 'danger' : 'primary'} disabled={busy || !password}>{busy ? 'Running…' : 'Run it'}</button>
          </form>
        )}
        {run && (
          <>
            <p className={run.status === 'succeeded' ? 'ok' : 'error'}>{run.status === 'succeeded' ? 'Done.' : 'Failed.'}</p>
            <pre className="output">{run.output}</pre>
          </>
        )}
        {error && <p className="error">{error}</p>}
      </div>
    </div>
  );
}
