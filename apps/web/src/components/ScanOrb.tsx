import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';

export interface ScanResult {
  findings: number;
  incidentId: string | null;
  status: 'ok' | 'warning' | 'incident' | 'unreachable' | 'busy';
  error: string | null;
}

export type OrbState =
  | { phase: 'idle' }
  | { phase: 'running'; label: string; done: number; total: number; startedAt: number }
  | { phase: 'done'; tone: 'clear' | 'warn' | 'alert'; title: string; detail: string; incidentId: string | null };

const R = 92;
const CIRC = 2 * Math.PI * R;

/** The big scan button on the overview: idle, sweeping while a scan runs, then the result. */
export function ScanOrb(props: { state: OrbState; lastScan: string; disabled: boolean; onScanAll: () => void; onDismiss: () => void }) {
  const { state, lastScan, disabled, onScanAll, onDismiss } = props;
  const [now, setNow] = useState(Date.now());

  useEffect(() => {
    if (state.phase !== 'running') return;
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, [state.phase]);

  useEffect(() => {
    if (state.phase !== 'done') return;
    const t = setTimeout(onDismiss, 12000);
    return () => clearTimeout(t);
  }, [state, onDismiss]);

  const running = state.phase === 'running';
  const progress = running ? (state.total ? state.done / state.total : 0) : state.phase === 'done' ? 1 : 0;
  const tone = state.phase === 'done' ? state.tone : running ? 'running' : 'idle';
  const elapsed = running ? Math.floor((now - state.startedAt) / 1000) : 0;

  return (
    <section className="orb-hero" aria-live="polite">
      <button
        className={`orb orb-${tone}`}
        onClick={state.phase === 'done' ? onDismiss : onScanAll}
        disabled={running || (disabled && state.phase === 'idle')}
        aria-label={running ? `Scanning ${state.label}` : 'Scan all servers'}
      >
        <span className="orb-pulse" aria-hidden="true" />
        <span className="orb-pulse orb-pulse-2" aria-hidden="true" />
        <span className="orb-sweep" aria-hidden="true" />
        <svg className="orb-ring" viewBox="0 0 200 200" aria-hidden="true">
          <circle className="orb-track" cx="100" cy="100" r={R} />
          <circle className="orb-progress" cx="100" cy="100" r={R} strokeDasharray={CIRC} strokeDashoffset={CIRC * (1 - progress)} />
        </svg>
        <span className="orb-core">
          {state.phase === 'idle' && (
            <>
              <span className="orb-big">Scan</span>
              <span className="orb-small">all servers</span>
            </>
          )}
          {running && (
            <>
              <span className="orb-big mono">{elapsed}s</span>
              <span className="orb-small">{state.total > 1 ? `${state.done} of ${state.total}` : 'scanning'}</span>
            </>
          )}
          {state.phase === 'done' && (
            <>
              <span className="orb-icon">{state.tone === 'clear' ? '✓' : '!'}</span>
              <span className="orb-small">{state.title}</span>
            </>
          )}
        </span>
      </button>
      <div className="orb-caption">
        {state.phase === 'idle' && <span className="muted small">{disabled ? 'Add a server in Setup to start scanning.' : `Last scan ${lastScan}`}</span>}
        {running && <span className="small">Scanning <b>{state.label}</b>…</span>}
        {state.phase === 'done' && (
          <span className="small">
            {state.detail}
            {state.incidentId && <> · <Link to={`/incidents/${state.incidentId}`}>Open incident</Link></>}
          </span>
        )}
      </div>
    </section>
  );
}

/** Folds scan results into the message the orb shows. */
export function summarise(results: { name: string; r: ScanResult | null; error?: string }[]): Extract<OrbState, { phase: 'done' }> {
  // "busy": a scheduled scan of that server was already running, so nothing was checked by this click.
  const busy = results.filter((x) => x.r?.status === 'busy');
  const checked = results.filter((x) => x.r?.status !== 'busy');
  if (checked.length === 0) {
    return { phase: 'done', tone: 'warn', incidentId: null, title: 'Already scanning', detail: 'A scheduled scan is running now. Results show here in a moment.' };
  }
  results = checked;
  const failed = results.filter((x) => !x.r || x.r.status === 'unreachable');
  const withFindings = results.filter((x) => x.r && x.r.status !== 'unreachable' && x.r.findings > 0);
  const findings = withFindings.reduce((n, x) => n + x.r!.findings, 0);
  const incidentId = results.map((x) => x.r?.incidentId).find(Boolean) ?? null;
  const single = results.length === 1;

  if (failed.length) {
    const f = failed[0]!;
    return {
      phase: 'done', tone: 'alert', incidentId,
      title: single ? 'Unreachable' : `${failed.length} unreachable`,
      detail: single ? `${f.name}: ${f.error ?? f.r?.error ?? 'no answer'}` : `${failed.map((x) => x.name).join(', ')} did not answer${findings ? ` · ${findings} finding(s) elsewhere` : ''}`,
    };
  }
  if (findings) {
    const incident = withFindings.some((x) => x.r!.incidentId || x.r!.status === 'incident');
    return {
      phase: 'done', tone: incident ? 'alert' : 'warn', incidentId,
      title: `${findings} finding${findings === 1 ? '' : 's'}`,
      detail: single ? `${results[0]!.name} needs a look` : `on ${withFindings.map((x) => x.name).join(', ')}`,
    };
  }
  const skipped = busy.length ? ` · ${busy.map((x) => x.name).join(', ')} already scanning` : '';
  return { phase: 'done', tone: 'clear', incidentId: null, title: 'All clear', detail: (single ? `${results[0]!.name}: nothing found` : `${results.length} servers, nothing found`) + skipped };
}
