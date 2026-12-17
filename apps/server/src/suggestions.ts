import { ATTACKS, type ActionKind, type Incident } from '@redroom/shared';

export interface Suggestion {
  kind: ActionKind;
  label: string;
  params: Record<string, string>;
  why: string;
}

/** Turns an incident's findings into ready-to-plan actions (the human still reviews and approves each one). */
export function suggest(incident: Incident, knownGood: Record<string, string[]>, deployed: Record<string, string | null>, isolated: boolean): Suggestion[] {
  const out: Suggestion[] = [];
  const add = (s: Suggestion) => {
    const key = `${s.kind}:${JSON.stringify(s.params)}`;
    if (!out.some((o) => `${o.kind}:${JSON.stringify(o.params)}` === key)) out.push(s);
  };
  const kinds = new Set<ActionKind>(incident.findings.flatMap((f) => ATTACKS[f.kind].suggested));

  if (kinds.has('snapshot')) add({ kind: 'snapshot', label: 'Preserve evidence', params: {}, why: 'Do this first: cleanup destroys traces.' });

  for (const f of incident.findings) {
    const e = f.evidence;
    const str = (k: string) => (e[k] === undefined || e[k] === null ? undefined : String(e[k]));
    if ((f.kind === 'brute-force' || f.kind === 'suspicious-login' || f.kind === 'c2-traffic') && str('ip')) {
      add({ kind: 'block-ip', label: `Block ${str('ip')}`, params: { ip: str('ip')! }, why: f.title });
    }
    if ((f.kind === 'cryptominer' || f.kind === 'reverse-shell') && str('pid')) {
      add({ kind: 'kill-process', label: `Kill pid ${str('pid')}`, params: { pid: str('pid')!, expect: (str('args') ?? '').slice(0, 60) }, why: f.title });
    }
    if (f.kind === 'unauthorized-key' && str('user') && str('fingerprint')) {
      add({ kind: 'remove-ssh-key', label: `Remove key from ${str('user')}`, params: { user: str('user')!, fingerprint: str('fingerprint')! }, why: f.title });
    }
    if (f.kind === 'persistence' && str('source') && str('line')) {
      add({ kind: 'remove-cron', label: `Remove cron entry (${str('source')})`, params: { source: str('source')!, line: str('line')! }, why: f.title });
    }
    if (f.kind === 'web-shell' && str('file')) {
      add({ kind: 'quarantine-file', label: `Quarantine ${str('file')}`, params: { file: str('file')! }, why: f.title });
    }
    // Only the preload file is safe to move away; moving sshd_config or PAM files would lock everyone out.
    if (f.kind === 'config-tampering' && str('file') === '/etc/ld.so.preload') {
      add({ kind: 'quarantine-file', label: 'Quarantine /etc/ld.so.preload', params: { file: '/etc/ld.so.preload' }, why: f.title });
    }
    if ((f.kind === 'code-tampering' || f.kind === 'web-shell') && str('path')) {
      const path = str('path')!;
      const target = (knownGood[path] ?? []).find((c) => c !== deployed[path]) ?? (knownGood[path] ?? [])[0];
      if (target) add({ kind: 'rollback', label: `Roll back ${path} to ${target.slice(0, 9)}`, params: { path, commit: target }, why: 'Last commit seen running with a clean scan.' });
    }
  }
  // Web shells found by upload scan carry no deploy path: offer rollback of every deployment with a known-good commit.
  if (incident.findings.some((f) => f.kind === 'web-shell' || f.kind === 'code-tampering')) {
    for (const [path, commits] of Object.entries(knownGood)) {
      const target = commits.find((c) => c !== deployed[path]) ?? commits[0];
      if (target) add({ kind: 'rollback', label: `Roll back ${path} to ${target.slice(0, 9)}`, params: { path, commit: target }, why: 'Last commit seen running with a clean scan.' });
    }
  }
  if (!isolated && kinds.has('isolate')) add({ kind: 'isolate', label: 'Isolate the server', params: {}, why: 'Cut the attacker off while you clean up.' });
  if (isolated) add({ kind: 'release-isolation', label: 'Release isolation', params: {}, why: 'After cleanup and credential rotation.' });
  return out;
}
