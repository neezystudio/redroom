import type { Severity } from '@redroom/shared';
import { MAX_WATCHED_FILES, type Snapshot } from '../collectors/probe.js';
import type { Detected } from './index.js';

type WatchedFile = NonNullable<Snapshot['files']>[number];

interface FileClass {
  /** Severity when the file changes, appears or disappears. */
  severity: Severity;
  why: string;
}

/** Most specific first. */
const CLASSES: [RegExp, FileClass][] = [
  [/^\/etc\/ld\.so\.preload$/, { severity: 'critical', why: 'Libraries listed here load into every program: a classic userland rootkit (T1574.006).' }],
  [/^\/etc\/pam\.d\/|^\/etc\/security\/access\.conf$/, { severity: 'critical', why: 'PAM decides who can log in. A changed PAM file can accept any password or log passwords (T1556.003).' }],
  [/^\/etc\/sudoers(\.d\/|$)/, { severity: 'high', why: 'Sudo rules decide who becomes root.' }],
  [/^\/etc\/ssh\/sshd_config/, { severity: 'high', why: 'SSH server settings: root login, password login, AuthorizedKeysCommand, extra key files.' }],
  [/^\/etc\/passwd$/, { severity: 'high', why: 'User accounts, uids and login shells.' }],
  [/^\/etc\/rc\.local$|^\/etc\/systemd\/system\//, { severity: 'high', why: 'Runs at boot or as a service: a common way to come back after a reboot (T1543.002).' }],
  [/^\/etc\/(profile|bash\.bashrc|bashrc|environment)|^\/root\/\./, { severity: 'high', why: 'Runs on every login shell: used to hide persistence or capture credentials (T1546.004).' }],
  [/^\/etc\/(shadow|gshadow|group)$/, { severity: 'medium', why: 'Passwords and groups. Changes on password changes and new users; check it was planned.' }],
  [/^\/etc\/(nginx|apache2|httpd)\//, { severity: 'medium', why: 'Web server config: a new location, proxy or script handler can expose a backdoor.' }],
  [/^\/etc\/hosts$/, { severity: 'medium', why: 'Can redirect update servers, package mirrors or APIs to an attacker.' }],
];

export function classify(path: string): FileClass {
  return CLASSES.find(([re]) => re.test(path))?.[1] ?? { severity: 'medium', why: 'Watched file (watchFiles in the server config).' };
}

/** `*` matches within one path segment, like the shell. */
export function globToRegExp(glob: string): RegExp {
  return new RegExp(`^${glob.split('*').map((p) => p.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*')}$`);
}

const coveredBy = (patterns: string[]) => {
  const res = patterns.map(globToRegExp);
  return (path: string) => res.some((r) => r.test(path));
};

/**
 * Baselines taken before file watching (no `files`), or with fewer watch patterns than now, would make every
 * file look new. Take the current state for those patterns as normal instead, like the first scan does.
 * Returns the updated baseline, or null when nothing changed.
 */
export function adoptNewWatches(baseline: Snapshot, snapshot: Snapshot): Snapshot | null {
  if (!snapshot.files || !snapshot.watched) return null;
  if (!baseline.files) return { ...baseline, files: snapshot.files, watched: snapshot.watched };
  const old = new Set(baseline.watched ?? []);
  const added = snapshot.watched.filter((p) => !old.has(p));
  if (added.length === 0) return null;
  const known = coveredBy(baseline.watched ?? []);
  const isAdded = coveredBy(added);
  const have = new Set(baseline.files.map((f) => f.path));
  const adopt = snapshot.files.filter((f) => isAdded(f.path) && !known(f.path) && !have.has(f.path));
  return { ...baseline, files: [...baseline.files, ...adopt], watched: [...new Set([...(baseline.watched ?? []), ...added])] };
}

const describe = (f: WatchedFile) => `mode ${f.mode || '?'}, owner ${f.owner || '?'}, sha256 ${f.hash}…`;

export function detectFiles(s: Snapshot, b: Snapshot | null): Detected[] {
  const out: Detected[] = [];
  const files = s.files ?? [];

  // Baseline-free: these are wrong on any server.
  for (const f of files) {
    if (f.path === '/etc/ld.so.preload' && f.hash !== 'unreadable' && !b?.files?.some((x) => x.path === f.path && x.hash === f.hash)) {
      // An empty preload file has this hash prefix (sha256 of "").
      if (f.hash === 'e3b0c44298fc1c14') continue;
      out.push({
        kind: 'config-tampering', severity: 'critical', title: '/etc/ld.so.preload is in use',
        detail: `${classify(f.path).why} It is almost never used on a normal server. ${describe(f)}`,
        evidence: { file: f.path, change: 'present', hash: f.hash }, fingerprint: `config:preload:${f.hash}`,
      });
    }
    if (/^\/etc\/(shadow|gshadow)$/.test(f.path) && /^[0-7]*[1-7]$/.test(f.mode)) {
      out.push({
        kind: 'config-tampering', severity: 'high', title: `${f.path} is readable by every user (mode ${f.mode})`,
        detail: 'Password hashes can be copied and cracked offline. Expected mode is 640 or 600 (000 on RHEL).',
        evidence: { file: f.path, change: 'permissions', mode: f.mode }, fingerprint: `config:world-readable:${f.path}`,
      });
    }
    if (/^\/etc\/(sudoers|passwd|shadow|ssh\/sshd_config|pam\.d\/)/.test(f.path) && f.owner !== '' && f.owner !== 'root') {
      out.push({
        kind: 'config-tampering', severity: 'high', title: `${f.path} is owned by ${f.owner}, not root`,
        detail: `${f.owner} can rewrite it and become root.`,
        evidence: { file: f.path, change: 'owner', owner: f.owner }, fingerprint: `config:owner:${f.path}:${f.owner}`,
      });
    }
  }

  if (!b?.files || !s.files) return out;
  const before = new Map(b.files.map((f) => [f.path, f]));
  const now = new Map(files.map((f) => [f.path, f]));
  // A path watched now but not when the baseline was taken is not "new"; adoptNewWatches handles it.
  const wasWatched = coveredBy(b.watched ?? s.watched ?? []);

  for (const f of files) {
    if (f.path === '/etc/ld.so.preload') continue; // handled above
    const old = before.get(f.path);
    const cls = classify(f.path);
    if (!old) {
      if (!wasWatched(f.path)) continue;
      out.push({
        kind: 'config-tampering', severity: cls.severity, title: `New file ${f.path}`,
        detail: `${cls.why} Not in the baseline. ${describe(f)}`,
        evidence: { file: f.path, change: 'added', hash: f.hash }, fingerprint: `config:${f.path}:added:${f.hash}`,
      });
      continue;
    }
    const contentChanged = old.hash !== f.hash && old.hash !== 'unreadable' && f.hash !== 'unreadable';
    const metaChanged = (old.mode !== f.mode && old.mode !== '' && f.mode !== '') || (old.owner !== f.owner && old.owner !== '' && f.owner !== '');
    if (!contentChanged && !metaChanged) continue;
    const what = [contentChanged && 'content', old.mode !== f.mode && `mode ${old.mode} → ${f.mode}`, old.owner !== f.owner && `owner ${old.owner} → ${f.owner}`]
      .filter(Boolean).join(', ');
    out.push({
      kind: 'config-tampering', severity: cls.severity, title: `${f.path} changed (${what})`,
      detail: `${cls.why} Changed since the baseline. If this was planned, accept a new baseline.`,
      evidence: { file: f.path, change: contentChanged ? 'modified' : 'permissions', hash: f.hash, before: old.hash },
      fingerprint: `config:${f.path}:${f.hash}:${f.mode}:${f.owner}`,
    });
  }
  // At the cap the list was cut short: a missing file may just be past the end.
  if (files.length >= MAX_WATCHED_FILES) return out;
  for (const old of b.files) {
    if (now.has(old.path) || old.path === '/etc/ld.so.preload') continue;
    const cls = classify(old.path);
    out.push({
      kind: 'config-tampering', severity: cls.severity === 'critical' ? 'high' : 'medium', title: `${old.path} was removed`,
      detail: `${cls.why} It was in the baseline.`, evidence: { file: old.path, change: 'removed', before: old.hash },
      fingerprint: `config:${old.path}:removed`,
    });
  }
  return out;
}
