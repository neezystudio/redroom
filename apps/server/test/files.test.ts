import { describe, expect, it } from 'vitest';
import { serverSchema } from '../src/config.js';
import { parseProbe, watchList, type Snapshot } from '../src/collectors/probe.js';
import { adoptNewWatches, detectFiles, globToRegExp } from '../src/detectors/files.js';

const server = serverSchema.parse({
  id: 'web-1', name: 'Web 1', connector: { type: 'ssh', host: '203.0.113.5', user: 'redroom', privateKeyPath: '/dev/null' },
});
const watched = watchList(server);

function snap(files: string[] | null, w: string[] | undefined = watched): Snapshot {
  const out = files === null ? '@@REDROOM end\n' : `@@REDROOM files\n${files.join('\n')}\n@@REDROOM end\n`;
  const s = parseProbe(out);
  s.watched = w;
  return s;
}

const BASE = [
  '/etc/passwd|1111111111111111|644|root',
  '/etc/shadow|2222222222222222|640|root',
  '/etc/ssh/sshd_config|3333333333333333|644|root',
  '/etc/pam.d/sshd|4444444444444444|644|root',
  '/etc/sudoers.d/deploy|5555555555555555|440|root',
];
const base = snap(BASE);
const kinds = (s: Snapshot, b: Snapshot | null = base) => detectFiles(s, b).map((f) => `${f.severity}:${f.title}`);

describe('config file integrity', () => {
  it('parses the files section, and old snapshots have none', () => {
    expect(base.files?.[0]).toEqual({ path: '/etc/passwd', hash: '1111111111111111', mode: '644', owner: 'root' });
    expect(parseProbe('@@REDROOM end\n').files).toBeNull();
  });

  it('rejects watch paths with shell syntax', () => {
    const bad = { ...server, connector: server.connector, watchFiles: ['/etc/x; rm -rf /'] };
    expect(() => serverSchema.parse(bad)).toThrow();
    expect(serverSchema.parse({ ...bad, watchFiles: ['/opt/app/.env', '/etc/myapp/*.conf'] }).watchFiles).toHaveLength(2);
  });

  it('globs match one path segment', () => {
    expect(globToRegExp('/etc/sudoers.d/*').test('/etc/sudoers.d/deploy')).toBe(true);
    expect(globToRegExp('/etc/sudoers.d/*').test('/etc/sudoers.d/a/b')).toBe(false);
    expect(globToRegExp('/etc/systemd/system/*.service').test('/etc/systemd/system/x.service')).toBe(true);
    expect(globToRegExp('/etc/x.conf').test('/etc/xyconf')).toBe(false);
  });

  it('unchanged files are quiet', () => {
    expect(detectFiles(snap(BASE), base)).toEqual([]);
  });

  it('flags changed, new and removed files with per-file severity', () => {
    const s = snap([
      '/etc/passwd|1111111111111111|644|root',
      '/etc/shadow|2222222222222222|640|root',
      '/etc/ssh/sshd_config|9999999999999999|644|root',
      '/etc/pam.d/sshd|aaaaaaaaaaaaaaaa|644|root',
      '/etc/sudoers.d/deploy|5555555555555555|440|root',
      '/etc/sudoers.d/zz-backdoor|bbbbbbbbbbbbbbbb|440|root',
    ].filter((l) => !l.startsWith('/etc/passwd')));
    const k = kinds(s);
    expect(k).toContain('high:/etc/ssh/sshd_config changed (content)');
    expect(k).toContain('critical:/etc/pam.d/sshd changed (content)');
    expect(k).toContain('high:New file /etc/sudoers.d/zz-backdoor');
    expect(k).toContain('medium:/etc/passwd was removed');
  });

  it('flags ld.so.preload, world-readable shadow and non-root owners even without a baseline', () => {
    const s = snap(['/etc/ld.so.preload|cccccccccccccccc|644|root', '/etc/shadow|2222222222222222|644|root', '/etc/sudoers|dddddddddddddddd|440|www-data']);
    const k = kinds(s, null);
    expect(k).toContain('critical:/etc/ld.so.preload is in use');
    expect(k).toContain('high:/etc/shadow is readable by every user (mode 644)');
    expect(k).toContain('high:/etc/sudoers is owned by www-data, not root');
    // An empty preload file is harmless; one accepted into the baseline is quiet.
    expect(kinds(snap(['/etc/ld.so.preload|e3b0c44298fc1c14|644|root']), null)).toEqual([]);
    expect(kinds(snap(['/etc/ld.so.preload|cccccccccccccccc|644|root']), snap(['/etc/ld.so.preload|cccccccccccccccc|644|root']))).toEqual([]);
  });

  it('a permission change is reported; an unreadable hash (no root) is not a change', () => {
    const s = snap(BASE.map((l) => l.replace('/etc/sudoers.d/deploy|5555555555555555|440', '/etc/sudoers.d/deploy|5555555555555555|666')
      .replace('2222222222222222', 'unreadable')));
    expect(kinds(s)).toEqual(['high:/etc/sudoers.d/deploy changed (mode 440 → 666)']);
  });

  it('old baselines and newly added watch patterns adopt the current state instead of alerting', () => {
    const current = snap([...BASE, '/opt/app/.env|eeeeeeeeeeeeeeee|600|app'], [...watched, '/opt/app/.env']);
    const old = snap(null, undefined);
    const upgraded = adoptNewWatches(old, current)!;
    expect(upgraded.files).toHaveLength(6);
    expect(detectFiles(current, upgraded)).toEqual([]);

    const narrower = adoptNewWatches(base, current)!;
    expect(narrower.files?.map((f) => f.path)).toContain('/opt/app/.env');
    expect(narrower.watched).toContain('/opt/app/.env');
    expect(detectFiles(current, narrower)).toEqual([]);
    expect(adoptNewWatches(narrower, current)).toBeNull();
    // Without adoption the new pattern's file is not reported as "new" either.
    expect(detectFiles(current, base)).toEqual([]);
  });
});
