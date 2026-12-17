import { execFile } from 'node:child_process';
import { existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { promisify } from 'node:util';
import type { RepoCommit } from '@redroom/shared';
import type { RepoConfig } from './config.js';

const run = promisify(execFile);

/**
 * Read-only mirrors of the backend repositories. Redroom fetches; it never pushes.
 * Used to tell whether the commit running on a server is one the repo knows, to list rollback targets,
 * and to show what changed between the running commit and a safe one.
 */
export class Repos {
  ids(): string[] {
    return this.repos.map((r) => r.id);
  }

  constructor(private readonly dir: string, private readonly repos: RepoConfig[]) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }

  private cfg(id: string): RepoConfig {
    const r = this.repos.find((x) => x.id === id);
    if (!r) throw new Error(`unknown repo ${id}`);
    return r;
  }

  private path(id: string): string {
    return join(this.dir, `${id}.git`);
  }

  private async git(id: string, args: string[], cwd?: string): Promise<string> {
    const r = this.cfg(id);
    const env = { ...process.env, GIT_TERMINAL_PROMPT: '0' } as NodeJS.ProcessEnv;
    if (r.sshKeyPath) env.GIT_SSH_COMMAND = `ssh -i ${JSON.stringify(r.sshKeyPath)} -o IdentitiesOnly=yes -o BatchMode=yes`;
    const { stdout } = await run('git', args, { cwd: cwd ?? this.path(id), env, maxBuffer: 32 * 1024 * 1024, timeout: 180000 });
    return stdout;
  }

  async sync(id: string): Promise<void> {
    const r = this.cfg(id);
    if (!existsSync(this.path(id))) {
      await this.git(id, ['clone', '--bare', '--filter=blob:none', r.url, this.path(id)], this.dir);
    }
    await this.git(id, ['fetch', '--prune', '--tags', 'origin', '+refs/heads/*:refs/heads/*']);
  }

  async syncAll(): Promise<Record<string, string | null>> {
    const out: Record<string, string | null> = {};
    for (const r of this.repos) {
      try {
        await this.sync(r.id);
        out[r.id] = null;
      } catch (e) {
        out[r.id] = (e as Error).message.slice(0, 300);
      }
    }
    return out;
  }

  /** true / false, or null when the repo is not available. */
  async containsCommit(id: string, sha: string, branch: string): Promise<boolean | null> {
    if (!/^[0-9a-f]{7,40}$/.test(sha) || !existsSync(this.path(id))) return null;
    try {
      await this.git(id, ['merge-base', '--is-ancestor', sha, `refs/heads/${branch}`]);
      return true;
    } catch (e) {
      const code = (e as { code?: number }).code;
      // 1 = not an ancestor; 128 = unknown object. Both mean "not in this branch".
      if (code === 1 || code === 128) return false;
      return null;
    }
  }

  async commits(id: string, branch: string, limit = 50, knownGood: Set<string> = new Set()): Promise<RepoCommit[]> {
    if (!existsSync(this.path(id))) return [];
    const sep = '\x1f';
    const outp = await this.git(id, ['log', `refs/heads/${branch}`, `-n${limit}`, `--format=%H${sep}%s${sep}%an${sep}%aI`]);
    return outp
      .split('\n')
      .filter(Boolean)
      .map((l) => {
        const [sha = '', subject = '', author = '', date = ''] = l.split(sep);
        return { sha, shortSha: sha.slice(0, 9), subject, author, date, knownGood: knownGood.has(sha) };
      });
  }

  async diffStat(id: string, from: string, to: string): Promise<string> {
    if (!/^[0-9a-f]{7,40}$/.test(from) || !/^[0-9a-f]{7,40}$/.test(to)) throw new Error('bad sha');
    return this.git(id, ['diff', '--stat', from, to]);
  }
}
