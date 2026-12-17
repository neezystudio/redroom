import { serverSchema, type RepoConfig, type ServerConfig } from './config.js';
import { now, type Db } from './db.js';
import type { Vault } from './vault.js';

/**
 * All watched servers: the ones in redroom.config.json ("code", read-only here) plus the ones added in the app ("ui",
 * stored in SQLite). Code wins: an app server cannot take a code server's id.
 */
export class ServerRegistry {
  private ui: ServerConfig[] = [];

  constructor(
    private readonly db: Db,
    private readonly code: ServerConfig[],
    private readonly repos: RepoConfig[],
    private readonly vault: Vault,
  ) {
    db.sql.exec(`CREATE TABLE IF NOT EXISTS managed_servers (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL)`);
    this.reload();
  }

  private reload(): void {
    const codeIds = new Set(this.code.map((s) => s.id));
    this.ui = [];
    for (const r of this.db.all<{ id: string; data: string }>('SELECT id, data FROM managed_servers ORDER BY created_at')) {
      if (codeIds.has(r.id)) continue; // the config file took this id since; code wins
      const parsed = serverSchema.safeParse(JSON.parse(r.data));
      if (parsed.success) this.ui.push(parsed.data);
      else this.db.audit('redroom', 'managed-server-invalid', { id: r.id, error: parsed.error.message });
    }
  }

  all(): ServerConfig[] {
    return [...this.code, ...this.ui];
  }

  find(id: string): ServerConfig | undefined {
    return this.all().find((s) => s.id === id);
  }

  source(id: string): 'code' | 'ui' | null {
    if (this.code.some((s) => s.id === id)) return 'code';
    return this.ui.some((s) => s.id === id) ? 'ui' : null;
  }

  /** Validates a server definition (shape, repos, credential references) without saving it. */
  validate(input: unknown): ServerConfig {
    const s = serverSchema.parse(input);
    const repoIds = new Set(this.repos.map((r) => r.id));
    for (const d of s.deployments) {
      if (!repoIds.has(d.repo)) throw badRequest(`deployment repo "${d.repo}" is not in redroom.config.json repos`);
    }
    // Servers added in the app may only use vault credentials, not files or profiles on the Redroom host.
    if (s.connector.type === 'ssh' && s.connector.privateKeyPath) throw badRequest('use a stored credential instead of privateKeyPath (key files are for redroom.config.json)');
    if ((s.connector.type === 'ssm' && s.connector.profile) || s.aws?.profile) throw badRequest('use a stored AWS credential instead of a profile (profiles are for redroom.config.json)');
    const refs: [string | undefined, 'ssh' | 'aws'][] = [
      [s.connector.credential, s.connector.type === 'ssh' ? 'ssh' : 'aws'],
      [s.aws?.credential, 'aws'],
    ];
    for (const [ref, want] of refs) {
      if (!ref) continue;
      const c = this.vault.find(ref);
      if (!c) throw badRequest(`credential "${ref}" not found`);
      const ok = want === 'aws' ? c.kind === 'aws-access-key' : c.kind === 'ssh-key' || c.kind === 'ssh-password';
      if (!ok) throw badRequest(`credential "${c.name}" is an ${c.kind}; this needs ${want === 'aws' ? 'an AWS access key' : 'an SSH key or password'}`);
    }
    return s;
  }

  save(input: unknown, actor: string): ServerConfig {
    const s = this.validate(input);
    if (this.source(s.id) === 'code') throw badRequest(`"${s.id}" is defined in redroom.config.json; edit it there`);
    const t = now();
    this.db.run(
      'INSERT INTO managed_servers (id, data, created_at, updated_at, updated_by) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at, updated_by = excluded.updated_by',
      s.id, JSON.stringify(s), t, t, actor,
    );
    this.db.audit(actor, 'server-save', { id: s.id, connector: s.connector.type, provider: s.provider ?? null });
    this.reload();
    return s;
  }

  remove(id: string, actor: string): void {
    if (this.source(id) === 'code') throw badRequest(`"${id}" is defined in redroom.config.json; remove it there`);
    if (this.source(id) !== 'ui') throw badRequest('server not found');
    this.db.run('DELETE FROM managed_servers WHERE id = ?', id);
    this.db.audit(actor, 'server-delete', { id });
    this.reload();
  }

  /** Server ids that use a credential (by name or id). */
  usersOf(name: string, credId: string): string[] {
    return this.all()
      .filter((s) => [s.connector.credential, s.aws?.credential].some((r) => r === name || r === credId))
      .map((s) => s.id);
  }
}

const badRequest = (msg: string) => Object.assign(new Error(msg), { statusCode: 400 });
