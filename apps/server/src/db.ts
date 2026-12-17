import type { DatabaseSync as DatabaseSyncT } from 'node:sqlite';
// Loaded at runtime: Vite (vitest) does not know node:sqlite as a builtin and breaks a static import.
const { DatabaseSync } = process.getBuiltinModule('node:sqlite') as typeof import('node:sqlite');
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';

export type Row = Record<string, unknown>;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS snapshots (
  id TEXT PRIMARY KEY, server_id TEXT NOT NULL, taken_at TEXT NOT NULL, ok INTEGER NOT NULL, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS snapshots_server ON snapshots(server_id, taken_at);

CREATE TABLE IF NOT EXISTS baselines (
  server_id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY, server_id TEXT NOT NULL, status TEXT NOT NULL, severity TEXT NOT NULL,
  kinds TEXT NOT NULL, title TEXT NOT NULL, opened_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS incidents_server ON incidents(server_id, status);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY, server_id TEXT NOT NULL, incident_id TEXT, kind TEXT NOT NULL, severity TEXT NOT NULL,
  title TEXT NOT NULL, detail TEXT NOT NULL, evidence TEXT NOT NULL, fingerprint TEXT NOT NULL,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS findings_fp ON findings(server_id, fingerprint);

CREATE TABLE IF NOT EXISTS timeline (
  id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, at TEXT NOT NULL, type TEXT NOT NULL, text TEXT NOT NULL, actor TEXT
);

CREATE TABLE IF NOT EXISTS server_state (
  server_id TEXT PRIMARY KEY, last_scan_at TEXT, status TEXT NOT NULL DEFAULT 'unknown', error TEXT,
  deployed TEXT NOT NULL DEFAULT '{}', isolation TEXT
);

CREATE TABLE IF NOT EXISTS known_good (
  server_id TEXT NOT NULL, deploy_path TEXT NOT NULL, commit_sha TEXT NOT NULL, marked_at TEXT NOT NULL, source TEXT NOT NULL,
  PRIMARY KEY (server_id, deploy_path, commit_sha)
);

CREATE TABLE IF NOT EXISTS action_runs (
  id TEXT PRIMARY KEY, incident_id TEXT, server_id TEXT NOT NULL, kind TEXT NOT NULL, params TEXT NOT NULL,
  status TEXT NOT NULL, output TEXT NOT NULL, actor TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
  endpoint TEXT PRIMARY KEY, data TEXT NOT NULL, created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_analyses (
  id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, at TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL,
  data TEXT, error TEXT
);
CREATE INDEX IF NOT EXISTS ai_incident ON ai_analyses(incident_id, at);

CREATE TABLE IF NOT EXISTS kv (
  key TEXT PRIMARY KEY, value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
  id TEXT PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL
);
`;

export class Db {
  readonly sql: DatabaseSyncT;

  constructor(dataDir: string, file = 'redroom.sqlite') {
    this.sql = new DatabaseSync(file === ':memory:' ? ':memory:' : join(dataDir, file));
    this.sql.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
    this.sql.exec(SCHEMA);
  }

  all<T = Row>(query: string, ...params: SqlValue[]): T[] {
    return this.sql.prepare(query).all(...params) as T[];
  }

  get<T = Row>(query: string, ...params: SqlValue[]): T | undefined {
    return this.sql.prepare(query).get(...params) as T | undefined;
  }

  run(query: string, ...params: SqlValue[]): void {
    this.sql.prepare(query).run(...params);
  }

  tx<T>(fn: () => T): T {
    this.sql.exec('BEGIN');
    try {
      const out = fn();
      this.sql.exec('COMMIT');
      return out;
    } catch (e) {
      this.sql.exec('ROLLBACK');
      throw e;
    }
  }

  kvGet(key: string): string | null {
    return this.get<{ value: string }>('SELECT value FROM kv WHERE key = ?', key)?.value ?? null;
  }

  kvSet(key: string, value: string): void {
    this.run('INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', key, value);
  }

  audit(actor: string, event: string, detail: unknown): void {
    this.run('INSERT INTO audit (id, at, actor, event, detail) VALUES (?, ?, ?, ?, ?)', randomUUID(), now(), actor, event, JSON.stringify(detail));
  }
}

export type SqlValue = string | number | null | bigint | Uint8Array;

export const now = (): string => new Date().toISOString();
export const id = (): string => randomUUID();
