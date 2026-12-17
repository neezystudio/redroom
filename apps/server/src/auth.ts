import { createHash, randomBytes, scrypt as scryptCb, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { now, type Db } from './db.js';

const scrypt = promisify(scryptCb) as (pw: string, salt: Buffer, len: number, opts: { N: number; r: number; p: number; maxmem: number }) => Promise<Buffer>;

const N = 2 ** 15, R = 8, P = 1, LEN = 64;

/** Format: scrypt$N$r$p$saltB64$hashB64 */
export async function hashPassword(password: string): Promise<string> {
  if (password.length < 12) throw new Error('use a passphrase of at least 12 characters');
  const salt = randomBytes(16);
  const hash = await scrypt(password, salt, LEN, { N, r: R, p: P, maxmem: 128 * N * R * 2 });
  return `scrypt$${N}$${R}$${P}$${salt.toString('base64')}$${hash.toString('base64')}`;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const [, n, r, p, saltB64, hashB64] = parts as [string, string, string, string, string, string];
  const expected = Buffer.from(hashB64, 'base64');
  const got = await scrypt(password, Buffer.from(saltB64, 'base64'), expected.length, { N: Number(n), r: Number(r), p: Number(p), maxmem: 128 * Number(n) * Number(r) * 2 });
  return got.length === expected.length && timingSafeEqual(got, expected);
}

const sha = (s: string) => createHash('sha256').update(s).digest('hex');
const SESSION_HOURS = 12;

export class Sessions {
  constructor(private readonly db: Db) {}

  create(username: string): string {
    const token = randomBytes(32).toString('base64url');
    const exp = new Date(Date.now() + SESSION_HOURS * 3600 * 1000).toISOString();
    this.db.run('INSERT INTO sessions (token_hash, username, created_at, expires_at) VALUES (?, ?, ?, ?)', sha(token), username, now(), exp);
    this.db.run('DELETE FROM sessions WHERE expires_at < ?', now());
    return token;
  }

  user(token: string | undefined): string | null {
    if (!token) return null;
    const r = this.db.get<{ username: string; expires_at: string }>('SELECT username, expires_at FROM sessions WHERE token_hash = ?', sha(token));
    if (!r || r.expires_at < now()) return null;
    return r.username;
  }

  /** Logs out every other session (after a security change). */
  destroyOthers(token: string | undefined): void {
    this.db.run('DELETE FROM sessions WHERE token_hash != ?', token ? sha(token) : '');
  }

  destroy(token: string | undefined): void {
    if (token) this.db.run('DELETE FROM sessions WHERE token_hash = ?', sha(token));
  }
}

/** Simple fixed-window limiter for login and step-up attempts. */
export class Limiter {
  private hits = new Map<string, { n: number; until: number }>();
  constructor(private readonly max: number, private readonly windowMs: number) {}

  allow(key: string): boolean {
    const t = Date.now();
    const h = this.hits.get(key);
    if (!h || h.until < t) {
      this.hits.set(key, { n: 1, until: t + this.windowMs });
      return true;
    }
    h.n += 1;
    return h.n <= this.max;
  }
}
