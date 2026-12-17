import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';
import ssh2 from 'ssh2';
const sshUtils = ssh2.utils;
import type { CredentialKind, CredentialSummary } from '@redroom/shared';
import { id as newId, now, type Db } from './db.js';

/**
 * Encrypted store for server credentials added in the app (SSH keys, SSH passwords, AWS IAM keys).
 * AES-256-GCM with a key from REDROOM_SECRET_KEY, or data/vault.key (created 0600) if that is not set.
 * Secret values are decrypted only when a connector needs them and are never sent to the browser.
 */

const sshKey = z.object({ privateKey: z.string().min(1).max(20000), passphrase: z.string().max(1000).optional() });
const sshPassword = z.object({ password: z.string().min(1).max(1000) });
const awsKey = z.object({
  accessKeyId: z.string().regex(/^[A-Z0-9]{16,128}$/, 'access key id looks wrong'),
  secretAccessKey: z.string().min(16).max(256),
  roleArn: z.string().regex(/^arn:aws[a-z-]*:iam::\d{12}:role\/[\w+=,.@/-]+$/, 'role ARN looks wrong').optional(),
  externalId: z.string().max(1224).optional(),
});

const VALIDATORS = { 'ssh-key': sshKey, 'ssh-password': sshPassword, 'aws-access-key': awsKey } satisfies Record<CredentialKind, z.ZodType>;

export type SshKeySecret = z.infer<typeof sshKey>;
export type SshPasswordSecret = z.infer<typeof sshPassword>;
export type AwsKeySecret = z.infer<typeof awsKey>;
export type Secret =
  | { kind: 'ssh-key'; data: SshKeySecret }
  | { kind: 'ssh-password'; data: SshPasswordSecret }
  | { kind: 'aws-access-key'; data: AwsKeySecret };

interface Row { id: string; name: string; kind: string; detail: string; public_key: string | null; data: string; created_at: string }

export const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/;

export class Vault {
  private readonly key: Buffer;

  constructor(private readonly db: Db, dataDir: string, envKey = process.env.REDROOM_SECRET_KEY) {
    db.sql.exec(`CREATE TABLE IF NOT EXISTS credentials (
      id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, detail TEXT NOT NULL, public_key TEXT,
      data TEXT NOT NULL, created_at TEXT NOT NULL, created_by TEXT NOT NULL)`);
    this.key = loadKey(dataDir, envKey);
  }

  /** Validates, encrypts and stores a credential. Returns the public summary. */
  create(name: string, kind: CredentialKind, raw: Record<string, string>, actor: string): CredentialSummary {
    if (!NAME_RE.test(name)) throw badRequest('name: letters, digits, space, dot, dash or underscore (max 64)');
    if (this.find(name)) throw badRequest(`a credential called "${name}" already exists`);
    const validator = VALIDATORS[kind];
    if (!validator) throw badRequest(`unknown credential kind ${kind}`);
    // Blank optional fields arrive as "" from forms.
    const cleaned = Object.fromEntries(Object.entries(raw).filter(([, v]) => typeof v === 'string' && v.trim() !== '').map(([k, v]) => [k, k === 'privateKey' ? v.trim() + '\n' : v.trim()]));
    const data = validator.parse(cleaned);
    const { detail, publicKey } = describeSecret({ kind, data } as Secret);
    const id = newId();
    this.db.run('INSERT INTO credentials (id, name, kind, detail, public_key, data, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      id, name, kind, detail, publicKey, this.seal(JSON.stringify(data), id), now(), actor);
    this.db.audit(actor, 'credential-add', { id, name, kind, detail });
    return { id, name, kind, detail, publicKey, usedBy: [], createdAt: now() };
  }

  list(usedBy: (credentialName: string, credentialId: string) => string[] = () => []): CredentialSummary[] {
    return this.db.all<Row>('SELECT * FROM credentials ORDER BY name').map((r) => ({
      id: r.id, name: r.name, kind: r.kind as CredentialKind, detail: r.detail, publicKey: r.public_key, createdAt: r.created_at, usedBy: usedBy(r.name, r.id),
    }));
  }

  /** Looks a credential up by id or name. */
  find(ref: string): { id: string; name: string; kind: CredentialKind } | null {
    const r = this.db.get<Row>('SELECT id, name, kind FROM credentials WHERE id = ? OR name = ?', ref, ref);
    return r ? { id: r.id, name: r.name, kind: r.kind as CredentialKind } : null;
  }

  secret(ref: string): Secret {
    const r = this.db.get<Row>('SELECT * FROM credentials WHERE id = ? OR name = ?', ref, ref);
    if (!r) throw new Error(`credential "${ref}" not found`);
    return { kind: r.kind as CredentialKind, data: JSON.parse(this.open(r.data, r.id)) } as Secret;
  }

  remove(ref: string, actor: string): void {
    const c = this.find(ref);
    if (!c) throw badRequest('credential not found');
    this.db.run('DELETE FROM credentials WHERE id = ?', c.id);
    this.db.audit(actor, 'credential-delete', c);
  }

  /** Encrypts any value with the vault key; aad binds it to its purpose/row. */
  seal(plain: string, aad: string): string {
    const iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', this.key, iv);
    c.setAAD(Buffer.from(aad));
    const ct = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
    return ['v1', iv.toString('base64'), c.getAuthTag().toString('base64'), ct.toString('base64')].join(':');
  }

  open(blob: string, aad: string): string {
    const [v, iv, tag, ct] = blob.split(':');
    if (v !== 'v1' || !iv || !tag || !ct) throw new Error('encrypted data is damaged');
    const d = createDecipheriv('aes-256-gcm', this.key, Buffer.from(iv, 'base64'));
    d.setAAD(Buffer.from(aad));
    d.setAuthTag(Buffer.from(tag, 'base64'));
    try {
      return Buffer.concat([d.update(Buffer.from(ct, 'base64')), d.final()]).toString('utf8');
    } catch {
      throw new Error('cannot decrypt: REDROOM_SECRET_KEY (or data/vault.key) changed since it was saved');
    }
  }
}

function loadKey(dataDir: string, envKey: string | undefined): Buffer {
  if (envKey) {
    const k = Buffer.from(envKey, 'base64');
    if (k.length !== 32) throw new Error('REDROOM_SECRET_KEY must be 32 bytes, base64 (generate: openssl rand -base64 32)');
    return k;
  }
  const file = join(dataDir, 'vault.key');
  if (!existsSync(file)) writeFileSync(file, randomBytes(32).toString('base64') + '\n', { mode: 0o600, flag: 'wx' });
  const k = Buffer.from(readFileSync(file, 'utf8').trim(), 'base64');
  if (k.length !== 32) throw new Error(`${file} is not a 32-byte base64 key`);
  return k;
}

export function describeSecret(s: Secret): { detail: string; publicKey: string | null } {
  switch (s.kind) {
    case 'ssh-key': {
      const parsed = sshUtils.parseKey(s.data.privateKey, s.data.passphrase);
      if (parsed instanceof Error) throw badRequest(`not a usable private key: ${parsed.message}. Paste an OpenSSH key (BEGIN OPENSSH PRIVATE KEY); ssh-keygen -p -f <keyfile> rewrites a key in that format`);
      const key = Array.isArray(parsed) ? parsed[0] : parsed;
      if (!key || !key.isPrivateKey()) throw badRequest('that is a public key; paste the private key');
      const pub = key.getPublicSSH();
      const fp = 'SHA256:' + createHash('sha256').update(pub).digest('base64').replace(/=+$/, '');
      return { detail: `${key.type} ${fp}`, publicKey: `${key.type} ${pub.toString('base64')} redroom` };
    }
    case 'ssh-password':
      return { detail: 'password', publicKey: null };
    case 'aws-access-key':
      return { detail: `${s.data.accessKeyId.slice(0, 4)}…${s.data.accessKeyId.slice(-4)}${s.data.roleArn ? ` → ${s.data.roleArn}` : ''}`, publicKey: null };
  }
}

const badRequest = (msg: string) => Object.assign(new Error(msg), { statusCode: 400 });
