import { describe, expect, it } from 'vitest';
import { existsSync, mkdirSync, mkdtempSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import ssh2 from 'ssh2';
const sshUtils = ssh2.utils;
import { Db } from '../src/db.js';
import { Vault } from '../src/vault.js';
import { ServerRegistry } from '../src/servers.js';
import { sshAuth, awsCredentials, useVault } from '../src/connectors/credentials.js';
import { serverSchema } from '../src/config.js';

const ed25519 = () => sshUtils.generateKeyPairSync('ed25519').private;
const fresh = () => {
  const dir = mkdtempSync(join(tmpdir(), 'redroom-vault-'));
  const db = new Db(dir, ':memory:');
  return { dir, db, vault: new Vault(db, dir, randomBytes(32).toString('base64')) };
};

describe('vault', () => {
  it('stores an SSH key encrypted, shows only its fingerprint and public key, and gives it back to connectors', () => {
    const { db, vault } = fresh();
    const pem = ed25519();
    const c = vault.create('hetzner key', 'ssh-key', { privateKey: pem, passphrase: '' }, 'admin');
    expect(c.detail).toMatch(/^ssh-ed25519 SHA256:/);
    expect(c.publicKey).toMatch(/^ssh-ed25519 AAAA/);
    const stored = db.get<{ data: string }>('SELECT data FROM credentials')!.data;
    expect(stored.startsWith('v1:')).toBe(true);
    expect(stored).not.toContain('PRIVATE KEY');
    expect(JSON.stringify(vault.list())).not.toContain('PRIVATE KEY');

    useVault(vault);
    const auth = sshAuth({ credential: 'hetzner key' });
    expect(sshUtils.parseKey(auth.privateKey as string)).not.toBeInstanceOf(Error);
    expect(() => awsCredentials({ credential: 'hetzner key', region: 'eu-west-1' })).toThrow(/not an AWS access key/);
    useVault(null);
  });

  it('rejects junk keys, public keys, bad AWS ids and duplicate names', () => {
    const { vault } = fresh();
    expect(() => vault.create('x', 'ssh-key', { privateKey: 'hello' }, 'a')).toThrow(/not a usable private key/);
    expect(() => vault.create('x', 'aws-access-key', { accessKeyId: 'nope', secretAccessKey: 'x'.repeat(40) }, 'a')).toThrow();
    vault.create('aws', 'aws-access-key', { accessKeyId: 'AKIAABCDEFGHIJKLMNOP', secretAccessKey: 'x'.repeat(40) }, 'a');
    expect(vault.list()[0]!.detail).toBe('AKIA…MNOP');
    expect(() => vault.create('aws', 'ssh-password', { password: 'p' }, 'a')).toThrow(/already exists/);
  });

  it('cannot decrypt with a different key, and creates vault.key 0600 when no env key is set', () => {
    const { dir, db, vault } = fresh();
    vault.create('pw', 'ssh-password', { password: 'hunter2hunter2' }, 'a');
    const other = new Vault(db, dir); // falls back to data/vault.key
    expect(statSync(join(dir, 'vault.key')).mode & 0o777).toBe(0o600);
    expect(() => other.secret('pw')).toThrow(/cannot decrypt/);
  });
});

describe('server registry', () => {
  const code = [serverSchema.parse({ id: 'api', name: 'API', connector: { type: 'ssh', host: 'h', user: 'u', privateKeyPath: '/k' } })];

  it('adds app servers next to config servers, checks credential types, and protects config servers', () => {
    const { db, vault } = fresh();
    vault.create('key', 'ssh-key', { privateKey: ed25519() }, 'a');
    vault.create('aws', 'aws-access-key', { accessKeyId: 'AKIAABCDEFGHIJKLMNOP', secretAccessKey: 'x'.repeat(40) }, 'a');
    const reg = new ServerRegistry(db, code, [], vault);
    const blog = { id: 'blog', name: 'Blog', provider: 'hetzner', connector: { type: 'ssh', host: '203.0.113.10', user: 'root', credential: 'key' } };

    reg.save(blog, 'admin');
    expect(reg.all().map((s) => s.id)).toEqual(['api', 'blog']);
    expect(reg.source('blog')).toBe('ui');
    expect(reg.usersOf('key', 'x')).toEqual(['blog']);

    expect(() => reg.save({ ...blog, id: 'api' }, 'a')).toThrow(/redroom.config.json/);
    expect(() => reg.remove('api', 'a')).toThrow(/redroom.config.json/);
    expect(() => reg.save({ ...blog, connector: { ...blog.connector, credential: 'aws' } }, 'a')).toThrow(/needs an SSH key/);
    expect(() => reg.save({ ...blog, connector: { ...blog.connector, credential: 'missing' } }, 'a')).toThrow(/not found/);
    expect(() => reg.save({ ...blog, connector: { type: 'ssh', host: 'h', user: 'u', privateKeyPath: '/etc/shadow' } }, 'a')).toThrow(/stored credential/);
    expect(() => reg.save({ ...blog, deployments: [{ path: '/x', repo: 'nope' }] }, 'a')).toThrow(/not in redroom.config.json/);
    expect(() => reg.save({ ...blog, connector: { type: 'ssm', instanceId: 'i-0abc', region: 'evil.com/x' } }, 'a')).toThrow();

    // Survives a restart.
    expect(new ServerRegistry(db, code, [], vault).find('blog')?.provider).toBe('hetzner');
    reg.remove('blog', 'a');
    expect(reg.all().map((s) => s.id)).toEqual(['api']);
  });
});

describe('paths', () => {
  it('relative DATA_DIR / CONFIG_FILE resolve against the repository root, not the working directory', async () => {
    const { ROOT, fromRoot } = await import('../src/config.js');
    const { existsSync } = await import('node:fs');
    expect(existsSync(`${ROOT}/.env.example`)).toBe(true);
    expect(fromRoot('./data')).toBe(`${ROOT}data`);
    expect(fromRoot('/srv/redroom/data')).toBe('/srv/redroom/data');
  });
});

describe('data directory location', () => {
  const tree = () => {
    const root = mkdtempSync(join(tmpdir(), 'redroom-root-'));
    mkdirSync(join(root, 'apps/server'), { recursive: true });
    return root;
  };
  const mkdb = (dir: string) => { mkdirSync(dir, { recursive: true }); writeFileSync(join(dir, 'redroom.sqlite'), 'x'); };

  it('moves data left in apps/server to the repository root', async () => {
    const { settleDataDir } = await import('../src/config.js');
    const root = tree();
    mkdb(join(root, 'apps/server/data'));
    writeFileSync(join(root, 'apps/server/data/vault.key'), 'k');
    const r = settleDataDir('./data', root);
    expect(r.dir).toBe(join(root, 'data'));
    expect(r.moved).toBe(join(root, 'apps/server/data'));
    expect(existsSync(join(root, 'data/redroom.sqlite')) && existsSync(join(root, 'data/vault.key'))).toBe(true);
    expect(existsSync(join(root, 'apps/server/data'))).toBe(false);
    // Second start: nothing to do.
    expect(settleDataDir('./data', root).moved).toBeNull();
  });

  it('also moves it over an empty new directory, but refuses when both have a database', async () => {
    const { settleDataDir } = await import('../src/config.js');
    const root = tree();
    mkdb(join(root, 'apps/server/data'));
    mkdirSync(join(root, 'data'));
    expect(settleDataDir('./data', root).moved).not.toBeNull();

    const root2 = tree();
    mkdb(join(root2, 'apps/server/data'));
    mkdb(join(root2, 'data'));
    expect(() => settleDataDir('./data', root2)).toThrow(/Two Redroom data directories/);
  });

  it('leaves absolute paths alone, and a broken config does not stop startup', async () => {
    const { settleDataDir, loadConfigSafe } = await import('../src/config.js');
    expect(settleDataDir('/srv/redroom/data', tree())).toEqual({ dir: '/srv/redroom/data', moved: null });
    const root = tree();
    writeFileSync(join(root, 'bad.json'), '{{ "servers": [] }');
    const r = loadConfigSafe(join(root, 'bad.json'));
    expect(r.config.servers).toEqual([]);
    expect(r.error).toMatch(/bad\.json/);
    writeFileSync(join(root, 'invalid.json'), JSON.stringify({ servers: [{ id: 'x', name: 'x', connector: { type: 'ssm', instanceId: 'i-0123...', region: 'eu-west-1' } }] }));
    expect(loadConfigSafe(join(root, 'invalid.json')).error).toMatch(/instanceId/);
  });
});
