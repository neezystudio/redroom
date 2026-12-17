import { describe, expect, it, vi, afterEach } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { Db } from '../src/db.js';
import { Vault } from '../src/vault.js';
import { TwoFactor, base32Decode, base32Encode, hotp, matchTotp, stepAt } from '../src/totp.js';

afterEach(() => vi.useRealTimers());

describe('totp', () => {
  const rfc = Buffer.from('12345678901234567890'); // RFC 6238 appendix B, SHA-1

  it('matches the RFC 6238 test vectors (last 6 digits)', () => {
    expect(hotp(rfc, stepAt(59_000))).toBe('287082');
    expect(hotp(rfc, stepAt(1111111109_000))).toBe('081804');
    expect(hotp(rfc, stepAt(1234567890_000))).toBe('005924');
    expect(hotp(rfc, stepAt(2000000000_000))).toBe('279037');
  });

  it('round-trips base32', () => {
    const b = randomBytes(20);
    expect(base32Decode(base32Encode(b)).equals(b)).toBe(true);
    expect(base32Encode(Buffer.from('foobar'))).toBe('MZXW6YTBOI');
  });

  it('allows one step of drift and refuses replays and junk', () => {
    const t = 1_800_000_000_000;
    const step = stepAt(t);
    expect(matchTotp(rfc, hotp(rfc, step - 1), -1, t)).toBe(step - 1);
    expect(matchTotp(rfc, hotp(rfc, step + 1), -1, t)).toBe(step + 1);
    expect(matchTotp(rfc, hotp(rfc, step - 2), -1, t)).toBeNull();
    expect(matchTotp(rfc, hotp(rfc, step), step, t)).toBeNull(); // already used
    expect(matchTotp(rfc, 'abcdef', -1, t)).toBeNull();
  });
});

describe('two-factor enrolment and login', () => {
  const setup = () => {
    const dir = mkdtempSync(join(tmpdir(), 'redroom-2fa-'));
    const db = new Db(dir, ':memory:');
    return { db, tf: new TwoFactor(db, new Vault(db, dir, randomBytes(32).toString('base64'))) };
  };

  it('enrols with a confirmed code, stores the secret encrypted, and blocks replay', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(1_800_000_000_000);
    const { db, tf } = setup();
    expect(tf.enabled()).toBe(false);
    const { secret, uri, qr } = await tf.begin('admin');
    expect(uri).toContain(`secret=${secret}`);
    expect(qr.startsWith('data:image/svg+xml;base64,')).toBe(true);
    const key = base32Decode(secret);

    expect(() => tf.confirm('000000', 'admin')).toThrow(/wrong code/);
    const codes = tf.confirm(hotp(key, stepAt(Date.now())), 'admin');
    expect(codes).toHaveLength(10);
    expect(tf.enabled()).toBe(true);
    expect(db.kvGet('totp')).not.toContain(secret);

    // The code used to enrol cannot be used again; the next one works once.
    expect(tf.verify(hotp(key, stepAt(Date.now())), 'admin')).toBeNull();
    vi.setSystemTime(1_800_000_030_000);
    const next = hotp(key, stepAt(Date.now()));
    expect(tf.verify(next, 'admin')).toBe('totp');
    expect(tf.verify(next, 'admin')).toBeNull();

    // Recovery codes: any case / spacing, single use.
    expect(tf.verify(codes[0]!.toUpperCase().replace('-', ' '), 'admin')).toBe('recovery');
    expect(tf.verify(codes[0]!, 'admin')).toBeNull();
    expect(tf.status().recoveryLeft).toBe(9);

    tf.disable('admin');
    expect(tf.enabled()).toBe(false);
  });

  it('refuses to confirm an expired setup', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(1_800_000_000_000);
    const { tf } = setup();
    const { secret } = await tf.begin('admin');
    vi.setSystemTime(1_800_000_000_000 + 16 * 60 * 1000);
    expect(() => tf.confirm(hotp(base32Decode(secret), stepAt(Date.now())), 'admin')).toThrow(/expired/);
  });
});
