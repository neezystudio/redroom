import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import QRCode from 'qrcode';
import { now, type Db } from './db.js';
import type { Vault } from './vault.js';

/**
 * Two-factor login with TOTP (RFC 6238: SHA-1, 6 digits, 30 s), the kind every authenticator app speaks.
 * The secret is encrypted with the vault key. A code is accepted once (no replay) within ±1 step of clock drift.
 * Ten single-use recovery codes are issued on enrolment; only their hashes are kept.
 */

const STEP = 30;
const DIGITS = 6;
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf: Buffer): string {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(s: string): Buffer {
  const clean = s.toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0, value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const i = B32.indexOf(ch);
    if (i < 0) throw new Error('invalid base32');
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function hotp(secret: Buffer, counter: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = createHmac('sha1', secret).update(msg).digest();
  const off = h[h.length - 1]! & 0xf;
  const bin = ((h[off]! & 0x7f) << 24) | (h[off + 1]! << 16) | (h[off + 2]! << 8) | h[off + 3]!;
  return String(bin % 10 ** DIGITS).padStart(DIGITS, '0');
}

export const stepAt = (ms: number) => Math.floor(ms / 1000 / STEP);

/** Returns the matching time step, or null. Steps at or before lastStep are refused (replay). */
export function matchTotp(secret: Buffer, code: string, lastStep: number, ms = Date.now()): number | null {
  if (!/^\d{6}$/.test(code)) return null;
  const t = stepAt(ms);
  for (const s of [t, t - 1, t + 1]) {
    if (s <= lastStep) continue;
    if (timingSafeEqual(Buffer.from(hotp(secret, s)), Buffer.from(code))) return s;
  }
  return null;
}

interface Stored { secret: string; lastStep: number; enabledAt: string; recovery: string[] }
interface Pending { secret: string; createdAt: number }

const sha = (s: string) => createHash('sha256').update(s).digest('hex');
const normRecovery = (s: string) => s.toLowerCase().replace(/[^a-z2-7]/g, '');

export class TwoFactor {
  constructor(private readonly db: Db, private readonly vault: Vault, private readonly issuer = 'Redroom') {}

  private load(): Stored | null {
    const raw = this.db.kvGet('totp');
    return raw ? (JSON.parse(this.vault.open(raw, 'totp')) as Stored) : null;
  }

  private store(s: Stored): void {
    this.db.kvSet('totp', this.vault.seal(JSON.stringify(s), 'totp'));
  }

  status(): { enabled: boolean; enabledAt: string | null; recoveryLeft: number } {
    const s = this.load();
    return { enabled: !!s, enabledAt: s?.enabledAt ?? null, recoveryLeft: s?.recovery.length ?? 0 };
  }

  enabled(): boolean {
    return this.db.kvGet('totp') !== null;
  }

  /** Starts enrolment: a new secret, kept pending until a code from it is confirmed. */
  async begin(account: string): Promise<{ secret: string; uri: string; qr: string }> {
    const secret = base32Encode(randomBytes(20));
    this.db.kvSet('totp-pending', this.vault.seal(JSON.stringify({ secret, createdAt: Date.now() } satisfies Pending), 'totp-pending'));
    const label = encodeURIComponent(`${this.issuer}:${account}`);
    const uri = `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(this.issuer)}&algorithm=SHA1&digits=${DIGITS}&period=${STEP}`;
    const svg = await QRCode.toString(uri, { type: 'svg', errorCorrectionLevel: 'M', margin: 2 });
    return { secret, uri, qr: `data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}` };
  }

  /** Confirms enrolment with a code from the app. Returns the recovery codes (shown once). */
  confirm(code: string, actor: string): string[] {
    const raw = this.db.kvGet('totp-pending');
    if (!raw) throw badRequest('start setup first');
    const p = JSON.parse(this.vault.open(raw, 'totp-pending')) as Pending;
    if (Date.now() - p.createdAt > 15 * 60 * 1000) throw badRequest('setup expired; start again');
    const step = matchTotp(base32Decode(p.secret), code.trim(), -1);
    if (step === null) throw badRequest('wrong code: check the time on your phone and try the next one');
    const codes = newRecoveryCodes();
    this.store({ secret: p.secret, lastStep: step, enabledAt: now(), recovery: codes.map((c) => sha(normRecovery(c))) });
    this.db.run("DELETE FROM kv WHERE key = 'totp-pending'");
    this.db.audit(actor, '2fa-enabled', {});
    return codes;
  }

  /** Checks a TOTP code or a recovery code. Consumes what it accepts. */
  verify(input: string, actor: string): 'totp' | 'recovery' | null {
    const s = this.load();
    if (!s) return null;
    const code = input.trim();
    const step = matchTotp(base32Decode(s.secret), code.replace(/\s/g, ''), s.lastStep);
    if (step !== null) {
      this.store({ ...s, lastStep: step });
      return 'totp';
    }
    const h = sha(normRecovery(code));
    if (normRecovery(code).length >= 10 && s.recovery.includes(h)) {
      this.store({ ...s, recovery: s.recovery.filter((x) => x !== h) });
      this.db.audit(actor, '2fa-recovery-code-used', { left: s.recovery.length - 1 });
      return 'recovery';
    }
    return null;
  }

  newRecoveryCodes(actor: string): string[] {
    const s = this.load();
    if (!s) throw badRequest('two-factor login is off');
    const codes = newRecoveryCodes();
    this.store({ ...s, recovery: codes.map((c) => sha(normRecovery(c))) });
    this.db.audit(actor, '2fa-recovery-codes-renewed', {});
    return codes;
  }

  disable(actor: string): void {
    this.db.run("DELETE FROM kv WHERE key IN ('totp', 'totp-pending')");
    this.db.audit(actor, '2fa-disabled', {});
  }
}

function newRecoveryCodes(): string[] {
  // 10 codes of 10 base32 characters (50 bits each), shown as xxxxx-xxxxx.
  return Array.from({ length: 10 }, () => {
    const c = base32Encode(randomBytes(7)).slice(0, 10).toLowerCase();
    return `${c.slice(0, 5)}-${c.slice(5)}`;
  });
}

const badRequest = (msg: string) => Object.assign(new Error(msg), { statusCode: 400 });
