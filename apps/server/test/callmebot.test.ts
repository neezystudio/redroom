import { afterEach, describe, expect, it, vi } from 'vitest';
import { CallMeBot, split } from '../src/alerts/callmebot.js';

afterEach(() => vi.unstubAllGlobals());

describe('callmebot', () => {
  it('splits long reports on line breaks and numbers the parts', () => {
    const parts = split(Array.from({ length: 50 }, (_, i) => `line ${i} ${'x'.repeat(60)}`).join('\n'), 500);
    expect(parts.length).toBeGreaterThan(1);
    expect(parts[0]).toMatch(/^\(1\/\d+\) line 0/);
    expect(parts.every((p) => p.length <= 510)).toBe(true);
  });

  it('calls WhatsApp and Messenger endpoints with encoded text, and hides the key on failure', async () => {
    const urls: string[] = [];
    vi.stubGlobal('fetch', vi.fn(async (u: string) => {
      urls.push(u);
      return new Response(u.includes('facebook') ? 'APIKey is invalid' : 'Message queued', { status: 200 });
    }));
    vi.useFakeTimers();
    const bot = new CallMeBot({ whatsapp: { phone: '+254700000000', apiKey: 'wa-secret' }, facebook: { apiKey: 'fb-secret' }, signal: null });
    const p = bot.send('🔴 web-1: reverse shell & more');
    await vi.runAllTimersAsync();
    const r = await p;
    vi.useRealTimers();
    expect(urls[0]).toContain('https://api.callmebot.com/whatsapp.php?phone=%2B254700000000&text=%F0%9F%94%B4+web-1%3A+reverse+shell+%26+more&apikey=wa-secret');
    expect(urls[1]).toContain('https://api.callmebot.com/facebook/send.php?apikey=fb-secret');
    expect(r.whatsapp).toBe('sent');
    expect(r.messenger).toMatch(/^failed/);
    expect(r.messenger).not.toContain('fb-secret');
  });
});
