/**
 * CallMeBot: free personal messaging to your own WhatsApp (Meta), Facebook Messenger or Signal.
 * Setup (one-time, per channel): message the CallMeBot bot from your phone to get an API key,
 * see https://www.callmebot.com. Keys go in .env only; they are never logged.
 *
 * CallMeBot is rate limited and meant for personal alerts, so messages are sent one at a time with a gap,
 * and long texts are split.
 */

export interface CallMeBotConfig {
  whatsapp: { phone: string; apiKey: string } | null;
  facebook: { apiKey: string } | null;
  signal: { phone: string; apiKey: string } | null;
}

const GAP_MS = 4000;
const MAX_CHARS = 1500;

export class CallMeBot {
  private queue: Promise<void> = Promise.resolve();

  constructor(private readonly cfg: CallMeBotConfig) {}

  channels(): string[] {
    return [
      this.cfg.whatsapp ? 'whatsapp' : null,
      this.cfg.facebook ? 'messenger' : null,
      this.cfg.signal ? 'signal' : null,
    ].filter((c): c is string => c !== null);
  }

  /** Sends to every configured CallMeBot channel. Resolves per channel; never throws for one failing channel. */
  async send(text: string): Promise<Record<string, string>> {
    const parts = split(text);
    const results: Record<string, string> = {};
    const jobs: [string, (t: string) => string][] = [];
    const { whatsapp, facebook, signal } = this.cfg;
    if (whatsapp) jobs.push(['whatsapp', (t) => `https://api.callmebot.com/whatsapp.php?${qs({ phone: whatsapp.phone, text: t, apikey: whatsapp.apiKey })}`]);
    if (facebook) jobs.push(['messenger', (t) => `https://api.callmebot.com/facebook/send.php?${qs({ apikey: facebook.apiKey, text: t })}`]);
    if (signal) jobs.push(['signal', (t) => `https://signal.callmebot.com/signal/send.php?${qs({ phone: signal.phone, apikey: signal.apiKey, text: t })}`]);

    for (const [name, url] of jobs) {
      try {
        for (const p of parts) await this.enqueue(url(p));
        results[name] = 'sent';
      } catch (e) {
        // The URL contains the API key: report only the status, never the URL.
        results[name] = `failed: ${(e as Error).message}`;
      }
    }
    return results;
  }

  private enqueue(url: string): Promise<void> {
    const job = this.queue.then(async () => {
      const res = await fetch(url, { signal: AbortSignal.timeout(20000) });
      const body = await res.text().catch(() => '');
      await sleep(GAP_MS);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      // CallMeBot answers 200 with an HTML page even for some errors (wrong key, not activated).
      if (/APIKey is invalid|not (yet )?activated|ERROR/i.test(body)) throw new Error('CallMeBot rejected the message (check the API key / activation)');
    });
    this.queue = job.catch(() => undefined);
    return job;
  }
}

export function loadCallMeBot(e: NodeJS.ProcessEnv = process.env): CallMeBotConfig {
  return {
    whatsapp: e.CALLMEBOT_WHATSAPP_PHONE && e.CALLMEBOT_WHATSAPP_APIKEY ? { phone: e.CALLMEBOT_WHATSAPP_PHONE, apiKey: e.CALLMEBOT_WHATSAPP_APIKEY } : null,
    facebook: e.CALLMEBOT_FACEBOOK_APIKEY ? { apiKey: e.CALLMEBOT_FACEBOOK_APIKEY } : null,
    signal: e.CALLMEBOT_SIGNAL_PHONE && e.CALLMEBOT_SIGNAL_APIKEY ? { phone: e.CALLMEBOT_SIGNAL_PHONE, apiKey: e.CALLMEBOT_SIGNAL_APIKEY } : null,
  };
}

export function split(text: string, max = MAX_CHARS): string[] {
  if (text.length <= max) return [text];
  const out: string[] = [];
  let rest = text;
  while (rest.length > max) {
    let cut = rest.lastIndexOf('\n', max);
    if (cut < max / 2) cut = max;
    out.push(rest.slice(0, cut));
    rest = rest.slice(cut).replace(/^\n/, '');
  }
  if (rest) out.push(rest);
  return out.map((p, i) => (out.length > 1 ? `(${i + 1}/${out.length}) ${p}` : p));
}

const qs = (o: Record<string, string>) => new URLSearchParams(o).toString();
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
