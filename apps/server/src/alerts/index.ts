import webpush from 'web-push';
import { SEVERITY_RANK, type Severity } from '@redroom/shared';
import { CallMeBot } from './callmebot.js';
import type { Env } from '../config.js';
import { now, type Db } from '../db.js';

export interface Alert {
  title: string;
  body: string;
  severity: Severity;
  incidentId?: string;
  serverId?: string;
}

const EMOJI: Record<Severity, string> = { info: 'ℹ️', low: '🟢', medium: '🟡', high: '🟠', critical: '🔴' };

/** Fans one alert out to every configured channel. A failing channel never blocks the others. */
export class Alerter {
  private readonly callmebot: CallMeBot;

  constructor(private readonly env: Env, private readonly db: Db) {
    if (env.vapid) webpush.setVapidDetails(env.vapid.subject, env.vapid.publicKey, env.vapid.privateKey);
    this.callmebot = new CallMeBot(env.callmebot);
  }

  channels(): string[] {
    return [
      this.env.vapid ? 'web-push' : null,
      this.env.slackWebhookUrl ? 'slack' : null,
      this.env.telegram ? 'telegram' : null,
      this.env.genericWebhookUrl ? 'webhook' : null,
      ...this.callmebot.channels(),
    ].filter((c): c is string => c !== null);
  }

  /**
   * A longer text report (daily summary, incident summary). Goes to the chat channels (CallMeBot, Slack,
   * Telegram, webhook); push gets a one-line pointer.
   */
  async report(title: string, text: string): Promise<Record<string, string>> {
    const results: Record<string, string> = {};
    const jobs: [string, Promise<unknown>][] = [];
    if (this.env.slackWebhookUrl) jobs.push(['slack', post(this.env.slackWebhookUrl, { text: `*${title}*\n${text}` })]);
    if (this.env.telegram) {
      const t = this.env.telegram;
      jobs.push(['telegram', post(`https://api.telegram.org/bot${t.token}/sendMessage`, { chat_id: t.chatId, text: `${title}\n${text}`, disable_web_page_preview: true })]);
    }
    if (this.env.genericWebhookUrl) jobs.push(['webhook', post(this.env.genericWebhookUrl, { source: 'redroom', type: 'report', at: now(), title, text })]);
    if (this.env.vapid) jobs.push(['web-push', this.push({ title, body: text.split('\n').slice(0, 3).join('\n'), severity: 'info' }, this.env.publicUrl)]);
    const settled = await Promise.allSettled(jobs.map(([, p]) => p));
    settled.forEach((r, i) => {
      results[jobs[i]![0]] = r.status === 'fulfilled' ? 'sent' : `failed: ${String((r.reason as Error)?.message ?? r.reason).slice(0, 200)}`;
    });
    Object.assign(results, await this.callmebot.send(`${title}\n${text}`));
    this.db.audit('redroom', 'report', { title, results });
    return results;
  }

  async send(alert: Alert): Promise<Record<string, string>> {
    const link = alert.incidentId ? `${this.env.publicUrl}/incidents/${alert.incidentId}` : this.env.publicUrl;
    const results: Record<string, string> = {};
    const jobs: [string, Promise<void>][] = [];
    if (this.env.vapid) jobs.push(['web-push', this.push(alert, link)]);
    if (this.env.slackWebhookUrl) jobs.push(['slack', this.slack(alert, link)]);
    if (this.env.telegram) jobs.push(['telegram', this.telegram(alert, link)]);
    if (this.env.genericWebhookUrl) jobs.push(['webhook', this.webhook(alert, link)]);
    const settled = await Promise.allSettled(jobs.map(([, p]) => p));
    settled.forEach((r, i) => {
      const name = jobs[i]![0];
      results[name] = r.status === 'fulfilled' ? 'sent' : `failed: ${String((r.reason as Error)?.message ?? r.reason).slice(0, 200)}`;
    });
    if (SEVERITY_RANK[alert.severity] >= SEVERITY_RANK[this.env.callmebotMinSeverity]) {
      Object.assign(results, await this.callmebot.send(`${EMOJI[alert.severity]} ${alert.title}\n${alert.body}\n${link}`));
    }
    this.db.audit('redroom', 'alert', { ...alert, results });
    return results;
  }

  private async push(alert: Alert, link: string): Promise<void> {
    const subs = this.db.all<{ endpoint: string; data: string }>('SELECT endpoint, data FROM push_subscriptions');
    const payload = JSON.stringify({ title: `${EMOJI[alert.severity]} ${alert.title}`, body: alert.body, url: link, severity: alert.severity, tag: alert.incidentId ?? 'redroom' });
    await Promise.all(
      subs.map(async (s) => {
        try {
          await webpush.sendNotification(JSON.parse(s.data), payload, { TTL: 3600, urgency: alert.severity === 'critical' || alert.severity === 'high' ? 'high' : 'normal' });
        } catch (e) {
          const code = (e as { statusCode?: number }).statusCode;
          if (code === 404 || code === 410) this.db.run('DELETE FROM push_subscriptions WHERE endpoint = ?', s.endpoint);
          else throw e;
        }
      }),
    );
  }

  private async slack(alert: Alert, link: string): Promise<void> {
    await post(this.env.slackWebhookUrl!, { text: `${EMOJI[alert.severity]} *${alert.title}*\n${alert.body}\n<${link}|Open in Redroom>` });
  }

  private async telegram(alert: Alert, link: string): Promise<void> {
    const t = this.env.telegram!;
    await post(`https://api.telegram.org/bot${t.token}/sendMessage`, {
      chat_id: t.chatId,
      text: `${EMOJI[alert.severity]} ${alert.title}\n${alert.body}\n${link}`,
      disable_web_page_preview: true,
    });
  }

  private async webhook(alert: Alert, link: string): Promise<void> {
    await post(this.env.genericWebhookUrl!, { source: 'redroom', at: now(), link, ...alert });
  }
}

async function post(url: string, body: unknown): Promise<void> {
  const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(10000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
}
