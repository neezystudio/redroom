import { ATTACKS, SEVERITY_RANK } from '@redroom/shared';
import type { Db } from './db.js';
import type { Engine } from './engine.js';

/** Plain-text summary that reads well on WhatsApp / Messenger / Signal / Slack. */
export function dailyReport(engine: Engine, db: Db, publicUrl: string): { title: string; text: string } {
  const since = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
  const servers = engine.summaries();
  const open = engine.incidents().filter((i) => i.status === 'open' || i.status === 'contained')
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  const opened24 = engine.incidents().filter((i) => i.openedAt >= since);
  const actions = db.all<{ kind: string; status: string; server_id: string; actor: string }>(
    'SELECT kind, status, server_id, actor FROM action_runs WHERE started_at >= ? ORDER BY started_at', since,
  );

  const icon: Record<string, string> = { ok: '✅', warning: '🟡', incident: '🔴', unreachable: '⛔', unknown: '❔' };
  const lines: string[] = [];
  const bad = servers.filter((s) => s.status !== 'ok').length;
  lines.push(`${servers.length} server(s): ${servers.length - bad} ok, ${bad} need attention.`);
  for (const s of servers) {
    lines.push(`${icon[s.status] ?? '•'} ${s.name}: ${s.isolated ? 'ISOLATED' : s.status}${s.openIncidents ? `, ${s.openIncidents} open incident(s)` : ''}${s.lastScanAt ? '' : ', never scanned'}`);
  }
  lines.push('');
  lines.push(open.length ? `Open incidents (${open.length}):` : 'No open incidents.');
  for (const i of open.slice(0, 8)) {
    lines.push(`- [${i.severity.toUpperCase()}] ${i.serverName}: ${i.kinds.map((k) => ATTACKS[k]?.title ?? k).join(', ')} (${i.status})`);
  }
  lines.push('');
  lines.push(`Last 24h: ${opened24.length} new incident(s), ${actions.length} action(s)${actions.length ? `: ${actions.map((a) => `${a.kind} on ${a.server_id} ${a.status}`).join('; ')}` : ''}.`);
  lines.push(publicUrl);
  return { title: `Redroom daily report ${new Date().toISOString().slice(0, 10)}`, text: lines.join('\n') };
}
