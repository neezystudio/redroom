import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import type { ActionKind, ActionRun } from '@redroom/shared';
import type { Env } from './config.js';
import { id, now, type Db } from './db.js';
import type { Engine } from './engine.js';
import type { Repos } from './repos.js';
import type { Alerter } from './alerts/index.js';
import type { Analyst } from './ai/index.js';
import { Limiter, Sessions, verifyPassword } from './auth.js';
import { connectorFor, SshConnector } from './connectors/index.js';
import { CREDENTIAL_KINDS, PROVIDERS, type ConnectionTest, type CredentialKind } from '@redroom/shared';
import type { Vault } from './vault.js';
import type { ServerRegistry } from './servers.js';
import type { ServerConfig } from './config.js';
import type { TwoFactor } from './totp.js';
import { randomBytes } from 'node:crypto';
import { execute, plan, type ActionContext } from './actions/index.js';
import { suggest } from './suggestions.js';

const COOKIE = 'redroom_session';
const ACTION_KINDS = ['snapshot', 'isolate', 'release-isolation', 'block-ip', 'kill-process', 'remove-ssh-key', 'remove-cron', 'quarantine-file', 'rollback'] as const;

declare module 'fastify' {
  interface FastifyRequest {
    user: string | null;
  }
}

export function registerRoutes(app: FastifyInstance, deps: { env: Env; db: Db; engine: Engine; repos: Repos; alerter: Alerter; analyst: Analyst | null; vault: Vault; registry: ServerRegistry; twoFactor: TwoFactor; configError?: string | null }): void {
  const { env, db, engine, repos, alerter, analyst, vault, registry, twoFactor } = deps;
  const codeLimiter = new Limiter(10, 15 * 60 * 1000);
  // Password accepted, waiting for the second factor: ticket -> user. Short-lived, in memory, 5 tries each.
  const tickets = new Map<string, { user: string; until: number; tries: number }>();
  const sessions = new Sessions(db);
  const loginLimiter = new Limiter(5, 15 * 60 * 1000);
  const stepUpLimiter = new Limiter(10, 15 * 60 * 1000);
  const secure = env.publicUrl.startsWith('https://');

  app.decorateRequest('user', null);
  app.addHook('onRequest', async (req, reply) => {
    if (!req.url.startsWith('/api/')) return;
    req.user = sessions.user(req.cookies[COOKIE]);
    // CSRF: state-changing calls must carry a custom header, which browsers never send cross-site without CORS.
    if (req.method !== 'GET' && req.headers['x-redroom'] !== '1') return reply.code(403).send({ error: 'missing x-redroom header' });
    if (!req.user && req.url !== '/api/login' && req.url !== '/api/login/2fa' && req.url !== '/api/meta') return reply.code(401).send({ error: 'login required' });
  });

  const stepUp = async (req: FastifyRequest, reply: FastifyReply, password: string | undefined): Promise<boolean> => {
    if (!stepUpLimiter.allow(req.user ?? req.ip)) {
      await reply.code(429).send({ error: 'too many attempts' });
      return false;
    }
    if (!password || !(await verifyPassword(password, env.adminPasswordHash))) {
      await reply.code(403).send({ error: 'password required to confirm this action' });
      return false;
    }
    return true;
  };

  // ------------------------------------------------------------------ session
  app.get('/api/meta', async () => ({
    name: 'Redroom',
    vapidPublicKey: env.vapid?.publicKey ?? null,
    channels: alerter.channels(),
    ai: analyst ? { provider: analyst.provider, model: analyst.model } : null,
    configured: env.adminPasswordHash !== '',
  }));

  app.post('/api/login', async (req, reply) => {
    const body = z.object({ username: z.string(), password: z.string() }).parse(req.body);
    if (!loginLimiter.allow(req.ip)) return reply.code(429).send({ error: 'too many attempts, wait 15 minutes' });
    const ok = env.adminPasswordHash !== '' && body.username === env.adminUser && (await verifyPassword(body.password, env.adminPasswordHash));
    if (!ok) {
      db.audit(body.username, 'login-failed', { ip: req.ip });
      return reply.code(401).send({ error: 'wrong username or password' });
    }
    if (twoFactor.enabled()) {
      const ticket = randomBytes(24).toString('base64url');
      const t = Date.now();
      for (const [k, v] of tickets) if (v.until < t) tickets.delete(k);
      tickets.set(ticket, { user: body.username, until: t + 5 * 60 * 1000, tries: 0 });
      db.audit(body.username, 'login-password-ok', { ip: req.ip });
      return { twoFactor: true, ticket };
    }
    db.audit(body.username, 'login', { ip: req.ip });
    startSession(reply, body.username);
    return { user: body.username };
  });

  app.post('/api/login/2fa', async (req, reply) => {
    const body = z.object({ ticket: z.string(), code: z.string().max(40) }).parse(req.body);
    if (!codeLimiter.allow(req.ip)) return reply.code(429).send({ error: 'too many attempts, wait 15 minutes' });
    const t = tickets.get(body.ticket);
    if (!t || t.until < Date.now()) {
      tickets.delete(body.ticket);
      return reply.code(401).send({ error: 'sign-in expired; enter your password again', restart: true });
    }
    const how = twoFactor.verify(body.code, t.user);
    if (!how) {
      t.tries += 1;
      if (t.tries >= 5) tickets.delete(body.ticket);
      db.audit(t.user, 'login-2fa-failed', { ip: req.ip });
      return reply.code(401).send({ error: t.tries >= 5 ? 'too many wrong codes; enter your password again' : 'wrong code', ...(t.tries >= 5 ? { restart: true } : {}) });
    }
    tickets.delete(body.ticket);
    db.audit(t.user, 'login', { ip: req.ip, secondFactor: how });
    startSession(reply, t.user);
    return { user: t.user, ...(how === 'recovery' ? { recoveryLeft: twoFactor.status().recoveryLeft } : {}) };
  });

  function startSession(reply: FastifyReply, user: string): void {
    const token = sessions.create(user);
    reply.setCookie(COOKIE, token, { httpOnly: true, sameSite: 'strict', secure, path: '/', maxAge: 12 * 3600 });
  }

  // ------------------------------------------------------------------ two-factor settings
  app.get('/api/2fa', async () => twoFactor.status());

  app.post('/api/2fa/setup', async (req, reply) => {
    const { password } = z.object({ password: z.string().optional() }).parse(req.body ?? {});
    if (!(await stepUp(req, reply, password))) return;
    if (twoFactor.enabled()) return reply.code(409).send({ error: 'two-factor login is already on; turn it off first to change phones' });
    return twoFactor.begin(req.user!);
  });

  app.post('/api/2fa/enable', async (req, reply) => {
    const { code } = z.object({ code: z.string().max(20) }).parse(req.body);
    if (!codeLimiter.allow(req.user ?? req.ip)) return reply.code(429).send({ error: 'too many attempts, wait 15 minutes' });
    const recoveryCodes = twoFactor.confirm(code, req.user!);
    sessions.destroyOthers(req.cookies[COOKIE]);
    return { recoveryCodes };
  });

  const passwordAndCode = z.object({ password: z.string().optional(), code: z.string().max(40) });

  app.post('/api/2fa/disable', async (req, reply) => {
    const body = passwordAndCode.parse(req.body);
    if (!(await stepUp(req, reply, body.password))) return;
    if (!codeLimiter.allow(req.user ?? req.ip)) return reply.code(429).send({ error: 'too many attempts, wait 15 minutes' });
    if (!twoFactor.verify(body.code, req.user!)) return reply.code(403).send({ error: 'wrong code' });
    twoFactor.disable(req.user!);
    sessions.destroyOthers(req.cookies[COOKIE]);
    return { ok: true };
  });

  app.post('/api/2fa/recovery-codes', async (req, reply) => {
    const body = passwordAndCode.parse(req.body);
    if (!(await stepUp(req, reply, body.password))) return;
    if (!codeLimiter.allow(req.user ?? req.ip)) return reply.code(429).send({ error: 'too many attempts, wait 15 minutes' });
    if (!twoFactor.verify(body.code, req.user!)) return reply.code(403).send({ error: 'wrong code' });
    return { recoveryCodes: twoFactor.newRecoveryCodes(req.user!) };
  });

  app.post('/api/logout', async (req, reply) => {
    sessions.destroy(req.cookies[COOKIE]);
    reply.clearCookie(COOKIE, { path: '/' });
    return { ok: true };
  });

  // Shown to the logged-in admin only: the file path and parse error are not for anonymous visitors.
  app.get('/api/me', async (req) => ({ user: req.user, configError: deps.configError ?? null }));

  // ------------------------------------------------------------------ servers
  app.get('/api/servers', async () => engine.summaries());

  app.post<{ Params: { id: string } }>('/api/servers/:id/scan', async (req) => {
    engine.server(req.params.id);
    db.audit(req.user!, 'scan', { serverId: req.params.id });
    return engine.scan(req.params.id);
  });

  app.get<{ Params: { id: string } }>('/api/servers/:id/snapshot', async (req) => {
    engine.server(req.params.id);
    return { latest: engine.latestSnapshot(req.params.id), baseline: engine.baseline(req.params.id) };
  });

  app.post<{ Params: { id: string } }>('/api/servers/:id/baseline', async (req, reply) => {
    const { password } = z.object({ password: z.string().optional() }).parse(req.body ?? {});
    if (!(await stepUp(req, reply, password))) return;
    const snap = engine.latestSnapshot(req.params.id);
    if (!snap) return reply.code(409).send({ error: 'no snapshot yet; scan first' });
    engine.setBaseline(req.params.id, snap, req.user!);
    return { ok: true, takenAt: snap.takenAt };
  });

  app.get<{ Params: { id: string }; Querystring: { path?: string } }>('/api/servers/:id/commits', async (req) => {
    const s = engine.server(req.params.id);
    const dep = s.deployments.find((d) => d.path === (req.query.path ?? s.deployments[0]?.path));
    if (!dep) return [];
    const kg = new Set(engine.knownGood(s.id)[dep.path] ?? []);
    return repos.commits(dep.repo, dep.branch, 40, kg);
  });

  // ------------------------------------------------------------------ setup: providers, credentials, servers added in the app
  app.get('/api/setup/meta', async () => ({ providers: PROVIDERS, credentialKinds: CREDENTIAL_KINDS, repos: repos.ids() }));

  app.get('/api/credentials', async () => vault.list((name, cid) => registry.usersOf(name, cid)));

  app.post('/api/credentials', async (req, reply) => {
    const body = z.object({
      name: z.string(), kind: z.enum(CREDENTIAL_KINDS.map((k) => k.kind) as [CredentialKind, ...CredentialKind[]]),
      data: z.record(z.string(), z.string()), password: z.string().optional(),
    }).parse(req.body);
    if (!(await stepUp(req, reply, body.password))) return;
    return vault.create(body.name.trim(), body.kind, body.data, req.user!);
  });

  app.post<{ Params: { id: string } }>('/api/credentials/:id/delete', async (req, reply) => {
    const { password } = z.object({ password: z.string().optional() }).parse(req.body ?? {});
    if (!(await stepUp(req, reply, password))) return;
    const c = vault.find(req.params.id);
    if (!c) return reply.code(404).send({ error: 'credential not found' });
    const users = registry.usersOf(c.name, c.id);
    if (users.length) return reply.code(409).send({ error: `in use by ${users.join(', ')}; change those servers first` });
    vault.remove(c.id, req.user!);
    return { ok: true };
  });

  /** The stored definition of a server (credentials are referenced by name; no secret values in it). */
  app.get<{ Params: { id: string } }>('/api/servers/:id/config', async (req) => ({ source: registry.source(req.params.id), server: engine.server(req.params.id) }));

  app.post('/api/servers', async (req, reply) => {
    const body = z.object({ server: z.unknown(), password: z.string().optional() }).parse(req.body);
    if (!(await stepUp(req, reply, body.password))) return;
    const s = registry.save(body.server, req.user!);
    void engine.scan(s.id).catch(() => undefined); // first scan straight away; it becomes the baseline if clean
    return { ok: true, id: s.id };
  });

  app.post<{ Params: { id: string } }>('/api/servers/:id/delete', async (req, reply) => {
    const { password } = z.object({ password: z.string().optional() }).parse(req.body ?? {});
    if (!(await stepUp(req, reply, password))) return;
    registry.remove(req.params.id, req.user!);
    return { ok: true };
  });

  // Connects with a candidate definition and runs a harmless command. Needs the password: it sends a stored
  // credential to whatever host the definition names (an SSH password is revealed to that host).
  app.post('/api/servers/test', async (req, reply) => {
    const body = z.object({ server: z.unknown(), password: z.string().optional() }).parse(req.body);
    if (!(await stepUp(req, reply, body.password))) return;
    const s = registry.validate(body.server);
    db.audit(req.user!, 'server-test', { id: s.id, connector: s.connector.type, host: s.connector.type === 'ssh' ? s.connector.host : s.connector.instanceId });
    return testConnection(s);
  });

  // ------------------------------------------------------------------ incidents
  app.get<{ Querystring: { status?: string; serverId?: string } }>('/api/incidents', async (req) =>
    engine.incidents({ ...(req.query.status ? { status: req.query.status } : {}), ...(req.query.serverId ? { serverId: req.query.serverId } : {}) }),
  );

  app.get<{ Params: { id: string } }>('/api/incidents/:id', async (req) => {
    const inc = engine.incident(req.params.id);
    const state = db.get<{ deployed: string }>('SELECT deployed FROM server_state WHERE server_id = ?', inc.serverId);
    const deployed = state ? (JSON.parse(state.deployed) as Record<string, string | null>) : {};
    const isolated = engine.isolation(inc.serverId) !== null;
    return {
      incident: inc,
      suggestions: suggest(inc, engine.knownGood(inc.serverId), deployed, isolated),
      analyses: engine.analyses(inc.id),
      actions: db.all('SELECT * FROM action_runs WHERE incident_id = ? ORDER BY started_at DESC', inc.id).map(rowToRun),
      isolated,
    };
  });

  app.post<{ Params: { id: string } }>('/api/incidents/:id/status', async (req) => {
    const body = z.object({ status: z.enum(['open', 'contained', 'resolved', 'false-positive']), note: z.string().max(2000).optional() }).parse(req.body);
    engine.incident(req.params.id);
    engine.setIncidentStatus(req.params.id, body.status, req.user!, body.note);
    return { ok: true };
  });

  app.post<{ Params: { id: string } }>('/api/incidents/:id/notes', async (req) => {
    const body = z.object({ text: z.string().min(1).max(4000) }).parse(req.body);
    engine.incident(req.params.id);
    engine.timeline(req.params.id, 'note', body.text, req.user!);
    return { ok: true };
  });

  app.post<{ Params: { id: string } }>('/api/incidents/:id/analyze', async (req, reply) => {
    if (!analyst) return reply.code(400).send({ error: 'No AI provider configured. Set AI_PROVIDER and its key in .env.' });
    db.audit(req.user!, 'ai-analyze', { incidentId: req.params.id, provider: analyst.provider });
    return engine.analyze(req.params.id, req.user!);
  });

  // ------------------------------------------------------------------ actions
  const actionBody = z.object({
    serverId: z.string(),
    kind: z.enum(ACTION_KINDS),
    params: z.record(z.string(), z.string()).default({}),
    incidentId: z.string().nullable().optional(),
    password: z.string().optional(),
  });

  const context = (serverId: string): ActionContext => {
    const server = engine.server(serverId);
    return {
      server,
      connector: connectorFor(server),
      isolation: engine.isolation(serverId),
      knownGood: engine.knownGood(serverId),
      commitInRepo: async (path, sha) => {
        const dep = server.deployments.find((d) => d.path === path);
        if (!dep) return null;
        await repos.sync(dep.repo).catch(() => undefined);
        return repos.containsCommit(dep.repo, sha, dep.branch);
      },
    };
  };

  app.post('/api/actions/plan', async (req, reply) => {
    const body = actionBody.parse(req.body);
    const ctx = context(body.serverId);
    try {
      return await plan(body.kind as ActionKind, body.params, ctx);
    } catch (e) {
      return reply.code(400).send({ error: (e as Error).message });
    } finally {
      await ctx.connector.close();
    }
  });

  app.post('/api/actions/execute', async (req, reply) => {
    const body = actionBody.parse(req.body);
    if (!(await stepUp(req, reply, body.password))) return;
    const ctx = context(body.serverId);
    const runId = id();
    const incidentId = body.incidentId ?? null;
    try {
      // Re-plan on the server: never trust a plan sent back by the client.
      const p = await plan(body.kind as ActionKind, body.params, ctx);
      db.run('INSERT INTO action_runs (id, incident_id, server_id, kind, params, status, output, actor, started_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
        runId, incidentId, body.serverId, body.kind, JSON.stringify(body.params), 'running', '', req.user!, now());
      db.audit(req.user!, 'action-start', { runId, ...p });
      if (incidentId) engine.timeline(incidentId, 'action', `Started: ${p.title}`, req.user!);

      const outcome = await execute(p, ctx);
      if (outcome.isolation !== undefined) engine.setIsolation(body.serverId, outcome.isolation);
      db.run('UPDATE action_runs SET status = ?, output = ?, finished_at = ? WHERE id = ?', outcome.ok ? 'succeeded' : 'failed', outcome.output, now(), runId);
      db.audit(req.user!, 'action-end', { runId, ok: outcome.ok });
      if (incidentId) {
        engine.timeline(incidentId, 'action', `${outcome.ok ? 'Done' : 'FAILED'}: ${p.title}`, req.user!);
        if (outcome.ok && (body.kind === 'isolate')) engine.setIncidentStatus(incidentId, 'contained', req.user!, 'server isolated');
      }
      void alerter.send({
        title: `${ctx.server.name}: ${p.title} ${outcome.ok ? 'done' : 'FAILED'}`,
        body: `by ${req.user}`,
        severity: outcome.ok ? 'info' : 'high',
        ...(incidentId ? { incidentId } : {}),
        serverId: body.serverId,
      });
      return rowToRun(db.get('SELECT * FROM action_runs WHERE id = ?', runId)!);
    } catch (e) {
      const msg = (e as Error).message;
      db.run('UPDATE action_runs SET status = ?, output = ?, finished_at = ? WHERE id = ?', 'failed', msg, now(), runId);
      if (incidentId) engine.timeline(incidentId, 'action', `FAILED: ${body.kind}: ${msg}`, req.user!);
      return reply.code(400).send({ error: msg });
    } finally {
      await ctx.connector.close();
    }
  });

  app.get<{ Querystring: { serverId?: string } }>('/api/actions', async (req) =>
    db.all('SELECT * FROM action_runs WHERE (? IS NULL OR server_id = ?) ORDER BY started_at DESC LIMIT 100', req.query.serverId ?? null, req.query.serverId ?? null).map(rowToRun),
  );

  // ------------------------------------------------------------------ push
  app.post('/api/push/subscribe', async (req) => {
    const sub = z.object({ endpoint: z.string().url(), keys: z.object({ p256dh: z.string(), auth: z.string() }) }).passthrough().parse(req.body);
    db.run('INSERT INTO push_subscriptions (endpoint, data, created_at) VALUES (?, ?, ?) ON CONFLICT(endpoint) DO UPDATE SET data = excluded.data', sub.endpoint, JSON.stringify(sub), now());
    return { ok: true };
  });

  // Test goes through report() so it reaches every channel, CallMeBot included (alerts below CALLMEBOT_MIN_SEVERITY skip it).
  app.post('/api/push/test', async (req) => alerter.report('Redroom test alert', `Sent by ${req.user}. If you see this, alerts work.`));

  app.get('/api/audit', async () => db.all('SELECT at, actor, event, detail FROM audit ORDER BY at DESC LIMIT 200'));
}

const TEST_SCRIPT = `echo "hostname=$(hostname)"; echo "user=$(id -un)"; if [ "$(id -u)" = 0 ] || sudo -n true 2>/dev/null; then echo root=yes; else echo root=no; fi`;

async function testConnection(s: ServerConfig): Promise<ConnectionTest> {
  const c = connectorFor(s);
  const hostKey = () => (c instanceof SshConnector && c.seenHostKey ? { hostKeySha256: c.seenHostKey } : {});
  try {
    const r = await c.exec(TEST_SCRIPT, { timeoutMs: 30000 });
    const kv = Object.fromEntries(r.stdout.split('\n').map((l) => l.split('=')).filter((p) => p.length === 2) as [string, string][]);
    if (r.code !== 0 || !kv.hostname) return { ok: false, error: (r.stderr || r.stdout || `exit ${r.code}`).slice(0, 500), ...hostKey() };
    return { ok: true, hostname: kv.hostname, user: kv.user ?? '', root: kv.root === 'yes', ...hostKey() };
  } catch (e) {
    const pinned = s.connector.type === 'ssh' ? s.connector.hostKeySha256 : undefined;
    const seen = c instanceof SshConnector ? c.seenHostKey : null;
    const msg = pinned && seen && seen !== pinned ? `host key changed: pinned ${pinned}, server sent ${seen}` : (e as Error).message;
    return { ok: false, error: msg.slice(0, 500), ...hostKey() };
  } finally {
    await c.close();
  }
}

function rowToRun(r: Record<string, unknown>): ActionRun {
  return {
    id: String(r.id), incidentId: (r.incident_id as string | null) ?? null, serverId: String(r.server_id), kind: r.kind as ActionKind,
    params: JSON.parse(String(r.params)), status: r.status as ActionRun['status'], output: String(r.output), actor: String(r.actor),
    startedAt: String(r.started_at), finishedAt: (r.finished_at as string | null) ?? null,
  };
}
