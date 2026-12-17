import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import fastifyStatic from '@fastify/static';
import { existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfigSafe, loadEnv } from './config.js';
import { Db } from './db.js';
import { Repos } from './repos.js';
import { Alerter } from './alerts/index.js';
import { Engine } from './engine.js';
import { registerRoutes } from './routes.js';
import { createAnalyst, loadAiEnv } from './ai/index.js';
import { dailyReport } from './reports.js';
import { Vault } from './vault.js';
import { ServerRegistry } from './servers.js';
import { useVault } from './connectors/credentials.js';
import { TwoFactor } from './totp.js';

const env = loadEnv();
const { config, error: configError } = loadConfigSafe(env.configFile);
const ai = loadAiEnv();
const db = new Db(env.dataDir);
const vault = new Vault(db, env.dataDir);
useVault(vault);
const twoFactor = new TwoFactor(db, vault);
const registry = new ServerRegistry(db, config.servers, config.repos, vault);
const repos = new Repos(join(env.dataDir, 'repos'), config.repos);
const alerter = new Alerter(env, db);
const analyst = createAnalyst(ai);
const engine = new Engine(env, db, registry, repos, alerter, analyst, ai);

const app = Fastify({ logger: { level: process.env.LOG_LEVEL ?? 'info' }, trustProxy: process.env.TRUST_PROXY === 'true', bodyLimit: 256 * 1024 });
await app.register(cookie);

app.addHook('onSend', async (_req, reply) => {
  reply.header('x-content-type-options', 'nosniff');
  reply.header('referrer-policy', 'no-referrer');
  reply.header('x-frame-options', 'DENY');
  reply.header('content-security-policy', "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'");
});

app.setErrorHandler((error, _req, reply) => {
  const err = error as Error & { statusCode?: number };
  const status = (err as { statusCode?: number }).statusCode ?? (err.name === 'ZodError' ? 400 : 500);
  if (status >= 500) app.log.error(err);
  void reply.code(status).send({ error: status >= 500 ? 'internal error' : err.message });
});

registerRoutes(app, { env, db, engine, repos, alerter, analyst, vault, registry, twoFactor, configError });

app.post('/api/reports/send-now', async (req) => {
  if (!req.user) throw Object.assign(new Error('login required'), { statusCode: 401 });
  const r = dailyReport(engine, db, env.publicUrl);
  return alerter.report(r.title, r.text);
});

// Serve the built PWA.
const here = dirname(fileURLToPath(import.meta.url));
const webDist = join(here, '../../web/dist');
if (existsSync(webDist)) {
  await app.register(fastifyStatic, { root: webDist, wildcard: false });
  app.setNotFoundHandler((req, reply) => {
    if (req.url.startsWith('/api/')) return reply.code(404).send({ error: 'not found' });
    return reply.sendFile('index.html');
  });
}

if (!env.adminPasswordHash) app.log.warn('ADMIN_PASSWORD_HASH is not set: nobody can log in. Run: npm run hash-password -- "<passphrase>"');
if (configError) app.log.error(`redroom.config.json is not valid; starting without its servers until it is fixed.\n${configError}`);
app.log.info(`data: ${env.dataDir} · config: ${env.configFile}`);
if (!process.env.REDROOM_SECRET_KEY) app.log.warn('REDROOM_SECRET_KEY not set: stored credentials are encrypted with data/vault.key, which sits next to the database. Set REDROOM_SECRET_KEY (openssl rand -base64 32) on a real deployment.');
if (!twoFactor.enabled()) app.log.warn('Two-factor login is off: turn it on in Settings.');
if (!env.vapid) app.log.warn('VAPID keys not set: web push alerts are off. Run: npm run vapid');
app.log.info(`AI analyst: ${analyst ? `${analyst.provider} (${analyst.model})` : 'off'}; servers: ${config.servers.length} from config + ${registry.all().length - config.servers.length} added in the app; repos: ${config.repos.length}`);

await app.listen({ port: env.port, host: env.host });

// Scan loop. First run shortly after start, then every SCAN_INTERVAL_SECONDS.
let running = false;
const tick = async () => {
  if (running) return;
  running = true;
  try {
    await engine.scanAll();
  } catch (e) {
    app.log.error(e, 'scan loop failed');
  } finally {
    running = false;
  }
};
setTimeout(tick, 5000);
setInterval(tick, env.scanIntervalSeconds * 1000);

// Daily report at REPORT_HOUR (server local time), once per day even across restarts.
if (env.reportHour !== null) {
  setInterval(() => {
    const d = new Date();
    const today = `${d.getFullYear()}-${d.getMonth() + 1}-${d.getDate()}`;
    if (d.getHours() !== env.reportHour || db.kvGet('daily-report') === today) return;
    db.kvSet('daily-report', today);
    const r = dailyReport(engine, db, env.publicUrl);
    alerter.report(r.title, r.text).catch((e) => app.log.error(e, 'daily report failed'));
  }, 60 * 1000);
}
