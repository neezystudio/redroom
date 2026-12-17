import { readFileSync, existsSync, mkdirSync, readdirSync, renameSync, rmdirSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { loadCallMeBot, type CallMeBotConfig } from './alerts/callmebot.js';

const AWS_REGION = /^[a-z]{2}(-[a-z]+)+-\d$/;

const sshConnector = z.object({
  type: z.literal('ssh'),
  host: z.string(),
  port: z.number().int().default(22),
  user: z.string().regex(/^[a-z_][a-z0-9_.-]{0,31}$/i, 'not a valid unix user name'),
  /** Path to a private key on the Redroom host. Never put key material in the config. */
  privateKeyPath: z.string().optional(),
  /** Or: name of a credential stored in Redroom's vault (an SSH key or password added in the app). */
  credential: z.string().optional(),
  /** Pin the host key (SHA256:... as printed by ssh-keygen -lf). Strongly recommended. */
  hostKeySha256: z.string().optional(),
});

const ssmConnector = z.object({
  type: z.literal('ssm'),
  instanceId: z.string().regex(/^i-[0-9a-f]+$/),
  region: z.string().regex(AWS_REGION, 'not an AWS region'),
  /** AWS profile on the Redroom host (~/.aws/config). Blank = default credential chain. */
  profile: z.string().optional(),
  /** Or: name of an AWS access key stored in Redroom's vault. */
  credential: z.string().optional(),
});

/** A file path or a shell glob (`*` only) on the watched server. Left unquoted in the probe so globs expand. */
const WATCH_PATH = /^\/[A-Za-z0-9._@+\/*-]+$/;

const deployment = z.object({
  /** Directory of the deployed app on the server (a git checkout). */
  path: z.string(),
  /** id of an entry in `repos`. */
  repo: z.string(),
  branch: z.string().default('main'),
  /** Unix user that owns the checkout (git commands run as this user). */
  owner: z.string().optional(),
  /** Commands run in `path` after a rollback, e.g. "php artisan config:cache". */
  postRollback: z.array(z.string()).default([]),
  /** Paths (relative to `path`) that are expected to change at runtime and are ignored by tamper checks. */
  ignore: z.array(z.string()).default(['storage/', 'bootstrap/cache/', 'node_modules/', 'vendor/']),
});

export const serverSchema = z.object({
  id: z.string().regex(/^[a-z0-9-]+$/),
  name: z.string(),
  tags: z.array(z.string()).default([]),
  /** Hosting provider id (see PROVIDERS in @redroom/shared), e.g. aws, hetzner, digitalocean. Informational. */
  provider: z.string().optional(),
  connector: z.discriminatedUnion('type', [sshConnector, ssmConnector]),
  /** AWS details for snapshot / network isolation. Optional for non-AWS servers. */
  aws: z
    .object({
      instanceId: z.string().regex(/^i-[0-9a-f]+$/),
      region: z.string().regex(AWS_REGION, 'not an AWS region'),
      profile: z.string().optional(),
      /** Or: name of an AWS access key stored in Redroom's vault. */
      credential: z.string().optional(),
      /** A security group with no inbound rules (and ideally no outbound). Used by "isolate". */
      quarantineSecurityGroupId: z.string().optional(),
    })
    .optional(),
  healthChecks: z
    .array(z.object({ url: z.string().url(), expectStatus: z.number().int().default(200), timeoutMs: z.number().default(8000) }))
    .default([]),
  deployments: z.array(deployment).default([]),
  /** Directories where users upload files; any script file in them is treated as a web shell. */
  uploadDirs: z.array(z.string()).default([]),
  /**
   * Extra files to watch for changes, on top of DEFAULT_WATCH_FILES (passwd, sudoers, sshd_config, PAM,
   * ld.so.preload, systemd units, nginx/apache...). Absolute paths; `*` globs allowed.
   */
  watchFiles: z.array(z.string().regex(WATCH_PATH, 'absolute path; only letters, digits, . _ - @ + / and *')).default([]),
  /** Admin addresses kept open on port 22 when isolating at host level (iptables). */
  adminCidrs: z.array(z.string()).default([]),
  thresholds: z
    .object({
      failedLoginsPerIp: z.number().default(20),
      cpuPercentMiner: z.number().default(80),
      diskPercent: z.number().default(90),
      memPercent: z.number().default(95),
    })
    .prefault({}),
}).superRefine((s, ctx) => {
  if (s.connector.type === 'ssh' && !s.connector.privateKeyPath && !s.connector.credential) {
    ctx.addIssue({ code: 'custom', path: ['connector'], message: 'ssh needs privateKeyPath or credential' });
  }
});

const repoSchema = z.object({
  id: z.string(),
  /** git URL Redroom can read (ssh or https). Redroom only fetches; it never pushes. */
  url: z.string(),
  branch: z.string().default('main'),
  /** Optional ssh key for this repo (GIT_SSH_COMMAND -i ...). */
  sshKeyPath: z.string().optional(),
});

const configSchema = z.object({
  servers: z.array(serverSchema).default([]),
  repos: z.array(repoSchema).default([]),
});

export type ServerConfig = z.infer<typeof serverSchema>;
export type RepoConfig = z.infer<typeof repoSchema>;
export type DeploymentConfig = z.infer<typeof deployment>;

export interface Env {
  port: number;
  host: string;
  publicUrl: string;
  dataDir: string;
  configFile: string;
  adminUser: string;
  adminPasswordHash: string;
  vapid: { publicKey: string; privateKey: string; subject: string } | null;
  slackWebhookUrl: string | null;
  telegram: { token: string; chatId: string } | null;
  genericWebhookUrl: string | null;
  scanIntervalSeconds: number;
  callmebot: CallMeBotConfig;
  /** Only alerts at or above this severity go to CallMeBot (WhatsApp/Messenger/Signal), to stay under its rate limits. */
  callmebotMinSeverity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  /** Hour of day (0-23, server local time) for the daily report; null = no daily report. */
  reportHour: number | null;
}

/**
 * The repository root, where .env lives. This file is apps/server/{src,dist}/config.*, so three levels up.
 * Relative DATA_DIR / CONFIG_FILE resolve against it, not the working directory: `npm start` runs in
 * apps/server, which used to put data and the config lookup there.
 */
export const ROOT = fileURLToPath(new URL('../../../', import.meta.url));

/** Absolute path for a value from .env; relative values are relative to the repository root. */
export function fromRoot(p: string): string {
  return resolve(ROOT, p);
}

/**
 * Where the data directory lives, making sure it is the same one every time.
 * Before relative paths resolved from the repository root, `npm start` (cwd apps/server) put "./data" in
 * apps/server/data. If the data is only there, move it to the new place; if both places have a database,
 * refuse to start rather than silently open an empty one (that would look like 2FA, credentials and
 * history were wiped).
 */
export function settleDataDir(value: string, root = ROOT): { dir: string; moved: string | null } {
  const dir = resolve(root, value);
  if (isAbsolute(value)) return { dir, moved: null };
  const old = resolve(root, 'apps/server', value);
  const oldDb = existsSync(join(old, 'redroom.sqlite'));
  const newDb = existsSync(join(dir, 'redroom.sqlite'));
  if (oldDb && newDb) {
    throw new Error(
      `Two Redroom data directories found:\n  ${dir}\n  ${old} (old location)\n` +
        'Keep the one with your 2FA, credentials and history: move it to the first path (rename the other), ' +
        'or set an absolute DATA_DIR in .env. Redroom will not guess.',
    );
  }
  if (oldDb && !newDb) {
    if (existsSync(dir) && readdirSync(dir).length > 0) {
      throw new Error(`Redroom data is at ${old} (old location), but ${dir} already exists and is not empty. Move one of them aside.`);
    }
    if (existsSync(dir)) rmdirSync(dir);
    mkdirSync(dirname(dir), { recursive: true });
    renameSync(old, dir);
    return { dir, moved: old };
  }
  return { dir, moved: null };
}

export function loadEnv(): Env {
  const e = process.env;
  const { dir: dataDir, moved } = settleDataDir(e.DATA_DIR ?? './data');
  if (moved) console.warn(`[redroom] Moved the data directory from ${moved} to ${dataDir} (relative paths now start at the repository root).`);
  const oldConfig = resolve(ROOT, 'apps/server', e.CONFIG_FILE ?? './redroom.config.json');
  if (!isAbsolute(e.CONFIG_FILE ?? '.') && existsSync(oldConfig) && !existsSync(fromRoot(e.CONFIG_FILE ?? './redroom.config.json'))) {
    console.warn(`[redroom] Found a config at ${oldConfig}; Redroom now reads ${fromRoot(e.CONFIG_FILE ?? './redroom.config.json')}. Move it there.`);
  }
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const vapid =
    e.VAPID_PUBLIC_KEY && e.VAPID_PRIVATE_KEY
      ? { publicKey: e.VAPID_PUBLIC_KEY, privateKey: e.VAPID_PRIVATE_KEY, subject: e.VAPID_SUBJECT ?? 'mailto:admin@localhost' }
      : null;
  return {
    port: Number(e.PORT ?? 7341),
    host: e.HOST ?? '127.0.0.1',
    publicUrl: (e.PUBLIC_URL ?? 'http://localhost:7341').replace(/\/$/, ''),
    dataDir,
    configFile: fromRoot(e.CONFIG_FILE ?? './redroom.config.json'),
    adminUser: e.ADMIN_USER ?? 'admin',
    adminPasswordHash: e.ADMIN_PASSWORD_HASH ?? '',
    vapid,
    slackWebhookUrl: e.SLACK_WEBHOOK_URL || null,
    telegram: e.TELEGRAM_BOT_TOKEN && e.TELEGRAM_CHAT_ID ? { token: e.TELEGRAM_BOT_TOKEN, chatId: e.TELEGRAM_CHAT_ID } : null,
    genericWebhookUrl: e.GENERIC_WEBHOOK_URL || null,
    scanIntervalSeconds: Math.max(30, Number(e.SCAN_INTERVAL_SECONDS ?? 300)),
    callmebot: loadCallMeBot(e),
    callmebotMinSeverity: (['info', 'low', 'medium', 'high', 'critical'].includes(e.CALLMEBOT_MIN_SEVERITY ?? '') ? e.CALLMEBOT_MIN_SEVERITY : 'medium') as Env['callmebotMinSeverity'],
    reportHour: e.REPORT_HOUR === undefined || e.REPORT_HOUR === '' ? 8 : e.REPORT_HOUR === 'off' ? null : Math.min(23, Math.max(0, Number(e.REPORT_HOUR))),
  };
}

/**
 * Like loadConfig, but a broken file does not stop Redroom: it starts with the servers added in the app and
 * reports the problem (in the log and on the overview), so you can still log in and fix it.
 */
export function loadConfigSafe(file: string): { config: z.infer<typeof configSchema>; error: string | null } {
  try {
    return { config: loadConfig(file), error: null };
  } catch (e) {
    const msg = e instanceof z.ZodError ? z.prettifyError(e) : (e as Error).message;
    return { config: { servers: [], repos: [] }, error: `${file}: ${msg}` };
  }
}

export function loadConfig(file: string): z.infer<typeof configSchema> {
  if (!existsSync(file)) {
    return { servers: [], repos: [] };
  }
  const raw = JSON.parse(readFileSync(file, 'utf8'));
  const parsed = configSchema.parse(raw);
  const repoIds = new Set(parsed.repos.map((r) => r.id));
  for (const s of parsed.servers) {
    for (const d of s.deployments) {
      if (!repoIds.has(d.repo)) throw new Error(`server ${s.id}: deployment repo "${d.repo}" is not in repos`);
    }
  }
  return parsed;
}
