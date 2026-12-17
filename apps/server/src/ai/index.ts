import type { Incident } from '@redroom/shared';
import type { Snapshot } from '../collectors/probe.js';
import { AnthropicAnalyst } from './anthropic.js';
import { GeminiAnalyst } from './gemini.js';
import { OpenAICompatibleAnalyst } from './openai-compatible.js';
import type { Analyst, AnalysisInput } from './types.js';

export type { Analyst, Analysis, AnalysisResult } from './types.js';

export interface AiEnv {
  provider: 'anthropic' | 'gemini' | 'openai' | 'none';
  model: string | null;
  anthropicApiKey: string | null;
  geminiApiKey: string | null;
  openaiApiKey: string | null;
  openaiBaseUrl: string;
  autoAnalyze: boolean;
  redactIps: boolean;
}

export function loadAiEnv(e: NodeJS.ProcessEnv = process.env): AiEnv {
  const provider = (e.AI_PROVIDER ?? 'none').toLowerCase();
  if (!['anthropic', 'gemini', 'openai', 'none'].includes(provider)) throw new Error(`AI_PROVIDER must be anthropic, gemini, openai or none (got ${provider})`);
  return {
    provider: provider as AiEnv['provider'],
    model: e.AI_MODEL || null,
    anthropicApiKey: e.ANTHROPIC_API_KEY || null,
    geminiApiKey: e.GEMINI_API_KEY || null,
    openaiApiKey: e.OPENAI_API_KEY || null,
    openaiBaseUrl: e.OPENAI_BASE_URL || 'https://api.openai.com/v1',
    autoAnalyze: (e.AI_AUTO_ANALYZE ?? 'true') === 'true',
    redactIps: e.AI_REDACT_IPS === 'true',
  };
}

export function createAnalyst(ai: AiEnv): Analyst | null {
  switch (ai.provider) {
    case 'anthropic':
      // Without ANTHROPIC_API_KEY the SDK falls back to an `ant auth login` profile.
      return new AnthropicAnalyst(ai.model ?? 'claude-opus-5-5', ai.anthropicApiKey ?? undefined);
    case 'gemini':
      if (!ai.geminiApiKey) throw new Error('AI_PROVIDER=gemini needs GEMINI_API_KEY');
      if (!ai.model) throw new Error('AI_PROVIDER=gemini needs AI_MODEL (a Gemini model id from Google AI Studio)');
      return new GeminiAnalyst(ai.model, ai.geminiApiKey);
    case 'openai':
      if (!ai.model) throw new Error('AI_PROVIDER=openai needs AI_MODEL');
      return new OpenAICompatibleAnalyst(ai.model, ai.openaiBaseUrl, ai.openaiApiKey ?? undefined);
    default:
      return null;
  }
}

// --- redaction -------------------------------------------------------------------------------------

const SECRET_PATTERNS: [RegExp, string][] = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[private key]'],
  [/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, '[aws key id]'],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, '[jwt]'],
  [/\b(sk|pk|rk)-[A-Za-z0-9_-]{16,}\b/g, '[api key]'],
  [/\bgh[pousr]_[A-Za-z0-9]{30,}\b/g, '[github token]'],
  [/\bglpat-[A-Za-z0-9_-]{20,}\b/g, '[gitlab token]'],
  [/\bxox[abpors]-[A-Za-z0-9-]{10,}\b/g, '[slack token]'],
  [/(\/\/[^:/\s]+:)[^@/\s]+@/g, '$1[password]@'],
  [/((?:password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*)("[^"]*"|'[^']*'|\S+)/gi, '$1[redacted]'],
  [/\b[A-Za-z0-9+/]{120,}={0,2}/g, '[long base64]'],
];
const IPV4 = /\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b/g;

export function redact<T>(value: T, opts: { ips: boolean }): T {
  if (typeof value === 'string') {
    let s: string = value;
    for (const [re, rep] of SECRET_PATTERNS) s = s.replace(re, rep);
    if (opts.ips) s = s.replace(IPV4, '$1.$2.x.x');
    return s as T;
  }
  if (Array.isArray(value)) return value.map((v) => redact(v, opts)) as T;
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) out[k] = redact(v, opts);
    return out as T;
  }
  return value;
}

/** Builds the (redacted) payload sent to the AI. Bounded in size; never includes raw logs or file contents. */
export function buildAnalysisInput(
  incident: Incident,
  server: AnalysisInput['server'],
  snapshot: Snapshot | null,
  recentActions: AnalysisInput['recentActions'],
  opts: { ips: boolean },
): AnalysisInput {
  const excerpt = snapshot
    ? {
        takenAt: snapshot.takenAt,
        host: snapshot.host,
        privileged: snapshot.privileged,
        topProcesses: snapshot.processes.slice(0, 10),
        suspiciousProcesses: snapshot.suspiciousProcs,
        failedLoginsTop: snapshot.failedLogins.slice(0, 10),
        acceptedLogins: snapshot.acceptedLogins.slice(0, 15),
        sshKeys: snapshot.keys,
        rootUsers: snapshot.rootUsers,
        sudoers: snapshot.sudoers,
        listening: snapshot.listening.slice(0, 30),
        outbound: snapshot.outbound.slice(0, 20),
        cron: snapshot.cron.slice(0, 20),
        deployments: snapshot.deployments.map((d) => ({ path: d.path, head: d.head, changedFiles: d.dirty.slice(0, 20) })),
        uploadScripts: snapshot.uploadScripts,
        webshellHits: snapshot.webshellHits,
        watchedFiles: (snapshot.files ?? []).slice(0, 60).map((f) => `${f.path} ${f.mode} ${f.owner}`),
      }
    : null;
  return redact(
    {
      server,
      findings: incident.findings.map((f) => ({
        kind: f.kind, severity: f.severity, title: f.title, detail: f.detail.slice(0, 600), evidence: f.evidence, firstSeenAt: f.firstSeenAt,
      })),
      snapshotExcerpt: excerpt,
      recentActions,
    },
    opts,
  );
}
