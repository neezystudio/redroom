import { SEVERITY_RANK, ATTACKS, type Incident, type Finding, type Severity, type AttackKind, type ServerSummary, type TimelineEntry } from '@redroom/shared';
import type { ServerConfig, Env } from './config.js';
import { id, now, type Db } from './db.js';
import { connectorFor } from './connectors/index.js';
import { buildProbe, parseProbe, watchList, type Snapshot } from './collectors/probe.js';
import { detect, type Detected } from './detectors/index.js';
import { adoptNewWatches } from './detectors/files.js';
import type { Repos } from './repos.js';
import type { Alerter } from './alerts/index.js';
import { buildAnalysisInput, type Analyst, type AiEnv, type AnalysisResult } from './ai/index.js';
import type { IsolationRecord } from './actions/index.js';
import type { ServerRegistry } from './servers.js';

interface FindingRow {
  id: string; server_id: string; incident_id: string | null; kind: string; severity: string; title: string; detail: string;
  evidence: string; fingerprint: string; first_seen: string; last_seen: string; active: number;
}
interface IncidentRow {
  id: string; server_id: string; status: string; severity: string; kinds: string; title: string; opened_at: string; updated_at: string;
}

export interface ScanResult {
  /** Findings on this scan (new and still present). */
  findings: number;
  incidentId: string | null;
  status: 'ok' | 'warning' | 'incident' | 'unreachable' | 'busy';
  error: string | null;
}

export class Engine {
  private scanning = new Set<string>();

  constructor(
    private readonly env: Env,
    private readonly db: Db,
    private readonly registry: ServerRegistry,
    private readonly repos: Repos,
    private readonly alerter: Alerter,
    private readonly analyst: Analyst | null,
    private readonly ai: AiEnv,
  ) {}

  get servers(): ServerConfig[] {
    return this.registry.all();
  }

  server(serverId: string): ServerConfig {
    const s = this.servers.find((x) => x.id === serverId);
    if (!s) throw new Error(`unknown server ${serverId}`);
    return s;
  }

  // ---------------------------------------------------------------------------------- scanning

  async scanAll(): Promise<void> {
    await this.repos.syncAll();
    // Small fleets: scan a few at a time so one slow server does not hold up the rest.
    const queue = [...this.servers];
    const workers = Array.from({ length: Math.min(4, queue.length) }, async () => {
      for (let s = queue.shift(); s; s = queue.shift()) {
        await this.scan(s.id).catch((e) => this.db.audit('redroom', 'scan-error', { server: s!.id, error: String(e) }));
      }
    });
    await Promise.all(workers);
  }

  async scan(serverId: string): Promise<ScanResult> {
    if (this.scanning.has(serverId)) return { findings: 0, incidentId: null, status: 'busy', error: null };
    this.scanning.add(serverId);
    const server = this.server(serverId);
    const connector = connectorFor(server);
    try {
      let snapshot: Snapshot | null = null;
      let reachable = true;
      let reason: string | undefined;
      try {
        const r = await connector.exec(buildProbe(server), { timeoutMs: 120000 });
        if (!r.stdout.includes('@@REDROOM end')) throw new Error(`probe incomplete (exit ${r.code}): ${r.stderr.slice(0, 300)}`);
        snapshot = parseProbe(r.stdout);
        snapshot.watched = watchList(server);
      } catch (e) {
        reachable = false;
        reason = (e as Error).message.slice(0, 300);
      }
      if (snapshot) snapshot.health = await this.healthChecks(server);

      const deployedCommitInRepo: Record<string, boolean | null> = {};
      for (const d of snapshot?.deployments ?? []) {
        const cfg = server.deployments.find((x) => x.path === d.path);
        deployedCommitInRepo[d.path] = cfg && d.head ? await this.repos.containsCommit(cfg.repo, d.head, cfg.branch) : null;
      }

      let baseline = this.baseline(serverId);
      // File watching added to an existing baseline (upgrade, or new watchFiles): current state of the new files is normal.
      const adopted = baseline && snapshot ? adoptNewWatches(baseline, snapshot) : null;
      if (adopted) {
        this.setBaseline(serverId, adopted, 'watch-files');
        baseline = adopted;
      }
      const detected = detect({ server, snapshot: snapshot ?? emptySnapshot(), baseline, deployedCommitInRepo, reachable, unreachableReason: reason });

      if (snapshot) {
        this.db.run('INSERT INTO snapshots (id, server_id, taken_at, ok, data) VALUES (?, ?, ?, ?, ?)', id(), serverId, snapshot.takenAt, 1, JSON.stringify(snapshot));
        this.db.run("DELETE FROM snapshots WHERE server_id = ? AND taken_at < datetime('now', '-14 days')", serverId);
        // The first good scan becomes the baseline. Later changes need a human ("accept as baseline").
        if (!baseline) this.setBaseline(serverId, snapshot, 'first-scan');
      }

      const incidentId = await this.record(server, detected, snapshot);

      // Known-good: deployed commits on a scan with nothing worse than "low".
      const worst = Math.max(-1, ...detected.map((d) => SEVERITY_RANK[d.severity]));
      if (snapshot && worst < SEVERITY_RANK.medium) {
        for (const d of snapshot.deployments) {
          if (d.head && d.dirty.length === 0 && deployedCommitInRepo[d.path] !== false) {
            this.db.run('INSERT OR IGNORE INTO known_good (server_id, deploy_path, commit_sha, marked_at, source) VALUES (?, ?, ?, ?, ?)', serverId, d.path, d.head, now(), 'clean-scan');
          }
        }
      }

      const status = !reachable ? 'unreachable' : incidentId ? 'incident' : worst >= SEVERITY_RANK.low ? 'warning' : 'ok';
      const deployed = Object.fromEntries((snapshot?.deployments ?? []).map((d) => [d.path, d.head]));
      this.db.run(
        `INSERT INTO server_state (server_id, last_scan_at, status, error, deployed) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(server_id) DO UPDATE SET last_scan_at = excluded.last_scan_at, status = excluded.status, error = excluded.error,
           deployed = CASE WHEN excluded.deployed = '{}' THEN server_state.deployed ELSE excluded.deployed END`,
        serverId, now(), status, reason ?? null, JSON.stringify(deployed),
      );
      return { findings: detected.length, incidentId, status, error: reason ?? null };
    } finally {
      await connector.close().catch(() => undefined);
      this.scanning.delete(serverId);
    }
  }

  private async healthChecks(server: ServerConfig): Promise<Snapshot['health']> {
    return Promise.all(
      server.healthChecks.map(async (h) => {
        const t0 = Date.now();
        try {
          const res = await fetch(h.url, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(h.timeoutMs) });
          return { url: h.url, status: res.status, ok: res.status === h.expectStatus, ms: Date.now() - t0 };
        } catch (e) {
          return { url: h.url, status: null, ok: false, ms: Date.now() - t0, error: (e as Error).message.slice(0, 200) };
        }
      }),
    );
  }

  // ---------------------------------------------------------------------------------- findings -> incidents

  /** Stores findings, groups them into the server's open incident, sends alerts. Returns the open incident id. */
  private async record(server: ServerConfig, detected: Detected[], snapshot: Snapshot | null): Promise<string | null> {
    const t = now();
    const active = this.db.all<FindingRow>('SELECT * FROM findings WHERE server_id = ? AND active = 1', server.id);
    const byFp = new Map(active.map((f) => [f.fingerprint, f]));
    const seen = new Set<string>();
    const fresh: Detected[] = [];

    let incident = this.db.get<IncidentRow>("SELECT * FROM incidents WHERE server_id = ? AND status IN ('open', 'contained') ORDER BY opened_at DESC LIMIT 1", server.id);
    const before = incident ? (incident.severity as Severity) : null;

    this.db.tx(() => {
      for (const d of detected) {
        seen.add(d.fingerprint);
        const existing = byFp.get(d.fingerprint);
        if (existing) {
          this.db.run('UPDATE findings SET last_seen = ?, severity = ?, title = ?, detail = ?, evidence = ? WHERE id = ?', t, d.severity, d.title, d.detail, JSON.stringify(d.evidence), existing.id);
          continue;
        }
        fresh.push(d);
        let incidentId: string | null = null;
        if (d.severity !== 'info') {
          if (!incident) {
            incident = { id: id(), server_id: server.id, status: 'open', severity: d.severity, kinds: '[]', title: d.title, opened_at: t, updated_at: t };
            this.db.run('INSERT INTO incidents (id, server_id, status, severity, kinds, title, opened_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
              incident.id, server.id, 'open', d.severity, '[]', d.title, t, t);
            this.timeline(incident.id, 'status', `Incident opened on ${server.name}`);
          }
          incidentId = incident.id;
          this.timeline(incident.id, 'finding', `${d.severity.toUpperCase()}: ${d.title}`);
        }
        this.db.run(
          'INSERT INTO findings (id, server_id, incident_id, kind, severity, title, detail, evidence, fingerprint, first_seen, last_seen, active) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)',
          id(), server.id, incidentId, d.kind, d.severity, d.title, d.detail, JSON.stringify(d.evidence), d.fingerprint, t, t,
        );
      }
      for (const f of active) {
        if (!seen.has(f.fingerprint)) {
          this.db.run('UPDATE findings SET active = 0 WHERE id = ?', f.id);
          if (f.incident_id) this.timeline(f.incident_id, 'finding', `No longer seen: ${f.title}`);
        }
      }
      if (incident) this.refreshIncident(incident.id);
    });

    if (!incident) return null;
    const after = this.db.get<IncidentRow>('SELECT * FROM incidents WHERE id = ?', (incident as IncidentRow).id)!;
    const opened = before === null && fresh.some((f) => f.severity !== 'info');
    const escalated = before !== null && SEVERITY_RANK[after.severity as Severity] > SEVERITY_RANK[before];
    const urgentNew = fresh.filter((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK.high);

    if (opened || escalated || urgentNew.length > 0) {
      const top = [...fresh].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])[0];
      const kind = top ? ATTACKS[top.kind].title : after.title;
      const results = await this.alerter.send({
        title: `${server.name}: ${opened ? 'new incident' : escalated ? `escalated to ${after.severity}` : 'new finding'} (${kind})`,
        body: fresh.slice(0, 4).map((f) => `• ${f.title}`).join('\n') || after.title,
        severity: after.severity as Severity,
        incidentId: after.id,
        serverId: server.id,
      });
      this.timeline(after.id, 'alert', `Alert sent: ${Object.entries(results).map(([k, v]) => `${k} ${v}`).join(', ') || 'no channels configured'}`);
      if (this.analyst && this.ai.autoAnalyze && SEVERITY_RANK[after.severity as Severity] >= SEVERITY_RANK.high) {
        void this.analyze(after.id).catch(() => undefined);
      }
    }
    void snapshot;
    return after.id;
  }

  private refreshIncident(incidentId: string): void {
    const fs = this.db.all<FindingRow>('SELECT * FROM findings WHERE incident_id = ?', incidentId);
    const activeFs = fs.filter((f) => f.active === 1);
    const pool = activeFs.length > 0 ? activeFs : fs;
    const top = [...pool].sort((a, b) => SEVERITY_RANK[b.severity as Severity] - SEVERITY_RANK[a.severity as Severity])[0];
    const kinds = [...new Set(fs.map((f) => f.kind))];
    const inc = this.db.get<IncidentRow>('SELECT * FROM incidents WHERE id = ?', incidentId)!;
    // Severity never drops automatically while the incident is open: a quiet attacker is still an attacker.
    const sev = top && SEVERITY_RANK[top.severity as Severity] > SEVERITY_RANK[inc.severity as Severity] ? top.severity : inc.severity;
    this.db.run('UPDATE incidents SET severity = ?, kinds = ?, title = ?, updated_at = ? WHERE id = ?', sev, JSON.stringify(kinds), top?.title ?? inc.title, now(), incidentId);
  }

  timeline(incidentId: string, type: TimelineEntry['type'], text: string, actor?: string): void {
    this.db.run('INSERT INTO timeline (id, incident_id, at, type, text, actor) VALUES (?, ?, ?, ?, ?, ?)', id(), incidentId, now(), type, text, actor ?? null);
  }

  // ---------------------------------------------------------------------------------- AI

  async analyze(incidentId: string, actor = 'redroom'): Promise<AnalysisResult> {
    if (!this.analyst) throw new Error('No AI provider configured (set AI_PROVIDER)');
    const inc = this.incident(incidentId);
    const server = this.server(inc.serverId);
    const snap = this.latestSnapshot(inc.serverId);
    const actions = this.db
      .all<{ kind: string; status: string; started_at: string }>('SELECT kind, status, started_at FROM action_runs WHERE incident_id = ? ORDER BY started_at DESC LIMIT 20', incidentId)
      .map((a) => ({ kind: a.kind, status: a.status, at: a.started_at }));
    const input = buildAnalysisInput(
      inc,
      { name: server.name, tags: server.tags, connector: server.connector.type, deployments: server.deployments.map((d) => ({ path: d.path, repo: d.repo, branch: d.branch })) },
      snap,
      actions,
      { ips: this.ai.redactIps },
    );
    try {
      const result = await this.analyst.analyze(input);
      this.db.run('INSERT INTO ai_analyses (id, incident_id, at, provider, model, data, error) VALUES (?, ?, ?, ?, ?, ?, NULL)', id(), incidentId, now(), result.provider, result.model, JSON.stringify(result.analysis));
      this.timeline(incidentId, 'note', `AI (${result.provider}/${result.model}): ${result.analysis.attackKind}, confidence ${Math.round(result.analysis.confidence * 100)}%. ${result.analysis.summary}`, actor);
      return result;
    } catch (e) {
      this.db.run('INSERT INTO ai_analyses (id, incident_id, at, provider, model, data, error) VALUES (?, ?, ?, ?, ?, NULL, ?)', id(), incidentId, now(), this.analyst.provider, this.analyst.model, String((e as Error).message).slice(0, 500));
      throw e;
    }
  }

  analyses(incidentId: string): { at: string; provider: string; model: string; analysis: unknown; error: string | null }[] {
    return this.db
      .all<{ at: string; provider: string; model: string; data: string | null; error: string | null }>('SELECT at, provider, model, data, error FROM ai_analyses WHERE incident_id = ? ORDER BY at DESC LIMIT 10', incidentId)
      .map((r) => ({ at: r.at, provider: r.provider, model: r.model, analysis: r.data ? JSON.parse(r.data) : null, error: r.error }));
  }

  // ---------------------------------------------------------------------------------- reads

  baseline(serverId: string): Snapshot | null {
    const r = this.db.get<{ data: string }>('SELECT data FROM baselines WHERE server_id = ?', serverId);
    return r ? (JSON.parse(r.data) as Snapshot) : null;
  }

  setBaseline(serverId: string, snapshot: Snapshot, by: string): void {
    this.db.run(
      'INSERT INTO baselines (server_id, data, updated_at, updated_by) VALUES (?, ?, ?, ?) ON CONFLICT(server_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at, updated_by = excluded.updated_by',
      serverId, JSON.stringify(snapshot), now(), by,
    );
    this.db.audit(by, 'baseline', { serverId, takenAt: snapshot.takenAt });
  }

  latestSnapshot(serverId: string): Snapshot | null {
    const r = this.db.get<{ data: string }>('SELECT data FROM snapshots WHERE server_id = ? ORDER BY taken_at DESC LIMIT 1', serverId);
    return r ? (JSON.parse(r.data) as Snapshot) : null;
  }

  isolation(serverId: string): IsolationRecord | null {
    const r = this.db.get<{ isolation: string | null }>('SELECT isolation FROM server_state WHERE server_id = ?', serverId);
    return r?.isolation ? (JSON.parse(r.isolation) as IsolationRecord) : null;
  }

  setIsolation(serverId: string, iso: IsolationRecord | null): void {
    this.db.run(
      `INSERT INTO server_state (server_id, isolation) VALUES (?, ?) ON CONFLICT(server_id) DO UPDATE SET isolation = excluded.isolation`,
      serverId, iso ? JSON.stringify(iso) : null,
    );
  }

  knownGood(serverId: string): Record<string, string[]> {
    const out: Record<string, string[]> = {};
    for (const r of this.db.all<{ deploy_path: string; commit_sha: string }>('SELECT deploy_path, commit_sha FROM known_good WHERE server_id = ? ORDER BY marked_at DESC', serverId)) {
      (out[r.deploy_path] ??= []).push(r.commit_sha);
    }
    return out;
  }

  summaries(): ServerSummary[] {
    return this.servers.map((s) => {
      const st = this.db.get<{ last_scan_at: string | null; status: string; deployed: string; isolation: string | null }>('SELECT * FROM server_state WHERE server_id = ?', s.id);
      const open = this.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM incidents WHERE server_id = ? AND status IN ('open', 'contained')", s.id)?.n ?? 0;
      const deployed = st ? (JSON.parse(st.deployed) as Record<string, string | null>) : {};
      const firstPath = s.deployments[0]?.path;
      const kg = this.knownGood(s.id);
      return {
        id: s.id,
        name: s.name,
        connector: s.connector.type,
        tags: s.tags,
        status: (st?.status as ServerSummary['status']) ?? 'unknown',
        lastScanAt: st?.last_scan_at ?? null,
        openIncidents: open,
        deployedCommit: firstPath ? deployed[firstPath] ?? null : null,
        knownGoodCommit: firstPath ? kg[firstPath]?.[0] ?? null : null,
        isolated: !!st?.isolation,
        source: this.registry.source(s.id) ?? 'code',
        provider: s.provider ?? null,
      };
    });
  }

  incidents(filter: { status?: string; serverId?: string } = {}): Omit<Incident, 'findings' | 'timeline'>[] {
    const rows = this.db.all<IncidentRow>(
      `SELECT * FROM incidents WHERE (? IS NULL OR status = ?) AND (? IS NULL OR server_id = ?) ORDER BY updated_at DESC LIMIT 200`,
      filter.status ?? null, filter.status ?? null, filter.serverId ?? null, filter.serverId ?? null,
    );
    return rows.map((r) => ({
      id: r.id, serverId: r.server_id, serverName: this.servers.find((s) => s.id === r.server_id)?.name ?? r.server_id,
      status: r.status as Incident['status'], severity: r.severity as Severity, kinds: JSON.parse(r.kinds) as AttackKind[],
      title: r.title, openedAt: r.opened_at, updatedAt: r.updated_at,
    }));
  }

  incident(incidentId: string): Incident {
    const r = this.db.get<IncidentRow>('SELECT * FROM incidents WHERE id = ?', incidentId);
    if (!r) throw new Error('incident not found');
    const findings: Finding[] = this.db.all<FindingRow>('SELECT * FROM findings WHERE incident_id = ? ORDER BY first_seen', incidentId).map((f) => ({
      id: f.id, serverId: f.server_id, kind: f.kind as AttackKind, severity: f.severity as Severity, title: f.title, detail: f.detail,
      evidence: JSON.parse(f.evidence), fingerprint: f.fingerprint, firstSeenAt: f.first_seen, lastSeenAt: f.last_seen,
    }));
    const timeline: TimelineEntry[] = this.db
      .all<{ at: string; type: string; text: string; actor: string | null }>('SELECT at, type, text, actor FROM timeline WHERE incident_id = ? ORDER BY at', incidentId)
      .map((t) => ({ at: t.at, type: t.type as TimelineEntry['type'], text: t.text, ...(t.actor ? { actor: t.actor } : {}) }));
    return {
      id: r.id, serverId: r.server_id, serverName: this.servers.find((s) => s.id === r.server_id)?.name ?? r.server_id,
      status: r.status as Incident['status'], severity: r.severity as Severity, kinds: JSON.parse(r.kinds), title: r.title,
      openedAt: r.opened_at, updatedAt: r.updated_at, findings, timeline,
    };
  }

  setIncidentStatus(incidentId: string, status: Incident['status'], actor: string, note?: string): void {
    this.db.run('UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?', status, now(), incidentId);
    this.timeline(incidentId, 'status', `Status → ${status}${note ? `: ${note}` : ''}`, actor);
    this.db.audit(actor, 'incident-status', { incidentId, status, note });
  }
}

function emptySnapshot(): Snapshot {
  return {
    takenAt: now(), privileged: true, host: { hostname: '', uptimeSince: '', cpus: 1, load1: 0, kernel: '' }, memPercent: null, disks: [],
    failedLogins: [], acceptedLogins: [], keys: [], rootUsers: [], sudoers: [], processes: [], suspiciousProcs: [], listening: [],
    outbound: [], cron: [], deployments: [], uploadScripts: [], webshellHits: [], files: null, health: [],
  };
}
