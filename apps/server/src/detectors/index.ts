import type { AttackKind, Severity } from '@redroom/shared';
import type { ServerConfig } from '../config.js';
import { hostOf, portOf, type Snapshot } from '../collectors/probe.js';
import { detectFiles } from './files.js';

export interface Detected {
  kind: AttackKind;
  severity: Severity;
  title: string;
  detail: string;
  evidence: Record<string, string | number | boolean | null>;
  fingerprint: string;
}

export interface DetectContext {
  server: ServerConfig;
  snapshot: Snapshot;
  /** Accepted "normal" state. null on the very first scan (then only baseline-free rules run). */
  baseline: Snapshot | null;
  /** For each deployment path: is the deployed commit present in the repo's branch history? null = unknown. */
  deployedCommitInRepo: Record<string, boolean | null>;
  reachable: boolean;
  unreachableReason?: string;
}

const MINER_NAMES = /\b(xmrig|xmr-stak|kinsing|kdevtmpfsi|minerd|cpuminer|ethminer|nbminer|t-rex|lolminer|phoenixminer|srbminer|cryptonight)\b/i;
const REVERSE_SHELL = /\/dev\/(tcp|udp)\/|\bnc(at)?\b.*\s-e\s|socat .*exec|python[0-9.]* -c .*socket|perl -e .*socket|php -r .*fsockopen|\bbash -i\b|\bsh -i\b/;
const DOWNLOAD_EXEC = /(curl|wget|fetch)\b[^|;]*\|\s*(ba)?sh|base64\s+(-d|--decode)|\becho\s+[A-Za-z0-9+/=]{40,}|\/tmp\/\.[^/\s]+|\/dev\/shm\//;
/** Ports used by mining pools and common C2 / RAT defaults. */
const SUSPICIOUS_PORTS = new Set([3333, 4444, 5555, 6666, 7777, 8888, 9999, 14433, 14444, 45560, 45700, 1337, 31337, 6667]);
const PRIVATE = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1$|fe80:|fc|fd)/i;

export function detect(ctx: DetectContext): Detected[] {
  const out: Detected[] = [];
  const { server, snapshot: s, baseline: b } = ctx;

  if (!ctx.reachable) {
    out.push({
      kind: 'outage', severity: 'high', title: `${server.name} is unreachable`,
      detail: ctx.unreachableReason ?? 'The scan could not connect.', evidence: { reason: ctx.unreachableReason ?? null },
      fingerprint: 'outage:unreachable',
    });
    return out;
  }

  // --- health checks
  for (const h of s.health) {
    if (!h.ok) {
      out.push({
        kind: 'outage', severity: 'high', title: `Health check failed: ${h.url}`,
        detail: h.error ?? `Got HTTP ${h.status ?? 'no answer'}.`, evidence: { url: h.url, status: h.status, ms: h.ms },
        fingerprint: `outage:${h.url}`,
      });
    }
  }

  // --- brute force
  for (const f of s.failedLogins) {
    if (f.count >= server.thresholds.failedLoginsPerIp && !PRIVATE.test(f.ip)) {
      out.push({
        kind: 'brute-force', severity: f.count >= server.thresholds.failedLoginsPerIp * 10 ? 'medium' : 'low',
        title: `${f.count} failed SSH logins from ${f.ip}`,
        detail: 'Failed password / invalid user attempts in the last 24 hours.',
        evidence: { ip: f.ip, count: f.count }, fingerprint: `brute-force:${f.ip}`,
      });
    }
  }

  // --- successful logins from a new address (needs baseline)
  if (b) {
    const known = new Set(b.acceptedLogins.map((l) => l.ip));
    for (const l of s.acceptedLogins) {
      if (known.has(l.ip) || PRIVATE.test(l.ip)) continue;
      const alsoFailed = s.failedLogins.find((f) => f.ip === l.ip);
      out.push({
        kind: 'suspicious-login',
        severity: alsoFailed && alsoFailed.count >= 5 ? 'critical' : l.user === 'root' ? 'high' : 'medium',
        title: `${l.user} logged in from new address ${l.ip}`,
        detail: alsoFailed
          ? `The same address also failed ${alsoFailed.count} times: a brute force that succeeded.`
          : `Method: ${l.method}. Confirm this was someone on your team.`,
        evidence: { ip: l.ip, user: l.user, method: l.method, count: l.count },
        fingerprint: `suspicious-login:${l.user}:${l.ip}`,
      });
    }
  }

  // --- authorized_keys
  if (b) {
    const known = new Set(b.keys.map((k) => `${k.user}|${k.fingerprint}`));
    for (const k of s.keys) {
      if (known.has(`${k.user}|${k.fingerprint}`)) continue;
      out.push({
        kind: 'unauthorized-key', severity: k.user === 'root' ? 'critical' : 'high',
        title: `New SSH key for ${k.user}: ${k.comment || k.fingerprint}`,
        detail: `Fingerprint ${k.fingerprint}. Not in the baseline.`,
        evidence: { user: k.user, fingerprint: k.fingerprint, comment: k.comment },
        fingerprint: `unauthorized-key:${k.user}:${k.fingerprint}`,
      });
    }
  }

  // --- root / sudo users
  if (b) {
    for (const u of s.rootUsers.filter((u) => !b.rootUsers.includes(u))) {
      out.push({
        kind: 'privilege-escalation', severity: 'critical', title: `New uid 0 user: ${u}`,
        detail: 'A second root account is a classic backdoor.', evidence: { user: u }, fingerprint: `privesc:root:${u}`,
      });
    }
    for (const u of s.sudoers.filter((u) => !b.sudoers.includes(u))) {
      out.push({
        kind: 'privilege-escalation', severity: 'high', title: `New sudo user: ${u}`,
        detail: 'Added to sudo/wheel/admin since the baseline.', evidence: { user: u }, fingerprint: `privesc:sudo:${u}`,
      });
    }
  }

  // --- reverse shells and miners (by command line)
  for (const p of s.suspiciousProcs) {
    if (REVERSE_SHELL.test(p.args)) {
      out.push({
        kind: 'reverse-shell', severity: 'critical', title: `Reverse shell (pid ${p.pid}, ${p.user})`,
        detail: p.args, evidence: { pid: p.pid, user: p.user, args: p.args.slice(0, 200) },
        fingerprint: `reverse-shell:${p.user}:${p.args.slice(0, 80)}`,
      });
    } else if (MINER_NAMES.test(p.args) || /stratum\+tcp/.test(p.args)) {
      out.push({
        kind: 'cryptominer', severity: 'critical', title: `Cryptominer (pid ${p.pid}, ${p.user})`,
        detail: p.args, evidence: { pid: p.pid, user: p.user, args: p.args.slice(0, 200) },
        fingerprint: `cryptominer:${p.user}:${p.args.slice(0, 80)}`,
      });
    }
  }
  // Sustained high CPU from a process running out of /tmp, /dev/shm or a hidden path.
  for (const p of s.processes) {
    const odd = /(^|\s)(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|\S*\/\.[^/\s]+\/)/.test(p.args);
    if (p.cpu >= server.thresholds.cpuPercentMiner && p.etimes > 600 && (odd || MINER_NAMES.test(p.comm))) {
      out.push({
        kind: 'cryptominer', severity: 'high', title: `High CPU from ${p.comm} (pid ${p.pid}) in a temp/hidden path`,
        detail: `${p.cpu}% CPU for ${Math.round(p.etimes / 60)} min: ${p.args}`,
        evidence: { pid: p.pid, user: p.user, cpu: p.cpu, args: p.args.slice(0, 200) },
        fingerprint: `cryptominer:cpu:${p.comm}:${p.args.slice(0, 60)}`,
      });
    }
  }

  // --- cron persistence
  const knownCron = new Set((b?.cron ?? []).map((c) => `${c.source}|${c.line}`));
  for (const c of s.cron) {
    const isNew = b ? !knownCron.has(`${c.source}|${c.line}`) : false;
    if (DOWNLOAD_EXEC.test(c.line)) {
      out.push({
        kind: 'persistence', severity: isNew || !b ? 'critical' : 'high',
        title: `Cron job downloads or decodes code (${c.source})`, detail: c.line,
        evidence: { source: c.source, line: c.line.slice(0, 200), isNew }, fingerprint: `persistence:${c.source}:${c.line.slice(0, 80)}`,
      });
    } else if (isNew) {
      out.push({
        kind: 'persistence', severity: 'low', title: `New cron entry (${c.source})`, detail: c.line,
        evidence: { source: c.source, line: c.line.slice(0, 200), isNew }, fingerprint: `persistence:new:${c.source}:${c.line.slice(0, 80)}`,
      });
    }
  }

  // --- listening ports
  if (b) {
    const key = (l: { proto: string; local: string; process: string }) => `${l.proto}|${portOf(l.local)}|${l.process}`;
    const known = new Set(b.listening.map(key));
    for (const l of s.listening) {
      if (known.has(key(l))) continue;
      const publicBind = !/^(127\.|\[::1\]|localhost)/.test(l.local);
      if (!publicBind) continue;
      out.push({
        kind: 'backdoor-listener', severity: SUSPICIOUS_PORTS.has(portOf(l.local) ?? -1) ? 'critical' : 'medium',
        title: `New listening port ${l.local} (${l.process || 'unknown process'})`,
        detail: `${l.proto} socket not in the baseline.`,
        evidence: { proto: l.proto, local: l.local, process: l.process, port: portOf(l.local) },
        fingerprint: `listener:${key(l)}`,
      });
    }
  }

  // --- outbound to suspicious ports
  for (const o of s.outbound) {
    const port = portOf(o.peer);
    const host = hostOf(o.peer);
    if (port !== null && SUSPICIOUS_PORTS.has(port) && !PRIVATE.test(host)) {
      out.push({
        kind: 'c2-traffic', severity: 'high', title: `Outbound connection to ${o.peer} (${o.process || 'unknown'})`,
        detail: `Port ${port} is common for mining pools and C2 servers.`,
        evidence: { ip: host, port, process: o.process }, fingerprint: `c2:${host}:${port}`,
      });
    }
  }

  // --- code tampering + web shells
  for (const d of s.deployments) {
    const cfg = server.deployments.find((x) => x.path === d.path);
    if (!cfg) continue;
    if (d.head === null) {
      out.push({
        kind: 'code-tampering', severity: 'high', title: `Deployment at ${d.path} is not a readable git checkout`,
        detail: 'Missing directory or .git. Redroom cannot verify the code.', evidence: { path: d.path }, fingerprint: `tamper:nogit:${d.path}`,
      });
      continue;
    }
    const changed = d.dirty
      .map((line) => {
        const m = /^(.{2}) (.+)$/.exec(line);
        const file = (m?.[2] ?? line).replace(/^"|"$/g, '');
        return { status: (m?.[1] ?? '??').trim(), file: file.includes(' -> ') ? file.split(' -> ').pop()! : file };
      })
      .filter((c) => !cfg.ignore.some((ig) => c.file.startsWith(ig)));
    if (changed.length > 0) {
      const scripts = changed.filter((c) => /\.(php|phtml|phar|js|py|sh|pl)$/i.test(c.file));
      out.push({
        kind: 'code-tampering', severity: scripts.length > 0 ? 'critical' : 'medium',
        title: `${changed.length} file(s) changed on the server at ${d.path}`,
        detail: changed.slice(0, 15).map((c) => `${c.status} ${c.file}`).join('\n'),
        evidence: { path: d.path, head: d.head, files: changed.slice(0, 30).map((c) => c.file).join(','), scripts: scripts.length },
        fingerprint: `tamper:dirty:${d.path}:${changed.map((c) => c.file).sort().join(',').slice(0, 200)}`,
      });
    }
    if (ctx.deployedCommitInRepo[d.path] === false) {
      out.push({
        kind: 'code-tampering', severity: 'high', title: `Deployed commit ${d.head.slice(0, 9)} is not in ${cfg.repo}/${cfg.branch}`,
        detail: 'The server runs code that the repository does not know. Someone deployed by hand, or history was rewritten.',
        evidence: { path: d.path, head: d.head, repo: cfg.repo, branch: cfg.branch }, fingerprint: `tamper:unknown-commit:${d.path}:${d.head}`,
      });
    }
  }
  for (const f of s.uploadScripts) {
    out.push({
      kind: 'web-shell', severity: 'critical', title: `Script file in an upload folder: ${f}`,
      detail: 'Upload folders should only hold data. A script here can usually be run through the website.',
      evidence: { file: f }, fingerprint: `webshell:upload:${f}`,
    });
  }
  for (const f of s.webshellHits) {
    out.push({
      kind: 'web-shell', severity: 'critical', title: `Web shell pattern in ${f}`,
      detail: 'Recently modified file with eval/base64/system-on-request-input patterns.',
      evidence: { file: f }, fingerprint: `webshell:pattern:${f}`,
    });
  }

  // --- config file integrity
  out.push(...detectFiles(s, b));

  // --- resources
  for (const d of s.disks) {
    if (d.percent >= server.thresholds.diskPercent) {
      out.push({
        kind: 'resource-exhaustion', severity: d.percent >= 98 ? 'high' : 'medium', title: `Disk ${d.mount} at ${d.percent}%`,
        detail: 'Full disks stop databases and logs.', evidence: { mount: d.mount, percent: d.percent }, fingerprint: `disk:${d.mount}`,
      });
    }
  }
  if (s.memPercent !== null && s.memPercent >= server.thresholds.memPercent) {
    out.push({
      kind: 'resource-exhaustion', severity: 'medium', title: `Memory at ${s.memPercent}%`, detail: '',
      evidence: { percent: s.memPercent }, fingerprint: 'mem',
    });
  }
  if (s.host.load1 > s.host.cpus * 4) {
    out.push({
      kind: 'resource-exhaustion', severity: 'medium', title: `Load ${s.host.load1} on ${s.host.cpus} CPU(s)`, detail: '',
      evidence: { load1: s.host.load1, cpus: s.host.cpus }, fingerprint: 'load',
    });
  }

  if (!s.privileged) {
    out.push({
      kind: 'outage', severity: 'info', title: 'Scan ran without root',
      detail: 'Logs, other users\' keys and process owners may be missing. Give the scan user passwordless sudo, or use SSM.',
      evidence: {}, fingerprint: 'unprivileged',
    });
  }

  return dedupe(out);
}

function dedupe(list: Detected[]): Detected[] {
  const seen = new Map<string, Detected>();
  for (const d of list) if (!seen.has(d.fingerprint)) seen.set(d.fingerprint, d);
  return [...seen.values()];
}
