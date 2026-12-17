import type { ActionKind, ActionPlan } from '@redroom/shared';
import type { ServerConfig } from '../config.js';
import type { Connector } from '../connectors/index.js';
import { sq } from '../collectors/probe.js';
import * as aws from './aws.js';

/**
 * Response actions. Every action is planned first (a human sees exactly what will run), then executed only
 * after approval. Parameters are validated strictly and shell-quoted; nothing from a server is trusted.
 *
 * Evidence goes to /var/lib/redroom/evidence/<stamp>/ and quarantined files to /var/lib/redroom/quarantine/<stamp>/
 * on the server itself (plus EBS snapshots on AWS), so a cleanup never destroys what an investigation needs.
 */

export interface ActionContext {
  server: ServerConfig;
  connector: Connector;
  /** Current isolation record for the server (set by isolate, cleared by release). */
  isolation: IsolationRecord | null;
  /** Known-good commits per deployment path. */
  knownGood: Record<string, string[]>;
  /** Is a commit on the deployment's repo branch? null = unknown. */
  commitInRepo: (path: string, sha: string) => Promise<boolean | null>;
}

export type IsolationRecord =
  | { mode: 'aws-sg'; previousGroups: string[]; at: string }
  | { mode: 'iptables'; savedRules: string; at: string };

export interface ActionOutcome {
  output: string;
  ok: boolean;
  isolation?: IsolationRecord | null;
}

const IP = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\/(?:3[0-2]|[12]?\d))?$|^[0-9a-fA-F:]{2,39}(?:\/\d{1,3})?$/;
const USER = /^[a-z_][a-z0-9_.-]{0,31}$/;
const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
const SHA = /^[0-9a-f]{40}$/;
const ABS_PATH = /^\/[^\0\n]{1,1000}$/;

function need(params: Record<string, string>, key: string, re: RegExp, label = key): string {
  const v = params[key];
  if (v === undefined || !re.test(v)) throw new Error(`invalid ${label}`);
  return v;
}

const stamp = () => new Date().toISOString().replace(/[:.]/g, '-');

const PRELUDE = `set -euo pipefail
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# Actions run as root (the connector uses sudo -n bash -s). $S stays for clarity and is empty as root.
S=""; if [ "$(id -u)" != 0 ]; then echo "redroom actions need root (passwordless sudo for the SSH user, or SSM)" >&2; exit 4; fi
`;

export async function plan(kind: ActionKind, params: Record<string, string>, ctx: ActionContext): Promise<ActionPlan> {
  const s = ctx.server;
  const base = { kind, serverId: s.id, params, warnings: [] as string[] };
  switch (kind) {
    case 'snapshot': {
      const steps = ['Copy logs, process list, sockets, crontabs, SSH keys and git status of each deployment into /var/lib/redroom/evidence/<time>.tar.gz on the server.'];
      if (s.aws) steps.push(`Create EBS snapshots of every volume of ${s.aws.instanceId} (tagged redroom).`);
      return { ...base, title: 'Preserve evidence', steps, risk: 'low', reversible: true };
    }
    case 'isolate': {
      if (ctx.isolation) throw new Error('server is already isolated');
      if (s.aws?.quarantineSecurityGroupId) {
        return {
          ...base, title: 'Isolate (AWS security group)', risk: 'high', reversible: true,
          steps: [
            `Record the current security groups of ${s.aws.instanceId}.`,
            `Replace them with the quarantine group ${s.aws.quarantineSecurityGroupId} (no inbound).`,
          ],
          warnings: [
            'The website and APIs on this server go offline for users.',
            'SSH stops working. SSM keeps working only if the quarantine group allows outbound HTTPS to AWS (or via VPC endpoints).',
          ],
        };
      }
      if (s.adminCidrs.length === 0) throw new Error('set adminCidrs (or aws.quarantineSecurityGroupId) before host-level isolation, or you will lock yourself out');
      return {
        ...base, title: 'Isolate (host firewall)', risk: 'high', reversible: true,
        steps: [
          'Save the current iptables rules to /var/lib/redroom/iptables-before-isolate-<time>.rules.',
          `Inbound: allow loopback, established connections, and SSH from ${s.adminCidrs.join(', ')}; drop everything else.`,
        ],
        warnings: ['The website and APIs on this server go offline for users.', 'If your address is not in adminCidrs you lose SSH (SSM still works).'],
      };
    }
    case 'release-isolation': {
      if (!ctx.isolation) throw new Error('server is not isolated');
      return {
        ...base, title: 'Release isolation', risk: 'medium', reversible: true,
        steps: ctx.isolation.mode === 'aws-sg'
          ? [`Put back security groups ${ctx.isolation.previousGroups.join(', ')}.`]
          : [`Restore iptables rules from ${ctx.isolation.savedRules}.`],
        warnings: ['Only release after the attacker\'s access is removed and credentials are rotated.'],
      };
    }
    case 'block-ip': {
      const ip = need(params, 'ip', IP, 'IP address');
      if (s.adminCidrs.includes(ip)) throw new Error('refusing to block an admin address');
      return { ...base, title: `Block ${ip}`, risk: 'low', reversible: true, steps: [`iptables -I INPUT -s ${ip} -j DROP (ip6tables for IPv6).`] };
    }
    case 'kill-process': {
      const pid = need(params, 'pid', /^[1-9]\d{0,7}$/, 'pid');
      const expect = params.expect ?? '';
      return {
        ...base, title: `Kill process ${pid}`, risk: 'medium', reversible: false,
        steps: [
          `Check that /proc/${pid}/cmdline still contains "${expect.slice(0, 80)}" (stop if not: the pid may have been reused).`,
          `Copy /proc/${pid}/exe to evidence and record its sha256.`,
          `kill -STOP then kill -9 ${pid}.`,
        ],
        warnings: ['If a cron job or service starts it again, remove that too (see persistence findings).'],
      };
    }
    case 'remove-ssh-key': {
      const user = need(params, 'user', USER, 'user');
      const fp = need(params, 'fingerprint', FINGERPRINT, 'fingerprint');
      return {
        ...base, title: `Remove SSH key ${fp.slice(0, 20)}… from ${user}`, risk: 'medium', reversible: true,
        steps: [`Back up ~${user}/.ssh/authorized_keys to evidence.`, `Rewrite it without the key whose fingerprint is ${fp}.`],
        warnings: ['Make sure it is not your own key.'],
      };
    }
    case 'remove-cron': {
      const source = need(params, 'source', /^(crontab:[a-z_][a-z0-9_.-]{0,31}|\/etc\/crontab|\/etc\/cron\.d\/[A-Za-z0-9_.-]+)$/, 'cron source');
      const line = need(params, 'line', /^[^\n\0]{1,1000}$/, 'cron line');
      return {
        ...base, title: `Remove cron entry from ${source}`, risk: 'medium', reversible: true,
        steps: [`Back up ${source} to evidence.`, `Remove exactly this line: ${line}`],
      };
    }
    case 'quarantine-file': {
      const file = need(params, 'file', ABS_PATH, 'file path');
      return {
        ...base, title: `Quarantine ${file}`, risk: 'low', reversible: true,
        steps: [`Move ${file} to /var/lib/redroom/quarantine/<time>/ (keeping its path) and make it unreadable (chmod 000).`],
      };
    }
    case 'rollback': {
      const path = need(params, 'path', ABS_PATH, 'deployment path');
      const commit = need(params, 'commit', SHA, 'commit');
      const dep = s.deployments.find((d) => d.path === path);
      if (!dep) throw new Error(`${path} is not a configured deployment`);
      const warnings: string[] = [];
      const inRepo = await ctx.commitInRepo(path, commit);
      if (inRepo === false) throw new Error(`${commit.slice(0, 9)} is not on ${dep.repo}/${dep.branch}; refusing to roll back to unknown code`);
      if (inRepo === null) warnings.push('Could not confirm the commit against the repository (repo not synced).');
      if (!(ctx.knownGood[path] ?? []).includes(commit)) warnings.push('This commit was never seen running with a clean scan. Prefer a known-good commit.');
      warnings.push('Database migrations are NOT rolled back. If the schema changed since this commit, check compatibility first.');
      return {
        ...base, title: `Roll back ${path} to ${commit.slice(0, 9)}`, risk: 'high', reversible: true,
        steps: [
          'Save `git status`, `git diff` and every untracked script file to evidence.',
          'Move untracked script files (php, phtml, phar, sh, py, pl, js outside node_modules) to quarantine.',
          `git fetch origin && git reset --hard ${commit}` + (dep.owner ? ` (as ${dep.owner})` : ''),
          ...dep.postRollback.map((c) => `Run: ${c}`),
        ],
        warnings,
      };
    }
  }
}

export async function execute(p: ActionPlan, ctx: ActionContext): Promise<ActionOutcome> {
  const s = ctx.server;
  const ts = stamp();
  const ev = `/var/lib/redroom/evidence/${ts}`;
  const q = `/var/lib/redroom/quarantine/${ts}`;
  const sh = async (script: string, timeoutMs = 300000) => {
    const r = await ctx.connector.exec(PRELUDE + script, { timeoutMs, root: true });
    return { ok: r.code === 0, output: (r.stdout + (r.stderr ? `\n[stderr]\n${r.stderr}` : '')).slice(0, 20000) };
  };

  switch (p.kind) {
    case 'snapshot': {
      const lines: string[] = [];
      const r = await sh(`$S mkdir -p ${sq(ev)} && cd ${sq(ev)}
$S sh -c 'ps auxww > ps.txt; ss -tunap > sockets.txt 2>&1; last -Faiw > last.txt 2>&1; w > w.txt 2>&1; ip addr > ip.txt 2>&1; iptables-save > iptables.txt 2>&1 || true'
for f in /var/log/auth.log /var/log/secure /var/log/syslog /var/log/nginx /var/log/apache2 /var/log/httpd; do [ -e "$f" ] && $S cp -a "$f" . 2>/dev/null || true; done
command -v journalctl >/dev/null && $S sh -c 'journalctl --since "-3 days" --no-pager > journal.txt' || true
getent passwd | cut -d: -f1,6 | while IFS=: read -r u h; do [ -f "$h/.ssh/authorized_keys" ] && $S cp "$h/.ssh/authorized_keys" "keys-$u" 2>/dev/null; $S crontab -l -u "$u" > "cron-$u" 2>/dev/null || $S rm -f "cron-$u"; done
$S cp -a /etc/crontab /etc/cron.d . 2>/dev/null || true
${s.deployments.map((d) => { const n = d.path.replace(/[^A-Za-z0-9]/g, '_'); const pq = d.path.replace(/'/g, ''); return `git -c safe.directory='*' -C '${pq}' status --porcelain > git-status-${n} 2>&1 || true; git -c safe.directory='*' -C '${pq}' diff > git-diff-${n} 2>&1 || true`; }).join('\n')}
cd .. && $S tar czf ${sq(ts + '.tar.gz')} ${sq(ts)} && $S rm -rf ${sq(ts)} && $S chmod 600 ${sq(ts + '.tar.gz')}
echo "evidence: /var/lib/redroom/evidence/${ts}.tar.gz"; $S sha256sum ${sq(ts + '.tar.gz')}`, 600000);
      lines.push(r.output);
      let ok = r.ok;
      if (s.aws) {
        try {
          const ids = await aws.snapshotVolumes(s.aws, `${s.id}-${ts}`);
          lines.push(`EBS snapshots started: ${ids.join(', ')}`);
        } catch (e) {
          ok = false;
          lines.push(`EBS snapshot failed: ${(e as Error).message}`);
        }
      }
      return { ok, output: lines.join('\n') };
    }

    case 'isolate': {
      if (s.aws?.quarantineSecurityGroupId) {
        const previous = await aws.setSecurityGroups(s.aws, [s.aws.quarantineSecurityGroupId]);
        return {
          ok: true,
          output: `Security groups ${previous.join(', ')} replaced by ${s.aws.quarantineSecurityGroupId}.`,
          isolation: { mode: 'aws-sg', previousGroups: previous, at: ts },
        };
      }
      const saved = `/var/lib/redroom/iptables-before-isolate-${ts}.rules`;
      const allow = s.adminCidrs.map((c) => `$S iptables -A INPUT -p tcp --dport 22 -s ${sq(c)} -j ACCEPT`).join('\n');
      const r = await sh(`$S mkdir -p /var/lib/redroom && $S sh -c ${sq(`iptables-save > ${saved}`)}
$S iptables -N REDROOM_ISOLATE 2>/dev/null || true
$S iptables -P INPUT ACCEPT
$S iptables -F INPUT
$S iptables -A INPUT -i lo -j ACCEPT
$S iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
${allow}
$S iptables -P INPUT DROP
echo "isolated; rules saved to ${saved}"`);
      return { ok: r.ok, output: r.output, isolation: r.ok ? { mode: 'iptables', savedRules: saved, at: ts } : null };
    }

    case 'release-isolation': {
      const iso = ctx.isolation;
      if (!iso) throw new Error('not isolated');
      if (iso.mode === 'aws-sg') {
        if (!s.aws) throw new Error('aws config missing');
        await aws.setSecurityGroups(s.aws, iso.previousGroups);
        return { ok: true, output: `Security groups restored: ${iso.previousGroups.join(', ')}`, isolation: null };
      }
      const r = await sh(`$S iptables -P INPUT ACCEPT && $S sh -c ${sq(`iptables-restore < ${iso.savedRules}`)} && echo restored`);
      return { ok: r.ok, output: r.output, isolation: r.ok ? null : iso };
    }

    case 'block-ip': {
      const ip = p.params.ip!;
      const tool = ip.includes(':') ? 'ip6tables' : 'iptables';
      const r = await sh(`$S ${tool} -C INPUT -s ${sq(ip)} -j DROP 2>/dev/null || $S ${tool} -I INPUT -s ${sq(ip)} -j DROP
echo "blocked ${ip} (not persistent across reboot unless you save rules)"`);
      return r;
    }

    case 'kill-process': {
      const pid = p.params.pid!;
      const expect = p.params.expect ?? '';
      return sh(`[ -d /proc/${pid} ] || { echo "process ${pid} is gone"; exit 0; }
CMD=$($S tr '\\0' ' ' < /proc/${pid}/cmdline)
case "$CMD" in *${expect ? sq(expect.slice(0, 200)) : ''}*) ;; *) echo "pid ${pid} now runs: $CMD; not killing"; exit 3;; esac
$S mkdir -p ${sq(ev)}
$S cp /proc/${pid}/exe ${sq(ev + '/exe-' + pid)} 2>/dev/null && $S sha256sum ${sq(ev + '/exe-' + pid)} || echo "could not copy exe"
$S ls -l /proc/${pid}/cwd /proc/${pid}/exe 2>/dev/null || true
$S kill -STOP ${pid} || true; $S kill -9 ${pid} && echo "killed ${pid}: $CMD"`);
    }

    case 'remove-ssh-key': {
      const user = p.params.user!;
      const fp = p.params.fingerprint!;
      return sh(`H=$(getent passwd ${sq(user)} | cut -d: -f6); F="$H/.ssh/authorized_keys"
$S test -f "$F" || { echo "no $F"; exit 3; }
$S mkdir -p ${sq(ev)} && $S cp -a "$F" ${sq(ev + '/authorized_keys-' + user)}
TMP=$(mktemp); KEEP=$(mktemp); REMOVED=0
$S cat "$F" > "$TMP"
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in ''|'#'*) printf '%s\\n' "$line" >> "$KEEP"; continue;; esac
  this=$(printf '%s\\n' "$line" | ssh-keygen -lf - 2>/dev/null | awk '{print $2}')
  if [ "$this" = ${sq(fp)} ]; then REMOVED=$((REMOVED+1)); else printf '%s\\n' "$line" >> "$KEEP"; fi
done < "$TMP"
[ "$REMOVED" -gt 0 ] || { echo "key not found"; rm -f "$TMP" "$KEEP"; exit 3; }
$S sh -c "cat '$KEEP' > '$F'"; rm -f "$TMP" "$KEEP"
echo "removed $REMOVED key(s) with ${fp} from $F (backup in ${ev})"`);
    }

    case 'remove-cron': {
      const source = p.params.source!;
      const line = p.params.line!;
      if (source.startsWith('crontab:')) {
        const user = source.slice('crontab:'.length);
        return sh(`$S mkdir -p ${sq(ev)}
$S crontab -l -u ${sq(user)} > /tmp/rr-cron-$$ || { echo "no crontab"; exit 3; }
$S cp /tmp/rr-cron-$$ ${sq(ev + '/crontab-' + user)}
grep -qxF -- ${sq(line)} /tmp/rr-cron-$$ || { echo "line not found"; rm -f /tmp/rr-cron-$$; exit 3; }
grep -vxF -- ${sq(line)} /tmp/rr-cron-$$ | $S crontab -u ${sq(user)} -
rm -f /tmp/rr-cron-$$; echo "removed from crontab of ${user}"`);
      }
      return sh(`$S mkdir -p ${sq(ev)} && $S cp -a ${sq(source)} ${sq(ev)}/
$S grep -qxF -- ${sq(line)} ${sq(source)} || { echo "line not found"; exit 3; }
$S sh -c ${sq(`grep -vxF -- "$1" "$2" > "$2.redroom-tmp" && cat "$2.redroom-tmp" > "$2" && rm -f "$2.redroom-tmp"`)} _ ${sq(line)} ${sq(source)}
echo "removed from ${source}"`);
    }

    case 'quarantine-file': {
      const file = p.params.file!;
      return sh(`$S test -e ${sq(file)} || { echo "${file} does not exist"; exit 3; }
$S mkdir -p ${sq(q)}$(dirname ${sq(file)})
$S sha256sum ${sq(file)} || true
$S mv ${sq(file)} ${sq(q)}${sq(file)} && $S chmod 000 ${sq(q)}${sq(file)}
echo "quarantined ${file} -> ${q}${file}"`);
    }

    case 'rollback': {
      const path = p.params.path!;
      const commit = p.params.commit!;
      const dep = s.deployments.find((d) => d.path === path)!;
      const asOwner = (cmd: string) => (dep.owner ? `runuser -u ${sq(dep.owner)} -- sh -c ${sq(cmd)}` : `sh -c ${sq(cmd)}`);
      const g = `git -c safe.directory='*' -C '${path.replace(/'/g, '')}'`;
      const post = dep.postRollback.map((c) => asOwner(`cd '${path.replace(/'/g, '')}' && ${c}`)).join('\n');
      return sh(`$S mkdir -p ${sq(ev)} ${sq(q)}
$S sh -c ${sq(`${g} status --porcelain > '${ev}/git-status.txt' 2>&1; ${g} diff > '${ev}/git-diff.patch' 2>&1; ${g} rev-parse HEAD > '${ev}/head-before.txt'`)}
$S sh -c ${sq(`cd '${path.replace(/'/g, '')}' && git -c safe.directory='*' ls-files --others --exclude-standard -z | grep -zE '\\.(php|phtml|phar|sh|py|pl|js)$' | grep -zv '^node_modules/' | while IFS= read -r -d '' f; do mkdir -p "${q}/$(dirname "$f")"; mv "$f" "${q}/$f"; echo "quarantined $f"; done`)}
${asOwner(`${g} fetch origin`)}
${asOwner(`${g} cat-file -e ${commit}^{commit}`)} || { echo "commit ${commit} not present after fetch"; exit 3; }
${asOwner(`${g} reset --hard ${commit}`)}
${post}
echo "rolled back ${path} to ${commit}; evidence in ${ev}, quarantine in ${q}"`, 900000);
    }
  }
}
