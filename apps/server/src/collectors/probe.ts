import type { ServerConfig } from '../config.js';

/**
 * The probe is one read-only bash script. It prints sections that start with "@@REDROOM <name>".
 * It changes nothing on the server. It uses `sudo -n` when the login user is not root and passwordless
 * sudo exists; without it some sections are partial (the snapshot says so).
 *
 * Keep the output small: SSM returns at most 24,000 characters.
 */

export interface Snapshot {
  takenAt: string;
  privileged: boolean;
  host: { hostname: string; uptimeSince: string; cpus: number; load1: number; kernel: string };
  memPercent: number | null;
  disks: { mount: string; percent: number }[];
  failedLogins: { ip: string; count: number }[];
  acceptedLogins: { user: string; ip: string; method: string; count: number }[];
  keys: { user: string; fingerprint: string; comment: string }[];
  rootUsers: string[];
  sudoers: string[];
  processes: { pid: number; user: string; cpu: number; mem: number; etimes: number; comm: string; args: string }[];
  suspiciousProcs: { pid: number; user: string; args: string }[];
  listening: { proto: string; local: string; process: string }[];
  outbound: { local: string; peer: string; process: string }[];
  cron: { source: string; line: string }[];
  deployments: { path: string; head: string | null; dirty: string[] }[];
  uploadScripts: string[];
  webshellHits: string[];
  /**
   * Watched config files: path, sha256 prefix (or "unreadable"), octal mode, owner.
   * null when the probe that took the snapshot had no files section (snapshots from before Redroom 0.2).
   */
  files: { path: string; hash: string; mode: string; owner: string }[] | null;
  /** Watch patterns the files section was taken with (set by the engine, not the probe). */
  watched?: string[];
  health: { url: string; status: number | null; ok: boolean; ms: number; error?: string }[];
}

/** Single-quote a value for bash. */
export function sq(v: string): string {
  return `'${v.replace(/'/g, `'\\''`)}'`;
}

const SUSPICIOUS_ARGS =
  "/dev/tcp/|/dev/udp/|nc[^a-z].*-e |ncat .*-e |socat .*exec|python[0-9.]* -c .*socket|perl -e .*socket|php -r .*fsockopen|bash -i|sh -i >|xmrig|kinsing|kdevtmpfsi|minerd|cpuminer|stratum\\+tcp";

const WEBSHELL_PATTERNS =
  'eval\\(\\s*(base64_decode|gzinflate|gzuncompress|str_rot13|\\$_(POST|GET|REQUEST|COOKIE))|assert\\(\\s*\\$_|(system|passthru|shell_exec|exec|popen|proc_open)\\(\\s*\\$_(POST|GET|REQUEST|COOKIE)|preg_replace\\(.*/e[\'"]|\\$\\{"\\\\x';

/**
 * Config files watched on every server (plus ServerConfig.watchFiles). Globs expand on the server; paths
 * that do not exist are skipped. Keep the list short: every file costs a line of the 24,000-char budget.
 * Package-managed directories (/etc/init.d, /lib/systemd) are left out: they change on every upgrade.
 */
export const DEFAULT_WATCH_FILES = [
  '/etc/passwd', '/etc/shadow', '/etc/group', '/etc/gshadow',
  '/etc/sudoers', '/etc/sudoers.d/*',
  '/etc/ssh/sshd_config', '/etc/ssh/sshd_config.d/*',
  '/etc/pam.d/sshd', '/etc/pam.d/sudo', '/etc/pam.d/su', '/etc/pam.d/common-auth', '/etc/pam.d/common-account',
  '/etc/pam.d/common-session', '/etc/pam.d/system-auth', '/etc/pam.d/password-auth',
  '/etc/ld.so.preload', '/etc/security/access.conf',
  '/etc/rc.local', '/etc/environment', '/etc/profile', '/etc/profile.d/*', '/etc/bash.bashrc', '/etc/bashrc',
  '/root/.bashrc', '/root/.profile', '/root/.bash_profile',
  '/etc/systemd/system/*.service', '/etc/systemd/system/*.timer',
  '/etc/hosts',
  '/etc/nginx/nginx.conf', '/etc/nginx/conf.d/*', '/etc/nginx/sites-enabled/*',
  '/etc/apache2/apache2.conf', '/etc/apache2/sites-enabled/*', '/etc/httpd/conf/httpd.conf', '/etc/httpd/conf.d/*',
];

/** Paths (globs unquoted so they expand) for the files section. Config validation keeps them free of shell syntax. */
export function watchList(server: ServerConfig): string[] {
  return [...new Set([...DEFAULT_WATCH_FILES, ...server.watchFiles])].filter((p) => /^\/[A-Za-z0-9._@+/*-]+$/.test(p));
}

export const MAX_WATCHED_FILES = 150;

export function buildProbe(server: ServerConfig): string {
  const deploys = server.deployments.map((d) => sq(d.path)).join(' ');
  const uploads = server.uploadDirs.map((u) => sq(u)).join(' ');
  // Runs as root (via $S) so globs in root-only directories (sudoers.d) expand and shadow can be hashed.
  const files = `for f in ${watchList(server).join(' ')}; do [ -f "$f" ] || continue; h=$(sha256sum "$f" 2>/dev/null | cut -c1-16); echo "$f|\${h:-unreadable}|$(stat -L -c '%a|%U' "$f" 2>/dev/null)"; done`;
  return `#!/usr/bin/env bash
set +e
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
S=""
if [ "$(id -u)" != 0 ]; then if sudo -n true 2>/dev/null; then S="sudo -n"; fi; fi
m() { echo "@@REDROOM $1"; }
m privileged; if [ "$(id -u)" = 0 ] || [ -n "$S" ]; then echo 1; else echo 0; fi
m meta; echo "$(hostname)|$(uptime -s 2>/dev/null)|$(nproc 2>/dev/null)|$(cut -d' ' -f1 /proc/loadavg)|$(uname -r)"
m mem; free -m 2>/dev/null | awk '/^Mem:/{ if ($2>0) printf "%d\\n", ($2-$7)*100/$2 }'
m disk; df -P -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | awk 'NR>1{gsub("%","",$5); print $6"|"$5}' | head -15
LOGS() { if command -v journalctl >/dev/null 2>&1; then $S journalctl -u ssh -u sshd --since "-24h" --no-pager -o cat 2>/dev/null; fi; for f in /var/log/auth.log /var/log/secure; do [ -r "$f" ] || [ -n "$S" ] && $S tail -n 20000 "$f" 2>/dev/null; done; }
AUTH="$(LOGS | tr -d '\\000')"
m authfail; printf '%s\\n' "$AUTH" | grep -E "Failed password|Invalid user|authentication failure|Connection closed by authenticating user" | grep -oE "(from|rhost=) ?[0-9a-fA-F:.]{7,}" | grep -oE "[0-9a-fA-F:.]{7,}" | sort | uniq -c | sort -rn | head -20 | awk '{print $2"|"$1}'
m accepted; printf '%s\\n' "$AUTH" | grep -oE "Accepted [a-z-]+ for [^ ]+ from [0-9a-fA-F:.]+" | awk '{print $4"|"$6"|"$2}' | sort | uniq -c | sort -rn | head -30 | awk '{print $2"|"$1}'
m keys; getent passwd | awk -F: '$7 !~ /(nologin|false)$/ || $1=="root" {print $1":"$6}' | while IFS=: read -r u h; do for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do if $S test -f "$f"; then $S ssh-keygen -lf "$f" 2>/dev/null | while read -r bits fp rest; do echo "$u|$fp|$(echo "$rest" | cut -c1-80)"; done; fi; done; done | head -60
m rootusers; awk -F: '$3==0{print $1}' /etc/passwd
m sudoers; for g in sudo wheel admin; do getent group "$g" | cut -d: -f4 | tr ',' '\\n'; done | grep -v '^$' | sort -u
m procs; ps -eo pid=,user=,pcpu=,pmem=,etimes=,comm=,args= --sort=-pcpu 2>/dev/null | head -20 | awk '{a=""; for(i=7;i<=NF;i++) a=a" "$i; print $1"|"$2"|"$3"|"$4"|"$5"|"$6"|"substr(a,2,160)}'
m suspicious; ps -eo pid=,user=,args= 2>/dev/null | grep -E ${sq(SUSPICIOUS_ARGS)} | grep -v -E "grep -E|@@REDROOM" | head -20 | awk '{a=""; for(i=3;i<=NF;i++) a=a" "$i; print $1"|"$2"|"substr(a,2,200)}'
m listen; $S ss -tulnpH 2>/dev/null | awk '{p=$7; gsub(/users:\\(\\("|",pid=.*/,"",p); print $1"|"$5"|"p}' | sort -u | head -60
m outbound; $S ss -tnpH state established 2>/dev/null | awk '{p=$5; gsub(/users:\\(\\("|",pid=.*/,"",p); print $3"|"$4"|"p}' | head -80
m cron; { for u in $(getent passwd | cut -d: -f1); do $S crontab -l -u "$u" 2>/dev/null | sed "s|^|crontab:$u\\||"; done; for f in /etc/crontab /etc/cron.d/*; do [ -f "$f" ] && sed "s|^|$f\\||" "$f"; done; } 2>/dev/null | grep -v -E '\\|[[:space:]]*(#|$)|\\|[A-Z_]+=' | cut -c1-240 | head -60
m deploy; for d in ${deploys}; do [ -d "$d" ] || { echo "$d|missing|"; continue; }; h=$($S git -c safe.directory='*' -C "$d" rev-parse HEAD 2>/dev/null); dirty=$($S git -c safe.directory='*' -C "$d" status --porcelain --untracked-files=normal 2>/dev/null | head -40 | tr '\\n' ';'); echo "$d|$h|$dirty"; done
m uploads; for u in ${uploads}; do [ -d "$u" ] && $S find "$u" -type f \\( -iname '*.php*' -o -iname '*.phtml' -o -iname '*.phar' -o -iname '*.jsp' -o -iname '*.asp*' -o -iname '*.cgi' -o -iname '*.sh' -o -iname '*.pl' -o -iname '*.py' \\) 2>/dev/null | head -20; done
m webshell; for d in ${deploys}; do [ -d "$d" ] && $S find "$d" -type f \\( -name '*.php' -o -name '*.phtml' \\) -mmin -2880 -not -path '*/vendor/*' -not -path '*/node_modules/*' -size -2M 2>/dev/null | head -300 | $S xargs -r grep -lE ${sq(WEBSHELL_PATTERNS)} 2>/dev/null | head -20; done
m files; $S sh -c ${sq(files)} 2>/dev/null | sort -u | head -${MAX_WATCHED_FILES}
m end
`;
}

export function parseProbe(out: string, takenAt = new Date().toISOString()): Snapshot {
  const sections = new Map<string, string[]>();
  let cur: string | null = null;
  for (const raw of out.split('\n')) {
    const line = raw.replace(/\r$/, '');
    const mk = /^@@REDROOM (\w+)$/.exec(line);
    if (mk) {
      cur = mk[1] ?? null;
      if (cur) sections.set(cur, []);
      continue;
    }
    if (cur && line.trim() !== '') sections.get(cur)?.push(line);
  }
  const sec = (n: string) => sections.get(n) ?? [];
  const cols = (l: string) => l.split('|');
  const num = (v: string | undefined) => (v === undefined || v === '' || isNaN(Number(v)) ? 0 : Number(v));

  const meta = cols(sec('meta')[0] ?? '');
  const memLine = sec('mem')[0];

  return {
    takenAt,
    privileged: sec('privileged')[0] === '1',
    host: { hostname: meta[0] ?? '', uptimeSince: meta[1] ?? '', cpus: num(meta[2]) || 1, load1: num(meta[3]), kernel: meta[4] ?? '' },
    memPercent: memLine !== undefined && memLine !== '' ? num(memLine) : null,
    disks: sec('disk').map((l) => {
      const [mount = '', p] = cols(l);
      return { mount, percent: num(p) };
    }),
    failedLogins: sec('authfail').map((l) => {
      const [ip = '', c] = cols(l);
      return { ip, count: num(c) };
    }),
    acceptedLogins: sec('accepted').map((l) => {
      const [user = '', ip = '', method = '', c] = cols(l);
      return { user, ip, method, count: num(c) };
    }),
    keys: sec('keys').map((l) => {
      const [user = '', fingerprint = '', comment = ''] = cols(l);
      return { user, fingerprint, comment };
    }),
    rootUsers: sec('rootusers'),
    sudoers: sec('sudoers'),
    processes: sec('procs').map((l) => {
      const [pid, user = '', cpu, mem, et, comm = '', ...rest] = cols(l);
      return { pid: num(pid), user, cpu: num(cpu), mem: num(mem), etimes: num(et), comm, args: rest.join('|') };
    }),
    suspiciousProcs: sec('suspicious').map((l) => {
      const [pid, user = '', ...rest] = cols(l);
      return { pid: num(pid), user, args: rest.join('|') };
    }),
    listening: sec('listen').map((l) => {
      const [proto = '', local = '', process = ''] = cols(l);
      return { proto, local, process };
    }),
    outbound: sec('outbound').map((l) => {
      const [local = '', peer = '', process = ''] = cols(l);
      return { local, peer, process };
    }),
    cron: sec('cron').map((l) => {
      const i = l.indexOf('|');
      return { source: l.slice(0, i), line: l.slice(i + 1).trim() };
    }),
    deployments: sec('deploy').map((l) => {
      const [path = '', head = '', dirty = ''] = cols(l);
      return {
        path,
        head: /^[0-9a-f]{40}$/.test(head) ? head : null,
        // keep the leading space: it is part of git's two-letter status (" M file")
        dirty: dirty.split(';').map((s) => s.replace(/\s+$/, '')).filter((s) => s.length > 3),
      };
    }),
    uploadScripts: sec('uploads'),
    webshellHits: sec('webshell'),
    files: sections.has('files')
      ? sec('files').map((l) => {
          const [path = '', hash = '', mode = '', owner = ''] = cols(l);
          return { path, hash, mode, owner };
        })
      : null,
    health: [],
  };
}

/** Port part of "addr:port" / "[v6]:port". */
export function portOf(addr: string): number | null {
  const m = /:(\d+)$/.exec(addr);
  return m ? Number(m[1]) : null;
}

/** Host part of "addr:port" / "[v6]:port", without brackets. */
export function hostOf(addr: string): string {
  return addr.replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
}
