// Types shared by the Redroom server and the PWA.

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export const SEVERITY_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** The kinds of attack (or trouble) Redroom can name. Loosely mapped to MITRE ATT&CK tactics. */
export type AttackKind =
  | 'brute-force'
  | 'suspicious-login'
  | 'unauthorized-key'
  | 'privilege-escalation'
  | 'web-shell'
  | 'code-tampering'
  | 'cryptominer'
  | 'reverse-shell'
  | 'persistence'
  | 'backdoor-listener'
  | 'c2-traffic'
  | 'config-tampering'
  | 'resource-exhaustion'
  | 'outage';

export interface AttackInfo {
  kind: AttackKind;
  title: string;
  /** MITRE ATT&CK technique id, where one fits. */
  mitre?: string;
  /** What it usually means, in plain words. */
  explain: string;
  /** Actions Redroom suggests for it, most useful first. */
  suggested: ActionKind[];
}

export const ATTACKS: Record<AttackKind, AttackInfo> = {
  'brute-force': {
    kind: 'brute-force', title: 'SSH brute force', mitre: 'T1110',
    explain: 'Many failed logins from the same address. Someone is guessing passwords or keys.',
    suggested: ['block-ip'],
  },
  'suspicious-login': {
    kind: 'suspicious-login', title: 'Login from a new address', mitre: 'T1078',
    explain: 'A successful login from an address not seen before on this server. Fine if it was you; serious if not.',
    suggested: ['snapshot', 'block-ip', 'isolate'],
  },
  'unauthorized-key': {
    kind: 'unauthorized-key', title: 'New SSH key added', mitre: 'T1098.004',
    explain: 'An authorized_keys file gained a key that is not in the baseline. A common way attackers keep access.',
    suggested: ['snapshot', 'remove-ssh-key', 'isolate'],
  },
  'privilege-escalation': {
    kind: 'privilege-escalation', title: 'New root or sudo user', mitre: 'T1136',
    explain: 'A user with uid 0 or sudo rights appeared that is not in the baseline.',
    suggested: ['snapshot', 'isolate'],
  },
  'web-shell': {
    kind: 'web-shell', title: 'Possible web shell', mitre: 'T1505.003',
    explain: 'Executable script files where only uploads should be, or code with eval/base64/system patterns. Lets an attacker run commands through the website.',
    suggested: ['snapshot', 'quarantine-file', 'rollback', 'isolate'],
  },
  'code-tampering': {
    kind: 'code-tampering', title: 'Deployed code changed on the server', mitre: 'T1565.001',
    explain: 'Files in the deployed app differ from the commit that was deployed, or the deployed commit is not in the repository.',
    suggested: ['snapshot', 'rollback'],
  },
  cryptominer: {
    kind: 'cryptominer', title: 'Cryptominer', mitre: 'T1496',
    explain: 'A process that looks like a coin miner (known names, or sustained very high CPU from an unknown binary).',
    suggested: ['snapshot', 'kill-process', 'isolate'],
  },
  'reverse-shell': {
    kind: 'reverse-shell', title: 'Reverse shell', mitre: 'T1059',
    explain: 'A process whose command line connects a shell to a remote address. Someone may be typing on this server right now.',
    suggested: ['isolate', 'snapshot', 'kill-process'],
  },
  persistence: {
    kind: 'persistence', title: 'Suspicious scheduled job', mitre: 'T1053.003',
    explain: 'A cron entry that downloads or decodes and runs code. Used to come back after a cleanup.',
    suggested: ['snapshot', 'remove-cron'],
  },
  'backdoor-listener': {
    kind: 'backdoor-listener', title: 'New listening port', mitre: 'T1571',
    explain: 'A process started listening on a port that is not in the baseline.',
    suggested: ['snapshot', 'kill-process', 'isolate'],
  },
  'c2-traffic': {
    kind: 'c2-traffic', title: 'Connection to a suspicious port', mitre: 'T1071',
    explain: 'Outbound connection to ports commonly used by mining pools or command-and-control servers.',
    suggested: ['snapshot', 'block-ip', 'isolate'],
  },
  'config-tampering': {
    kind: 'config-tampering', title: 'System config file changed', mitre: 'T1556',
    explain: 'A watched file (users, sudo rules, SSH or PAM config, ld.so.preload, boot services, shell profiles, web server config) changed, appeared or got unsafe permissions since the baseline. Attackers edit these to keep access or become root.',
    suggested: ['snapshot', 'isolate'],
  },
  'resource-exhaustion': {
    kind: 'resource-exhaustion', title: 'Server out of resources',
    explain: 'Disk, memory or CPU is near its limit. Could be load, a bug, or a denial of service.',
    suggested: [],
  },
  outage: {
    kind: 'outage', title: 'Service down',
    explain: 'A health check failed or the server could not be reached.',
    suggested: [],
  },
};

export type ActionKind =
  | 'snapshot'
  | 'isolate'
  | 'release-isolation'
  | 'block-ip'
  | 'kill-process'
  | 'remove-ssh-key'
  | 'remove-cron'
  | 'quarantine-file'
  | 'rollback';

export type ConnectorKind = 'ssh' | 'ssm';

export interface ServerSummary {
  id: string;
  name: string;
  connector: ConnectorKind;
  tags: string[];
  status: 'ok' | 'warning' | 'incident' | 'unreachable' | 'unknown';
  lastScanAt: string | null;
  openIncidents: number;
  deployedCommit: string | null;
  knownGoodCommit: string | null;
  isolated: boolean;
  /** Where the server is defined: redroom.config.json ('code') or added in the app ('ui'). */
  source: 'code' | 'ui';
  provider: string | null;
}

export interface Finding {
  id: string;
  serverId: string;
  kind: AttackKind;
  severity: Severity;
  title: string;
  detail: string;
  /** Evidence the detector used (ip, pid, file, fingerprint...). Also feeds the suggested actions. */
  evidence: Record<string, string | number | boolean | null>;
  /** Same fingerprint = same finding; used to avoid duplicate alerts. */
  fingerprint: string;
  firstSeenAt: string;
  lastSeenAt: string;
}

export type IncidentStatus = 'open' | 'contained' | 'resolved' | 'false-positive';

export interface Incident {
  id: string;
  serverId: string;
  serverName: string;
  status: IncidentStatus;
  severity: Severity;
  kinds: AttackKind[];
  title: string;
  openedAt: string;
  updatedAt: string;
  findings: Finding[];
  timeline: TimelineEntry[];
}

export interface TimelineEntry {
  at: string;
  type: 'finding' | 'alert' | 'action' | 'note' | 'status';
  text: string;
  actor?: string;
}

export interface ActionPlan {
  kind: ActionKind;
  serverId: string;
  title: string;
  /** What will run, shown to the human before approval. */
  steps: string[];
  risk: 'low' | 'medium' | 'high';
  reversible: boolean;
  params: Record<string, string>;
  /** Warnings, e.g. "you may lose SSH access, SSM will keep working". */
  warnings: string[];
}

export interface ActionRun {
  id: string;
  incidentId: string | null;
  serverId: string;
  kind: ActionKind;
  params: Record<string, string>;
  status: 'running' | 'succeeded' | 'failed';
  output: string;
  actor: string;
  startedAt: string;
  finishedAt: string | null;
}

export interface RepoCommit {
  sha: string;
  shortSha: string;
  subject: string;
  author: string;
  date: string;
  knownGood: boolean;
}
export * from './access.js';
