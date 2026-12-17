import { createHash } from 'node:crypto';
import { Client } from 'ssh2';
import { SSMClient, SendCommandCommand, GetCommandInvocationCommand } from '@aws-sdk/client-ssm';
import { awsCredentials, sshAuth } from './credentials.js';
import type { ServerConfig } from '../config.js';

export interface ExecResult {
  code: number;
  stdout: string;
  stderr: string;
}

export interface Connector {
  /** Runs a bash script on the server. Scripts must be self-contained; nothing is interpolated by the connector. */
  /** root: run the whole script as root (sudo -n bash -s over SSH; SSM already runs as root). */
  exec(script: string, opts?: { timeoutMs?: number; root?: boolean }): Promise<ExecResult>;
  close(): Promise<void>;
}

export function connectorFor(server: ServerConfig): Connector {
  return server.connector.type === 'ssh' ? new SshConnector(server.connector) : new SsmConnector(server.connector);
}

type SshConfig = Extract<ServerConfig['connector'], { type: 'ssh' }>;
type SsmConfig = Extract<ServerConfig['connector'], { type: 'ssm' }>;

export class SshConnector implements Connector {
  private client: Client | null = null;
  /** Fingerprint of the host key the server presented on the last connect (for pinning). */
  seenHostKey: string | null = null;
  constructor(private readonly cfg: SshConfig) {}

  private connect(): Promise<Client> {
    if (this.client) return Promise.resolve(this.client);
    return new Promise((resolve, reject) => {
      const c = new Client();
      c.on('ready', () => {
        this.client = c;
        resolve(c);
      });
      c.on('error', reject);
      c.connect({
        host: this.cfg.host,
        port: this.cfg.port,
        username: this.cfg.user,
        ...sshAuth(this.cfg),
        readyTimeout: 15000,
        hostVerifier: (key: Buffer) => {
          const fp = 'SHA256:' + createHash('sha256').update(key).digest('base64').replace(/=+$/, '');
          this.seenHostKey = fp;
          if (!this.cfg.hostKeySha256) return true; // pinning is optional but recommended (see README)
          return fp === this.cfg.hostKeySha256;
        },
      });
    });
  }

  async exec(script: string, opts: { timeoutMs?: number; root?: boolean } = {}): Promise<ExecResult> {
    const c = await this.connect();
    const command = opts.root && this.cfg.user !== 'root' ? 'sudo -n bash -s' : 'bash -s';
    return new Promise((resolve, reject) => {
      // The script goes over stdin, so nothing in it is parsed by the remote login shell's argv.
      c.exec(command, (err, stream) => {
        if (err) return reject(err);
        let stdout = '';
        let stderr = '';
        const timer = setTimeout(() => {
          stream.close();
          reject(new Error(`ssh exec timed out after ${opts.timeoutMs ?? 120000} ms`));
        }, opts.timeoutMs ?? 120000);
        stream.on('data', (d: Buffer) => (stdout += d.toString('utf8')));
        stream.stderr.on('data', (d: Buffer) => (stderr += d.toString('utf8')));
        stream.on('close', (code: number | null) => {
          clearTimeout(timer);
          resolve({ code: code ?? -1, stdout, stderr });
        });
        stream.end(script);
      });
    });
  }

  async close(): Promise<void> {
    this.client?.end();
    this.client = null;
  }
}

class SsmConnector implements Connector {
  private readonly ssm: SSMClient;
  constructor(private readonly cfg: SsmConfig) {
    const credentials = awsCredentials(cfg);
    this.ssm = new SSMClient({ region: cfg.region, ...(credentials ? { credentials } : {}) });
  }

  async exec(script: string, opts: { timeoutMs?: number; root?: boolean } = {}): Promise<ExecResult> {
    const timeoutMs = opts.timeoutMs ?? 120000;
    // Ship the script base64-encoded so SSM's parameter handling cannot alter it.
    const b64 = Buffer.from(script, 'utf8').toString('base64');
    const sent = await this.ssm.send(
      new SendCommandCommand({
        InstanceIds: [this.cfg.instanceId],
        DocumentName: 'AWS-RunShellScript',
        Comment: 'redroom',
        TimeoutSeconds: Math.max(30, Math.ceil(timeoutMs / 1000)),
        Parameters: { commands: [`echo ${b64} | base64 -d | bash`] },
      }),
    );
    const commandId = sent.Command?.CommandId;
    if (!commandId) throw new Error('SSM did not return a command id');

    const deadline = Date.now() + timeoutMs + 15000;
    await sleep(1500);
    while (Date.now() < deadline) {
      try {
        const inv = await this.ssm.send(new GetCommandInvocationCommand({ CommandId: commandId, InstanceId: this.cfg.instanceId }));
        const st = inv.Status;
        if (st && !['Pending', 'InProgress', 'Delayed'].includes(st)) {
          // Note: SSM returns at most 24,000 characters of stdout here. The probe is kept small for that reason.
          return { code: inv.ResponseCode ?? (st === 'Success' ? 0 : 1), stdout: inv.StandardOutputContent ?? '', stderr: inv.StandardErrorContent ?? '' };
        }
      } catch (e) {
        if ((e as { name?: string }).name !== 'InvocationDoesNotExist') throw e;
      }
      await sleep(2000);
    }
    throw new Error(`SSM command ${commandId} timed out`);
  }

  async close(): Promise<void> {
    this.ssm.destroy();
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
