import { readFileSync } from 'node:fs';
import { fromIni, fromTemporaryCredentials } from '@aws-sdk/credential-providers';
import type { Vault } from '../vault.js';

// Credentials can come from files/profiles on the Redroom host (code config) or from the vault (added in the app).
let vault: Vault | null = null;

export function useVault(v: Vault | null): void {
  vault = v;
}

function fromVault(ref: string) {
  if (!vault) throw new Error(`credential "${ref}" needs the vault, which is not loaded`);
  return vault.secret(ref);
}

export interface SshAuth { privateKey?: Buffer | string; passphrase?: string; password?: string }

export function sshAuth(cfg: { privateKeyPath?: string | undefined; credential?: string | undefined }): SshAuth {
  if (cfg.credential) {
    const s = fromVault(cfg.credential);
    if (s.kind === 'ssh-key') return { privateKey: s.data.privateKey, ...(s.data.passphrase ? { passphrase: s.data.passphrase } : {}) };
    if (s.kind === 'ssh-password') return { password: s.data.password };
    throw new Error(`credential "${cfg.credential}" is an ${s.kind}, not an SSH key or password`);
  }
  if (cfg.privateKeyPath) return { privateKey: readFileSync(cfg.privateKeyPath) };
  throw new Error('no SSH key or credential configured');
}

/** undefined = the SDK's default chain (env, instance role, ~/.aws). */
export function awsCredentials(cfg: { profile?: string | undefined; credential?: string | undefined; region: string }): { accessKeyId: string; secretAccessKey: string } | ReturnType<typeof fromIni> | undefined {
  if (cfg.credential) {
    const s = fromVault(cfg.credential);
    if (s.kind !== 'aws-access-key') throw new Error(`credential "${cfg.credential}" is an ${s.kind}, not an AWS access key`);
    const base = { accessKeyId: s.data.accessKeyId, secretAccessKey: s.data.secretAccessKey };
    if (!s.data.roleArn) return base;
    return fromTemporaryCredentials({
      masterCredentials: base,
      params: { RoleArn: s.data.roleArn, RoleSessionName: 'redroom', ...(s.data.externalId ? { ExternalId: s.data.externalId } : {}) },
      clientConfig: { region: cfg.region },
    });
  }
  if (cfg.profile) return fromIni({ profile: cfg.profile });
  return undefined;
}
