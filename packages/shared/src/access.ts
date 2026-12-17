// Providers and credential kinds. Both lists are data: add an entry here (and, for a credential kind,
// a validator in apps/server/src/vault.ts) and the setup screens pick it up.

import type { ConnectorKind } from './index.js';

export interface ProviderInfo {
  id: string;
  label: string;
  /** Connectors that work for this provider, preferred first. */
  connectors: ConnectorKind[];
  /** Usual login user on a fresh image (blank = depends on the image). */
  defaultSshUser: string;
  /** Redroom can snapshot disks and isolate via the provider's API (AWS today). */
  cloudApi: boolean;
  hint: string;
}

export const PROVIDERS: ProviderInfo[] = [
  { id: 'aws', label: 'AWS EC2 / Lightsail', connectors: ['ssm', 'ssh'], defaultSshUser: 'ec2-user', cloudApi: true,
    hint: 'SSM needs the SSM agent and an instance role with AmazonSSMManagedInstanceCore. Ubuntu images log in as "ubuntu".' },
  { id: 'gcp', label: 'Google Cloud', connectors: ['ssh'], defaultSshUser: '', cloudApi: false,
    hint: 'Add Redroom\'s public key to the instance or project metadata (ssh-keys).' },
  { id: 'azure', label: 'Microsoft Azure', connectors: ['ssh'], defaultSshUser: 'azureuser', cloudApi: false, hint: '' },
  { id: 'digitalocean', label: 'DigitalOcean', connectors: ['ssh'], defaultSshUser: 'root', cloudApi: false,
    hint: 'Better: create a "redroom" user with passwordless sudo instead of using root.' },
  { id: 'hetzner', label: 'Hetzner', connectors: ['ssh'], defaultSshUser: 'root', cloudApi: false, hint: '' },
  { id: 'linode', label: 'Akamai / Linode', connectors: ['ssh'], defaultSshUser: 'root', cloudApi: false, hint: '' },
  { id: 'vultr', label: 'Vultr', connectors: ['ssh'], defaultSshUser: 'root', cloudApi: false, hint: '' },
  { id: 'oracle', label: 'Oracle Cloud', connectors: ['ssh'], defaultSshUser: 'opc', cloudApi: false, hint: 'Ubuntu images log in as "ubuntu".' },
  { id: 'other', label: 'Other / own hardware', connectors: ['ssh'], defaultSshUser: '', cloudApi: false, hint: 'Anything reachable over SSH.' },
];

export type CredentialKind = 'ssh-key' | 'ssh-password' | 'aws-access-key';

export interface CredentialField {
  name: string;
  label: string;
  type: 'text' | 'secret' | 'textarea';
  required: boolean;
  help?: string;
}

export interface CredentialKindInfo {
  kind: CredentialKind;
  label: string;
  /** Which connector / API this credential can be used for. */
  usedFor: 'ssh' | 'aws';
  fields: CredentialField[];
  note?: string;
}

export const CREDENTIAL_KINDS: CredentialKindInfo[] = [
  {
    kind: 'ssh-key', label: 'SSH private key', usedFor: 'ssh',
    fields: [
      { name: 'privateKey', label: 'Private key (OpenSSH or PEM)', type: 'textarea', required: true, help: 'Paste the whole key, including the BEGIN/END lines.' },
      { name: 'passphrase', label: 'Key passphrase', type: 'secret', required: false },
    ],
  },
  {
    kind: 'ssh-password', label: 'SSH password', usedFor: 'ssh',
    fields: [{ name: 'password', label: 'Password', type: 'secret', required: true }],
    note: 'Use a key if you can. A password can be replayed by anyone who learns it.',
  },
  {
    kind: 'aws-access-key', label: 'AWS IAM access key', usedFor: 'aws',
    fields: [
      { name: 'accessKeyId', label: 'Access key id', type: 'text', required: true },
      { name: 'secretAccessKey', label: 'Secret access key', type: 'secret', required: true },
      { name: 'roleArn', label: 'Role to assume (optional)', type: 'text', required: false, help: 'arn:aws:iam::123456789012:role/redroom-responder' },
      { name: 'externalId', label: 'External id (optional)', type: 'text', required: false },
    ],
    note: 'Give this IAM user only what Redroom needs (see README: IAM).',
  },
];

/** What the app shows about a stored credential. Secret values never leave the server. */
export interface CredentialSummary {
  id: string;
  name: string;
  kind: CredentialKind;
  /** Public, non-secret detail: SSH key fingerprint and public key, or the masked access key id. */
  detail: string;
  publicKey: string | null;
  usedBy: string[];
  createdAt: string;
}

export interface ConnectionTest {
  ok: boolean;
  hostname?: string;
  user?: string;
  root?: boolean;
  /** SSH: the host key the server presented, to pin it. */
  hostKeySha256?: string;
  error?: string;
}
