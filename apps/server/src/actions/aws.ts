import {
  EC2Client,
  DescribeInstancesCommand,
  CreateSnapshotCommand,
  ModifyInstanceAttributeCommand,
} from '@aws-sdk/client-ec2';
import { awsCredentials } from '../connectors/credentials.js';
import type { ServerConfig } from '../config.js';

type AwsCfg = NonNullable<ServerConfig['aws']>;

function ec2(cfg: AwsCfg): EC2Client {
  const credentials = awsCredentials(cfg);
  return new EC2Client({ region: cfg.region, ...(credentials ? { credentials } : {}) });
}

export async function describe(cfg: AwsCfg): Promise<{ volumes: string[]; securityGroups: string[]; enis: string[] }> {
  const c = ec2(cfg);
  try {
    const r = await c.send(new DescribeInstancesCommand({ InstanceIds: [cfg.instanceId] }));
    const inst = r.Reservations?.[0]?.Instances?.[0];
    if (!inst) throw new Error(`instance ${cfg.instanceId} not found`);
    return {
      volumes: (inst.BlockDeviceMappings ?? []).map((b) => b.Ebs?.VolumeId).filter((v): v is string => !!v),
      securityGroups: (inst.SecurityGroups ?? []).map((g) => g.GroupId).filter((g): g is string => !!g),
      enis: (inst.NetworkInterfaces ?? []).map((n) => n.NetworkInterfaceId).filter((n): n is string => !!n),
    };
  } finally {
    c.destroy();
  }
}

export async function snapshotVolumes(cfg: AwsCfg, label: string): Promise<string[]> {
  const { volumes } = await describe(cfg);
  const c = ec2(cfg);
  try {
    const ids: string[] = [];
    for (const v of volumes) {
      const r = await c.send(
        new CreateSnapshotCommand({
          VolumeId: v,
          Description: `redroom evidence ${label}`,
          TagSpecifications: [{ ResourceType: 'snapshot', Tags: [{ Key: 'redroom', Value: label }, { Key: 'Name', Value: `redroom-${label}` }] }],
        }),
      );
      if (r.SnapshotId) ids.push(r.SnapshotId);
    }
    return ids;
  } finally {
    c.destroy();
  }
}

/** Replaces the instance's security groups. Returns the previous ones so isolation can be undone. */
export async function setSecurityGroups(cfg: AwsCfg, groups: string[]): Promise<string[]> {
  const before = await describe(cfg);
  const c = ec2(cfg);
  try {
    await c.send(new ModifyInstanceAttributeCommand({ InstanceId: cfg.instanceId, Groups: groups }));
    return before.securityGroups;
  } finally {
    c.destroy();
  }
}
