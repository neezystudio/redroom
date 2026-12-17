# Connecting AWS, Claude and GitLab

What you need from each service, step by step, and where it goes in Redroom.
Assumes Redroom already runs on its own host (see the README: install, `.env`, HTTPS).

Order: AWS for one non-critical server first, then Claude, then GitLab. Add more servers only after a few quiet days.

---

## Part A: AWS (about 20 minutes, in the AWS Console)

Do this once per AWS account and region your servers are in.

### A1. Let each EC2 server talk to Systems Manager (SSM)

SSM lets Redroom scan a server without opening any ports.

1. IAM → Roles → Create role → AWS service → **EC2** → attach **`AmazonSSMManagedInstanceCore`** → name it `redroom-ssm-instance`.
2. EC2 → select the instance → Actions → Security → **Modify IAM role** → pick `redroom-ssm-instance`.
3. Wait about 5 minutes, then check **Systems Manager → Fleet Manager**: the instance should be listed as "Online".
   Amazon Linux and Ubuntu images already include the SSM agent.

### A2. Tag the servers Redroom may touch

EC2 → instance → Tags → add `redroom` = `watch`. The permissions in A4 only work on instances with this tag.

### A3. Create a quarantine security group (used by "Isolate")

EC2 → Security Groups → Create:

- Name: `redroom-quarantine`, in the **same VPC** as the servers.
- Inbound rules: **none**.
- Outbound rules: delete the default rule and add **HTTPS (TCP 443) to 0.0.0.0/0**.
- Copy the group id (`sg-…`).

Why keep 443 open: SSM needs it, so Redroom can still collect evidence and clean up while the server is isolated.
The downside is that malware could also still send data out over 443. If you would rather cut everything, remove all
outbound rules too: you lose SSM access while isolated, but "Release isolation" still works because it goes through the AWS API.

### A4. Create an IAM user for Redroom

IAM → Users → Create user `redroom` (no console access) → Add permissions → **Create inline policy** → JSON.
Replace `REGION` and `ACCOUNT` (your 12-digit account id):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "RunOnTaggedInstances", "Effect": "Allow", "Action": "ssm:SendCommand",
      "Resource": "arn:aws:ec2:REGION:ACCOUNT:instance/*",
      "Condition": { "StringEquals": { "ssm:resourceTag/redroom": "watch" } } },
    { "Sid": "OnlyTheShellDocument", "Effect": "Allow", "Action": "ssm:SendCommand",
      "Resource": "arn:aws:ssm:REGION::document/AWS-RunShellScript" },
    { "Sid": "ReadResults", "Effect": "Allow",
      "Action": ["ssm:GetCommandInvocation", "ec2:DescribeInstances"], "Resource": "*" },
    { "Sid": "EvidenceSnapshots", "Effect": "Allow", "Action": "ec2:CreateSnapshot",
      "Resource": ["arn:aws:ec2:REGION:ACCOUNT:volume/*", "arn:aws:ec2:REGION::snapshot/*"] },
    { "Sid": "TagSnapshots", "Effect": "Allow", "Action": "ec2:CreateTags",
      "Resource": "arn:aws:ec2:REGION::snapshot/*",
      "Condition": { "StringEquals": { "ec2:CreateAction": "CreateSnapshot" } } },
    { "Sid": "Isolate", "Effect": "Allow", "Action": "ec2:ModifyInstanceAttribute",
      "Resource": "arn:aws:ec2:REGION:ACCOUNT:instance/*",
      "Condition": { "StringEquals": { "aws:ResourceTag/redroom": "watch" } } },
    { "Sid": "IsolateGroups", "Effect": "Allow", "Action": "ec2:ModifyInstanceAttribute",
      "Resource": "arn:aws:ec2:REGION:ACCOUNT:security-group/*" }
  ]
}
```

`ssm:SendCommand` means root on the tagged servers. Treat this key like a root password.

### A5. Create an access key

User `redroom` → Security credentials → Create access key → "Application running outside AWS".
Save the **Access key ID** and the **Secret**: the secret is shown only once.

### What you have, and where it goes

You now have: the instance id (`i-…`), the region, the quarantine group id (`sg-…`), and the access key plus secret.

In Redroom → **Setup**:

1. **Add credential** → "AWS IAM access key" → paste the key id and secret. Give it a name, e.g. `aws-redroom`.
2. **Add server** → provider AWS, connector **SSM**, the instance id and region, the `aws-redroom` credential,
   and the quarantine group id.
3. **Test connection**. The first clean scan becomes the baseline.

---

## Part B: Claude (5 minutes, optional AI analyst)

1. **console.anthropic.com** → sign in → **Billing**: add credit and set a **monthly spend limit**.
2. **API Keys** → Create key, named `redroom` → copy it (starts with `sk-ant-`).
3. Put it in `.env` on the Redroom host (it cannot be set from the app):

   ```
   AI_PROVIDER=anthropic
   ANTHROPIC_API_KEY=sk-ant-...
   AI_AUTO_ANALYZE=true      # analyse high/critical incidents automatically
   AI_REDACT_IPS=false       # true = mask the last two parts of IPs before sending
   ```

4. Restart Redroom: `sudo systemctl restart redroom`.

What gets sent to Claude: findings plus a short excerpt of the scan, with passwords, keys and tokens removed first.
Claude only suggests actions; you still approve each one.

---

## Part C: GitLab (10 minutes per repo)

Needed for rollback and for the "is the running code a commit our repo knows?" check.

### First: how does your code get onto the servers?

- **The server runs `git pull` from GitLab** (the app folder has a `.git` directory): rollback and tamper detection
  both work. Continue below.
- **CI copies built files onto the server** (no `.git` on the server): skip Part C for now. Tamper checks and rollback
  need a git checkout; rollback through your GitLab pipeline is on the roadmap.

### C1. Create a read-only key on the Redroom host

```bash
sudo -u redroom mkdir -p /opt/redroom/.ssh
sudo -u redroom ssh-keygen -t ed25519 -N '' -C redroom-readonly -f /opt/redroom/.ssh/gitlab_readonly
sudo -u redroom sh -c 'ssh-keyscan gitlab.com >> /opt/redroom/.ssh/known_hosts'
sudo cat /opt/redroom/.ssh/gitlab_readonly.pub     # copy this
```

Check the `ssh-keyscan` fingerprint against GitLab's published ones (docs.gitlab.com → "SSH host keys fingerprints").
Redroom runs git with `BatchMode=yes`, so an unknown host key makes the fetch fail instead of prompting.

### C2. Add it to GitLab as a deploy key

Project → **Settings → Repository → Deploy keys** → Add new key → paste the `.pub` →
**leave "Grant write permissions" unticked**. Repeat for each repo; the same key can be enabled on several projects.

### C3. Describe repos and deployments in `redroom.config.json`

Repos and deployments cannot be set in the app yet. On the Redroom host:

```json
{
  "repos": [
    { "id": "backend", "url": "git@gitlab.com:your-group/your-backend.git", "branch": "main",
      "sshKeyPath": "/opt/redroom/.ssh/gitlab_readonly" }
  ],
  "servers": [
    { "id": "api-1", "name": "API 1", "provider": "aws",
      "connector": { "type": "ssm", "instanceId": "i-0123...", "region": "eu-west-1", "credential": "aws-redroom" },
      "aws": { "instanceId": "i-0123...", "region": "eu-west-1", "credential": "aws-redroom",
               "quarantineSecurityGroupId": "sg-0abc..." },
      "deployments": [
        { "path": "/var/www/api", "repo": "backend", "branch": "main", "owner": "www-data",
          "postRollback": ["php artisan config:cache"] }
      ],
      "uploadDirs": ["/var/www/api/public/uploads"],
      "healthChecks": [{ "url": "https://api.example.com/health" }]
    }
  ]
}
```

- `"credential": "aws-redroom"` must match the name of the AWS key added in Setup.
- A server defined in this file shows read-only in the app; don't also add it in Setup.
- The servers themselves must still be able to `git fetch` from GitLab, because rollback runs `git fetch` on the server.
  If they deploy with `git pull` today, they already can.
- Restart Redroom after editing the file.

---

## Checklist

1. Part A for **one** non-critical instance.
2. Add it in Setup (or the config file) → **Test connection** → wait for the first scan (it becomes the baseline).
3. Settings → **Send test alert** to your phone.
4. Add the Claude key (Part B) and the GitLab repo (Part C), then restart Redroom.
5. Watch it for a few days, tune noisy findings, accept a fresh baseline.
6. Try each action on a **throwaway** server, especially isolate, release and rollback.
7. Add the other servers a few at a time.
