# Redroom

Open-source incident response for small teams that run their own Linux servers.

Redroom watches your servers (AWS or any VPS), tells you **what kind of attack** is happening, alerts your phone, and gives you one-tap, human-approved responses: preserve evidence, block an address, kill a process, remove a backdoor key or cron job, quarantine a web shell, **isolate the server**, or **roll back to the last known-good deployment**.

It is a PWA: install it on your phone from the browser, and alerts arrive as push notifications.

> Status: early (v0.1). Use it alongside, not instead of, your provider's security tooling.

## What it does

| | |
|---|---|
| **Connects** | over SSH (key auth, host-key pinning) or **AWS Systems Manager** (no open ports). |
| **Scans** | every few minutes with one read-only bash probe: logins and failed logins, SSH keys, root/sudo users, processes, listening ports, outbound connections, cron, deployed git commit and changed files, script files in upload folders, web-shell patterns, hashes and permissions of system config files, disk/memory/load, plus HTTP health checks. |
| **Reads your repos** | keeps read-only mirrors of your backend repositories, so it knows whether the code running on a server is a commit your repo knows, and which commits were seen running clean. |
| **Classifies** | findings into attack kinds mapped to MITRE ATT&CK: SSH brute force, suspicious login, unauthorized key, privilege escalation, web shell, code tampering, cryptominer, reverse shell, persistence, backdoor listener, C2 traffic, config tampering, resource exhaustion, outage. |
| **Alerts & reports** | web push (PWA), **WhatsApp / Facebook Messenger / Signal via CallMeBot**, Slack, Telegram, or any webhook. Alerts fire when an incident opens or escalates; a daily report summarises every server. |
| **Responds** | with planned actions you approve (password re-entry). Every action saves evidence first, and an audit log keeps who did what. |
| **AI analyst (optional)** | Claude, Gemini, or any OpenAI-compatible model (including a local one) reads the incident and explains what is going on, how they likely got in, and what to do first. It can only suggest. |

## How it works

```
 your phone (PWA) ──HTTPS──▶ Redroom server ──SSH / AWS SSM──▶ your servers
                               │   ▲                               (read-only probe,
                               │   └── git fetch (read-only) ◀── your repos   approved actions)
                               ├── SQLite (incidents, snapshots, audit)
                               └── alerts: web push, Slack, Telegram, webhook
```

1. **Baseline.** The first successful scan of a server becomes its baseline: what "normal" looks like. You can accept a later scan as the new baseline once you have checked it.
2. **Detect.** Each scan is compared with the baseline and with fixed rules. New findings open (or join) an incident for that server.
3. **Known-good.** When a scan is clean, the commits running on the server are marked *known-good*. Rollback offers these first.
4. **Respond.** Pick a suggested action, read the exact plan, confirm with your password. Redroom runs it over the same connection and records the output.

## Quick start

Requirements: Node 22.13+, git, and SSH keys or AWS credentials for the servers you want to watch.

```bash
git clone https://github.com/neezystudio/redroom.git && cd redroom
npm install
cp .env.example .env
cp redroom.config.example.json redroom.config.json   # edit: your servers and repos

npm run hash-password -- "a long passphrase you will remember"   # paste into .env
npm run vapid                                                     # paste into .env (push alerts)

npm run build
npm start          # http://127.0.0.1:7341
```

For development: `npm run dev` (API on :7341, PWA with hot reload on :5173).

Put Redroom behind HTTPS (Caddy, nginx, Cloudflare Tunnel, Tailscale) before using it from your phone. Push notifications need HTTPS.

Step-by-step for AWS (SSM, IAM policy, quarantine group), the Claude API key and GitLab deploy keys: [docs/SETUP-AWS-CLAUDE-GITLAB.md](docs/SETUP-AWS-CLAUDE-GITLAB.md).

## Configuration

There are two ways to add servers, and they can be mixed:

- **In the app (quick):** *Setup* → add a credential (SSH private key, SSH password, or AWS IAM access key, optionally with a role to assume), then *Add a server*: pick the provider (AWS, Google Cloud, Azure, DigitalOcean, Hetzner, Linode, Vultr, Oracle, or other), connector (SSH or AWS SSM) and credential. *Test connection* logs in, checks for root/sudo, and offers to pin the SSH host key. Saving starts the first scan. Every change needs your password and goes in the audit log.
- **In `redroom.config.json` (heavy):** deployments, rollback, git repos and thresholds. These servers show in the app read-only. They can use key files and AWS profiles on the Redroom host, or a stored credential: `"credential": "name"` in `connector` or `aws`.

Credentials added in the app are encrypted (AES-256-GCM) in the database with `REDROOM_SECRET_KEY` from `.env` (`openssl rand -base64 32`). Without it, Redroom creates `data/vault.key` next to the database, which only protects against a leaked database file. Keep `REDROOM_SECRET_KEY` out of backups of `data/`; if it changes, stored credentials must be re-entered. Secret values are never sent back to the browser: the app shows only the key fingerprint, the public key (to put in `authorized_keys`) or a masked access key id. Providers and credential types are plain lists in [`packages/shared/src/access.ts`](packages/shared/src/access.ts), so adding one is a small change.

`redroom.config.json` lists servers and repos; secrets stay in `.env` or in files on the Redroom host. See [`redroom.config.example.json`](redroom.config.example.json).

| Key | Meaning |
|---|---|
| `connector` | `{"type":"ssh", host, user, privateKeyPath \| credential, hostKeySha256}` or `{"type":"ssm", instanceId, region, profile \| credential}` |
| `provider` | Optional hosting provider id (`aws`, `hetzner`, `digitalocean`, …). |
| `aws` | Enables EBS evidence snapshots, and network isolation through `quarantineSecurityGroupId` (a group with no inbound rules). |
| `deployments` | Git checkouts on the server: `path`, `repo`, `branch`, `owner`, `postRollback` commands, and `ignore` paths that change at runtime. |
| `uploadDirs` | Folders that should never contain scripts. |
| `watchFiles` | Extra files to watch (absolute paths, `*` globs), e.g. `/opt/app/.env`. Always watched: passwd/shadow/group, sudoers(.d), sshd_config(.d), PAM, `/etc/ld.so.preload`, `rc.local`, `/etc/systemd/system` units, shell profiles, `/etc/hosts`, nginx/apache config. A change, new file, removal, unsafe mode or non-root owner raises a *config tampering* finding; after a planned change, accept a new baseline. |
| `adminCidrs` | Addresses kept open on port 22 when isolating with the host firewall (no AWS). |
| `healthChecks` | URLs checked from the Redroom host. |

### Server-side access

- **Scanning** needs a login that can read logs and other users' SSH keys: root over SSM, or an SSH user with passwordless `sudo`. Without it, scans still run but some sections are empty (the UI says so).
- **Actions** run as root (SSM, or `sudo -n bash -s` over SSH).

### AWS permissions

Use two profiles: a read-only one for scanning, and a responder profile for actions.

- Scan: `ssm:SendCommand` (document `AWS-RunShellScript`, on the tagged instances only), `ssm:GetCommandInvocation`.
- Respond: the above, plus `ec2:DescribeInstances`, `ec2:CreateSnapshot`, `ec2:CreateTags`, and `ec2:ModifyInstanceAttribute` (for isolation).

## WhatsApp, Messenger and Signal (CallMeBot)

[CallMeBot](https://www.callmebot.com) sends free messages to **your own** WhatsApp, Facebook Messenger or Signal.

1. From your phone, message the CallMeBot bot as described on their site for each app you want. It replies with an API key.
2. Put the keys in `.env` (`CALLMEBOT_WHATSAPP_PHONE` + `CALLMEBOT_WHATSAPP_APIKEY`, `CALLMEBOT_FACEBOOK_APIKEY`, `CALLMEBOT_SIGNAL_PHONE` + `CALLMEBOT_SIGNAL_APIKEY`).
3. In the app: Settings → *Send a test alert*.

CallMeBot is rate limited, so Redroom sends one message at a time, splits long reports, and only forwards alerts at `CALLMEBOT_MIN_SEVERITY` (default `medium`) or above. The daily report goes out at `REPORT_HOUR` (default 08:00, Redroom host time); *Send the daily report now* triggers it on demand. API keys are never logged.

## AI analyst

Set in `.env`:

| Provider | Settings |
|---|---|
| Claude (Anthropic) | `AI_PROVIDER=anthropic`, then either `ant auth login` on the Redroom host or `ANTHROPIC_API_KEY`. Default model `claude-opus-5-5`. |
| Gemini (Google, the models behind Antigravity) | `AI_PROVIDER=gemini`, `GEMINI_API_KEY`, `AI_MODEL` |
| OpenAI-compatible (OpenAI, OpenRouter, Groq, local Ollama/vLLM) | `AI_PROVIDER=openai`, `OPENAI_BASE_URL`, `AI_MODEL`, `OPENAI_API_KEY` if needed |

What is sent: the incident's findings and a bounded excerpt of the latest snapshot (processes, logins, keys by fingerprint, ports, cron, changed file names). **Never** raw logs or file contents. Strings are scrubbed of common secret formats (private keys, AWS keys, JWTs, API tokens, URL passwords, `password=` values) before sending. Set `AI_REDACT_IPS=true` to mask addresses too, or use a local model so nothing leaves your network.

The analyst returns structured JSON (attack kind, confidence, likely entry point, indicators, ranked actions from Redroom's fixed list). It cannot run anything.

## Security model

Redroom holds the keys to your servers, so treat its host as the most sensitive machine you have.

- Run it on a separate, small machine. Never on a server it watches.
- Keep it off the public internet: VPN, Tailscale, or an identity-aware proxy in front.
- Stored credentials are encrypted with `REDROOM_SECRET_KEY`. Testing a connection needs your password, because it sends a stored credential to the host you name (a password credential is revealed to that host; prefer keys).
- Single admin login (scrypt), 12-hour httpOnly SameSite=Strict session, CSRF header on every change, login rate limit.
- Two-factor login (TOTP, any authenticator app): turn it on in *Settings*. The secret is encrypted with the vault key, each code works once, and ten single-use recovery codes are shown at enrolment (only hashes are kept). Turning it on or off logs out every other session; turning it off needs the password and a current code. Locked out? On the Redroom host: `npm run reset-2fa` (turns it off and logs everyone out).
- Every action is re-planned on the server and needs your password again. Parameters are validated and shell-quoted, so nothing read from a server is ever executed.
- Actions save evidence before changing anything (`/var/lib/redroom/evidence/` on the server, EBS snapshots on AWS). Files are quarantined, never deleted.
- Rollback refuses commits that are not on the deployment's branch and warns about commits never seen running clean. Database migrations are not rolled back.

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Limits (v0.1)

- One admin user. No roles yet.
- Probe output over SSM is capped at 24,000 characters by AWS, so the probe keeps sections short.
- Host-firewall isolation uses iptables (nftables-only hosts need the iptables-nft shim).
- Rules are heuristics: expect some false positives at first, and accept a fresh baseline after planned changes.

## Roadmap

- Multiple users with roles
- Agent mode (outbound-only push from servers)
- Pipeline-based rollback (trigger GitHub/GitLab deploy jobs)
- More detectors (SQL injection in access logs, unusual outbound volume)

## License

[Apache 2.0](LICENSE)
