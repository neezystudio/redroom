# Redroom: where we are (17 Dec 2026)

Repo: https://github.com/neezystudio/redroom (local: `~/Documents/SourceCode/redroom`, branch `main`)
Licence: Apache-2.0. Stack: TypeScript, npm workspaces (`apps/server`, `apps/web`, `packages/shared`).

## Done (v0.1)

- **Server** (`apps/server`, Fastify 5 + node:sqlite)
  - Connectors: SSH (key auth, optional host-key pinning) and AWS SSM (`AWS-RunShellScript`).
  - Read-only bash probe (`src/collectors/probe.ts`): logins/failed logins, SSH keys, root/sudo users, processes, suspicious command lines, listening ports, outbound connections, cron, deployed git commit + changed files, scripts in upload folders, web-shell patterns, disk/memory/load. Plus HTTP health checks from Redroom.
  - Baseline: first good scan = "normal"; "Accept latest scan as baseline" in the UI (password).
  - Detectors (`src/detectors/index.ts`), 14 attack kinds with MITRE ids: brute force, suspicious login, unauthorized key, privilege escalation, web shell, code tampering, cryptominer, reverse shell, persistence (cron), backdoor listener, C2 traffic, config tampering, resource exhaustion, outage.
  - **Config file integrity** (`src/detectors/files.ts`): the probe hashes (sha256 prefix), mode and owner of passwd/shadow/group, sudoers(.d), sshd_config(.d), PAM, ld.so.preload, rc.local, /etc/systemd/system units, shell profiles, /etc/hosts, nginx/apache config, plus per-server `watchFiles`. Per-file severity (PAM and ld.so.preload critical). Baseline-free rules: ld.so.preload in use, world-readable shadow, non-root owner of auth files. Baselines from before this, or new `watchFiles` patterns, adopt the current state instead of alerting. /etc/init.d is left out on purpose (changes on package upgrades).
  - Incidents: findings grouped per server, severity only goes up while open, timeline, notes, statuses.
  - Repos (`src/repos.ts`): read-only bare mirrors; "deployed commit not in repo" check; known-good commits = running on clean scans.
  - Actions (`src/actions/`), planned → shown → password → re-planned server-side → run as root, evidence first:
    snapshot (on-host evidence tarball + EBS snapshots), isolate (AWS quarantine SG or iptables) / release, block IP, kill process, remove SSH key, remove cron entry, quarantine file, rollback to a commit (refuses commits not on the branch, warns if never seen clean, quarantines untracked scripts, runs postRollback).
  - Alerts: web push, **CallMeBot (WhatsApp / Messenger / Signal)**, Slack, Telegram, webhook. CallMeBot gets alerts ≥ `CALLMEBOT_MIN_SEVERITY` (default medium), messages are queued 4 s apart and split.
  - **Daily report** at `REPORT_HOUR` (default 08:00) to all chat channels; "Send the daily report now" in Settings.
  - AI analyst (optional): Claude via Anthropic SDK (`claude-opus-5-5`, structured output, cached system prompt), Gemini, or any OpenAI-compatible endpoint. Bounded, secret-scrubbed payload; suggestions only.
  - **Setup in the app**: encrypted credential vault (SSH key, SSH password, AWS IAM key with optional assume-role), provider list (AWS, GCP, Azure, DigitalOcean, Hetzner, Linode, Vultr, Oracle, other), add/edit/remove servers, test connection with host-key pinning. Config-file servers stay read-only and can reference vault credentials.
  - **Two-factor login (TOTP)** with recovery codes and `npm run reset-2fa` on the host.
  - Security: scrypt admin login, 12 h httpOnly SameSite=Strict session, CSRF header, rate limits, CSP, audit log.
- **PWA** (`apps/web`, React + Vite + vite-plugin-pwa): login, overview (incidents + servers, scan now), incident page (attack explanations, AI analysis, suggested actions, findings, actions taken, timeline), server page (host, keys, logins, ports, deploy history with rollback, baseline), settings (push on this device, test alert, report now).
- **Tests**: 36 vitest tests (paths, TOTP incl. RFC 6238 vectors, vault, server registry, probe incl. a real read-only run, detectors, config file integrity, action parameter validation, redaction, AI schema, CallMeBot). Type-check + build pass; local smoke test of login/CSRF/step-up/PWA passed.

## Not done yet / next steps

Step-by-step for AWS, Claude and GitLab: [SETUP-AWS-CLAUDE-GITLAB.md](SETUP-AWS-CLAUDE-GITLAB.md).


1. **First real run**: pick a small separate machine for Redroom (never a watched server), behind Tailscale or a VPN, with HTTPS.
2. Fill `.env` there: `REDROOM_SECRET_KEY`, admin hash (`npm run hash-password`), VAPID keys (`npm run vapid`), CallMeBot keys, optional AI key.
3. Add one server first, in the app (Setup) or in `redroom.config.json` (SSM preferred on AWS; SSH user with passwordless sudo elsewhere). Pin the SSH host key.
4. AWS: create two IAM profiles (scan: SSM send/get on tagged instances; responder: + EC2 describe/snapshot/tags/modify-attribute) and a quarantine security group.
5. Watch the first few scans, tune false positives, accept a fresh baseline.
6. Test each action on a throwaway server before relying on it (especially isolate and rollback).
7. GitHub: enable private vulnerability reporting (Security tab). CI (`.github/workflows/ci.yml`: typecheck, tests, build on Node 22 and 24) is in place.
8. Roadmap: multi-user, agent mode (outbound-only), pipeline-based rollback, access-log detectors.

## Run locally

```bash
npm install
cp .env.example .env && cp redroom.config.example.json redroom.config.json
npm run hash-password -- "long passphrase"   # paste into .env
npm run vapid                                 # paste into .env
npm run build && npm start                    # http://127.0.0.1:7341
npm test
```

## Notes

- Redroom holds keys to your servers: protect its host more than anything it watches.
- Rollback does not undo database migrations.
- AWS SSM returns at most 24,000 characters of output, so the probe stays compact.
