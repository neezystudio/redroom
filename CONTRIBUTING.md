# Contributing

1. `npm install`, then `npm test` and `npm run typecheck` must pass.
2. Detectors: add a test in `apps/server/test/` with a probe excerpt that triggers the rule and one that must not.
3. Actions: every parameter must be validated with a strict regex and shell-quoted with `sq()`. Save evidence before changing anything. Never delete files: quarantine them.
4. The probe must stay read-only and small (AWS SSM caps output at 24,000 characters).
5. Never commit real hostnames, IPs, keys, or `.env` / `redroom.config.json`.
