# Committed private keys, Slack webhooks, and Discord webhooks

ShipShield's GitHub Action scans pull requests for private key files and chat webhook URLs that should never be committed.

## What this check flags

- SSH private keys committed as `id_rsa`, `id_dsa`, `id_ecdsa`, or `id_ed25519`.
- Apple `.p8` private key files.
- Private key blocks (`BEGIN PRIVATE KEY`, including RSA, EC, and OpenSSH) inside scanned files, including `.pem` and `.key`. Public certificate `.pem` files that do not contain a private key are not flagged by filename.
- Slack incoming webhook URLs (`https://hooks.slack.com/services/...`).
- Discord webhook URLs (`https://discord.com/api/webhooks/...` and `discordapp.com`).

These findings are critical. With the default `fail-on-critical: "true"`, the check fails the pull request.

## Add it to CI

```yaml
name: ShipShield Security Gate
on: [pull_request, push]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hutkobut-gif/shipshield-action@v1
        with:
          fail-on-critical: "true"
```

Copy-paste file: [examples/shipshield.yml](../examples/shipshield.yml).

## If a key or webhook was committed

1. Remove the file or URL from the repository.
2. Rotate the SSH key, Apple key, Slack webhook, or Discord webhook. Removing it from the latest commit does not remove it from git history.
3. Store the replacement in CI secrets or a secret manager, not in the repo.

## Related free checks

- [Exposed git and sourcemap check](https://shipshield.apps.grok.bot/checks/exposed-git-sourcemaps)
- [Vercel environment leak check](https://shipshield.apps.grok.bot/checks/vercel-env-leaks)
- [ShipShield CI setup](https://shipshield.apps.grok.bot/ci)
- [GitHub Marketplace listing](https://github.com/marketplace/actions/shipshield-security-supabase-rls-gate)

Team CI license ($149 one-time): [Get Team CI License](https://buy.stripe.com/cNi8wP1py1Uf9ZJgzobMQ04). Indie Pro Fix Kit ($29 one-time): [Unlock Pro](https://buy.stripe.com/9B6aEX4BK6av1td2IybMQ01).
