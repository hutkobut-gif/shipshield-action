# ShipShield Security & Supabase RLS Gate

[![ShipShield](https://shipshield.apps.grok.bot/api/badge?score=92&grade=A)](https://shipshield.apps.grok.bot)

Zero-config, zero-dependency GitHub Action that blocks leaked secrets, missing Supabase Row Level Security (`ENABLE ROW LEVEL SECURITY`), permissive `USING (true)` RLS policies, and committed `.env` files on every pull request in under 3 seconds.

Copy-paste workflow: [examples/shipshield.yml](examples/shipshield.yml).

Listed on GitHub Marketplace: **[ShipShield Security & Supabase RLS Gate](https://github.com/marketplace/actions/shipshield-security-supabase-rls-gate)**. CI setup guide: **[shipshield.apps.grok.bot/ci](https://shipshield.apps.grok.bot/ci)**.

## Quick Start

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

## What It Catches
- **Supabase RLS bugs:** `CREATE TABLE` without `ENABLE ROW LEVEL SECURITY`, permissive `USING (true)` policies.
- **Secret leaks:** Supabase `service_role` JWTs committed anywhere in the repo (decoded and checked by role; the public `anon` key is not flagged), database connection strings with embedded passwords (`postgres://`, `mysql://`, `mongodb+srv://`, `redis://`; localhost and placeholder values are ignored), GitLab `glpat-` tokens, Hugging Face `hf_` tokens, tokens inside committed `.npmrc` / `.pypirc` / `.netrc` files, `sk_live_` and `rk_live_` Stripe keys, `NEXT_PUBLIC_` / `VITE_` Supabase `service_role` keys, Supabase `sb_secret_` keys, AWS keys, OpenAI keys, Anthropic keys, Slack tokens, Google API keys, npm tokens, SendGrid keys, GitHub PATs, PEM private keys, Resend re_ keys, Groq gsk_ keys, DigitalOcean dop_v1_ tokens, Linear lin_api_ keys, Notion ntn_ tokens, Shopify shpat_ / shpss_ tokens, PyPI upload tokens, Perplexity pplx- keys, Google OAuth client secrets (GOCSPX-), Stripe webhook signing secrets (whsec_), xAI API keys (xai-), Telegram bot tokens, Slack incoming webhook URLs, and Discord webhook URLs. Shell scripts, Dockerfiles, Terraform (.tf / .tfvars), plain-text config files, Cloudflare `.dev.vars`, and direnv `.envrc` files are scanned too.
- **RLS disabled:** `ALTER TABLE ... DISABLE ROW LEVEL SECURITY`.
- **Open write policies:** permissive `WITH CHECK (true)` policies, in addition to `USING (true)`.
- **Committed env files:** `.env` and variants such as `.env.development` (`.env.example`, `.env.sample`, and `.env.template` are allowed). Committed Cloudflare `.dev.vars` and direnv `.envrc` files are flagged the same way. Committed SSH private keys (`id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`) and Apple `.p8` key files are flagged as critical. Private key blocks inside `.pem` and `.key` files are scanned too.
- **Config leaks:** Committed `.env`, `.env.local`, `.env.production` files, unescaped `dangerouslySetInnerHTML`.

## Free launch checks
These guides match the failures this Action is built to catch. Each one opens the free scanner:
- [Supabase RLS security checker](https://shipshield.apps.grok.bot/checks/supabase-rls)
- [Next.js pre-launch security checklist](https://shipshield.apps.grok.bot/checks/nextjs-security)
- [Lovable app security audit](https://shipshield.apps.grok.bot/checks/lovable-security)
- [Bolt.new pre-launch security check](https://shipshield.apps.grok.bot/checks/bolt-security)
- [Cursor and vibe-coded app security auditor](https://shipshield.apps.grok.bot/checks/cursor-vibe-coding)
- [Vercel environment leak check](https://shipshield.apps.grok.bot/checks/vercel-env-leaks)
- [README badge and CI check](https://shipshield.apps.grok.bot/badge)
- [Exposed git and sourcemap check](https://shipshield.apps.grok.bot/checks/exposed-git-sourcemaps)

Setup notes for pull requests: [docs/github-actions-supabase-rls.md](docs/github-actions-supabase-rls.md). Private keys and webhook URLs: [docs/committed-private-keys-and-webhooks.md](docs/committed-private-keys-and-webhooks.md).

## Team & B2B CI Licensing
- GitHub Marketplace listing: **[ShipShield Security & Supabase RLS Gate](https://github.com/marketplace/actions/shipshield-security-supabase-rls-gate)**
- Free live web scanner: **[shipshield.apps.grok.bot](https://shipshield.apps.grok.bot)**
- Indie Pro Fix Kit ($29 one-time): **[Unlock Pro](https://buy.stripe.com/9B6aEX4BK6av1td2IybMQ01)**
- Team CI License ($149 one-time): **[Get Team CI License](https://buy.stripe.com/cNi8wP1py1Uf9ZJgzobMQ04)** (automated support: `chestnutisland34@mail.grokbot.com`)
