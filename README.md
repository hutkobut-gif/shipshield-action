# ShipShield Security & Supabase RLS Gate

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
- **Secret leaks:** Supabase `service_role` JWTs committed anywhere in the repo (decoded and checked by role; the public `anon` key is not flagged), database connection strings with embedded passwords (`postgres://`, `mysql://`, `mongodb+srv://`, `redis://`; localhost and placeholder values are ignored), GitLab `glpat-` tokens, Hugging Face `hf_` tokens, tokens inside committed `.npmrc` / `.pypirc` / `.netrc` files, `sk_live_` and `rk_live_` Stripe keys, `NEXT_PUBLIC_` / `VITE_` Supabase `service_role` keys, Supabase `sb_secret_` keys, AWS keys, OpenAI keys, Anthropic keys, Slack tokens, Google API keys, npm tokens, SendGrid keys, GitHub PATs, PEM private keys, Resend re_ keys, Groq gsk_ keys, DigitalOcean dop_v1_ tokens, Linear lin_api_ keys, Notion ntn_ tokens, Shopify shpat_ / shpss_ tokens, PyPI upload tokens, Perplexity pplx- keys, Google OAuth client secrets (GOCSPX-), Stripe webhook signing secrets (whsec_), xAI API keys (xai-), and Telegram bot tokens. Shell scripts, Dockerfiles, Terraform (.tf / .tfvars), and plain-text config files are scanned too.
- **RLS disabled:** `ALTER TABLE ... DISABLE ROW LEVEL SECURITY`.
- **Open write policies:** permissive `WITH CHECK (true)` policies, in addition to `USING (true)`.
- **Committed env files:** `.env` and variants such as `.env.development` (`.env.example`, `.env.sample`, and `.env.template` are allowed).
- **Config leaks:** Committed `.env`, `.env.local`, `.env.production` files, unescaped `dangerouslySetInnerHTML`.

## Team & B2B CI Licensing
- GitHub Marketplace listing: **[ShipShield Security & Supabase RLS Gate](https://github.com/marketplace/actions/shipshield-security-supabase-rls-gate)**
- Free live web scanner: **[shipshield.apps.grok.bot](https://shipshield.apps.grok.bot)**
- Indie Pro Fix Kit ($29 one-time): **[Unlock Pro](https://buy.stripe.com/9B6aEX4BK6av1td2IybMQ01)**
- Team CI License ($149 one-time): **[Get Team CI License](https://buy.stripe.com/cNi8wP1py1Uf9ZJgzobMQ04)** (automated support: `chestnutisland34@mail.grokbot.com`)
