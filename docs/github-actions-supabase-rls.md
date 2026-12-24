# GitHub Actions check for Supabase RLS and leaked secrets

ShipShield Security & Supabase RLS Gate runs on pull requests and fails the check when it finds a leaked secret, a committed environment file, or a Supabase table created without Row Level Security.

Marketplace listing: [ShipShield Security & Supabase RLS Gate](https://github.com/marketplace/actions/shipshield-security-supabase-rls-gate)

Copy this workflow to `.github/workflows/shipshield.yml`:

```yaml
name: ShipShield Security Gate
on:
  pull_request:
  push:

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hutkobut-gif/shipshield-action@v1
        with:
          fail-on-critical: "true"
```

The same copy-paste file is in [examples/shipshield.yml](../examples/shipshield.yml).

## What a failed check means

- A table was created in SQL without `ENABLE ROW LEVEL SECURITY`, or a policy uses `USING (true)` or `WITH CHECK (true)`.
- A live secret was committed, including Supabase `service_role` keys, database URLs with passwords, and common API tokens.
- A `.env` file, Cloudflare `.dev.vars`, or direnv `.envrc` was committed. Example files named `.env.example`, `.env.sample`, and `.env.template` are allowed.

The job summary links the Team CI License and the free scanner. A clean check is not proof that a deployed app is secure. Pair it with the free URL scan.

## Related free checks

- [CI setup and pricing](https://shipshield.apps.grok.bot/ci)
- [Supabase RLS security checker](https://shipshield.apps.grok.bot/checks/supabase-rls)
- [Next.js pre-launch security checklist](https://shipshield.apps.grok.bot/checks/nextjs-security)
- [Free scanner](https://shipshield.apps.grok.bot)
- Indie Pro Fix Kit ($29 one-time): [Unlock Pro](https://buy.stripe.com/9B6aEX4BK6av1td2IybMQ01)
- Team CI License ($149 one-time): [Get Team CI License](https://buy.stripe.com/cNi8wP1py1Uf9ZJgzobMQ04)
