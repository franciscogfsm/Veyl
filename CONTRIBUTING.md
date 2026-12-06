# Contributing to Veyl

Thanks for helping. Veyl's bar: every claim is measured, every decision is explained, and nothing touches a customer's traffic.

## Layout

```
engine/   Go engine (stdlib only). cmd/veyl, cmd/veyl-bench, cmd/veyl-demo; internal/*
web/      Next.js dashboard, landing page, public demo
deploy/   Caddy, VPS guide
engine/internal/store/migrations/  SQLite schema (versioned, applied at startup)
docs/     research, benchmarks
brand/    logo and social assets
```

## Develop

```bash
# engine + simulated provider (no Vercel account needed)
cd engine && go run ./cmd/veyl serve --sim          # API on :8080, admin token "dev"

# dashboard
cd web && npm ci && npm run dev                     # http://localhost:3000/demo
# live console against the sim engine: /login → self-hosted token "dev"
```

## Before opening a PR

```bash
sh scripts/check.sh    # gofmt, go vet, go test, tsc, eslint, next build
```

There is no hosted CI (no GitHub Actions). Run the checks locally before opening a PR.

- Detection changes: run `go run ./cmd/veyl-bench` and `go run ./cmd/veyl-scenarios -seeds 2000 -first 5001`, and include the before/after numbers. Inspect any seed with `-explain <seed>`. A change that raises recall by adding false positives on benign actors will not be merged. The scenario gate in `go test ./internal/bench` must stay green: no verified crawler above low confidence, no benign client flagged on any plan, no benign client denied a real page, recall on classic attackers of at least 0.99 on Pro and Enterprise and 0.87 on Hobby, and per-type floors for the AI pentest agents (see SCENARIOS.md).
- New signals must set `observed`, `why` and `uncertainty`, and belong to an independence class.
- Anything that writes to a provider must be covered by a test proving Shadow Mode never calls it and customer rules are never modified.
- Never add a dependency to the engine without a measured reason.
- Regenerate the demo dataset (`go run ./cmd/veyl-demo`) when engine output shapes change.

## Ground rules

- Use documented provider APIs only.
- Never use real customer data or real third-party IPs in fixtures. Use RFC 5737 / RFC 3849 ranges.
- Benchmarks are synthetic and must say so.
