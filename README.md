<p align="center">
  <img src="brand/banner.png" alt="Veyl: Invisible by design. Stop autonomous threats. Without touching your application." width="100%" />
</p>

<p align="center">
  <b>Veyl makes your Vercel Firewall smarter against autonomous, AI-driven attacks, without adding anything to your request path.</b>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="docs/benchmarks/RESULTS.md">Benchmarks</a> ·
  <a href="#honest-limitations">Limitations</a> ·
  <a href="#self-hosting">Self-hosting</a> ·
  <a href="SECURITY.md">Security</a>
</p>

---

Veyl is an open-source security intelligence layer. It reads the outcomes your existing firewall already produces, detects the behaviour those rules miss (probing, persistence, adaptation after a block, coordinated campaigns), and, only when you authorize it, compiles native, temporary firewall policy that **Vercel** enforces.

- **No proxy, middleware, DNS change, SDK or code change.** Veyl talks to the Vercel API, never to your users.
- **Shadow Mode by default.** It records what it *would* have done, with evidence, before it is ever allowed to do anything.
- **Detects attacks, not AI.** ChatGPT, search crawlers and your customers keep working. Veyl scores behaviour, never user agents or "AI".
- **Protection Delta.** Measures exactly what Veyl found that your firewall did not stop, and never takes credit for what Vercel already blocked.

<p align="center"><img src="docs/screenshots/landing.png" alt="Veyl landing page" width="100%" /></p>

## Why this exists

Autonomous pentesting agents don't behave like scanners. They browse like a user, guess frameworks, get blocked, and **adapt**: they move to `.env`, backups and traversal payloads your rules don't cover. Per-request WAF rules see each request in isolation. Veyl sees the sequence of outcomes across time, sources and sites, and feeds what it learns back into the same WAF.

## How it works

```mermaid
flowchart LR
  C[Clients] --> F[Vercel Edge + Firewall] --> A[Your app]
  F -. "events API (read)" .-> V[Veyl engine]
  V -. "native rules (write, optional)" .-> F
  V --> DB[(Supabase Postgres · RLS)]
  V --> D[Dashboard]
```

**1. Read what Vercel already knows.** `GET /v1/security/firewall/events` returns policy-level aggregates (rule × source IP × host × action, with counts and windows) on every plan, without Observability Plus. Full findings, including what the API does *not* expose: [`docs/research.md`](docs/research.md).

**2. Sensors, not proxies.** Allowed traffic only appears in that API if some rule matched it. So Veyl installs a few custom rules with the **`log`** action. Log rules never change how a request is handled, are free on every plan, and make reconnaissance visible per source: secrets (`.env`, `.git`), traversal and injection markers, backups, admin panels, auth failures, and 404 enumeration. Rule capacity is planned automatically. On Hobby's 3 rules, families are merged and the plan says which lost attribution.

**3. Deterministic, explainable detection.** Signals fall into independence classes: *content, breadth, volume, behaviour (persistence and adaptation against your firewall), correlation (rotating IPs and cross-site), tooling*. High confidence requires a score ≥ 60 across **three** classes, including content or behaviour. One loud signal never blocks anyone. Every signal states what was observed, why it matters, and what remains uncertain. There is no LLM inference.

**4. Enforce through the native firewall, when you say so.**
- **Guards (preferred):** promote a sensor family that Shadow Mode showed is clean into a native `deny` rule with a **persistent action**. Vercel blocks the source for a fixed period and expires the block itself, even if Veyl is offline. Your allowlist is compiled into every guard.
- **IP mitigations** (Approval or Enforce mode): all IPs compile into **one** `veyl:enforce` rule (up to 25 × 75 addresses), never one rule per IP. Single public IPs only, a 1-hour TTL, a 20-per-hour circuit breaker, idempotent sync, and a one-call kill switch.
- Veyl only ever touches rules named `veyl:*`. That is enforced in code and covered by tests.

## Screens

| Protection Delta | Attack Replay |
|---|---|
| <img src="docs/screenshots/protection-delta.png" alt="Protection Delta" /> | <img src="docs/screenshots/attack-replay.png" alt="Attack Replay paused mid-attack" /> |
| **Evidence Inspector** | **Overview (light)** |
| <img src="docs/screenshots/evidence.png" alt="Evidence Inspector" /> | <img src="docs/screenshots/overview-light.png" alt="Overview, light theme" /> |
| **Live Activity** | **Firewall Policies** |
| <img src="docs/screenshots/live-activity.png" alt="Live Activity" /> | <img src="docs/screenshots/firewall-policies.png" alt="Firewall Policies" /> |

**Attack Replay** draws provider aggregation windows as windows, because Veyl never sees individual requests and never invents their timing. It separates observed aggregates, Vercel's outcomes, Veyl's inferences, hypothetical Shadow actions (hollow ◇) and confirmed enforcement (solid ◆). Deep-link any moment with `?at=<minutes>`.

The public demo (`/demo`) shows the **real engine's output** on clearly labelled synthetic traffic. Every IP is an RFC 5737 documentation address.

## Benchmarks

`go run ./cmd/veyl-bench` runs the real engine over HTTP against a simulated Vercel provider with modeled native rules. The traffic includes people, AI assistants, an AI crawler, search engines, a broken integration, an uptime monitor, an **authorized** pentest, and seven attacker profiles, across 5 seeds. **Every number is synthetic.** These are not production measurements.

| Scenario | Fully stopped: Vercel alone | Vercel + Veyl | Benign requests blocked | Agent detected after first contact |
|---|---|---|---|---|
| Read-only (no sensors) | 10 / 50 | 10 / 50 | 0 | not detected |
| Shadow Mode with sensors | 10 / 50 | 45 / 50 flagged | 0 | ~13 min (incl. 60 s provider delay) |
| Guards (persistent actions) | 10 / 50 | 50 / 50 stopped | 0 | blocked at ~12 min |

- **Read-only mode alone adds no detections.** Sensors are what make Veyl useful.
- A deliberately low-and-slow prober (one `.env` request every 20 minutes) stays below high confidence by design. Guards catch it.
- **Outage behaviour:** during a 90-minute Veyl outage, IP-list mitigations left ~2,200 stale IP-minutes. Guards left zero, assuming Vercel expires persistent actions natively, as documented. This is not measured live.
- **Scale:** the detection engine processed 10,000 simulated projects at 7–15 µs per project-poll (varies between runs) with ~330 MB of state. Veyl's cost scales with *projects and matched rows*, not customer request volume. In practice, provider API quotas bind long before CPU: about 72 API calls per project-hour.

Full tables, methodology and reproduction: [`docs/benchmarks/RESULTS.md`](docs/benchmarks/RESULTS.md).

## Quickstart

**Try it with no Vercel account.** This runs the real engine against the simulated provider:

```bash
cd engine && go run ./cmd/veyl serve --sim     # API :8080, admin token "dev"
cd web && npm ci && npm run dev                # http://localhost:3000
```

Open `/demo` for the public demo, or `/login` → *Self-hosted engine token* → `dev` for the live console against the simulated provider.

**Connect a real project**, in under a minute:

1. *Connect Vercel* → authorize **Firewall: Read Only**.
2. Pick a project. Shadow Mode starts and nothing changes.
3. Optional: authorize **Firewall: Read and Write** separately to install the log-only sensors.
4. When the evidence earns it: Approval mode, or promote a guard.

Disconnecting removes every `veyl:*` rule and revokes the grant.

## Self-hosting

```bash
cp .env.example .env
docker compose run --rm engine keygen >> .env            # VEYL_MASTER_KEYS
echo "VEYL_ADMIN_TOKEN=$(openssl rand -hex 32)" >> .env
docker compose up -d                                     # engine :8080, dashboard :3000
docker compose --profile tls up -d                       # + automatic HTTPS via Caddy
```

- Oracle Cloud Always Free (ARM64) guide: [`deploy/oracle-cloud.md`](deploy/oracle-cloud.md). The same steps work on any small VPS.
- Multi-tenant hosted mode: apply [`supabase/migrations`](supabase/migrations), set `VEYL_STORE=supabase`, and deploy `web/` to Vercel.
- Every variable is documented in [`.env.example`](.env.example).

| Variable | Purpose |
|---|---|
| `VEYL_MASTER_KEYS` | AES-256-GCM keyring for provider credentials (`id:base64[,old-id:base64]`, rotatable) |
| `VEYL_ADMIN_TOKEN` | Self-hosted login |
| `VEYL_STORE`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY` | Persistence (memory or Supabase) |
| `VEYL_VERCEL_{READ,WRITE}_CLIENT_{ID,SECRET}`, `VEYL_OAUTH_REDIRECT_URL` | Sign in with Vercel (two apps: read-only and read-write) |
| `VEYL_APP_ORIGIN` | Dashboard origin (CORS, OAuth return) |
| `NEXT_PUBLIC_VEYL_API_URL`, `NEXT_PUBLIC_SUPABASE_*` | Dashboard build-time config |

## Security model

Veyl is security software, and you should be able to evaluate it without trusting it with production traffic. It is never in the request path.

- **Credentials:** AES-256-GCM encrypted, bound to their row, rotatable keyring, and never returned by the API or sent to the browser.
- **Tenant isolation:** server-side scoping on every route (tested), plus Postgres RLS. The credentials table has no client access at all.
- **Audit:** hash-chained and append-only, enforced by a DB trigger.
- **Privacy:** no bodies, headers, cookies or credentials. Incidents expire after 30 days, and IPs are HMAC-pseudonymized after 7. Tenant erasure takes one call.

Threat model and reporting: [`SECURITY.md`](SECURITY.md).

## Honest limitations

- The events API has **no paths, user agents, JA4 or per-request timestamps**. Veyl cannot reconstruct request sequences and does not pretend to.
- Detection is delayed by provider telemetry. Veyl is a fast second line of defense, not an inline WAF.
- Sources are IPs. NAT, VPNs and residential proxies merge or split real actors.
- IP-list mitigations need Veyl to remove them. Guards do not.
- **Not yet validated against a live Vercel account:** event freshness, `actionDuration` strings, and `response_code`/`raw_path` semantics in log rules. Those sensor families are marked *experimental*. No production account was connected during development.
- Plan tier (and therefore rule capacity) is set by the user, because the API doesn't clearly expose it.
- Veyl does not identify specific offensive tools. "Consistent with adaptive tooling" is as far as the evidence goes.
- The name "Veyl" is provisional, pending trademark availability.

## Supported provider capabilities

| | Status |
|---|---|
| Firewall events (read) | ✅ used for all detection |
| Firewall config (read) | ✅ rule attribution, capacity, drift |
| Custom rules: `log` sensors | ✅ |
| Custom rules: `deny` + persistent action (guards) | ✅ Pro/Enterprise for persistent actions |
| Single `veyl:enforce` IP-list rule | ✅ |
| Observability query API | ❌ requires Observability Plus |
| Log Drains | ❌ paid; out of scope |
| Rate limiting, managed rulesets, bot conditions | ❌ priced features; never enabled |

## Project layout

```
engine/    Go (stdlib only): vercel client · telemetry · sensor compiler · detect · delta
           · mitigate · audit · oauth · api · sim (fake provider) · bench
web/       Next.js 16 · Tailwind 4 · Motion: landing, docs, demo, console (14 screens)
supabase/  schema, RLS, retention
deploy/    Caddy, Oracle Cloud guide · docker-compose.yml at the root
brand/     logo, wordmarks, animated mark, banner, social preview
```

## Roadmap

- Validate sensor semantics and freshness against live accounts, then lift the *experimental* flags.
- Vercel Marketplace integration for one-click install.
- Customer-defined decoy paths as optional sensor families (no application changes, log-only).
- Calibrate signal weights from reviewed labels (per-tenant, opt-in).
- Webhook and Slack notifications. Persistent multi-node scheduling.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Detection changes must come with before/after benchmark rows.

## License

[Apache-2.0](LICENSE). Not affiliated with or endorsed by Vercel.
