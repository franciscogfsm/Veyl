<div align="center">
  <img src="brand/icon.svg" width="112" height="112" alt="Veyl icon" />

  <h1>Veyl</h1>

  <p><strong>Catch AI hacking agents on Vercel, from your logs alone.</strong></p>

  <p>Veyl reads your Vercel logs, spots attackers by what they do across many requests,<br/>
  and blocks them with Vercel's own firewall. It never sits in front of your site.<br/>
  No proxy, no DNS change, no SDK, no code. The whole thing runs on a 1 GB VM.</p>

  <p>
    <a href="https://github.com/franciscogfsm/Veyl/stargazers"><img alt="stars" src="https://img.shields.io/github/stars/franciscogfsm/Veyl?label=stars&color=e3b341" /></a>
    <a href="https://github.com/franciscogfsm/Veyl/commits/main"><img alt="last commit" src="https://img.shields.io/github/last-commit/franciscogfsm/Veyl?label=updated&color=0a84ff" /></a>
    <a href="LICENSE"><img alt="licence Apache-2.0" src="https://img.shields.io/badge/licence-Apache--2.0-6193aa" /></a>
    <img alt="Go stdlib only" src="https://img.shields.io/badge/Go-stdlib%20only-00ADD8?logo=go&logoColor=white" />
    <img alt="Docker ready" src="https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white" />
    <img alt="self-hosted" src="https://img.shields.io/badge/self--hosted-100%25-34c759" />
    <img alt="request path" src="https://img.shields.io/badge/request%20path-0%20hops-0b1017" />
  </p>

  <table>
    <tr>
      <td align="center"><h2>93%</h2><sub>of attackers stopped<br/>vs 84% for OWASP CRS</sub></td>
      <td align="center"><h2>0</h2><sub>normal visitors<br/>treated as attackers</sub></td>
      <td align="center"><h2>256 MB</h2><sub>RAM cap<br/>for the engine</sub></td>
      <td align="center"><h2>0 hops</h2><sub>in your request path<br/>if Veyl dies, your site doesn't notice</sub></td>
      <td align="center"><h2>238</h2><sub>CVE exploits recognised<br/>2026 ones included</sub></td>
    </tr>
  </table>

  <h3><a href="#quick-start">Run it locally in 2 minutes →</a></h3>

  <sub>Docker · Any Vercel plan with firewall API access · Read-only by default · Shadow Mode first</sub>

  <br/><br/>

  <img src="docs/screenshots/landing.png" width="900" alt="Veyl landing page" />

  <p>
    <a href="#why-this-is-a-big-deal">Why it's a big deal</a> ·
    <a href="#veyl-in-30-seconds">In 30 seconds</a> ·
    <a href="#ask-it-anything-optional-ai">AI</a> ·
    <a href="#head-to-head">Head to head</a> ·
    <a href="#threat-intel-that-keeps-up">Threat intel</a> ·
    <a href="#runs-on-almost-nothing">Runs on almost nothing</a> ·
    <a href="#why-veyl">Why Veyl</a> ·
    <a href="#how-it-works">How it works</a> ·
    <a href="#screenshots">Screenshots</a> ·
    <a href="#quick-start">Quick start</a> ·
    <a href="#benchmarks">Benchmarks</a> ·
    <a href="#security">Security</a> ·
    <a href="#honest-limitations">Limitations</a> ·
    <a href="#documentation">Docs</a>
  </p>
</div>

<br/>

## Why this is a big deal

Every other detector makes you choose: **catch attackers** or **leave real visitors alone**. Veyl does both.

| | Catches attackers | Leaves normal visitors alone | Stays out of your traffic |
|---|:---:|:---:|:---:|
| **Veyl** | **93%** | **0 flagged** | reads logs only |
| OWASP CRS (the rules behind most WAFs) | 84% | 910 flagged (32%) | proxy in front of your site |
| CrowdSec | 27% | 0 flagged | yes |
| Fail2ban | 4% | 0 flagged | yes |

- **More attackers than the industry-standard WAF**, with **zero** normal visitors treated as attackers.
- **Nothing in front of your site.** Veyl only reads your Vercel logs and switches on Vercel's own firewall rules. If Veyl goes down, your site doesn't notice.
- **It sees the whole attack, not one request.** It follows an AI agent as it probes, gets blocked and changes tactics, and it shows you the proof in plain words.
- **It knows the exploits that are going around right now.** It has 1,666 attack signatures, 238 of them for specific CVEs, including NemesIIS, iis2bleed and the 2026 Next.js image-optimizer RCE. Against CrowdSec's own virtual patches it recognises 151 of the 207 exploit requests that leave a trace in the logs, with zero normal visitors flagged. [How ↓](#threat-intel-that-keeps-up)
- **It runs on a 1 GB VM**, with the engine capped at 256 MB of RAM. The only things it needs from Vercel are a Log Drain and the firewall API.

Same 167,662 modeled requests for every tool, using each tool's real rule files. [Full results ↓](#head-to-head)

## Veyl in 30 seconds

**The problem.** AI hacking agents explore a site on their own. One reads your pages, works out that you run Next.js, asks for your `.env` file, gets blocked and **tries something else**. A firewall judges one request at a time, so each try looks harmless and the attack gets through piece by piece.

**What Veyl does.** Veyl follows each visitor across all their requests. When one hunts for secret files, comes back and switches tactics, Veyl explains what happened in plain words and, if you allow it, has your Vercel Firewall shut that visitor out.

**What you need.** A Vercel project with a Log Drain (one click in Veyl) and a small server. Veyl never sits between your visitors and your site, and it is built to **never block someone it shouldn't**: real people, Googlebot, ChatGPT and other AI assistants keep working.

### What an attack looks like in Veyl

```text
14:02  203.0.113.7   GET /                     200   reads the homepage like a visitor
14:03  203.0.113.7   GET /_next/static/...     200   learns you run Next.js
14:05  203.0.113.7   GET /.env                 404   hunts for your passwords      ← Veyl starts watching
14:05  203.0.113.7   GET /.git/config          404   tries your source code
14:21  203.0.113.7   GET /backup.zip           404   comes back 16 min later, new tactic
14:22  203.0.113.7   GET /wp-admin/setup.php   403   your firewall blocks one request…
14:23  203.0.113.7   GET /..%2f..%2fetc/passwd 404   …so it adapts and tries another   ← high confidence
14:23  Veyl          block recommended · 1 h · reason: secrets + backups + adapting after a block
```

Your firewall saw seven unrelated requests. Veyl saw one agent working through a checklist. Then it shows you every piece of evidence, how sure it is, what it is still unsure about, and **what got past your firewall that Veyl caught** (the Protection Delta).

### Honeypots: let the attackers trap themselves

```bash
npx veyl-decoys /internal-api-xxxxxxxxxx   # the exact command is in your dashboard
```

One command adds a fake internal API to your site: a staff login page, a "leaked" config backup, an API spec with about 150 internal calls and pages of fake customer records. It is about 250 static files (650 KB): an ops runbook, two env dumps, a database dump and 200 fake users that agree with each other everywhere, with no dead links. Nothing runs on your site. The path is secret and appears only as a `Disallow` line in `robots.txt`.

Google and honest AI crawlers obey `Disallow`, so they never go there. Attack bots and AI agents read `robots.txt` precisely to find hidden paths, and then spend their time on fake data. Every request under that path is an attacker announcing itself. The fake values unlock nothing.

### Ask it anything (optional AI)

Plug in your own [OpenRouter](https://openrouter.ai) key and Veyl explains every incident like a security engineer sitting next to you:

> **An automated scanner hunted for your secret files**
> **What happened:** Over about 40 minutes this source asked for files like `.env` and `.git/config` that hold passwords and API keys. It came back three times, which is how slow scanners avoid rate limits.
> **Was anything exposed:** No. Every request got a 404, so your site did not serve any of these files.
> **What to do:** 1. Nothing urgent, nothing was served. 2. Make sure `.env` files are never deployed.

Or open **Ask Veyl** on any page and ask in your own words: *"How many attacks came from ARTEX-style agents this week?"*, *"What needs my attention?"*, *"Why is this one only medium confidence?"* Answers link straight to the incident or the block waiting for your approval.

- **Cheap.** The default model (Qwen 3.8 Flash) costs about **$0.0004 per explanation**. Answers are cached, so reopening an incident is free.
- **Private.** IP addresses are never sent to the model. Neither are bodies, cookies or headers, because Veyl never collects them.
- **Safe.** The AI explains; it cannot block or unblock anyone. Detection itself is deterministic and uses no AI, so the verdict never depends on a model's mood.
- **Your key stays yours.** Encrypted at rest, never shown again, never logged, and never sent anywhere except OpenRouter.

### Head to head

The same 167,662 modeled requests (2,839 normal visitors, 997 attackers including ARTEX-style AI agents, sqlmap, nuclei, WPScan and botnets) replayed through Veyl and the popular open-source detectors, using their real rule files:

| | Attackers stopped | Attack requests stopped | Normal visitors treated as attackers | Sits in front of your site |
|---|---:|---:|---:|:---:|
| **Veyl + recommended guards** | **93%** | **67%** | **0** | **No** |
| Veyl, out of the box | 82% | 64% | 0 | No |
| OWASP CRS, paranoia 1 | 83% | 56% | 376 (13%) | Yes (proxy) |
| OWASP CRS, paranoia 2 | 84% | 58% | 910 (32%) | Yes (proxy) |
| CrowdSec | 27% | 57% | 0 | No |
| Fail2ban | 4% | 19% | 0 | No |

**With its recommended guards, Veyl stops more attackers than the industry-standard WAF while flagging zero normal visitors.** Out of the box it is level with CRS at paranoia 1 (82% against 83%), stops more attack requests (64% against 56%), and never flags a normal visitor. At its gentlest setting, CRS blocked 1 in 8 normal visitors: people searching for words like "select", OAuth callbacks and office networks. CrowdSec and Fail2ban never touch a normal visitor, but they miss most attackers.

**What are recommended guards?** Veyl watches your traffic in Shadow Mode. When enough confirmed attackers use the same trick (secret files, backups, SQL injection, path traversal), it suggests a guard. A guard is a native Vercel rule that refuses that kind of request on the very first try, so even a hit-and-run bot gets nothing. You turn each one on with a single click under *Response → Setup*. Out of the box, only the secret-files guard is on.

The only normal requests a guard refused were single requests for `/.env`, `/.git/config` or `/backup.zip` from people following spam links: 51 requests across 2,839 visitors. Those files should never be served anyway, and nobody was banned from the site. Every visitor here is a model, not real traffic. Reproduce it with [engine/tools/compare](engine/tools/compare/README.md).

### Threat intel that keeps up

New exploits arrive weekly. Veyl's job is to recognise them in your logs on day one, without treating your own routes as attacks.

| | |
|---|---|
| **Signatures** | 1,666 in total: 238 CVE exploits, 343 product and admin panels, 589 secret and source files, 206 web shells, 177 attack-tool and AI-agent user agents, 23 injection grammars. Sources: OWASP CRS, CrowdSec, Sigma, CISA KEV, ThreatDefence and Veyl's own |
| **Measured, not claimed** | `sh scripts/coverage.sh` replays CrowdSec's 244 virtual patches through the real detector. Veyl recognises **151 of the 207** exploit requests that leave a trace in the logs, up from 61, and still flags **0** of 2,839 normal visitors across 728,518 requests |
| **New CVEs fast** | A CVE rule is one JSON entry in [`intel.json`](engine/internal/sigs/intel.json) with its advisory link and its own test requests. The build refuses a rule that has no tests. `gen_vpatch.py` turns CrowdSec's virtual patches into rules automatically and keeps only endpoints unique to one product |
| **Fresh in this release** | NemesIIS (CVE-2026-142748), iis2bleed (CVE-2026-145705), Next.js image-optimizer SVG RCE (CVE-2026-96889), Drupal installer takeover (CVE-2026-136716), Cisco SD-WAN, FortiWeb, FortiSandbox, Ivanti EPMM, MLflow, Flowise, Plex and 60+ more |
| **No false alarms by design** | A product's exploit path counts only when your site did **not** serve it, so a site that really runs that product is never flagged for its own routes. Generic names such as `/api/query` or `/login.php` are left out on purpose |

Veyl is honest about what logs cannot show. Exploits carried in POST bodies (React2Shell, for example), request smuggling and header-only cache poisoning are invisible to any log-based tool. [docs/threat-coverage.md](docs/threat-coverage.md) lists, CVE by CVE, what Veyl **detects**, what it **prevents** through a native Vercel rule, and what it **cannot see**.

## Runs on almost nothing

| | |
|---|---|
| **Server** | One 1 GB VM runs everything: engine, database, dashboard and HTTPS |
| **Engine RAM** | Capped at 256 MB. A single Go binary that uses only the standard library, plus SQLite |
| **Data from Vercel** | Only your Log Drain and the firewall API. No proxy, agent or SDK on your site |
| **Drain cost** | Vercel charges $0.50 per GB, about $0.50 per million requests. The dashboard shows your real number |
| **Firewall cost** | $0. Veyl only uses free rule types and never turns on a paid Vercel feature |
| **Your site** | 0 extra hops and 0 ms of added latency. If Veyl goes down, your site keeps working as normal |
| **Scale** | Simulated 10,000 projects at 7–15 µs per project, per poll |

## Why Veyl

- **Off-path by design.** No proxy, middleware, DNS change or SDK. Your traffic never reaches Veyl.
- **Detects attacks, not AI.** Veyl never blocks a user agent or a fingerprint. ChatGPT, Claude, Googlebot and your customers keep working.
- **Current threat intel.** 238 CVE exploit signatures, refreshed from CrowdSec virtual patches and official advisories, each one tested against a request it must catch and one it must leave alone.
- **Protection Delta.** See exactly what Veyl caught that your firewall missed. Threats Vercel already stopped are never counted as Veyl's.
- **Attack Replay.** Scrub through an attack exactly as far as the evidence goes, without invented timestamps.
- **Shadow Mode first.** Every decision is recorded and explained before anything is enforced.
- **Free to run.** Only free Vercel endpoints and free rule types. Veyl never enables a priced feature.
- **Fully open source.** The engine, the dashboard and the benchmark are all in this repository under Apache-2.0.

## How it works

```mermaid
flowchart LR
  C[People · AI assistants · crawlers · attackers] --> F[Vercel Edge + Firewall] --> A[Your app]
  F -. "events API (read)" .-> V[Veyl engine]
  V -. "native rules (write, optional)" .-> F
  V --> DB[(SQLite · WAL)]
  V --> D[Dashboard]
```

1. **Read what Vercel already knows.** `GET /v1/security/firewall/events` returns policy-level aggregates (rule × source IP × host × action, with counts and windows) on every plan, without Observability Plus. What the API does *not* expose is documented in [docs/research.md](docs/research.md).
2. **Sensors, not proxies.** Allowed traffic only appears in that API if a rule matched it, so Veyl installs a few custom rules with the **`log`** action (`veyl:sensor:*`). Log rules never change how a request is handled, are free on every plan, and make reconnaissance visible per source: secrets (`.env`, `.git`), traversal and injection markers, exploit payloads in common query parameters (SQLi, XSS, template injection, SSRF) and unsigned `alg: none` JWTs, the internal Next.js `x-middleware-subrequest` header sent from outside, API specs, GraphQL introspection and source maps (context only), backups, admin panels, auth failures and 404 enumeration. On Hobby's 3 custom rules, all three go to the high-precision families (secret files, exploit payloads, backups and traversal merged) and enforcement uses free project IP blocks instead of a rule. The plan says what was left out.
3. **Deterministic, explainable detection.** Signals fall into independence classes: *content, breadth, volume, behaviour (repetition, persistence and adaptation against your firewall, credential attacks), correlation (rotating IPs and cross-site) and tooling*.
   - **High confidence** needs a score of 60+ across three classes, or repeated high-precision probing such as secrets, backups or traversal payloads requested again and again.
   - **Rotating IPs and agent swarms are linked.** Sources probing overlapping family sets form a campaign. Sources starting dense, high-precision probing within the same 10 minutes form a swarm, even when every sub-agent takes a different vulnerability class. On plans with a 404 sensor, a small source that only probes, in step with sources already proven high, is an `accomplice`.
   - **Reading the API map, then walking IDs** (`api_enumeration`): a spec, introspection or source-map request followed by 15+ refusals and 10+ misses.
   - **Payloads refused again and again** (`auth_bypass`): exploit payloads together with 401/403 responses mean forged tokens, object-ID guessing or injection into login. Search terms that merely quote a payload (`union select`) never link sources or override the crawl-pattern cap.
   - **Volume alone never reaches high.** 404s, 401s and `/admin` hits cannot do it at any volume.
   - **Every signal is explained:** what was observed, why it matters and what remains uncertain. Detection uses no LLM. The optional AI only explains verdicts in plain words and never changes them.
4. **Never block good bots.** Googlebot, Bingbot, Applebot, DuckDuckBot, GPTBot, OAI-SearchBot, ChatGPT-User, PerplexityBot, Perplexity-User, CCBot and Google's fetchers are verified against the **IP ranges their operators publish**, refreshed daily (about 3,200 prefixes). User agents are not used: they can be spoofed, and the events API doesn't expose them.
   - **Verified crawlers** are capped at low confidence, never recommended for mitigation, refused by the mitigation manager and excluded from every guard rule. A fake Googlebot is still caught.
   - **Crawlers without published ranges** are protected by behaviour. Four or fewer probe hits, a few more spread thinly (under one per 4 minutes), or probes buried among ordinary 404s look like following spam links, and confidence is capped at medium.
5. **Enforce through the native firewall, when you say so.**
   - **Guards (preferred):** promote a high-precision sensor family into a native `deny` rule. The default denies **the probe request only**, so a crawler that follows one spam link to `/.env` is never banned from your site. Optionally a persistent action also blocks the source for a fixed period, and Vercel expires that block itself. Your allowlist and verified crawlers are compiled into every guard.
   - **IP mitigations** (Approval or Enforce mode): all IPs compile into **one** `veyl:enforce` rule, never one rule per IP. On Hobby they become project IP blocks (up to 10, marked `veyl:enforce` in their notes), so no custom rule is spent on enforcement. Single public IPs only, a 1-hour TTL, a 20-per-hour circuit breaker, idempotent sync and a one-call kill switch.

Veyl only ever creates, edits or deletes rules named `veyl:*`. Your own rules are untouched, and that is enforced in code and covered by tests.

<details>
<summary><b>Supported Vercel capabilities</b></summary>

| | Status |
|---|---|
| Firewall events (read) | used for all detection |
| Firewall config (read) | rule attribution, capacity, drift |
| Custom rules: `log` sensors | yes |
| Custom rules: `deny` + persistent action (guards) | persistent actions need Pro or Enterprise |
| Single `veyl:enforce` IP-list rule | yes |
| Observability query API | no, requires Observability Plus |
| Log Drains | one click, Vercel Pro, about $0.50 per million requests |
| Rate limiting, managed rulesets, bot conditions | no, priced features, never enabled |

</details>

## Screenshots

All console screenshots come from the public demo: the real engine's output on clearly labelled synthetic traffic. Every IP is an RFC 5737 documentation address.

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/protection-delta.png" alt="Protection Delta" /><br/><sub><b>Protection Delta</b>: what got past your firewall</sub></td>
    <td width="50%"><img src="docs/screenshots/attack-replay.png" alt="Attack Replay paused mid-attack" /><br/><sub><b>Attack Replay</b>: an attack, exactly as far as the evidence goes</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/evidence.png" alt="Evidence Inspector" /><br/><sub><b>Evidence Inspector</b>: every signal, with its uncertainty</sub></td>
    <td><img src="docs/screenshots/overview-light.png" alt="Overview, light theme" /><br/><sub><b>Overview</b>: threats and outcomes at a glance, in light or dark</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/live-activity.png" alt="Live Activity" /><br/><sub><b>Live Activity</b>: decisions as they happen</sub></td>
    <td><img src="docs/screenshots/firewall-policies.png" alt="Firewall Policies" /><br/><sub><b>Firewall Policies</b>: sensors, guards and expiries</sub></td>
  </tr>
</table>

**Attack Replay** draws provider aggregation windows as windows, because Veyl never sees individual requests and never invents their timing. It separates observed aggregates, Vercel's outcomes, Veyl's inferences, hypothetical Shadow actions (hollow ◇) and confirmed enforcement (solid ◆). Deep-link any moment with `?at=<minutes>`.

## Quick start

### Try it with no Vercel account

This runs the real engine against the built-in simulated provider:

```bash
cd engine && go run ./cmd/veyl serve --sim     # API on :8080, admin token "dev"
cd web && npm ci && npm run dev                # http://localhost:3000
```

Open `/demo` for the public demo, or go to `/login` → *Self-hosted engine token* → `dev` for the live console.

### Deploy: one machine, one command

Veyl (engine, SQLite database and dashboard) runs on one VM with 2 vCPU and 1 GB of RAM. Open ports 80 and 443, then run on the VM:

```bash
curl -fsSL https://raw.githubusercontent.com/franciscogfsm/Veyl/main/scripts/install.sh | sh
```

When it finishes it prints your link, e.g. `https://20-1-2-3.sslip.io/login`. Open it and create your account. It becomes the owner and sign-up closes right after. Then connect a Vercel project.

What the command does: clones Veyl to `~/veyl`, installs Docker (plus a 2 GB swap file on a VM with under 2 GB of RAM and no swap), generates the encryption key, builds and starts the engine and dashboard behind Caddy (automatic HTTPS), and waits until both answer. With no domain it detects the VM's public IP and uses a free [sslip.io](https://sslip.io) hostname that resolves to it. For your own domain, point its DNS A record at the VM and add it: `... | sh -s -- veyl.example.com`. Running the command again updates Veyl and keeps `.env`. Prefer to read it first? `git clone https://github.com/franciscogfsm/Veyl && cd Veyl && ./scripts/install.sh` runs the same script.

The dashboard can also run on Vercel instead: [![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2Ffranciscogfsm%2FVeyl&root-directory=web&env=NEXT_PUBLIC_VEYL_API_URL&envDescription=Your%20Veyl%20API%20URL%2C%20e.g.%20https%3A%2F%2Fapi.example.com), then add its URL to `VEYL_APP_ORIGIN` on the server. Full guide, including backups and restore: [deploy/vps.md](deploy/vps.md).

> [!IMPORTANT]
> Back up `VEYL_MASTER_KEYS`. Without it, stored Vercel credentials cannot be decrypted and every connection must be re-authorized.

**Storage:** `/data/veyl.db` lives in the `veyl_data` volume. It uses WAL mode, a single batched writer, prepared statements, automatic versioned migrations, hourly retention and daily `VACUUM INTO` snapshots in `/data/backups`. Incidents are stored compressed (a long attack shrinks from about 117 KB to 8 KB) and the table is capped at 200,000 incidents, oldest first, so a botnet that opens one incident per IP can never fill the disk. Every table has a limit: incidents, blocks and the audit log 1 year, per-minute traffic counts 400 days (about 30 MB per project per year), container logs 30 MB each. History survives restarts: the dashboard reads incidents, blocks and traffic from the database, so you can pick any day, month or custom time range. The `store.Store` interface is the only thing the engine depends on, so a PostgreSQL implementation can be added later without other changes.

### Connect a real project

1. **Connect Vercel** and authorize **Firewall: Read Only**, or paste a [Vercel access token](https://vercel.com/account/settings/tokens). Veyl finds the team itself and asks only when the token sees several.
2. Pick a project. Shadow Mode starts and nothing changes on your firewall.
3. Optional: one click installs the log-only sensors. It authorizes **Firewall: Read and Write** (or reuses your token) and attaches it to that project.
4. **Turn on the Log Drain** (Overview, one click, Vercel Pro). Vercel's events API does not report log-only sensor matches, so without it Shadow Mode only sees Vercel's own challenges. Veyl creates the drain in your team with a signing secret it derives from the master key. Veyl runs its sensor families on each request itself (Vercel does not tag log-only matches in drains either), so the 404 and 401/403 families work on any plan. It keeps only requests a firewall rule or a Veyl sensor matched: IP, time, method, path without the query string, status and user agent. Messages, headers, bodies and every other request are dropped. Vercel bills drains at $0.50 per GB, about $0.50 per million requests; the card measures the real number and projects it to 30 days. **Turn off** deletes the drain from Vercel, and so does disconnecting the project.
5. When the evidence earns it, switch to Approval mode or promote a guard.

Sign in with Vercel needs two Vercel integrations registered by the operator (`VEYL_VERCEL_*`). Without them the dashboard shows the token form directly.

Disconnecting removes every `veyl:*` rule and the Veyl Log Drain, and revokes the grant.

### Configuration

| Variable | Purpose |
|---|---|
| `VEYL_MASTER_KEYS` | AES-256-GCM keyring for provider credentials (`id:base64[,old-id:base64]`, rotatable) |
| `VEYL_API_DOMAIN` | Public API hostname (Caddy obtains the certificate) |
| `VEYL_ALLOW_SIGNUP` | `first` (default in `.env.example`): registration closes after the first account; `true`: open; `false`: closed |
| `VEYL_ADMIN_TOKEN` | Optional single-tenant admin token (≥ 24 chars) |
| `VEYL_DB_PATH`, `VEYL_BACKUP_DIR`, `VEYL_BACKUP_EVERY`, `VEYL_BACKUP_KEEP` | SQLite location and snapshot schedule (Compose sets sensible defaults) |
| `VEYL_VERCEL_{READ,WRITE}_CLIENT_{ID,SECRET}`, `VEYL_OAUTH_REDIRECT_URL` | Sign in with Vercel (two apps: read-only and read-write) |
| `VEYL_APP_ORIGIN` | Dashboard origin(s), comma-separated (CORS, OAuth return) |
| `VEYL_SMTP_HOST`, `VEYL_SMTP_PORT`, `VEYL_SMTP_USER`, `VEYL_SMTP_PASS`, `VEYL_ALERT_FROM` | Optional email alerts. Any SMTP provider; STARTTLS or port 465 required off localhost. Recipients are set per account in Settings |
| `VEYL_IP_ORIGIN` | `false` turns off attacker origin (network, country, datacenter/VPN/Tor). On by default: a public-domain table from iptoasn.com plus the Tor exit list, refreshed daily, looked up locally |
| `NEXT_PUBLIC_VEYL_API_URL` | Dashboard build-time config: the engine's HTTPS URL |
| `NEXT_PUBLIC_SITE_URL` | Public dashboard URL for canonical links, the sitemap and social cards |

Every variable is documented in [.env.example](.env.example).

## Benchmarks

`go run ./cmd/veyl-bench` runs the real engine over HTTP against a simulated Vercel provider with modeled native rules. The traffic covers people, AI assistants, an AI crawler, search engines, a broken integration, an uptime monitor, an **authorized** pentest and seven attacker profiles, across 5 seeds.

| Scenario | Fully stopped: Vercel alone | Vercel + Veyl | Benign requests blocked | Agent detected after first contact |
|---|---|---|---|---|
| Read-only (no sensors) | 10 / 50 | 10 / 50 | 0 | not detected |
| Shadow Mode with sensors | 10 / 50 | 45 / 50 flagged | 0 | ~13 min (incl. 60 s provider delay) |
| Guards (persistent actions) | 10 / 50 | **50 / 50 stopped** | 0 | blocked at ~12 min |

- **Read-only mode alone adds no detections.** Sensors are what make Veyl useful.
- A deliberately low-and-slow prober (one `.env` request every 20 minutes) stays below high confidence by design. Guards deny its requests.
- **Outage behaviour:** during a 90-minute Veyl outage, IP-list mitigations left about 2,400 stale IP-minutes. Guards left zero, assuming Vercel expires persistent actions natively, as documented. This is not measured live.
- **Scale:** the engine processed 10,000 simulated projects at 7–15 µs per project-poll with about 330 MB of state. A 5,000-IP botnet on one project costs 56 ms per poll (it was 3.2 s before fingerprint grouping), and a day of 300 new IPs a minute holds about 18 MB per project. Cost scales with projects and matched rows, not with your request volume. Provider API quotas bind long before CPU, at about 72 API calls per project-hour.

### Scenario suite: 16,000 randomized scenarios, AI pentest agents included

`go run ./cmd/veyl-scenarios` generates randomized environments and populations from about 50 archetypes. Environments vary plan, customer rules, provider delay and window, poll rate and API failures.

- **Benign:** verified Google, Bing, Apple, OpenAI and Perplexity fleets following spam links, unverified AI crawlers, SEO tools, developer-blog readers searching for `union select`, Playwright CI runs, developers testing their API with curl, and crowds that look like attacks: a bad deploy sending hundreds of users into 404s, a viral link to `/.env` clicked once by hundreds of people, webhook retries after a secret rotation, an archive crawler replaying dead links, and an office NAT with a security team behind one IP.
- **Classic attackers:** scanners, campaigns, harvesters, brute force, fake Googlebots and adaptive agents.
- **AI pentest agents**, modeled on Theori's ARTEX measurements, Stanford's ARTEMIS study, Fang et al.'s website-hacking agents and the LLM pentest-agent surveys: ARTEX on defaults and tuned, LLM web hackers, API recon agents, sub-agent swarms on separate proxies, proxy-rotating agents, JWT forgers, Next.js-header sprayers and slow agents that think for most of an hour.
- **Mass-scan botnets:** 40-400 IPs sharing a path list, each sending a few probes for 1-4 minutes.
- **Benign lookalikes for those:** API consumers fetching the spec, GraphQL developers running introspection, staff with source maps open.

Results on 10,000 fresh seeds (2.58 million synthetic actors, Shadow Mode, no guards):

| | Pro | Enterprise | Hobby (3 rules) |
|---|---:|---:|---:|
| Classic attackers caught | **99.7%** | **99.7%** | 89.8% |
| Benign clients flagged | **0** | **0** | **0** |
| Verified crawlers flagged or above low confidence | 0 | 0 | 0 |

| AI pentest agent (all plans) | Caught |
|---|---:|
| ARTEX defaults: path enumeration in think-then-burst cycles | **99.7%** |
| Next.js middleware-bypass header sprayer | **97%** (99.7% with request-only guards) |
| Slow agent: 45+ minutes, three quarters of it thinking | **94%** (95% with guards) |
| ARTEX tuned: ~111 targeted payload requests in 20 min | **82%** (83% with guards) |
| JWT forger: unsigned tokens, object-ID guessing | **82%** (88% with guards) |
| LLM web hacker: site and spec recon, then payloads at forms | **80%** (85% with guards) |
| API recon agent: spec and introspection, then object-ID guessing | 67% (70% with guards) |
| Proxy-rotating agent: up to 9 IPs, 2-4 requests each | 66% (79% with guards) |
| Sub-agent swarm: one vulnerability class per proxy IP | 64% |
| Mass-scan botnet IP (2-4 probes each) | 54% (83% with guards) |

Across the 14,000 scenarios run in the recommended configurations (Shadow, Enforce, and Enforce with request-only guards), no benign client was flagged or denied a real page. That includes 348,284 users in deploy 404 storms, 263,736 viral-link clickers and 4,960 office NATs; before this release's rules the office NAT alone was flagged in 841 of 2,000 scenarios. Two comparison runs show the trade-offs that are off by default:

- **1-hour persistent-block guards** added no recall but banned 14,002 benign clients for an hour, 12,826 of them people who clicked a viral link once.
- **A payload guard** lifts swarm, API recon and rotating-agent detection to 78-88%, but denied 716 developer-blog readers, 131 curl-testing developers and 432 office NATs a real page.

Blind spots are reported, not hidden: single-request residential botnets, credential stuffing across rotating IPs, very slow probing, and swarm, rotation or botnet IPs that send only one or two probes or one family, and office NATs of more than roughly 900 people (allowlist them). A regression gate in `go test` asserts zero false positives and per-type detection floors on every change. Full report: [docs/benchmarks/SCENARIOS.md](docs/benchmarks/SCENARIOS.md).

> [!NOTE]
> **Every number is synthetic.** These figures measure the detection logic under a modeled firewall, not real Vercel traffic. Full tables, methodology and reproduction: [docs/benchmarks/RESULTS.md](docs/benchmarks/RESULTS.md) and [docs/benchmarks/SCENARIOS.md](docs/benchmarks/SCENARIOS.md).

## Security

Veyl is security software, and you should be able to evaluate it without trusting it with production traffic. It is never in the request path.

- **Read-only by default.** Write access is a separate authorization you can skip.
- **Credentials:** AES-256-GCM encrypted, bound to their row, rotatable keyring, and never returned by the API or sent to the browser.
- **AI key (optional):** only `sk-or-` keys are accepted, so a Vercel token pasted by mistake is refused before anything is sent. The key is checked with OpenRouter, sealed like other credentials, can never be used as a Vercel token, and is left out of the audit log. Incident summaries sent to the model contain no IPs, project names or hosts.
- **Accounts:** argon2id password hashes. Sessions are opaque 256-bit tokens, and only their SHA-256 is stored. Login is rate-limited per IP and per account.
- **Tenant isolation:** server-side scoping on every route and every storage query (tested). The database file is reachable only by the engine.
- **Audit:** SHA-256 hash-chained and append-only, enforced by a DB trigger.
- **Privacy:** no bodies, headers, cookies or credentials. Incidents are kept for a year and their IPs are HMAC-pseudonymized after 7 days. Traffic history is counts only, no IPs or paths. Tenant erasure takes one call.
- **Fully reversible:** a one-call kill switch, and disconnecting removes every Veyl rule.

Found a vulnerability? Please report it privately through GitHub's private vulnerability reporting. The policy and full threat model are in [SECURITY.md](SECURITY.md).

## Honest limitations

- The events API has **no paths, user agents, JA4 or per-request timestamps**. Veyl cannot reconstruct request sequences and does not pretend to.
- Without the Log Drain, the events API reports Vercel's system challenges and persistent deny rules only. Log-only sensor matches and request-only guard denies never appear there (verified on a live account), so Shadow Mode sees little. The drain needs Vercel Pro or Enterprise.
- Detection is delayed by provider telemetry. Veyl is a fast second line of defence, not an inline WAF.
- Sources are IPs. NAT, VPNs and residential proxies can merge or split real actors.
- IP-list mitigations need Veyl to remove them. Guards do not.
- Crawlers that publish no IP ranges can only be protected by behaviour. A crawler that repeatedly requests secret files looks like an attacker, because it behaves like one.
- Google's user-triggered fetchers are verified and therefore never blocked, even though anyone can point them at a URL. That trade-off favours SEO.
- On Hobby (3 custom rules), 404, 401 and `/admin` sensors don't fit, so login brute force and enumeration are invisible there. Hobby enforcement holds at most 10 IPs (the plan's IP block limit, shared with your own blocks).
- How the events API reports requests denied by project IP blocks has not been verified against a live account. Detection does not depend on it.
- The `exploit_payload` sensor uses `query` conditions with the `re` operator and an Authorization `header` condition. Their acceptance and matching semantics are validated against the API schema only, not a live account. Payloads in POST bodies, in parameters with other names, or in cookies are not seen.
- The `framework_probe` (header exists) and `recon_artifacts` (`query` key `query`) conditions are validated against the API schema only. GraphQL introspection sent in a POST body is not seen.
- AI agent models are built from published lab measurements and papers (ARTEX, ARTEMIS, Fang et al., Palisade's honeypot, LLM pentest-agent surveys), not captured intrusions. Palisade found AI hacking agents real but rare in the wild in 2024-25. Seconds-level timing (the think-then-burst rhythm) is invisible in Vercel's aggregate events, so Veyl does not use it.
- **Not yet validated against a live Vercel account:** event freshness, `actionDuration` strings, and `response_code` / `raw_path` semantics in log rules. Those sensor families are marked *experimental*.
- Plan tier, and therefore rule capacity, is set by the user, because the API doesn't clearly expose it.
- Veyl does not identify specific offensive tools. "Consistent with adaptive tooling" is as far as the evidence goes.

## Documentation

- **How Veyl works**, served at `/docs`: architecture, telemetry, sensors, detection, Shadow Mode, enforcement, self-hosting and the engine API
- [Research notes](docs/research.md): what the Vercel Firewall API does and doesn't expose
- [Threat coverage](docs/threat-coverage.md): which recent CVEs Veyl detects, prevents or cannot see, and how to add a CVE rule
- [Benchmark results](docs/benchmarks/RESULTS.md)
- [Scenario suite](docs/benchmarks/SCENARIOS.md)
- [Deploying on a VPS](deploy/vps.md)
- [Security policy and threat model](SECURITY.md)

### Repository layout

```
engine/    Go (stdlib only): vercel client · telemetry · sensor compiler · detect · delta
           · mitigate · audit · oauth · api · sim (fake provider) · bench
web/       Next.js 16 · Tailwind 4 · Motion: landing, docs, demo and console
deploy/    Caddy config, VPS guide · docker-compose.yml at the root
docs/      Research, benchmarks, screenshots
brand/     Logo, wordmarks, animated mark, banner, social preview
```

## Roadmap

- [ ] Validate sensor semantics and freshness against live accounts, then lift the *experimental* flags
- [ ] Vercel Marketplace integration for one-click install
- [ ] Customer-defined decoy paths as optional, log-only sensor families
- [ ] Calibrate signal weights from reviewed labels (per tenant, opt-in)
- [ ] Webhook and Slack notifications
- [ ] Persistent multi-node scheduling

## Contributing

Issues and pull requests are welcome. Veyl's bar: every claim is measured, every decision is explained, and nothing touches a customer's traffic. Run `sh scripts/check.sh` (gofmt, go vet, go test, tsc, eslint, next build) and read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a PR.

## Licence

[Apache-2.0](LICENSE). "Veyl" is a provisional name pending trademark availability. Not affiliated with Vercel.
