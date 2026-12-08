import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import { Wordmark } from "@/components/brand/logo";
import { GITHUB, OPEN_GRAPH } from "@/lib/site";

export const metadata: Metadata = {
  title: "Documentation",
  description: "How Veyl works: architecture, Vercel Firewall telemetry, sensor rules, the detection engine, Shadow Mode, enforcement, security and self-hosting.",
  alternates: { canonical: "/docs" },
  openGraph: { ...OPEN_GRAPH, url: "/docs", type: "article", title: "Veyl documentation", description: "Architecture, sensors, detection, enforcement and self-hosting for the open-source Veyl engine." },
};

const TOC = [
  ["architecture", "Architecture"],
  ["telemetry", "What Vercel exposes"],
  ["sensors", "Sensor rules"],
  ["detection", "Detection engine"],
  ["delta", "Protection Delta"],
  ["shadow", "Shadow Mode"],
  ["enforcement", "Enforcement"],
  ["permissions", "Permissions & onboarding"],
  ["privacy", "Security & privacy"],
  ["selfhost", "Self-hosting"],
  ["api", "Engine API"],
] as const;

function H({ id, children }: { id: string; children: ReactNode }) {
  return <h2 id={id} className="mt-16 scroll-mt-24 text-[22px] font-semibold tracking-[-0.03em] first:mt-0">{children}</h2>;
}
function P({ children }: { children: ReactNode }) {
  return <p className="mt-3 text-[14.5px] leading-[1.75] text-fg-2">{children}</p>;
}
function Code({ children }: { children: string }) {
  return <pre className="glass mt-4 overflow-x-auto p-4 font-mono text-[12.5px] leading-relaxed text-fg-2">{children}</pre>;
}
function C({ children }: { children: ReactNode }) {
  return <code className="rounded-md bg-accent-soft px-1.5 py-0.5 font-mono text-[12.5px] text-fg">{children}</code>;
}

export default function Docs() {
  return (
    <div className="relative z-10 mx-auto flex max-w-6xl gap-12 px-5 py-10">
      <aside className="sticky top-10 hidden h-fit w-52 shrink-0 lg:block">
        <Link href="/"><Wordmark /></Link>
        <nav aria-label="Documentation" className="mt-8 space-y-1 text-[13px]">
          {TOC.map(([id, t]) => <a key={id} href={`#${id}`} className="block rounded-md px-2 py-1 text-fg-3 hover:text-fg">{t}</a>)}
        </nav>
        <a href={GITHUB} className="mt-8 block text-[12.5px] text-fg-3 hover:text-fg">Source on GitHub →</a>
      </aside>
      <article className="min-w-0 max-w-3xl flex-1 pb-24">
        <p className="text-[12px] font-medium tracking-[0.16em] text-steel uppercase">Documentation</p>
        <h1 className="mt-2 text-[34px] font-semibold tracking-[-0.04em]">How Veyl works</h1>
        <P>Veyl is an autonomous security intelligence layer for Vercel. It reads the firewall&apos;s own telemetry, detects behaviour your rules miss, and, only when you authorize it, writes native firewall policy that Vercel enforces. It never proxies traffic.</P>

        <H id="architecture">Architecture</H>
        <Code>{`Clients ──▶ Vercel Edge + Firewall ──▶ Your app          (unchanged request path)
                  │  ▲
     events (read)│  │ native rules (write, optional)
                  ▼  │
              Veyl engine (Go) ──▶ SQLite (WAL, embedded, one file)
                  ▲   HTTPS (Caddy, automatic TLS)
                  │
          Dashboard (Next.js, same machine or Vercel)`}</Code>
        <P>The engine is one Go binary with independent modules: provider client, adaptive poller, normalizer, detection, Protection Delta, mitigation manager, sensor compiler, audit log and API. It polls each project on a bounded worker pool with adaptive intervals between 30 seconds and 5 minutes, honours provider rate-limit headers, and degrades gracefully. Its work scales with the number of projects, not with their traffic.</P>
        <P>State lives in one embedded SQLite file in WAL mode. A single writer connection commits batched transactions, and a small read-only pool serves queries through prepared statements. Migrations are versioned and run automatically at startup. The storage layer sits behind one Go interface, so a PostgreSQL backend can replace it without touching the engine or the API.</P>

        <H id="telemetry">What Vercel exposes, and what it doesn&apos;t</H>
        <P><C>GET /v1/security/firewall/events</C> returns policy-level aggregates. Each row covers one rule, one source IP, one host and one action, with a count and a start and end time. It is available on all plans without Observability Plus. It has <b>no paths, user agents, JA4 or per-request timestamps</b>, and allowed traffic appears only if some rule matched it. <C>/v2/observability/query</C> needs Observability Plus, so Veyl does not use it.</P>
        <P>Veyl also reads <C>GET /v1/security/firewall/config/active</C> to attribute rule IDs, measure capacity and detect drift. It writes, only with write authorization, through <C>PATCH /v1/security/firewall/config</C> (<C>rules.insert</C>, <C>rules.update</C>, <C>rules.remove</C>).</P>

        <H id="sensors">Sensor rules</H>
        <P>A sensor is a custom rule with the <C>log</C> action. Log rules never change request handling, because rule execution continues after them, and they are free on every plan. Their matches appear in the events API per source, which turns a narrow slice of allowed traffic into telemetry without a proxy.</P>
        <P>Veyl compiles seven families, ordered from generic to specific because Vercel reports only the last log rule a request matched: <C>not_found</C>, <C>auth_failure</C>, <C>scanner_tooling</C>, <C>admin_probe</C>, <C>recon_artifacts</C>, <C>source_disclosure</C>, <C>traversal_injection</C>, <C>exploit_payload</C>, <C>framework_probe</C> and <C>secrets</C>. <C>recon_artifacts</C> covers API specs, GraphQL introspection and source maps and is context only, like <C>/admin</C>. <C>framework_probe</C> covers attacks that live in headers, which Log Drains never carry: internal Next.js headers arriving from outside (<C>x-middleware-subrequest</C>, <C>x-now-route-matches</C>), path-override headers (<C>x-original-url</C>, <C>x-rewrite-url</C>), injection syntax in <C>Accept-Language</C> and <C>X-Forwarded-Host</C>, and unsigned <C>alg: none</C> JWTs in the Authorization header or cookies. <C>exploit_payload</C> runs one PCRE per common query parameter (SQL injection, XSS, template injection, SSRF, file wrappers); matching happens at the edge and Veyl only receives counts. Because people sometimes search for payload strings, that family is a lookalike: it is never merged, never links sources on its own, and is not guarded by default. When capacity is short (Hobby has 3 custom rules, Pro 40), only high-precision families are kept, merged into one <C>veyl:sensor:misc</C> rule if needed, and the plan says what was left out. On Hobby, enforcement moves to IP blocks so all three rules are sensors. The response-code and raw-path families are marked experimental: their condition semantics are validated against the API schema only.</P>

        <H id="detection">Detection engine</H>
        <P>The engine is deterministic and does no LLM inference. For each source it keeps a bounded sliding window of observations and emits explainable signals in independence classes:</P>
        <ul className="mt-3 list-disc space-y-1.5 pl-5 text-[14px] leading-relaxed text-fg-2">
          <li><b>content</b>: which probe families were matched, weighted by how rarely they are legitimate.</li>
          <li><b>breadth</b>: several unrelated families in one window.</li>
          <li><b>volume</b>: 404 or 401/403 bursts relative to the project&apos;s baseline.</li>
          <li><b>behaviour</b>: persistence after a provider mitigation, and adaptation to new families after a block.</li>
          <li><b>correlation</b>: identical family sets across rotating IPs, and probing of other Veyl-protected projects (shared as a count only).</li>
          <li><b>tooling</b>: self-identified scanner user agents. Weak by design.</li>
        </ul>
        <P>Score is capped at 100. <b>High</b> confidence requires a score of 60 or more with three or more classes and content or behaviour evidence, or repeated high-precision probing (secrets, backups or traversal requested again and again). 404s, 401s and <C>/admin</C> hits never reach high on volume alone. Mitigation is recommended only at high confidence and only when the provider did not already mitigate everything. Every signal carries <i>observed</i>, <i>why</i> and <i>uncertainty</i>.</P>
        <P><b>AI agents and swarms.</b> Campaigns are linked by overlapping family sets; swarms by sources that start dense high-precision probing within 10 minutes of each other, even with disjoint families. <C>auth_bypass</C> fires when payloads keep provoking 401/403 and payloads outnumber ordinary 404s. On plans with a 404 sensor, <C>accomplice</C> raises a small source that only probes, with no 404s, in step with two or more sources already at high confidence. <C>api_enumeration</C> fires when a source read the API map and then hit 15+ refusals and 10+ misses. The scenario suite models ARTEX, ARTEMIS-style swarms, proxy rotation, LLM web hackers and API recon agents from published measurements and papers.</P>
        <P><b>Good bots are never blocked.</b> Search and AI crawlers are verified against the IP ranges their operators publish: Google, Bing, Apple, DuckDuckGo, OpenAI (GPTBot, OAI-SearchBot, ChatGPT-User), Perplexity and Common Crawl, refreshed daily. User agents are not used, because they can be spoofed. Verified crawlers are capped at low confidence, never recommended, refused by the mitigation manager and excluded from guards. Crawlers without published ranges are protected by behaviour: a few unrepeated probe hits, or probes buried among ordinary 404s, match the pattern of following spam links and cap confidence at medium. The randomized scenario suite in <C>docs/benchmarks/SCENARIOS.md</C> measures both.</P>

        <H id="delta">Protection Delta</H>
        <P>Each incident is classified from observed provider outcomes only: mitigated by provider, partially mitigated (allowed activity after the first mitigation), additional (allowed and flagged), Veyl enforced, or unattributed. Requests Vercel mitigated are never counted as Veyl&apos;s. A deny at time T does not imply that later requests were blocked. Precision is shown only after 20 reviewed decisions. Recall is never shown for production.</P>

        <H id="shadow">Shadow Mode</H>
        <P>Shadow Mode is the default. Detection runs fully, and hypothetical decisions are recorded with the decision time, scope, TTL, whether the action would have been additional, and a lower bound of sensor-matched requests allowed afterwards. The mitigation manager never calls a write endpoint in Shadow Mode, and a test asserts this.</P>

        <H id="enforcement">Enforcement</H>
        <P><b>Guards</b> are preferred. A promotable sensor family is copied into a native <C>deny</C> rule. The default action denies the probe request only, so a crawler that follows one spam link is never banned. Optionally a persistent action (<C>actionDuration</C>) also blocks the triggering IP for a fixed period, which Vercel expires itself. Allowlisted ranges and verified crawler ranges are compiled into each guard as negated <C>ip_address</C> conditions of up to 75 values each.</P>
        <P><b>IP mitigations</b> (Approval or Enforce mode) compile into a single <C>veyl:enforce</C> rule. That rule holds OR-groups of <C>ip_address inc</C> lists, up to 25 × 75 addresses, and never uses one rule per IP. Guards: single public IPs only, allowlist first, a 20-per-hour circuit breaker, a 1-hour TTL, idempotent sync, and drift checks every 10 minutes. The kill switch disables every Veyl rule in one call each. If Veyl is offline, IP entries persist until it reconciles. The benchmark measures this. On 3-rule plans (Hobby) the same IPs become project IP blocks for every domain (<C>hostname: *</C>, notes <C>veyl:enforce</C>, at most 10), so all three custom rules stay sensors; the kill switch removes Veyl&apos;s blocks and never touches yours.</P>

        <H id="permissions">Permissions & onboarding</H>
        <P>Dashboard accounts use email and password. Passwords are hashed with argon2id. Sessions are opaque random tokens that expire after 7 days, and only their SHA-256 is stored, so signing out revokes a session immediately. Login attempts are rate-limited per IP and per account. To connect a provider, use Sign in with Vercel (OAuth 2.0 + PKCE). Vercel grants permissions per app, so Veyl uses two apps: <b>Firewall: Read Only</b> for monitoring, and a separately authorized <b>Firewall: Read and Write</b> for sensors and mitigation. Access tokens last one hour and refresh tokens rotate. Veyl re-seals the rotated token before using it. The documented fallback is a team-scoped access token. Disconnecting removes Veyl rules and revokes the grant.</P>

        <H id="privacy">Security & privacy</H>
        <P>Veyl never collects request bodies, headers, cookies or credentials. Provider credentials are AES-256-GCM encrypted with a rotatable keyring and bound to their record ID. Every API route and every storage query is tenant-scoped on the server. The database is never exposed: only the engine can open it. The audit log is hash-chained and append-only (enforced by a trigger). Retention runs hourly: incidents and blocks are kept for 365 days, source IPs in closed incidents are pseudonymized (HMAC) after 7 days, per-minute traffic counts (no IPs or paths) are kept for 400 days, and audit entries are kept for 365 days. Consistent backups are written daily. Tenant data can be erased with one API call.</P>

        <H id="selfhost">Self-hosting</H>
        <Code>{`# On the VM: engine + dashboard + Caddy (HTTPS), then prints your login link
curl -fsSL ${GITHUB.replace("github.com", "raw.githubusercontent.com")}/main/scripts/install.sh | sh

# Try it with no Vercel account: real engine + simulated provider
docker compose run --rm -p 8080:8080 engine serve --sim`}</Code>
        <P>Everything runs on one small Linux VM; 2 vCPU and 1 GB RAM is enough. Without a domain, the installer uses a free sslip.io hostname for the VM&apos;s IP; pass your own with <C>sh -s -- veyl.example.com</C>. Running it again updates Veyl. The dashboard can also be hosted on Vercel. See <C>deploy/vps.md</C> for setup, backups and restore.</P>

        <H id="api">Engine API</H>
        <Code>{`POST   /api/v1/auth/signup | login | logout email + password sessions
GET    /api/v1/projects                    list projects + health
POST   /api/v1/projects                    connect (starts in Shadow Mode)
PUT    /api/v1/projects/{id}/mode          shadow | approval | enforce
POST   /api/v1/projects/{id}/sensors       install log-only sensors (confirm: true)
POST   /api/v1/projects/{id}/trap/check    is the robots.txt decoy line live? ({site})
PUT    /api/v1/projects/{id}/write         attach write access (connectionId)
GET    /api/v1/projects/{id}/guards        guard readiness evidence
POST   /api/v1/projects/{id}/killswitch    disable all Veyl blocking
GET    /api/v1/incidents[?confidence=&delta=]
GET    /api/v1/incidents/{id}              evidence + timeline
POST   /api/v1/incidents/{id}/label        malicious | legitimate | uncertain
POST   /api/v1/incidents/{id}/block        deny the source for 1h, any mode
DELETE /api/v1/incidents/{id}              remove a (test) incident, forget its source, unblock it
GET    /api/v1/delta                       Protection Delta report
POST   /api/v1/mitigations/{id}/approve|reject|rollback
GET    /api/v1/audit, /api/v1/audit/verify
GET    /api/v1/live                        Server-Sent Events`}</Code>
      </article>
    </div>
  );
}
