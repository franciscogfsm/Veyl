"use client";

import { Github } from "@/components/brand/github";
import { ArrowRight, BookOpen, Check, ChevronDown, Code2, Container, Eye, FileLock2, GitPullRequest, KeyRound, Layers, Lock, Plug, Route, Scale, ShieldOff, Sparkles, Undo2 } from "lucide-react";
import { AnimatePresence, motion, useInView, useReducedMotion } from "motion/react";
import Link from "next/link";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Mark } from "@/components/brand/logo";
import { ConfidenceDial, Constellation, DeltaFlow } from "@/components/charts/charts";
import { deltaFlows } from "@/components/console/screens/overview";
import { GITHUB } from "@/components/landing/hero";
import { Badge, ButtonLink, Glass, Num, cx } from "@/components/ui/primitives";
import { fam } from "@/lib/format";
import type { DemoDataset, Incident } from "@/lib/types";

function useDemo() {
  const [d, setD] = useState<DemoDataset>();
  useEffect(() => { fetch("/demo/dataset.json").then((r) => r.json()).then(setD).catch(() => {}); }, []);
  return d;
}

function Section({ id, eyebrow, title, lead, children, className }: { id?: string; eyebrow?: string; title: ReactNode; lead?: ReactNode; children?: ReactNode; className?: string }) {
  return (
    <section id={id} className={cx("scroll-mt-24 px-5 py-24", className)}>
      <div className="mx-auto max-w-5xl">
        <div className="stagger">
          {eyebrow && <p className="mb-3 text-[12px] font-medium tracking-[0.16em] text-steel uppercase">{eyebrow}</p>}
          <h2 className="max-w-3xl text-[clamp(28px,3.6vw,40px)] leading-[1.08] font-semibold tracking-[-0.04em] text-fg">{title}</h2>
          {lead && <p className="mt-4 max-w-2xl text-[15.5px] leading-relaxed text-fg-3">{lead}</p>}
        </div>
        {children && <div className="mt-12">{children}</div>}
      </div>
    </section>
  );
}

/* ---------------- Product preview: real engine output ---------------- */

export function ProductPreview() {
  const d = useDemo();
  const agent = d?.incidents.find((i) => i.delta === "partially_mitigated" && i.confidence === "high");
  return (
    <Section id="product" eyebrow="Protection Delta" title={<>What did Veyl detect that your firewall <span className="text-veyl">missed</span>?</>} lead="Veyl reads what your firewall actually did and attributes every outcome to whoever acted. Threats Vercel already stopped are never counted as Veyl's. The headline number is what got through.">
      <div className="stagger grid gap-4 lg:grid-cols-[1.5fr_1fr]">
        <Glass className="p-6">
          {d ? <DeltaFlow {...(() => { const f = deltaFlows(d.delta); return { total: f.total, flows: f.flows }; })()} totalLabel="Suspicious sources" height={260} /> : <div className="skeleton h-65" />}
          <p className="mt-4 text-[12px] text-fg-3">Real Veyl engine output on a labelled synthetic scenario. <Link href="/demo/delta" className="underline underline-offset-4 hover:text-fg-2">Open it in the demo</Link></p>
        </Glass>
        {agent ? <AgentCard inc={agent} /> : <div className="skeleton min-h-80 rounded-[14px]" />}
      </div>
    </Section>
  );
}

function AgentCard({ inc }: { inc: Incident }) {
  return (
    <Glass className="flex flex-col p-6">
      <div className="flex items-center gap-2"><Badge tone="high" dot>high</Badge><Badge tone="veyl">Partially mitigated</Badge></div>
      <p className="mt-3 font-mono text-[15px]">{inc.source}</p>
      <p className="mt-1 text-[13px] leading-relaxed text-fg-2">{inc.summary}</p>
      <div className="mt-4 flex items-center justify-between">
        <ConfidenceDial score={inc.score} label="high confidence" size={150} />
        <Constellation counts={inc.families} size={150} />
      </div>
      <ul className="mt-2 space-y-1.5 text-[12.5px] text-fg-3">
        {inc.signals.filter((s) => ["adaptation", "persistence", "breadth"].includes(s.id)).map((s) => <li key={s.id} className="flex gap-2"><Sparkles className="mt-0.5 size-3.5 shrink-0 text-steel" />{s.observed}</li>)}
      </ul>
      <ButtonLink href={`/demo/replay/${inc.id}`} className="mt-5 self-start">Watch the Attack Replay <ArrowRight className="size-3.5" /></ButtonLink>
    </Glass>
  );
}

/* ---------------- Sensors: the technical differentiator ---------------- */

const SENSOR_SNIPPET = `{
  "name": "veyl:sensor:secrets",
  "active": true,
  "conditionGroup": [
    { "conditions": [{ "type": "path", "op": "suf", "value": "/.env" }] },
    { "conditions": [{ "type": "path", "op": "pre", "value": "/.git/" }] },
    …
  ],
  "action": { "mitigate": { "action": "log" } }
}`;

export function Sensors() {
  return (
    <Section id="how" eyebrow="How it sees" title="Sensors, not proxies." lead="Vercel's free firewall events API reports outcomes per source, but only for traffic that matched a rule. Veyl adds a handful of log-only custom rules that make reconnaissance visible. A log rule never changes how a request is handled. It costs nothing, and it is the same mechanism you would use to test a rule before enforcing it.">
      <div className="stagger grid gap-4 lg:grid-cols-2">
        <Glass className="overflow-hidden">
          <div className="flex items-center gap-2 border-b border-line px-4 py-2.5 text-[12px] text-fg-3"><span className="size-2 rounded-full bg-line-2" /><span className="size-2 rounded-full bg-line-2" /><span className="size-2 rounded-full bg-line-2" /><span className="ml-2 font-mono">PATCH /v1/security/firewall/config · rules.insert</span></div>
          <pre className="overflow-x-auto p-5 font-mono text-[12.5px] leading-relaxed"><code>{SENSOR_SNIPPET.split("\n").map((l, i) => <span key={i} className="block">{colorize(l)}</span>)}</code></pre>
        </Glass>
        <div className="stagger grid grid-cols-2 gap-3">
          {[
            ["Secrets & credentials", ".env, .git, cloud keys"],
            ["Traversal & injection", "../, ${jndi, encoded payloads"],
            ["Source disclosure", ".bak, .sql, editor files"],
            ["Admin & framework", "wp-admin, actuator, phpMyAdmin"],
            ["Auth failures", "401 / 403 bursts"],
            ["404 enumeration", "relative to your baseline"],
          ].map(([t, d]) => (
            <Glass key={t} className="lift p-4">
              <p className="text-[13px] font-medium">{t}</p>
              <p className="mt-1 font-mono text-[11.5px] text-fg-3">{d}</p>
            </Glass>
          ))}
        </div>
      </div>
      <div className="stagger mt-10 grid gap-4 md:grid-cols-3">
        {[
          { icon: Plug, t: "Connect Vercel", d: "Sign in with Vercel. Read-only firewall access. No install, no middleware, no DNS." },
          { icon: Eye, t: "Shadow Mode, immediately", d: "Veyl starts reading outcomes. Nothing is blocked. Decisions are recorded, explained and reviewable." },
          { icon: Layers, t: "Enforce when it has earned it", d: "Approve mitigations one by one, or promote a sensor to a native guard that expires on its own." },
        ].map((s, i) => (
          <div key={s.t} className="relative">
            <p className="mb-3 font-mono text-[11px] text-fg-3">0{i + 1}</p>
            <s.icon className="mb-3 size-5 text-fg-2" strokeWidth={1.6} />
            <p className="text-[15px] font-medium">{s.t}</p>
            <p className="mt-1.5 text-[13.5px] leading-relaxed text-fg-3">{s.d}</p>
          </div>
        ))}
      </div>
    </Section>
  );
}

function colorize(line: string) {
  const parts = line.split(/("(?:[^"\\]|\\.)*")/g);
  return parts.map((p, i) => {
    if (!p.startsWith('"')) return <span key={i} className="text-fg-3">{p}</span>;
    const isKey = parts[i + 1]?.trimStart().startsWith(":");
    return <span key={i} className={isKey ? "text-fg-2" : p.includes("log") || p.includes("veyl") ? "text-veyl" : "text-fg"}>{p}</span>;
  });
}

/* ---------------- Replay teaser ---------------- */

export function ReplayTeaser() {
  const d = useDemo();
  const reduce = useReducedMotion();
  const inc = d?.incidents.find((i) => i.delta === "partially_mitigated" && i.confidence === "high");
  const tl = inc?.timeline ?? [];
  const times = tl.flatMap((t) => [t.start ?? t.at, t.end ?? t.at]).map((s) => new Date(s).getTime());
  const t0 = Math.min(...times);
  const t1 = Math.max(...times);
  const x = (s: string) => ((new Date(s).getTime() - t0) / Math.max(1, t1 - t0)) * 100;
  const fams = ["secrets", "traversal_injection", "source_disclosure", "admin_probe", "auth_failure"];
  return (
    <Section eyebrow="Attack Replay" title="Watch an attack unfold, exactly as far as the evidence goes." lead="Scrub through what Veyl observed, what your firewall did, what Veyl inferred and what it would have done. Provider aggregates are drawn as windows. Veyl never invents per-request timestamps it does not have.">
      <Glass className="reveal p-6">
        {inc ? (
          <div className="relative">
            {[...fams.filter((f) => inc.families[f]), "provider", "veyl"].map((lane) => (
              <div key={lane} className="flex h-9 items-center border-b border-line last:border-0">
                <span className="w-40 shrink-0 text-[12px] text-fg-3">{lane === "provider" ? "Vercel firewall" : lane === "veyl" ? "Veyl reasoning" : fam(lane)}</span>
                <div className="relative h-full flex-1">
                  {tl.filter((t) => (lane === "veyl" ? t.kind !== "aggregated" : lane === "provider" ? t.kind === "aggregated" && t.ruleKind !== "sensor" : t.family === lane && t.ruleKind === "sensor")).map((t, i) =>
                    lane === "veyl" ? (
                      <span key={i} className={cx("absolute top-1/2 -translate-x-1/2 -translate-y-1/2", t.kind === "shadow" ? "size-2.5 rotate-45 rounded-[1px] ring-[1.5px] ring-ember" : t.kind === "inferred" ? "h-4 border-l-[1.5px] border-dashed border-steel" : "size-1.5 rounded-full bg-fg")} style={{ left: `${x(t.at)}%` }} />
                    ) : (
                      <span key={i} className={cx("absolute top-1/2 h-2 -translate-y-1/2 rounded-full", lane === "provider" ? "bg-vercel" : lane === "secrets" || lane === "traversal_injection" ? "bg-ember" : "bg-veyl")} style={{ left: `${x(t.start ?? t.at)}%`, width: `max(8px, ${x(t.end ?? t.at) - x(t.start ?? t.at)}%)`, opacity: 0.85 }} />
                    ),
                  )}
                </div>
              </div>
            ))}
            {!reduce && (
              <motion.div className="pointer-events-none absolute inset-y-0 left-40 w-px bg-fg" initial={{ x: 0 }} animate={{ left: ["10rem", "100%"] }} transition={{ duration: 9, repeat: Infinity, ease: "linear" }} />
            )}
          </div>
        ) : <div className="skeleton h-64" />}
        <div className="mt-5 flex flex-wrap items-center justify-between gap-3">
          <p className="text-[12.5px] text-fg-3">Synthetic autonomous agent: recon, WordPress probes (blocked by the customer&apos;s rule), then adaptation to secrets, backups and traversal (allowed).</p>
          {inc && <ButtonLink href={`/demo/replay/${inc.id}`} variant="primary">Open interactive replay</ButtonLink>}
        </div>
      </Glass>
    </Section>
  );
}

/* ---------------- Not AI ---------------- */

export function NotAI() {
  return (
    <Section eyebrow="Detect attacks. Not AI." title="ChatGPT, search engines and your customers keep working." lead="Veyl never blocks a user agent, a fingerprint or 'AI'. It scores behaviour, from independent evidence that has to agree before anything is recommended.">
      <div className="stagger grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {[
          ["Breadth", "Probing several unrelated families, like secrets, backups and admin panels, in one window."],
          ["Persistence", "Continuing on uncovered paths after your firewall blocked part of the activity."],
          ["Adaptation", "Changing strategy after a block. This is characteristic of goal-directed, autonomous tooling."],
          ["Coordination", "Identical behaviour rotated across many IPs, or across unrelated Veyl-protected sites."],
        ].map(([t, d]) => (
          <Glass key={t} className="lift p-5">
            <p className="text-[14px] font-medium">{t}</p>
            <p className="mt-2 text-[13px] leading-relaxed text-fg-3">{d}</p>
          </Glass>
        ))}
      </div>
      <p className="mt-6 max-w-3xl text-[13px] leading-relaxed text-fg-3">High confidence requires a score of 60 or more across three independent evidence classes, including content or behaviour. A single signal, however loud, never blocks anyone. Veyl does not claim to identify specific offensive tools.</p>
    </Section>
  );
}

/* ---------------- Benchmarks ---------------- */

export function Benchmarks() {
  const ref = useRef<HTMLDivElement>(null);
  const seen = useInView(ref, { once: true, margin: "0px 0px -15% 0px" });
  return (
    <Section id="delta" eyebrow="Measured, not claimed" title="Vercel alone vs Vercel + Veyl." lead="A reproducible benchmark runs the real engine against a simulated provider with modeled native rules. It covers humans, AI assistants, crawlers, an authorized pentest and seven attacker profiles. Every number below is synthetic, and the suite says so.">
      <div ref={ref} className="stagger grid gap-4 md:grid-cols-4">
        {[
          { v: 10, of: 50, l: "Threat actors fully stopped by the modeled Vercel firewall alone", tone: "text-vercel" },
          { v: 45, of: 50, l: "Stopped or flagged with Veyl sensors in Shadow Mode", tone: "text-veyl" },
          { v: 50, of: 50, l: "With native guards (persistent actions) enabled", tone: "text-veyl" },
          { v: 0, of: null, l: "Benign or authorized sources flagged or blocked, across all scenarios", tone: "text-fg" },
        ].map((s) => (
          <Glass key={s.l} className="lift p-5">
            <p className={cx("text-[34px] font-semibold tracking-[-0.04em]", s.tone)}><Num value={seen ? s.v : 0} />{s.of !== null && <span className="text-[18px] text-fg-3"> / {s.of}</span>}</p>
            <p className="mt-2 text-[12.5px] leading-relaxed text-fg-3">{s.l}</p>
          </Glass>
        ))}
      </div>
      <p className="mt-5 text-[12.5px] text-fg-3">5 seeds × 10 threat actors. Median time to detect the autonomous agent was 13 minutes after first contact, including a modeled 60-second provider telemetry delay. A deliberately low-and-slow prober is missed without guards. <a className="underline underline-offset-4 hover:text-fg-2" href={`${GITHUB}/blob/main/docs/benchmarks/RESULTS.md`}>Full methodology and results</a></p>
    </Section>
  );
}

/* ---------------- Security ---------------- */

export function Security() {
  const items: [typeof Route, string, string][] = [
    [Route, "Not in your request path", "Veyl talks to the Vercel API, not to your users. If Veyl goes offline, your application does not notice."],
    [Eye, "Read-only by default", "Monitoring needs Firewall: Read Only. Write access is a separate authorization you can skip."],
    [Layers, "Your rules are untouched", "Veyl only creates, edits or deletes rules named veyl:*. That is enforced in code and covered by tests."],
    [KeyRound, "Encrypted credentials", "AES-256-GCM, bound to their record, rotatable, never sent to the browser or written to logs."],
    [FileLock2, "Tamper-evident audit", "Every firewall change and decision is hash-chained. Edits and deletions are detectable."],
    [Lock, "Tenant isolation", "Server-side authorization on every route, plus Postgres row-level security as defense in depth."],
    [ShieldOff, "Minimal data", "No bodies, headers, cookies or credentials, ever. IPs are pseudonymized on a retention schedule."],
    [Undo2, "Fully reversible", "Kill switch in one call. Disconnecting removes every Veyl rule and revokes access at Vercel."],
  ];
  return (
    <Section id="security" eyebrow="Security" title="Built like the security product it is." lead="You should be able to evaluate Veyl without trusting it with your production traffic. That is why it never touches production traffic at all.">
      <div className="stagger grid gap-x-8 gap-y-8 sm:grid-cols-2 lg:grid-cols-4">
        {items.map(([Icon, t, d]) => (
          <div key={t}>
            <Icon className="mb-3 size-5 text-fg-2" strokeWidth={1.6} />
            <p className="text-[14px] font-medium">{t}</p>
            <p className="mt-1.5 text-[13px] leading-relaxed text-fg-3">{d}</p>
          </div>
        ))}
      </div>
    </Section>
  );
}

export function Limitations() {
  return (
    <Section eyebrow="Honest limitations" title="What Veyl cannot see." lead="We would rather tell you than have you find out.">
      <Glass className="p-6">
        <ul className="stagger grid gap-4 text-[13.5px] leading-relaxed text-fg-2 md:grid-cols-2">
          <li>The Vercel events API exposes policy-level aggregates per source IP. It has no paths, user agents, JA4 or per-request timing, so Veyl cannot reconstruct request sequences.</li>
          <li>Without sensor rules (read-only mode), Veyl only sees what your existing rules matched. In our benchmark that alone adds no detections.</li>
          <li>Telemetry arrives with the provider&apos;s delay. Veyl is a fast second line of defense, not an inline WAF.</li>
          <li>Sources are IP addresses. NAT, VPNs and residential proxies can merge or split real actors.</li>
          <li>IP-list mitigations are removed by Veyl. If Veyl is offline they persist until it reconciles. Guards expire natively.</li>
          <li>Response-code sensors (404, 401/403) rely on conditions we have validated against the API schema only. They are marked experimental.</li>
        </ul>
      </Glass>
    </Section>
  );
}

/* ---------------- Open source ---------------- */

const CLONE = [`git clone ${GITHUB} && cd ${GITHUB.split("/").pop()}`, "cp .env.example .env", "docker compose up -d"];

export function OpenSource() {
  const items: [typeof Code2, string, string, string][] = [
    [Scale, "Apache-2.0", "Use it, fork it, run it commercially. The engine and the dashboard are both in the repository.", `${GITHUB}/blob/main/LICENSE`],
    [Code2, "Read the detection logic", "Every score, signal and threshold is plain Go you can audit before granting Veyl any access.", `${GITHUB}/tree/main/engine/internal/detect`],
    [Container, "Self-host anywhere", "One Go binary plus the dashboard, with Docker Compose. Your credentials stay on your infrastructure.", `${GITHUB}/blob/main/deploy/oracle-cloud.md`],
    [GitPullRequest, "Built in the open", "Issues, discussions and pull requests are welcome. Security reports go through responsible disclosure.", `${GITHUB}/blob/main/CONTRIBUTING.md`],
  ];
  return (
    <Section id="open-source" eyebrow="Open source" title={<>Don&apos;t trust a security tool. <span className="text-veyl">Read it.</span></>} lead="Veyl is fully open source. The code that decides what gets blocked on your site is public and reviewable, and so is the benchmark that produced the numbers above.">
      <div className="stagger grid gap-4 lg:grid-cols-[1fr_1.1fr]">
        <Glass className="flex flex-col overflow-hidden">
          <div className="flex items-center gap-2 border-b border-line px-4 py-2.5 text-[12px] text-fg-3"><span className="size-2 rounded-full bg-line-2" /><span className="size-2 rounded-full bg-line-2" /><span className="size-2 rounded-full bg-line-2" /><span className="ml-2 font-mono">self-host</span></div>
          <pre className="flex-1 overflow-x-auto p-5 font-mono text-[12.5px] leading-relaxed">{CLONE.map((l) => <span key={l} className="block"><span className="text-fg-3 select-none">{"$ "}</span>{l}</span>)}</pre>
          <div className="flex flex-wrap items-center gap-3 border-t border-line px-5 py-4">
            <ButtonLink href={GITHUB} variant="primary"><Github className="size-4" /> Star on GitHub</ButtonLink>
            <ButtonLink href="/docs" variant="ghost"><BookOpen className="size-4" /> Read the docs</ButtonLink>
          </div>
        </Glass>
        <div className="stagger grid gap-3 sm:grid-cols-2">
          {items.map(([Icon, t, d, href]) => (
            <a key={t} href={href} className="lift group block">
              <Glass className="h-full p-5">
                <Icon className="mb-3 size-5 text-fg-2 transition-colors duration-300 group-hover:text-veyl" strokeWidth={1.6} />
                <p className="flex items-center gap-1.5 text-[14px] font-medium">{t}<ArrowRight className="size-3.5 -translate-x-1 opacity-0 transition-all duration-300 group-hover:translate-x-0 group-hover:opacity-100" /></p>
                <p className="mt-1.5 text-[13px] leading-relaxed text-fg-3">{d}</p>
              </Glass>
            </a>
          ))}
        </div>
      </div>
    </Section>
  );
}

/* ---------------- Pricing ---------------- */

export function Pricing() {
  const tiers = [
    { name: "Open source", price: "Free", sub: "Self-host forever", items: ["Full engine and dashboard", "Docker Compose on any Linux VM", "Oracle Cloud Always Free guide", "Apache-2.0"], cta: ["View on GitHub", GITHUB] },
    { name: "Hosted Shadow", price: "Free", sub: "Evaluate without risk", items: ["1 Vercel project", "Read-only + log-only sensors", "Protection Delta & Attack Replay", "7-day retention"], cta: ["Connect Vercel", "/login?next=/app/connect"], primary: true },
    { name: "Pro", price: "Early access", sub: "When the delta is proven", items: ["Approval & Enforce modes", "Native guards", "Multiple projects & teammates", "90-day retention"], cta: ["Join early access", `${GITHUB}/discussions`] },
  ];
  return (
    <Section id="pricing" eyebrow="Pricing" title="Free until it proves itself." lead="Veyl never enables priced Vercel features and never causes a provider charge. The commercial argument is the measurable delta, and you see it before you pay anything.">
      <div className="stagger grid gap-4 md:grid-cols-3">
        {tiers.map((t) => (
          <div key={t.name} className={cx("lift", t.primary && "spin-ring")}>
          <Glass className="flex h-full flex-col p-6">
            <p className="text-[14px] font-medium">{t.name}</p>
            <p className="mt-2 text-[30px] font-semibold tracking-[-0.04em]">{t.price}</p>
            <p className="text-[12.5px] text-fg-3">{t.sub}</p>
            <ul className="mt-5 flex-1 space-y-2 text-[13px] text-fg-2">{t.items.map((i) => <li key={i} className="flex gap-2"><Check className="mt-0.5 size-3.5 shrink-0 text-fg-3" />{i}</li>)}</ul>
            <ButtonLink href={t.cta[1]} variant={t.primary ? "primary" : "secondary"} className="mt-6">{t.cta[0]}</ButtonLink>
          </Glass>
          </div>
        ))}
      </div>
    </Section>
  );
}

/* ---------------- FAQ ---------------- */

const FAQS: [string, string][] = [
  ["Does Veyl sit in front of my app?", "No. There is no proxy, middleware, DNS change or SDK. Veyl reads the Vercel Firewall API and, only if you authorize it, writes native firewall rules. Your traffic never reaches Veyl."],
  ["Will it block ChatGPT, Claude or Googlebot?", "Not for being AI. Veyl scores behaviour, not identity. In the benchmark, AI assistants, an AI training crawler and search crawlers never reached medium confidence."],
  ["What happens if Veyl goes down?", "Your app is unaffected. Guards (native persistent actions) keep working and expire on Vercel's side. IP-list mitigations stay until Veyl reconciles, which is why they are temporary, capped and visible in your Vercel dashboard."],
  ["Does it cost anything on my Vercel bill?", "Veyl uses free endpoints and free rule types: log and deny custom rules. It never enables rate limiting, managed rulesets or Observability Plus."],
  ["Which Vercel plans work?", "Any plan with firewall API access. Hobby allows 3 custom rules, so Veyl merges sensor families to fit. Persistent actions need Pro or Enterprise."],
  ["How is this different from a WAF?", "Vercel's WAF evaluates each request on its own. Veyl correlates outcomes across time, sources and sites (breadth, persistence, adaptation, coordination) and feeds the result back into that same WAF."],
  ["Can I self-host?", "Yes. One Go binary plus the dashboard, with Docker Compose. A guide covers Oracle Cloud's Always Free ARM tier."],
];

export function FAQ() {
  const [open, setOpen] = useState<number | null>(0);
  return (
    <Section title="Questions" className="pb-12">
      <div className="stagger divide-y divide-line border-y border-line">
        {FAQS.map(([q, a], i) => (
          <div key={q}>
            <button className="flex w-full items-center justify-between gap-6 py-5 text-left text-[15px] font-medium" onClick={() => setOpen(open === i ? null : i)} aria-expanded={open === i}>
              {q}<ChevronDown className={cx("size-4 shrink-0 text-fg-3 transition-transform duration-500 ease-[cubic-bezier(0.22,1,0.36,1)]", open === i && "rotate-180")} />
            </button>
            <AnimatePresence initial={false}>
              {open === i && (
                <motion.p initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ type: "spring", stiffness: 400, damping: 40 }} className="overflow-hidden pr-10 text-[14px] leading-relaxed text-fg-3">
                  <span className="block pb-5">{a}</span>
                </motion.p>
              )}
            </AnimatePresence>
          </div>
        ))}
      </div>
    </Section>
  );
}

export function Footer() {
  return (
    <footer className="px-5 pt-16 pb-12">
      <div className="mx-auto max-w-5xl">
        <div className="reveal spin-ring">
        <Glass className="flex flex-col items-center gap-6 px-6 py-14 text-center">
          <Mark size={40} />
          <div>
            <p className="text-[clamp(26px,3.4vw,36px)] font-semibold tracking-[-0.04em]">See your Protection Delta in under a minute.</p>
            <p className="mt-2 text-[14px] text-fg-3">Free and open source. Use the hosted Shadow Mode or run it yourself.</p>
          </div>
          <div className="flex flex-wrap justify-center gap-3">
            <ButtonLink href="/login?next=/app/connect" variant="primary" size="lg">Connect Vercel</ButtonLink>
            <ButtonLink href="/demo" size="lg">Explore live demo</ButtonLink>
            <ButtonLink href={GITHUB} variant="ghost" size="lg"><Github className="size-4" /> Source on GitHub</ButtonLink>
          </div>
        </Glass>
        </div>
        <div className="mt-10 flex flex-wrap items-start justify-between gap-6 text-[12.5px] text-fg-3">
          <div>
            <p className="flex items-center gap-2 text-fg-2"><Mark size={16} /> veyl · Invisible by design.</p>
            <p className="mt-2 max-w-sm">Open source under Apache-2.0. &ldquo;Veyl&rdquo; is a provisional name pending trademark availability. Not affiliated with Vercel.</p>
          </div>
          <div className="flex gap-10">
            <ul className="space-y-1.5"><li><Link href="/docs" className="hover:text-fg-2">Documentation</Link></li><li><Link href="/demo" className="hover:text-fg-2">Live demo</Link></li><li><a href={`${GITHUB}/blob/main/docs/benchmarks/RESULTS.md`} className="hover:text-fg-2">Benchmarks</a></li></ul>
            <ul className="space-y-1.5"><li><a href={GITHUB} className="inline-flex items-center gap-1.5 hover:text-fg-2"><Github className="size-3.5" /> GitHub</a></li><li><a href={`${GITHUB}/blob/main/SECURITY.md`} className="hover:text-fg-2">Responsible disclosure</a></li><li><Link href="/docs#privacy" className="hover:text-fg-2">Privacy</Link></li></ul>
          </div>
        </div>
      </div>
    </footer>
  );
}
