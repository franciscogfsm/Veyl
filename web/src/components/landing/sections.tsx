"use client";

import { Github } from "@/components/brand/github";
import { ArrowRight, Check, ChevronDown, Sparkles } from "@/components/brand/icons";
import { AnimatePresence, motion, useInView } from "motion/react";
import Link from "next/link";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Mark } from "@/components/brand/logo";
import { ConfidenceDial, Constellation, DeltaFlow } from "@/components/charts/charts";
import { deltaFlows } from "@/components/console/screens/overview";
import { FAQS, GITHUB } from "@/lib/site";
import { Badge, ButtonLink, Glass, Num, cx } from "@/components/ui/primitives";
import type { DemoDataset, Incident } from "@/lib/types";

function useDemo() {
  const [d, setD] = useState<DemoDataset>();
  useEffect(() => { fetch("/demo/dataset.json").then((r) => r.json()).then(setD).catch(() => {}); }, []);
  return d;
}

function Section({ id, eyebrow, title, lead, children, className }: { id?: string; eyebrow?: string; title: ReactNode; lead?: ReactNode; children?: ReactNode; className?: string }) {
  return (
    <section id={id} className={cx("scroll-mt-24 px-5 py-20 md:py-36", className)}>
      <div className="mx-auto max-w-5xl">
        <div className="stagger">
          {eyebrow && <p className="mb-3 text-[12px] font-medium tracking-[0.16em] text-steel uppercase">{eyebrow}</p>}
          <h2 className="max-w-4xl text-[clamp(34px,5.4vw,64px)] leading-[1.02] font-semibold tracking-[-0.05em] text-fg">{title}</h2>
          {lead && <p className="mt-4 max-w-2xl text-[14.5px] leading-relaxed md:text-[15.5px] text-fg-3">{lead}</p>}
        </div>
        {children && <div className="mt-8 md:mt-12">{children}</div>}
      </div>
    </section>
  );
}

/* ---------------- Product preview: real engine output ---------------- */

export function ProductPreview() {
  const d = useDemo();
  const agent = d?.incidents.find((i) => i.delta === "partially_mitigated" && i.confidence === "high");
  return (
    <Section id="product" eyebrow="Protection Delta" title={<>What did Veyl detect that your firewall <span className="text-veyl">missed</span>?</>} lead="Threats Vercel already stopped are never counted as Veyl's. The number that matters is what got through.">
      <div className="stagger grid gap-4 lg:grid-cols-[1.5fr_1fr]">
        <Glass className="p-4 sm:p-6">
          {d ? <DeltaFlow {...(() => { const f = deltaFlows(d.delta); return { total: f.total, flows: f.flows }; })()} totalLabel="Suspicious sources" height={220} /> : <div className="skeleton h-55" />}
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
      <div className="mt-4 flex flex-wrap items-center justify-around gap-2">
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

/* ---------------- Off-path: zero latency, zero cost ---------------- */

export function OffPath() {
  const stats: [string, string][] = [
    ["0 ms", "added latency. Your traffic never reaches Veyl"],
    ["0 hops", "in your request path. If Veyl dies, your site doesn't notice"],
    ["$0", "firewall cost. Only free Vercel rule types"],
    ["1 GB", "VM runs the whole thing. Engine capped at 256 MB"],
  ];
  return (
    <Section id="how" eyebrow="Off-path by design" title={<>Not middleware. Not a proxy.<br /><span className="text-fg-3">Nothing to slow you down.</span></>} lead="Veyl reads what Vercel already logs and writes rules back into Vercel's own firewall. No DNS change, no SDK, no code.">
      <div className="stagger grid grid-cols-2 gap-x-6 gap-y-8 md:grid-cols-4">
        {stats.map(([v, l]) => (
          <div key={v}>
            <p className="text-[clamp(40px,5vw,60px)] leading-none font-semibold tracking-[-0.05em] text-fg">{v}</p>
            <p className="mt-3 text-[13px] leading-relaxed text-fg-3">{l}</p>
          </div>
        ))}
      </div>
    </Section>
  );
}

/* ---------------- Honeypots ---------------- */

export function Honeypots() {
  return (
    <Section id="honeypots" eyebrow="Honeypots" title={<>Let attackers <span className="text-veyl">trap themselves.</span></>} lead="One command adds a fake internal API to your site: a staff login, a leaked config backup, pages of fake customer records. About 30 static files. Nothing runs, and the fake values unlock nothing.">
      <div className="stagger grid gap-4 lg:grid-cols-[1fr_1.1fr]">
        <Glass className="overflow-hidden">
          <div className="flex items-center gap-2 border-b border-line px-4 py-2.5 text-[12px] text-fg-3"><span className="size-2 rounded-full bg-line-2" /><span className="size-2 rounded-full bg-line-2" /><span className="size-2 rounded-full bg-line-2" /><span className="ml-2 font-mono">terminal</span></div>
          <pre className="overflow-x-auto p-5 font-mono text-[12.5px] leading-[1.9]">
            <span className="block"><span className="text-fg-3 select-none">$ </span><span className="text-fg">npx veyl-decoys /internal-api-7f3a91c2</span></span>
            <span className="mt-4 block text-fg-3"># robots.txt</span>
            <span className="block text-fg-2">User-agent: *</span>
            <span className="block text-veyl">Disallow: /internal-api-7f3a91c2</span>
          </pre>
        </Glass>
        <div className="stagger grid gap-3">
          {[
            ["Google, ChatGPT, Claude", "Honest crawlers obey Disallow. They never go there.", "text-fg-2"],
            ["Attack bots and AI agents", "They read robots.txt precisely to find hidden paths, then waste their time on fake data.", "text-ember"],
            ["Every hit is an attacker", "Nobody has a reason to be there. Any request under that path announces itself.", "text-veyl"],
          ].map(([t, d, tone]) => (
            <Glass key={t} className="lift p-5">
              <p className={cx("text-[15px] font-medium", tone)}>{t}</p>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-fg-3">{d}</p>
            </Glass>
          ))}
        </div>
      </div>
    </Section>
  );
}

/* ---------------- Proof ---------------- */

export function Proof() {
  const ref = useRef<HTMLDivElement>(null);
  const seen = useInView(ref, { once: true, margin: "0px 0px -15% 0px" });
  return (
    <Section eyebrow="Measured, not claimed" title={<>Stops the agents.<br /><span className="text-fg-3">Leaves your visitors alone.</span></>} lead="167,662 modeled requests from people, AI assistants, crawlers and 997 attackers, replayed through Veyl and the open-source detectors using their real rule files.">
      <div ref={ref} className="stagger grid gap-4 md:grid-cols-3">
        {[
          { v: 93, suf: "%", l: "of attackers stopped", c: "OWASP CRS: 84%" },
          { v: 0, suf: "", l: "normal visitors treated as attackers", c: "OWASP CRS: 376" },
          { v: 0, suf: "", l: "user agents blocked for being AI", c: "ChatGPT, Claude and Googlebot keep working" },
        ].map((s) => (
          <Glass key={s.l} className="lift p-6">
            <p className="text-[clamp(44px,5vw,60px)] leading-none font-semibold tracking-[-0.05em] text-veyl"><Num value={seen ? s.v : 0} />{s.suf}</p>
            <p className="mt-3 text-[14px] text-fg-2">{s.l}</p>
            <p className="mt-1 text-[12.5px] text-fg-3">{s.c}</p>
          </Glass>
        ))}
      </div>
      <p className="mt-5 text-[12.5px] text-fg-3">Synthetic traffic, reproducible from the repo. <a className="underline underline-offset-4 hover:text-fg-2" href={`${GITHUB}/tree/main/engine/tools/compare`}>Run it yourself</a></p>
    </Section>
  );
}

/* ---------------- Pricing ---------------- */

export function Pricing() {
  const tiers = [
    { name: "Open source", price: "Free", sub: "Self-host forever", items: ["Full engine and dashboard", "Docker Compose on any Linux VM", "Runs on a 1 GB VM", "Apache-2.0"], cta: ["View on GitHub", GITHUB] },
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
            <ButtonLink href="/login?mode=signup&next=/app/connect" variant="primary" size="lg">Connect Vercel</ButtonLink>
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
