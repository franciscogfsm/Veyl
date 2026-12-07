"use client";

import { ArrowRight } from "@/components/brand/icons";
import { Github } from "@/components/brand/github";
import { motion, useReducedMotion, useScroll, useSpring, useTransform } from "motion/react";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { AnimatedMark, Wordmark } from "@/components/brand/logo";
import { ButtonLink } from "@/components/ui/primitives";

import { GITHUB } from "@/lib/site";



/** Adds .in to .reveal / .stagger elements as they scroll into view (styles in globals.css). */
export function Reveals() {
  useEffect(() => {
    const io = new IntersectionObserver(
      (entries) => entries.forEach((e) => {
        if (!e.isIntersecting) return;
        e.target.classList.add("in");
        io.unobserve(e.target);
      }),
      { rootMargin: "0px 0px -12% 0px" },
    );
    document.querySelectorAll(".reveal, .stagger").forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, []);
  return null;
}

const NAV_LINKS: [string, string][] = [["#how", "How it works"], ["#delta", "Protection Delta"], ["#open-source", "Open source"], ["#security", "Security"], ["#pricing", "Pricing"], ["/docs", "Docs"]];

export function Nav() {
  const [scrolled, setScrolled] = useState(false);
  const [hover, setHover] = useState<string | null>(null);
  const { scrollYProgress } = useScroll();
  const progress = useSpring(scrollYProgress, { stiffness: 140, damping: 30, restDelta: 0.001 });
  useEffect(() => {
    const on = () => setScrolled(window.scrollY > 12);
    on();
    window.addEventListener("scroll", on, { passive: true });
    return () => window.removeEventListener("scroll", on);
  }, []);
  return (
    <header className="fixed inset-x-0 top-3 z-50 px-3">
      <nav aria-label="Main" className={`glass mx-auto flex h-12 max-w-5xl items-center gap-6 rounded-full pr-1.5 pl-4 overflow-hidden transition-[background] duration-500 ${scrolled ? "glass-strong" : ""}`}>
        <motion.span aria-hidden className="absolute inset-x-0 bottom-0 h-px origin-left bg-gradient-to-r from-transparent via-steel to-ice" style={{ scaleX: progress }} />
        <Link href="/" aria-label="Veyl home"><Wordmark /></Link>
        <div className="hidden items-center text-[13px] text-fg-2 md:flex" onMouseLeave={() => setHover(null)}>
          {NAV_LINKS.map(([href, label]) => (
            <Link key={href} href={href} onMouseEnter={() => setHover(href)} className="relative rounded-full px-2.5 py-1 transition-colors duration-300 hover:text-fg">
              {hover === href && <motion.span layoutId="nav-pill" className="absolute inset-0 rounded-full bg-accent-soft" transition={{ type: "spring", stiffness: 420, damping: 34 }} />}
              <span className="relative">{label}</span>
            </Link>
          ))}
        </div>
        <div className="ml-auto flex items-center gap-1.5">
          <a href={GITHUB} className="grid size-8 place-items-center rounded-full text-fg-2 hover:text-fg" aria-label="GitHub repository"><Github className="size-4" /></a>
          <ButtonLink href="/demo" variant="ghost" size="sm" className="hidden rounded-full sm:inline-flex">Live demo</ButtonLink>
          <ButtonLink href="/login?mode=signup&next=/app/connect" variant="primary" size="sm" className="rounded-full px-3.5">Connect Vercel</ButtonLink>
        </div>
      </nav>
    </header>
  );
}

export function Hero() {
  const d = (ms: number) => ({ animationDelay: `${ms}ms` });
  const reduce = useReducedMotion();
  const ref = useRef<HTMLElement>(null);
  const { scrollYProgress } = useScroll({ target: ref, offset: ["start start", "end start"] });
  // Copy drifts up and dissolves; the diagram tilts flat as it comes forward.
  const copyY = useTransform(scrollYProgress, [0, 1], [0, -120]);
  const copyOpacity = useTransform(scrollYProgress, [0, 0.55], [1, 0]);
  const copyBlur = useTransform(scrollYProgress, [0, 0.55], ["blur(0px)", "blur(8px)"]);
  const tilt = useTransform(scrollYProgress, [0, 0.35], [14, 0]);
  const scale = useTransform(scrollYProgress, [0, 0.35], [0.93, 1]);
  return (
    <section ref={ref} className="relative px-5 pt-28 pb-12 md:pt-44 md:pb-16">
      <motion.div className="mx-auto max-w-5xl text-center" style={reduce ? undefined : { y: copyY, opacity: copyOpacity, filter: copyBlur }}>
        <div className="mb-7 flex justify-center">
          <AnimatedMark size={48} />
        </div>
        <a href={GITHUB} className="rise group mx-auto mb-5 inline-flex items-center gap-2 rounded-full px-3 py-1 text-[12px] text-fg-2 ring-1 ring-line-2 transition-[box-shadow,color] duration-300 hover:text-fg hover:ring-steel" style={d(150)}>
          <span className="pulse-dot size-1.5 rounded-full bg-steel" /> 100% open source · Apache-2.0
          <span className="flex items-center gap-1 border-l border-line-2 pl-2 text-fg-3 transition-colors group-hover:text-fg"><Github className="size-3" /> Star on GitHub <ArrowRight className="size-3 transition-transform duration-300 group-hover:translate-x-0.5" /></span>
        </a>
        <h1 className="text-[clamp(40px,7.4vw,84px)] leading-[0.98] font-semibold tracking-[-0.055em] text-fg">
          {["Invisible", "by", "design."].map((w, i) => (
            <span key={w} className="word" style={d(250 + i * 110)}>
              <span className={i === 0 ? "sheen" : undefined}>{w}</span>{i < 2 && " "}
            </span>
          ))}
        </h1>
        <p className="rise mx-auto mt-6 max-w-2xl text-[clamp(18px,2.2vw,22px)] leading-snug font-medium tracking-[-0.02em] text-fg-2" style={d(420)}>
          Stop autonomous threats. Without touching your application.
        </p>
        <p className="rise mx-auto mt-4 max-w-xl text-[15px] leading-relaxed text-fg-3" style={d(520)}>
          Veyl enhances your existing firewall with behavioural security intelligence, without adding another component to your request path. Free, open source and self-hostable.
        </p>
        <div className="rise mt-8 flex flex-wrap justify-center gap-3 md:mt-9" style={d(640)}>
          <ButtonLink href="/login?mode=signup&next=/app/connect" variant="primary" size="lg">Connect Vercel <ArrowRight className="size-4" /></ButtonLink>
          <ButtonLink href="/demo" size="lg">Explore live demo</ButtonLink>
        </div>
      </motion.div>
      <div className="rise mx-auto mt-12 max-w-5xl md:mt-20 [perspective:1400px]" style={d(800)}>
        <motion.div style={reduce ? undefined : { rotateX: tilt, scale, transformOrigin: "50% 0%" }}>
          <ArchitectureFlow />
        </motion.div>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ *
 * The 5-second explanation: Veyl is beside the path, not in it.
 * Phase 0: the agent's probes pass the firewall. Phase 1: Veyl reads
 * aggregates. Phase 2: native policy. Phase 3: stopped at the edge.
 * ------------------------------------------------------------------ */

const LANES = [
  { y: 92, label: "People", kind: "ok" },
  { y: 142, label: "AI assistants", kind: "ok" },
  { y: 192, label: "Search crawlers", kind: "ok" },
  { y: 242, label: "Autonomous agent", kind: "bad" },
] as const;

export function ArchitectureFlow() {
  const reduce = useReducedMotion();
  const [phase, setPhase] = useState(reduce ? 3 : 0);
  useEffect(() => {
    if (reduce) return;
    const t = setInterval(() => setPhase((p) => (p + 1) % 4), 2600);
    return () => clearInterval(t);
  }, [reduce]);
  const blocked = phase === 3;
  const GATE = 470;
  const caption = ["Probes pass the firewall unnoticed", "Veyl reads the firewall's own telemetry", "Veyl compiles a native, temporary policy", "Vercel stops it at the edge. Everyone else is unaffected"][phase];

  return (
    <div className="glass overflow-hidden p-2 sm:p-4">
      <div className="-mx-2 overflow-x-auto px-2 sm:mx-0 sm:px-0"><svg viewBox="0 0 900 300" className="h-auto w-full min-w-[620px] sm:min-w-0" role="img" aria-label="Requests flow from clients through the Vercel firewall to your app. Veyl sits beside the path, reads firewall telemetry and writes native policy. After a policy is applied, the autonomous agent is stopped at the firewall while people, AI assistants and crawlers continue.">
        <defs>
          <linearGradient id="gate" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0" stopColor="var(--steel)" stopOpacity="0.5" />
            <stop offset="1" stopColor="var(--steel)" stopOpacity="0.05" />
          </linearGradient>
          <radialGradient id="veylGlow">
            <stop offset="0" stopColor="var(--ice)" stopOpacity="0.35" />
            <stop offset="1" stopColor="var(--ice)" stopOpacity="0" />
          </radialGradient>
        </defs>

        {/* request path */}
        {LANES.map((l) => (
          <g key={l.label}>
            <text x={20} y={l.y + 4} fontSize={12} fill="var(--fg-3)">{l.label}</text>
            <line x1={140} x2={800} y1={l.y} y2={l.y} stroke="var(--line-2)" strokeDasharray="1 6" strokeLinecap="round" />
          </g>
        ))}

        {/* firewall gate */}
        <rect x={GATE - 6} y={64} width={12} height={206} rx={6} fill="url(#gate)" />
        <text x={GATE} y={290} textAnchor="middle" fontSize={11.5} fill="var(--fg-2)">Vercel Firewall</text>

        {/* app */}
        <rect x={800} y={70} width={78} height={196} rx={14} fill="var(--glass-2)" stroke="var(--line-2)" />
        <text x={839} y={172} textAnchor="middle" fontSize={12} fill="var(--fg-2)">Your app</text>

        {/* particles */}
        {LANES.map((l, li) =>
          [0, 1, 2, 3].map((k) => {
            const bad = l.kind === "bad";
            const stop = bad && blocked;
            return (
              <motion.circle
                key={`${li}-${k}-${stop}`}
                cy={l.y}
                r={bad ? 3.6 : 3}
                fill={bad ? (stop ? "var(--data-high)" : "var(--ice)") : "var(--silver)"}
                initial={{ cx: 145, opacity: 0 }}
                animate={stop ? { cx: [145, GATE - 10, GATE - 10], opacity: [0, 1, 0] } : { cx: [145, 795], opacity: [0, 1, 1, 0] }}
                transition={{ duration: stop ? 1.4 : 2.6, delay: k * 0.65 + li * 0.11, repeat: reduce ? 0 : Infinity, ease: "linear" }}
              />
            );
          }),
        )}

        {/* Veyl beside the path */}
        <circle cx={GATE} cy={30} r={60} fill="url(#veylGlow)" opacity={phase >= 1 ? 1 : 0.3} />
        <g transform={`translate(${GATE - 70} 8)`}>
          <rect width={140} height={36} rx={18} fill="var(--glass-2)" stroke="var(--glass-edge)" />
          <g transform="translate(14 7) scale(0.46)">
            <path d="M5 9 L24 40 L43 9 H33 L24 25 L15 9 Z" fill="#c6e8f4" />
            <path d="M15 9 L24 25 L33 9 L24 15 Z" fill="#6193aa" />
          </g>
          <text x={44} y={23} fontSize={12.5} fontWeight={600} fill="var(--fg)">veyl</text>
          <text x={78} y={23} fontSize={10.5} fill="var(--fg-3)">off-path</text>
        </g>
        {/* telemetry up, policy down */}
        <motion.line x1={GATE - 14} x2={GATE - 14} y1={60} y2={46} stroke="var(--steel)" strokeWidth={1.5} strokeDasharray="3 3" animate={{ opacity: phase === 1 ? 1 : 0.25 }} />
        <motion.line x1={GATE + 14} x2={GATE + 14} y1={46} y2={60} stroke="var(--data-high)" strokeWidth={1.5} animate={{ opacity: phase >= 2 ? 1 : 0.15 }} />
        <text x={GATE - 22} y={58} textAnchor="end" fontSize={10.5} fill="var(--fg-3)">aggregates</text>
        <text x={GATE + 22} y={58} fontSize={10.5} fill={phase >= 2 ? "var(--data-high)" : "var(--fg-3)"}>native policy</text>
      </svg></div>
      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-3 pt-3 text-[12.5px]">
        <motion.span key={phase} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} className="text-fg-2">{caption}</motion.span>
        <span className="text-fg-3">0 proxies · 0 DNS changes · 0 lines of code · 0 hops added</span>
      </div>
    </div>
  );
}
