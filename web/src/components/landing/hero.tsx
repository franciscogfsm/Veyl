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

const NAV_LINKS: [string, string][] = [["#how", "How it works"], ["#honeypots", "Honeypots"], ["#delta", "Protection Delta"], ["#pricing", "Pricing"], ["/docs", "Docs"]];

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
  // Copy drifts up and dissolves; the scene tilts flat as it comes forward.
  const copyY = useTransform(scrollYProgress, [0, 1], [0, -140]);
  const copyOpacity = useTransform(scrollYProgress, [0, 0.5], [1, 0]);
  const copyBlur = useTransform(scrollYProgress, [0, 0.5], ["blur(0px)", "blur(10px)"]);
  const tilt = useTransform(scrollYProgress, [0, 0.4], [18, 0]);
  const scale = useTransform(scrollYProgress, [0, 0.4], [0.9, 1]);
  return (
    <section ref={ref} className="relative overflow-hidden px-5 pt-32 pb-16 md:pt-48 md:pb-24">
      {/* stage light */}
      <div aria-hidden className="pointer-events-none absolute top-0 left-1/2 -z-10 h-[720px] w-[1100px] max-w-[160vw] -translate-x-1/2 bg-[radial-gradient(ellipse_at_top,var(--env-2),transparent_65%)]" />
      <motion.div className="mx-auto max-w-5xl text-center" style={reduce ? undefined : { y: copyY, opacity: copyOpacity, filter: copyBlur }}>
        <div className="mb-8 flex justify-center"><AnimatedMark size={52} /></div>
        <h1 className="text-[clamp(44px,8.6vw,104px)] leading-[0.95] font-semibold tracking-[-0.06em] text-fg">
          {["Catch", "AI", "hacking", "agents."].map((w, i) => (
            <span key={w}>
              <span className="word" style={d(200 + i * 110)}><span className={i === 3 ? "sheen" : undefined}>{w}</span></span>{i < 3 && " "}
            </span>
          ))}
          <span className="word block text-fg-3" style={d(700)}>From your logs alone.</span>
        </h1>
        <p className="rise mx-auto mt-8 max-w-xl text-[clamp(16px,1.8vw,19px)] leading-relaxed text-fg-2" style={d(900)}>
          Veyl watches your Vercel logs, spots attackers by what they do, and has Vercel&apos;s own firewall shut them out. It never sits in front of your site.
        </p>
        <div className="rise mt-9 flex flex-wrap justify-center gap-3" style={d(1050)}>
          <ButtonLink href="/login?mode=signup&next=/app/connect" variant="primary" size="lg">Connect Vercel <ArrowRight className="size-4" /></ButtonLink>
          <ButtonLink href="/demo" size="lg">Explore live demo</ButtonLink>
        </div>
        <p className="rise mt-6 flex flex-wrap justify-center gap-x-5 gap-y-1 text-[12.5px] text-fg-3" style={d(1150)}>
          <span>0 ms added latency</span><span>No middleware or SDK</span><span>$0 firewall cost</span>
          <a href={GITHUB} className="inline-flex items-center gap-1 hover:text-fg"><Github className="size-3" /> Open source</a>
        </p>
      </motion.div>
      <div className="rise mx-auto mt-16 max-w-5xl md:mt-24 [perspective:1400px]" style={d(1300)}>
        <motion.div style={reduce ? undefined : { rotateX: tilt, scale, transformOrigin: "50% 0%" }}>
          <ArchitectureFlow />
        </motion.div>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ *
 * The 5-second explanation. Everyone goes through Vercel; Veyl sits
 * off to the side, reads Vercel's logs, spots the agent by behaviour
 * and has Vercel's own firewall block it. Nobody else is touched.
 * ------------------------------------------------------------------ */

const LANES = [
  { y: 150, label: "People" },
  { y: 205, label: "ChatGPT · Claude" },
  { y: 260, label: "Googlebot" },
  { y: 315, label: "AI hacking agent", bad: true },
] as const;

const STEPS = [
  "Everyone reaches your site through Vercel, as always.",
  "Veyl quietly reads Vercel's logs. It is never in the path.",
  "It spots the hacking agent by what it does, not who it claims to be.",
  "Vercel's own firewall blocks it. Everyone else gets through.",
];

export function ArchitectureFlow() {
  const reduce = useReducedMotion();
  const [phase, setPhase] = useState(reduce ? 3 : 0);
  useEffect(() => {
    if (reduce) return;
    const t = setTimeout(() => setPhase((p) => (p + 1) % 4), phase === 3 ? 4200 : 3000);
    return () => clearTimeout(t);
  }, [phase, reduce]);
  const GATE = 560;
  const spotted = phase >= 2;
  const blocked = phase === 3;
  const agentY = LANES[3].y;

  return (
    <div className="glass overflow-hidden p-2 sm:p-4">
      <div className="-mx-2 overflow-x-auto px-2 sm:mx-0 sm:px-0">
        <svg viewBox="0 0 1000 380" className="h-auto w-full min-w-[640px] sm:min-w-0" role="img" aria-label="Visitors reach your app through Vercel. Veyl sits beside Vercel, reads its logs, spots an AI hacking agent and has Vercel's firewall block it while everyone else gets through.">
          <defs>
            <linearGradient id="gate" x1="0" x2="0" y1="0" y2="1">
              <stop offset="0" stopColor="var(--steel)" stopOpacity="0.55" />
              <stop offset="1" stopColor="var(--steel)" stopOpacity="0.08" />
            </linearGradient>
            <radialGradient id="veylGlow">
              <stop offset="0" stopColor="var(--ice)" stopOpacity="0.35" />
              <stop offset="1" stopColor="var(--ice)" stopOpacity="0" />
            </radialGradient>
          </defs>

          {/* lanes */}
          {LANES.map((l) => {
            const hot = "bad" in l && spotted;
            return (
              <g key={l.label}>
                <text x={24} y={l.y + 4} fontSize={13} fontWeight={hot ? 600 : 400} fill={hot ? "var(--data-high)" : "var(--fg-2)"} style={{ transition: "fill .5s" }}>{l.label}</text>
                <line x1={170} x2={860} y1={l.y} y2={l.y} stroke={hot ? "var(--data-high)" : "var(--line-2)"} strokeOpacity={hot ? 0.5 : 1} strokeDasharray="1 6" strokeLinecap="round" />
              </g>
            );
          })}

          {/* Vercel */}
          <rect x={GATE - 34} y={118} width={68} height={232} rx={18} fill="var(--glass-2)" stroke="var(--line-2)" />
          <rect x={GATE - 5} y={126} width={10} height={216} rx={5} fill="url(#gate)" />
          <path d={`M${GATE} 358 l7 12 h-14 z`} fill="var(--fg-2)" />
          <text x={GATE + 14} y={369} fontSize={12.5} fontWeight={600} fill="var(--fg-2)">Vercel</text>

          {/* app */}
          <rect x={870} y={118} width={110} height={232} rx={18} fill="var(--glass-2)" stroke="var(--line-2)" />
          <text x={925} y={238} textAnchor="middle" fontSize={13} fill="var(--fg-2)">Your site</text>

          {/* traffic */}
          {LANES.map((l, li) =>
            [0, 1, 2].map((k) => {
              const bad = "bad" in l;
              const stop = bad && blocked;
              return (
                <motion.circle
                  key={`${li}-${k}-${stop}`}
                  cy={l.y}
                  r={bad ? 4 : 3.2}
                  fill={bad && spotted ? "var(--data-high)" : "var(--silver)"}
                  initial={{ cx: 175, opacity: 0 }}
                  animate={stop ? { cx: [175, GATE - 40, GATE - 40], opacity: [0, 1, 0] } : { cx: [175, 865], opacity: [0, 1, 1, 0] }}
                  transition={{ duration: stop ? 1.5 : 2.8, delay: k * 0.93 + li * 0.15, repeat: reduce ? 0 : Infinity, ease: "linear" }}
                />
              );
            }),
          )}

          {/* blocked at the edge */}
          {blocked && (
            <motion.g initial={{ opacity: 0, scale: 0.6 }} animate={{ opacity: 1, scale: 1 }} style={{ transformOrigin: `${GATE - 40}px ${agentY}px` }}>
              <circle cx={GATE - 40} cy={agentY} r={13} fill="none" stroke="var(--data-high)" strokeWidth={1.5} />
              <path d={`M${GATE - 45} ${agentY - 5} l10 10 M${GATE - 35} ${agentY - 5} l-10 10`} stroke="var(--data-high)" strokeWidth={1.8} strokeLinecap="round" />
              <text x={GATE - 62} y={agentY - 18} textAnchor="end" fontSize={12} fontWeight={600} fill="var(--data-high)">blocked by Vercel</text>
            </motion.g>
          )}

          {/* Veyl, off to the side */}
          <circle cx={GATE} cy={44} r={80} fill="url(#veylGlow)" opacity={phase >= 1 ? 1 : 0.25} style={{ transition: "opacity .8s" }} />
          <g transform={`translate(${GATE - 82} 22)`}>
            <rect width={164} height={44} rx={22} fill="var(--glass-2)" stroke={phase >= 1 ? "var(--ice)" : "var(--glass-edge)"} strokeOpacity={phase >= 1 ? 0.5 : 1} />
            <g transform="translate(16 10) scale(0.5)">
              <path d="M5 9 L24 40 L43 9 H33 L24 25 L15 9 Z" fill="#c6e8f4" />
              <path d="M15 9 L24 25 L33 9 L24 15 Z" fill="#6193aa" />
            </g>
            <text x={50} y={28} fontSize={14} fontWeight={600} fill="var(--fg)">veyl</text>
            <text x={88} y={28} fontSize={11.5} fill="var(--fg-3)">off to the side</text>
          </g>

          {/* logs up */}
          <line x1={GATE - 18} x2={GATE - 18} y1={116} y2={68} stroke="var(--steel)" strokeDasharray="2 4" opacity={phase >= 1 ? 0.8 : 0.25} />
          <text x={GATE - 28} y={96} textAnchor="end" fontSize={11.5} fill="var(--fg-3)">reads logs</text>
          {phase >= 1 && [0, 1, 2].map((k) => (
            <motion.circle key={`log-${k}`} cx={GATE - 18} r={2.4} fill="var(--ice)" initial={{ cy: 114, opacity: 0 }} animate={{ cy: [114, 70], opacity: [0, 1, 0] }} transition={{ duration: 1.1, delay: k * 0.37, repeat: Infinity, ease: "easeOut" }} />
          ))}

          {/* block rule down */}
          <line x1={GATE + 18} x2={GATE + 18} y1={68} y2={116} stroke="var(--data-high)" strokeWidth={1.5} opacity={blocked ? 1 : 0.15} style={{ transition: "opacity .5s" }} />
          <text x={GATE + 28} y={96} fontSize={11.5} fill={blocked ? "var(--data-high)" : "var(--fg-3)"}>adds a block rule</text>
          {blocked && <motion.circle cx={GATE + 18} r={3} fill="var(--data-high)" initial={{ cy: 70 }} animate={{ cy: [70, 114] }} transition={{ duration: 0.8, repeat: Infinity, ease: "easeIn" }} />}
        </svg>
      </div>
      <div className="flex flex-col gap-3 border-t border-line px-3 pt-3 sm:flex-row sm:items-center sm:justify-between">
        <motion.p key={phase} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} className="text-[14px] text-fg">{STEPS[phase]}</motion.p>
        <div className="flex gap-1.5" role="tablist" aria-label="Steps">
          {STEPS.map((s, i) => (
            <button key={s} role="tab" aria-selected={phase === i} aria-label={`Step ${i + 1}`} onClick={() => setPhase(i)} className={`grid size-7 place-items-center rounded-full font-mono text-[11px] transition-colors ${phase === i ? "bg-accent-soft text-fg ring-1 ring-line-2" : "text-fg-3 hover:text-fg"}`}>{i + 1}</button>
          ))}
        </div>
      </div>
    </div>
  );
}
