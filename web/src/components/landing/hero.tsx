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
  { y: 170, label: "People" },
  { y: 240, label: "ChatGPT · Googlebot" },
  { y: 310, label: "AI hacking agent", bad: true },
] as const;
const PROBES = ["/.env", "/.git/config", "/backup.zip"];

const STEPS = [
  "An AI hacking agent hides in normal traffic. Each request looks harmless, so Vercel's firewall lets it in.",
  "Veyl reads Vercel's logs from the side. It is never in the path, so it adds no delay.",
  "Veyl connects the dots: one visitor hunting for your secrets, changing tactics.",
  "Veyl adds a rule to Vercel's firewall. The agent is blocked, everyone else keeps going.",
];

export function ArchitectureFlow() {
  const reduce = useReducedMotion();
  const [phase, setPhase] = useState(reduce ? 3 : 0);
  useEffect(() => {
    if (reduce) return;
    const t = setTimeout(() => setPhase((p) => (p + 1) % 4), phase === 0 || phase === 3 ? 4600 : 3400);
    return () => clearTimeout(t);
  }, [phase, reduce]);
  const GATE = 540;
  const START = 200;
  const END = 845;
  const spotted = phase >= 2;
  const blocked = phase === 3;
  const agentY = LANES[2].y;
  const HIGH = "var(--data-high)";

  return (
    <div className="glass overflow-hidden p-2 sm:p-4">
      <div className="-mx-2 overflow-x-auto px-2 sm:mx-0 sm:px-0">
        <svg viewBox="0 0 1000 390" className="h-auto w-full min-w-[660px] sm:min-w-0" role="img" aria-label="An AI hacking agent's requests pass Vercel's firewall and reach your site. Veyl, beside Vercel, reads its logs, detects the agent and adds a rule so Vercel blocks it, while people and AI assistants keep going.">
          <defs>
            <linearGradient id="gate" x1="0" x2="0" y1="0" y2="1">
              <stop offset="0" stopColor="var(--steel)" stopOpacity="0.55" />
              <stop offset="1" stopColor="var(--steel)" stopOpacity="0.08" />
            </linearGradient>
          </defs>

          {/* lanes */}
          {LANES.map((l) => {
            const hot = "bad" in l && spotted;
            return (
              <g key={l.label}>
                <text x={20} y={l.y + 5} fontSize={14} fontWeight={hot ? 600 : 500} fill={hot ? HIGH : "var(--fg-2)"} style={{ transition: "fill .5s" }}>{l.label}</text>
                <line x1={START} x2={END + 20} y1={l.y} y2={l.y} stroke={hot ? HIGH : "var(--line-2)"} strokeOpacity={hot ? 0.55 : 1} strokeDasharray="1 6" strokeLinecap="round" />
              </g>
            );
          })}

          {/* Vercel firewall */}
          <rect x={GATE - 34} y={128} width={68} height={224} rx={18} fill="var(--glass-2)" stroke={blocked ? HIGH : "var(--line-2)"} strokeOpacity={blocked ? 0.6 : 1} style={{ transition: "stroke .5s" }} />
          <rect x={GATE - 5} y={136} width={10} height={208} rx={5} fill="url(#gate)" />
          <path d={`M${GATE - 44} 378 l7 -12 l7 12 z`} fill="var(--fg-2)" />
          <text x={GATE - 32} y={377} fontSize={13} fontWeight={600} fill="var(--fg-2)">Vercel Firewall</text>

          {/* your site */}
          <rect x={870} y={128} width={110} height={224} rx={18} fill="var(--glass-2)" stroke="var(--line-2)" />
          <text x={925} y={150} textAnchor="middle" fontSize={13} fill="var(--fg-2)">Your site</text>
          <motion.text key={blocked ? "safe" : "in"} x={925} y={agentY + 5} textAnchor="middle" fontSize={12.5} fontWeight={600} fill={blocked ? "var(--fg-2)" : HIGH} initial={{ opacity: 0 }} animate={{ opacity: 1 }}>
            {blocked ? "✓ safe" : "⚠ got in"}
          </motion.text>

          {/* traffic */}
          {LANES.map((l, li) =>
            [0, 1, 2].map((k) => {
              const bad = "bad" in l;
              const stop = bad && blocked;
              const color = bad && spotted ? HIGH : "var(--silver)";
              return (
                <motion.g
                  key={`${li}-${k}-${stop}`}
                  initial={{ x: START, opacity: 0 }}
                  animate={stop ? { x: [START, GATE - 44, GATE - 44], opacity: [0, 1, 0] } : { x: [START, END], opacity: [0, 1, 1, 0] }}
                  transition={{ duration: stop ? 1.6 : 3, delay: k * 1 + li * 0.18, repeat: reduce ? 0 : Infinity, ease: "linear" }}
                >
                  <circle cx={0} cy={l.y} r={bad ? 4.5 : 3.5} fill={color} />
                  {bad && <text x={0} y={l.y - 11} textAnchor="middle" fontSize={11} fontFamily="var(--font-mono, monospace)" fill={color}>{PROBES[k]}</text>}
                </motion.g>
              );
            }),
          )}

          {/* blocked at the firewall */}
          {blocked && (
            <motion.g initial={{ opacity: 0, scale: 0.5 }} animate={{ opacity: 1, scale: 1 }} style={{ transformOrigin: `${GATE - 44}px ${agentY}px` }}>
              <circle cx={GATE - 44} cy={agentY} r={14} fill="none" stroke={HIGH} strokeWidth={1.6} />
              <path d={`M${GATE - 49} ${agentY - 5} l10 10 M${GATE - 39} ${agentY - 5} l-10 10`} stroke={HIGH} strokeWidth={2} strokeLinecap="round" />
              <text x={GATE - 44} y={agentY + 34} textAnchor="middle" fontSize={12.5} fontWeight={600} fill={HIGH}>blocked</text>
            </motion.g>
          )}

          {/* Veyl, beside the path */}
          <circle cx={GATE} cy={50} r={90} fill="var(--ice)" opacity={phase >= 1 ? 0.07 : 0.02} style={{ transition: "opacity .8s" }} />
          <g transform={`translate(${GATE - 95} 26)`}>
            <rect width={190} height={46} rx={23} fill="var(--glass-2)" stroke={phase >= 1 ? "var(--ice)" : "var(--glass-edge)"} strokeOpacity={phase >= 1 ? 0.55 : 1} style={{ transition: "stroke .5s" }} />
            <g transform="translate(18 11) scale(0.5)">
              <path d="M5 9 L24 40 L43 9 H33 L24 25 L15 9 Z" fill="#c6e8f4" />
              <path d="M15 9 L24 25 L33 9 L24 15 Z" fill="#6193aa" />
            </g>
            <text x={52} y={29} fontSize={15} fontWeight={600} fill="var(--fg)">veyl</text>
            <text x={94} y={29} fontSize={12} fill="var(--fg-3)">beside Vercel</text>
          </g>

          {/* logs up */}
          <line x1={GATE - 18} x2={GATE - 18} y1={126} y2={74} stroke="var(--steel)" strokeDasharray="2 4" opacity={phase >= 1 ? 0.9 : 0.25} />
          <text x={GATE - 28} y={104} textAnchor="end" fontSize={12} fill={phase === 1 ? "var(--fg)" : "var(--fg-3)"}>reads logs</text>
          {phase >= 1 && [0, 1, 2].map((k) => (
            <motion.circle key={`log-${k}`} cx={GATE - 18} r={2.6} fill="var(--ice)" initial={{ cy: 124, opacity: 0 }} animate={{ cy: [124, 76], opacity: [0, 1, 0] }} transition={{ duration: 1.1, delay: k * 0.37, repeat: Infinity, ease: "easeOut" }} />
          ))}

          {/* rule down */}
          <line x1={GATE + 18} x2={GATE + 18} y1={74} y2={126} stroke={HIGH} strokeWidth={1.6} opacity={blocked ? 1 : 0.15} style={{ transition: "opacity .5s" }} />
          <text x={GATE + 28} y={104} fontSize={12} fontWeight={blocked ? 600 : 400} fill={blocked ? HIGH : "var(--fg-3)"}>adds a block rule</text>
          {blocked && <motion.circle cx={GATE + 18} r={3.2} fill={HIGH} initial={{ cy: 76 }} animate={{ cy: [76, 124] }} transition={{ duration: 0.8, repeat: Infinity, ease: "easeIn" }} />}

          {/* the detection */}
          {spotted && (
            <motion.g initial={{ opacity: 0, x: -10 }} animate={{ opacity: 1, x: 0 }} transition={{ duration: 0.5 }}>
              <path d={`M${GATE + 95} 49 H${GATE + 130}`} stroke={HIGH} strokeDasharray="2 3" />
              <rect x={GATE + 130} y={12} width={300} height={74} rx={14} fill="var(--glass-2)" stroke={HIGH} strokeOpacity={0.5} />
              <circle cx={GATE + 148} cy={34} r={4} fill={HIGH} />
              <text x={GATE + 160} y={38} fontSize={13} fontWeight={600} fill={HIGH}>Attacker detected · high confidence</text>
              <text x={GATE + 146} y={62} fontSize={11.5} fill="var(--fg-2)">secrets → source code → backups</text>
              <text x={GATE + 146} y={77} fontSize={11.5} fill="var(--fg-3)">same visitor, new tactic after each miss</text>
            </motion.g>
          )}
        </svg>
      </div>
      <div className="flex flex-col gap-3 border-t border-line px-3 pt-3 sm:flex-row sm:items-center sm:justify-between">
        <motion.p key={phase} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} className="text-[14.5px] text-fg">
          <span className="mr-2 font-mono text-[12px] text-fg-3">{phase + 1}/4</span>{STEPS[phase]}
        </motion.p>
        <div className="flex shrink-0 gap-1.5" role="tablist" aria-label="Steps">
          {STEPS.map((s, i) => (
            <button key={s} role="tab" aria-selected={phase === i} aria-label={`Step ${i + 1}`} onClick={() => setPhase(i)} className={`h-1.5 rounded-full transition-all duration-500 ${phase === i ? "w-8 bg-fg" : "w-4 bg-line-2 hover:bg-fg-3"}`} />
          ))}
        </div>
      </div>
    </div>
  );
}
