"use client";

import { Pause, Play, RotateCcw } from "@/components/brand/icons";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { useEffect, useMemo, useRef, useState } from "react";
import { ConfidenceDial } from "@/components/charts/charts";
import { StatusChip } from "@/components/console/requests";
import { Button, Glass, Segmented, cx } from "@/components/ui/primitives";
import { n, time, tzSuffix } from "@/lib/format";
import type { Confidence, Incident, RequestSample, TimelineEntry } from "@/lib/types";

/** What each sensor family means, in words anyone can follow. */
const plain: Record<string, string> = {
  trap: "Followed the hidden robots.txt trap",
  secrets: "Tried to read a secret file",
  admin_probe: "Looked for an admin panel",
  recon_artifacts: "Looked for API docs or source maps",
  source_disclosure: "Looked for a backup or source file",
  traversal_injection: "Tried to break out of the folder or inject code",
  exploit_payload: "Sent an attack payload in a parameter",
  scanner_tooling: "Used a known attack tool",
  framework_probe: "Probed framework internals or hid an attack in request headers",
  protocol_abuse: "Used an unusual HTTP method or a cache / file-extension trick",
  cve_exploit: "Fired a known exploit for a published vulnerability",
  webshell: "Looked for a web shell left by an earlier break-in",
  oob_callback: "Sent a payload that calls back to the attacker's server",
  attack_marker: "Announced itself as an attack tool or AI pentest agent",
  not_found: "Asked for a page that doesn't exist",
  auth_failure: "Was refused access",
};
const mitigating = (o?: string) => o === "denied" || o === "challenged" || o === "rate_limited";
const ms = (s: string) => new Date(s).getTime();
const clock = (s: string) => time(s, { hour: "2-digit", minute: "2-digit", second: "2-digit" });

type Step =
  | { kind: "request"; at: number; r: RequestSample }
  | { kind: "decision"; at: number; e: TimelineEntry };

const speeds = { slow: 1400, normal: 700, fast: 220 } as const;

/**
 * Attack Replay as a story: every request this source sent (from the Log Drain) in order, in plain
 * words, with Veyl's decisions where they happened. Plays at reading speed.
 */
export function Story({ inc }: { inc: Incident }) {
  const reduce = useReducedMotion();
  const steps = useMemo<Step[]>(() => {
    const reqs: Step[] = (inc.requests ?? []).map((r) => ({ kind: "request", at: ms(r.at), r }));
    const dec: Step[] = (inc.timeline ?? []).filter((e) => e.kind === "score" || e.kind === "shadow" || e.kind === "enforced").map((e) => ({ kind: "decision", at: ms(e.at), e }));
    return [...reqs, ...dec].sort((a, b) => a.at - b.at || (a.kind === "request" ? -1 : 1));
  }, [inc]);

  const [shown, setShown] = useState(() => (reduce ? steps.length : 0));
  const [playing, setPlaying] = useState(!reduce);
  const [speed, setSpeed] = useState<keyof typeof speeds>("normal");
  const listRef = useRef<HTMLOListElement>(null);

  const running = playing && shown < steps.length;
  useEffect(() => {
    if (!running) return;
    const next = steps[shown];
    const t = setTimeout(() => setShown((s) => s + 1), next?.kind === "decision" ? speeds[speed] * 2.2 : speeds[speed]);
    return () => clearTimeout(t);
  }, [running, shown, speed, steps]);

  useEffect(() => {
    const el = listRef.current;
    if (el) el.scrollTo({ top: el.scrollHeight, behavior: reduce || !running ? "auto" : "smooth" });
  }, [shown, running, reduce]);

  // The whole attack, for the summary.
  const all = (inc.requests ?? []);
  const total = all.reduce((a, r) => a + r.count, 0);
  const blocked = all.filter((r) => mitigating(r.outcome)).reduce((a, r) => a + r.count, 0);
  const first = steps[0]?.at ?? ms(inc.firstSeen);
  const last = steps.at(-1)?.at ?? ms(inc.lastSeen);
  const flagged = (inc.timeline ?? []).find((e) => e.kind === "score" && /→ (medium|high)/.test(e.note));
  const flaggedAt = flagged ? ms(flagged.at) : undefined;
  const before = flaggedAt ? all.filter((r) => ms(r.at) <= flaggedAt).reduce((a, r) => a + r.count, 0) : 0;
  const shadowAt = inc.shadow ? ms(inc.shadow.decidedAt) : undefined;
  const wouldStop = shadowAt ? all.filter((r) => ms(r.at) > shadowAt && !mitigating(r.outcome)).reduce((a, r) => a + r.count, 0) : 0;
  const secs = (a: number, b: number) => { const s = Math.max(0, Math.round((b - a) / 1000)); return s < 120 ? `${s} s` : `${Math.round(s / 60)} min`; };

  // State at the playhead.
  const seen = steps.slice(0, shown);
  const lastScore = [...seen].reverse().find((s): s is Extract<Step, { kind: "decision" }> => s.kind === "decision" && s.e.kind === "score");
  const score = lastScore?.e.score ?? 0;
  const conf = (lastScore?.e.note.match(/→ (\w+)/)?.[1] ?? "none") as Confidence;
  const sum = (f: (r: RequestSample) => boolean) => seen.reduce((a, s) => (s.kind === "request" && f(s.r) ? a + s.r.count : a), 0);
  const soFar = sum(() => true), through = sum((r) => !mitigating(r.outcome)), stopped = sum((r) => mitigating(r.outcome));
  const after = shadowAt ? sum((r) => ms(r.at) > shadowAt && !mitigating(r.outcome)) : 0;

  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Fact label="The attack" value={`${n(total)} requests in ${secs(first, last)}`} sub={`From ${clock(new Date(first).toISOString())}${tzSuffix()}`} />
        <Fact label="Vercel's firewall" value={`Let ${n(total - blocked)} of ${n(total)} through`} sub={blocked ? `Blocked ${n(blocked)}` : "Blocked none"} tone="vercel" />
        <Fact label="Veyl flagged it" value={flaggedAt ? `After ${secs(first, flaggedAt)}` : "Not yet"} sub={flaggedAt ? `At request ${n(before)}, ${clock(flagged!.at)}` : "Below the threshold"} tone="veyl" />
        <Fact label={inc.shadow ? "Veyl would have blocked" : "Shadow decision"} value={inc.shadow ? `${n(wouldStop)} more requests` : "None yet"} sub={inc.shadow ? `From ${clock(inc.shadow.decidedAt)} · Shadow Mode, nothing blocked` : "Needs high confidence"} tone="high" />
      </div>

      <div className="grid gap-4 xl:grid-cols-[1fr_300px]">
        <Glass className="min-w-0 p-4 sm:p-5">
          <div className="mb-3 flex flex-wrap items-center gap-2">
            <Button variant="primary" className="w-9 px-0" aria-label={running ? "Pause" : "Play"} onClick={() => { if (running) { setPlaying(false); return; } if (shown >= steps.length) setShown(0); setPlaying(true); }}>{running ? <Pause className="size-4" /> : <Play className="size-4" />}</Button>
            <Button variant="ghost" className="w-9 px-0" aria-label="Restart" onClick={() => { setShown(0); setPlaying(true); }}><RotateCcw className="size-3.5" /></Button>
            <Button variant="ghost" size="sm" onClick={() => { setShown(steps.length); setPlaying(false); }}>Show all</Button>
            <span className="tabular text-[12px] text-fg-3">Step {n(Math.min(shown, steps.length))} of {n(steps.length)}</span>
            <div className="ml-auto"><Segmented layoutId="story-speed" value={speed} onChange={setSpeed} options={[{ value: "slow", label: "Slow" }, { value: "normal", label: "Normal" }, { value: "fast", label: "Fast" }]} /></div>
          </div>
          <div className="group relative mb-1 py-2">
            <div className="h-1 overflow-hidden rounded-full bg-line transition-[height] group-hover:h-1.5">
              <motion.div className="h-full bg-steel" animate={{ width: `${steps.length ? (shown / steps.length) * 100 : 0}%` }} transition={{ duration: 0.15 }} />
            </div>
            <input type="range" min={0} max={steps.length} value={Math.min(shown, steps.length)} aria-label="Seek" onChange={(e) => { setPlaying(false); setShown(+e.target.value); }} className="absolute inset-0 w-full cursor-pointer opacity-0" />
          </div>
          <ol ref={listRef} className="h-[max(280px,min(520px,calc(100dvh-400px)))] space-y-1 overflow-y-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden" aria-live="polite">
            {shown === 0 && <li className="py-12 text-center text-[13px] text-fg-3">Press play to watch the attack request by request.</li>}
            <AnimatePresence initial={false}>
              {seen.map((s, i) => (
                <motion.li key={i} initial={reduce ? false : { opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.25 }}>
                  {s.kind === "request" ? <RequestRow r={s.r} t={s.at - first} /> : <DecisionRow e={s.e} t={s.at - first} />}
                </motion.li>
              ))}
            </AnimatePresence>
          </ol>
        </Glass>

        <div className="grid content-start gap-4 sm:grid-cols-2 xl:grid-cols-1">
          <Glass className="flex flex-col items-center p-5">
            <p className="self-start text-[12px] text-fg-3">What Veyl thinks at this step</p>
            <ConfidenceDial score={score} label={conf === "none" ? "not suspicious yet" : `${conf} confidence`} />
          </Glass>
          <Glass className="p-5 text-[13px]">
            <dl className="space-y-2.5">
              <Row label="Requests so far" value={n(soFar)} />
              <Row label="Vercel let through" value={n(through)} tone="text-veyl" />
              <Row label="Vercel blocked" value={n(stopped)} tone="text-vercel" />
              {shadowAt && <Row label="Veyl would have stopped" value={n(after)} tone="text-ember" />}
            </dl>
          </Glass>
        </div>
      </div>
    </div>
  );
}

function Fact({ label, value, sub, tone }: { label: string; value: string; sub: string; tone?: "veyl" | "vercel" | "high" }) {
  return (
    <Glass className="p-4">
      <p className="text-[11.5px] text-fg-3">{label}</p>
      <p className={cx("mt-1 text-[17px] font-semibold tracking-[-0.02em]", tone === "veyl" ? "text-veyl" : tone === "vercel" ? "text-vercel" : tone === "high" ? "text-ember" : "text-fg")}>{value}</p>
      <p className="mt-0.5 text-[11.5px] text-fg-3">{sub}</p>
    </Glass>
  );
}

function Row({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return <div className="flex justify-between gap-3"><dt className="text-fg-3">{label}</dt><dd className={cx("tabular font-medium", tone ?? "text-fg")}>{value}</dd></div>;
}

function offset(t: number) {
  const s = Math.max(0, Math.round(t / 1000));
  return `+${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

function RequestRow({ r, t }: { r: RequestSample; t: number }) {
  const blocked = mitigating(r.outcome);
  return (
    <div className="grid grid-cols-[52px_1fr_auto] items-center gap-3 rounded-lg px-2 py-1.5 text-[12.5px] sm:grid-cols-[52px_minmax(0,1.1fr)_minmax(0,1fr)_auto]">
      <span className="tabular font-mono text-[11px] text-fg-3">{offset(t)}</span>
      <span className="min-w-0 truncate"><span className="mr-1.5 font-mono text-[11px] text-fg-3">{r.method}</span><span className="font-mono text-fg">{r.path}</span>{r.count > 1 && <span className="ml-1.5 text-fg-3">×{r.count}</span>}</span>
      <span className="hidden min-w-0 truncate text-fg-2 sm:block">{r.family ? plain[r.family] ?? r.family : ""}</span>
      <span className="flex items-center gap-2">
        <StatusChip status={r.status} />
        <span className={cx("w-[88px] text-right text-[11.5px]", blocked ? "text-vercel" : "text-veyl")}>{blocked ? "Blocked" : "Got through"}</span>
      </span>
    </div>
  );
}

function DecisionRow({ e, t }: { e: TimelineEntry; t: number }) {
  const text =
    e.kind === "shadow" ? "Veyl would block this IP now. Shadow Mode: nothing was blocked, the requests below show what that would have stopped."
    : e.kind === "enforced" ? `Veyl blocked this IP. ${e.note}`
    : `Veyl's confidence: ${e.note.replace(/^Confidence /, "").replace(/ \(score/, " (score")}`;
  return (
    <div className={cx("my-1.5 grid grid-cols-[52px_1fr] items-center gap-3 rounded-xl px-2 py-2.5 text-[13px] ring-1", e.kind === "score" ? "bg-accent-soft ring-line-2" : "bg-ember/10 ring-ember/30")}>
      <span className="tabular font-mono text-[11px] text-fg-3">{offset(t)}</span>
      <span className="flex items-start gap-2.5">
        <span className={cx("mt-1 shrink-0", e.kind === "score" ? "size-2 rounded-full bg-fg" : "size-2.5 rotate-45 rounded-[1px] ring-[1.5px] ring-ember", e.kind === "enforced" && "bg-ember")} />
        <span className="font-medium text-fg">{text}</span>
      </span>
    </div>
  );
}
