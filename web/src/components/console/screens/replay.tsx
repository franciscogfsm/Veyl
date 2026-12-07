"use client";

import { ArrowLeft, Link2, Pause, Play, RotateCcw } from "@/components/brand/icons";
import { AnimatePresence, motion } from "motion/react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ConfidenceDial, Constellation } from "@/components/charts/charts";
import { ConfBadge, DeltaBadge, Loading } from "@/components/console/common";
import { useIncident } from "@/components/console/screens/incidents";
import { Story } from "@/components/console/story";
import { Button, Empty, Glass, Kbd, Segmented, cx } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/toast";
import { useConsole } from "@/lib/console";
import { fam, time, tzSuffix } from "@/lib/format";
import type { Confidence, Incident, TimelineEntry } from "@/lib/types";

const LANE_ORDER = ["secrets", "traversal_injection", "source_disclosure", "admin_probe", "scanner_tooling", "auth_failure", "not_found", "misc"];
const ms = (s?: string) => (s ? new Date(s).getTime() : 0);

type Lane = { key: string; label: string; entries: TimelineEntry[] };

function lanes(inc: Incident): Lane[] {
  const agg = (inc.timeline ?? []).filter((t) => t.kind === "aggregated");
  const byFam = new Map<string, TimelineEntry[]>();
  const provider: TimelineEntry[] = [];
  for (const t of agg) {
    if (t.ruleKind === "sensor" && t.family) byFam.set(t.family, [...(byFam.get(t.family) ?? []), t]);
    else provider.push(t);
  }
  const out: Lane[] = LANE_ORDER.filter((f) => byFam.has(f)).map((f) => ({ key: f, label: fam(f), entries: byFam.get(f)! }));
  out.push({ key: "provider", label: "Vercel firewall", entries: provider });
  out.push({ key: "veyl", label: "Veyl reasoning", entries: (inc.timeline ?? []).filter((t) => t.kind !== "aggregated") });
  return out;
}

export function Replay({ id }: { id: string }) {
  const c = useConsole();
  const { inc, missing } = useIncident(id);
  if (missing) return <Empty title="Incident not found" action={<Link href={c.base + "/incidents"}>Back</Link>} />;
  if (!inc?.timeline) return <Loading />;
  if (!inc.requests?.length) return <Player inc={inc} />;
  return (
    <>
      <Link href={`${c.base}/incidents/${inc.id}`} className="mb-4 inline-flex items-center gap-1.5 text-[12.5px] text-fg-3 hover:text-fg"><ArrowLeft className="size-3.5" /> Evidence</Link>
      <div className="mb-5">
        <p className="text-[12px] tracking-[0.14em] text-fg-3 uppercase">Attack Replay</p>
        <h1 className="mt-1 font-mono text-[22px] font-semibold tracking-[-0.02em]">{inc.source}</h1>
        <div className="mt-2 flex flex-wrap gap-2"><ConfBadge c={inc.confidence} /><DeltaBadge d={inc.delta} /></div>
      </div>
      <Story inc={inc} />
      <details className="mt-6 rounded-2xl ring-1 ring-line">
        <summary className="cursor-pointer px-4 py-3 text-[12.5px] text-fg-3 hover:text-fg">Technical view: Veyl&apos;s evidence windows and reasoning over time</summary>
        <div className="p-4 pt-0"><Player inc={inc} bare /></div>
      </details>
    </>
  );
}

function Player({ inc, bare }: { inc: Incident; bare?: boolean }) {
  const c = useConsole();
  const toast = useToast();
  const tl = inc.timeline!;
  const [t0, t1] = useMemo(() => {
    const xs = tl.flatMap((t) => [ms(t.start ?? t.at), ms(t.end ?? t.at), ms(t.at)]).filter(Boolean);
    const lo = Math.min(...xs);
    const hi = Math.max(...xs);
    const pad = Math.max(60_000, (hi - lo) * 0.03);
    return [lo - pad, hi + pad];
  }, [tl]);
  const at = Number(useSearchParams().get("at")); // deep link: minutes into the replay, paused
  const [t, setT] = useState(() => (at > 0 ? Math.min(t1, t0 + at * 60_000) : t0));
  const [playing, setPlaying] = useState(!(at > 0) && !bare);
  const [speed, setSpeed] = useState<"60" | "180" | "600">("180");
  const raf = useRef(0);
  const last = useRef(0);

  useEffect(() => {
    if (!playing) return;
    const step = (now: number) => {
      const dt = last.current ? now - last.current : 0;
      last.current = now;
      setT((x) => {
        const nx = x + dt * Number(speed);
        if (nx >= t1) { setPlaying(false); return t1; }
        return nx;
      });
      raf.current = requestAnimationFrame(step);
    };
    raf.current = requestAnimationFrame(step);
    return () => { cancelAnimationFrame(raf.current); last.current = 0; };
  }, [playing, speed, t1]);

  const toggle = useCallback(() => { if (t >= t1) setT(t0); setPlaying((p) => !p); }, [t, t0, t1]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.target as HTMLElement)?.closest?.("input, textarea")) return;
      if (e.key === " ") { e.preventDefault(); toggle(); }
      if (e.key === "ArrowRight") setT((x) => Math.min(t1, x + 60_000));
      if (e.key === "ArrowLeft") setT((x) => Math.max(t0, x - 60_000));
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [toggle, t0, t1]);

  const L = useMemo(() => lanes(inc), [inc]);
  const known = tl.filter((e) => ms(e.at) <= t);
  const scoreEntry = [...known].reverse().find((e) => e.kind === "score");
  const score = scoreEntry?.score ?? 0;
  const conf = (scoreEntry?.note.match(/→ (\w+)/)?.[1] ?? "none") as Confidence;
  const counts: Record<string, number> = {};
  for (const e of known) if (e.kind === "aggregated" && e.ruleKind === "sensor" && e.family) counts[e.family] = (counts[e.family] ?? 0) + (e.count ?? 0);
  const log = [...known].reverse().filter((e) => e.kind !== "aggregated" || e.ruleKind !== "sensor").slice(0, 6);
  const x = (v: number) => ((v - t0) / (t1 - t0)) * 100;
  const markers = tl.filter((e) => e.kind !== "aggregated");

  return (
    <>
      {!bare && <Link href={`${c.base}/incidents/${inc.id}`} className="mb-4 inline-flex items-center gap-1.5 text-[12.5px] text-fg-3 hover:text-fg"><ArrowLeft className="size-3.5" /> Evidence</Link>}
      <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
        <div className={cx(bare && "hidden")}>
          <p className="text-[12px] tracking-[0.14em] text-fg-3 uppercase">Attack Replay</p>
          <h1 className="mt-1 font-mono text-[22px] font-semibold tracking-[-0.02em]">{inc.source}</h1>
          <div className="mt-2 flex flex-wrap gap-2"><ConfBadge c={inc.confidence} /><DeltaBadge d={inc.delta} /></div>
        </div>
        <Button variant="ghost" onClick={() => navigator.clipboard?.writeText(`${window.location.origin}${window.location.pathname}?at=${Math.round((t - t0) / 60000)}`).then(() => toast({ title: "Link copied", tone: "success" }), () => toast({ title: "Copy failed", body: "Your browser blocked clipboard access.", tone: "warning" }))}>
          <Link2 className="size-3.5" /> Copy link to this moment
        </Button>
      </div>

      <div className="grid gap-4 xl:grid-cols-[1fr_320px]">
        <Glass className="min-w-0 p-5">
          {/* Transport */}
          <div className="mb-5 flex flex-wrap items-center gap-3">
            <Button variant="primary" onClick={toggle} aria-label={playing ? "Pause" : "Play"} className="w-9 px-0">{playing ? <Pause className="size-4" /> : <Play className="size-4" />}</Button>
            <Button variant="ghost" onClick={() => { setT(t0); setPlaying(true); }} aria-label="Restart" className="w-9 px-0"><RotateCcw className="size-3.5" /></Button>
            <span className="font-mono text-[13px] tabular text-fg">{time(new Date(t), { hour: "2-digit", minute: "2-digit", second: "2-digit" })}{tzSuffix()}</span>
            <span className="text-[12px] text-fg-3">{Math.max(0, Math.round((t - t0) / 60000))} / {Math.round((t1 - t0) / 60000)} min</span>
            <div className="ml-auto flex items-center gap-3">
              <span className="hidden items-center gap-1 text-[11.5px] text-fg-3 lg:flex"><Kbd>space</Kbd> play <Kbd>←</Kbd><Kbd>→</Kbd> 1 min</span>
              <Segmented layoutId="speed" value={speed} onChange={setSpeed} options={[{ value: "60", label: "60×" }, { value: "180", label: "180×" }, { value: "600", label: "600×" }]} />
            </div>
          </div>

          {/* Lanes */}
          <div className="overflow-x-auto">
            <div className="relative min-w-[640px]">
              {L.map((lane) => (
                <div key={lane.key} className="flex h-10 items-center border-b border-line last:border-0">
                  <div className="w-36 shrink-0 pr-3 text-[12px] text-fg-3">{lane.label}</div>
                  <div className="relative h-full flex-1">
                    {lane.entries.map((e, i) => <Mark key={i} e={e} x={x} t={t} lane={lane.key} />)}
                  </div>
                </div>
              ))}
              {/* Playhead */}
              <div className="pointer-events-none absolute inset-y-0 left-36 right-0">
                <motion.div className="absolute inset-y-[-6px] w-px bg-fg" style={{ left: `${x(t)}%` }}>
                  <div className="absolute -top-1 -left-[3px] size-[7px] rounded-full bg-fg" />
                </motion.div>
              </div>
            </div>
          </div>

          {/* Scrubber */}
          <div className="relative mt-4 ml-36">
            <div className="pointer-events-none absolute inset-x-0 top-1/2 h-3 -translate-y-1/2">
              {markers.map((m, i) => (
                <span key={i} className={cx("absolute top-0 h-3 w-px", m.kind === "shadow" || m.kind === "enforced" ? "bg-ember" : "bg-fg-3")} style={{ left: `${x(ms(m.at))}%` }} />
              ))}
            </div>
            <input type="range" min={t0} max={t1} step={1000} value={t} onChange={(e) => { setPlaying(false); setT(Number(e.target.value)); }} aria-label="Scrub replay timeline" className="relative w-full accent-[var(--steel)]" />
          </div>

          <Legend />
        </Glass>

        {/* State at playhead */}
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-1">
          <Glass className="flex flex-col items-center p-5">
            <p className="self-start text-[12px] text-fg-3">What Veyl believed at this moment</p>
            <ConfidenceDial score={score} label={conf === "none" ? "below threshold" : `${conf} confidence`} />
            <Constellation counts={counts} size={230} />
          </Glass>
          <Glass className="p-5">
            <p className="mb-3 text-[12px] text-fg-3">Reasoning log</p>
            <ul className="space-y-2.5">
              <AnimatePresence initial={false}>
                {log.map((e) => (
                  <motion.li key={`${e.kind}-${e.at}-${e.note}`} layout initial={{ opacity: 0, x: 10 }} animate={{ opacity: 1, x: 0 }} exit={{ opacity: 0 }} className="flex gap-2.5 text-[12.5px] leading-snug">
                    <KindIcon k={e} />
                    <div className="min-w-0">
                      <p className="text-fg-2">{e.note}</p>
                      <p className="mt-0.5 font-mono text-[10.5px] text-fg-3">{time(e.at, { hour: "2-digit", minute: "2-digit", second: "2-digit" })} · {e.kind === "aggregated" ? "provider aggregate" : e.kind}</p>
                    </div>
                  </motion.li>
                ))}
              </AnimatePresence>
              {log.length === 0 && <li className="text-[12.5px] text-fg-3">No evidence yet. Press play.</li>}
            </ul>
          </Glass>
        </div>
      </div>
      <p className="mt-4 max-w-3xl text-[12px] leading-relaxed text-fg-3">
        Bars span the provider&apos;s aggregation windows, and appear when Veyl first learned of them. Counts are final window totals. Veyl never sees individual requests, so positions inside a window are unknown and are not drawn. Diamonds mark Veyl&apos;s own decisions. Hollow means hypothetical (Shadow Mode), solid means a confirmed change to your firewall.
      </p>
    </>
  );
}

function Mark({ e, x, t, lane }: { e: TimelineEntry; x: (v: number) => number; t: number; lane: string }) {
  const s = ms(e.start ?? e.at);
  const en = ms(e.end ?? e.at);
  const at = ms(e.at);
  const seen = at <= t;
  if (lane !== "veyl") {
    const mitig = e.outcome === "denied" || e.outcome === "challenged" || e.outcome === "rate_limited";
    const color = mitig ? "var(--data-vercel)" : e.family === "secrets" || e.family === "traversal_injection" ? "var(--data-high)" : "var(--data-veyl)";
    const w = x(en) - x(s);
    const h = Math.min(22, 6 + Math.sqrt(e.count ?? 1) * 2.4);
    return (
      <motion.div
        title={`${e.note} · window ${time(e.start ?? e.at, { hour: "2-digit", minute: "2-digit", second: "2-digit" })}–${time(e.end ?? e.at, { hour: "2-digit", minute: "2-digit", second: "2-digit" })}`}
        className="absolute top-1/2 -translate-y-1/2 rounded-full"
        style={{ left: `${x(s)}%`, width: w < 0.5 ? h : `max(${h}px, ${w}%)`, height: h, background: color, marginLeft: w < 0.5 ? -h / 2 : 0 }}
        animate={{ opacity: seen ? 0.85 : 0.1, scale: seen ? 1 : 0.92 }}
        transition={{ duration: 0.25 }}
      />
    );
  }
  const base = "absolute top-1/2 -translate-x-1/2 -translate-y-1/2";
  if (e.kind === "shadow" || e.kind === "enforced") {
    return <motion.div title={e.note} className={cx(base, "size-3 rotate-45 rounded-[2px]", e.kind === "shadow" ? "ring-[1.5px] ring-ember" : "bg-ember")} style={{ left: `${x(at)}%` }} animate={{ opacity: seen ? 1 : 0.15, scale: seen ? 1 : 0.7 }} />;
  }
  if (e.kind === "inferred") {
    return <motion.div title={e.note} className={cx(base, "h-5 w-0 border-l-[1.5px] border-dashed border-steel")} style={{ left: `${x(at)}%` }} animate={{ opacity: seen ? 1 : 0.15 }} />;
  }
  return <motion.div title={e.note} className={cx(base, "size-2 rounded-full bg-fg")} style={{ left: `${x(at)}%` }} animate={{ opacity: seen ? 1 : 0.15 }} />;
}

function KindIcon({ k }: { k: TimelineEntry }) {
  const c = "mt-1 shrink-0";
  if (k.kind === "shadow") return <span className={cx(c, "size-2.5 rotate-45 rounded-[1px] ring-[1.5px] ring-ember")} />;
  if (k.kind === "enforced") return <span className={cx(c, "size-2.5 rotate-45 rounded-[1px] bg-ember")} />;
  if (k.kind === "inferred") return <span className={cx(c, "h-3 w-0 border-l-[1.5px] border-dashed border-steel")} />;
  if (k.kind === "score") return <span className={cx(c, "size-2 rounded-full bg-fg")} />;
  return <span className={cx(c, "h-1.5 w-3 rounded-full bg-vercel")} />;
}

function Legend() {
  const item = "flex items-center gap-2 text-[11.5px] text-fg-3";
  return (
    <div className="mt-5 flex flex-wrap gap-x-5 gap-y-2 border-t border-line pt-4">
      <span className={item}><span className="h-2 w-5 rounded-full bg-veyl" /> Observed aggregate window (allowed, sensor-matched)</span>
      <span className={item}><span className="h-2 w-5 rounded-full bg-vercel" /> Mitigated by Vercel</span>
      <span className={item}><span className="h-3 w-0 border-l-[1.5px] border-dashed border-steel" /> Inferred relationship</span>
      <span className={item}><span className="size-2 rounded-full bg-fg" /> Confidence change</span>
      <span className={item}><span className="size-2.5 rotate-45 rounded-[1px] ring-[1.5px] ring-ember" /> Hypothetical action (Shadow)</span>
      <span className={item}><span className="size-2.5 rotate-45 rounded-[1px] bg-ember" /> Confirmed enforcement</span>
    </div>
  );
}
