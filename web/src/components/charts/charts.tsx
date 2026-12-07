"use client";

import { motion, useReducedMotion } from "motion/react";
import { useId, useMemo, useRef, useState, type ReactNode } from "react";
import { fam } from "@/lib/format";
import { cx } from "@/components/ui/primitives";

/* ---------------------------------------------------------------- *
 * Smooth path (monotone cubic) — no overshoot, honest to the data.
 * ---------------------------------------------------------------- */
function monotone(pts: [number, number][]) {
  if (pts.length < 2) return pts.length ? `M${pts[0][0]},${pts[0][1]}` : "";
  const n = pts.length;
  const dx = (i: number) => pts[i + 1][0] - pts[i][0];
  const m = pts.slice(0, -1).map((p, i) => (pts[i + 1][1] - p[1]) / (dx(i) || 1));
  const t = pts.map((_, i) => (i === 0 ? m[0] : i === n - 1 ? m[n - 2] : m[i - 1] * m[i] <= 0 ? 0 : (m[i - 1] + m[i]) / 2));
  let d = `M${pts[0][0]},${pts[0][1]}`;
  for (let i = 0; i < n - 1; i++) {
    const h = dx(i) / 3;
    const min = Math.min(pts[i][1], pts[i + 1][1]);
    const max = Math.max(pts[i][1], pts[i + 1][1]);
    const start = Math.max(min, Math.min(max, pts[i][1] + t[i] * h));
    const end = Math.max(min, Math.min(max, pts[i + 1][1] - t[i + 1] * h));
    d += `C${pts[i][0] + h},${start} ${pts[i + 1][0] - h},${end} ${pts[i + 1][0]},${pts[i + 1][1]}`;
  }
  return d;
}

/* ---------------------------------------------------------------- *
 * Area chart with stacked series and a crosshair.
 * ---------------------------------------------------------------- */
export interface Series {
  key: string;
  label: string;
  color: string;
  values: number[];
}

const compactCount = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });

function countTicks(peak: number, scale: "linear" | "log") {
  if (scale === "log") {
    const decades = Math.max(1, Math.ceil(Math.log10(peak)));
    const step = Math.ceil(decades / 5);
    return [0, ...Array.from({ length: Math.ceil(decades / step) }, (_, i) => 10 ** ((i + 1) * step))];
  }
  const rawStep = Math.max(1, peak / 4);
  const magnitude = 10 ** Math.floor(Math.log10(rawStep));
  const step = ([1, 2, 2.5, 5, 10].find((v) => v * magnitude >= rawStep) ?? 10) * magnitude;
  const wholeStep = Math.ceil(step);
  return Array.from({ length: 1 + Math.ceil(peak / wholeStep) }, (_, i) => i * wholeStep);
}

export function AreaChart({ series, labels, height = 180, format = (v) => String(Math.round(v)), axis }: { series: Series[]; labels: string[]; height?: number | string; format?: (v: number) => string; axis?: "linear" | "log" }) {
  const id = useId();
  const ref = useRef<SVGSVGElement>(null);
  const [hover, setHover] = useState<number | null>(null);
  const reduce = useReducedMotion();
  const W = 800;
  const H = typeof height === "number" ? height - 22 : 400;
  const plotHeight = typeof height === "number" ? H : height;
  const pad = { t: 10, b: 2, l: 0, r: 0 };
  const len = labels.length;
  const stacked = useMemo(() => {
    const acc = new Array(len).fill(0);
    return series.map((s) => {
      const lo = [...acc];
      s.values.forEach((v, i) => (acc[i] += v));
      return { ...s, lo, hi: [...acc] };
    });
  }, [series, len]);
  const peak = (stacked.at(-1)?.hi ?? []).reduce((max, value) => Math.max(max, value), 1);
  const ticks = axis ? countTicks(peak, axis) : [];
  const max = ticks.at(-1) ?? peak;
  const transform = axis === "log" ? Math.log1p : (v: number) => v;
  const scaledMax = transform(max);
  const hoveredIndex = hover === null || len === 0 ? null : Math.min(hover, len - 1);
  const x = (i: number) => pad.l + (i / Math.max(1, len - 1)) * (W - pad.l - pad.r);
  const y = (v: number) => pad.t + (1 - transform(v) / scaledMax) * (H - pad.t - pad.b);

  return (
    <div className={cx("relative", axis && "ml-11")}>
      {axis && (
        <div className="pointer-events-none absolute inset-y-0 right-full w-11 pr-2 text-right font-mono text-[11px] text-fg-3" style={{ height: plotHeight }} aria-hidden>
          {ticks.map((tick) => <span key={tick} className="absolute right-2 -translate-y-1/2" style={{ top: `${y(tick) / H * 100}%` }}>{compactCount.format(tick)}</span>)}
        </div>
      )}
      <svg
        ref={ref}
        viewBox={`0 0 ${W} ${H}`}
        className="block w-full touch-pan-y overflow-visible"
        style={{ height: plotHeight }}
        preserveAspectRatio="none"
        onPointerMove={(e) => {
          const r = ref.current!.getBoundingClientRect();
          setHover(Math.max(0, Math.min(len - 1, Math.round(((e.clientX - r.left) / r.width) * (len - 1)))));
        }}
        onPointerLeave={() => setHover(null)}
        role="img"
        aria-label={`Chart of ${series.map((s) => s.label).join(", ")}`}
      >
        <defs>
          {stacked.map((s) => (
            <linearGradient key={s.key} id={`${id}-${s.key}`} x1="0" x2="0" y1="0" y2="1">
              <stop offset="0" stopColor={s.color} stopOpacity="0.38" />
              <stop offset="1" stopColor={s.color} stopOpacity="0.02" />
            </linearGradient>
          ))}
        </defs>
        {(axis ? ticks.map(y) : [0.25, 0.5, 0.75].map((g) => pad.t + g * (H - pad.t - pad.b))).map((gridY) => (
          <line key={gridY} x1={0} x2={W} y1={gridY} y2={gridY} stroke="var(--line-2)" strokeDasharray="2 4" vectorEffect="non-scaling-stroke" />
        ))}
        {/* Reveal once on mount with a clip, never by stroke length: a stroke-length animation leaves gaps when new data changes the path. */}
        <clipPath id={`${id}-reveal`}>
          <motion.rect x={0} y={-10} height={H + 20} initial={{ width: reduce ? W : 0 }} animate={{ width: W }} transition={{ duration: 1.1, ease: [0.22, 1, 0.36, 1] }} />
        </clipPath>
        <g clipPath={`url(#${id}-reveal)`}>
          {stacked.map((s) => {
            const top = s.hi.map((v, i) => [x(i), y(v)] as [number, number]);
            const bot = s.lo.map((v, i) => [x(i), y(v)] as [number, number]).reverse();
            const line = monotone(top);
            return (
              <g key={s.key}>
                <path d={`${line}L${bot.map((p) => p.join(",")).join("L")}Z`} fill={`url(#${id}-${s.key})`} />
                <path d={line} fill="none" stroke={s.color} strokeWidth={1.5} strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
              </g>
            );
          })}
        </g>
        {hoveredIndex !== null && <line x1={x(hoveredIndex)} x2={x(hoveredIndex)} y1={pad.t} y2={H - pad.b} stroke="var(--fg-3)" strokeOpacity={0.6} strokeDasharray="3 3" strokeWidth={1} vectorEffect="non-scaling-stroke" />}
      </svg>
      {/* Markers use viewBox percentages so they track the curves at any rendered height. */}
      <div className="pointer-events-none absolute inset-x-0 top-0" style={{ height: plotHeight }} aria-hidden>
        {hoveredIndex !== null
          ? stacked.map((s) => (
              <span key={s.key} className="absolute size-2 -translate-x-1/2 -translate-y-1/2 rounded-full ring-2 ring-[var(--bg)]" style={{ left: `${(x(hoveredIndex) / W) * 100}%`, top: `${(y(s.hi[hoveredIndex] ?? 0) / H) * 100}%`, background: s.color }} />
            ))
          : len > 1 && stacked.length > 0 && (
              <span className="pulse-dot absolute size-1.5 -translate-x-1/2 -translate-y-1/2 rounded-full" style={{ left: "100%", top: `${(y(stacked.at(-1)!.hi[len - 1] ?? 0) / H) * 100}%`, background: stacked.at(-1)!.color }} />
            )}
      </div>
      <div className="relative mt-1.5 h-4 font-mono text-[10.5px] text-fg-3" aria-hidden>
        {labels.map((l, i) =>
          i % Math.ceil(len / 5) === 0 ? (
            <span key={i} className={cx("absolute top-0", i === 0 ? "" : "-translate-x-1/2", i >= Math.ceil(len / 5) * 2 && i < len - Math.ceil(len / 5) ? "hidden sm:inline" : "")} style={{ left: `${(i / Math.max(1, len - 1)) * 100}%` }}>
              {l}
            </span>
          ) : null,
        )}
      </div>
      {hoveredIndex !== null && (
        <div className="pointer-events-none absolute top-0 z-10 min-w-36 rounded-[10px] bg-[var(--bg-2)] px-3 py-2 text-[12px] shadow-[0_12px_32px_-8px_rgb(0_0_0/0.5)] ring-1 ring-line-2" style={{ left: `clamp(0px, calc(${(x(hoveredIndex) / W) * 100}% ${hoveredIndex > len / 2 ? "- 160px" : "+ 12px"}), calc(100% - 150px))` }}>
          <p className="mb-1 font-mono text-[11px] text-fg-3">{labels[hoveredIndex]}</p>
          {series.map((s) => (
            <p key={s.key} className="flex items-center justify-between gap-4">
              <span className="flex items-center gap-1.5 text-fg-2">
                <span className="size-1.5 rounded-full" style={{ background: s.color }} />
                {s.label}
              </span>
              <span className="tabular font-medium text-fg">{format(s.values[hoveredIndex] ?? 0)}</span>
            </p>
          ))}
        </div>
      )}
    </div>
  );
}

export function Legend({ items }: { items: { label: ReactNode; color: string; dashed?: boolean }[] }) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
      {items.map((it, i) => (
        <span key={i} className="flex items-center gap-1.5 text-[11.5px] text-fg-3">
          <span className="h-[3px] w-3 rounded-full" style={{ background: it.dashed ? `repeating-linear-gradient(90deg, ${it.color} 0 3px, transparent 3px 5px)` : it.color }} />
          {it.label}
        </span>
      ))}
    </div>
  );
}

export function Spark({ values, color = "var(--data-veyl)", width = 96, height = 26 }: { values: number[]; color?: string; width?: number; height?: number }) {
  const max = Math.max(1, ...values);
  const pts = values.map((v, i) => [(i / Math.max(1, values.length - 1)) * width, height - 2 - (v / max) * (height - 4)] as [number, number]);
  return (
    <svg width={width} height={height} aria-hidden>
      <path d={monotone(pts)} fill="none" stroke={color} strokeWidth={1.4} />
    </svg>
  );
}

/* ---------------------------------------------------------------- *
 * Protection Delta flow: what the firewall stopped vs what Veyl found.
 * ---------------------------------------------------------------- */
export interface Flow {
  key: string;
  label: string;
  sub: string;
  value: number;
  color: string;
  emphasis?: boolean;
}

export function DeltaFlow({ total, totalLabel, flows, height = 240 }: { total: number; totalLabel: string; flows: Flow[]; height?: number }) {
  const id = useId();
  const reduce = useReducedMotion();
  // Only the ribbons live in the SVG, at a fixed pixel height and stretched width. Text is HTML so it never scales with the screen.
  const W = 400;
  const H = height;
  const gap = 16;
  const nodeW = 4;
  const sum = Math.max(1, flows.reduce((a, f) => a + f.value, 0));
  const visible = flows.filter((f) => f.value > 0);
  const usable = H - gap * Math.max(0, visible.length - 1);
  // The source node is compressed so ribbons visibly fan out to their outcomes.
  const srcH = H * 0.5;
  const srcTop = (H - srcH) / 2;
  const bands: (Flow & { l0: number; l1: number; r0: number; r1: number; ly: number })[] = [];
  for (const f of visible) {
    const prev = bands.at(-1);
    const l0 = prev ? prev.l1 : srcTop;
    const r0 = prev ? prev.r1 + gap : 0;
    const r1 = r0 + Math.max(4, (f.value / sum) * usable);
    // Labels sit beside their band but never closer than one label height to the previous one.
    bands.push({ ...f, l0, l1: l0 + (f.value / sum) * srcH, r0, r1, ly: Math.max((r0 + r1) / 2, prev ? prev.ly + 44 : 20) });
  }
  const shift = Math.max(0, (bands.at(-1)?.ly ?? 0) - (H - 20));
  const label = `${totalLabel}: ${flows.map((f) => `${f.label} ${f.value}`).join(", ")}`;
  const totalBlock = (
    <div>
      <p className="tabular text-[30px] leading-none font-semibold tracking-[-0.04em] text-fg">{total}</p>
      <p className="mt-1.5 text-[12px] text-fg-3">{totalLabel}</p>
    </div>
  );
  const row = (f: Flow) => (
    <>
      <p className="flex items-baseline gap-2">
        <span className={cx("tabular text-[18px] font-semibold tracking-[-0.03em]", f.emphasis ? "text-fg" : "text-fg-2")}>{f.value}</span>
        <span className="truncate text-[13px] font-medium text-fg">{f.label}</span>
      </p>
      <p className="truncate text-[11.5px] text-fg-3">{f.sub}</p>
    </>
  );
  if (!visible.length) {
    return (
      <div role="img" aria-label={label} className="flex items-center gap-6 py-6">
        {totalBlock}
        <p className="text-[13px] text-fg-3">Nothing suspicious yet. Sources appear here as soon as Veyl flags one.</p>
      </div>
    );
  }
  return (
    <div role="img" aria-label={label} className="@container">
      <div className="@lg:hidden">
        {totalBlock}
        <div className="mt-4 flex h-2 gap-0.5 overflow-hidden rounded-full">
          {visible.map((f) => <motion.div key={f.key} className="h-full rounded-full" style={{ background: f.color }} initial={{ flexGrow: 0 }} animate={{ flexGrow: f.value }} transition={{ type: "spring", stiffness: 80, damping: 20 }} />)}
        </div>
        <ul className="mt-4 space-y-3">
          {visible.map((f) => (
            <li key={f.key} className="flex gap-3">
              <span className="mt-2 size-2 shrink-0 rounded-full" style={{ background: f.color }} />
              <div className="min-w-0">{row(f)}</div>
            </li>
          ))}
        </ul>
      </div>
      <div className="hidden items-stretch gap-4 @lg:flex @2xl:gap-5" style={{ height: H }}>
        <div className="flex w-20 shrink-0 flex-col justify-center @2xl:w-24">{totalBlock}</div>
        <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="block min-w-0 flex-1" style={{ height: H }} aria-hidden>
          <defs>
            {bands.map((b) => (
              <linearGradient key={b.key} id={`${id}-${b.key}`} x1="0" x2="1">
                <stop offset="0" stopColor="var(--fg-3)" stopOpacity="0.1" />
                <stop offset="1" stopColor={b.color} stopOpacity={b.emphasis ? 0.55 : 0.28} />
              </linearGradient>
            ))}
            <clipPath id={`${id}-clip`}>
              <motion.rect x={0} y={0} height={H} initial={{ width: reduce ? W : 0 }} animate={{ width: W }} transition={{ duration: 1.4, ease: [0.22, 1, 0.36, 1] }} />
            </clipPath>
          </defs>
          <rect x={0} y={srcTop} width={nodeW} height={srcH} rx={2} fill="var(--fg-2)" opacity={0.6} />
          <g clipPath={`url(#${id}-clip)`}>
            {bands.map((b) => {
              const a = nodeW;
              const z = W - nodeW;
              const m = W / 2;
              const d = `M${a},${b.l0} C${m},${b.l0} ${m},${b.r0} ${z},${b.r0} L${z},${b.r1} C${m},${b.r1} ${m},${b.l1} ${a},${b.l1} Z`;
              return (
                <g key={b.key}>
                  <path d={d} fill={`url(#${id}-${b.key})`} />
                  <rect x={z} y={b.r0} width={nodeW} height={b.r1 - b.r0} rx={2} fill={b.color} />
                </g>
              );
            })}
          </g>
        </svg>
        <ul className="relative w-44 shrink-0 @2xl:w-56 @4xl:w-64">
          {bands.map((b, i) => (
            <motion.li key={b.key} className="absolute inset-x-0 -translate-y-1/2" style={{ top: b.ly - shift }} initial={reduce ? false : { opacity: 0, x: -6 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: 0.5 + i * 0.1, type: "spring", stiffness: 200, damping: 24 }}>
              {row(b)}
            </motion.li>
          ))}
        </ul>
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- *
 * Confidence dial with the engine's real thresholds (15 / 35 / 60).
 * ---------------------------------------------------------------- */
export function ConfidenceDial({ score, label, size = 168 }: { score: number; label: string; size?: number }) {
  const r = 64;
  const c = Math.PI * r;
  const pct = Math.min(100, Math.max(0, score)) / 100;
  const tick = (v: number) => {
    const a = Math.PI * (1 - v / 100);
    return { x1: 80 + Math.cos(a) * 54, y1: 80 - Math.sin(a) * 54, x2: 80 + Math.cos(a) * 74, y2: 80 - Math.sin(a) * 74 };
  };
  const color = score >= 60 ? "var(--data-high)" : score >= 35 ? "var(--data-veyl)" : "var(--fg-3)";
  return (
    <svg viewBox="0 0 160 112" width={size} height={size * 0.7} role="img" aria-label={`Risk score ${Math.round(score)} of 100, ${label}`}>
      <path d="M16 80 A64 64 0 0 1 144 80" fill="none" stroke="var(--line-2)" strokeWidth={7} strokeLinecap="round" />
      <motion.path
        d="M16 80 A64 64 0 0 1 144 80"
        fill="none"
        stroke={color}
        strokeWidth={7}
        strokeLinecap="round"
        strokeDasharray={c}
        animate={{ strokeDashoffset: c * (1 - pct) }}
        initial={{ strokeDashoffset: c }}
        transition={{ type: "spring", stiffness: 60, damping: 18 }}
      />
      {[15, 35, 60].map((v) => (
        <line key={v} {...tick(v)} stroke="var(--bg)" strokeWidth={2} />
      ))}
      <text x={80} y={70} textAnchor="middle" fontSize={26} fontWeight={600} fill="var(--fg)" className="tabular" letterSpacing="-0.04em">
        {Math.round(score)}
      </text>
      <text x={80} y={106} textAnchor="middle" fontSize={10.5} fill="var(--fg-3)" style={{ textTransform: "uppercase", letterSpacing: "0.12em" }}>
        {label}
      </text>
    </svg>
  );
}

/* ---------------------------------------------------------------- *
 * Constellation: one source, seven probe families.
 * ---------------------------------------------------------------- */
const ORDER = ["secrets", "traversal_injection", "source_disclosure", "admin_probe", "scanner_tooling", "auth_failure", "not_found"];

export function Constellation({ counts, active, size = 260, label }: { counts: Record<string, number>; active?: Set<string>; size?: number; label?: string }) {
  const reduce = useReducedMotion();
  const cx = 130;
  const cy = 130;
  const R = 92;
  const max = Math.max(1, ...Object.values(counts));
  return (
    <svg viewBox="0 0 260 260" width={size} height={size} role="img" aria-label={`Families probed: ${Object.entries(counts).filter(([, v]) => v > 0).map(([k, v]) => `${fam(k)} ${v}`).join(", ") || "none"}`}>
      <circle cx={cx} cy={cy} r={R} fill="none" stroke="var(--line)" strokeDasharray="2 5" />
      <circle cx={cx} cy={cy} r={R * 0.55} fill="none" stroke="var(--line)" />
      {ORDER.map((f, i) => {
        const a = (i / ORDER.length) * Math.PI * 2 - Math.PI / 2;
        const x = cx + Math.cos(a) * R;
        const y = cy + Math.sin(a) * R;
        const v = counts[f] ?? 0;
        const on = v > 0 && (!active || active.has(f));
        const rr = 4 + (on ? Math.sqrt(v / max) * 10 : 0);
        const hot = on && (f === "secrets" || f === "traversal_injection");
        return (
          <g key={f}>
            <motion.line
              x1={cx}
              y1={cy}
              x2={x}
              y2={y}
              stroke={hot ? "var(--data-high)" : "var(--data-veyl)"}
              strokeWidth={on ? 1.2 : 0.6}
              initial={false}
              animate={{ opacity: on ? 0.7 : 0.12, pathLength: on ? 1 : 0.3 }}
              transition={reduce ? { duration: 0 } : { type: "spring", stiffness: 120, damping: 20 }}
            />
            <motion.circle
              cx={x}
              cy={y}
              initial={false}
              animate={{ r: rr, opacity: on ? 1 : 0.35 }}
              transition={reduce ? { duration: 0 } : { type: "spring", stiffness: 200, damping: 16 }}
              fill={on ? (hot ? "var(--data-high)" : "var(--data-veyl)") : "var(--line-2)"}
            />
            <text x={x} y={y + (y > cy ? rr + 14 : -rr - 7)} textAnchor="middle" fontSize={10} fill={on ? "var(--fg-2)" : "var(--fg-3)"}>
              {fam(f)}
            </text>
          </g>
        );
      })}
      <circle cx={cx} cy={cy} r={16} fill="var(--bg)" stroke="var(--fg-3)" strokeOpacity={0.5} />
      <circle cx={cx} cy={cy} r={3} fill="var(--fg)" />
      {label && (
        <text x={cx} y={cy + 32} textAnchor="middle" fontSize={10} className="font-mono" fill="var(--fg-3)">
          {label}
        </text>
      )}
    </svg>
  );
}

export function Bar({ value, max, color = "var(--data-veyl)" }: { value: number; max: number; color?: string }) {
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-line">
      <motion.div className="h-full rounded-full" style={{ background: color }} initial={{ width: 0 }} animate={{ width: `${(value / Math.max(1, max)) * 100}%` }} transition={{ type: "spring", stiffness: 80, damping: 20 }} />
    </div>
  );
}
