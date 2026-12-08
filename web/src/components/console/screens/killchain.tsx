"use client";

import Link from "next/link";
import { motion, useReducedMotion } from "motion/react";
import { useEffect, useMemo, useRef, useState } from "react";
import { ConfBadge, Loading, PageHeader } from "@/components/console/common";
import { Badge, Empty, Panel, cx } from "@/components/ui/primitives";
import { Flame } from "@/components/brand/icons";
import { useConsole } from "@/lib/console";
import { n } from "@/lib/format";
import { go } from "@/components/console/shell";
import { CountryChip, OriginInline } from "@/components/console/origin";
import type { Incident } from "@/lib/types";

type Technique = { id: string; name: string; plain: string };
type Stage = { key: string; tactic: string; name: string; plain: string; techniques: Record<string, Technique> };

// MITRE ATT&CK tactics an outside attacker moves through against a web app, in order.
// Keys are sensor families (incident.families) or detection signals (incident.signals[].id).
const T1595_3 = { id: "T1595.003", name: "Wordlist Scanning", plain: "Guessing hidden pages" };
const T1595_2 = { id: "T1595.002", name: "Vulnerability Scanning", plain: "Running attack tools" };
const T1552 = { id: "T1552.001", name: "Credentials In Files", plain: "Hunting for passwords in files" };
const T1110 = { id: "T1110", name: "Brute Force", plain: "Guessing logins" };
const T1190 = { id: "T1190", name: "Exploit Public-Facing Application", plain: "Trying to break in" };
export const STAGES: Stage[] = [
  {
    key: "recon", tactic: "TA0043", name: "Reconnaissance", plain: "Looking around",
    techniques: {
      not_found: T1595_3, admin_probe: { ...T1595_3, plain: "Looking for admin panels" }, trap: { ...T1595_3, plain: "Followed the robots.txt bait" },
      scanner_tooling: T1595_2, attack_marker: T1595_2, tooling: T1595_2,
      recon_artifacts: { id: "T1592", name: "Gather Victim Host Information", plain: "Reading your API map" },
      api_enumeration: { id: "T1592", name: "Gather Victim Host Information", plain: "Read the API map, then walked IDs" },
    },
  },
  {
    key: "cred", tactic: "TA0006", name: "Credential Access", plain: "Hunting for keys",
    techniques: {
      secrets: T1552, source_disclosure: { ...T1552, plain: "Looking for backups and source code" },
      auth_failure: T1110, credential_attack: T1110,
      password_spray: { id: "T1110.003", name: "Password Spraying", plain: "One password, many accounts" },
      credential_stuffing: { id: "T1110.004", name: "Credential Stuffing", plain: "Leaked passwords, many accounts" },
    },
  },
  {
    key: "access", tactic: "TA0001", name: "Initial Access", plain: "Trying to break in",
    techniques: {
      exploit_payload: { ...T1190, plain: "Injection payloads (SQLi, XSS, SSRF)" }, traversal_injection: { ...T1190, plain: "Path traversal" },
      framework_probe: { ...T1190, plain: "Framework and header attacks" }, cve_exploit: { ...T1190, plain: "Known CVE exploits" },
      protocol_abuse: { ...T1190, plain: "Verb, cache and encoding tricks" }, oob_callback: { ...T1190, plain: "Out-of-band callbacks" },
      auth_bypass: { ...T1190, plain: "Forged tokens and auth bypass" },
    },
  },
  {
    key: "persist", tactic: "TA0003", name: "Persistence", plain: "Trying to stay in",
    techniques: { webshell: { id: "T1505.003", name: "Web Shell", plain: "Looking for a planted web shell" } },
  },
];

// Not a stage: moves that show an attacker reacting to your defences.
const EVASION: Record<string, string> = {
  adaptation: "Changed tactics after a block",
  campaign: "Rotated IPs",
  swarm: "Worked as a swarm",
  returning: "Came back after being caught",
  persistence: "Kept going for hours",
};

const STOPPED = new Set(["mitigated_by_provider", "veyl_enforced"]);

/** Stage index -> technique keys this incident showed. */
export function stagesOf(i: Incident): string[][] {
  const seen = new Set([...Object.keys(i.families).filter((f) => i.families[f] > 0), ...(i.signals ?? []).map((s) => s.id)]);
  return STAGES.map((s) => Object.keys(s.techniques).filter((k) => seen.has(k)));
}

export function KillChain() {
  const c = useConsole();
  const [focus, setFocus] = useState<number | null>(null);

  const data = useMemo(() => {
    const rows = c.incidents.filter((i) => !i.crawler).map((i) => {
      const hit = stagesOf(i);
      return { i, hit, depth: hit.findLastIndex((h) => h.length > 0) };
    }).filter((r) => r.depth >= 0);
    const stages = STAGES.map((s, si) => {
      const at = rows.filter((r) => r.hit[si].length > 0);
      const tech = new Map<string, { t: Technique; sources: number }>();
      for (const r of at) for (const k of r.hit[si]) {
        const t = s.techniques[k];
        const key = `${t.id}|${t.plain}`;
        tech.set(key, { t, sources: (tech.get(key)?.sources ?? 0) + 1 });
      }
      return {
        reached: at.length,
        through: at.filter((r) => !STOPPED.has(r.i.delta)).length,
        techniques: [...tech.values()].sort((a, b) => b.sources - a.sources),
      };
    });
    const evasion = Object.entries(EVASION).map(([k, label]) => ({ k, label, count: rows.filter((r) => r.i.signals?.some((s) => s.id === k)).length })).filter((e) => e.count > 0);
    rows.sort((a, b) => b.depth - a.depth || b.i.score - a.i.score);
    return { rows, stages, evasion };
  }, [c.incidents]);

  if (!c.ready) return <Loading />;
  const shown = focus === null ? data.rows : data.rows.filter((r) => r.hit[focus].length > 0);

  return (
    <>
      <PageHeader
        title="Kill chain"
        description="How far attackers got, mapped to MITRE ATT&CK. Each source counts once per stage it reached. Verified crawlers are left out."
      />
      {data.rows.length === 0 ? (
        <Empty icon={<Flame className="size-5" />} title="No attack activity yet" body="When a source probes your site, its path through the stages shows up here." />
      ) : (
        <>
          <AttackMap rows={data.rows} stages={data.stages} focus={focus} setFocus={setFocus} base={c.base} />

          {data.evasion.length > 0 && (
            <div className="mt-3 flex flex-wrap items-center gap-2 text-[12.5px]">
              <span className="text-fg-3">Fighting back against your defences:</span>
              {data.evasion.map((e) => <Badge key={e.k} tone="high">{e.label} · {n(e.count)}</Badge>)}
            </div>
          )}

          <div className="mt-4 grid items-start gap-x-6 gap-y-3 lg:grid-cols-12">
            <Panel className="lg:col-span-5" title="Techniques seen" sub="ATT&CK technique, in plain words">
              <div className="space-y-4">
                {STAGES.map((s, si) => data.stages[si].techniques.length > 0 && (focus === null || focus === si) && (
                  <div key={s.key}>
                    <p className="mb-1.5 text-[11px] tracking-[0.08em] text-fg-3 uppercase">{s.name}</p>
                    <ul className="space-y-1.5">
                      {data.stages[si].techniques.map(({ t, sources }) => (
                        <li key={t.id + t.plain} className="flex items-center gap-2 text-[13px]">
                          <a href={`https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/`} target="_blank" rel="noreferrer" title={t.name} className="w-[74px] shrink-0 font-mono text-[11.5px] text-fg-3 hover:text-fg hover:underline">{t.id}</a>
                          <span className="min-w-0 flex-1 truncate">{t.plain}</span>
                          <span className="tabular text-[12px] text-fg-3">{n(sources)}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            </Panel>

            <Panel
              className="lg:col-span-7"
              title="Attacker paths"
              sub={focus === null ? "Deepest first. Click a stage above to filter." : `Reached ${STAGES[focus].name}`}
              action={focus !== null && <button type="button" onClick={() => setFocus(null)} className="text-[12px] text-fg-3 hover:text-fg">Show all</button>}
            >
              <ul className="divide-y divide-line">
                {shown.slice(0, 40).map(({ i, hit, depth }) => (
                  <li key={i.id}>
                    <Link href={`${c.base}/incidents/${i.id}`} className="flex items-center gap-3 py-2.5 hover:bg-accent-soft">
                      <span className="flex w-[150px] shrink-0 items-center gap-1.5 truncate font-mono text-[12px]">{i.origin?.country && <CountryChip cc={i.origin.country} />}{i.source}</span>
                      <span className="flex flex-1 items-center gap-1" aria-label={`Reached ${STAGES[depth].name}`}>
                        {STAGES.map((s, si) => (
                          <span
                            key={s.key}
                            title={hit[si].length ? `${s.name}: ${hit[si].map((k) => s.techniques[k].plain).join(", ")}` : `${s.name}: not seen`}
                            className={cx("h-2 flex-1 rounded-full", !hit[si].length && "bg-[var(--line)]")}
                            style={hit[si].length ? { background: `color-mix(in oklab, var(--data-high) ${45 + si * 18}%, var(--data-veyl))` } : undefined}
                          />
                        ))}
                      </span>
                      <span className="hidden w-[110px] shrink-0 truncate text-[12px] text-fg-2 sm:block">{STAGES[depth].name}</span>
                      <span className="w-[86px] shrink-0 text-right">{STOPPED.has(i.delta) ? <Badge tone="veyl">stopped</Badge> : <ConfBadge c={i.confidence} />}</span>
                    </Link>
                  </li>
                ))}
              </ul>
              {shown.length > 40 && <p className="pt-2 text-[12px] text-fg-3">Showing 40 of {n(shown.length)}. The full list is on the Incidents tab.</p>}
            </Panel>
          </div>
        </>
      )}
    </>
  );
}

type Row = { i: Incident; hit: string[][]; depth: number };
type StageStat = { reached: number; through: number };

// Map geometry, in CSS pixels: drawn 1:1 at the container's width so text never scales up.
const TOP = 70, PAD = 84, MIN_W = 720, MAX_LINES = 60;
const SURFACE = "var(--workspace-surface, var(--bg))";
/** x of Internet, then each stage, evenly across the width. */
const columns = (W: number) => [0, 1, 2, 3, 4].map((i) => PAD + ((W - 2 * PAD) * i) / 4);

export const nodeR = (reached: number, max: number) => (reached ? 15 + 13 * Math.sqrt(reached / Math.max(1, max)) : 10);

/** One smooth path per attacker: Internet, then every stage up to its deepest. Hit stages pull the line into the node; skipped ones route around it. */
export const laneGap = (total: number) => Math.min(8, 64 / Math.max(1, Math.ceil(total / 2)));

/** Half-height the lines need around the backbone, so the map is only as tall as its content. */
export const spread = (total: number, radii: number[]) => Math.max(...radii, 12) + 16 + Math.max(0, Math.ceil(total / 2) - 1) * laneGap(total);

export function attackPath(hit: string[][], depth: number, k: number, total: number, radii: number[], CY: number, xs: number[]) {
  const side = k % 2 ? 1 : -1, level = Math.floor(k / 2);
  const gap = laneGap(total);
  const inNode = (r: number) => CY + side * Math.min(level * 1.4, r * 0.55);
  const pts: [number, number][] = [[xs[0], inNode(12)]];
  for (let s = 0; s <= depth; s++) pts.push([xs[s + 1], hit[s].length ? inNode(radii[s]) : CY + side * (radii[s] + 10 + level * gap)]);
  let d = `M${pts[0][0]},${pts[0][1].toFixed(1)}`;
  for (let j = 1; j < pts.length; j++) {
    const [x0, y0] = pts[j - 1], [x1, y1] = pts[j], mx = (x0 + x1) / 2;
    d += ` C${mx},${y0.toFixed(1)} ${mx},${y1.toFixed(1)} ${x1},${y1.toFixed(1)}`;
  }
  return d;
}

function AttackMap({ rows, stages, focus, setFocus, base }: { rows: Row[]; stages: StageStat[]; focus: number | null; setFocus: (f: number | null) => void; base: string }) {
  const reduce = useReducedMotion();
  const [hover, setHover] = useState<Row | null>(null);
  const box = useRef<HTMLDivElement>(null);
  const [W, setW] = useState(1000);
  useEffect(() => {
    const ro = new ResizeObserver(([e]) => setW(Math.max(MIN_W, Math.round(e.contentRect.width))));
    ro.observe(box.current!);
    return () => ro.disconnect();
  }, []);
  const xs = columns(W), X0 = xs[0], XS = xs.slice(1);
  const max = Math.max(1, ...stages.map((s) => s.reached));
  const radii = stages.map((s) => nodeR(s.reached, max));
  const lines = rows.slice(0, MAX_LINES);
  const ext = spread(lines.length, radii), CY = TOP + ext, H = CY + ext + 30;
  const dim = (r: Row) => (hover ? hover !== r : focus !== null && !r.hit[focus].length);
  const pick = (si: number) => setFocus(focus === si ? null : si);

  return (
    <div className="w-full min-w-0 rounded-[14px] ring-1 ring-line-2" style={{ background: "radial-gradient(ellipse at 60% 50%, color-mix(in oklab, var(--data-high) 7%, transparent), transparent 70%)" }}>
      <div ref={box} className="overflow-x-auto contain-[inline-size]">
        <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`} className="block" role="img" aria-label={`Attack map: ${STAGES.map((s, si) => `${s.name} ${stages[si].reached}`).join(", ")}`}>
          <defs>
            {/* Per-stage soft sphere: lighter top-left, deeper toward the edge, tint scales with heat. */}
            {stages.map((st, si) => {
              const t = Math.round(12 + (st.reached / max) * 30);
              return (
                <radialGradient key={si} id={`kc-n${si}`} cx="35%" cy="30%" r="80%">
                  <stop offset="0%" style={{ stopColor: `color-mix(in oklab, var(--data-high) ${Math.round(t * 0.35)}%, ${SURFACE})` }} />
                  <stop offset="100%" style={{ stopColor: `color-mix(in oklab, var(--data-high) ${t}%, ${SURFACE})` }} />
                </radialGradient>
              );
            })}
          </defs>

          <line x1={X0} x2={XS[XS.length - 1]} y1={CY} y2={CY} style={{ stroke: "var(--line-2)" }} strokeDasharray="2 6" />

          {/* One line per attacker */}
          <g fill="none" strokeLinecap="round">
            {lines.map((r, k) => {
              const d = attackPath(r.hit, r.depth, k, lines.length, radii, CY, xs);
              const through = !STOPPED.has(r.i.delta);
              const color = through ? "var(--data-high)" : "var(--data-veyl)";
              const faded = dim(r);
              return (
                <g key={r.i.id} onMouseEnter={() => setHover(r)} onMouseLeave={() => setHover(null)} onClick={() => go(`${base}/incidents/${r.i.id}`)} className="cursor-pointer">
                  <path d={d} stroke="transparent" strokeWidth={10} />
                  <motion.path
                    d={d}
                    style={{ stroke: color }}
                    strokeWidth={hover === r ? 2.5 : 1.4}
                    initial={reduce ? false : { pathLength: 0, opacity: 0.55 }}
                    animate={{ pathLength: 1, opacity: faded ? 0.07 : hover === r ? 1 : 0.55 }}
                    transition={{ pathLength: { duration: 1.1, delay: 0.15 + k * 0.025, ease: "easeOut" }, opacity: { duration: 0.2 } }}
                  />
                  {through && !reduce && !faded && (
                    <circle r={2.6} style={{ fill: color }}>
                      <animateMotion dur={`${2.6 + r.depth * 0.7}s`} begin={`${1.2 + (k % 12) * 0.35}s`} repeatCount="indefinite" path={d} />
                    </circle>
                  )}
                </g>
              );
            })}
          </g>

          <circle cx={X0} cy={CY} r={12} style={{ fill: SURFACE, stroke: "var(--fg-3)" }} strokeWidth={1.5} />
          <circle cx={X0} cy={CY} r={3.5} style={{ fill: "var(--fg-3)" }} />
          <text x={X0} y={36} textAnchor="middle" className="fill-fg text-[13.5px] font-semibold">Internet</text>
          <text x={X0} y={53} textAnchor="middle" className="fill-fg-3 text-[11.5px]">{n(rows.length)} attacker{rows.length === 1 ? "" : "s"}</text>

          {STAGES.map((s, si) => {
            const st = stages[si], r = radii[si], heat = st.reached / max, active = focus === si;
            return (
              <g
                key={s.key}
                role="button"
                tabIndex={0}
                aria-pressed={active}
                aria-label={`${s.name}: ${st.reached} sources. Click to filter`}
                onClick={() => pick(si)}
                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(si); } }}
                className="cursor-pointer outline-none"
              >
                {st.reached > 0 && (
                  <motion.circle cx={XS[si]} cy={CY} r={r + 5} fill="none" style={{ stroke: "var(--data-high)" }} strokeWidth={1}
                    initial={{ opacity: 0 }} animate={{ opacity: 0.12 + heat * 0.18 }} transition={{ delay: 0.3 + si * 0.15, duration: 0.8 }} />
                )}
                {/* Pulse only where attackers actually got past the firewall. */}
                {st.through > 0 && !reduce && (
                  <circle cx={XS[si]} cy={CY} r={r} fill="none" style={{ stroke: "var(--data-high)" }} strokeWidth={1.5} className="pointer-events-none">
                    <animate attributeName="r" values={`${r};${r + 12}`} dur="2.4s" repeatCount="indefinite" />
                    <animate attributeName="opacity" values="0.5;0" dur="2.4s" repeatCount="indefinite" />
                  </circle>
                )}
                <motion.circle
                  cx={XS[si]} cy={CY} r={r}
                  style={{
                    fill: st.reached ? `url(#kc-n${si})` : SURFACE,
                    stroke: active ? "var(--fg)" : st.reached ? "color-mix(in oklab, var(--data-high) 55%, transparent)" : "var(--line-2)",
                  }}
                  strokeWidth={active ? 2 : 1}
                  initial={reduce ? false : { scale: 0 }} animate={{ scale: 1 }} transition={{ delay: 0.2 + si * 0.15, type: "spring", stiffness: 220, damping: 18 }}
                />
                <text x={XS[si]} y={CY} dominantBaseline="central" textAnchor="middle" className={cx("tabular pointer-events-none font-semibold", st.reached ? "fill-fg text-[15px]" : "fill-fg-3 text-[11px]")}>{n(st.reached)}</text>
                <text x={XS[si]} y={16} textAnchor="middle" className="fill-fg-3 font-mono text-[9.5px] tracking-[0.08em]">STAGE {si + 1} · {s.tactic}</text>
                <text x={XS[si]} y={36} textAnchor="middle" className="fill-fg text-[13.5px] font-semibold">{s.name}</text>
                <text x={XS[si]} y={53} textAnchor="middle" className="fill-fg-3 text-[11.5px]">{s.plain}</text>
                <text x={XS[si]} y={H - 12} textAnchor="middle" className="text-[11.5px] font-medium" style={{ fill: !st.reached ? "var(--fg-3)" : st.through ? "var(--data-high)" : "var(--data-veyl)" }}>
                  {!st.reached ? "Nobody got here" : st.through ? `${n(st.through)} got past your firewall` : "All stopped"}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
      <div className="flex min-h-10 flex-wrap items-center gap-x-4 gap-y-1 border-t border-line px-4 py-2 text-[12px] text-fg-3" aria-live="polite">
        {hover ? (
          <span className="text-fg-2">
            <span className="font-mono text-fg">{hover.i.source}</span>{hover.i.origin && <OriginInline origin={hover.i.origin} className="mx-1.5 align-middle" />} reached <b className="font-medium text-fg">{STAGES[hover.depth].name}</b>:{" "}
            {[...new Set(STAGES.flatMap((s, si) => hover.hit[si].map((k) => s.techniques[k].plain)))].join(" → ")}
          </span>
        ) : (
          <>
            <span className="flex items-center gap-1.5"><i className="h-0.5 w-4 rounded bg-ember" /> got past your firewall</span>
            <span className="flex items-center gap-1.5"><i className="h-0.5 w-4 rounded bg-veyl" /> stopped</span>
            <span>Bigger node, more attackers. A line that curves around a node skipped that stage.</span>
            <span className="ml-auto">Hover a line to see its path. Click it to open the incident.</span>
          </>
        )}
      </div>
      {rows.length > MAX_LINES && <p className="px-4 pb-2 text-[12px] text-fg-3">Drawing the {MAX_LINES} deepest of {n(rows.length)} attackers. Stage counts include all of them.</p>}
    </div>
  );
}
