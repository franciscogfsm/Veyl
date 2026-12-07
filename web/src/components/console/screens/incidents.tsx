"use client";

import { RequestsPanel } from "@/components/console/requests";
import { ArrowLeft, ChevronDown, Flame, Play, Search } from "@/components/brand/icons";
import { AnimatePresence, motion } from "motion/react";
import Link from "next/link";
import { go } from "@/components/console/shell";
import { useEffect, useEffectEvent, useMemo, useState } from "react";
import { Bar, ConfidenceDial, Constellation } from "@/components/charts/charts";
import { ConfBadge, DeltaBadge, Loading, PageHeader } from "@/components/console/common";
import { Badge, ButtonLink, Empty, Glass, Kbd, Panel, Segmented, cx } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { ago, dateTime, fam, kindLabel, n, outcomeLabel } from "@/lib/format";
import type { Incident, Label, Outcome } from "@/lib/types";

type ConfFilter = "all" | "high" | "medium" | "low";
type DeltaFilter = "all" | "missed" | "vercel";

export function Incidents() {
  const c = useConsole();
  const [conf, setConf] = useState<ConfFilter>("all");
  const [delta, setDelta] = useState<DeltaFilter>("all");
  const [q, setQ] = useState("");
  const [cursor, setCursor] = useState(0);
  const rows = useMemo(
    () =>
      c.incidents.filter(
        (i) =>
          (conf === "all" || i.confidence === conf) &&
          (delta === "all" || (delta === "missed" ? ["additional", "partially_mitigated"].includes(i.delta) : i.delta === "mitigated_by_provider")) &&
          (!q || `${i.source} ${i.summary} ${Object.keys(i.families).join(" ")}`.toLowerCase().includes(q.toLowerCase())),
      ),
    [c.incidents, conf, delta, q],
  );
  const reset = <T,>(set: (v: T) => void) => (v: T) => { set(v); setCursor(0); };
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.target as HTMLElement)?.closest?.("input")) return;
      if (e.key === "j") setCursor((x) => Math.min(rows.length - 1, x + 1));
      if (e.key === "k") setCursor((x) => Math.max(0, x - 1));
      if (e.key === "Enter" && rows[cursor]) go(`${c.base}/incidents/${rows[cursor].id}`);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [rows, cursor, c.base]);

  if (!c.ready) return <Loading />;
  return (
    <>
      <PageHeader
        title="Incidents"
        description="One incident per source and activity period. Each one is scored from independent evidence and attributed against your firewall's actual outcomes."
        actions={<span className="hidden items-center gap-1.5 text-[12px] text-fg-3 md:flex"><Kbd>j</Kbd><Kbd>k</Kbd> move <Kbd>↵</Kbd> open</span>}
      />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Segmented layoutId="conf" value={conf} onChange={reset(setConf)} options={[{ value: "all", label: "All" }, { value: "high", label: "High" }, { value: "medium", label: "Medium" }, { value: "low", label: "Low" }]} />
        <Segmented layoutId="delta" value={delta} onChange={reset(setDelta)} options={[{ value: "all", label: "Any outcome" }, { value: "missed", label: "Missed by firewall" }, { value: "vercel", label: "Mitigated by Vercel" }]} />
        <label className="ml-auto flex h-8 items-center gap-2 rounded-[10px] px-2.5 ring-1 ring-line-2 focus-within:ring-steel">
          <Search className="size-3.5 text-fg-3" />
          <input value={q} onChange={(e) => reset(setQ)(e.target.value)} placeholder="Filter by IP or family" className="w-44 bg-transparent text-[12.5px] outline-none placeholder:text-fg-3" aria-label="Filter incidents" />
        </label>
      </div>
      <Glass className="overflow-hidden">
        {rows.length === 0 ? (
          <Empty icon={<Flame className="size-5" />} title="No incidents match" body="Adjust the filters. Veyl opens an incident only when a source's evidence crosses the low-confidence threshold." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-[13px]">
              <thead>
                <tr className="text-left text-[11px] tracking-[0.08em] text-fg-3 uppercase">
                  <th className="px-5 py-3 font-medium">Confidence</th>
                  <th className="px-3 py-3 font-medium">Source</th>
                  <th className="px-3 py-3 font-medium">What happened</th>
                  <th className="px-3 py-3 font-medium">Firewall outcome</th>
                  <th className="px-3 py-3 font-medium">Score</th>
                  <th className="px-5 py-3 text-right font-medium">Last seen</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((i, idx) => (
                  <tr key={i.id} onClick={() => go(`${c.base}/incidents/${i.id}`)} className={cx("cursor-pointer border-t border-line transition-colors hover:bg-accent-soft", idx === cursor && "bg-accent-soft")}>
                    <td className="px-5 py-3"><ConfBadge c={i.confidence} /></td>
                    <td className="px-3 py-3 font-mono text-[12px]">
                      <Link href={`${c.base}/incidents/${i.id}`} className="hover:underline" onClick={(e) => e.stopPropagation()}>{i.source}</Link>
                      {i.campaignId && <Badge tone="outline" className="ml-2">campaign</Badge>}
                      {i.crawler && <Badge tone="muted" className="ml-2">verified {i.crawler}</Badge>}
                      {i.signals?.some((s) => s.id === "trap") && <Badge tone="high" className="ml-2">took the bait</Badge>}
                    </td>
                    <td className="max-w-[360px] px-3 py-3">
                      <p className="truncate text-fg-2">{i.summary}</p>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {Object.keys(i.families).filter((f) => f !== "not_found").slice(0, 4).map((f) => <span key={f} className="text-[11px] text-fg-3">{fam(f)}</span>)}
                      </div>
                    </td>
                    <td className="px-3 py-3"><DeltaBadge d={i.delta} /></td>
                    <td className="w-28 px-3 py-3"><div className="flex items-center gap-2"><Bar value={i.score} max={100} color={i.score >= 60 ? "var(--data-high)" : "var(--data-veyl)"} /><span className="tabular w-7 text-right text-[12px] text-fg-3">{Math.round(i.score)}</span></div></td>
                    <td className="px-5 py-3 text-right text-[12px] whitespace-nowrap text-fg-3">{ago(i.lastSeen, c.now)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Glass>
    </>
  );
}

/* ------------------------------------------------------------------ *
 * Evidence Inspector
 * ------------------------------------------------------------------ */

export function useIncident(id: string) {
  const c = useConsole();
  const listed = c.incidents.find((i) => i.id === id);
  const [inc, setInc] = useState<Incident | undefined>(() => (listed?.timeline ? listed : undefined));
  const [missing, setMissing] = useState(false);
  const fetchIncident = useEffectEvent((x: string) => c.getIncident(x));
  // One fetch per incident id: the console context changes on every poll, which must not refetch.
  const labelled = listed?.label;
  useEffect(() => {
    let live = true;
    fetchIncident(id).then((i) => { if (!live) return; setInc(i); setMissing(!i); }).catch(() => live && setMissing(true));
    return () => { live = false; };
  }, [id, labelled]);
  return { inc, missing };
}

const classLabel: Record<string, string> = { content: "What was probed", breadth: "Breadth", volume: "Volume", tooling: "Tooling", behaviour: "Behaviour vs firewall", correlation: "Correlation" };

export function Evidence({ id }: { id: string }) {
  const c = useConsole();
  const { inc, missing } = useIncident(id);
  const [open, setOpen] = useState<string | null>(null);
  if (missing) return <Empty icon={<Flame className="size-5" />} title="Incident not found" body="It may have been closed and expired from retention." action={<ButtonLink href={c.base + "/incidents"}>Back to incidents</ButtonLink>} />;
  if (!inc) return <Loading />;
  const outcomes = Object.entries(inc.outcomes) as [Outcome, number][];
  const mitigated = outcomes.filter(([o]) => ["denied", "challenged", "rate_limited"].includes(o)).reduce((a, [, v]) => a + v, 0);
  const allowed = outcomes.filter(([o]) => !["denied", "challenged", "rate_limited"].includes(o)).reduce((a, [, v]) => a + v, 0);
  const mits = c.mitigations.filter((m) => m.incidentId === inc.id || m.source === inc.source);
  const classes = [...new Set(inc.signals.map((s) => s.class))];
  return (
    <>
      <Link href={c.base + "/incidents"} className="mb-4 inline-flex items-center gap-1.5 text-[12.5px] text-fg-3 hover:text-fg"><ArrowLeft className="size-3.5" /> Incidents</Link>
      <PageHeader
        eyebrow={<div className="flex flex-wrap gap-2"><ConfBadge c={inc.confidence} /><DeltaBadge d={inc.delta} />{inc.campaignId && <Badge tone="outline">Campaign {inc.campaignId.slice(4, 10)}</Badge>}{inc.crawler && <Badge tone="muted">Verified crawler · {inc.crawler}</Badge>}<Badge tone="muted">{inc.status}</Badge></div>}
        title={inc.source}
        description={inc.summary}
        actions={
          <>
            <LabelControl inc={inc} />
            <ButtonLink href={`${c.base}/replay/${inc.id}`} variant="primary"><Play className="size-3.5" /> Attack Replay</ButtonLink>
          </>
        }
      />
      <div className="grid gap-4 xl:grid-cols-[320px_1fr]">
        <div className="grid content-start gap-4 sm:grid-cols-2 xl:grid-cols-1">
          <Glass className="flex flex-col items-center p-5">
            <ConfidenceDial score={inc.score} label={inc.confidence === "none" ? "below threshold" : `${inc.confidence} confidence`} />
            <p className="mt-2 text-center text-[12px] leading-relaxed text-fg-3">{inc.signals.length} signals across {classes.length} independent classes. High confidence needs ≥ 60, three classes, and content or behaviour evidence.</p>
          </Glass>
          <Glass className={cx("p-5 sm:row-span-2 xl:row-span-1", inc.recommendMitigation && "ring-1 ring-ember/25")}>
            <p className="text-[12px] text-fg-3">Recommendation</p>
            <p className="mt-1 text-[14px] font-medium">{inc.recommendMitigation ? "Mitigate this source" : "No mitigation"}</p>
            <p className="mt-1.5 text-[12.5px] leading-relaxed text-fg-2">{inc.recommendWhy}</p>
            {inc.shadow && (
              <div className="mt-4 rounded-xl bg-accent-soft p-3.5 text-[12.5px]">
                <p className="font-medium">Shadow decision · nothing enforced</p>
                <p className="mt-1 text-fg-2">Would {inc.shadow.action} {inc.shadow.scope} for {inc.shadow.ttl}, from {dateTime(inc.shadow.decidedAt)}.</p>
                <p className="mt-1 text-fg-3">≥ {n(inc.shadow.allowedAfter)} sensor-matched requests were allowed after this point. Lower bound: unmatched requests are invisible.</p>
              </div>
            )}
          </Glass>
          <Glass className="flex flex-col items-center p-4">
            <Constellation counts={inc.families} label={inc.source} size={250} />
          </Glass>
        </div>
        <div className="space-y-4">
          <Panel title="Evidence" sub="Each signal states what was observed, why it matters, and what remains uncertain">
            <ul className="-mx-1 space-y-1.5">
              {inc.signals.map((s) => (
                <li key={s.id} className="rounded-xl ring-1 ring-line">
                  <button className="flex w-full items-center gap-3 px-3.5 py-3 text-left" onClick={() => setOpen(open === s.id ? null : s.id)} aria-expanded={open === s.id}>
                    <span className="w-20 shrink-0 text-[11px] text-fg-3">{classLabel[s.class] ?? s.class}</span>
                    <span className="min-w-0 flex-1 text-[13px] text-fg">{s.observed}</span>
                    <span className="tabular w-10 text-right text-[12px] text-fg-3">+{Math.round(s.weight)}</span>
                    <ChevronDown className={cx("size-3.5 text-fg-3 transition-transform", open === s.id && "rotate-180")} />
                  </button>
                  <AnimatePresence initial={false}>
                    {open === s.id && (
                      <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ type: "spring", stiffness: 400, damping: 40 }} className="overflow-hidden">
                        <div className="grid gap-3 px-3.5 pb-3.5 text-[12.5px] leading-relaxed sm:grid-cols-2 sm:pl-[104px]">
                          <div><p className="text-fg-3">Why it is suspicious</p><p className="mt-0.5 text-fg-2">{s.why}</p></div>
                          <div><p className="text-fg-3">Uncertainty</p><p className="mt-0.5 text-fg-2">{s.uncertainty}</p></div>
                        </div>
                      </motion.div>
                    )}
                  </AnimatePresence>
                </li>
              ))}
            </ul>
          </Panel>
          <RequestsPanel requests={inc.requests} />
          <div className="grid gap-4 lg:grid-cols-2">
            <Panel title="Native firewall outcome" sub="What Vercel actually did with this source's matched requests">
              <div className="mb-4 flex gap-6">
                <div><p className="text-[12px] text-fg-3">Mitigated</p><p className="text-[22px] font-semibold tabular text-vercel">{n(mitigated)}</p></div>
                <div><p className="text-[12px] text-fg-3">Allowed</p><p className="text-[22px] font-semibold tabular text-veyl">{n(allowed)}</p></div>
              </div>
              <ul className="space-y-1.5 text-[12.5px]">
                {outcomes.map(([o, v]) => <li key={o} className="flex justify-between"><span className="text-fg-2">{outcomeLabel[o]}</span><span className="tabular">{n(v)}</span></li>)}
              </ul>
            </Panel>
            <Panel title="Coverage & uncertainty" sub={inc.coverage.note}>
              <ul className="space-y-2 text-[12.5px] leading-relaxed text-fg-2">
                {inc.uncertainty.map((u) => <li key={u} className="flex gap-2"><span className="mt-2 size-1 shrink-0 rounded-full bg-fg-3" />{u}</li>)}
              </ul>
            </Panel>
          </div>
          <Panel title="Families matched" sub="Request counts per log-only sensor, within the evidence window">
            <ul className="space-y-2.5">
              {Object.entries(inc.families).sort((a, b) => b[1] - a[1]).map(([f, v]) => (
                <li key={f} className="grid grid-cols-[110px_1fr_40px] items-center gap-3 sm:grid-cols-[150px_1fr_48px] text-[12.5px]">
                  <span className="text-fg-2">{fam(f)}</span>
                  <Bar value={v} max={Math.max(...Object.values(inc.families))} color={f === "secrets" || f === "traversal_injection" ? "var(--data-high)" : "var(--data-veyl)"} />
                  <span className="tabular text-right text-fg-3">{n(v)}</span>
                </li>
              ))}
            </ul>
          </Panel>
          {mits.length > 0 && (
            <Panel title="Mitigations" sub="Confirmed changes to the provider firewall">
              <ul className="space-y-2 text-[12.5px]">
                {mits.map((m) => <li key={m.id} className="flex flex-wrap items-center gap-3"><Badge tone={m.status === "applied" ? "high" : "muted"}>{m.status}</Badge><span className="text-fg-2">{m.mechanism.replaceAll("_", " ")}</span><span className="text-fg-3">until {dateTime(m.expiresAt)}</span><span className="text-fg-3">by {m.actor}</span></li>)}
              </ul>
            </Panel>
          )}
          <p className="text-[11.5px] text-fg-3">First seen {dateTime(inc.firstSeen)} · last seen {dateTime(inc.lastSeen)} · {kindLabel.sensor} and provider aggregates only · ID <span className="font-mono">{inc.id}</span></p>
        </div>
      </div>
    </>
  );
}

export function LabelControl({ inc }: { inc: Incident }) {
  const c = useConsole();
  const value = (inc.label ?? "") as Label;
  return (
    <Segmented<Label>
      layoutId={`label-${inc.id}`}
      value={value}
      onChange={(l) => c.actions.label(inc.id, l === value ? "" : l)}
      options={[{ value: "malicious", label: "Attack" }, { value: "uncertain", label: "Not sure" }, { value: "legitimate", label: "Normal visitor" }]}
    />
  );
}
