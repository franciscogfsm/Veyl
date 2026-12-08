"use client";

import { IncidentStory } from "@/components/console/assistant";
import { RequestsPanel } from "@/components/console/requests";
import { OriginInline, OriginPanel } from "@/components/console/origin";
import { AttackerDossier } from "@/components/console/dossier";
import { ConfirmButton } from "@/components/console/screens/respond";
import { ArrowLeft, Flame, Play, Search } from "@/components/brand/icons";
import Link from "next/link";
import { go } from "@/components/console/shell";
import { useEffect, useEffectEvent, useMemo, useRef, useState, type ReactNode } from "react";
import { Bar, Constellation } from "@/components/charts/charts";
import { ConfBadge, DeltaBadge, Loading, PageHeader } from "@/components/console/common";
import { Badge, ButtonLink, Empty, Kbd, Segmented, cx } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { RangePicker, rangeFor, rangeQuery, useHistory, type Range } from "@/components/console/range";
import { ago, dateTime, fam, n, outcomeLabel } from "@/lib/format";
import type { Incident, Label, Outcome, Signal } from "@/lib/types";

type ConfFilter = "all" | "high" | "medium" | "low";
type DeltaFilter = "all" | "missed" | "vercel";

export function Incidents() {
  const c = useConsole();
  const [conf, setConf] = useState<ConfFilter>("all");
  const [delta, setDelta] = useState<DeltaFilter>("all");
  const [q, setQ] = useState("");
  const [cursor, setCursor] = useState(0);
  const listRef = useRef<HTMLDivElement>(null);
  const [range, setRange] = useState<Range>(() => rangeFor("30d", c.now));
  const stored = range.key !== "30d" && c.kind === "live";
  const hist = useHistory<Incident[]>(stored ? `/api/v1/incidents?${c.project ? `project=${encodeURIComponent(c.project.id)}&` : ""}${rangeQuery(range)}` : undefined);
  const source = useMemo(
    () => (stored ? hist.data ?? [] : range.key === "30d" ? c.incidents : c.incidents.filter((i) => new Date(i.lastSeen) >= range.from && new Date(i.lastSeen) < range.to)),
    [stored, hist.data, range, c.incidents],
  );
  const rows = useMemo(
    () =>
      source.filter(
        (i) =>
          (conf === "all" || i.confidence === conf) &&
          (delta === "all" || (delta === "missed" ? ["additional", "partially_mitigated"].includes(i.delta) : i.delta === "mitigated_by_provider")) &&
          (!q || `${i.source} ${i.summary} ${Object.keys(i.families).join(" ")}`.toLowerCase().includes(q.toLowerCase())),
      ),
    [source, conf, delta, q],
  );
  const reset = <T,>(set: (v: T) => void) => (v: T) => {
    set(v);
    setCursor(0);
    if (listRef.current) listRef.current.scrollTop = 0;
  };
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey || (e.target as HTMLElement)?.closest?.("input, textarea, a, button, [contenteditable]")) return;
      if ((e.key === "j" || e.key === "k") && rows.length > 0) {
        const next = Math.max(0, Math.min(rows.length - 1, cursor + (e.key === "j" ? 1 : -1)));
        setCursor(next);
        listRef.current?.querySelector("tbody")?.rows[next]?.scrollIntoView({ block: "nearest", inline: "nearest" });
      }
      if (e.key === "Enter" && rows[cursor]) go(`${c.base}/incidents/${rows[cursor].id}`);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [rows, cursor, c.base]);

  if (!c.ready) return <Loading />;
  return (
    <>
      <div className="shrink-0 pt-3">
      <PageHeader
        title="Incidents"
        description="One incident per source and activity period. Each one is scored from independent evidence and attributed against your firewall's actual outcomes."
        actions={<span className="hidden items-center gap-1.5 text-[12px] text-fg-3 md:flex"><Kbd>j</Kbd><Kbd>k</Kbd> move <Kbd>↵</Kbd> open</span>}
      />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <RangePicker id="incident-range" value={range} onChange={reset(setRange)} now={c.now} keys={["30d", "today", "yesterday", "7d", "month", "lastmonth", "year", "custom"]} />
        <Segmented layoutId="conf" value={conf} onChange={reset(setConf)} options={[{ value: "all", label: "All" }, { value: "high", label: "High" }, { value: "medium", label: "Medium" }, { value: "low", label: "Low" }]} />
        <Segmented layoutId="delta" value={delta} onChange={reset(setDelta)} options={[{ value: "all", label: "Any outcome" }, { value: "missed", label: "Missed by firewall" }, { value: "vercel", label: "Mitigated by Vercel" }]} />
        <label className="ml-auto flex h-8 items-center gap-2 rounded-[10px] px-2.5 ring-1 ring-line-2 focus-within:ring-steel">
          <Search className="size-3.5 text-fg-3" />
          <input value={q} onChange={(e) => reset(setQ)(e.target.value)} placeholder="Filter by IP or family" className="w-44 bg-transparent text-[12.5px] outline-none placeholder:text-fg-3" aria-label="Filter incidents" />
        </label>
      </div>
      </div>
      <div ref={listRef} role="region" aria-label="Incident list" tabIndex={0} className="min-h-0 flex-1 overflow-auto overscroll-contain border-t border-line scroll-pt-10">
        {hist.loading ? (
          <Loading />
        ) : hist.error ? (
          <Empty icon={<Flame className="size-5" />} title="Could not load this period" body={hist.error} />
        ) : rows.length === 0 ? (
          <Empty icon={<Flame className="size-5" />} title="No incidents match" body="Try a longer period or fewer filters. Veyl opens an incident only when a source's evidence crosses the low-confidence threshold." />
        ) : (
            <table className="w-full min-w-[820px] text-[13px]">
              <thead className="sticky top-0 z-10 bg-[var(--workspace-surface)] shadow-[0_1px_var(--line)]">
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
                      {i.actor && <Badge tone="outline" className="ml-2 font-sans">{i.actor.name} · {i.actor.match}%</Badge>}
                      <OriginInline origin={i.origin} className="mt-1 flex max-w-[260px]" />
                    </td>
                    <td className="max-w-[360px] px-3 py-3">
                      <p className="truncate text-fg-2">{i.summary}</p>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {Object.keys(i.families).filter((f) => f !== "not_found").slice(0, 4).map((f) => <span key={f} className="text-[11px] text-fg-3">{fam(f)}</span>)}
                      </div>
                    </td>
                    <td className="px-3 py-3"><DeltaBadge d={i.delta} /></td>
                    <td className="w-28 px-3 py-3"><div className="flex items-center gap-2"><Bar value={i.score} max={100} color={i.score >= 60 ? "var(--data-high)" : "var(--data-veyl)"} /><span className="tabular w-7 text-right text-[12px] text-fg-3">{Math.round(i.score)}</span></div></td>
                    <td className="px-5 py-3 text-right text-[12px] whitespace-nowrap text-fg-3" title={dateTime(i.lastSeen)}>{range.key === "30d" ? ago(i.lastSeen, c.now) : dateTime(i.lastSeen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
        )}
      </div>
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

const classLabel: Record<string, string> = { content: "Probe", breadth: "Breadth", volume: "Volume", tooling: "Tooling", behaviour: "Behaviour", correlation: "Correlation" };

function IncidentDetails({ title, children }: { title: string; children: ReactNode }) {
  return (
    <details className="min-w-0 border-t border-line">
      <summary className="cursor-pointer py-2 text-[13px] font-medium marker:text-fg-3">{title}</summary>
      <div className="pb-2 text-[12.5px] text-fg-2">{children}</div>
    </details>
  );
}

function EvidenceRows({ signals }: { signals: Signal[] }) {
  return (
    <ul className="divide-y divide-line">
      {signals.map((signal) => (
        <li key={signal.id}>
          <details>
            <summary className="cursor-pointer py-1.5 text-[13px] marker:text-fg-3">
              <span className="inline-block w-20 text-[12px] text-fg-3">{classLabel[signal.class] ?? signal.class}</span>
              {signal.observed}
              <span className="ml-2 whitespace-nowrap text-[12px] text-fg-3">+{Math.round(signal.weight)}</span>
            </summary>
            <dl className="grid gap-2 pb-2 pl-4 text-[12.5px] text-fg-2 sm:grid-cols-2">
              <div><dt className="font-medium">Why it matters</dt><dd>{signal.why}</dd></div>
              <div><dt className="font-medium">Uncertainty</dt><dd>{signal.uncertainty}</dd></div>
            </dl>
          </details>
        </li>
      ))}
    </ul>
  );
}

export function Evidence({ id }: { id: string }) {
  const c = useConsole();
  const { inc, missing } = useIncident(id);
  if (missing) return <Empty icon={<Flame className="size-5" />} title="Incident not found" body="It may have been closed and expired from retention." action={<ButtonLink href={c.base + "/incidents"}>Back to incidents</ButtonLink>} />;
  if (!inc) return <Loading />;
  const outcomes = Object.entries(inc.outcomes) as [Outcome, number][];
  const mitigated = outcomes.filter(([o]) => ["denied", "challenged", "rate_limited"].includes(o)).reduce((a, [, v]) => a + v, 0);
  const allowed = outcomes.filter(([o]) => !["denied", "challenged", "rate_limited"].includes(o)).reduce((a, [, v]) => a + v, 0);
  const matched = mitigated + allowed;
  const mits = c.mitigations.filter((m) => m.incidentId === inc.id || m.source === inc.source);
  const live = mits.find((m) => m.source === inc.source && (m.status === "applied" || m.status === "approved"));
  const classes = new Set(inc.signals.map((signal) => signal.class));
  const signals = [...inc.signals].sort((a, b) => b.weight - a.weight);
  const families = Object.entries(inc.families).sort((a, b) => b[1] - a[1]);
  const actor = inc.actor;
  return (
    <>
      <Link href={c.base + "/incidents"} className="mb-2 inline-flex items-center gap-1.5 text-[12.5px] text-fg-3 hover:text-fg"><ArrowLeft className="size-3.5" /> Incidents</Link>
      <PageHeader
        eyebrow={<div className="flex flex-wrap gap-2"><ConfBadge c={inc.confidence} /><DeltaBadge d={inc.delta} />{inc.campaignId && <Badge tone="outline">Campaign {inc.campaignId.slice(4, 10)}</Badge>}{inc.crawler && <Badge tone="muted">Verified crawler · {inc.crawler}</Badge>}<Badge tone="muted">{inc.status}</Badge></div>}
        title={inc.source}
        description={inc.summary}
        actions={
          <>
            <LabelControl inc={inc} />
            <span className="flex flex-wrap items-center gap-x-4">
              {live ? (
                <ConfirmButton variant="danger-text" label="Unblock" confirmLabel={`Unblock ${inc.source}`} onConfirm={() => c.actions.rollback(live.id)} />
              ) : !inc.crawler && (
                <ConfirmButton variant="danger-text" label="Block for 1h" confirmLabel={`Block ${inc.source}`} onConfirm={() => c.actions.block(inc.id)} />
              )}
              <ConfirmButton variant="danger-text" label="Delete" confirmLabel="Delete incident and unblock" onConfirm={async () => { await c.actions.deleteIncident(inc.id); go(c.base + "/incidents"); }} />
            </span>
            <ButtonLink href={`${c.base}/replay/${inc.id}`} variant="accent"><Play className="size-3.5" /> Attack Replay</ButtonLink>
          </>
        }
      />
      <IncidentStory key={inc.id} inc={inc} />
      {inc.outlook && (
        <section aria-labelledby="incident-outlook" className="mb-3 border-l-2 border-steel bg-accent-soft px-3 py-2.5 text-[13px] leading-snug">
          <h2 id="incident-outlook" className="font-semibold">Why Veyl isn&apos;t blocking it</h2>
          <ul className="mt-1 space-y-0.5 text-fg-2">
            {inc.outlook.blockers.map((b) => <li key={b}>{b}</li>)}
          </ul>
          <p className="mt-2 text-fg-2">
            {inc.outlook.next?.length
              ? <>It reaches high, where Veyl acts on it, if this source <b className="font-medium text-fg">{inc.outlook.next.join(", or ")}</b>.</>
              : "No single next request would make it high: it needs more independent evidence."}
          </p>
          <p className="mt-1 text-[12px] text-fg-3">Replayed through the detector with each request added. Not a guess.</p>
        </section>
      )}
      <OriginPanel inc={inc} />
      <AttackerDossier inc={inc} />
      <div className="grid gap-x-6 gap-y-3 border-y border-line py-3 sm:grid-cols-2 xl:grid-cols-4">
        <section>
          <h2 className="text-[12px] text-fg-3">Detection score</h2>
          <p className="text-[16px] font-semibold tabular-nums">{Math.round(inc.score)}<span className="text-[12px] font-normal text-fg-3"> / 100</span></p>
          <div className="my-1.5 max-w-32" aria-hidden="true">
            <Bar value={inc.score} max={100} color={inc.confidence === "high" ? "var(--data-high)" : "var(--data-veyl)"} />
          </div>
          <p className="text-[12px] text-fg-2">{signals.length} signals across {classes.size} classes</p>
        </section>
        <section>
          <h2 className="text-[12px] text-fg-3">Tool or behaviour match</h2>
          {actor ? (
            <>
              <p className="text-[15px] font-semibold">{actor.name} <span className="text-[12px] font-normal text-fg-2">{actor.match}% match</span></p>
              {actor.resembles && <p className="text-[12px] text-fg-2">Resembles {actor.resembles}</p>}
              {actor.traits.length > 0 && (
                <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[12px] text-fg-2">
                  {actor.traits.map((trait) => <li key={trait}>{trait}</li>)}
                </ul>
              )}
              {actor.runnerUp && <p className="mt-1 text-[12px] text-fg-2">Other match: {actor.runnerUp}</p>}
              <p className="mt-1 text-[12px] text-fg-3">Inferred from behaviour. It has no effect on confidence or blocking.</p>
            </>
          ) : <p className="text-[13px] text-fg-2">No attribution available</p>}
        </section>
        <section>
          <h2 className="text-[12px] text-fg-3">Firewall outcome</h2>
          <p className="flex min-h-6 flex-wrap items-center gap-x-3 text-[13px]">
            <span className="inline-flex items-center gap-1"><span className="size-1.5 rounded-full bg-vercel" aria-hidden="true" /><b className="tabular-nums">{n(mitigated)}</b> mitigated</span>
            <span className="inline-flex items-center gap-1"><span className="size-1.5 rounded-full bg-veyl" aria-hidden="true" /><b className="tabular-nums">{n(allowed)}</b> allowed</span>
          </p>
          <div className="my-1.5 flex h-1.5 max-w-48 overflow-hidden rounded-full bg-line" aria-hidden="true">
            {matched > 0 && (
              <>
                <span className="shrink-0 bg-vercel" style={{ width: `${(mitigated / matched) * 100}%` }} />
                <span className="flex-1 bg-veyl" />
              </>
            )}
          </div>
          <p className="text-[12px] text-fg-3">Matched requests only</p>
        </section>
        <section>
          <h2 className="text-[12px] text-fg-3">Recommendation</h2>
          <p className="text-[14px] font-medium">{inc.recommendMitigation ? "Mitigate this source" : "No mitigation"}</p>
          <p className="mt-1 text-[12px] text-fg-2">{inc.recommendWhy}</p>
          {inc.shadow && <p className="mt-1 text-[12px] text-fg-3">Shadow only · Would {inc.shadow.action} for {inc.shadow.ttl} · ≥ {n(inc.shadow.allowedAfter)} matched requests allowed afterwards</p>}
        </section>
      </div>
      <div className={cx("mt-3 grid items-start gap-x-6 gap-y-3", families.length > 0 && "md:grid-cols-[270px_minmax(0,1fr)] xl:grid-cols-[300px_minmax(0,1fr)]")}>
        {families.length > 0 && (
          <section aria-labelledby="incident-families">
            <h2 id="incident-families" className="text-[14px] font-semibold">Sensor activity</h2>
            <div className="flex justify-center [&>svg]:h-auto [&>svg]:max-w-full">
              <Constellation counts={inc.families} label={inc.source} size={250} />
            </div>
            <dl className="grid grid-cols-2 gap-x-3 gap-y-1 text-[12px]">
              {families.map(([family, count]) => (
                <div key={family} className="flex justify-between gap-1">
                  <dt className="text-fg-2">{fam(family)}</dt>
                  <dd className="font-medium tabular-nums">{n(count)}</dd>
                </div>
              ))}
            </dl>
          </section>
        )}
        <section className="min-w-0" aria-labelledby="incident-evidence">
          <h2 id="incident-evidence" className="mb-1 flex items-baseline gap-2 text-[14px] font-semibold">
            What happened <span className="text-[12px] font-normal text-fg-3">{signals.length} signals</span>
          </h2>
          {signals.length ? <EvidenceRows signals={signals} /> : <p className="text-[13px] text-fg-3">No signals recorded.</p>}
        </section>
      </div>
      <div className="mt-2 grid items-start gap-x-6 md:grid-cols-2">
        <IncidentDetails title="Firewall and mitigation details">
          {inc.shadow && (
            <p>Shadow decision at {dateTime(inc.shadow.decidedAt)} to {inc.shadow.action} {inc.shadow.scope} for {inc.shadow.ttl}.</p>
          )}
          <ul className="mt-2 space-y-1">
            {outcomes.map(([outcome, count]) => <li key={outcome} className="flex justify-between gap-3"><span>{outcomeLabel[outcome]}</span><span className="tabular-nums">{n(count)}</span></li>)}
          </ul>
          {mits.length > 0 && (
            <ul className="mt-2 space-y-1">
              {mits.map((mitigation) => <li key={mitigation.id} className="flex flex-wrap items-center gap-x-2"><Badge tone={mitigation.status === "applied" ? "high" : "muted"}>{mitigation.status}</Badge><span>{mitigation.mechanism.replaceAll("_", " ")} · until {dateTime(mitigation.expiresAt)} · by {mitigation.actor}</span></li>)}
            </ul>
          )}
        </IncidentDetails>
        <IncidentDetails title="Coverage and uncertainty">
          <p>{inc.coverage.note}</p>
          <ul className="mt-1 list-disc space-y-1 pl-4">
            {inc.uncertainty.map((item) => <li key={item}>{item}</li>)}
          </ul>
        </IncidentDetails>
      </div>
      {!!inc.requests?.length && (
        <IncidentDetails title={`Request samples (${inc.requests.length})`}>
          <RequestsPanel requests={inc.requests} />
        </IncidentDetails>
      )}
      <p className="mt-1 border-t border-line pt-2 text-[11.5px] text-fg-3">First seen {dateTime(inc.firstSeen)} · Last seen {dateTime(inc.lastSeen)} · <span className="font-mono">{inc.id}</span></p>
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
