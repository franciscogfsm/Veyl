"use client";

import { ArrowUpRight, Download, Play } from "@/components/brand/icons";
import Link from "next/link";
import { useState } from "react";
import { AreaChart, DeltaFlow, Legend } from "@/components/charts/charts";
import { ConfBadge, DeltaBadge, Loading, PageHeader, TextLink, activitySeries } from "@/components/console/common";
import { TrafficPanel } from "@/components/console/traffic";
import { OriginBreakdown } from "@/components/console/origin";
import { Button, ButtonLink, Glass, Panel, Stat } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { ago, n } from "@/lib/format";
import type { DeltaReport, Health } from "@/lib/types";

export function deltaFlows(d: DeltaReport) {
  const partial = d.byClass.partially_mitigated ?? 0;
  const vercel = Math.max(0, d.firewall.mitigatedSources - partial);
  const additional = Math.max(0, d.additionalIncidents - partial);
  const low = d.byConfidence.low ?? 0;
  return {
    total: vercel + partial + additional + low,
    flows: [
      { key: "vercel", label: "Stopped by Vercel", sub: "No Veyl action needed or counted", value: vercel, color: "var(--data-vercel)" },
      { key: "partial", label: "Partially stopped", sub: "Vercel blocked some; the rest got through", value: partial, color: "var(--steel)" },
      { key: "additional", label: "Missed by your firewall", sub: "Allowed through, flagged by Veyl", value: additional, color: "var(--data-veyl)", emphasis: true },
      { key: "low", label: "Below threshold", sub: "Watched, never acted on", value: low, color: "var(--data-neutral)" },
    ],
  };
}

export function Overview() {
  const c = useConsole();
  if (!c.ready) return <Loading />;
  const d = c.delta;
  if (!c.project || !d) {
    return (
      <>
        <PageHeader title="Overview" />
        <Glass className="p-6 text-center sm:p-10">
          <p className="text-[15px] font-medium">No project connected</p>
          <p className="mt-1 text-[13px] text-fg-3">Connect a Vercel project to start Shadow Mode. Nothing is blocked until you decide.</p>
          <ButtonLink href={c.base + "/connect"} variant="primary" className="mt-5">Connect Vercel</ButtonLink>
        </Glass>
      </>
    );
  }
  const { total, flows } = deltaFlows(d);
  const top = c.incidents.filter((i) => i.confidence !== "none").slice(0, 5);
  const replay = c.incidents.find((i) => i.confidence === "high" && i.delta === "partially_mitigated") ?? c.incidents.find((i) => i.confidence === "high");
  const h = c.health;
  const blocked = new Set(c.mitigations.filter((m) => m.status === "applied" || m.status === "approved").map((m) => m.source)).size;
  return (
    <>
      <PageHeader
        title="Overview"
        description={c.kind === "demo" ? "A 130-minute synthetic scenario, processed by the real Veyl engine. Your firewall's outcomes and Veyl's detections, side by side." : <LiveStatus h={h} now={c.now} healthHref={c.base + "/health"} />}
        actions={<>
          <Button variant="ghost" onClick={() => exportReport(c)}><Download className="size-4" /> Export report</Button>
          {replay && <ButtonLink href={`${c.base}/replay/${replay.id}`} variant="ghost"><Play className="size-4" /> Replay latest attack</ButtonLink>}
        </>}
      />
      <div className="grid grid-cols-2 gap-x-5 gap-y-3 border-t border-line py-3 [--stat-value-size:22px] sm:grid-cols-3 xl:grid-cols-5 xl:[--stat-value-size:24px] [&_[data-stat]>p:first-child]:text-[13px]">
        <Stat label="Blocked by Veyl" value={blocked} tone="high" />
        <Stat label="Flagged by Veyl" value={c.incidents.filter((i) => i.status === "open" && i.confidence !== "none").length} tone="veyl" />
        <Stat label="Missed by firewall" value={Math.max(0, d.additionalIncidents)} tone="veyl" />
        <Stat label="Vercel mitigations" value={d.firewall.systemMitigated + d.firewall.customerMitigated} />
        <Stat label="Shadow decisions" value={d.shadowWouldMitigate} />
      </div>
      <div className="mt-2 grid items-start gap-x-8 gap-y-4 lg:grid-cols-2 [&_[data-panel-header]_h2]:text-[15px] [&_[data-panel-header]_p]:text-[13px]">
        <Panel title="Protection Delta" sub="Suspicious sources, by what happened to them" action={<TextLink href={c.base + "/delta"}>Details</TextLink>}>
          <DeltaFlow total={total} totalLabel="Suspicious sources" flows={flows} height={216} />
        </Panel>
        <Panel title="Incidents" sub="Deduplicated per source, explained, never auto-blocked in Shadow Mode" action={<TextLink href={c.base + "/incidents"}>All incidents</TextLink>}>
          {top.length === 0 && <p className="py-8 text-center text-[13px] leading-relaxed text-fg-3">No suspicious sources yet. When Veyl finds one, it appears here with the evidence and the reason.</p>}
          <ul className="divide-y divide-line">
            {top.map((i) => (
              <li key={i.id}>
                <Link href={`${c.base}/incidents/${i.id}`} className="group flex items-center gap-2 px-2 py-2.5 hover:bg-accent-soft focus-visible:bg-accent-soft focus-visible:-outline-offset-2">
                  <ConfBadge c={i.confidence} />
                  <span className="hidden w-28 shrink-0 font-mono text-[13px] text-fg-2 sm:block">{i.source}</span>
                  <span className="min-w-0 flex-1 truncate text-[14px] text-fg-2">{i.summary}</span>
                  <span className="hidden md:block"><DeltaBadge d={i.delta} /></span>
                  <time dateTime={i.lastSeen} title={i.lastSeen} className="w-16 shrink-0 text-right text-[12px] whitespace-nowrap tabular-nums text-fg-3">{ago(i.lastSeen, c.now)}</time>
                  <ArrowUpRight className="size-3.5 text-fg-3 opacity-0 transition-opacity group-hover:opacity-100 group-focus-visible:opacity-100" />
                </Link>
              </li>
            ))}
          </ul>
        </Panel>
        <Panel className="lg:col-span-2" title="Where attacks come from" sub="Network, country and connection type of each attacker, from public routing data">
          <OriginBreakdown incidents={c.incidents} />
        </Panel>
      </div>
    </>
  );
}

/** Overview › Traffic: what is hitting the site right now. Log Drain traffic when it is on, firewall-matched activity always. */
export function Traffic() {
  const c = useConsole();
  const [minutes, setMinutes] = useState(90);
  const [filter, setFilter] = useState("all");
  const [scale, setScale] = useState<"linear" | "log">("linear");
  if (!c.ready) return <Loading />;
  const { labels, mitigated, observed } = activitySeries(c.snapshots, c.feed, c.now, minutes);
  const series = [
    { key: "mitigated", label: "Firewall mitigations", color: "var(--data-vercel)", values: mitigated },
    { key: "observed", label: "Observed by sensors", color: "var(--data-veyl)", values: observed },
  ].filter((item) => filter === "all" || item.key === filter);
  const samples = labels.map((_, i) => series.reduce((sum, item) => sum + item.values[i], 0));
  const total = samples.reduce((sum, count) => sum + count, 0);
  const peak = samples.reduce((max, count) => Math.max(max, count), 0);
  const hasLiveTraffic = c.kind === "live" && (c.health?.drain?.status === "enabled" || c.traffic.length > 0);
  const hasTelemetry = c.snapshots.length > 0 || c.feed.length > 0;
  const selectClass = "min-h-8 cursor-pointer bg-transparent py-1 text-[13px] font-medium text-fg hover:underline underline-offset-4 [&_option]:bg-bg";
  return (
    <div className="grid gap-4">
      <TrafficPanel />
      <Panel title="Firewall activity" sub="Requests per minute · UTC" action={
        <div className="flex flex-wrap items-center gap-x-4 gap-y-0.5">
          <label className="inline-flex items-center gap-1.5 text-[12px] text-fg-3">
            Range
            <select className={selectClass} value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
              {[15, 30, 60, 90].map((range) => <option key={range} value={range}>Last {range} min</option>)}
            </select>
          </label>
          <label className="inline-flex items-center gap-1.5 text-[12px] text-fg-3">
            Traffic
            <select className={selectClass} value={filter} onChange={(e) => setFilter(e.target.value)}>
              <option value="all">All activity</option>
              <option value="mitigated">Mitigated</option>
              <option value="observed">Sensor-observed</option>
            </select>
          </label>
          <label className="inline-flex items-center gap-1.5 text-[12px] text-fg-3">
            Scale
            <select className={selectClass} value={scale} onChange={(e) => setScale(e.target.value === "log" ? "log" : "linear")}>
              <option value="linear">Linear</option>
              <option value="log">Logarithmic</option>
            </select>
          </label>
        </div>
      }>
        {hasTelemetry && labels.length > 1 ? (
          <>
            <div className="mb-2 flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-1">
              <dl className="flex flex-wrap gap-x-5 gap-y-1 text-[12px] text-fg-3">
                <div className="flex items-baseline gap-1.5"><dt>Total shown</dt><dd className="text-[15px] font-semibold tabular-nums text-fg">{n(total)}</dd></div>
                <div className="flex items-baseline gap-1.5"><dt>Peak per minute</dt><dd className="text-[15px] font-semibold tabular-nums text-fg">{n(peak)}</dd></div>
              </dl>
              <Legend items={series} />
            </div>
            <AreaChart labels={labels} series={series} axis={scale} format={n} height={hasLiveTraffic ? "clamp(180px, 30svh, 320px)" : "clamp(240px, 46svh, 540px)"} />
          </>
        ) : (
          <p className="py-10 text-center text-[13px] text-fg-3">Waiting for enough telemetry to chart this range.</p>
        )}
      </Panel>
    </div>
  );
}

/** One line that says whether Veyl is working right now, and what to do when it is not. */
function LiveStatus({ h, now, healthHref }: { h?: Health; now: Date; healthHref: string }) {
  if (h && h.consecutiveErrors > 0) {
    return (
      <span className="inline-flex flex-wrap items-center gap-2">
        <span className="size-1.5 rounded-full bg-ember" />
        <span className="text-fg-2">Can&apos;t read your firewall{h.missingPermission ? `: the token needs ${h.missingPermission}` : ""}.</span>
        <Link href={healthHref} className="underline underline-offset-4 hover:text-fg">See what&apos;s wrong</Link>
      </span>
    );
  }
  if (h?.drain?.status === "enabled") {
    return (
      <span className="inline-flex items-center gap-2">
        <span className="pulse-dot size-1.5 rounded-full bg-veyl" />
        {ago(h.drain.lastDelivery, now) === "not yet" ? "Log Drain on. Waiting for Vercel's first delivery." : `Streaming from your Log Drain. Last delivery ${ago(h.drain.lastDelivery, now)}.`}
      </span>
    );
  }
  const first = !h || ago(h.lastSuccess, now) === "not yet";
  return (
    <span className="inline-flex items-center gap-2">
      <span className="pulse-dot size-1.5 rounded-full bg-steel" />
      {first ? "Checking your firewall for the first time. Results in about a minute." : `Watching. Last check ${ago(h.lastSuccess, now)}.`}
    </span>
  );
}

/** Everything the console knows about this project, as one JSON file for analysis. No credentials: the browser never has them. */
function exportReport(c: ReturnType<typeof useConsole>) {
  const report = {
    exportedAt: new Date().toISOString(), kind: c.kind, project: c.project, health: c.health, delta: c.delta,
    incidents: c.incidents, recentActivity: c.feed, mitigations: c.mitigations, guards: c.guards, sensorRules: c.sensorRules.map((r) => r.name), audit: c.audit,
  };
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: `veyl-report-${c.project?.name ?? "project"}-${report.exportedAt.slice(0, 16).replace(":", "")}.json` });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
