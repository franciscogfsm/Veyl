"use client";

import { ArrowUpRight, Download, Play } from "@/components/brand/icons";
import Link from "next/link";
import { AreaChart, Bar, DeltaFlow, Legend } from "@/components/charts/charts";
import { ConfBadge, DeltaBadge, Loading, PageHeader, TextLink, activitySeries } from "@/components/console/common";
import { DrainCard } from "@/components/console/drain";
import { ExposedAlert, exposedFrom } from "@/components/console/requests";
import { TrafficPanel } from "@/components/console/traffic";
import { Badge, Button, ButtonLink, Glass, Panel, Stat } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { ago, dur, fam, n } from "@/lib/format";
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
  const s = activitySeries(c.snapshots, c.feed, c.now);
  const { total, flows } = deltaFlows(d);
  const top = c.incidents.filter((i) => i.confidence !== "none").slice(0, 5);
  const replay = c.incidents.find((i) => i.confidence === "high" && i.delta === "partially_mitigated") ?? c.incidents.find((i) => i.confidence === "high");
  const h = c.health;
  const exposed = exposedFrom(c.feed, c.incidents.flatMap((i) => i.requests ?? []));
  return (
    <>
      <PageHeader
        title="Overview"
        description={c.kind === "demo" ? "A 130-minute synthetic scenario, processed by the real Veyl engine. Your firewall's outcomes and Veyl's detections, side by side." : <LiveStatus h={h} now={c.now} healthHref={c.base + "/health"} />}
        actions={<>
          <Button onClick={() => exportReport(c)}><Download className="size-3.5" /> Export report</Button>
          {replay && <ButtonLink href={`${c.base}/replay/${replay.id}`} variant="primary"><Play className="size-3.5" /> Replay latest attack</ButtonLink>}
        </>}
      />
      {exposed.length > 0 && <div className="mb-4"><ExposedAlert items={exposed} /></div>}
      <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
        <Glass className="p-4 sm:p-5"><Stat label="Missed by your firewall" value={Math.max(0, d.additionalIncidents)} tone="veyl" hint="Medium or high confidence, allowed through at least in part" /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Requests mitigated by Vercel" value={d.firewall.systemMitigated + d.firewall.customerMitigated} tone="vercel" hint="Native rules and system protection. Never counted as Veyl's." /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Shadow decisions" value={d.shadowWouldMitigate} hint={`≥ ${n(d.shadowAllowedAfter)} matched requests allowed after Veyl would have blocked`} /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Open incidents" value={c.incidents.filter((i) => i.status === "open").length} hint={`${c.incidents.filter((i) => i.confidence === "high").length} high confidence`} /></Glass>
      </div>
      <div className="mt-4"><TrafficPanel /></div>
      <div className="mt-4 grid gap-4 lg:grid-cols-2 2xl:grid-cols-12">
        <Panel className="2xl:col-span-5" title="Protection Delta" sub="Suspicious sources, by what happened to them" action={<TextLink href={c.base + "/delta"}>Details</TextLink>}>
          <DeltaFlow total={total} totalLabel="Suspicious sources" flows={flows} height={180} />
        </Panel>
        <Panel className="2xl:col-span-4" title="Activity" sub="Matched requests per minute" action={<Legend items={[{ label: "Mitigated by Vercel", color: "var(--data-vercel)" }, { label: "Observed by sensors", color: "var(--data-veyl)" }]} />}>
          {s.labels.length > 1 ? (
            <AreaChart labels={s.labels} series={[{ key: "m", label: "Mitigated", color: "var(--data-vercel)", values: s.mitigated }, { key: "o", label: "Observed", color: "var(--data-veyl)", values: s.observed }]} height={180} />
          ) : (
            <p className="py-14 text-center text-[13px] text-fg-3">Waiting for the first telemetry window. Vercel publishes it about a minute after the requests.</p>
          )}
        </Panel>
        <div className="grid content-start gap-4 md:grid-cols-2 lg:grid-cols-1 2xl:col-span-3 2xl:row-span-2">
          <DrainCard />
        <Panel title="Coverage" sub="What Veyl can and cannot see on this project">
          <div className="space-y-4 text-[13px]">
            <div>
              <div className="mb-1.5 flex justify-between text-fg-3"><span>Custom rule capacity</span><span className="tabular text-fg-2">{h?.rulesUsed ?? 0} / {h?.ruleLimit ?? 40}</span></div>
              <Bar value={h?.rulesUsed ?? 0} max={h?.ruleLimit ?? 40} color="var(--steel)" />
            </div>
            <div className="flex justify-between"><span className="text-fg-3">Newest matched telemetry</span><span className="tabular">{h ? (h.freshnessLagNs <= 0 ? "live" : dur(h.freshnessLagNs)) : "—"}</span></div>
            <div className="flex justify-between"><span className="text-fg-3">Telemetry source</span><span className="tabular">{h?.drain?.status === "enabled" ? "Log Drain, streaming" : h ? `Firewall API, every ${dur(h.intervalNs)}` : "—"}</span></div>
            <div>
              <p className="mb-2 text-fg-3">Log-only sensors</p>
              <div className="flex flex-wrap gap-1.5">
                {(h?.sensorRules ?? []).map((f) => <Badge key={f} tone="outline">{fam(f)}</Badge>)}
                {!h?.sensorRules?.length && <Badge tone="muted">None. Read-only mode sees existing rules only.</Badge>}
              </div>
              {c.trap && c.project.write_connection_id && <TextLink href={c.base + "/policies"}>Set up the robots.txt trap</TextLink>}
            </div>
            <p className="text-[12px] leading-relaxed text-fg-3">{h?.drain?.status === "enabled"
              ? "From the Log Drain, Veyl keeps only requests a firewall rule or a Veyl sensor matched: IP, time, method, path without the query string, status and user agent. All other requests, messages, headers and bodies are dropped. Veyl is not in your request path."
              : "Veyl reads policy-level aggregates from the Vercel Firewall API. It never sees request bodies, headers or cookies, and it is not in your request path."}</p>
          </div>
        </Panel>
        </div>
        <Panel className="2xl:col-span-9" title="Incidents" sub="Deduplicated per source, explained, never auto-blocked in Shadow Mode" action={<TextLink href={c.base + "/incidents"}>All incidents</TextLink>}>
          {top.length === 0 && <p className="py-8 text-center text-[13px] leading-relaxed text-fg-3">No suspicious sources yet. When Veyl finds one, it appears here with the evidence and the reason.</p>}
          <ul className="-mx-2 divide-y divide-line">
            {top.map((i) => (
              <li key={i.id}>
                <Link href={`${c.base}/incidents/${i.id}`} className="group flex items-center gap-3 rounded-lg px-2 py-2.5 hover:bg-accent-soft">
                  <ConfBadge c={i.confidence} />
                  <span className="hidden w-28 shrink-0 font-mono text-[12px] text-fg-2 sm:block">{i.source}</span>
                  <span className="min-w-0 flex-1 truncate text-[13px] text-fg-2">{i.summary}</span>
                  <span className="hidden md:block"><DeltaBadge d={i.delta} /></span>
                  <ArrowUpRight className="size-3.5 text-fg-3 opacity-0 transition-opacity group-hover:opacity-100" />
                </Link>
              </li>
            ))}
          </ul>
        </Panel>
      </div>
    </>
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
