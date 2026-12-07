"use client";

import { Crosshair, Radio } from "@/components/brand/icons";
import { AreaChart, Legend } from "@/components/charts/charts";
import { Loading, PageHeader, activitySeries } from "@/components/console/common";
import { ExposedAlert, StatusChip, exposedFrom, servedSecret } from "@/components/console/requests";
import { Badge, Empty, Glass, Panel, Stat, cx } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { fam, kindLabel, outcomeLabel, time, tzSuffix } from "@/lib/format";

export function Live() {
  const c = useConsole();
  const recent = [...c.feed].sort((a, b) => b.end.localeCompare(a.end)).slice(0, 40);
  const s = activitySeries(c.snapshots, c.feed, c.now, 30);
  const window5 = c.feed.filter((o) => c.now.getTime() - new Date(o.end).getTime() < 5 * 60_000);
  const sum = (pred: (k: string, o: string) => boolean) => window5.filter((o) => pred(o.kind, o.outcome)).reduce((a, o) => a + o.count, 0);
  const bySource = new Map<string, number>();
  for (const o of window5) if (o.kind === "sensor") bySource.set(o.source, (bySource.get(o.source) ?? 0) + o.count);
  const topSources = [...bySource.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
  if (!c.ready) return <Loading />;
  const drain = c.health?.drain?.status === "enabled";
  return (
    <>
      <PageHeader
        title="Live Activity"
        description={c.kind === "demo" ? "Replaying the synthetic scenario at 1 minute every 1.4 seconds. Each row is a provider aggregate (one source, one policy, one window), not an individual request." : drain ? "Streaming from your Log Drain: every request a firewall rule or Veyl sensor matched, seconds after Vercel serves it. Query strings, headers and bodies are never kept." : "Streaming normalized provider aggregates as the engine ingests them. Each row covers one source, one policy and one window, not an individual request."}
        eyebrow={<span className="inline-flex items-center gap-2 text-[12px] text-fg-3"><span className="relative flex size-2"><span className="absolute inline-flex size-full animate-ping rounded-full bg-steel opacity-60" /><span className="relative inline-flex size-2 rounded-full bg-steel" /></span>{c.kind === "demo" ? `Scenario time ${time(c.now)}${tzSuffix()}` : drain ? "Connected · Log Drain" : "Connected"}</span>}
      />
      {exposedFrom(c.feed).length > 0 && <div className="mb-4"><ExposedAlert items={exposedFrom(c.feed)} /></div>}
      <div className="grid gap-4 sm:grid-cols-3">
        <Glass className="p-4 sm:p-5"><Stat label="Mitigated by Vercel · last 5 min" value={sum((k, o) => k !== "sensor" && ["denied", "challenged", "rate_limited"].includes(o))} tone="vercel" /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Allowed, sensor-matched · last 5 min" value={sum((k) => k === "sensor")} tone="veyl" /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Active sources · last 5 min" value={new Set(window5.map((o) => o.source)).size} /></Glass>
      </div>
      <div className="mt-4 grid gap-4 xl:grid-cols-[1fr_360px]">
        <Panel title="Stream" sub="Newest first" action={<Legend items={[{ label: "Mitigated", color: "var(--data-vercel)" }, { label: "Allowed · sensor", color: "var(--data-veyl)" }]} />}>
          {recent.length === 0 ? (
            <Empty icon={<Radio className="size-5" />} title="Waiting for telemetry" body={drain ? "Nothing matched a firewall rule in the last 30 minutes. Visit /.env on your site to see a row appear." : "Provider aggregates appear about a minute after the requests they describe. That is Vercel's telemetry delay, not Veyl's."} />
          ) : (
            <ul className="-mx-2 max-h-[max(320px,calc(100dvh-340px))] overflow-y-auto">
              {recent.map((o) => {
                  const mit = ["denied", "challenged", "rate_limited"].includes(o.outcome);
                  return (
                    <li
                      key={`${o.ruleId}-${o.source}-${o.start}-${o.end}-${o.count}`}
                      className={cx("row-in grid grid-cols-[60px_1fr_auto] items-center sm:grid-cols-[64px_120px_1fr_auto] gap-3 rounded-lg px-2 py-2 text-[12.5px]", servedSecret(o) && "bg-ember/5")}
                    >
                      <span className="font-mono text-[11px] text-fg-3">{time(o.end, { hour: "2-digit", minute: "2-digit", second: "2-digit" })}</span>
                      <span className="hidden truncate font-mono text-[12px] text-fg-2 sm:block">{o.source}</span>
                      <span className="flex min-w-0 items-center gap-2">
                        {o.family === "trap" ? <Crosshair className="size-3.5 shrink-0 text-ember" aria-hidden /> : <span className={cx("h-1.5 w-3 shrink-0 rounded-full", mit ? "bg-vercel" : "bg-veyl")} />}
                        {o.path ? (
                          <span className="min-w-0 truncate" title={o.userAgent ? `User agent: ${o.userAgent}` : undefined}>
                            <span className="mr-1.5 font-mono text-[11px] text-fg-3">{o.method}</span>
                            <span className={cx("font-mono", o.family === "trap" ? "font-medium text-fg" : "text-fg")}>{o.path}</span>
                            <span className="ml-2 text-fg-3">{o.family === "trap" ? "took the robots.txt bait" : o.family ? fam(o.family) : o.ruleName || kindLabel[o.kind]}</span>
                          </span>
                        ) : (
                          <span className={cx("truncate", o.family === "trap" ? "font-medium text-fg" : "text-fg-2")}>{o.family === "trap" ? "Took the bait: robots.txt decoy" : o.family ? fam(o.family) : o.ruleName || kindLabel[o.kind]}</span>
                        )}
                        <span className="hidden shrink-0 truncate text-fg-3 lg:inline">· {outcomeLabel[o.outcome]} by {kindLabel[o.kind].toLowerCase()}</span>
                      </span>
                      <span className="flex items-center gap-2"><StatusChip status={o.status} /><span className="tabular text-right text-fg">×{o.count}</span></span>
                    </li>
                  );
                })}
            </ul>
          )}
        </Panel>
        <div className="space-y-4">
          <Panel title="Last 30 minutes">
            {s.labels.length > 1 ? <AreaChart labels={s.labels} height={150} series={[{ key: "m", label: "Mitigated", color: "var(--data-vercel)", values: s.mitigated }, { key: "o", label: "Observed", color: "var(--data-veyl)", values: s.observed }]} /> : <p className="py-8 text-center text-[12.5px] text-fg-3">Collecting…</p>}
          </Panel>
          <Panel title="Most active sources" sub="Sensor matches, last 5 minutes">
            <ul className="space-y-2 text-[12.5px]">
              {topSources.map(([ip, v]) => {
                const inc = c.incidents.find((i) => i.source === ip && i.status === "open");
                return (
                  <li key={ip} className="flex items-center justify-between gap-2">
                    <span className="font-mono text-fg-2">{ip}</span>
                    <span className="flex items-center gap-2">{inc && <Badge tone={inc.confidence === "high" ? "high" : "veyl"}>{inc.confidence}</Badge>}<span className="tabular">{v}</span></span>
                  </li>
                );
              })}
              {topSources.length === 0 && <li className="text-fg-3">Quiet.</li>}
            </ul>
          </Panel>
        </div>
      </div>
    </>
  );
}
