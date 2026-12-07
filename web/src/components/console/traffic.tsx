"use client";

import Link from "next/link";
import { AreaChart, Legend } from "@/components/charts/charts";
import { ConfBadge } from "@/components/console/common";
import { Panel, cx } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { fam, n, time } from "@/lib/format";
import { useState } from "react";
import { RangePicker, rangeFor, rangeQuery, useHistory, type Range } from "@/components/console/range";
import type { TrafficMinute } from "@/lib/types";

const MIN = 60_000;

/** Slots of `step` ms from `from` to `to`, zero-filled where nothing was served. */
function slotsOf(traffic: TrafficMinute[], from: number, to: number, step: number) {
  const start = Math.floor(from / step) * step;
  const by = new Map(traffic.map((m) => [new Date(m.minute).getTime(), m]));
  const out = [];
  for (let t = start; t <= to && out.length < 1000; t += step) out.push({ t, m: by.get(t) });
  return out;
}

function Kpi({ label, value, sub, tone }: { label: string; value: string; sub?: string; tone?: "veyl" | "vercel" | "high" }) {
  return (
    <div className="min-w-0">
      <p className="truncate text-[11.5px] text-fg-3">{label}</p>
      <p className={cx("tabular mt-0.5 text-[20px] font-semibold tracking-[-0.02em]", tone === "veyl" ? "text-veyl" : tone === "vercel" ? "text-vercel" : tone === "high" ? "text-ember" : "text-fg")}>{value}</p>
      {sub && <p className="truncate text-[11px] text-fg-3">{sub}</p>}
    </div>
  );
}

/** Live traffic from the Log Drain: every request, what Veyl flagged and what Vercel blocked. */
export function TrafficPanel() {
  const c = useConsole();
  const [range, setRange] = useState<Range>(() => rangeFor("1h", c.now));
  const past = range.key !== "1h";
  const hist = useHistory<{ minutes: TrafficMinute[]; step: number }>(past && c.project ? `/api/v1/projects/${encodeURIComponent(c.project.id)}/traffic?${rangeQuery(range)}` : undefined);
  const on = c.health?.drain?.status === "enabled";
  if (c.kind !== "live" || (!on && c.traffic.length === 0)) return null;
  const traffic = past ? hist.data?.minutes ?? [] : c.traffic;
  const step = past ? (hist.data?.step ?? 60) * 1000 : MIN;
  const end = past ? range.to.getTime() : Math.floor(c.now.getTime() / MIN) * MIN;
  const slots = slotsOf(traffic, past ? range.from.getTime() : end - 59 * MIN, end, step);
  const multiDay = end - slots[0].t > 24 * 3_600_000;
  const label = (t: number) => (multiDay ? new Date(t).toLocaleDateString("en-GB", { day: "2-digit", month: "short" }) + (step < 86_400_000 ? " " + time(new Date(t)) : "") : time(new Date(t)));
  const period = past ? "this period" : "last hour";
  const sum = (k: keyof Omit<TrafficMinute, "minute">) => traffic.reduce((a, m) => a + m[k], 0);
  const requests = sum("requests"), flagged = sum("flagged"), blocked = sum("blocked"), s4 = sum("s4xx"), s5 = sum("s5xx");
  const latest = slots.findLast((s) => s.m)?.m;
  const peakVisitors = Math.max(0, ...traffic.map((m) => m.visitors));

  // Who and what, from the live feed of flagged requests (last 30 minutes).
  const paths = new Map<string, { count: number; family?: string }>();
  const sources = new Map<string, number>();
  for (const o of c.feed) {
    if (!o.path || (o.kind !== "sensor" && !["denied", "challenged", "rate_limited"].includes(o.outcome))) continue;
    const p = paths.get(o.path) ?? { count: 0, family: o.family };
    p.count += o.count;
    paths.set(o.path, p);
    sources.set(o.source, (sources.get(o.source) ?? 0) + o.count);
  }
  const topPaths = [...paths.entries()].sort((a, b) => b[1].count - a[1].count).slice(0, 4);
  const topSources = [...sources.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
  const maxPath = topPaths[0]?.[1].count ?? 1;

  return (
    <Panel
      title="Traffic"
      sub={past ? "Every request your site served in this period, from saved Log Drain counts" : "Every request your site served in the last hour, live from the Log Drain"}
      action={<div className="flex flex-wrap items-center gap-3"><RangePicker id="traffic-range" value={range} onChange={setRange} now={c.now} keys={["1h", "today", "yesterday", "7d", "30d", "month", "lastmonth", "year", "custom"]} /><Legend items={[{ label: "Requests", color: "var(--data-neutral)" }, { label: "Flagged by Veyl", color: "var(--data-veyl)" }, { label: "Blocked by Vercel", color: "var(--data-vercel)" }]} /></div>}
    >
      <div className="grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-3 lg:grid-cols-6">
        <Kpi label={`Requests · ${period}`} value={n(requests)} sub={past ? `${n(slots.length)} points, ${step / MIN >= 60 ? `${step / 3_600_000}h` : `${step / MIN}m`} each` : `${n(latest?.requests ?? 0)} in the latest minute`} />
        <Kpi label="Visitors · peak minute" value={n(peakVisitors)} sub="distinct IPs" />
        <Kpi label="Flagged by Veyl" value={n(flagged)} sub={requests ? `${((flagged / requests) * 100).toFixed(flagged / requests < 0.1 ? 1 : 0)}% of requests` : "none yet"} tone="veyl" />
        <Kpi label="Blocked by Vercel" value={n(blocked)} sub="denied or challenged" tone="vercel" />
        <Kpi label="Client errors" value={n(s4)} sub="4xx responses" />
        <Kpi label="Server errors" value={n(s5)} sub="5xx responses" tone={s5 > 0 ? "high" : undefined} />
      </div>
      <div className="mt-4 grid gap-5 xl:grid-cols-[1fr_320px]">
        <div className="min-w-0">
          {requests > 0 ? (
            <AreaChart
              labels={slots.map((s) => label(s.t))}
              series={[
                { key: "r", label: "Requests", color: "var(--data-neutral)", values: slots.map((s) => s.m?.requests ?? 0) },
                { key: "f", label: "Flagged", color: "var(--data-veyl)", values: slots.map((s) => s.m?.flagged ?? 0) },
                { key: "b", label: "Blocked", color: "var(--data-vercel)", values: slots.map((s) => s.m?.blocked ?? 0) },
              ]}
              height="clamp(210px, 34svh, 390px)"
            />
          ) : (
            <p className="py-6 text-center text-[13px] text-fg-3">{hist.loading ? "Loading saved traffic…" : hist.error ? `Could not load this period: ${hist.error}` : past ? "No requests were saved for this period. Traffic history starts from when this update was installed." : "Waiting for the first request. Vercel delivers within seconds of a visit."}</p>
          )}
        </div>
        <div className="grid content-start gap-4 sm:grid-cols-2 xl:grid-cols-1">
          <div>
            <p className="mb-2 text-[12px] font-medium text-fg-2">Most probed paths</p>
            {topPaths.length === 0 && <p className="text-[12px] text-fg-3">Nothing flagged in the last 30 minutes.</p>}
            <ul className="space-y-1">
              {topPaths.map(([p, v]) => (
                <li key={p} className="relative overflow-hidden rounded-md px-2 py-1 text-[12px]">
                  <span className="absolute inset-y-0 left-0 bg-[color-mix(in_oklab,var(--data-veyl)_14%,transparent)]" style={{ width: `${(v.count / maxPath) * 100}%` }} aria-hidden />
                  <span className="relative flex items-center justify-between gap-2">
                    <span className="min-w-0 truncate font-mono text-fg">{p}</span>
                    <span className="flex shrink-0 items-center gap-2 text-fg-3">{v.family && <span className="hidden text-[11px] sm:inline">{fam(v.family)}</span>}<span className="tabular text-fg-2">{n(v.count)}</span></span>
                  </span>
                </li>
              ))}
            </ul>
          </div>
          <div>
            <p className="mb-2 text-[12px] font-medium text-fg-2">Top flagged sources</p>
            {topSources.length === 0 && <p className="text-[12px] text-fg-3">Quiet.</p>}
            <ul className="space-y-1 text-[12px]">
              {topSources.map(([ip, v]) => {
                const inc = c.incidents.find((i) => i.source === ip && i.status === "open");
                const row = (
                  <span className="flex items-center justify-between gap-2">
                    <span className="font-mono text-fg-2">{ip}</span>
                    <span className="flex items-center gap-2">{inc && <ConfBadge c={inc.confidence} />}<span className="tabular text-fg">{n(v)}</span></span>
                  </span>
                );
                return <li key={ip}>{inc ? <Link href={`${c.base}/incidents/${inc.id}`} className="block rounded-md px-2 py-1 hover:bg-accent-soft">{row}</Link> : <div className="px-2 py-1">{row}</div>}</li>;
              })}
            </ul>
          </div>
        </div>
      </div>
    </Panel>
  );
}
