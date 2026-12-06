"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { Badge, Skeleton } from "@/components/ui/primitives";
import { confTone, deltaLabel, deltaTone } from "@/lib/format";
import type { Confidence, DeltaClass, Observation, Snapshot } from "@/lib/types";

export function PageHeader({ title, description, actions, eyebrow }: { title: string; description?: ReactNode; actions?: ReactNode; eyebrow?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0 max-w-2xl">
        {eyebrow && <div className="mb-2">{eyebrow}</div>}
        <h1 className="text-[22px] font-semibold tracking-[-0.03em] text-fg">{title}</h1>
        {description && <p className="mt-1.5 text-[13.5px] leading-relaxed text-fg-3">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function ConfBadge({ c }: { c: Confidence }) {
  return <Badge tone={confTone[c]} dot>{c === "none" ? "below threshold" : c}</Badge>;
}

export function DeltaBadge({ d }: { d: DeltaClass }) {
  return <Badge tone={deltaTone[d]}>{deltaLabel[d]}</Badge>;
}

export function Loading() {
  return (
    <div className="space-y-4" aria-busy>
      <Skeleton className="h-7 w-56" />
      <div className="grid gap-4 md:grid-cols-4">
        {[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-28" />)}
      </div>
      <Skeleton className="h-72" />
    </div>
  );
}

export function TextLink({ href, children }: { href: string; children: ReactNode }) {
  return <Link href={href} className="text-[12.5px] font-medium text-fg-2 underline-offset-4 hover:text-fg hover:underline">{children}</Link>;
}

/** Per-minute series: provider-mitigated vs allowed-but-observed. Uses snapshots (demo) or the feed (live). */
export function activitySeries(snapshots: Snapshot[], feed: Observation[], now: Date, minutes = 90) {
  if (snapshots.length) {
    const upto = snapshots.filter((s) => new Date(s.at).getTime() <= now.getTime()).slice(-minutes);
    const pick = (s: Snapshot, pred: (k: string) => boolean) => Object.entries(s.outcomes ?? {}).filter(([k]) => pred(k)).reduce((a, [, v]) => a + v, 0);
    return {
      labels: upto.map((s) => new Date(s.at).toISOString().slice(11, 16)),
      mitigated: upto.map((s) => pick(s, (k) => /^(system|customer|veyl):(denied|challenged|rate_limited)$/.test(k))),
      observed: upto.map((s) => pick(s, (k) => k.startsWith("sensor:"))),
    };
  }
  const end = Math.floor(now.getTime() / 60000);
  const labels: string[] = [];
  const mitigated = new Array(minutes).fill(0);
  const observed = new Array(minutes).fill(0);
  for (let i = 0; i < minutes; i++) labels.push(new Date((end - minutes + 1 + i) * 60000).toISOString().slice(11, 16));
  for (const o of feed) {
    const idx = Math.floor(new Date(o.end).getTime() / 60000) - (end - minutes + 1);
    if (idx < 0 || idx >= minutes) continue;
    if (o.kind === "sensor") observed[idx] += o.count;
    else if (["denied", "challenged", "rate_limited"].includes(o.outcome)) mitigated[idx] += o.count;
  }
  return { labels, mitigated, observed };
}
