"use client";

import { Check, Copy, Crosshair } from "@/components/brand/icons";
import { motion } from "motion/react";
import Link from "next/link";
import { useState, type ReactNode } from "react";
import { Badge, Button, Glass, Skeleton } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/toast";
import { api } from "@/lib/console";
import { confTone, deltaLabel, deltaTone } from "@/lib/format";
import type { Confidence, DeltaClass, Observation, Snapshot } from "@/lib/types";

export function PageHeader({ title, description, actions, eyebrow }: { title: string; description?: ReactNode; actions?: ReactNode; eyebrow?: ReactNode }) {
  return (
    <div className="mb-3 flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
      <div className="min-w-0 max-w-4xl">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
          <h1 className="text-[20px] font-semibold sm:text-[22px] tracking-[-0.03em] text-fg">{title}</h1>
          {eyebrow && <div>{eyebrow}</div>}
        </div>
        {description && <p className={eyebrow ? "mt-1.5 text-[13px] leading-snug text-fg-3" : "text-[13px] leading-snug text-fg-3"}>{description}</p>}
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
    const end = now.getTime();
    const start = (Math.floor(end / 60000) - minutes + 1) * 60000;
    const upto = snapshots.filter((s) => {
      const at = new Date(s.at).getTime();
      return at >= start && at <= end;
    });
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

/** The robots.txt decoy: one line the owner pastes, a path only reconnaissance follows. */
export function TrapCard({ path, installed, projectId }: { path: string; installed: boolean; projectId: string }) {
  const toast = useToast();
  const [site, setSite] = useState("");
  const [armed, setArmed] = useState<boolean>();
  const [busy, setBusy] = useState(false);
  const check = async () => {
    setBusy(true);
    try {
      setArmed((await api<{ armed: boolean }>(`/api/v1/projects/${projectId}/trap/check`, { method: "POST", body: JSON.stringify({ site }) })).armed);
    } catch (e) {
      toast({ title: "Could not check robots.txt", body: e instanceof Error ? e.message : String(e), tone: "warning" });
    } finally {
      setBusy(false);
    }
  };
  const line = `Disallow: ${path}`;
  const copy = () => navigator.clipboard?.writeText(line).then(() => toast({ title: "Copied", body: "Paste it into robots.txt under User-agent: *", tone: "success" }), () => toast({ title: "Copy failed", body: "Your browser blocked clipboard access. Select the line instead.", tone: "warning" }));
  return (
    <Glass className="p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="flex items-center gap-2 text-[14px] font-medium"><Crosshair className="size-4 text-veyl" /> Robots.txt trap</p>
        <Badge tone="outline">optional · one line</Badge>
      </div>
      <p className="mt-1.5 max-w-2xl text-[12.5px] leading-relaxed text-fg-3">
        Add this line to your site&apos;s <span className="font-mono">robots.txt</span>, under <span className="font-mono">User-agent: *</span>. Google and honest AI crawlers obey it and never go there. Scanners and AI attack agents read robots.txt to find hidden paths, and a log-only rule catches every one that follows it. The path is unique to this project and nothing links to it.
      </p>
      <div className="mt-3 flex items-center gap-2 rounded-xl p-1.5 pl-3 ring-1 ring-line-2">
        <code className="min-w-0 flex-1 truncate font-mono text-[12.5px] text-fg select-all">{line}</code>
        <Button size="sm" onClick={copy}><Copy className="size-3.5" /> Copy</Button>
      </div>
      {!installed && <p className="mt-2 text-[12px] text-fg-3">The trap rule is not in your firewall yet: press Reconcile on the sensor rules to add it.</p>}
      <form onSubmit={(e) => { e.preventDefault(); void check(); }} className="mt-3 flex flex-wrap items-center gap-2">
        <input value={site} onChange={(e) => { setSite(e.target.value); setArmed(undefined); }} required placeholder="yoursite.com" aria-label="Your site's domain" className="h-8 w-48 rounded-[10px] bg-transparent px-3 text-[12.5px] ring-1 ring-line-2 outline-none focus:ring-steel" />
        <Button size="sm" type="submit" disabled={busy || !site}>{busy ? "Checking…" : "Check it is live"}</Button>
        {armed === true && (
          <motion.span initial={{ opacity: 0, scale: 0.9 }} animate={{ opacity: 1, scale: 1 }} className="inline-flex items-center gap-1.5 text-[12.5px] font-medium text-veyl">
            <Check className="size-3.5" /> {installed ? "Armed. Veyl is watching the decoy." : "Line found. Reconcile to arm it."}
          </motion.span>
        )}
        {armed === false && <span className="text-[12.5px] text-fg-3">Not in robots.txt yet. Deploy the change, then check again.</span>}
      </form>
    </Glass>
  );
}
