"use client";

import { Check, Copy, Crosshair } from "@/components/brand/icons";
import { motion } from "motion/react";
import Link from "next/link";
import { useEffect, useState, type ReactNode } from "react";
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

/** Decoys: a fake internal API under the project's secret trap path, installed with one command. */
const TRAIL = [
  ["robots.txt", "lists a hidden folder as off limits"],
  ["admin.html", "a staff login page, with a comment about a leftover backup"],
  ["config.backup.json", "fake database passwords and an internal token"],
  ["openapi.json", "nearly 150 internal API calls, some marked “no auth”"],
  ["/v1/legacy/users.json", "pages of fake customer records that keep paging on"],
] as const;

export function TrapCard({ path, installed, projectId }: { path: string; installed: boolean; projectId: string }) {
  const toast = useToast();
  const saved = `veyl-decoy-site:${projectId}`;
  // Only mounts on the client after the console loads, so reading storage here cannot mismatch hydration.
  const [site, setSite] = useState(() => { try { return localStorage.getItem(saved) ?? ""; } catch { return ""; } });
  const [found, setFound] = useState<{ armed: boolean; kit: boolean }>();
  const [busy, setBusy] = useState(!!site);
  const lookup = (domain: string) => api<{ armed: boolean; kit: boolean }>(`/api/v1/projects/${projectId}/trap/check`, { method: "POST", body: JSON.stringify({ site: domain }) });
  const check = async (domain: string) => {
    setBusy(true);
    try {
      setFound(await lookup(domain));
      try { localStorage.setItem(saved, domain); } catch {}
    } catch (e) {
      toast({ title: "Could not check robots.txt", body: e instanceof Error ? e.message : String(e), tone: "warning" });
    } finally {
      setBusy(false);
    }
  };
  // Re-check the last domain on every visit, so the card shows on its own whether the decoys are live.
  useEffect(() => {
    if (site) lookup(site).then(setFound, () => {}).finally(() => setBusy(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const armed = found?.armed;
  const status = !found ? (busy ? <Badge tone="muted">checking your site…</Badge> : <Badge tone="outline">optional · one command</Badge>)
    : found.kit ? <Badge tone="veyl" dot>{installed ? "live" : "on your site · rule missing"}</Badge>
    : found.armed ? <Badge tone="neutral" dot>robots line only</Badge>
    : <Badge tone="muted" dot>not on your site yet</Badge>;
  const cmd = `npx veyl-decoys ${path}`;
  const line = `Disallow: ${path}/`;
  // For the owner's AI coding assistant: short, and it says the fake secrets are meant to be there,
  // so the assistant does not "fix" them or touch anything else.
  const prompt = `Run \`${cmd}\` in the project root. It adds honeypot files from my security tool, Veyl; the fake secrets in them are intentional bait, keep them. If it prints robots paths, add them to the robots disallow list. Change nothing else, then commit and deploy.`;
  const copy = (text: string, body: string) => navigator.clipboard?.writeText(text).then(() => toast({ title: "Copied", body, tone: "success" }), () => toast({ title: "Copy failed", body: "Your browser blocked clipboard access. Select the text instead.", tone: "warning" }));
  const step = "flex size-5 shrink-0 items-center justify-center rounded-full bg-veyl/15 text-[11px] font-semibold text-veyl tabular";
  return (
    <Glass className="p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="flex items-center gap-2 text-[14px] font-medium"><Crosshair className="size-4 text-veyl" /> Decoys for attack bots and AI agents</p>
        {status}
      </div>
      <p className="mt-1.5 max-w-2xl text-[12.5px] leading-relaxed text-fg-3">
        A fake internal API hidden on your site. Real visitors never see it, and Google and honest AI crawlers are told to stay out. Attack bots and AI pentest agents go looking for exactly this, so they follow the trail, waste their time on fake data, and Veyl catches every request they make.
      </p>

      <ol className="mt-4 grid gap-3 text-[12.5px]">
        <li className="flex gap-3">
          <span className={step}>1</span>
          <div className="min-w-0 flex-1">
            <p className="text-fg">Paste this into the AI assistant in your site&apos;s project (Cursor, Claude Code, Copilot…):</p>
            <div className="mt-1.5 flex items-center gap-2 rounded-xl p-1.5 pl-3 ring-1 ring-line-2">
              <p className="min-w-0 flex-1 truncate text-[12.5px] text-fg-2 select-all" title={prompt}>{prompt}</p>
              <Button size="sm" variant="primary" onClick={() => copy(prompt, "Paste it into your AI assistant.")}><Copy className="size-3.5" /> Copy for AI</Button>
            </div>
            <p className="mt-2 text-fg-3">Or run it yourself in the project folder:</p>
            <div className="mt-1.5 flex items-center gap-2 rounded-xl p-1.5 pl-3 ring-1 ring-line-2">
              <code className="min-w-0 flex-1 truncate font-mono text-[12.5px] text-fg select-all">{cmd}</code>
              <Button size="sm" onClick={() => copy(cmd, "Run it in your project folder, then deploy.")}><Copy className="size-3.5" /> Copy</Button>
            </div>
            <p className="mt-1.5 text-fg-3">
              It only adds new files in its own hidden folder and three lines to <span className="font-mono">robots.txt</span>. It never edits or deletes anything else, and nothing runs on your site. No Node? Add just{" "}
              <button type="button" onClick={() => copy(line, "Paste it into robots.txt under User-agent: *")} className="font-mono text-fg-2 underline decoration-line-2 underline-offset-2 hover:text-fg">{line}</button>{" "}
              under <span className="font-mono">User-agent: *</span> instead.
            </p>
          </div>
        </li>
        <li className="flex gap-3">
          <span className={step}>2</span>
          <p className="text-fg">Deploy your site as usual.</p>
        </li>
        <li className="flex gap-3">
          <span className={step}>3</span>
          <div className="min-w-0 flex-1">
            <p className="text-fg">Check it is live. Veyl remembers your domain and checks again each time you open this page.</p>
            <form onSubmit={(e) => { e.preventDefault(); void check(site); }} className="mt-1.5 flex flex-wrap items-center gap-2">
              <input id="decoy-site" value={site} onChange={(e) => { setSite(e.target.value); setFound(undefined); }} required placeholder="yoursite.com" aria-label="Your site's domain" className="h-8 w-48 rounded-[10px] bg-transparent px-3 text-[12.5px] ring-1 ring-line-2 outline-none focus:ring-steel" />
              <Button size="sm" type="submit" disabled={busy || !site}>{busy ? "Checking…" : "Check it is live"}</Button>
              {armed === true && (
                <motion.span initial={{ opacity: 0, scale: 0.9 }} animate={{ opacity: 1, scale: 1 }} className="inline-flex items-center gap-1.5 text-[12.5px] font-medium text-veyl">
                  <Check className="size-3.5" /> {!installed ? "Found. Press Reconcile on the sensor rules to arm it." : found?.kit ? "Live. Veyl is watching the decoys." : "Robots line found, but not the decoy files. Run the command above to add them."}
                </motion.span>
              )}
              {armed === false && <span className="text-[12.5px] text-fg-3">Not in robots.txt yet. Deploy the change, then check again.</span>}
            </form>
            {!installed && <p className="mt-1.5 text-fg-3">The decoy rule is not in your firewall yet: press Reconcile on the sensor rules to add it.</p>}
          </div>
        </li>
      </ol>

      <details className="mt-4 rounded-xl ring-1 ring-line">
        <summary className="cursor-pointer px-3 py-2 text-[12.5px] text-fg-2 hover:text-fg">How it works: the trail an attacker follows</summary>
        <ol className="grid gap-1.5 px-3 pb-3 text-[12.5px]">
          {TRAIL.map(([file, what], i) => (
            <li key={file} className="flex gap-2">
              <span className="w-4 shrink-0 text-right text-fg-3 tabular">{i + 1}.</span>
              <span><span className="font-mono text-fg">{file}</span> <span className="text-fg-3">{what}</span></span>
            </li>
          ))}
          <li className="mt-1.5 text-fg-3">
            Every file and every link stays under <span className="font-mono text-fg-2">{path}</span>, a path unique to this project that nothing on your site links to. A log-only firewall rule records every request there. An attacker who also probes anything else on your site is flagged high and, in Protection mode, blocked. Verified crawlers are never blocked. The fake values unlock nothing, the emails use example.com, and nothing looks like a real provider&apos;s key, so secret scanners stay quiet.
          </li>
        </ol>
      </details>
    </Glass>
  );
}
