"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { CountryChip, OriginInline } from "@/components/console/origin";
import { StatusChip } from "@/components/console/requests";
import { STAGES, stagesOf } from "@/components/console/screens/killchain";
import { Badge, cx } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { dur, fam, n } from "@/lib/format";
import type { Incident, RequestSample } from "@/lib/types";

const NOISE = new Set(["not_found", "auth_failure"]);
const payloadLabel: Record<string, string> = { sqli: "SQL injection", xss: "XSS", ssti: "Template injection", jndi: "Log4Shell", ssrf: "SSRF", traversal: "Path traversal", rce: "Command injection" };

export type Served = { kind: "none" } | { kind: "catchall"; bytes: number; paths: number } | { kind: "check"; rows: RequestSample[] } | { kind: "unknown"; rows: RequestSample[] };

/** Did any attack request get a real answer? Mirrors the engine's response check: one size for every
 *  200 is the site's catch-all page, not the file that was asked for. */
export function servedOf(requests: RequestSample[] = []): Served {
  const ok = requests.filter((r) => r.family && !NOISE.has(r.family) && r.status !== undefined && r.status >= 200 && r.status < 300);
  if (!ok.length) return { kind: "none" };
  if (ok.some((r) => !r.bytes)) return { kind: "unknown", rows: ok };
  const sizes = new Map<number, number>();
  for (const r of ok) sizes.set(r.bytes!, (sizes.get(r.bytes!) ?? 0) + 1);
  const paths = new Set(ok.map((r) => r.path)).size;
  if (sizes.size === 1 && paths >= 2) return { kind: "catchall", bytes: ok[0].bytes!, paths };
  const common = [...sizes.entries()].sort((a, b) => b[1] - a[1])[0][0];
  const odd = ok.filter((r) => paths < 2 || r.bytes !== common);
  return { kind: "check", rows: odd.length ? odd : ok };
}

const v4prefix = (ip: string) => (/^\d+\.\d+\.\d+\.\d+$/.test(ip) ? ip.split(".").slice(0, 3).join(".") : "");

function Block({ title, children, className }: { title: string; children: ReactNode; className?: string }) {
  return (
    <div className={cx("min-w-0", className)}>
      <h3 className="mb-2 text-[11px] font-semibold tracking-[0.08em] text-fg-3 uppercase">{title}</h3>
      {children}
    </div>
  );
}

function Distinct({ items, mono, empty }: { items: [string, number][]; mono?: boolean; empty: string }) {
  if (!items.length) return <p className="text-[12.5px] text-fg-3">{empty}</p>;
  return (
    <ul className="space-y-1">
      {items.slice(0, 5).map(([k, v]) => (
        <li key={k} className="flex items-baseline gap-2 text-[12.5px]">
          <span className={cx("min-w-0 flex-1 truncate text-fg-2", mono && "font-mono text-[11.5px]")} title={k}>{k}</span>
          <span className="shrink-0 text-[11.5px] text-fg-3 tabular-nums">×{n(v)}</span>
        </li>
      ))}
      {items.length > 5 && <li className="text-[11.5px] text-fg-3">+{items.length - 5} more</li>}
    </ul>
  );
}

const tally = (rows: RequestSample[], key: (r: RequestSample) => string | undefined) => {
  const m = new Map<string, number>();
  for (const r of rows) { const k = key(r); if (k) m.set(k, (m.get(k) ?? 0) + (r.count || 1)); }
  return [...m.entries()].sort((a, b) => b[1] - a[1]);
};

/** Everything Veyl knows about the source behind an incident, on one screen. */
export function AttackerDossier({ inc }: { inc: Incident }) {
  const c = useConsole();
  const reqs = inc.requests ?? [];
  const hit = stagesOf(inc);
  const depth = hit.findLastIndex((h) => h.length > 0);
  const matched = Object.values(inc.families).reduce((a, b) => a + b, 0);
  const span = Math.max(0, new Date(inc.lastSeen).getTime() - new Date(inc.firstSeen).getTime());
  const perMin = span > 60_000 ? matched / (span / 60_000) : matched;
  const served = servedOf(reqs);
  const uas = tally(reqs, (r) => r.userAgent || "(none sent)");
  const ja4 = tally(reqs, (r) => r.ja4);
  const tools = tally(reqs, (r) => (r.tool && r.tool !== "no_ua" ? r.tool : undefined));
  const payloads = tally(reqs, (r) => (r.payload ? payloadLabel[r.payload] ?? r.payload : undefined));
  const methods = tally(reqs, (r) => r.method);
  const paths = tally(reqs.filter((r) => r.family && !NOISE.has(r.family)), (r) => r.path);
  const pathInfo = new Map(reqs.map((r) => [r.path, r]));
  const prefix = v4prefix(inc.source);
  const linked = c.incidents.filter((o) => o.id !== inc.id && !o.crawler).map((o) => {
    const why: string[] = [];
    if (inc.campaignId && o.campaignId === inc.campaignId) why.push("same campaign");
    if (prefix && v4prefix(o.source) === prefix) why.push(`same ${prefix}.0/24`);
    if (inc.origin?.asn && o.origin?.asn === inc.origin.asn) why.push("same network");
    return { o, why };
  }).filter((x) => x.why.length).sort((a, b) => b.why.length - a.why.length || b.o.score - a.o.score);

  return (
    <section aria-labelledby="dossier" className="mb-3 rounded-[14px] ring-1 ring-line-2">
      <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-line px-4 py-3">
        <h2 id="dossier" className="text-[15px] font-semibold">Attacker profile</h2>
        <p className="text-[12px] text-fg-3">Everything Veyl saw from {inc.source}</p>
      </div>

      {/* Kill chain progress */}
      <div className="border-b border-line px-4 py-3">
        <div className="grid grid-cols-4 gap-1.5" aria-label={depth >= 0 ? `Reached ${STAGES[depth].name}` : "No stage reached"}>
          {STAGES.map((s, si) => (
            <div key={s.key} className="min-w-0">
              <div className={cx("h-1.5 rounded-full", hit[si].length ? "" : "bg-[var(--line)]")} style={hit[si].length ? { background: `color-mix(in oklab, var(--data-high) ${45 + si * 18}%, var(--data-veyl))` } : undefined} />
              <p className={cx("mt-1.5 truncate text-[12px] font-medium", hit[si].length ? "text-fg" : "text-fg-3")}>{s.name}</p>
              <p className="truncate text-[11.5px] text-fg-3" title={hit[si].map((k) => s.techniques[k].plain).join(", ")}>{hit[si].length ? hit[si].map((k) => s.techniques[k].plain).filter((v, i, a) => a.indexOf(v) === i).join(", ") : "Not seen"}</p>
            </div>
          ))}
        </div>
      </div>

      <div className="grid gap-x-6 gap-y-5 p-4 md:grid-cols-2 xl:grid-cols-3">
        <Block title="Did it get anything?">
          {!reqs.length ? (
            <p className="text-[13px] text-fg-2"><span className="mr-1.5 inline-block size-2 rounded-full bg-[var(--fg-3)]" />Unknown. Response codes come from the Log Drain; turn it on to see what each request got back.</p>
          ) : served.kind === "none" ? (
            <p className="text-[13px] text-fg-2"><span className="mr-1.5 inline-block size-2 rounded-full bg-veyl" />Nothing. Every attack request was refused, missing or blocked.</p>
          ) : served.kind === "catchall" ? (
            <p className="text-[13px] text-fg-2"><span className="mr-1.5 inline-block size-2 rounded-full bg-veyl" />Probably not. All {served.paths} attack paths that got a 200 returned the same {n(served.bytes)}-byte page: your site&apos;s catch-all page, not the files it asked for.</p>
          ) : (
            <>
              <p className="text-[13px] text-ember"><span className="mr-1.5 inline-block size-2 rounded-full bg-ember" />{served.kind === "check" ? "Check these: they returned something different." : "These got a 200. Check what your site serves there."}</p>
              <ul className="mt-2 space-y-1">
                {served.rows.slice(0, 5).map((r, i) => (
                  <li key={r.path + i} className="flex items-center gap-2 text-[12px]"><StatusChip status={r.status} /><span className="min-w-0 flex-1 truncate font-mono text-fg" title={r.path}>{r.path}</span>{r.bytes ? <span className="shrink-0 text-fg-3 tabular-nums">{n(r.bytes)} B</span> : null}</li>
                ))}
              </ul>
            </>
          )}
        </Block>

        <Block title="Activity">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-[12.5px]">
            <div><dt className="text-fg-3">Active for</dt><dd className="text-[15px] font-semibold">{span < 60_000 ? "under a minute" : dur(span * 1e6)}</dd></div>
            <div><dt className="text-fg-3">Suspicious requests</dt><dd className="text-[15px] font-semibold tabular-nums">{n(matched)}</dd></div>
            <div><dt className="text-fg-3">Pace</dt><dd className="font-medium tabular-nums">{perMin >= 1 ? `${perMin.toFixed(perMin < 10 ? 1 : 0)} / min` : `${Math.max(1, Math.round(perMin * 60))} / hour`}</dd></div>
            <div><dt className="text-fg-3">Methods</dt><dd className="truncate font-mono text-[11.5px]">{methods.map(([m]) => m).join(" ") || "—"}</dd></div>
          </dl>
          {inc.signals.some((s) => s.id === "returning") && <Badge tone="high" className="mt-2">Came back after being caught before</Badge>}
        </Block>

        <Block title="Fingerprint">
          <p className="mb-1 text-[11.5px] text-fg-3">User agents</p>
          <Distinct items={uas} mono empty="Needs the Log Drain." />
          {ja4.length > 0 && (<><p className="mt-2 mb-1 text-[11.5px] text-fg-3">TLS fingerprints (JA4)</p><Distinct items={ja4} mono empty="" /></>)}
          {(tools.length > 0 || payloads.length > 0) && (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {tools.map(([t]) => <Badge key={t} tone="high">{t}</Badge>)}
              {payloads.map(([p]) => <Badge key={p} tone="outline">{p}</Badge>)}
            </div>
          )}
        </Block>

        <Block title="What it asked for" className="md:col-span-2">
          {paths.length ? (
            <ul className="divide-y divide-line">
              {paths.slice(0, 8).map(([p, v]) => {
                const r = pathInfo.get(p);
                return (
                  <li key={p} className="flex items-center gap-2 py-1.5 text-[12.5px]">
                    <StatusChip status={r?.status} />
                    <span className="min-w-0 flex-1 truncate font-mono text-[12px] text-fg" title={p}>{p}</span>
                    {r?.family && <span className="hidden shrink-0 text-[11.5px] text-fg-3 sm:block">{r.sig ?? fam(r.family)}</span>}
                    <span className="w-10 shrink-0 text-right text-[11.5px] text-fg-3 tabular-nums">×{n(v)}</span>
                  </li>
                );
              })}
              {paths.length > 8 && <li className="pt-1.5 text-[11.5px] text-fg-3">+{paths.length - 8} more paths in the request samples below</li>}
            </ul>
          ) : (
            <ul className="flex flex-wrap gap-1.5">{Object.entries(inc.families).sort((a, b) => b[1] - a[1]).map(([f, v]) => <li key={f}><Badge tone="outline">{fam(f)} · {n(v)}</Badge></li>)}</ul>
          )}
        </Block>

        <Block title={`Linked attackers${linked.length ? ` (${linked.length})` : ""}`}>
          {linked.length ? (
            <ul className="space-y-1.5">
              {linked.slice(0, 6).map(({ o, why }) => (
                <li key={o.id}>
                  <Link href={`${c.base}/incidents/${o.id}`} className="flex items-center gap-2 text-[12.5px] hover:underline">
                    <CountryChip cc={o.origin?.country} />
                    <span className="font-mono text-[12px]">{o.source}</span>
                    <span className="min-w-0 flex-1 truncate text-[11.5px] text-fg-3">{why.join(" · ")}</span>
                  </Link>
                </li>
              ))}
            </ul>
          ) : <p className="text-[12.5px] text-fg-3">No other source shares its campaign, network or /24.</p>}
          {inc.origin && <OriginInline origin={inc.origin} className="mt-3 flex" />}
        </Block>
      </div>
    </section>
  );
}
