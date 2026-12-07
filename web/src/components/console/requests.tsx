"use client";

import { TriangleAlert } from "@/components/brand/icons";
import { Badge, Panel, cx } from "@/components/ui/primitives";
import { fam, outcomeLabel, time } from "@/lib/format";
import type { Observation, RequestSample } from "@/lib/types";

/**
 * A probe for a secret or source file that got a 2xx may mean the file is public. Apps that answer
 * every path with 200 (catch-all rewrites) also trigger this, so it asks for a check, not a verdict.
 */
export function servedSecret(r: { status?: number; family?: string; outcome?: string }) {
  return !!r.status && r.status >= 200 && r.status < 300 && (r.family === "secrets" || r.family === "source_disclosure") && r.outcome !== "denied";
}

export function StatusChip({ status }: { status?: number }) {
  if (!status) return null;
  const tone = status < 300 ? "text-ember ring-ember/30" : status < 400 ? "text-fg-2 ring-line-2" : "text-fg-3 ring-line-2";
  return <span className={cx("tabular inline-flex h-5 items-center rounded-md px-1.5 font-mono text-[11px] ring-1", tone)}>{status}</span>;
}

/** Banner for paths that may be exposed. Rendered only when there is something to check. */
export function ExposedAlert({ items }: { items: { path: string; host?: string; status?: number }[] }) {
  const paths = [...new Map(items.map((i) => [i.path, i])).values()].slice(0, 5);
  if (paths.length === 0) return null;
  return (
    <div role="alert" className="flex gap-3 rounded-2xl bg-ember/10 p-4 ring-1 ring-ember/30">
      <TriangleAlert className="mt-0.5 size-4 shrink-0 text-ember" />
      <div className="min-w-0 text-[12.5px] leading-relaxed">
        <p className="font-medium text-fg">A probe for a sensitive file got a success response</p>
        <p className="mt-0.5 text-fg-2">Open these on your site. If the file loads, it is public: remove it and rotate any keys in it. If you see your normal page, your app answers every path with 200 and nothing leaked.</p>
        <ul className="mt-2 flex flex-wrap gap-1.5">
          {paths.map((p) => <li key={p.path} className="rounded-md bg-ember/10 px-2 py-0.5 font-mono text-[11.5px] text-fg">{p.host ? p.host : ""}{p.path} <span className="text-ember">{p.status}</span></li>)}
        </ul>
      </div>
    </div>
  );
}

export function exposedFrom(feed: Observation[], requests: RequestSample[] = []) {
  return [
    ...feed.filter((o) => o.path && servedSecret(o)).map((o) => ({ path: o.path!, host: o.host, status: o.status })),
    ...requests.filter(servedSecret).map((r) => ({ path: r.path, status: r.status })),
  ];
}

const payloadLabel: Record<string, string> = { sqli: "SQLi", xss: "XSS", ssti: "template injection", jndi: "Log4Shell", ssrf: "SSRF", traversal: "path traversal", rce: "command injection" };

/** The requests behind an incident, newest first. Only present when the Log Drain is on. */
export function RequestsPanel({ requests }: { requests?: RequestSample[] }) {
  if (!requests?.length) return null;
  const rows = [...requests].reverse();
  return (
    <Panel title="Requests" sub="Firewall-tagged requests from this source, from the Log Drain. Query strings are never stored.">
      <ExposedAlert items={exposedFrom([], requests)} />
      <div className="-mx-1 mt-2 overflow-x-auto">
        <table className="w-full min-w-[560px] text-left text-[12.5px]">
          <thead className="text-[11px] text-fg-3">
            <tr><th className="px-1 py-1.5 font-normal">Time</th><th className="px-1 font-normal">Request</th><th className="px-1 font-normal">Status</th><th className="px-1 font-normal">Firewall</th><th className="px-1 font-normal">User agent</th></tr>
          </thead>
          <tbody className="divide-y divide-line">
            {rows.map((r, i) => (
              <tr key={`${r.at}-${r.path}-${i}`} className={cx(servedSecret(r) && "bg-ember/5")}>
                <td className="tabular px-1 py-2 font-mono text-[11px] text-fg-3">{time(r.at, { hour: "2-digit", minute: "2-digit", second: "2-digit" })}</td>
                <td className="max-w-[260px] px-1"><span className="mr-1.5 font-mono text-[11px] text-fg-3">{r.method}</span><span className="break-all font-mono text-fg">{r.path}</span>{r.count > 1 && <span className="ml-1.5 text-fg-3">×{r.count}</span>}{r.family && <span className="ml-2 text-[11px] text-fg-3" title={r.sig}>{r.sig ?? fam(r.family)}</span>}{r.payload && <span className="ml-2 text-[11px] text-ember">{payloadLabel[r.payload] ?? r.payload} payload</span>}</td>
                <td className="px-1"><StatusChip status={r.status} /></td>
                <td className="px-1"><Badge tone={["denied", "challenged", "rate_limited"].includes(r.outcome) ? "vercel" : "veyl"}>{outcomeLabel[r.outcome]}</Badge></td>
                <td className="max-w-[220px] truncate px-1 text-[11.5px] text-fg-3" title={r.userAgent}>{r.tool && r.tool !== "no_ua" && <span className="mr-1.5 font-medium text-fg-2">{r.tool}</span>}{r.userAgent || "none sent"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}
