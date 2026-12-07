"use client";

import { Badge, Panel } from "@/components/ui/primitives";
import { fam, outcomeLabel, time } from "@/lib/format";
import type { RequestSample } from "@/lib/types";

export function StatusChip({ status }: { status?: number }) {
  if (!status) return null;
  return <span className="tabular inline-flex h-5 items-center rounded-md px-1.5 font-mono text-[11px] text-fg-2 ring-1 ring-line-2">{status}</span>;
}

const payloadLabel: Record<string, string> = { sqli: "SQLi", xss: "XSS", ssti: "template injection", jndi: "Log4Shell", ssrf: "SSRF", traversal: "path traversal", rce: "command injection" };

/** The requests behind an incident, newest first. Only present when the Log Drain is on. */
export function RequestsPanel({ requests }: { requests?: RequestSample[] }) {
  if (!requests?.length) return null;
  const rows = [...requests].reverse();
  return (
    <Panel title="Requests" sub="Firewall-tagged requests from this source, from the Log Drain. Query strings are never stored.">
      <div className="-mx-1 mt-2 overflow-x-auto">
        <table className="w-full min-w-[560px] text-left text-[12.5px]">
          <thead className="text-[11px] text-fg-3">
            <tr><th className="px-1 py-1.5 font-normal">Time</th><th className="px-1 font-normal">Request</th><th className="px-1 font-normal">Status</th><th className="px-1 font-normal">Firewall</th><th className="px-1 font-normal">User agent</th></tr>
          </thead>
          <tbody className="divide-y divide-line">
            {rows.map((r, i) => (
              <tr key={`${r.at}-${r.path}-${i}`}>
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
