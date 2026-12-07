"use client";

import { Eye } from "@/components/brand/icons";
import Link from "next/link";
import { Loading, PageHeader } from "@/components/console/common";
import { LabelControl } from "@/components/console/screens/incidents";
import { Badge, ButtonLink, Empty, Glass, Panel, Stat } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { dateTime, n } from "@/lib/format";

export function Shadow() {
  const c = useConsole();
  if (!c.ready || !c.delta) return <Loading />;
  const decisions = c.incidents.filter((i) => i.shadow);
  const reviewed = c.incidents.filter((i) => i.label);
  const fp = reviewed.filter((i) => i.label === "legitimate" && i.shadow).length;
  const d = c.delta;
  return (
    <>
      <PageHeader
        title="Shadow Mode"
        description="Veyl runs the full detection pipeline and records what it would have done. No request was blocked and no rule was changed. Review decisions, label them, and enforce only when the evidence earns it."
        eyebrow={<Badge tone="outline" dot>{c.project?.mode === "shadow" ? "Active: nothing is enforced" : `Project is in ${c.project?.mode} mode`}</Badge>}
        actions={c.project?.mode === "shadow" && <ButtonLink href={c.base + "/mitigations"}>Review enforcement options</ButtonLink>}
      />
      <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-3 xl:grid-cols-5">
        <Glass className="p-4 sm:p-5"><Stat label="Would have mitigated" value={d.shadowWouldMitigate} tone="veyl" /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Redundant, suppressed" value={d.shadowRedundant} hint="Vercel was already mitigating" /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Allowed after decision" value={d.shadowAllowedAfter} hint="Lower bound, sensor-matched only" /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Reviewed" value={reviewed.length} hint={`${c.incidents.length - reviewed.length} unreviewed`} /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Reviewed false positives" value={fp} tone={fp ? "high" : undefined} hint={d.precision === null ? "Precision shown after 20 reviews" : `Precision ${Math.round(d.precision * 100)}%`} /></Glass>
      </div>
      <div className="mt-4 grid items-start gap-4 2xl:grid-cols-12">
      <Panel className="2xl:col-span-8" title="Hypothetical decisions" sub="Each row was computed by the engine at the time shown. Your firewall's outcome is shown next to it, so redundant actions are visible.">
        {decisions.length === 0 ? (
          <Empty icon={<Eye className="size-5" />} title="No decisions yet" body="Veyl records a Shadow decision only when a source reaches high confidence from independent evidence and the firewall let its activity through." />
        ) : (
          <div className="-mx-4 overflow-x-auto sm:-mx-5">
            <table className="w-full min-w-[860px] text-[13px]">
              <thead>
                <tr className="text-left text-[11px] tracking-[0.08em] text-fg-3 uppercase">
                  <th className="px-5 py-2.5 font-medium">Source</th>
                  <th className="px-3 py-2.5 font-medium">Decided</th>
                  <th className="px-3 py-2.5 font-medium">Would do</th>
                  <th className="px-3 py-2.5 font-medium">Additional?</th>
                  <th className="px-3 py-2.5 text-right font-medium">Allowed after</th>
                  <th className="px-5 py-2.5 font-medium">Review</th>
                </tr>
              </thead>
              <tbody>
                {decisions.map((i) => (
                  <tr key={i.id} className="border-t border-line">
                    <td className="px-5 py-3"><Link href={`${c.base}/incidents/${i.id}`} className="font-mono text-[12px] hover:underline">{i.source}</Link></td>
                    <td className="px-3 py-3 text-[12px] text-fg-3">{dateTime(i.shadow!.decidedAt)}</td>
                    <td className="px-3 py-3 text-fg-2">{i.shadow!.action} · {i.shadow!.ttl} · single IP</td>
                    <td className="px-3 py-3">{i.shadow!.additional ? <Badge tone="veyl">Yes, firewall allowed it</Badge> : <Badge tone="vercel">No, Vercel handled it</Badge>}</td>
                    <td className="tabular px-3 py-3 text-right">≥ {n(i.shadow!.allowedAfter)}</td>
                    <td className="px-5 py-3"><LabelControl inc={i} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <div className="grid gap-4 lg:grid-cols-2 2xl:col-span-4 2xl:grid-cols-1">
        <Panel title="Native log-only evaluation" sub="Sensors are Vercel custom rules with the log action. They never change how a request is handled.">
          <p className="text-[13px] leading-relaxed text-fg-2">Every promotable sensor is also a dry run of a blocking rule. If Shadow Mode shows that a family only ever matched malicious sources, you can promote it to a native guard. Vercel then denies matching requests and blocks the source for a fixed period with a persistent action, and the block expires on its own even if Veyl is offline.</p>
          <ButtonLink href={c.base + "/policies"} className="mt-3">See guard readiness</ButtonLink>
        </Panel>
        <Panel title="How labels are used" sub="Calibration, not training">
          <ul className="space-y-2 text-[13px] leading-relaxed text-fg-2">
            <li><b className="font-medium text-fg">Legitimate</b> suppresses recommendations for that source for 30 days and blocks guard promotion for its families.</li>
            <li><b className="font-medium text-fg">Malicious</b> and <b className="font-medium text-fg">legitimate</b> labels on Shadow decisions feed the reviewed-precision figure.</li>
            <li>Veyl shows no precision figure until at least 20 decisions are reviewed. Recall cannot be measured in production at all.</li>
          </ul>
        </Panel>
      </div>
      </div>
    </>
  );
}
