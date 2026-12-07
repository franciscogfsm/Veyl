"use client";

import { DeltaFlow } from "@/components/charts/charts";
import { Loading, PageHeader } from "@/components/console/common";
import { deltaFlows } from "@/components/console/screens/overview";
import { Num, Panel, Stat } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { n } from "@/lib/format";

export function Delta() {
  const c = useConsole();
  if (!c.ready || !c.delta) return <Loading />;
  const d = c.delta;
  const { total, flows } = deltaFlows(d);
  const missed = flows.find((f) => f.key === "additional")!.value + flows.find((f) => f.key === "partial")!.value;
  const rows: [string, number][] = [
    ["Mitigated by Vercel system rules", d.firewall.systemMitigated],
    ["Mitigated by your firewall rules", d.firewall.customerMitigated],
    ["Allowed and observed by Veyl", d.firewall.sensorObserved],
    ["Mitigated by Veyl rules", d.firewall.veylMitigated],
  ];
  const score = c.demo?.score.shadow;
  return (
    <>
      <PageHeader title="Protection Delta" />
      <div className="grid grid-cols-2 gap-x-4 gap-y-2 border-t border-line pt-3 sm:flex sm:flex-wrap sm:gap-x-8">
        <Stat label="Missed or partially stopped" value={missed} tone="veyl" />
        <Stat label="Shadow decisions" value={d.shadowWouldMitigate} />
        <Stat label="Redundant decisions" value={d.shadowRedundant} />
        {d.precision === null ? (
          <p className="self-center text-[12px] text-fg-3">Precision needs 20 reviews</p>
        ) : (
          <Stat label={`Precision (${n(d.precisionSample)} reviews)`} value={d.precision * 100} format={(value) => `${Math.round(value)}%`} />
        )}
      </div>
      <div className="mt-3 grid items-start gap-x-6 gap-y-3 lg:grid-cols-12">
        <Panel className="lg:col-span-7" title="Source outcomes" sub={`≥ ${n(d.shadowAllowedAfter)} matched requests allowed after a would-be block`}>
          <DeltaFlow total={total} totalLabel="Suspicious sources" flows={flows} height={184} />
        </Panel>
        <Panel className="lg:col-span-5" title="Matched requests">
          <table className="w-full table-fixed text-[13px]">
            <tbody className="divide-y divide-line">
              {rows.map(([label, count]) => (
                <tr key={label}>
                  <th scope="row" className="py-1.5 pr-3 text-left font-normal">{label}</th>
                  <td className="tabular w-20 py-1.5 text-right text-[14px] font-medium"><Num value={count} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      </div>
      {score && (
        <Panel className="mt-2" title="Simulation ground truth">
          <div className="grid grid-cols-2 gap-x-4 gap-y-2 sm:flex sm:flex-wrap sm:gap-x-8">
            <Stat label="Threat actors" value={score.Positives} />
            <Stat label="Fully stopped by Vercel" value={score.VercelAloneFull} />
            <Stat label="Vercel + Veyl" value={score.VercelPlusVeyl} tone="veyl" />
            <Stat label="Benign sources flagged" value={score.FP} />
          </div>
        </Panel>
      )}
      <details className="mt-2 border-t border-line text-[12px] text-fg-3">
        <summary className="cursor-pointer py-2 font-medium">Measurement notes</summary>
        <ul className="list-disc space-y-1 pb-2 pl-4">
          {d.notes.map((note) => <li key={note}>{note}</li>)}
          <li>Counts reflect observed outcomes for individual requests.</li>
          {score && <li>Missed in simulation: {(score.MissedKinds ?? []).join(", ").replaceAll("_", " ") || "none"}.</li>}
        </ul>
      </details>
    </>
  );
}
