"use client";

import { Info } from "@/components/brand/icons";
import { DeltaFlow } from "@/components/charts/charts";
import { Loading, PageHeader } from "@/components/console/common";
import { deltaFlows } from "@/components/console/screens/overview";
import { Badge, Glass, Num, Panel, Stat } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { n } from "@/lib/format";

export function Delta() {
  const c = useConsole();
  if (!c.ready || !c.delta) return <Loading />;
  const d = c.delta;
  const { total, flows } = deltaFlows(d);
  const missed = flows.find((f) => f.key === "additional")!.value + flows.find((f) => f.key === "partial")!.value;
  const rows: [string, number, string][] = [
    ["Mitigated by Vercel system protection", d.firewall.systemMitigated, "DDoS mitigation and other system rules. Attributed to Vercel."],
    ["Mitigated by your existing rules", d.firewall.customerMitigated, "Your custom rules. Attributed to your configuration."],
    ["Allowed, made visible by Veyl sensors", d.firewall.sensorObserved, "Log-only matches. Allowed by your firewall. This is the slice Vercel alone does not surface per source."],
    ["Mitigated by Veyl-owned rules", d.firewall.veylMitigated, "Only non-zero when a Veyl rule or guard actually denied traffic."],
  ];
  const score = c.demo?.score.shadow;
  return (
    <>
      <PageHeader
        title="Protection Delta"
        description="What did Veyl detect that your existing firewall missed? Every number here is attributed to whoever actually acted. Requests Vercel already stopped are never counted as Veyl's."
      />
      <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-[1.6fr_1fr_1fr_1fr]">
        <Glass className="col-span-2 p-4 sm:p-5 lg:col-span-1">
          <p className="text-[12px] text-fg-3">Threats your firewall did not fully stop</p>
          <p className="mt-1 text-[34px] leading-none font-semibold tracking-[-0.04em] text-veyl"><Num value={missed} /></p>
          <p className="mt-2 text-[12px] leading-relaxed text-fg-3">
            Medium or high confidence, allowed at least in part. {d.shadowWouldMitigate} crossed Veyl&apos;s threshold in Shadow Mode.
          </p>
        </Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Shadow decisions" value={d.shadowWouldMitigate} hint="Veyl would have acted" /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Redundant" value={d.shadowRedundant} hint="Vercel was already mitigating" /></Glass>
        <Glass className="col-span-2 p-4 sm:col-span-1 sm:p-5">
          <p className="text-[12px] text-fg-3">Reviewed precision</p>
          <p className="mt-1 text-[22px] font-semibold tracking-[-0.03em] sm:text-[26px]">{d.precision === null ? "—" : `${Math.round(d.precision * 100)}%`}</p>
          <p className="mt-1 text-[12px] text-fg-3">{d.precision === null ? <Badge tone="muted">needs ≥ 20 labels</Badge> : `n = ${d.precisionSample}`}</p>
        </Glass>
      </div>
      <Panel className="mt-4" title="Where suspicious sources ended up" sub={`≥ ${n(d.shadowAllowedAfter)} matched requests were allowed after Veyl would have blocked`}>
        <DeltaFlow total={total} totalLabel="Suspicious sources" flows={flows} height={220} />
      </Panel>
      <div className="mt-4 grid gap-4 xl:grid-cols-[1.4fr_1fr]">
        <Panel title="Request attribution" sub="Requests that matched a firewall policy or a Veyl sensor">
          <table className="w-full text-[13px]">
            <tbody className="divide-y divide-line">
              {rows.map(([k, v, why]) => (
                <tr key={k}>
                  <td className="py-3 pr-4">
                    <p className="text-fg">{k}</p>
                    <p className="mt-0.5 text-[12px] text-fg-3">{why}</p>
                  </td>
                  <td className="tabular py-3 text-right text-[15px] font-medium"><Num value={v} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
        <Panel title="How to read this" sub="Conservative by construction">
          <ul className="space-y-3 text-[13px] leading-relaxed text-fg-2">
            {d.notes.map((note) => (
              <li key={note} className="flex gap-2.5"><Info className="mt-0.5 size-3.5 shrink-0 text-fg-3" />{note}</li>
            ))}
            <li className="flex gap-2.5"><Info className="mt-0.5 size-3.5 shrink-0 text-fg-3" />A single deny does not mean later requests were blocked. Only observed outcomes are counted.</li>
          </ul>
        </Panel>
      </div>
      {score && (
        <Panel className="mt-4" title="Ground truth for this synthetic scenario" sub="Only available in simulation. Production telemetry has no ground truth, so Veyl never shows recall for real projects.">
          <div className="grid grid-cols-2 gap-6 text-[13px] sm:grid-cols-4">
            <div><p className="text-fg-3">Threat actors in scenario</p><p className="mt-1 text-[22px] font-semibold tabular">{score.Positives}</p></div>
            <div><p className="text-fg-3">Fully stopped by Vercel alone</p><p className="mt-1 text-[22px] font-semibold tabular text-vercel">{score.VercelAloneFull}</p></div>
            <div><p className="text-fg-3">Vercel + Veyl</p><p className="mt-1 text-[22px] font-semibold tabular text-veyl">{score.VercelPlusVeyl}</p></div>
            <div><p className="text-fg-3">Benign sources flagged</p><p className="mt-1 text-[22px] font-semibold tabular">{score.FP}</p></div>
          </div>
          <p className="mt-4 text-[12.5px] text-fg-3">Missed: {(score.MissedKinds ?? []).join(", ").replaceAll("_", " ") || "none"}. A low-and-slow prober that touches one family every 20 minutes stays below the high-confidence threshold by design. See the benchmark suite for multi-seed results.</p>
        </Panel>
      )}
    </>
  );
}
