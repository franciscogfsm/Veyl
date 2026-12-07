"use client";

import { Info } from "@/components/brand/icons";
import { DeltaFlow } from "@/components/charts/charts";
import { Loading, PageHeader } from "@/components/console/common";
import { deltaFlows } from "@/components/console/screens/overview";
import { Badge, Glass, Num, Panel } from "@/components/ui/primitives";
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
      <Glass className="overflow-hidden p-6 md:p-8">
        <div className="mb-6 flex flex-wrap items-end justify-between gap-6">
          <div>
            <p className="text-[12.5px] text-fg-3">Threats your firewall did not fully stop</p>
            <p className="mt-1 text-[56px] leading-none font-semibold tracking-[-0.05em] text-veyl"><Num value={missed} /></p>
            <p className="mt-2 max-w-md text-[13px] leading-relaxed text-fg-3">
              Sources with medium or high confidence whose activity was allowed, at least in part, by the existing firewall. {d.shadowWouldMitigate} of them crossed Veyl&apos;s mitigation threshold in Shadow Mode.
            </p>
          </div>
          <div className="grid grid-cols-2 gap-x-10 gap-y-3 text-[13px]">
            <span className="text-fg-3">Shadow decisions</span><span className="tabular text-right">{d.shadowWouldMitigate}</span>
            <span className="text-fg-3">Redundant (Vercel already mitigating)</span><span className="tabular text-right">{d.shadowRedundant}</span>
            <span className="text-fg-3">Matched requests allowed after decision</span><span className="tabular text-right">≥ {n(d.shadowAllowedAfter)}</span>
            <span className="text-fg-3">Reviewed precision</span><span className="text-right">{d.precision === null ? <Badge tone="muted">needs ≥ 20 labels</Badge> : `${Math.round(d.precision * 100)}% (n=${d.precisionSample})`}</span>
          </div>
        </div>
        <DeltaFlow total={total} totalLabel="Suspicious sources" flows={flows} height={320} />
      </Glass>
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
          <div className="grid gap-6 text-[13px] sm:grid-cols-4">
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
