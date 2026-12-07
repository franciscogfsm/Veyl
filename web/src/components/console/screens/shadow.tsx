"use client";

import Link from "next/link";
import { Loading } from "@/components/console/common";
import { LabelControl } from "@/components/console/screens/incidents";
import { cx } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { dateTime, n } from "@/lib/format";

/** The one question Shadow Mode answers: would Veyl have blocked someone it shouldn't? */
function Verdict({ would, unreviewed, fp }: { would: number; unreviewed: number; fp: number }) {
  const [tone, title, body] =
    would === 0 ? ["neutral", "Nothing would have been blocked yet", "Keep Shadow Mode on while real traffic comes in. Veyl lists every IP it would block here."]
    : fp > 0 ? ["bad", `${fp} of ${would} would-be blocks hit a normal visitor`, "Add those IPs to the allowlist (Settings) and keep testing before you let Veyl act."]
    : unreviewed > 0 ? ["neutral", `${unreviewed} of ${would} proposed blocks to review`, "Use the review controls below to label each source."]
    : ["good", `None of the ${would} IPs Veyl would have blocked was a normal visitor`, "Veyl is ready. Switch to Ask me first, or to Automatic."];
  return (
    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
      <p className={`text-[14px] font-semibold ${tone === "good" ? "text-veyl" : tone === "bad" ? "text-ember" : "text-fg"}`}>{title}</p>
      <p className="max-w-[85ch] text-[13px] text-fg-2">{body}</p>
    </div>
  );
}

export function Shadow() {
  const c = useConsole();
  if (!c.ready || !c.delta) return <Loading />;
  const decisions = c.incidents.filter((i) => i.shadow);
  const reviewed = c.incidents.filter((i) => i.label);
  const fp = reviewed.filter((i) => i.label === "legitimate" && i.shadow).length;
  const d = c.delta;
  const metrics = [
    { label: "Would mitigate", value: d.shadowWouldMitigate, tone: "text-veyl" },
    { label: "Redundant", value: d.shadowRedundant, hint: "Already mitigated by Vercel" },
    { label: "Allowed after decision", value: d.shadowAllowedAfter, hint: "Lower bound, sensor-matched only" },
    { label: "Reviewed", value: reviewed.length, hint: `${c.incidents.length - reviewed.length} unreviewed` },
    { label: "False positives", value: fp, tone: fp > 0 && "text-ember", hint: d.precision === null ? "Precision after 20 reviews" : `Precision ${Math.round(d.precision * 100)}%` },
  ];
  return (
    <>
      <header className="mb-3 space-y-1">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h1 className="text-[22px] leading-tight font-semibold tracking-tight">Test results</h1>
          {c.project && <span className="text-[12px] text-fg-3">{c.project.mode === "shadow" ? "Shadow Mode · preview only" : `Current mode: ${c.project.mode}`}</span>}
          <Link href={c.base + "/mitigations"} className="ml-auto py-1 text-[13px] font-medium underline underline-offset-4">Choose a mode</Link>
        </div>
        <Verdict would={decisions.length} unreviewed={decisions.filter((i) => !i.label).length} fp={fp} />
      </header>
      <dl className="grid grid-cols-2 gap-x-5 gap-y-2 border-y border-line py-2.5 sm:grid-cols-3 xl:grid-cols-5">
        {metrics.map(({ label, value, hint, tone }) => (
          <div key={label} className="flex flex-wrap items-baseline gap-x-2">
            <dt className="text-[12px] text-fg-2">{label}</dt>
            <dd className={cx("text-[17px] leading-tight font-semibold tabular-nums", tone)}>{n(value)}</dd>
            {hint && <dd className="w-full text-[11.5px] leading-snug text-fg-3">{hint}</dd>}
          </div>
        ))}
      </dl>
      <section className="mt-3 min-w-0" aria-labelledby="shadow-decisions">
        <h2 id="shadow-decisions" className="text-[14px] font-semibold">Hypothetical decisions</h2>
        {decisions.length === 0 ? (
          <p className="border-t border-line py-4 text-[13px] text-fg-2">No decisions yet. Veyl records a Shadow decision when independent evidence gives it high confidence and the firewall allowed the activity.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[740px] text-[13px] [&_td]:px-2 [&_td]:py-1 [&_th]:px-2 [&_th]:py-1.5 [&_:is(td,th):first-child]:pl-0 [&_:is(td,th):last-child]:pr-0">
              <thead>
                <tr className="text-left text-[11px] tracking-[0.08em] text-fg-3 uppercase">
                  <th className="font-medium">Source</th>
                  <th className="font-medium">Decided</th>
                  <th className="font-medium">Would do</th>
                  <th className="font-medium">Firewall outcome</th>
                  <th className="text-right font-medium">Allowed after</th>
                  <th className="font-medium">Review</th>
                </tr>
              </thead>
              <tbody>
                {decisions.map((i) => (
                  <tr key={i.id} className="border-t border-line">
                    <td><Link href={`${c.base}/incidents/${i.id}`} className="font-mono text-[12px] hover:underline">{i.source}</Link></td>
                    <td className="text-[12px] text-fg-3">{dateTime(i.shadow!.decidedAt)}</td>
                    <td className="text-fg-2">{i.shadow!.action} · {i.shadow!.ttl} · single IP</td>
                    <td className={i.shadow!.additional ? "text-veyl" : "text-fg-3"}>{i.shadow!.additional ? "Firewall allowed it" : "Vercel handled it"}</td>
                    <td className="tabular text-right">≥ {n(i.shadow!.allowedAfter)}</td>
                    <td><LabelControl inc={i} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <details className="mt-3 border-t border-line">
        <summary className="cursor-pointer py-2 text-[13px] font-medium">How testing and reviews work</summary>
        <div className="grid gap-4 pb-3 lg:grid-cols-2">
        <section>
          <h2 className="mb-1 text-[14px] font-semibold">Native log-only evaluation</h2>
          <p className="mb-2 text-[13px] text-fg-3">Sensors are Vercel custom rules that log requests.</p>
          <p className="text-[13px] leading-relaxed text-fg-2">Every promotable sensor is also a dry run of a blocking rule. If Shadow Mode shows that a family only ever matched malicious sources, you can promote it to a native guard. Vercel then denies matching requests and blocks the source for a fixed period with a persistent action, and the block expires on its own even if Veyl is offline.</p>
          <Link href={c.base + "/policies"} className="mt-2 inline-block text-[13px] font-medium underline underline-offset-4">See guard readiness</Link>
        </section>
        <section>
          <h2 className="mb-2 text-[14px] font-semibold">How labels are used</h2>
          <ul className="space-y-2 text-[13px] leading-relaxed text-fg-2">
            <li><b className="font-medium text-fg">Legitimate</b> suppresses recommendations for that source for 30 days and blocks guard promotion for its families.</li>
            <li><b className="font-medium text-fg">Malicious</b> and <b className="font-medium text-fg">legitimate</b> labels on Shadow decisions feed the reviewed-precision figure.</li>
            <li>Veyl shows no precision figure until at least 20 decisions are reviewed. Recall cannot be measured in production at all.</li>
          </ul>
        </section>
        </div>
      </details>
    </>
  );
}
