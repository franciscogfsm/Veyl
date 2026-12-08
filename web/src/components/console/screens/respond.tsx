"use client";

import { Check, Code2, ShieldCheck } from "@/components/brand/icons";
import { AnimatePresence, motion } from "motion/react";
import { useMemo, useState } from "react";
import Link from "next/link";
import { RangePicker, rangeFor, rangeQuery, useHistory, type Range } from "@/components/console/range";
import { Loading, PageHeader } from "@/components/console/common";
import { Badge, Button, Glass, Panel, cx } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { dateTime, fam } from "@/lib/format";
import type { Mitigation, Mode } from "@/lib/types";

const MODES: { id: Mode; title: string; body: string }[] = [
  { id: "shadow", title: "Test (Shadow)", body: "Preview who Veyl would block while all traffic continues as usual." },
  { id: "approval", title: "Ask me first", body: "Review and approve or reject each proposed block." },
  { id: "enforce", title: "Automatic", body: "Block high-confidence threats one IP at a time for 1 hour. Veyl spares allowlisted sources and verified search crawlers." },
];

const textAction = "min-h-9 text-[13px] font-medium underline-offset-4 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2";

export function ConfirmButton({ label, confirmLabel, onConfirm, variant = "danger", icon }: { label: string; confirmLabel: string; onConfirm: () => void; variant?: "danger" | "secondary" | "danger-text"; icon?: React.ReactNode }) {
  const [armed, setArmed] = useState(false);
  if (variant === "danger-text") {
    return armed ? (
      <span className="flex flex-wrap items-center gap-x-4">
        <button type="button" className={cx(textAction, "text-ember")} autoFocus onClick={() => { setArmed(false); onConfirm(); }}>{confirmLabel}</button>
        <button type="button" className={cx(textAction, "text-fg-2")} onClick={() => setArmed(false)}>Cancel</button>
      </span>
    ) : (
      <button type="button" className={cx(textAction, "text-ember")} onClick={() => setArmed(true)}>{label}</button>
    );
  }
  return armed ? (
    <span className="inline-flex items-center gap-1.5">
      <Button variant={variant} onClick={() => { setArmed(false); onConfirm(); }} autoFocus>{confirmLabel}</Button>
      <Button variant="ghost" onClick={() => setArmed(false)}>Cancel</Button>
    </span>
  ) : (
    <Button variant={variant} onClick={() => setArmed(true)}>{icon}{label}</Button>
  );
}

export function Mitigations() {
  const c = useConsole();
  if (!c.ready) return <Loading />;
  const mode = c.project?.mode ?? "shadow";
  const canWrite = !!c.project?.write_connection_id;
  const pending = c.mitigations.filter((m) => m.status === "proposed");
  const active = c.mitigations.filter((m) => m.status === "applied" || m.status === "approved");
  return (
    <>
      <PageHeader
        title="Protection mode"
        description="Review Test results before enabling temporary, reversible blocks."
        actions={c.killed ? (
          <div className="flex flex-wrap items-center gap-x-3">
            <span className="text-[13px] text-ember" role="status">Blocking paused</span>
            <button type="button" className={cx(textAction, "text-fg")} onClick={() => c.actions.release()}>Release kill switch</button>
          </div>
        ) : <ConfirmButton variant="danger-text" label="Kill switch" confirmLabel="Disable all Veyl blocking" onConfirm={() => c.actions.kill()} />}
      />
      <fieldset className="min-w-0 border-y border-line">
        <legend className="sr-only">Protection mode</legend>
        <div className="grid divide-y divide-line md:grid-cols-3 md:divide-x md:divide-y-0">
        {MODES.map((m) => {
          const on = mode === m.id;
          const disabled = (m.id !== "shadow" && !canWrite) || (c.killed && m.id !== "shadow");
          return (
            <label key={m.id} className={cx("flex min-w-0 items-start gap-3 px-3 py-2.5 transition-colors focus-within:outline-2 focus-within:-outline-offset-2 focus-within:outline-fg", on && "bg-accent-soft", disabled ? "cursor-not-allowed" : "cursor-pointer hover:bg-accent-soft")}>
              <input type="radio" name="protection-mode" checked={on} disabled={disabled} onChange={() => c.actions.setMode(m.id)} aria-labelledby={`mode-${m.id}-title`} aria-describedby={`mode-${m.id}-description`} className="mt-0.5 size-4 shrink-0 accent-fg" />
              <span className="min-w-0">
                <span id={`mode-${m.id}-title`} className="block text-[14px] font-semibold">{m.title}</span>
                <span id={`mode-${m.id}-description`} className="mt-1 block max-w-[42ch] text-[13px] leading-snug text-fg-2">
                  {m.body}
                  {m.id !== "shadow" && !canWrite && <span className="mt-1 block text-fg-3">Requires write authorization.</span>}
                </span>
              </span>
            </label>
          );
        })}
        </div>
      </fieldset>

      <div className="mt-4 grid gap-3 md:grid-cols-2">
          <Panel title="Pending approval" action={<span className="text-[13px] tabular-nums text-fg-3">{pending.length}</span>}>
            {pending.length === 0 ? (
              <p className="text-[13px] text-fg-3">
                {mode === "shadow" ? <>Preview proposed blocks in <a href={`${c.base}/shadow`} className="font-medium text-fg underline underline-offset-2">Test results</a>.</> : "No proposals waiting for approval."}
              </p>
            ) : (
              <ul className="divide-y divide-line">
                <AnimatePresence initial={false}>
                  {pending.map((m) => (
                    <motion.li key={m.id} layout exit={{ opacity: 0, height: 0 }} className="flex flex-wrap items-center gap-3 py-3">
                      <span className="font-mono text-[12.5px]">{m.source}</span>
                      <span className="min-w-0 flex-1 truncate text-[12.5px] text-fg-3">{m.reason}</span>
                      <Button size="sm" variant="primary" onClick={() => c.actions.approve(m.id)}>Approve</Button>
                      <Button size="sm" variant="ghost" onClick={() => c.actions.reject(m.id)}>Reject</Button>
                    </motion.li>
                  ))}
                </AnimatePresence>
              </ul>
            )}
          </Panel>
          <Panel title="Active mitigations" action={<span className="text-[13px] tabular-nums text-fg-3">{active.length}</span>}>
            {active.length === 0 ? (
              <p className="text-[13px] text-fg-3">No active IP blocks on this project.</p>
            ) : (
              <ul className="divide-y divide-line">
                {active.map((m) => (
                  <li key={m.id} className="flex flex-wrap items-center gap-3 py-3 text-[12.5px]">
                    <Badge tone="high" dot>deny</Badge>
                    <span className="font-mono">{m.source}</span>
                    <span className="text-fg-3">until {dateTime(m.expiresAt)}</span>
                    <span className="text-fg-3">by {m.actor}</span>
                    <Button size="sm" className="ml-auto" onClick={() => c.actions.rollback(m.id)}>Unblock</Button>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        <section aria-labelledby="safety-guards-title" className="mt-1 border-t border-line-2 pt-4 md:col-span-2">
          <h2 id="safety-guards-title" className="mb-3 flex items-center gap-2 text-[14px] font-semibold"><ShieldCheck className="size-4 text-fg-3" aria-hidden />Safety guards</h2>
          <ul className="grid gap-x-6 text-[13px] leading-snug sm:grid-cols-2 xl:grid-cols-4">
            {[
              ["Single public IP only", "Veyl excludes ranges and private, loopback, and reserved IPs."],
              ["Allowlist first", "Proposals and guard rules skip allowlisted sources."],
              ["Circuit breaker", "Human review after 20 new mitigations per project per hour."],
              ["Temporary blocks", "Blocks default to 1 hour. Reconciliation removes expired entries."],
              ["Shared firewall rule", "All blocked IPs share the veyl:enforce rule."],
              ["No duplicate mitigation", "Veyl skips sources Vercel is already mitigating."],
              ["During outages", "IP entries stay until Veyl reconciles. Guards expire in Vercel."],
            ].map(([k, v]) => (
              <li key={k} className="border-t border-line py-2.5">
                <p className="font-medium text-fg">{k}</p>
                <p className="mt-1 text-fg-3">{v}</p>
              </li>
            ))}
          </ul>
        </section>
        <BlockHistory />
      </div>
    </>
  );
}

const STATUS: Record<Mitigation["status"], string> = {
  proposed: "proposed", approved: "approved", applied: "blocking now", expired: "blocked, ended", rolled_back: "blocked, undone",
  rejected: "rejected", suppressed: "skipped",
};

/** Every block and proposal in a period, kept for a year, so you can look back at what Veyl did. */
function BlockHistory() {
  const c = useConsole();
  const [range, setRange] = useState<Range>(() => rangeFor("30d", c.now));
  const stored = range.key !== "30d" && c.kind === "live";
  const hist = useHistory<Mitigation[]>(stored ? `/api/v1/mitigations?${c.project ? `project=${encodeURIComponent(c.project.id)}&` : ""}${rangeQuery(range)}` : undefined);
  const rows = useMemo(() => {
    const all = stored ? hist.data ?? [] : c.mitigations;
    return range.key === "30d" || stored ? all : all.filter((m) => new Date(m.expiresAt) >= range.from && new Date(m.createdAt) < range.to);
  }, [stored, hist.data, c.mitigations, range]);
  const blocked = rows.filter((m) => m.appliedAt).length;
  return (
    <Panel
      className="md:col-span-2"
      title="History"
      sub={hist.loading ? "Loading…" : `${blocked} source${blocked === 1 ? "" : "s"} blocked, ${rows.length} decision${rows.length === 1 ? "" : "s"} in this period`}
      action={<RangePicker id="block-range" value={range} onChange={setRange} now={c.now} keys={["30d", "today", "yesterday", "7d", "month", "lastmonth", "year", "custom"]} />}
    >
      {hist.error && <p className="text-[12.5px] text-ember">Could not load this period: {hist.error}</p>}
      {!hist.loading && !hist.error && rows.length === 0 && <p className="text-[12.5px] text-fg-3">Nothing was blocked or proposed in this period.</p>}
      <ul className="space-y-1.5 text-[12.5px]">
        {rows.map((m) => (
          <li key={m.id} className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
            <span className="tabular w-40 shrink-0 text-fg-3">{dateTime(m.appliedAt ?? m.createdAt)}</span>
            <Badge tone={m.appliedAt ? "high" : "muted"}>{STATUS[m.status] ?? m.status}</Badge>
            {m.incidentId ? <Link href={`${c.base}/incidents/${m.incidentId}`} className="font-mono hover:underline">{m.source}</Link> : <span className="font-mono">{m.source}</span>}
            <span className="min-w-0 flex-1 truncate text-fg-3">{m.reason}</span>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

export function Policies() {
  const c = useConsole();
  const [openRule, setOpenRule] = useState<string | null>(null);
  const [dur, setDur] = useState("request");
  if (!c.ready) return <Loading />;
  const h = c.health;
  const used = h?.rulesUsed ?? 0;
  const limit = h?.ruleLimit ?? 40;
  const sensors = h?.sensorRules?.length ?? c.sensorRules.length;
  const customer = Math.max(0, used - sensors - (h?.enforceRule ? 1 : 0));
  const canWrite = !!c.project?.write_connection_id;
  const mode = c.project?.mode ?? "shadow";
  const blocking = c.guards.filter((g) => g.active);
  const allSensors = c.sensorRules.length > 0 && sensors >= c.sensorRules.length;
  const drain = h?.drain?.status === "enabled";
  return (
    <>
      <PageHeader title="Protection setup" description="Veyl sets everything up for you. You only choose the mode, under Mitigations." />
      {mode === "shadow" && blocking.length > 0 && (
        <div role="alert" className="mb-4 flex flex-wrap items-center gap-3 rounded-2xl bg-ember/10 p-4 ring-1 ring-ember/30">
          <p className="min-w-0 flex-1 text-[13px] text-fg-2"><span className="font-medium text-fg">Something is blocking while you test.</span> Shadow Mode should block nothing, but {blocking.length === 1 ? "one rule is" : `${blocking.length} rules are`} denying requests: {blocking.map((g) => g.title).join(", ")}.</p>
          <Button variant="primary" onClick={() => blocking.forEach((g) => c.actions.demoteGuard(g.family))}>Stop blocking</Button>
        </div>
      )}
      <Glass className="divide-y divide-line">
        <SetupRow ok={allSensors} title="Sensors" body={allSensors ? `All ${sensors} installed in your Vercel firewall. They only log, never block.` : canWrite ? `${sensors} of ${c.sensorRules.length} installed.` : "Not installed. Connect with write access to add them."} action={canWrite && !allSensors && <Button size="sm" variant="primary" onClick={() => c.actions.installSensors()}>Install</Button>} />
        <SetupRow ok={drain} title="Log Drain" body={drain ? "Streaming every request to Veyl in real time." : "Off. Without it Veyl misses most of what the sensors catch. Turn it on from the Overview."} />
        <SetupRow ok={!!h?.sensorRules?.includes("trap")} optional title="Decoys" body="Optional: one command adds a fake internal API that only attack bots and AI agents go looking for." action={<Link href={`${c.base}/decoys`}><Button size="sm">Set up decoys</Button></Link>} />
      </Glass>
      <details className="mt-4 rounded-2xl ring-1 ring-line">
        <summary className="cursor-pointer px-4 py-3 text-[13px] text-fg-3 hover:text-fg">Advanced: the rules in your Vercel firewall</summary>
        <div className="p-4 pt-0">
      <p className="mb-3 text-[12.5px] text-fg-3">Every rule Veyl owns is prefixed veyl: and lives in your Vercel firewall, where you can read, disable or delete it at any time. Veyl never edits any other rule.</p>
      <Glass className="p-5">
        <div className="mb-2 flex justify-between text-[12.5px]"><span className="text-fg-3">Custom rule capacity · {c.project?.plan ?? "pro"} plan</span><span className="tabular">{used} of {limit}</span></div>
        <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-line">
          <motion.div className="h-full bg-silver/70" initial={{ width: 0 }} animate={{ width: `${(customer / limit) * 100}%` }} />
          <motion.div className="h-full bg-veyl" initial={{ width: 0 }} animate={{ width: `${(sensors / limit) * 100}%` }} />
          {h?.enforceRule && <motion.div className="h-full bg-ember" initial={{ width: 0 }} animate={{ width: `${(1 / limit) * 100}%` }} />}
        </div>
        <div className="mt-2 flex gap-4 text-[11.5px] text-fg-3"><span>■ <span className="text-fg-2">{customer}</span> your rules</span><span className="text-veyl">■ <span className="text-fg-2">{sensors}</span> Veyl sensors</span>{h?.enforceRule && <span className="text-ember">■ <span className="text-fg-2">1</span> veyl:enforce</span>}</div>
      </Glass>

      <div className="mt-4 grid gap-4 xl:grid-cols-[1.2fr_1fr]">
        <Panel title="Sensor rules" sub="Action: log. Rule execution continues and requests are never changed." action={canWrite && <Button size="sm" onClick={() => c.actions.installSensors()}>Reconcile</Button>}>
          <ul className="divide-y divide-line">
            {c.sensorRules.map((r) => (
              <li key={r.name} className="py-2.5">
                <button className="flex w-full items-center gap-3 text-left" onClick={() => setOpenRule(openRule === r.name ? null : r.name)} aria-expanded={openRule === r.name}>
                  <Badge tone="outline">log</Badge>
                  <span className="font-mono text-[12.5px]">{r.name}</span>
                  <span className="ml-auto text-[12px] text-fg-3">{r.families.map(fam).join(", ")}</span>
                  <Code2 className="size-3.5 text-fg-3" />
                </button>
                <AnimatePresence>
                  {openRule === r.name && (
                    <motion.pre initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }} className="mt-2 max-h-72 overflow-auto rounded-xl bg-[color-mix(in_oklab,var(--bg)_70%,black)] p-3 font-mono text-[11px] leading-relaxed text-fg-2">
                      {JSON.stringify(r.rule, null, 2)}
                    </motion.pre>
                  )}
                </AnimatePresence>
              </li>
            ))}
          </ul>
        </Panel>
        <Panel title="Guards" sub="Native deny rules for high-precision probes. Your allowlist is always excluded. Guards that block the source for a while also spare verified search and AI crawlers.">
          <div className="mb-1 flex flex-wrap items-center gap-2 text-[12px] text-fg-3">
            Action
            {["request", "15m", "1h", "6h"].map((d) => (
              <button key={d} onClick={() => setDur(d)} aria-pressed={dur === d} className={cx("h-6 rounded-md px-2 font-mono", dur === d ? "bg-accent-soft text-fg" : "hover:text-fg-2")}>{d === "request" ? "deny request" : `block ${d}`}</button>
            ))}
          </div>
          <p className="mb-3 text-[11.5px] leading-relaxed text-fg-3">
            {dur === "request"
              ? "Recommended. Denies the probe request only. A crawler that follows a spam link to /.env is never banned, so SEO and AI visibility are unaffected."
              : `Also blocks the source for ${dur} (native persistent action). Any unverified crawler that follows one spam link is banned from the whole site for that long. In Veyl's scenario suite this harmed hundreds of benign crawlers without improving detection.`}
          </p>
          <ul className="space-y-3">
            {c.guards.map((g) => (
              <li key={g.family} className="rounded-xl p-3.5 ring-1 ring-line">
                <div className="flex items-center gap-2">
                  <span className="text-[13px] font-medium">{g.title}</span>
                  {g.active ? <Badge tone="high" dot>active · {g.active}</Badge> : g.recommend ? <Badge tone="veyl">ready</Badge> : <Badge tone="muted">not ready</Badge>}
                </div>
                {g.description && <p className="mt-1 text-[12.5px] leading-relaxed text-fg-2"><span className="font-medium text-fg">Blocks: </span>{g.description}</p>}
                <p className="mt-1 text-[12px] text-fg-3">{g.sources} matching sources · {g.corroborated} corroborated · {g.legitimate} labelled legitimate</p>
                {g.escaped > 0 && !g.active && <p className="mt-1 text-[12px] font-medium text-ember">{g.escaped} got away: finished before Veyl could block {g.escaped === 1 ? "it" : "them"}. This guard would have denied the request itself.</p>}
                <p className="mt-1 text-[12px] leading-relaxed text-fg-2">{g.reason}</p>
                <div className="mt-2.5">
                  {g.active ? (
                    <Button size="sm" onClick={() => c.actions.demoteGuard(g.family)}>Demote to sensor</Button>
                  ) : (
                    <ConfirmButton variant="secondary" label={dur === "request" ? "Promote · deny request" : `Promote · block ${dur}`} confirmLabel={`Create blocking rule veyl:guard:${g.family}`} onConfirm={() => c.actions.promoteGuard(g.family, dur)} />
                  )}
                </div>
              </li>
            ))}
            {c.guards.length === 0 && <li className="text-[12.5px] text-fg-3">Guard evidence needs write authorization and sensor data.</li>}
          </ul>
        </Panel>
      </div>
        </div>
      </details>
    </>
  );
}

function SetupRow({ ok, title, body, action, optional }: { ok: boolean; title: string; body: string; action?: React.ReactNode; optional?: boolean }) {
  return (
    <div className="flex flex-wrap items-center gap-3 px-4 py-3.5 sm:px-5">
      <span className={cx("grid size-6 shrink-0 place-items-center rounded-full", ok ? "bg-veyl/15 text-veyl" : optional ? "bg-line text-fg-3" : "bg-ember/15 text-ember")}>
        {ok ? <Check className="size-3.5" /> : <span className="size-1.5 rounded-full bg-current" />}
      </span>
      <div className="min-w-0 flex-1">
        <p className="text-[13.5px] font-medium text-fg">{title}{optional && !ok && <span className="ml-2 text-[11.5px] font-normal text-fg-3">optional</span>}</p>
        <p className="text-[12.5px] text-fg-3">{body}</p>
      </div>
      {action}
    </div>
  );
}
