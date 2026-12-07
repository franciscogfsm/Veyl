"use client";

import { Check, Code2, OctagonX, ShieldCheck } from "@/components/brand/icons";
import { AnimatePresence, motion } from "motion/react";
import { useState } from "react";
import { Loading, PageHeader, TrapCard } from "@/components/console/common";
import { Badge, Button, Empty, Glass, Panel, cx } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { dateTime, fam } from "@/lib/format";
import type { Mode } from "@/lib/types";

const MODES: { id: Mode; title: string; body: string }[] = [
  { id: "shadow", title: "Test (Shadow)", body: "Veyl only watches and records who it would block, so you can check it never picks a normal visitor. Nothing is blocked." },
  { id: "approval", title: "Ask me first", body: "Veyl asks before each block. You approve or reject it with one click." },
  { id: "enforce", title: "Automatic", body: "Veyl blocks attackers on its own: one IP at a time, for 1 hour, at high confidence only. Your allowlist and verified search crawlers are never blocked." },
];

export function ConfirmButton({ label, confirmLabel, onConfirm, variant = "danger", icon }: { label: string; confirmLabel: string; onConfirm: () => void; variant?: "danger" | "secondary"; icon?: React.ReactNode }) {
  const [armed, setArmed] = useState(false);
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
  const history = c.mitigations.filter((m) => !["proposed", "applied", "approved"].includes(m.status));
  return (
    <>
      <PageHeader
        title="Protection mode"
        description="Start in Test (Shadow) and check the Test results. When Veyl never picks a normal visitor, let it act. Every block is temporary, one IP at a time, and undoable."
        actions={c.killed ? <Button onClick={() => c.actions.release()}>Release kill switch</Button> : <ConfirmButton label="Kill switch" confirmLabel="Disable all Veyl blocking" icon={<OctagonX className="size-3.5" />} onConfirm={() => c.actions.kill()} />}
      />
      <div className="grid gap-3 md:grid-cols-3" role="radiogroup" aria-label="Protection mode">
        {MODES.map((m) => {
          const on = mode === m.id;
          const disabled = (m.id !== "shadow" && !canWrite) || (c.killed && m.id !== "shadow");
          return (
            <button key={m.id} role="radio" aria-checked={on} disabled={disabled} onClick={() => c.actions.setMode(m.id)} className={cx("glass relative p-5 text-left transition-opacity disabled:opacity-45", on && "ring-1 ring-steel")}>
              {on && <motion.span layoutId="mode-ring" className="absolute inset-0 rounded-[14px] bg-accent-soft" transition={{ type: "spring", stiffness: 400, damping: 36 }} />}
              <span className="relative flex items-center justify-between">
                <span className="text-[14px] font-medium">{m.title}</span>
                <span className={cx("size-3 rounded-full ring-1 ring-line-2", on && "bg-fg ring-0")} />
              </span>
              <span className="relative mt-1.5 block text-[12.5px] leading-relaxed text-fg-3">{m.body}</span>
              {m.id !== "shadow" && !canWrite && <span className="relative mt-2 block text-[11.5px] text-fg-3">Requires write authorization.</span>}
            </button>
          );
        })}
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-[1fr_340px]">
        <div className="space-y-4">
          <Panel title="Pending approval" sub="Proposed by the engine. Nothing reaches your firewall until approved.">
            {pending.length === 0 ? (
              <p className="py-6 text-center text-[13px] text-fg-3">{mode === "shadow" ? "Shadow Mode creates no proposals. Its hypothetical decisions are on the Shadow Mode screen." : "Nothing waiting."}</p>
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
          <Panel title="Active" sub="Enforced through the veyl:enforce rule">
            {active.length === 0 ? (
              <Empty icon={<ShieldCheck className="size-5" />} title="No active mitigations" body="Veyl is not blocking anything on this project." />
            ) : (
              <ul className="divide-y divide-line">
                {active.map((m) => (
                  <li key={m.id} className="flex flex-wrap items-center gap-3 py-3 text-[12.5px]">
                    <Badge tone="high" dot>deny</Badge>
                    <span className="font-mono">{m.source}</span>
                    <span className="text-fg-3">until {dateTime(m.expiresAt)}</span>
                    <span className="text-fg-3">by {m.actor}</span>
                    <Button size="sm" className="ml-auto" onClick={() => c.actions.rollback(m.id)}>Roll back</Button>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          {history.length > 0 && (
            <Panel title="History">
              <ul className="space-y-1.5 text-[12.5px]">
                {history.map((m) => <li key={m.id} className="flex gap-3"><Badge tone="muted">{m.status.replace("_", " ")}</Badge><span className="font-mono">{m.source}</span><span className="truncate text-fg-3">{m.reason}</span></li>)}
              </ul>
            </Panel>
          )}
        </div>
        <Panel title="Safety guards" sub="Enforced in the engine, covered by tests">
          <ul className="space-y-3 text-[12.5px] leading-relaxed text-fg-2">
            {[
              ["Single public IP only", "Ranges, private, loopback and reserved addresses are refused."],
              ["Allowlist first", "Allowlisted sources are never proposed and are excluded from guard rules."],
              ["Circuit breaker", "At most 20 new mitigations per project per hour. Beyond that, a person reviews."],
              ["Temporary", "Default TTL is 1 hour. Expired entries are removed on reconcile."],
              ["One rule", "All IPs compile into one veyl:enforce rule. It is never one rule per IP."],
              ["No redundancy", "Sources Vercel is already mitigating are not proposed."],
              ["Outage behaviour", "IP entries stay until Veyl reconciles. Guards expire natively at Vercel."],
            ].map(([k, v]) => (
              <li key={k}><p className="font-medium text-fg">{k}</p><p className="text-fg-3">{v}</p></li>
            ))}
          </ul>
        </Panel>
      </div>
    </>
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
        <SetupRow ok={!!h?.sensorRules?.includes("trap")} optional title="Robots.txt trap" body="Optional: one line in your robots.txt catches scanners and AI agents that read it. Open Advanced below to copy it." />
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

      {c.trap && canWrite && <div className="mt-4"><TrapCard path={c.trap} installed={!!h?.sensorRules?.includes("trap")} projectId={c.project!.id} /></div>}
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
                <p className="mt-1 text-[12px] text-fg-3">{g.sources} matching sources · {g.corroborated} corroborated · {g.legitimate} labelled legitimate</p>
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
