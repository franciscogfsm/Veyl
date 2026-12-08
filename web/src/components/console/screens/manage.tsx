"use client";

import { AISettings } from "@/components/console/assistant";
import { AlertSettings } from "@/components/console/alerts";
import { DrainCard } from "@/components/console/drain";
import { Check, CircleAlert, FileClock, Plus, ShieldCheck } from "@/components/brand/icons";
import Link from "next/link";
import { useEffect, useState } from "react";
import { Loading, PageHeader } from "@/components/console/common";
import { ConfirmButton } from "@/components/console/screens/respond";
import { go, setTheme, type ThemeMode } from "@/components/console/shell";
import { Badge, Button, ButtonLink, Empty, Glass, Panel, Segmented, Stat, cx } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/toast";
import { api, useConsole } from "@/lib/console";
import { ago, dateTime, dur, fam, localTimes, n, setLocalTimes } from "@/lib/format";

export function Projects() {
  const c = useConsole();
  const toast = useToast();
  if (!c.ready) return <Loading />;
  return (
    <>
      <PageHeader title="Protected projects" description="Each project is polled independently. Veyl's cost scales with the number of projects, not with their traffic." actions={<ButtonLink href={c.base + "/connect"} variant="primary"><Plus className="size-3.5" /> Connect project</ButtonLink>} />
      {c.projects.length === 0 ? (
        <Glass><Empty icon={<ShieldCheck className="size-5" />} title="No projects yet" body="Connect a Vercel project to start Shadow Mode. It takes under a minute and changes nothing." action={<ButtonLink href={c.base + "/connect"} variant="primary">Connect Vercel</ButtonLink>} /></Glass>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {c.projects.map((p) => (
            <Glass key={p.id} className="p-5">
              <div className="flex items-center justify-between">
                <p className="text-[14px] font-medium">{p.name}</p>
                <Badge tone={p.mode === "enforce" ? "high" : p.mode === "approval" ? "veyl" : "outline"} dot>{p.mode}</Badge>
              </div>
              <p className="mt-1 font-mono text-[11.5px] text-fg-3">{p.provider_project_id ?? p.id}</p>
              <div className="mt-4 grid grid-cols-2 gap-3 text-[12.5px]">
                <span className="text-fg-3">Plan</span><span className="text-right">{p.plan}</span>
                <span className="text-fg-3">Sensors</span><span className="text-right">{p.sensors_installed ? `${p.health?.sensorRules?.length ?? 7} log rules` : "not installed"}</span>
                <span className="text-fg-3">Access</span><span className="text-right">{p.write_connection_id ? "read + write" : "read-only"}</span>
                <span className="text-fg-3">Last telemetry</span><span className="text-right">{p.health ? ago(p.health.lastSuccess, c.now) : "—"}</span>
              </div>
              {c.kind === "live" && (
                <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3">
                  {p.id === c.project?.id ? <span className="text-[12px] text-fg-3">Current project</span> : (
                    <Button size="sm" disabled={c.switchingProject} onClick={async () => { if (await c.selectProject?.(p.id)) go(c.base); }}>Open project</Button>
                  )}
                  <ConfirmButton label="Remove" confirmLabel="Remove project and its Veyl rules" onConfirm={async () => {
                    try {
                      const r = await api<{ removedRules?: string[] }>(`/api/v1/projects/${p.id}?uninstall=true`, { method: "DELETE" });
                      const n = r.removedRules?.length ?? 0;
                      toast({ title: "Project removed", body: n ? `${n} Veyl rules were removed from its Vercel firewall. Your site is unaffected.` : "No Vercel rules were touched: another entry for the same project still uses them, or Veyl had no write access.", tone: "success" });
                    } catch (e) {
                      toast({ title: "Could not remove project", body: e instanceof Error ? e.message : String(e), tone: "danger" });
                    }
                    await c.actions.refresh();
                  }} />
                </div>
              )}
            </Glass>
          ))}
        </div>
      )}
    </>
  );
}

export function Health() {
  const c = useConsole();
  if (!c.ready) return <Loading />;
  const h = c.health;
  if (!h) return <Glass><Empty title="No project connected" /></Glass>;
  const checks: [string, boolean, string][] = [
    ["Firewall: Read Only", !h.missingPermission, h.missingPermission ? `Missing: ${h.missingPermission}` : "Events and configuration readable"],
    ["Firewall: Read and Write", h.canWrite, h.canWrite ? "Authorized separately. Used for log-only sensors and approved mitigations." : "Not granted. Monitoring stays read-only."],
    ["Firewall enabled on project", h.firewallEnabled, h.firewallEnabled ? "Vercel Firewall is active" : "Enable the firewall in Vercel to use custom rules"],
    ["Sensor coverage", (h.sensorRules?.length ?? 0) > 0, `${h.sensorRules?.length ?? 0} of 7 sensor families installed`],
    ["Log Drain", h.drain?.status === "enabled" && h.drain.state !== "failing", !h.drain ? "Off. Log-only sensor matches are not visible (turn it on in Overview)" : h.drain.status !== "enabled" ? `Vercel paused it${h.drain.reason ? `: ${h.drain.reason.replaceAll("-", " ")}` : ""}` : `Streaming · ${h.drain.delivered24h} deliveries, ${h.drain.failed24h} failed in 24h`],
    ["Telemetry flowing", h.consecutiveErrors === 0, h.lastError ? `Last error: ${h.lastError}` : `Last success ${ago(h.lastSuccess, c.now)}`],
    ["Pagination complete", !h.truncated, h.truncated ? "A poll hit the page cap; the interval is shortening to catch up" : "Every page of the last poll was read"],
    ["Rule capacity", h.rulesUsed < h.ruleLimit, `${h.rulesUsed} of ${h.ruleLimit} custom rules used`],
  ];
  return (
    <>
      <PageHeader title="Integration health" description="Veyl depends on the provider's documented APIs. This screen shows exactly what is working and what is limited." />
      <div className="mb-4"><DrainCard /></div>
      <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
        <Glass className="p-4 sm:p-5"><Stat label="Newest matched telemetry" value={Math.max(0, h.freshnessLagNs / 1e9)} format={(v) => (v < 1 ? "live" : v < 120 ? `${Math.round(v)}s ago` : `${Math.round(v / 60)}m ago`)} hint="Provider delay is about 60s. Quiet projects show older windows." /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Poll interval" value={h.intervalNs / 1e9} format={(v) => `${Math.round(v)}s`} hint="Adaptive: 30s to 5m" /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Provider API calls" value={h.api.calls} hint={`${h.api.throttled} throttled${h.api.remaining >= 0 ? ` · ${h.api.remaining} left in window` : ""}`} /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Rows in last poll" value={h.rowsLastPoll} hint="Policy-level aggregates" /></Glass>
      </div>
      <div className="mt-4 grid items-start gap-4 xl:grid-cols-[3fr_2fr]">
      <Panel title="Checks">
        <ul className="divide-y divide-line">
          {checks.map(([k, ok, d]) => (
            <li key={k} className="flex items-center gap-3 py-2 text-[13px]">
              <span className={cx("grid size-5 place-items-center rounded-full", ok ? "bg-accent-soft text-veyl" : "bg-ember/15 text-ember")}>{ok ? <Check className="size-3" /> : <CircleAlert className="size-3" />}</span>
              <span className="w-40 shrink-0 font-medium sm:w-52">{k}</span>
              <span className="min-w-0 text-fg-3">{d}</span>
            </li>
          ))}
        </ul>
      </Panel>
      <Panel title="Provider limits Veyl works within" sub="From Vercel's public documentation">
        <ul className="grid gap-2.5 text-[12.5px] leading-relaxed text-fg-2">
          <li>The events API returns policy-level aggregates per source IP. It has no paths, user agents, JA4 or per-request timestamps.</li>
          <li>Allowed traffic appears only when some rule matched it. That is why sensors exist.</li>
          <li>Custom rules per project: Hobby 3, Pro 40, Enterprise 250. Plan detection is assumed from your settings.</li>
          <li>Vercel reports only the last matched log rule for a request, so sensors run from generic to specific.</li>
        </ul>
      </Panel>
      </div>
    </>
  );
}

export function Audit() {
  const c = useConsole();
  const [verify, setVerify] = useState<{ valid: boolean } | null>(null);
  useEffect(() => {
    if (c.kind === "live") api<{ valid: boolean }>("/api/v1/audit/verify").then(setVerify).catch(() => setVerify(null));
  }, [c.kind]);
  if (!c.ready) return <Loading />;
  return (
    <>
      <PageHeader
        title="Audit log"
        description="Append-only and hash-chained: each entry commits to the previous entry's SHA-256, so any edit or deletion is detectable. Credentials never appear here."
        eyebrow={c.kind === "live" && (verify ? <Badge tone={verify.valid ? "veyl" : "high"} dot>{verify.valid ? "Chain verified" : "Chain broken"}</Badge> : <Badge tone="muted">Verifying…</Badge>)}
      />
      <Glass className="overflow-hidden">
        {c.audit.length === 0 ? (
          <Empty icon={<FileClock className="size-5" />} title="No entries" />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-[12.5px]">
              <thead><tr className="text-left text-[11px] tracking-[0.08em] text-fg-3 uppercase"><th className="px-5 py-3 font-medium">#</th><th className="px-3 py-3 font-medium">Time</th><th className="px-3 py-3 font-medium">Actor</th><th className="px-3 py-3 font-medium">Action</th><th className="px-3 py-3 font-medium">Detail</th><th className="px-5 py-3 font-medium">Hash</th></tr></thead>
              <tbody>
                {c.audit.map((e) => (
                  <tr key={e.seq} className="border-t border-line align-top">
                    <td className="tabular px-5 py-2.5 text-fg-3">{e.seq}</td>
                    <td className="px-3 py-2.5 whitespace-nowrap text-fg-3">{dateTime(e.at)}</td>
                    <td className="px-3 py-2.5 font-mono text-[11.5px]">{e.actor}</td>
                    <td className="px-3 py-2.5"><Badge tone={e.action.startsWith("mitigation.applied") || e.action.startsWith("killswitch") ? "high" : "neutral"}>{e.action}</Badge></td>
                    <td className="max-w-[380px] px-3 py-2.5 break-all text-fg-3">{Object.entries(e.detail ?? {}).filter(([, v]) => v).map(([k, v]) => `${k}=${v}`).join(" · ").slice(0, 220)}</td>
                    <td className="px-5 py-2.5 font-mono text-[11px] text-fg-3" title={e.hash}>{e.hash.slice(0, 10)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Glass>
    </>
  );
}

function AllowlistEditor({ initial }: { initial: string }) {
  const c = useConsole();
  const [text, setText] = useState(initial);
  const entries = text.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  return (
    <>
      <textarea value={text} onChange={(e) => setText(e.target.value)} rows={5} spellCheck={false} aria-label="Allowlist entries" className="w-full rounded-xl bg-transparent p-3 font-mono text-[12.5px] ring-1 ring-line-2 outline-none focus:ring-steel" placeholder={"Empty. One IP or CIDR per line, e.g.\n203.0.113.7\n198.51.100.0/24"} />
      <div className="mt-3 flex items-center justify-between"><span className="text-[12px] text-fg-3">{entries.length} {entries.length === 1 ? "entry" : "entries"}</span><Button onClick={() => c.actions.setAllowlist(entries)}>Save allowlist</Button></div>
    </>
  );
}

export function SettingsScreen() {
  const c = useConsole();
  if (!c.ready) return <Loading />;
  const initial = (c.project?.allowlist ?? []).join("\n");
  return (
    <>
      <PageHeader title="Settings" description={c.project ? `${c.project.name} · ${c.project.plan} plan` : undefined} />
      <div className="grid items-start gap-4 lg:grid-cols-2 xl:grid-cols-3">
        <div className="grid gap-4">
          <Appearance />
          <Panel title="Emergency kill switch" sub="Turns off every Veyl block and guard, and returns the project to Shadow Mode.">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-[13px] text-fg-2">{c.killed ? "Engaged. Veyl is not blocking anything." : "Not engaged."}</p>
              {c.killed ? <Button onClick={() => c.actions.release()}>Release</Button> : <ConfirmButton label="Engage kill switch" confirmLabel="Disable all Veyl blocking now" onConfirm={() => c.actions.kill()} />}
            </div>
          </Panel>
        </div>
        <div className="grid gap-4">
        <AISettings />
        <AlertSettings />
        <Panel title="Allowlist" sub="IPs and CIDR ranges for authorized scanners, monitors and partners. Never proposed for mitigation, and excluded from guards.">
          <AllowlistEditor key={initial} initial={initial} />
        </Panel>
        </div>
        <div className="grid gap-4 lg:col-span-2 lg:grid-cols-2 xl:col-span-1 xl:grid-cols-1">
        <Panel title="Data minimization & retention" sub="What Veyl stores, and for how long">
          <ul className="space-y-2 text-[12.5px] leading-relaxed text-fg-2">
            <li>Stored: provider aggregates per source (IP, rule, host, counts, window), incidents, decisions and the audit log.</li>
            <li>Never collected: request bodies, headers, cookies, credentials or URLs beyond the sensor family a request matched.</li>
            <li>Incidents are deleted after 30 days. Source IPs in closed incidents are pseudonymized (HMAC) after 7 days. Applied hourly by the engine.</li>
            <li>Provider credentials are AES-256-GCM encrypted, bound to their record, and never sent to the browser.</li>
          </ul>
        </Panel>
        <Panel title="Disconnect" sub="Reversible in one step">
          <p className="text-[12.5px] leading-relaxed text-fg-2">Disconnecting removes every <span className="font-mono">veyl:</span> rule from your firewall (if write access was granted), revokes the OAuth grant at Vercel and deletes stored credentials. Your application is unaffected: Veyl was never in its request path.</p>
          {c.kind === "demo" ? (
            <p className="mt-3 text-[12px] text-fg-3">Not available in the demo.</p>
          ) : c.project && (
            <div className="mt-3"><ConfirmButton label="Disconnect project" confirmLabel="Remove Veyl rules and disconnect" onConfirm={async () => { await api(`/api/v1/projects/${c.project!.id}?uninstall=true`, { method: "DELETE" }).catch(() => {}); c.actions.refresh(); }} /></div>
          )}
        </Panel>
        </div>
      </div>
    </>
  );
}

/** Per-browser preferences: kept in this browser only, never sent to the engine. */
function Appearance() {
  const c = useConsole();
  const [theme, setT] = useState<ThemeMode>(() => { try { return (localStorage.getItem("veyl-theme") as ThemeMode) ?? "dark"; } catch { return "dark"; } });
  const [tz, setTz] = useState<"utc" | "local">(() => (localTimes() ? "local" : "utc"));
  const zone = typeof Intl !== "undefined" ? Intl.DateTimeFormat().resolvedOptions().timeZone : "";
  return (
    <Panel title="Appearance" sub="Saved in this browser only">
      <div className="space-y-4 text-[13px]">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-fg-2">Theme</span>
          <Segmented layoutId="pref-theme" value={theme} onChange={(v) => { setTheme(v); setT(v); }} options={[{ value: "dark", label: "Dark" }, { value: "light", label: "Light" }, { value: "system", label: "System" }]} />
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-fg-2">Times</span>
          <Segmented layoutId="pref-tz" value={tz} onChange={(v) => { setLocalTimes(v === "local"); setTz(v); void c.actions.refresh(); }} options={[{ value: "utc", label: "UTC" }, { value: "local", label: zone ? `Local (${zone})` : "Local" }]} />
        </div>
        <p className="text-[12px] text-fg-3">UTC matches Vercel&apos;s firewall logs.</p>
      </div>
    </Panel>
  );
}

export function Billing() {
  const c = useConsole();
  if (!c.ready) return <Loading />;
  const calls = c.health?.api.calls ?? 0;
  return (
    <>
      <PageHeader title="Usage & billing" description="Veyl calls only free, documented Vercel endpoints and creates only free rule types. It never enables rate limiting, managed rulesets or any other priced Vercel feature." />
      <div className="grid gap-4 sm:grid-cols-3">
        <Glass className="p-4 sm:p-5"><Stat label="Protected projects" value={c.projects.length} /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Provider API calls" value={calls} hint="About 72 per project-hour at the base interval (benchmarked)" /></Glass>
        <Glass className="p-4 sm:p-5"><Stat label="Vercel charges caused by Veyl" value={0} format={(v) => `$${v}`} hint="Log and deny custom rules are free on every plan" /></Glass>
      </div>
      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        {[
          { name: "Open source", price: "Free", items: ["Full engine and dashboard", "Self-host on any Linux VM", "All detection and Shadow Mode", "Your infrastructure, your data"], current: c.kind === "live" },
          { name: "Hosted Shadow", price: "Free", items: ["1 project", "Read-only + log-only sensors", "Protection Delta and Attack Replay", "7-day retention"] },
          { name: "Pro", price: "Early access", items: ["Approval and Enforce modes", "Guards with persistent actions", "Multiple projects and teammates", "90-day retention"] },
        ].map((p) => (
          <Glass key={p.name} className={cx("p-5", p.current && "ring-1 ring-steel")}>
            <div className="flex items-center justify-between"><p className="text-[14px] font-medium">{p.name}</p>{p.current && <Badge tone="veyl">current</Badge>}</div>
            <p className="mt-1 text-[22px] font-semibold tracking-[-0.03em]">{p.price}</p>
            <ul className="mt-3 space-y-1.5 text-[12.5px] text-fg-2">{p.items.map((i) => <li key={i} className="flex gap-2"><Check className="mt-0.5 size-3.5 text-fg-3" />{i}</li>)}</ul>
          </Glass>
        ))}
      </div>
      <p className="mt-4 text-[12px] text-fg-3">Billing is not active in this build. Hosted pricing is a proposal and will be announced before anything is charged.</p>
      <p className="mt-1 text-[12px] text-fg-3">Usage counters: {n(calls)} calls · sensor families {(c.health?.sensorRules ?? []).map(fam).join(", ") || "none"} · interval {c.health ? dur(c.health.intervalNs) : "—"}.</p>
    </>
  );
}

export function NotFound() {
  const c = useConsole();
  return <Glass><Empty title="Screen not found" action={<Link href={c.base} className="text-[13px] underline">Back to overview</Link>} /></Glass>;
}
