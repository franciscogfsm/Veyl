"use client";

import { Activity } from "@/components/brand/icons";
import { ConfirmButton } from "@/components/console/screens/respond";
import { Badge, Button, Glass } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/toast";
import { api, useConsole } from "@/lib/console";
import { ago, n } from "@/lib/format";
import type { DrainHealth } from "@/lib/types";
import { useState } from "react";

const PER_GB = 0.5; // Vercel Drains, Pro: $0.50 per GB, nothing included

const usd = (v: number) => (v < 0.01 ? "under $0.01" : `$${v < 10 ? v.toFixed(2) : Math.round(v).toLocaleString("en-US")}`);
const size = (b: number) => (b < 1e6 ? `${Math.round(b / 1e3)} KB` : b < 1e9 ? `${(b / 1e6).toFixed(1)} MB` : `${(b / 1e9).toFixed(2)} GB`);

/** Measured drain volume and what it costs, projected to 30 days once there is an hour of data. */
export function drainCost(d: DrainHealth, now: Date) {
  const secs = d.since && !d.since.startsWith("0001") ? (now.getTime() - new Date(d.since).getTime()) / 1000 : 0;
  const month = secs >= 3600 ? (d.bytes / secs) * 30 * 86400 : undefined;
  return { sofar: (d.bytes / 1e9) * PER_GB, month: month === undefined ? undefined : (month / 1e9) * PER_GB, monthBytes: month, secs };
}

/** Turns the Vercel Log Drain on or off. With it on, Shadow Mode sees every request a sensor matched. */
export function DrainCard() {
  const c = useConsole();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const p = c.project;
  if (c.kind !== "live" || !p) return null;
  const d = c.health?.drain;
  const canWrite = !!p.write_connection_id;
  const run = async (method: "POST" | "DELETE") => {
    setBusy(true);
    try {
      await api(`/api/v1/projects/${p.id}/drain`, { method });
      toast(method === "POST"
        ? { title: "Log Drain on", body: "Vercel starts streaming within a minute. Cost shows here after the first hour.", tone: "success" }
        : { title: "Log Drain removed", body: "Deleted from your Vercel team. Veyl is back to the firewall API.", tone: "success" });
      await c.actions.refresh();
    } catch (e) {
      toast({ title: method === "POST" ? "Could not add the Log Drain" : "Could not remove the Log Drain", body: e instanceof Error ? e.message : String(e), tone: "warning" });
    } finally {
      setBusy(false);
    }
  };

  if (!d) {
    return (
      <Glass className="p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <p className="flex items-center gap-2 text-[14px] font-medium"><Activity className="size-4 text-veyl" /> See everything Shadow Mode would block</p>
          <Badge tone="outline">Vercel Pro · about $0.50 per million requests</Badge>
        </div>
        <p className="mt-1.5 max-w-2xl text-[12.5px] leading-relaxed text-fg-3">
          Vercel&apos;s firewall API leaves out log-only matches, so without this Veyl misses most of what its sensors catch. A Log Drain streams your request logs to Veyl. Veyl keeps only the IP, host, time and which firewall rule matched. It drops paths, messages, headers and bodies. Nothing changes on your site, and nothing is blocked.
        </p>
        <ul className="mt-3 grid gap-1 text-[12px] text-fg-3 sm:grid-cols-3">
          <li><span className="text-fg-2">One click.</span> Veyl creates the drain in your Vercel team.</li>
          <li><span className="text-fg-2">Measured cost.</span> Veyl shows the real monthly cost after an hour.</li>
          <li><span className="text-fg-2">Off any time.</span> One click deletes it from Vercel.</li>
        </ul>
        <div className="mt-4 flex flex-wrap items-center gap-3">
          <Button variant="primary" disabled={busy || !canWrite} onClick={() => run("POST")}>{busy ? "Adding…" : "Turn on Log Drain"}</Button>
          <span className="text-[12px] text-fg-3">
            {canWrite ? "Vercel bills $0.50 per GB of logs. A request log is about 1 KB. Build logs are excluded." : "Install the sensors first. That gives Veyl the access it needs."}
          </span>
        </div>
      </Glass>
    );
  }

  const cost = drainCost(d, c.now);
  const on = d.status === "enabled";
  const failing = d.state === "failing" || d.status === "errored";
  return (
    <Glass className="p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="flex items-center gap-2 text-[14px] font-medium">
          <span className={`size-1.5 rounded-full ${on && !failing ? "pulse-dot bg-veyl" : "bg-ember"}`} /> Log Drain {on ? "streaming" : d.status}
        </p>
        <span className="flex items-center gap-2">
          {failing && <Badge tone="high">deliveries failing</Badge>}
          <ConfirmButton label="Turn off" confirmLabel="Delete the drain" variant="secondary" onConfirm={() => void run("DELETE")} />
        </span>
      </div>
      {!on && <p className="mt-1.5 text-[12.5px] text-fg-2">Vercel {d.reason ? `paused it (${d.reason.replaceAll("-", " ")})` : "paused it"}. Turn it off and on again to recreate it.</p>}
      <dl className="mt-3 grid grid-cols-2 gap-x-6 gap-y-3 text-[12.5px] sm:grid-cols-4">
        <div><dt className="text-fg-3">Last delivery</dt><dd className="tabular mt-0.5 text-fg">{ago(d.lastDelivery, c.now)}</dd></div>
        <div><dt className="text-fg-3">Log lines received</dt><dd className="tabular mt-0.5 text-fg">{n(d.lines)}</dd></div>
        <div><dt className="text-fg-3">Matched a firewall rule</dt><dd className="tabular mt-0.5 text-fg">{n(d.requests)}</dd></div>
        <div><dt className="text-fg-3">Deliveries, last 24h</dt><dd className="tabular mt-0.5 text-fg">{n(d.delivered24h)}{d.failed24h > 0 && <span className="text-ember"> · {n(d.failed24h)} failed</span>}</dd></div>
      </dl>
      <div className="mt-4 rounded-xl p-3 ring-1 ring-line-2">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <span className="text-[12.5px] text-fg-3">Estimated drain cost</span>
          <span className="tabular text-[15px] font-medium text-fg">{cost.month === undefined ? "measuring…" : `${usd(cost.month)} / month`}</span>
        </div>
        <p className="mt-1 text-[12px] leading-relaxed text-fg-3">
          {cost.month === undefined
            ? `${size(d.bytes)} received so far. After an hour of traffic, Veyl projects it to 30 days at $0.50 per GB.`
            : `${size(d.bytes)} in the last ${Math.round(cost.secs / 3600)} h (${usd(cost.sofar)}), about ${size(cost.monthBytes ?? 0)} a month. Quiet hours lower it and traffic spikes raise it. Vercel → Usage → Drains has the billed number.`}
        </p>
      </div>
    </Glass>
  );
}
