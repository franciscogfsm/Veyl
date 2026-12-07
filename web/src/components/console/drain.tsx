"use client";

import { Activity } from "@/components/brand/icons";
import { ConfirmButton } from "@/components/console/screens/respond";
import { Badge, Button, Glass } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/toast";
import { api, useConsole } from "@/lib/console";
import { ago, n } from "@/lib/format";
import type { DrainHealth, Health } from "@/lib/types";
import { useEffect, useState } from "react";

/** Turns the Vercel Log Drain on or off. With it on, Shadow Mode sees every request a sensor matched. */
export function DrainCard() {
  const c = useConsole();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [polled, setPolled] = useState<{ key: string; d: DrainHealth | null; at: Date }>();
  const p = c.project;
  const watching = c.kind === "live" && !!p && !!c.health?.drain;
  const key = `${p?.id}:${watching}`;
  // While the drain is on, poll its counters every 5 seconds so deliveries show up as they land.
  useEffect(() => {
    if (!watching || !p) return;
    let stop = false;
    const tick = () => {
      if (document.visibilityState !== "visible") return;
      api<{ health: Health }>(`/api/v1/projects/${p.id}/health`).then((r) => !stop && setPolled({ key, d: r.health.drain ?? null, at: new Date() }), () => {});
    };
    tick();
    const t = setInterval(tick, 5000);
    return () => { stop = true; clearInterval(t); };
  }, [watching, key, p]);
  if (c.kind !== "live" || !p) return null;
  const fresh = polled?.key === key ? polled : undefined;
  const d = fresh ? fresh.d ?? undefined : c.health?.drain;
  const test = async () => {
    setBusy(true);
    try {
      await api(`/api/v1/projects/${p.id}/drain/test`, { method: "POST" });
      toast({ title: "Test delivered", body: "Vercel reached Veyl and the signature matched.", tone: "success" });
    } catch (e) {
      toast({ title: "Test failed", body: e instanceof Error ? e.message : String(e), tone: "warning" });
    } finally {
      setBusy(false);
    }
  };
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
      <Glass className="p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <p className="flex items-center gap-2 text-[14px] font-medium"><Activity className="size-4 text-veyl" /> See everything Shadow Mode would block</p>
          <Badge tone="outline">Vercel Pro · about $0.50 per million requests</Badge>
        </div>
        <p className="mt-1.5 max-w-2xl text-[12.5px] leading-relaxed text-fg-3">
          Vercel&apos;s firewall API leaves out log-only matches, so without this Veyl misses most of what its sensors catch. A Log Drain streams your request logs to Veyl. Veyl keeps only the requests a firewall rule or a Veyl sensor matched: IP, time, method, path without the query string, status and user agent. Everything else is dropped, including all messages, headers and bodies. Nothing changes on your site, and nothing is blocked.
        </p>
        <ul className="mt-3 grid gap-1 text-[12px] text-fg-3">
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

  const on = d.status === "enabled";
  const failing = d.state === "failing" || d.status === "errored";
  const last = ago(d.lastDelivery, fresh?.at ?? c.now);
  // Just a status line: is the drain on and is it delivering.
  return (
    <Glass className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 text-[12.5px]">
      <span className={`size-1.5 shrink-0 rounded-full ${on && !failing ? "pulse-dot bg-veyl" : "bg-ember"}`} />
      <span className="font-medium text-fg">Log Drain {on ? (failing ? "failing" : "on") : "paused"}</span>
      <span className="min-w-0 flex-1 truncate text-fg-3">
        {!on ? "Vercel paused it. Turn it off and on again." : last === "not yet" ? "waiting for the first delivery" : `syncing · last delivery ${last} · ${n(d.requests)} matched`}
      </span>
      {on && <Button size="sm" disabled={busy} onClick={test}>{busy ? "Testing…" : "Test"}</Button>}
      <ConfirmButton label="Turn off" confirmLabel="Delete the drain" variant="secondary" onConfirm={() => void run("DELETE")} />
    </Glass>
  );
}
