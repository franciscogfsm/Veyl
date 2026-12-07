"use client";

import Link from "next/link";
import { ConfBadge, PageHeader, TrapCard } from "@/components/console/common";
import { Glass } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { ago } from "@/lib/format";

/** Decoys: set up the fake internal API, and see who took the bait. */
export function Decoys() {
  const c = useConsole();
  const canWrite = !!c.project?.write_connection_id;
  const installed = !!c.health?.sensorRules?.includes("trap");
  const caught = c.incidents.filter((i) => i.signals.some((s) => s.id === "trap"));
  return (
    <>
      <PageHeader title="Decoys" description="A fake internal API that only attack bots and AI agents go looking for. Anyone who touches it is caught." />
      {c.trap && canWrite ? (
        <TrapCard key={c.project!.id} path={c.trap} installed={installed} projectId={c.project!.id} />
      ) : (
        <Glass className="p-5 text-[13px] text-fg-3">
          {canWrite ? "Your Vercel firewall has no room for the decoy rule. Free one custom rule, then come back." : "Decoys need write access to your Vercel firewall. Reconnect with write access to set them up."}
        </Glass>
      )}
      <Glass className="mt-4 p-5">
        <p className="text-[14px] font-medium">Caught by the decoys</p>
        {caught.length === 0 ? (
          <p className="mt-1.5 text-[12.5px] text-fg-3">Nobody yet. When a bot or AI agent follows the trail, it shows up here with everything it did.</p>
        ) : (
          <ul className="mt-3 divide-y divide-line text-[12.5px]">
            {caught.map((i) => (
              <li key={i.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                <Link href={`${c.base}/incidents/${i.id}`} className="font-mono text-fg hover:underline">{i.source}</Link>
                <ConfBadge c={i.confidence} />
                <span className="min-w-0 flex-1 truncate text-fg-3">{i.summary}</span>
                <span className="text-fg-3 tabular">{ago(i.lastSeen, c.now)}</span>
              </li>
            ))}
          </ul>
        )}
      </Glass>
    </>
  );
}
