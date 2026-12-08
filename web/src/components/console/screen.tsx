"use client";

import { usePathname } from "next/navigation";
import { Suspense } from "react";
import { Loading } from "@/components/console/common";
import { Connect } from "@/components/console/screens/connect";
import { Decoys } from "@/components/console/screens/decoys";
import { Delta } from "@/components/console/screens/delta";
import { Evidence, Incidents } from "@/components/console/screens/incidents";
import { KillChain } from "@/components/console/screens/killchain";
import { Live } from "@/components/console/screens/live";
import { Audit, Billing, Health, NotFound, Projects, SettingsScreen } from "@/components/console/screens/manage";
import { Overview, Traffic } from "@/components/console/screens/overview";
import { Replay } from "@/components/console/screens/replay";
import { Mitigations, Policies } from "@/components/console/screens/respond";
import { Shadow } from "@/components/console/screens/shadow";
import { useConsole } from "@/lib/console";

/** Client-side screen router for the catch-all console routes: /app/incidents/x -> ["incidents", "x"]. */
export function Screen() {
  const path = usePathname() ?? "";
  const { base } = useConsole();
  const [a, b] = path.slice(base.length).split("/").filter(Boolean);
  switch (a) {
    case undefined: return <Overview />;
    case "delta": return <Delta />;
    case "traffic": return <Traffic />;
    case "live": return <Live />;
    case "incidents": return b ? <Evidence id={decodeURIComponent(b)} /> : <Incidents />;
    case "killchain": return <KillChain />;
    case "replay": return b ? <Replay id={decodeURIComponent(b)} /> : <Incidents />;
    case "shadow": return <Shadow />;
    case "mitigations": return <Mitigations />;
    case "policies": return <Policies />;
    case "decoys": return <Decoys />;
    case "projects": return <Projects />;
    case "health": return <Health />;
    case "audit": return <Audit />;
    case "settings": return <SettingsScreen />;
    case "billing": return <Billing />;
    case "connect": return <Suspense fallback={<Loading />}><Connect /></Suspense>;
  }
  return <NotFound />;
}
