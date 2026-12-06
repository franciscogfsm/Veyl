import type { Metadata } from "next";
import { Suspense } from "react";
import { Shell } from "@/components/console/shell";
import { ShellFallback } from "@/components/console/shell-fallback";
import { ConsoleProvider } from "@/lib/console";
import { OPEN_GRAPH } from "@/lib/site";

export const metadata: Metadata = {
  title: "Live demo",
  description: "Explore Veyl on clearly labelled synthetic telemetry processed by the real Veyl engine. No signup.",
  // No canonical or og:url: any metadata URL on this catch-all route blocks prerendering (Cache Components).
  openGraph: { ...OPEN_GRAPH, title: "Veyl live demo", description: "Watch the open-source Veyl engine detect an autonomous attacker on synthetic Vercel Firewall telemetry. No signup." },
};

export default function DemoLayout({ children }: LayoutProps<"/demo">) {
  return (
    <Suspense fallback={<ShellFallback />}>
      <ConsoleProvider kind="demo" base="/demo">
        <Shell>{children}</Shell>
      </ConsoleProvider>
    </Suspense>
  );
}
