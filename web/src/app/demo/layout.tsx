import type { Metadata } from "next";
import { Suspense } from "react";
import { Shell } from "@/components/console/shell";
import { ShellFallback } from "@/components/console/shell-fallback";
import { ConsoleProvider } from "@/lib/console";

export const metadata: Metadata = {
  title: "Live demo",
  description: "Explore Veyl on clearly labelled synthetic telemetry processed by the real Veyl engine. No signup.",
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
