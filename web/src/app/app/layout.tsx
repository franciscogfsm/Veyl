import type { Metadata } from "next";
import { Suspense } from "react";
import { Shell } from "@/components/console/shell";
import { ShellFallback } from "@/components/console/shell-fallback";
import { ConsoleProvider } from "@/lib/console";

export const metadata: Metadata = { title: "Console", robots: { index: false } };

export default function AppLayout({ children }: LayoutProps<"/app">) {
  return (
    <Suspense fallback={<ShellFallback />}>
      <ConsoleProvider kind="live" base="/app">
        <Shell>{children}</Shell>
      </ConsoleProvider>
    </Suspense>
  );
}
