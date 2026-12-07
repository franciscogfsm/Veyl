import { Suspense } from "react";
import { Loading } from "@/components/console/common";
import { Screen } from "@/components/console/screen";

// The console renders client-side after mount (see ConsoleProvider), so this segment opts out of instant-navigation validation.
export const instant = false;

// Screen picks the view from the URL in the browser, so switching pages never waits on (or reuses) a server render.
export default function DemoPage() {
  return (
    <Suspense fallback={<Loading />}>
      <Screen />
    </Suspense>
  );
}
