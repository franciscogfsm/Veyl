import { Suspense } from "react";
import { Loading } from "@/components/console/common";
import { Screen } from "@/components/console/screen";

// The console renders client-side after mount (see ConsoleProvider), so this segment opts out of instant-navigation validation.
export const instant = false;

async function Resolved({ params }: { params: PageProps<"/demo/[[...slug]]">["params"] }) {
  const { slug } = await params;
  return <Screen slug={slug ?? []} />;
}

export default function DemoPage({ params }: PageProps<"/demo/[[...slug]]">) {
  return (
    <Suspense fallback={<Loading />}>
      <Resolved params={params} />
    </Suspense>
  );
}
