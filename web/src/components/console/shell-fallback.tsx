/** Static shell shown while the console streams in (navigation hooks need request data). */
export function ShellFallback() {
  return (
    <div className="relative z-10 flex min-h-dvh" aria-busy>
      <div className="hidden w-[232px] shrink-0 border-r border-line p-4 lg:block">
        <div className="skeleton h-6 w-24" />
        <div className="mt-8 space-y-2">{Array.from({ length: 9 }, (_, i) => <div key={i} className="skeleton h-7" />)}</div>
      </div>
      <div className="flex-1 p-8">
        <div className="skeleton h-7 w-56" />
        <div className="mt-6 grid gap-4 md:grid-cols-4">{[0, 1, 2, 3].map((i) => <div key={i} className="skeleton h-28" />)}</div>
        <div className="skeleton mt-4 h-72" />
      </div>
    </div>
  );
}
