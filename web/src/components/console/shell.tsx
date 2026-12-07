"use client";

import { Command } from "cmdk";
import {
  Activity, BarChart3, BookOpen, CreditCard, Eye, FileClock, Flame, Gauge, LayoutGrid, Menu, Moon, Plug, Search, Settings, Shield, ShieldCheck, Sun, X, Layers,
} from "@/components/brand/icons";
import { AnimatePresence, motion } from "motion/react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { Mark } from "@/components/brand/logo";
import { Badge, Kbd, cx } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { getToken, signOut } from "@/lib/auth";

type NavItem = { href: string; label: string; icon: typeof LayoutGrid; key: string };

export const NAV: { group: string; items: NavItem[] }[] = [
  { group: "Monitor", items: [
    { href: "", label: "Overview", icon: LayoutGrid, key: "o" },
    { href: "/delta", label: "Protection Delta", icon: BarChart3, key: "d" },
    { href: "/live", label: "Live Activity", icon: Activity, key: "l" },
    { href: "/incidents", label: "Incidents", icon: Flame, key: "i" },
    { href: "/shadow", label: "Shadow Mode", icon: Eye, key: "s" },
  ] },
  { group: "Respond", items: [
    { href: "/mitigations", label: "Mitigations", icon: ShieldCheck, key: "m" },
    { href: "/policies", label: "Firewall Policies", icon: Layers, key: "p" },
  ] },
  { group: "Manage", items: [
    { href: "/projects", label: "Projects", icon: Shield, key: "j" },
    { href: "/health", label: "Integration Health", icon: Gauge, key: "h" },
    { href: "/audit", label: "Audit Log", icon: FileClock, key: "a" },
    { href: "/settings", label: "Settings", icon: Settings, key: "," },
    { href: "/billing", label: "Usage & Billing", icon: CreditCard, key: "b" },
  ] },
];

export type ThemeMode = "dark" | "light" | "system";
export function setTheme(m: ThemeMode) {
  try { localStorage.setItem("veyl-theme", m); } catch {}
  document.documentElement.dataset.theme = m === "system" ? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : m;
}

export function toggleTheme() {
  const t = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("veyl-theme", t); } catch {}
}

const modeStyle = {
  shadow: { label: "Shadow", tone: "text-fg-2", dot: "bg-silver" },
  approval: { label: "Approval", tone: "text-veyl", dot: "bg-steel" },
  enforce: { label: "Enforce", tone: "text-ember", dot: "bg-ember" },
} as const;

export function Shell({ children }: { children: ReactNode }) {
  const c = useConsole();
  const path = usePathname();
  const router = useRouter();
  const toggle = toggleTheme;
  const [palette, setPalette] = useState(false);
  const [drawerAt, setDrawerAt] = useState<string | null>(null);
  const drawer = drawerAt === path; // closes itself on navigation
  const setDrawer = (open: boolean) => setDrawerAt(open ? path : null);
  const rel = path.slice(c.base.length) || "";

  // Live console requires a session.
  useEffect(() => {
    if (c.kind !== "live") return;
    getToken().then((t) => { if (!t) router.replace("/login"); });
  }, [c.kind, router]);

  // Keyboard: ⌘K palette, "g" + key navigation.
  useEffect(() => {
    let g = false;
    let timer: ReturnType<typeof setTimeout>;
    const onKey = (e: KeyboardEvent) => {
      const typing = (e.target as HTMLElement)?.closest?.("input, textarea, [contenteditable]");
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((p) => !p); return; }
      if (typing || e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === "g") { g = true; clearTimeout(timer); timer = setTimeout(() => (g = false), 900); return; }
      if (g) {
        const item = NAV.flatMap((s) => s.items).find((i) => i.key === e.key);
        if (item) { e.preventDefault(); router.push(c.base + item.href); }
        g = false;
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [router, c.base]);

  const mode = modeStyle[c.project?.mode ?? "shadow"];
  const sidebar = (
    <nav aria-label="Console" className="flex h-full flex-col gap-6 px-3 py-4">
      <Link href={c.kind === "demo" ? "/" : c.base} className="flex items-center gap-2 px-2">
        <Mark size={20} />
        <span className="text-[15px] font-semibold tracking-[-0.03em]">veyl</span>
        {c.kind === "demo" && <Badge tone="outline" className="ml-auto">Demo</Badge>}
      </Link>
      {NAV.map((s) => (
        <div key={s.group}>
          <p className="mb-1.5 px-2 text-[10.5px] font-medium tracking-[0.14em] text-fg-3 uppercase">{s.group}</p>
          <ul className="space-y-0.5">
            {s.items.map((it) => {
              const active = it.href === "" ? rel === "" : rel.startsWith(it.href) || (it.href === "/incidents" && rel.startsWith("/replay"));
              const Icon = it.icon;
              return (
                <li key={it.href}>
                  <Link href={c.base + it.href} aria-current={active ? "page" : undefined} className={cx("group relative flex h-8 items-center gap-2.5 rounded-[9px] px-2 text-[13px] transition-colors", active ? "text-fg" : "text-fg-3 hover:text-fg-2")}>
                    {active && <motion.span layoutId="nav-active" className="absolute inset-0 rounded-[9px] bg-[var(--glass-2)] shadow-[var(--glass-shadow)]" transition={{ type: "spring", stiffness: 500, damping: 40 }} />}
                    <Icon className="relative size-[15px] opacity-80" strokeWidth={1.8} />
                    <span className="relative">{it.label}</span>
                    {it.href === "/mitigations" && c.mitigations.some((m) => m.status === "proposed") && <span className="relative ml-auto size-1.5 rounded-full bg-ember" aria-label="pending approvals" />}
                  </Link>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
      <div className="mt-auto space-y-1 px-1">
        <Link href={c.base + "/connect"} className="flex h-8 items-center gap-2.5 rounded-[9px] px-2 text-[13px] text-fg-3 hover:text-fg-2">
          <Plug className="size-[15px]" strokeWidth={1.8} /> {c.kind === "demo" ? "Onboarding preview" : "Connect project"}
        </Link>
        <Link href="/docs" className="flex h-8 items-center gap-2.5 rounded-[9px] px-2 text-[13px] text-fg-3 hover:text-fg-2">
          <BookOpen className="size-[15px]" strokeWidth={1.8} /> Documentation
        </Link>
      </div>
    </nav>
  );

  return (
    <div className="relative z-10 flex min-h-dvh">
      <aside className="sticky top-0 hidden h-dvh w-[232px] shrink-0 border-r border-line lg:block">{sidebar}</aside>
      <AnimatePresence>
        {drawer && (
          <>
            <motion.div className="fixed inset-0 z-40 bg-black/40 lg:hidden" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={() => setDrawer(false)} />
            <motion.aside className="glass glass-strong fixed inset-y-2 left-2 z-50 w-[248px] lg:hidden" initial={{ x: -280 }} animate={{ x: 0 }} exit={{ x: -280 }} transition={{ type: "spring", stiffness: 380, damping: 36 }}>
              {sidebar}
            </motion.aside>
          </>
        )}
      </AnimatePresence>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b border-line bg-[color-mix(in_oklab,var(--bg)_72%,transparent)] px-4 backdrop-blur-xl lg:px-6">
          <button className="lg:hidden" onClick={() => setDrawer(true)} aria-label="Open navigation"><Menu className="size-5 text-fg-2" /></button>
          <div className="flex min-w-0 items-center gap-2.5">
            <span className="truncate text-[13px] font-medium">{c.project?.name ?? (c.ready ? "No project" : "Loading…")}</span>
            {c.project && <Badge tone="muted" className="hidden sm:inline-flex">{c.project.plan}</Badge>}
            {c.project && (
              <span className={cx("hidden items-center gap-1.5 rounded-full px-2 py-0.5 text-[11.5px] font-medium ring-1 ring-line-2 sm:flex", mode.tone)}>
                <span className="relative flex size-1.5">
                  <span className={cx("absolute inline-flex size-full animate-ping rounded-full opacity-60", mode.dot)} />
                  <span className={cx("relative inline-flex size-1.5 rounded-full", mode.dot)} />
                </span>
                {c.killed ? "Kill switch engaged" : `${mode.label} Mode`}
              </span>
            )}
          </div>
          {c.kind === "demo" && (
            <span className="hidden items-center gap-1.5 text-[11.5px] text-fg-3 md:flex" title={c.demo?.meta.notice}>
              <span className="size-1 rounded-full bg-steel" /> Synthetic telemetry · real engine output
            </span>
          )}
          <div className="ml-auto flex items-center gap-1.5">
            <button onClick={() => setPalette(true)} className="flex h-8 items-center gap-2 rounded-[9px] px-2.5 text-[12.5px] text-fg-3 ring-1 ring-line-2 transition-colors hover:text-fg-2">
              <Search className="size-3.5" /> <span className="hidden sm:inline">Search</span> <Kbd>⌘K</Kbd>
            </button>
            <button onClick={toggle} className="grid size-8 place-items-center rounded-[9px] text-fg-3 hover:text-fg" aria-label="Toggle light and dark theme">
              <Sun className="hidden size-4 dark:block" />
              <Moon className="size-4 dark:hidden" />
            </button>
            {c.kind === "live" && (
              <button onClick={async () => { await signOut(); router.replace("/login"); }} className="h-8 rounded-[9px] px-2.5 text-[12.5px] text-fg-3 hover:text-fg">Sign out</button>
            )}
          </div>
        </header>
        {c.error && (
          <div role="alert" className="mx-4 mt-4 rounded-xl px-4 py-3 text-[13px] text-ember ring-1 ring-ember/30 lg:mx-6">
            {c.kind === "live" ? `Cannot reach the Veyl engine: ${c.error}` : `Demo data failed to load: ${c.error}`}
          </div>
        )}
        <main className="min-w-0 flex-1 px-4 py-6 lg:px-8">
          <AnimatePresence mode="wait" initial={false}>
            <motion.div key={rel.split("/")[1] ?? "root"} initial={{ opacity: 0, y: 6, filter: "blur(4px)" }} animate={{ opacity: 1, y: 0, filter: "blur(0px)" }} exit={{ opacity: 0, y: -4, filter: "blur(2px)" }} transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }}>
              {children}
            </motion.div>
          </AnimatePresence>
        </main>
      </div>
      <Palette open={palette} onClose={() => setPalette(false)} toggleTheme={toggle} />
    </div>
  );
}

function Palette({ open, onClose, toggleTheme }: { open: boolean; onClose: () => void; toggleTheme: () => void }) {
  const c = useConsole();
  const router = useRouter();
  const go = (href: string) => { onClose(); router.push(href); };
  return (
    <AnimatePresence>
      {open && (
        <motion.div className="fixed inset-0 z-[80] flex items-start justify-center bg-black/30 px-4 pt-[14vh] backdrop-blur-[2px]" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={onClose}>
          <motion.div initial={{ opacity: 0, scale: 0.97, y: -8 }} animate={{ opacity: 1, scale: 1, y: 0 }} exit={{ opacity: 0, scale: 0.98 }} transition={{ type: "spring", stiffness: 500, damping: 36 }} className="glass glass-strong w-full max-w-[560px] overflow-hidden" onClick={(e) => e.stopPropagation()}>
            <Command label="Command palette" loop onKeyDown={(e) => e.key === "Escape" && onClose()}>
              <div className="flex items-center gap-2 border-b border-line px-4">
                <Search className="size-4 text-fg-3" />
                <Command.Input autoFocus placeholder="Jump to a screen, incident or action…" className="h-12 flex-1 bg-transparent text-[14px] outline-none placeholder:text-fg-3" />
                <button onClick={onClose} aria-label="Close"><X className="size-4 text-fg-3" /></button>
              </div>
              <Command.List className="max-h-[360px] overflow-y-auto p-2 [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-[10.5px] [&_[cmdk-group-heading]]:tracking-[0.14em] [&_[cmdk-group-heading]]:text-fg-3 [&_[cmdk-group-heading]]:uppercase">
                <Command.Empty className="px-3 py-6 text-center text-[13px] text-fg-3">No results.</Command.Empty>
                <Command.Group heading="Navigate">
                  {NAV.flatMap((s) => s.items).map((it) => (
                    <Item key={it.href} onSelect={() => go(c.base + it.href)} hint={<span className="flex gap-1"><Kbd>g</Kbd><Kbd>{it.key}</Kbd></span>}>
                      <it.icon className="size-4 opacity-70" strokeWidth={1.8} /> {it.label}
                    </Item>
                  ))}
                </Command.Group>
                {c.incidents.length > 0 && (
                  <Command.Group heading="Incidents">
                    {c.incidents.slice(0, 12).map((i) => (
                      <Item key={i.id} value={`${i.source} ${i.summary} ${i.id}`} onSelect={() => go(`${c.base}/incidents/${i.id}`)} hint={<span className="text-[11px] text-fg-3">{i.confidence}</span>}>
                        <span className="font-mono text-[12px]">{i.source}</span>
                        <span className="truncate text-fg-3">{i.summary}</span>
                      </Item>
                    ))}
                  </Command.Group>
                )}
                <Command.Group heading="Actions">
                  <Item onSelect={() => { toggleTheme(); onClose(); }}>Toggle light / dark theme</Item>
                  {c.incidents[0] && <Item onSelect={() => go(`${c.base}/replay/${c.incidents.find((i) => i.confidence === "high")?.id ?? c.incidents[0].id}`)}>Replay the latest high-confidence attack</Item>}
                  <Item onSelect={() => go("/docs")}>Open documentation</Item>
                </Command.Group>
              </Command.List>
            </Command>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

function Item({ children, onSelect, hint, value }: { children: ReactNode; onSelect: () => void; hint?: ReactNode; value?: string }) {
  return (
    <Command.Item value={value} onSelect={onSelect} className="flex h-10 cursor-pointer items-center gap-2.5 rounded-[9px] px-2.5 text-[13px] text-fg-2 data-[selected=true]:bg-accent-soft data-[selected=true]:text-fg">
      {children}
      {hint && <span className="ml-auto shrink-0">{hint}</span>}
    </Command.Item>
  );
}
