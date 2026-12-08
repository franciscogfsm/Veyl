"use client";

import { Command } from "cmdk";
import { AskVeyl } from "@/components/console/assistant";
import {
  Activity, BookOpen, Check, ChevronDown, Dashboard, Flame, Moon, PanelLeft, Plug, Plus, Search, Settings, ShieldCheck, Sun, X,
} from "@/components/brand/icons";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { Mark } from "@/components/brand/logo";
import { Badge, Kbd, cx } from "@/components/ui/primitives";
import { useConsole } from "@/lib/console";
import { getToken, signOut } from "@/lib/auth";

type Tab = { href: string; label: string; key: string };
type Section = { label: string; short: string; icon: typeof Dashboard; tabs: Tab[] };

/** Five places. Related screens share a section and switch with tabs; every old URL still works. */
export const SECTIONS: Section[] = [
  { label: "Overview", short: "Overview", icon: Dashboard, tabs: [{ href: "", label: "Summary", key: "o" }, { href: "/traffic", label: "Traffic", key: "t" }, { href: "/delta", label: "Protection Delta", key: "d" }] },
  { label: "Live Activity", short: "Live", icon: Activity, tabs: [{ href: "/live", label: "Live Activity", key: "l" }] },
  { label: "Incidents", short: "Incidents", icon: Flame, tabs: [{ href: "/incidents", label: "All incidents", key: "i" }, { href: "/killchain", label: "Kill chain", key: "c" }] },
  { label: "Response", short: "Response", icon: ShieldCheck, tabs: [{ href: "/mitigations", label: "Protection mode", key: "m" }, { href: "/shadow", label: "Test results", key: "s" }, { href: "/policies", label: "Protection setup", key: "p" }, { href: "/decoys", label: "Decoys", key: "y" }] },
  { label: "Settings", short: "Settings", icon: Settings, tabs: [{ href: "/settings", label: "General", key: "," }, { href: "/projects", label: "Projects", key: "j" }, { href: "/health", label: "Health", key: "h" }, { href: "/audit", label: "Audit log", key: "a" }, { href: "/billing", label: "Usage", key: "b" }] },
];
const ALL_TABS = SECTIONS.flatMap((s) => s.tabs.map((t) => ({ ...t, icon: s.icon, label: s.tabs.length > 1 ? `${s.label} · ${t.label}` : t.label })));
const tabActive = (href: string, rel: string) => (href === "" ? rel === "" : rel.startsWith(href) || (href === "/incidents" && rel.startsWith("/replay")));

/** Console pages are all one client screen, so switching is a URL change: no server round trip, no refetch. */
export function go(href: string) {
  if (href !== location.pathname + location.search) history.pushState(null, "", href);
  window.scrollTo(0, 0);
}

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

const sidebarToggleClass = "size-8 shrink-0 cursor-pointer place-items-center text-fg-2 transition-colors hover:text-fg [&>svg]:motion-safe:transition-transform [&>svg]:motion-safe:duration-150 motion-safe:hover:[&>svg]:scale-110 motion-safe:active:[&>svg]:scale-95";

export function Shell({ children }: { children: ReactNode }) {
  const c = useConsole();
  const path = usePathname();
  const router = useRouter();
  const toggle = toggleTheme;
  const [palette, setPalette] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const reduceMotion = useReducedMotion();
  const [drawerAt, setDrawerAt] = useState<string | null>(null);
  const drawer = drawerAt === path; // closes itself on navigation
  const setDrawer = (open: boolean) => setDrawerAt(open ? path : null);
  const rel = path.slice(c.base.length) || "";
  const isIncidentList = rel === "/incidents" || rel === "/incidents/";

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
        const item = ALL_TABS.find((i) => i.key === e.key);
        if (item) { e.preventDefault(); go(c.base + item.href); }
        g = false;
      }
    };
    // Every in-console link (sidebar, cards, rows) switches screens in place.
    const onClick = (e: MouseEvent) => {
      if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      const a = (e.target as Element | null)?.closest?.("a[href]") as HTMLAnchorElement | null;
      if (!a || a.target || a.hasAttribute("download") || a.hasAttribute("data-next-navigation")) return;
      const url = new URL(a.href);
      if (url.origin !== location.origin || (url.pathname !== c.base && !url.pathname.startsWith(c.base + "/"))) return;
      e.preventDefault();
      e.stopPropagation();
      go(url.pathname + url.search);
    };
    window.addEventListener("keydown", onKey);
    document.addEventListener("click", onClick, true);
    return () => { window.removeEventListener("keydown", onKey); document.removeEventListener("click", onClick, true); };
  }, [c.base]);

  const mode = modeStyle[c.project?.mode ?? "shadow"];
  const open = c.incidents.filter((i) => i.status === "open").length;
  const section = SECTIONS.find((s) => s.tabs.some((t) => tabActive(t.href, rel)));
  const sidebar = (
    <nav aria-label="Console" className={cx("flex h-full min-h-0 flex-col gap-5 overflow-x-hidden overflow-y-auto px-5 py-5 [&_a]:whitespace-nowrap", sidebarCollapsed && "lg:gap-3 lg:px-3 lg:py-4")}>
      <div className={cx("flex items-center justify-between gap-2", sidebarCollapsed && "lg:flex-col lg:gap-2")}>
        <Link href={c.kind === "demo" ? "/" : c.base} aria-label="Veyl" className="flex items-center gap-1.5 px-1.5">
          <Mark size={24} className="shrink-0" />
          <span className={cx("text-[19px] leading-none font-semibold tracking-[-0.045em]", sidebarCollapsed && "lg:hidden")}>veyl</span>
          {c.kind === "demo" && <span className={cx("ml-0.5 inline-flex h-3.5 items-center rounded-full border border-line-2 px-1 text-[9px] leading-none font-medium text-fg-2", sidebarCollapsed && "lg:hidden")}>Demo</span>}
        </Link>
        <button type="button" aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"} aria-expanded={!sidebarCollapsed} title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"} onClick={() => setSidebarCollapsed(!sidebarCollapsed)} className={cx(sidebarToggleClass, "hidden lg:grid")}>
          <PanelLeft className="size-[18px]" />
        </button>
      </div>
      <ul className={cx("space-y-1", sidebarCollapsed && "lg:space-y-0.5")}>
        {SECTIONS.map((s) => {
          const active = s.tabs.some((t) => tabActive(t.href, rel));
          const nested = s.tabs.length > 1;
          const Icon = s.icon;
          return (
            <li key={s.label}>
              <Link href={c.base + s.tabs[0].href} title={sidebarCollapsed ? s.label : undefined} aria-current={active && !nested ? "page" : undefined} className={cx("relative flex h-9 items-center gap-2.5 rounded-md px-3 text-[13px] transition-colors", active ? cx("font-medium text-fg", !nested && "bg-accent-soft", sidebarCollapsed && "lg:bg-accent-soft") : "text-fg-2 hover:bg-accent-soft hover:text-fg", sidebarCollapsed && "lg:h-8 lg:justify-center lg:px-0")}>
                <Icon className="size-4 shrink-0" strokeWidth={1.8} />
                <span className={cx("flex-1", sidebarCollapsed && "lg:sr-only")}>{s.label}</span>
                {s.label === "Response" && c.mitigations.some((m) => m.status === "proposed") && <span className={cx("ml-auto size-1.5 rounded-full bg-ember", sidebarCollapsed && "lg:absolute lg:top-1 lg:right-1")} aria-label="pending approvals" />}
                {s.label === "Incidents" && open > 0 && <span className={cx("ml-auto text-[11px] tabular text-fg-3", sidebarCollapsed && "lg:sr-only")}>{open}</span>}
                {nested && <ChevronDown aria-hidden="true" className={cx("size-3.5 shrink-0 text-fg-3 motion-safe:transition-transform", !active && "-rotate-90", sidebarCollapsed && "lg:hidden")} />}
              </Link>
              {/* Only the current section opens, so the sidebar fits without scrolling. Hidden when collapsed. */}
              <AnimatePresence initial={false}>
              {nested && active && (
                <motion.ul initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ duration: reduceMotion ? 0 : 0.2, ease: [0.22, 1, 0.36, 1] }} className={cx("relative ml-[21px] space-y-px overflow-hidden border-l border-line pl-2.5", sidebarCollapsed && "lg:hidden")}>
                  {s.tabs.map((t) => {
                    const on = tabActive(t.href, rel);
                    return (
                      <li key={t.href} className="relative">
                        {on && <span aria-hidden="true" className="absolute top-1.5 bottom-1.5 -left-[11px] w-px bg-fg" />}
                        <Link href={c.base + t.href} aria-current={on ? "page" : undefined} className={cx("flex h-7 items-center rounded-md px-2 text-[12.5px] transition-colors", on ? "bg-accent-soft font-medium text-fg" : "text-fg-3 hover:bg-accent-soft hover:text-fg")}>
                          {t.label}
                        </Link>
                      </li>
                    );
                  })}
                </motion.ul>
              )}
              </AnimatePresence>
            </li>
          );
        })}
      </ul>
      <div className="mt-auto space-y-0.5 border-t border-line pt-2">
        <Link href={c.base + "/connect"} title={sidebarCollapsed ? (c.kind === "demo" ? "Onboarding preview" : "Connect project") : undefined} className={cx("flex h-8 items-center gap-2.5 rounded-lg px-2.5 text-[13px] text-fg-2 hover:bg-accent-soft hover:text-fg", sidebarCollapsed && "lg:justify-center lg:px-0")}>
          <Plug className="size-4 shrink-0" strokeWidth={1.8} /> <span className={sidebarCollapsed ? "lg:sr-only" : undefined}>{c.kind === "demo" ? "Onboarding preview" : "Connect project"}</span>
        </Link>
        <Link href="/docs" title={sidebarCollapsed ? "Documentation" : undefined} className={cx("flex h-8 items-center gap-2.5 rounded-lg px-2.5 text-[13px] text-fg-2 hover:bg-accent-soft hover:text-fg", sidebarCollapsed && "lg:justify-center lg:px-0")}>
          <BookOpen className="size-4 shrink-0" strokeWidth={1.8} /> <span className={sidebarCollapsed ? "lg:sr-only" : undefined}>Documentation</span>
        </Link>
      </div>
    </nav>
  );

  return (
    <div className={cx("console-frame relative z-10 flex min-h-dvh lg:py-3 lg:pr-3", isIncidentList && "h-dvh overflow-hidden")}>
      <aside className={cx("sticky top-3 hidden h-[calc(100dvh-1.5rem)] shrink-0 motion-safe:transition-[width] motion-safe:duration-300 motion-safe:ease-[cubic-bezier(0.22,1,0.36,1)] lg:block", sidebarCollapsed ? "w-[68px]" : "w-[224px]")}>{sidebar}</aside>
      <AnimatePresence>
        {drawer && (
          <>
            <motion.div className="fixed inset-0 z-40 bg-black/40 lg:hidden" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: reduceMotion ? 0 : 0.22 }} onClick={() => setDrawer(false)} />
            <motion.aside
              className="glass glass-strong fixed inset-y-2 left-2 z-50 w-[248px] lg:hidden"
              initial={{ x: reduceMotion ? "0%" : "-105%" }}
              animate={{ x: "0%" }}
              exit={{ x: reduceMotion ? "0%" : "-105%", transition: { duration: reduceMotion ? 0 : 0.22, ease: [0.4, 0, 0.8, 0.4] } }}
              transition={{ duration: reduceMotion ? 0 : 0.3, ease: [0.22, 1, 0.36, 1] }}
            >
              {sidebar}
            </motion.aside>
          </>
        )}
      </AnimatePresence>
      <div className="flex min-w-0 flex-1 flex-col bg-[var(--workspace-surface)] lg:rounded-[18px] lg:border lg:border-line">
        <div className="sticky top-0 z-30 shrink-0 lg:-mx-px lg:-mt-[calc(0.75rem+1px)] lg:bg-[var(--frame-surface)] lg:pt-3">
        <header className="flex h-14 items-center gap-3 border-b border-line bg-[var(--workspace-surface)] px-4 lg:rounded-t-[18px] lg:border-x lg:border-t lg:px-6">
          <button type="button" className={cx(sidebarToggleClass, "grid lg:hidden")} onClick={() => setDrawer(true)} aria-label="Open navigation" aria-expanded={drawer}>
            <PanelLeft className="size-[18px]" />
          </button>
          <div className="flex min-w-0 items-center gap-2.5">
            {section && <span className="hidden shrink-0 items-center gap-2.5 text-[12px] text-fg-3 xl:flex">{section.label}<span aria-hidden>/</span></span>}
            <ProjectPicker route={rel} />
            {c.switchingProject && <span className="sr-only" role="status">Switching project…</span>}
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
          <div className="ml-auto flex items-center gap-1.5 sm:min-w-56 sm:max-w-xl sm:flex-1">
            <button onClick={() => setPalette(true)} aria-label="Search console" className="flex h-8 items-center gap-2 rounded-lg border border-line bg-[var(--workspace-surface)] px-2.5 text-[12.5px] text-fg-3 transition-colors hover:border-line-2 hover:text-fg-2 sm:flex-1">
              <Search className="size-3.5 shrink-0" /> <span className="hidden sm:inline">Search</span> <span className="ml-auto hidden sm:inline-flex"><Kbd>⌘K</Kbd></span>
            </button>
            <button onClick={toggle} className="grid size-8 shrink-0 place-items-center rounded-[9px] text-fg-3 hover:text-fg" aria-label="Toggle light and dark theme">
              <Sun className="hidden size-4 dark:block" />
              <Moon className="size-4 dark:hidden" />
            </button>
            {c.kind === "live" && (
              <button onClick={async () => { await signOut(); router.replace("/login"); }} className="h-8 shrink-0 rounded-[9px] px-2.5 text-[12.5px] whitespace-nowrap text-fg-3 hover:text-fg">Sign out</button>
            )}
          </div>
        </header>
        </div>
        {c.error && (
          <div role="alert" className="mx-4 mt-4 rounded-xl px-4 py-3 text-[13px] text-ember ring-1 ring-ember/30 lg:mx-6">
            {c.kind === "live" ? `Cannot reach the Veyl engine: ${c.error}` : `Demo data failed to load: ${c.error}`}
          </div>
        )}
        <main className={cx("min-w-0 flex-1 px-4 pt-3 pb-[calc(88px+env(safe-area-inset-bottom,0px))] lg:px-6 lg:pb-6", isIncidentList && "flex min-h-0 flex-col")}>
          <div className={cx("mx-auto w-full max-w-[2200px]", isIncidentList && "flex min-h-0 flex-1 flex-col")}>
            {section && section.tabs.length > 1 && (
              <div className="console-tabs sticky top-14 z-20 -mx-4 mb-4 px-4 pt-2 lg:top-[4.25rem] lg:-mx-6 lg:px-6">
                <div role="tablist" aria-label={section.label} className="flex gap-1 overflow-x-auto overflow-y-hidden border-b border-line [scrollbar-width:none]">
                  {section.tabs.map((t) => {
                    const on = tabActive(t.href, rel);
                    return (
                      <Link key={t.href} role="tab" aria-selected={on} href={c.base + t.href} className={cx("relative shrink-0 px-3 pt-1 pb-2.5 text-[13px] font-medium whitespace-nowrap transition-colors", on ? "text-fg" : "text-fg-3 hover:text-fg-2")}>
                        {t.label}
                        {on && <motion.span layoutId="section-tab" className="absolute inset-x-2 bottom-0 h-0.5 rounded-full bg-fg" transition={{ type: "spring", stiffness: 500, damping: 40 }} />}
                      </Link>
                    );
                  })}
                </div>
              </div>
            )}
            {/* Enter-only fade: the next screen never waits for the previous one to animate out. */}
            <motion.div inert={c.switchingProject && !rel.startsWith("/connect")} className={cx("console-content", isIncidentList && "flex min-h-0 flex-1 flex-col")} key={rel.startsWith("/connect") ? "connect" : `${c.project?.id ?? ""}:${rel.split("/")[1] ?? "root"}`} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}>
              {children}
            </motion.div>
          </div>
        </main>
      </div>
      <AskVeyl key={c.project?.id} />
      <nav aria-label="Quick navigation" className="fixed inset-x-3 bottom-[calc(12px+env(safe-area-inset-bottom,0px))] z-30 lg:hidden">
        <div className="glass glass-strong mx-auto flex h-14 max-w-md items-stretch justify-around rounded-[18px]! px-1">
          {SECTIONS.map((s) => {
            const active = s.tabs.some((t) => tabActive(t.href, rel));
            return (
              <Link key={s.label} href={c.base + s.tabs[0].href} aria-current={active ? "page" : undefined} className={cx("relative flex flex-1 flex-col items-center justify-center gap-0.5 text-[10.5px] font-medium transition-colors", active ? "text-fg" : "text-fg-3")}>
                {active && <motion.span layoutId="tab-active" className="absolute inset-x-1 inset-y-1.5 rounded-[12px] bg-accent-soft" transition={{ type: "spring", stiffness: 500, damping: 40 }} />}
                <s.icon className="relative size-[18px]" strokeWidth={1.8} />
                <span className="relative">{s.short}</span>
              </Link>
            );
          })}
        </div>
      </nav>
      <Palette open={palette} onClose={() => setPalette(false)} toggleTheme={toggle} />
    </div>
  );
}

function ProjectPicker({ route }: { route: string }) {
  const c = useConsole();
  const [open, setOpen] = useState(false);
  const picker = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const panelId = useId();
  const unavailable = !c.ready || !!c.switchingProject;
  const expanded = open && !unavailable;

  useEffect(() => {
    if (!expanded) return;
    const dismissOutside = (event: PointerEvent) => {
      if (!picker.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", dismissOutside);
    return () => document.removeEventListener("pointerdown", dismissOutside);
  }, [expanded]);

  if (!c.selectProject) return <span className="truncate text-[13px] font-medium">{c.project?.name ?? (c.ready ? "No project" : "Loading…")}</span>;

  const label = c.switchingProject ? "Switching project…" : c.project ? c.project.name || c.project.id : c.ready ? "Select project" : "Loading…";
  const dismiss = () => {
    setOpen(false);
    trigger.current?.focus();
  };
  const row = "flex h-8 w-full cursor-pointer items-center gap-2 rounded-md px-2.5 text-left text-[13px] text-fg-2 transition-colors hover:bg-accent-soft hover:text-fg";

  return (
    <div ref={picker} className="relative min-w-0" onBlur={(event) => {
      if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false);
    }} onKeyDown={(event) => {
      if (event.key === "Escape" && expanded) {
        event.preventDefault();
        dismiss();
      }
    }}>
      <button ref={trigger} type="button" aria-label={`Active project: ${label}`} aria-expanded={expanded} aria-controls={expanded ? panelId : undefined} aria-disabled={unavailable} onClick={() => { if (!unavailable) setOpen(!expanded); }} className={cx("flex h-8 w-full min-w-0 max-w-[11rem] cursor-pointer items-center gap-2 rounded-lg border border-line px-2.5 text-[13px] font-medium transition-colors hover:border-line-2 hover:bg-accent-soft aria-disabled:cursor-wait sm:max-w-[15rem]", expanded && "border-line-2 bg-accent-soft")}>
        <span className="truncate">{label}</span>
        <ChevronDown aria-hidden="true" className={cx("ml-auto size-3.5 shrink-0 text-fg-3 motion-safe:transition-transform", expanded && "rotate-180")} />
      </button>
      {expanded && (
        <div id={panelId} role="group" aria-label="Project options" className="absolute top-full left-0 z-10 mt-1.5 w-56 max-w-[calc(100vw-5rem)] rounded-xl border border-line bg-[var(--workspace-surface)] p-1 shadow-lg">
          {c.projects.length > 0 && (
            <div className="max-h-56 space-y-0.5 overflow-y-auto p-0.5">
              {c.projects.map((project) => {
                const active = project.id === c.project?.id;
                return (
                  <button type="button" key={project.id} aria-current={active || undefined} className={cx(row, active && "bg-accent-soft font-medium text-fg")} onClick={() => {
                    dismiss();
                    if (active) return;
                    if (route.startsWith("/incidents/") || route.startsWith("/replay/")) go(c.base + "/incidents");
                    void c.selectProject?.(project.id);
                  }}>
                    <span className="truncate">{project.name || project.id}</span>
                    {active && <Check aria-hidden="true" className="ml-auto size-3.5 shrink-0 text-veyl" />}
                  </button>
                );
              })}
            </div>
          )}
          <div className={cx("p-0.5", c.projects.length > 0 && "mt-0.5 border-t border-line pt-1")}>
            <button type="button" className={row} onClick={() => { dismiss(); go(c.base + "/connect"); }}>
              <Plus aria-hidden="true" className="size-3.5 shrink-0" /> Connect project
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

function Palette({ open, onClose, toggleTheme }: { open: boolean; onClose: () => void; toggleTheme: () => void }) {
  const c = useConsole();
  const router = useRouter();
  const nav = (href: string) => { onClose(); if (href.startsWith(c.base)) go(href); else router.push(href); };
  return (
    <AnimatePresence>
      {open && (
        <motion.div className="fixed inset-0 z-[80] flex items-start justify-center bg-black/30 px-4 pt-[8dvh] backdrop-blur-[2px] sm:pt-[14dvh]" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={onClose}>
          <motion.div initial={{ opacity: 0, scale: 0.97, y: -8 }} animate={{ opacity: 1, scale: 1, y: 0 }} exit={{ opacity: 0, scale: 0.98 }} transition={{ type: "spring", stiffness: 500, damping: 36 }} className="w-full max-w-[560px] overflow-hidden rounded-2xl border border-line-2 bg-[var(--workspace-surface)] shadow-xl" onClick={(e) => e.stopPropagation()}>
            <Command label="Command palette" loop className="flex max-h-[80dvh] flex-col" onKeyDown={(e) => e.key === "Escape" && onClose()}>
              <div className="flex shrink-0 items-center gap-2 border-b border-line p-2.5">
                <div className="flex min-w-0 flex-1 items-center gap-2 rounded-lg border border-line px-2.5 focus-within:border-steel">
                  <Search aria-hidden="true" className="size-4 shrink-0 text-fg-3" />
                  <Command.Input autoFocus placeholder="Jump to a screen, incident or action…" className="h-9 min-w-0 flex-1 bg-transparent text-[14px] text-fg placeholder:text-fg-3 focus-visible:outline-hidden!" />
                </div>
                <button type="button" onClick={onClose} aria-label="Close" className="grid size-8 shrink-0 cursor-pointer place-items-center rounded-lg text-fg-3 hover:bg-accent-soft hover:text-fg"><X aria-hidden="true" className="size-4" /></button>
              </div>
              <Command.List className="min-h-0 max-h-[360px] overflow-y-auto overscroll-contain p-2 [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-[10.5px] [&_[cmdk-group-heading]]:tracking-[0.14em] [&_[cmdk-group-heading]]:text-fg-3 [&_[cmdk-group-heading]]:uppercase">
                <Command.Empty className="px-3 py-6 text-center text-[13px] text-fg-3">No results.</Command.Empty>
                <Command.Group heading="Navigate">
                  {ALL_TABS.map((it) => (
                    <Item key={it.href} onSelect={() => nav(c.base + it.href)} hint={<span className="flex gap-1"><Kbd>g</Kbd><Kbd>{it.key}</Kbd></span>}>
                      <it.icon className="size-4 opacity-70" strokeWidth={1.8} /> {it.label}
                    </Item>
                  ))}
                </Command.Group>
                {c.incidents.length > 0 && (
                  <Command.Group heading="Incidents">
                    {c.incidents.slice(0, 12).map((i) => (
                      <Item key={i.id} value={`${i.source} ${i.summary} ${i.id}`} onSelect={() => nav(`${c.base}/incidents/${i.id}`)} hint={<span className="text-[11px] text-fg-3">{i.confidence}</span>}>
                        <span className="font-mono text-[12px]">{i.source}</span>
                        <span className="truncate text-fg-3">{i.summary}</span>
                      </Item>
                    ))}
                  </Command.Group>
                )}
                <Command.Group heading="Actions">
                  <Item onSelect={() => { toggleTheme(); onClose(); }}>Toggle light / dark theme</Item>
                  {c.incidents[0] && <Item onSelect={() => nav(`${c.base}/replay/${c.incidents.find((i) => i.confidence === "high")?.id ?? c.incidents[0].id}`)}>Replay the latest high-confidence attack</Item>}
                  <Item onSelect={() => nav("/docs")}>Open documentation</Item>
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
