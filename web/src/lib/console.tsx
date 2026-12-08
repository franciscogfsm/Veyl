"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, useSyncExternalStore, type ReactNode } from "react";
import { ShellFallback } from "@/components/console/shell-fallback";
import { useToast } from "@/components/ui/toast";
import { getToken } from "@/lib/auth";
import type {
  AuditEntry, DeltaReport, DemoDataset, GuardEvidence, Health, Incident, Label, Mitigation, Mode, Observation, Project, SensorFamily, SensorRuleView, Snapshot, TrafficMinute,
} from "@/lib/types";

/** Everything a console screen needs. Implemented by the demo dataset and the live engine API. */
export interface ConsoleState {
  kind: "demo" | "live";
  base: string;
  ready: boolean;
  error?: string;
  project?: Project;
  projects: Project[];
  switchingProject?: boolean;
  selectProject?: (id: string) => Promise<boolean>;
  health?: Health;
  incidents: Incident[];
  delta?: DeltaReport;
  mitigations: Mitigation[];
  audit: AuditEntry[];
  families: SensorFamily[];
  sensorRules: SensorRuleView[];
  trap?: string; // this project's robots.txt decoy path, when its rule fits
  guards: GuardEvidence[];
  traffic: TrafficMinute[]; // live: per-minute requests from the Log Drain (empty without one)
  feed: Observation[];
  snapshots: Snapshot[];
  now: Date; // demo: replay clock; live: wall clock
  killed: boolean;
  demo?: DemoDataset;
  getIncident: (id: string) => Promise<Incident | undefined>;
  actions: {
    label: (id: string, l: Label) => Promise<void>;
    setMode: (m: Mode) => Promise<void>;
    approve: (id: string) => Promise<void>;
    block: (incidentId: string) => Promise<void>;
    deleteIncident: (incidentId: string) => Promise<void>;
    reject: (id: string) => Promise<void>;
    rollback: (id: string) => Promise<void>;
    kill: () => Promise<void>;
    release: () => Promise<void>;
    setAllowlist: (entries: string[]) => Promise<void>;
    promoteGuard: (family: string, duration: string) => Promise<void>;
    demoteGuard: (family: string) => Promise<void>;
    installSensors: () => Promise<void>;
    refresh: () => Promise<void>;
  };
}

const Ctx = createContext<ConsoleState | null>(null);

export function useConsole() {
  const c = useContext(Ctx);
  if (!c) throw new Error("useConsole outside ConsoleProvider");
  return c;
}

const noop = () => () => {};

export function ConsoleProvider({ kind, base, children }: { kind: "demo" | "live"; base: string; children: ReactNode }) {
  // The console is data-driven and client-only: server and first client render are the same
  // skeleton, so hydration can never race the data fetch.
  const mounted = useSyncExternalStore(noop, () => true, () => false);
  if (!mounted) return <ShellFallback />;
  return kind === "demo" ? <DemoProvider base={base}>{children}</DemoProvider> : <LiveProvider base={base}>{children}</LiveProvider>;
}

/* ------------------------------------------------------------------ *
 * Demo: the real engine's output on synthetic traffic. Actions change
 * local state only and say so.
 * ------------------------------------------------------------------ */

const REPLAY_START_MIN = 38;
const REPLAY_MS_PER_MIN = 1400;

function DemoProvider({ base, children }: { base: string; children: ReactNode }) {
  const toast = useToast();
  const [ds, setDs] = useState<DemoDataset>();
  const [error, setError] = useState<string>();
  const [mode, setModeState] = useState<Mode>("shadow");
  const [labels, setLabels] = useState<Record<string, Label>>({});
  const [mitStatus, setMitStatus] = useState<Record<string, Mitigation["status"]>>({});
  const [killed, setKilled] = useState(false);
  const [allowlist, setAllowlistState] = useState<string[]>(["198.51.100.0/24"]);
  const [guardsOn, setGuardsOn] = useState<Record<string, string>>({});
  const [minute, setMinute] = useState(REPLAY_START_MIN);

  useEffect(() => {
    fetch("/demo/dataset.json")
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`dataset ${r.status}`))))
      .then(setDs)
      .catch((e) => setError(String(e)));
  }, []);

  // Replay clock: loops through the scenario so Live Activity keeps moving.
  useEffect(() => {
    if (!ds) return;
    const t = setInterval(() => setMinute((m) => (m + 1 >= ds.meta.minutes ? REPLAY_START_MIN : m + 1)), REPLAY_MS_PER_MIN);
    return () => clearInterval(t);
  }, [ds]);

  const local = useCallback((title: string, body?: string) => toast({ title, body: body ?? "Demo: applied to local synthetic state only.", tone: "success" }), [toast]);

  const state = useMemo<ConsoleState>(() => {
    const view = mode === "shadow" || !ds ? ds : { ...ds, delta: ds.enforce.delta, incidents: ds.enforce.incidents };
    const start = ds ? new Date(ds.meta.start).getTime() : 0;
    const now = new Date(start + minute * 60_000);
    const incidents = (view?.incidents ?? []).map((i) => ({ ...i, label: labels[i.id] ?? i.label }));
    const mitigations: Mitigation[] =
      mode === "shadow" || !ds
        ? []
        : ds.enforce.mitigations.map((m) => ({
            ...m,
            status: mitStatus[m.id] ?? (mode === "approval" ? "proposed" : m.status),
            actor: mode === "approval" ? "engine" : m.actor,
          }));
    const guards: GuardEvidence[] = (ds?.sensors.families ?? [])
      .filter((f) => f.promotable)
      .map((f) => {
        const hit = incidents.filter((i) => (i.families[f.id] ?? 0) > 0);
        const corroborated = hit.filter((i) => (i.confidence === "medium" || i.confidence === "high") && i.signals.length > 1).length;
        const legitimate = hit.filter((i) => i.label === "legitimate").length;
        const escaped = hit.filter((i) => i.label !== "legitimate" && i.confidence === "high" && i.shadow?.allowedAfter === 0).length;
        const active = guardsOn[f.id] ?? "";
        const safe = f.id !== "exploit_payload"; // mirrors engine: only lookalike families need evidence
        const recommend = !active && legitimate === 0 && (safe || (hit.length >= 3 && corroborated / hit.length >= 0.6));
        return {
          family: f.id, title: f.title, description: f.description, sources: hit.length, corroborated, legitimate, escaped, active, recommend,
          reason: active ? "Guard active. Vercel enforces it natively; blocks expire without Veyl." : recommend && safe ? "Safe to enable now: no browser or real visitor ever sends these requests, so no evidence is needed. It denies the request only." : recommend ?"Every matching source looked malicious on independent evidence, and none was labelled legitimate." : legitimate ? "A reviewer labelled a matching source legitimate." : "Not enough corroborated Shadow Mode evidence yet.",
        };
      });
    const project: Project | undefined = ds && { ...ds.project, mode, allowlist, sensors_installed: true, write_connection_id: "conn_demo", health: ds.health };
    const ok = async () => {};
    return {
      kind: "demo", base, ready: !!ds, error, project, projects: project ? [project] : [], health: ds?.health, incidents,
      delta: view?.delta, mitigations, audit: [...(mode === "shadow" ? ds?.audit ?? [] : ds?.enforce.audit ?? [])].reverse(),
      families: ds?.sensors.families ?? [], sensorRules: ds?.sensors.rules ?? [], guards, traffic: [],
      feed: (ds?.feed ?? []).filter((o) => new Date(o.end).getTime() <= now.getTime()),
      snapshots: ds?.snapshots ?? [], now, killed, demo: ds,
      getIncident: async (id) => incidents.find((i) => i.id === id),
      actions: {
        label: async (id, l) => { setLabels((x) => ({ ...x, [id]: l })); local(l ? `Labelled ${l}` : "Label cleared"); },
        setMode: async (m) => {
          if (killed && m !== "shadow") { toast({ title: "Kill switch engaged", body: "Release it before leaving Shadow Mode.", tone: "warning" }); return; }
          setModeState(m);
          local(`Mode: ${m}`, m === "shadow" ? "Demo: back to detection only." : "Demo: showing the real engine's enforce-mode run on the same synthetic traffic.");
        },
        approve: async (id) => { setMitStatus((x) => ({ ...x, [id]: "applied" })); local("Mitigation applied", "Demo: the veyl:enforce rule would now include this source."); },
        block: async () => local("Blocked for 1 hour", "Demo: Vercel would now deny this source."),
        deleteIncident: async () => local("Incident deleted", "Demo: the live engine removes it and unblocks its source."),
        reject: async (id) => { setMitStatus((x) => ({ ...x, [id]: "rejected" })); local("Mitigation rejected"); },
        rollback: async (id) => { setMitStatus((x) => ({ ...x, [id]: "rolled_back" })); local("Unblocked"); },
        kill: async () => { setKilled(true); setModeState("shadow"); toast({ title: "Kill switch engaged", body: "Demo: Veyl rules disabled, project back in Shadow Mode.", tone: "danger" }); },
        release: async () => { setKilled(false); local("Kill switch released", "Demo: still in Shadow Mode."); },
        setAllowlist: async (e) => { setAllowlistState(e); local("Allowlist saved"); },
        promoteGuard: async (f, d) => { setGuardsOn((x) => ({ ...x, [f]: d })); local(`Guard enabled: ${f}`, `Demo: deny + ${d} persistent action, allowlist excluded.`); },
        demoteGuard: async (f) => { setGuardsOn((x) => { const y = { ...x }; delete y[f]; return y; }); local(`Guard removed: ${f}`); },
        installSensors: async () => local("Sensors already installed", "Demo: 7 log-only rules."),
        refresh: ok,
      },
    };
  }, [ds, error, mode, labels, mitStatus, killed, allowlist, guardsOn, minute, base, local, toast]);

  return <Ctx.Provider value={state}>{children}</Ctx.Provider>;
}

/* ------------------------------------------------------------------ *
 * Live: the Veyl engine API. Credentials never reach the browser;
 * only the user's session token is sent.
 * ------------------------------------------------------------------ */

/** Engine base URL. "/" (the one-machine Docker install) becomes "": same-origin calls. */
export const API = (process.env.NEXT_PUBLIC_VEYL_API_URL ?? "http://localhost:8080").replace(/\/+$/, "");

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const token = await getToken();
  const res = await fetch(API + path, { ...init, headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}), ...init?.headers } });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error((body as { error?: string }).error ?? `Request failed (${res.status})`);
  return body as T;
}

type Plan = { families: SensorFamily[]; rules: SensorRuleView[]; plan?: { trap?: string } };
type Snap = { projects: Project[]; pid?: string; incidents: Incident[]; delta?: DeltaReport; mitigations: Mitigation[]; audit: AuditEntry[]; health?: { health: Health; killed: boolean }; plan: Plan; guards: GuardEvidence[]; traffic?: TrafficMinute[] };

/** Last good console data, so a reload paints instantly while fresh data loads. Cleared on sign-out. */
export const CACHE_KEY = "veyl-console-cache";
function readCache(): Snap | undefined {
  try { return JSON.parse(localStorage.getItem(CACHE_KEY) ?? "null") ?? undefined; } catch { return undefined; }
}

function LiveProvider({ base, children }: { base: string; children: ReactNode }) {
  const toast = useToast();
  const [snap, setSnap] = useState<Snap | undefined>(readCache);
  const [ready, setReady] = useState(() => !!snap);
  const [error, setError] = useState<string>();
  const [feed, setFeed] = useState<Observation[]>([]);
  const [now, setNow] = useState(() => new Date()); // client-only provider, so no prerender mismatch
  const pidRef = useRef<string | undefined>(snap?.pid);
  const [switchingProject, setSwitchingProject] = useState(false);
  const switching = useRef(false);
  const version = useRef(0);

  const load = useCallback(async (requested?: string) => {
    if (!requested && switching.current) return false;
    const revision = version.current;
    // Everything for one project, in a single parallel round.
    const fetchFor = (id?: string) => {
      const q = id ? `?project=${encodeURIComponent(id)}` : "";
      return Promise.all([
        api<Incident[]>(`/api/v1/incidents${q}`), api<DeltaReport>(`/api/v1/delta${q}`),
        api<Mitigation[]>(`/api/v1/mitigations${q}`), api<AuditEntry[]>("/api/v1/audit?limit=300"),
        id ? api<{ health: Health; killed: boolean }>(`/api/v1/projects/${id}/health`) : undefined,
        id ? api<Plan>(`/api/v1/projects/${id}/sensors/plan`) : undefined,
        id ? api<{ guards: GuardEvidence[] }>(`/api/v1/projects/${id}/guards`) : undefined,
        id ? api<{ minutes: TrafficMinute[] }>(`/api/v1/projects/${id}/traffic`).catch(() => undefined) : undefined,
      ]);
    };
    try {
      // The project list and the last-known project's data go out together; only a changed project costs a second round.
      const guess = requested ?? pidRef.current;
      const [ps, early] = await Promise.all([api<(Project & { health: Health })[]>("/api/v1/projects"), guess ? fetchFor(guess).catch(() => undefined) : undefined]);
      const available = guess && ps.some((p) => p.id === guess);
      if (requested && !available) throw new Error("This project is no longer available.");
      const id = available ? guess : ps[0]?.id;
      const [incidents, delta, mitigations, audit, health, plan, g, tr] = id === guess && early ? early : await fetchFor(id);
      if (version.current !== revision) return false;
      pidRef.current = id;
      const next: Snap = { projects: ps, pid: id, incidents, delta, mitigations, audit, health, plan: plan ?? { families: [], rules: [] }, guards: g?.guards ?? [], traffic: tr?.minutes ?? [] };
      setSnap(next);
      try { localStorage.setItem(CACHE_KEY, JSON.stringify(next)); } catch {} // quota: the cache is only a speed-up
      setError(undefined);
      return true;
    } catch (e) {
      if (version.current === revision) {
        const message = e instanceof Error ? e.message : String(e);
        if (requested) toast({ title: "Could not open project", body: message, tone: "danger" });
        else setError(message);
      }
      return false;
    } finally {
      if (version.current === revision) {
        setReady(true);
        setNow(new Date());
      }
    }
  }, [toast]);

  const selectProject = useCallback(async (id: string) => {
    if (switching.current) return false;
    switching.current = true;
    version.current++;
    setSwitchingProject(true);
    try {
      return await load(id);
    } finally {
      switching.current = false;
      setSwitchingProject(false);
    }
  }, [load]);

  // Poll only while the tab is visible; catch up as soon as it is shown again.
  useEffect(() => {
    void Promise.resolve().then(() => load());
    const t = setInterval(() => document.visibilityState === "visible" && load(), 20_000);
    const onVis = () => document.visibilityState === "visible" && load();
    document.addEventListener("visibilitychange", onVis);
    return () => { clearInterval(t); document.removeEventListener("visibilitychange", onVis); };
  }, [load]);

  // Live Activity over Server-Sent Events. Every event also refreshes the rest of the console
  // (incidents, delta, counters), so nothing needs a reload: soon after an incident, at most
  // every 3 seconds while requests stream in.
  useEffect(() => {
    let es: EventSource | undefined;
    let closed = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let last = 0;
    const soon = (ms: number) => {
      if (timer) return;
      timer = setTimeout(() => { timer = undefined; last = Date.now(); void load(); }, Math.max(ms, 3000 - (Date.now() - last)));
    };
    getToken().then((tok) => {
      if (closed || !tok) return;
      es = new EventSource(`${API}/api/v1/live?access_token=${encodeURIComponent(tok)}`);
      es.addEventListener("observation", (e) => {
        const ev = JSON.parse((e as MessageEvent).data) as { obs: Observation };
        setFeed((f) => [...f.slice(-499), ev.obs]);
        soon(1000);
      });
      es.addEventListener("incident", () => soon(300));
    });
    return () => { closed = true; es?.close(); if (timer) clearTimeout(timer); };
  }, [load]);

  const run = useCallback(async (title: string, fn: () => Promise<unknown>) => {
    try {
      await fn();
      toast({ title, tone: "success" });
      await load();
    } catch (e) {
      toast({ title: "Action failed", body: e instanceof Error ? e.message : String(e), tone: "danger" });
    }
  }, [load, toast]);

  const state = useMemo<ConsoleState>(() => {
    const { projects = [], pid, incidents = [], delta, mitigations = [], audit = [], health, plan = { families: [], rules: [] }, guards = [] } = snap ?? {};
    const project = projects.find((p) => p.id === pid);
    const P = `/api/v1/projects/${pid}`;
    const post = (path: string, body?: unknown, method = "POST") => api(path, { method, body: body ? JSON.stringify(body) : undefined });
    return {
      kind: "live", base, ready, error, project, projects, switchingProject, selectProject, health: health?.health, incidents, delta, mitigations, audit,
      families: plan.families, sensorRules: plan.rules, trap: plan.plan?.trap, guards, traffic: snap?.traffic ?? [], feed: feed.filter((o) => o.projectId === pid), snapshots: [], now, killed: health?.killed ?? false,
      getIncident: async (id) => (await api<{ incident: Incident }>(`/api/v1/incidents/${encodeURIComponent(id)}`)).incident,
      actions: {
        label: (id, l) => run(l ? `Labelled ${l}` : "Label cleared", () => post(`/api/v1/incidents/${id}/label`, { label: l })),
        setMode: (m) => run(`Mode: ${m}`, () => post(`${P}/mode`, { mode: m }, "PUT")),
        approve: (id) => run("Mitigation applied", () => post(`/api/v1/mitigations/${id}/approve`)),
        block: (id) => run("Blocked for 1 hour", () => post(`/api/v1/incidents/${encodeURIComponent(id)}/block`)),
        deleteIncident: (id) => run("Incident deleted", () => post(`/api/v1/incidents/${encodeURIComponent(id)}`, undefined, "DELETE")),
        reject: (id) => run("Mitigation rejected", () => post(`/api/v1/mitigations/${id}/reject`)),
        rollback: (id) => run("Unblocked", () => post(`/api/v1/mitigations/${id}/rollback`)),
        kill: () => run("Kill switch engaged", () => post(`${P}/killswitch`)),
        release: () => run("Kill switch released", () => post(`${P}/killswitch`, undefined, "DELETE")),
        setAllowlist: (entries) => run("Allowlist saved", () => post(`${P}/allowlist`, { entries }, "PUT")),
        promoteGuard: (family, duration) => run(`Guard enabled: ${family}`, () => post(`${P}/guards`, { family, duration, confirm: true })),
        demoteGuard: (family) => run(`Guard removed: ${family}`, () => post(`${P}/guards/${family}`, undefined, "DELETE")),
        installSensors: () => run("Sensors reconciled", async () => {
          const r = (await post(`${P}/sensors`, { confirm: true })) as { skipped?: string[] } | undefined;
          if (r?.skipped?.length) throw new Error(`Vercel refused ${r.skipped.join(", ")}. The other sensors are installed.`);
        }),
        refresh: async () => { await load(); },
      },
    };
  }, [base, ready, error, snap, feed, now, run, load, selectProject, switchingProject]);

  return <Ctx.Provider value={state}>{children}</Ctx.Provider>;
}
