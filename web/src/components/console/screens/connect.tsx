"use client";

import { Check, KeyRound, Lock, Plug, ShieldCheck } from "@/components/brand/icons";
import { AnimatePresence, motion } from "motion/react";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";
import { PageHeader } from "@/components/console/common";
import { Badge, Button, Glass, cx } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/toast";
import { getToken } from "@/lib/auth";
import { API, api, useConsole } from "@/lib/console";

const STEPS = ["Authorize", "Select project", "Shadow Mode", "Sensors"];

export function Connect() {
  const c = useConsole();
  const params = useSearchParams();
  const router = useRouter();
  const toast = useToast();
  const [step, setStep] = useState(0);
  const [conn, setConn] = useState<string | null>(params.get("connection"));
  const [projects, setProjects] = useState<{ id: string; name: string }[]>([]);
  const [chosen, setChosen] = useState<string>();
  const [plan, setPlan] = useState("pro");
  const [token, setToken] = useState("");
  const [teamId, setTeamId] = useState("");
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<string>();
  const [teams, setTeams] = useState<{ id: string; name: string }[]>([]);
  const [viaToken, setViaToken] = useState(false);
  const [oauthOn, setOauthOn] = useState({ read: true, write: true });
  const [saved, setSaved] = useState<{ id: string; method: string; label: string; createdAt: string }>(); // newest usable read access
  const demo = c.kind === "demo";

  useEffect(() => {
    if (!demo) api<{ oauth?: { read: boolean; write: boolean } }>("/api/v1/auth/config").then((r) => r.oauth && setOauthOn(r.oauth)).catch(() => {});
    if (!demo) api<{ id: string; access: string; method: string; label: string; createdAt: string; usable: boolean }[]>("/api/v1/connections")
      .then((cs) => setSaved(cs.filter((x) => x.usable && x.access === "read").sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0]))
      .catch(() => {});
  }, [demo]);

  // Write access granted (token, or return from Vercel's consent screen): attach it to the project, then install sensors.
  const grantWrite = (project: string, connection: string) =>
    api(`/api/v1/projects/${project}/write`, { method: "PUT", body: JSON.stringify({ connectionId: connection }) })
      .then(() => api<{ skipped?: string[] }>(`/api/v1/projects/${project}/sensors`, { method: "POST", body: JSON.stringify({ confirm: true }) }))
      .then(async (res) => {
        await c.actions.refresh();
        const skipped = res.skipped?.length ?? 0;
        toast({ title: "Sensors installed", body: skipped ? `Log-only rules are live. Vercel refused ${skipped} (some rules need a higher plan); the rest are running.` : "Log-only rules are live. They never block a request.", tone: "success" });
        router.push(c.base);
      })
      .catch((e) => toast({ title: "Could not add sensors", body: e instanceof Error ? e.message : String(e), tone: "danger" }));

  useEffect(() => {
    if (params.get("error")) toast({ title: "Authorization did not complete", body: "Nothing was stored. Try again or use a scoped token.", tone: "warning" });
  }, [params, toast]);

  useEffect(() => {
    if (!conn || demo) return;
    const pending = sessionStorage.getItem("veyl.pendingWrite");
    if (pending) { sessionStorage.removeItem("veyl.pendingWrite"); grantWrite(pending, conn); return; }
    api<{ id: string; name: string }[]>(`/api/v1/connections/${conn}/projects`).then((p) => { setProjects(p); if (p.length === 1) setChosen(p[0].id); setStep(1); }).catch((e) => toast({ title: "Could not list projects", body: String(e.message ?? e), tone: "danger" }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [conn, demo, toast]);

  const oauth = async (access: "read" | "write") => {
    if (demo) { setConn("conn_demo"); setProjects([{ id: "prj_demo", name: "acme-storefront" }, { id: "prj_docs", name: "acme-docs" }]); setStep(1); return; }
    setBusy(true);
    try {
      const { url } = await api<{ url: string }>("/api/v1/connections/oauth", { method: "POST", body: JSON.stringify({ access }) });
      window.location.href = url;
    } catch (e) {
      toast({ title: "Sign in with Vercel unavailable", body: e instanceof Error ? e.message : String(e), tone: "warning" });
      setBusy(false);
    }
  };

  const withToken = async () => {
    setBusy(true);
    try {
      const res = await fetch(API + "/api/v1/connections/token", { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${await getToken()}` }, body: JSON.stringify({ token, teamId, access: "read", label: "Scoped token" }) });
      const r = await res.json().catch(() => ({}));
      if (res.status === 409 && r.teams) { setTeams(r.teams); setTeamId(r.teams[0].id); return; } // several teams: pick one; the token stays in the field
      if (!res.ok) throw new Error(r.error ?? `Request failed (${res.status})`);
      setToken("");
      setViaToken(true);
      setConn(r.id);
    } catch (e) {
      toast({ title: "Token rejected", body: e instanceof Error ? e.message : String(e), tone: "danger" });
    } finally { setBusy(false); }
  };

  const create = async () => {
    if (demo) { setStep(2); return; }
    setBusy(true);
    try {
      const p = await api<{ id: string }>("/api/v1/projects", { method: "POST", body: JSON.stringify({ connectionId: conn, providerProjectId: chosen, name: projects.find((x) => x.id === chosen)?.name ?? chosen, plan }) });
      setCreated(p.id);
      setStep(2);
      await c.actions.refresh();
    } catch (e) {
      toast({ title: "Could not connect project", body: e instanceof Error ? e.message : String(e), tone: "danger" });
    } finally { setBusy(false); }
  };

  return (
    <>
      <PageHeader title={demo ? "Onboarding preview" : "Connect a Vercel project"} description="Read-only by default. No middleware, no DNS changes, no code changes, nothing in your request path. Write access is a separate, explicit step." eyebrow={demo && <Badge tone="outline">Preview: no real account is contacted</Badge>} />
      <ol className="mb-6 flex flex-wrap gap-2">
        {STEPS.map((s, i) => (
          <li key={s} className={cx("flex items-center gap-2 rounded-full px-3 py-1 text-[12px] ring-1", i <= step ? "text-fg ring-steel" : "text-fg-3 ring-line-2")}>
            <span className={cx("grid size-4 place-items-center rounded-full text-[10px]", i < step ? "bg-fg text-bg" : "ring-1 ring-current")}>{i < step ? <Check className="size-2.5" /> : i + 1}</span>{s}
          </li>
        ))}
      </ol>
      <AnimatePresence mode="wait">
        <motion.div key={step} initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }} transition={{ type: "spring", stiffness: 300, damping: 30 }} className="max-w-2xl">
          {step === 0 && (
            <Glass className="p-6">
              <p className="text-[15px] font-medium">Authorize read-only access</p>
              <p className="mt-1 text-[13px] leading-relaxed text-fg-3">Veyl requests <b className="font-medium text-fg-2">Firewall: Read Only</b>. It can read firewall events and configuration. It cannot change anything.</p>
              {saved && (
                <div className="mt-5 flex flex-wrap items-center justify-between gap-3 rounded-xl p-3 ring-1 ring-steel/50">
                  <span className="text-[13px]"><span className="font-medium">Use your saved Vercel access</span><span className="text-fg-3"> · {saved.label || "Vercel"}, added {saved.createdAt.slice(0, 10)}</span></span>
                  <Button variant="primary" onClick={() => { setViaToken(saved.method === "token"); setConn(saved.id); }}><Plug className="size-3.5" /> Continue</Button>
                </div>
              )}
              {oauthOn.read && <Button variant="primary" size="lg" className="mt-5 w-full sm:w-auto" disabled={busy} onClick={() => oauth("read")}><Plug className="size-4" /> Connect Vercel</Button>}
              <details className="mt-6 text-[13px]" open={!oauthOn.read}>
                <summary className="cursor-pointer text-fg-2">{oauthOn.read ? "Use an access token instead" : "Paste a Vercel access token"}</summary>
                <div className="mt-3 space-y-3">
                  <p className="text-[12.5px] leading-relaxed text-fg-3">
                    <a href="https://vercel.com/account/settings/tokens" target="_blank" rel="noreferrer" className="text-fg-2 underline underline-offset-2">Create a token</a> scoped to the team that owns the project and paste it here. Veyl finds the team itself. The token is validated, encrypted with AES-256-GCM and never shown again. Veyl only reads until you allow sensors.
                  </p>
                  <input type="password" value={token} onChange={(e) => setToken(e.target.value)} placeholder="Vercel access token" autoComplete="off" className="h-9 w-full rounded-[10px] bg-transparent px-3 font-mono text-[12.5px] ring-1 ring-line-2 outline-none focus:ring-steel" aria-label="Vercel access token" />
                  {teams.length > 1 && (
                    <label className="flex flex-wrap items-center gap-3 text-[12.5px] text-fg-3">
                      This token sees several teams. Which one owns the project?
                      <select value={teamId} onChange={(e) => setTeamId(e.target.value)} className="h-8 rounded-lg bg-transparent px-2 ring-1 ring-line-2" aria-label="Vercel team">
                        {teams.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
                      </select>
                    </label>
                  )}
                  <Button variant={oauthOn.read ? undefined : "primary"} disabled={busy || demo || token.length < 20} onClick={withToken}><KeyRound className="size-3.5" /> {teams.length > 1 ? "Continue" : "Connect with token"}</Button>
                </div>
              </details>
            </Glass>
          )}
          {step === 1 && (
            <Glass className="p-6">
              <p className="text-[15px] font-medium">Select a project</p>
              {projects.length === 0 && <p className="mt-2 text-[13px] leading-relaxed text-fg-3">No projects found. Check that the token or authorization covers the team that owns the project, then go back and connect again.</p>}
              <ul className="mt-4 space-y-2">
                {projects.map((p) => (
                  <li key={p.id}>
                    <button onClick={() => setChosen(p.id)} className={cx("flex w-full items-center justify-between rounded-xl px-4 py-3 text-left ring-1 transition-colors", chosen === p.id ? "ring-steel bg-accent-soft" : "ring-line-2 hover:bg-accent-soft")}>
                      <span><span className="text-[13.5px] font-medium">{p.name}</span><span className="ml-2 font-mono text-[11.5px] text-fg-3">{p.id}</span></span>
                      {chosen === p.id && <Check className="size-4" />}
                    </button>
                  </li>
                ))}
              </ul>
              <label className="mt-4 flex items-center gap-3 text-[12.5px] text-fg-3">
                Your Vercel plan
                <select value={plan} onChange={(e) => setPlan(e.target.value)} className="h-8 rounded-lg bg-transparent px-2 ring-1 ring-line-2">
                  <option value="hobby">Hobby</option><option value="pro">Pro</option><option value="enterprise">Enterprise</option>
                </select>
              </label>
              <Button variant="primary" className="mt-5" disabled={!chosen || busy} onClick={create}>Start Shadow Mode</Button>
            </Glass>
          )}
          {step === 2 && (
            <Glass className="p-6">
              <div className="flex items-center gap-3">
                <motion.span initial={{ scale: 0.4, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} transition={{ type: "spring", stiffness: 420, damping: 16, delay: 0.1 }} className="relative grid size-9 place-items-center rounded-full bg-accent-soft">
                  <motion.span initial={{ scale: 1, opacity: 0.5 }} animate={{ scale: 1.9, opacity: 0 }} transition={{ duration: 1.2, delay: 0.3 }} className="absolute inset-0 rounded-full ring-2 ring-veyl" aria-hidden />
                  <ShieldCheck className="size-5 text-veyl" />
                </motion.span>
                <p className="text-[15px] font-medium">Shadow Mode is running</p>
              </div>
              <p className="mt-2 text-[13px] leading-relaxed text-fg-3">Veyl is reading your firewall&apos;s outcomes. Nothing is blocked and nothing has changed. First insights appear after the first poll, about a minute after Vercel publishes telemetry.</p>
              <div className="mt-5 flex flex-wrap gap-2">
                <Button variant="primary" onClick={() => setStep(3)}>Next: add sensors</Button>
                <Button variant="ghost" onClick={() => router.push(c.base)}>Go to overview</Button>
              </div>
            </Glass>
          )}
          {step === 3 && (
            <Glass className="p-6">
              <div className="flex items-center gap-3"><Lock className="size-5 text-fg-2" /><p className="text-[15px] font-medium">Optional: log-only sensors</p></div>
              <p className="mt-2 text-[13px] leading-relaxed text-fg-3">
                Read-only access only shows what your existing rules already matched. Sensors are 7 Vercel custom rules with the <span className="font-mono">log</span> action. They never block or change a request, they cost nothing, and they let Veyl see probing your rules allow. They need <b className="font-medium text-fg-2">Firewall: Read and Write</b>, authorized separately. With write access in Shadow Mode, Veyl only ever writes <span className="font-mono">veyl:sensor:*</span> rules.
              </p>
              <div className="mt-5 flex flex-wrap gap-2">
                <Button variant="primary" disabled={busy || (!demo && !viaToken && !oauthOn.write)} onClick={() => {
                  if (demo) return toast({ title: "Preview", body: "In a real account this opens Vercel's consent screen for write access.", tone: "success" });
                  if (!created || !conn) return;
                  if (viaToken) { setBusy(true); return grantWrite(created, conn).finally(() => setBusy(false)); }
                  sessionStorage.setItem("veyl.pendingWrite", created);
                  oauth("write");
                }}>{busy ? "Installing sensors…" : viaToken ? "Install sensors with my token" : "Authorize and install sensors"}</Button>
                <Button variant="ghost" onClick={() => router.push(c.base)}>Stay read-only</Button>
              </div>
            </Glass>
          )}
        </motion.div>
      </AnimatePresence>
    </>
  );
}
