"use client";

import { Check, KeyRound, Lock, Plug, ShieldCheck } from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";
import { PageHeader } from "@/components/console/common";
import { Badge, Button, Glass, cx } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/toast";
import { api, useConsole } from "@/lib/console";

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
  const demo = c.kind === "demo";

  useEffect(() => {
    if (params.get("error")) toast({ title: "Authorization did not complete", body: "Nothing was stored. Try again or use a scoped token.", tone: "warning" });
  }, [params, toast]);

  useEffect(() => {
    if (!conn || demo) return;
    api<{ id: string; name: string }[]>(`/api/v1/connections/${conn}/projects`).then((p) => { setProjects(p); setStep(1); }).catch((e) => toast({ title: "Could not list projects", body: String(e.message ?? e), tone: "danger" }));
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
      const r = await api<{ id: string }>("/api/v1/connections/token", { method: "POST", body: JSON.stringify({ token, teamId, access: "read", label: "Scoped token" }) });
      setToken("");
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
              <Button variant="primary" size="lg" className="mt-5 w-full sm:w-auto" disabled={busy} onClick={() => oauth("read")}><Plug className="size-4" /> Connect Vercel</Button>
              <details className="mt-6 text-[13px]">
                <summary className="cursor-pointer text-fg-2">Use a scoped access token instead</summary>
                <div className="mt-3 space-y-3">
                  <p className="text-[12.5px] leading-relaxed text-fg-3">Create a token in Vercel scoped to the team that owns the project. It is validated, encrypted with AES-256-GCM and never shown again.</p>
                  <input type="password" value={token} onChange={(e) => setToken(e.target.value)} placeholder="Vercel access token" autoComplete="off" className="h-9 w-full rounded-[10px] bg-transparent px-3 font-mono text-[12.5px] ring-1 ring-line-2 outline-none focus:ring-steel" aria-label="Vercel access token" />
                  <input value={teamId} onChange={(e) => setTeamId(e.target.value)} placeholder="Team ID (team_…)" className="h-9 w-full rounded-[10px] bg-transparent px-3 font-mono text-[12.5px] ring-1 ring-line-2 outline-none focus:ring-steel" aria-label="Vercel team ID" />
                  <Button disabled={busy || demo || token.length < 20} onClick={withToken}><KeyRound className="size-3.5" /> Validate token</Button>
                </div>
              </details>
            </Glass>
          )}
          {step === 1 && (
            <Glass className="p-6">
              <p className="text-[15px] font-medium">Select a project</p>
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
                Plan (sets rule capacity)
                <select value={plan} onChange={(e) => setPlan(e.target.value)} className="h-8 rounded-lg bg-transparent px-2 ring-1 ring-line-2">
                  <option value="hobby">Hobby (3 rules)</option><option value="pro">Pro (40)</option><option value="enterprise">Enterprise (250)</option>
                </select>
              </label>
              <Button variant="primary" className="mt-5" disabled={!chosen || busy} onClick={create}>Start Shadow Mode</Button>
            </Glass>
          )}
          {step === 2 && (
            <Glass className="p-6">
              <div className="flex items-center gap-3"><ShieldCheck className="size-5 text-veyl" /><p className="text-[15px] font-medium">Shadow Mode is running</p></div>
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
                <Button variant="primary" disabled={busy} onClick={() => (demo ? toast({ title: "Preview", body: "In a real account this opens Vercel's consent screen for write access.", tone: "success" }) : oauth("write"))}>Authorize write access</Button>
                <Button variant="ghost" onClick={() => router.push(created ? c.base : c.base)}>Stay read-only</Button>
              </div>
            </Glass>
          )}
        </motion.div>
      </AnimatePresence>
    </>
  );
}
