"use client";

import { ArrowLeft, LogIn, Server, TriangleAlert } from "@/components/brand/icons";
import { motion } from "motion/react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { AnimatedMark } from "@/components/brand/logo";
import { Button, Glass } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/toast";
import { authenticate, engineConfig, type EngineConfig, setSelfHostedToken } from "@/lib/auth";
import { API } from "@/lib/console";

export default function Login() {
  const router = useRouter();
  const toast = useToast();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [token, setToken] = useState("");
  const [mode, setMode] = useState<"login" | "signup">("login");
  const [cfg, setCfg] = useState<EngineConfig | null | undefined>(); // undefined: still checking
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    const wantsSignup = new URLSearchParams(window.location.search).get("mode") === "signup"; // "Connect Vercel" on the landing page
    engineConfig().then((c) => { setCfg(c); if (c?.setup || (c?.signup && wantsSignup)) setMode("signup"); });
  }, []);
  const next = typeof window !== "undefined" ? new URLSearchParams(window.location.search).get("next") ?? "/app" : "/app";
  const safeNext = next.startsWith("/app") ? next : "/app"; // never redirect off-site
  const setup = cfg?.setup === true;

  const submit = async () => {
    setBusy(true);
    try {
      await authenticate(mode, email, password);
      router.replace(setup ? "/app/connect" : safeNext); // a brand-new owner has nothing to see until a project is connected
    } catch (e) {
      toast({ title: mode === "login" ? "Cannot sign in" : "Cannot create account", body: e instanceof Error ? e.message : `Cannot reach ${API}`, tone: "danger" });
    } finally {
      setBusy(false);
    }
  };

  const selfHosted = async () => {
    setBusy(true);
    try {
      const r = await fetch(`${API}/api/v1/me`, { headers: { Authorization: `Bearer ${token}` } });
      if (!r.ok) throw new Error(r.status === 401 ? "Token rejected by the engine" : `Engine returned ${r.status}`);
      setSelfHostedToken(token);
      router.replace(safeNext);
    } catch (e) {
      toast({ title: "Cannot sign in", body: e instanceof Error ? e.message : `Cannot reach ${API}`, tone: "danger" });
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="relative z-10 grid min-h-dvh place-items-center px-5 py-16">
      <Link href="/" className="absolute top-6 left-6 inline-flex items-center gap-1.5 text-[12.5px] text-fg-3 hover:text-fg"><ArrowLeft className="size-3.5" /> Home</Link>
      <div className="w-full max-w-sm">
        <div className="mb-8 flex flex-col items-center text-center">
          <AnimatedMark size={44} />
          <h1 className="mt-5 text-[22px] font-semibold tracking-[-0.03em]">{setup ? "Create your owner account" : mode === "signup" ? "Create your account" : "Sign in to Veyl"}</h1>
          <p className="mt-1.5 text-[13px] text-fg-3">{setup ? "Your engine is live. This first account owns it, and sign-up closes right after." : "Then connect Vercel. Shadow Mode starts read-only."}</p>
        </div>
        {cfg === null && <Unreachable />}
        <Glass className="space-y-5 p-6">
          <form onSubmit={(e) => { e.preventDefault(); submit(); }} className="space-y-3">
            <label className="block text-[12px] text-fg-3" htmlFor="email">Email</label>
            <input id="email" type="email" required autoComplete="email" autoFocus value={email} onChange={(e) => setEmail(e.target.value)} className="h-10 w-full rounded-[10px] bg-transparent px-3 text-[13.5px] ring-1 ring-line-2 outline-none focus:ring-steel" />
            <label className="block text-[12px] text-fg-3" htmlFor="password">Password</label>
            <input id="password" type="password" required minLength={mode === "signup" ? 12 : undefined} maxLength={128} autoComplete={mode === "signup" ? "new-password" : "current-password"} value={password} onChange={(e) => setPassword(e.target.value)} className="h-10 w-full rounded-[10px] bg-transparent px-3 text-[13.5px] ring-1 ring-line-2 outline-none focus:ring-steel" />
            {mode === "signup" && <p className="text-[11.5px] text-fg-3">At least 12 characters. A passphrase works well.</p>}
            <Button type="submit" variant="primary" className="w-full" disabled={busy || cfg === null}><LogIn className="size-3.5" /> {busy ? "One moment…" : mode === "login" ? "Sign in" : "Create account"}</Button>
            {cfg?.signup && !setup && (
              <button type="button" onClick={() => setMode(mode === "login" ? "signup" : "login")} className="w-full text-center text-[12.5px] text-fg-3 hover:text-fg">
                {mode === "login" ? "New here? Create an account" : "Have an account? Sign in"}
              </button>
            )}
          </form>
          {!setup && (
            <details className="border-t border-line pt-4 text-[12px] text-fg-3">
              <summary className="flex cursor-pointer items-center gap-1.5 hover:text-fg-2"><Server className="size-3.5" /> Sign in with an engine admin token</summary>
              <form onSubmit={(e) => { e.preventDefault(); selfHosted(); }} className="mt-3 space-y-3">
                <input type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} placeholder="VEYL_ADMIN_TOKEN" aria-label="Engine admin token" className="h-10 w-full rounded-[10px] bg-transparent px-3 font-mono text-[12.5px] ring-1 ring-line-2 outline-none focus:ring-steel" />
                <Button type="submit" className="w-full" disabled={busy || !token}>Continue</Button>
                <p className="text-[11.5px]">Kept in this tab&apos;s session storage only.</p>
              </form>
            </details>
          )}
        </Glass>
        <p className="mt-6 text-center text-[12.5px] text-fg-3">Just looking? <Link href="/demo" className="text-fg-2 underline underline-offset-4">Explore the live demo</Link>. No signup needed.</p>
      </div>
    </main>
  );
}

/** The dashboard cannot reach its engine: say exactly which two settings to check, with this site's real origin. */
function Unreachable() {
  const origin = typeof window !== "undefined" ? window.location.origin : "";
  return (
    <motion.div initial={{ opacity: 0, y: -6 }} animate={{ opacity: 1, y: 0 }} className="mb-4 rounded-xl p-4 text-[12.5px] leading-relaxed text-fg-2 ring-1 ring-ember/40" role="alert">
      <p className="flex items-center gap-2 font-medium text-fg"><TriangleAlert className="size-4 text-ember" /> Can&apos;t reach your Veyl engine</p>
      {API === "" ? (
        <p className="mt-2 text-fg-3">The engine on this machine is not answering. It may still be starting: wait a minute and reload. Otherwise, on the server run <span className="font-mono">cd ~/veyl && docker compose logs engine</span>.</p>
      ) : (
        <>
          <p className="mt-2">This dashboard is looking for it at <span className="font-mono break-all">{API}</span>. Check:</p>
          <ol className="mt-2 list-decimal space-y-1.5 pl-4 text-fg-3">
            <li>On Vercel, <span className="font-mono">NEXT_PUBLIC_VEYL_API_URL</span> is your API URL, then redeploy.</li>
            <li>On the server, <span className="font-mono">VEYL_APP_ORIGIN</span> in <span className="font-mono">~/veyl/.env</span> includes <span className="font-mono break-all">{origin}</span>, then run <span className="font-mono">docker compose up -d</span>.</li>
            <li><span className="font-mono break-all">{API}/healthz</span> opens in your browser.</li>
          </ol>
        </>
      )}
    </motion.div>
  );
}
