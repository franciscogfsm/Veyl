"use client";

import { ArrowLeft, LogIn, Server } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { AnimatedMark } from "@/components/brand/logo";
import { Button, Glass } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/toast";
import { authenticate, setSelfHostedToken, signupEnabled } from "@/lib/auth";
import { API } from "@/lib/console";

export default function Login() {
  const router = useRouter();
  const toast = useToast();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [token, setToken] = useState("");
  const [mode, setMode] = useState<"login" | "signup">("login");
  const [canSignup, setCanSignup] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => { signupEnabled().then(setCanSignup); }, []);
  const next = typeof window !== "undefined" ? new URLSearchParams(window.location.search).get("next") ?? "/app" : "/app";
  const safeNext = next.startsWith("/app") ? next : "/app"; // never redirect off-site

  const submit = async () => {
    setBusy(true);
    try {
      await authenticate(mode, email, password);
      router.replace(safeNext);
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
          <h1 className="mt-5 text-[22px] font-semibold tracking-[-0.03em]">Sign in to Veyl</h1>
          <p className="mt-1.5 text-[13px] text-fg-3">Then connect Vercel. Shadow Mode starts read-only.</p>
        </div>
        <Glass className="space-y-5 p-6">
          <form onSubmit={(e) => { e.preventDefault(); submit(); }} className="space-y-3">
            <label className="block text-[12px] text-fg-3" htmlFor="email">Email</label>
            <input id="email" type="email" required autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} className="h-10 w-full rounded-[10px] bg-transparent px-3 text-[13.5px] ring-1 ring-line-2 outline-none focus:ring-steel" />
            <label className="block text-[12px] text-fg-3" htmlFor="password">Password</label>
            <input id="password" type="password" required minLength={mode === "signup" ? 12 : undefined} maxLength={128} autoComplete={mode === "signup" ? "new-password" : "current-password"} value={password} onChange={(e) => setPassword(e.target.value)} className="h-10 w-full rounded-[10px] bg-transparent px-3 text-[13.5px] ring-1 ring-line-2 outline-none focus:ring-steel" />
            {mode === "signup" && <p className="text-[11.5px] text-fg-3">At least 12 characters. A passphrase works well.</p>}
            <Button type="submit" variant="primary" className="w-full" disabled={busy}><LogIn className="size-3.5" /> {mode === "login" ? "Sign in" : "Create account"}</Button>
            {canSignup && (
              <button type="button" onClick={() => setMode(mode === "login" ? "signup" : "login")} className="w-full text-center text-[12.5px] text-fg-3 hover:text-fg">
                {mode === "login" ? "New here? Create an account" : "Have an account? Sign in"}
              </button>
            )}
          </form>
          <div className="border-t border-line pt-5">
            <form onSubmit={(e) => { e.preventDefault(); selfHosted(); }} className="space-y-3">
              <label className="flex items-center gap-1.5 text-[12px] text-fg-3" htmlFor="tok"><Server className="size-3.5" /> Self-hosted engine token</label>
              <input id="tok" type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} placeholder="VEYL_ADMIN_TOKEN" className="h-10 w-full rounded-[10px] bg-transparent px-3 font-mono text-[12.5px] ring-1 ring-line-2 outline-none focus:ring-steel" />
              <Button type="submit" className="w-full" disabled={busy || !token}>Continue</Button>
              <p className="text-[11.5px] text-fg-3">Engine: <span className="font-mono">{API}</span>. Kept in this tab&apos;s session storage only.</p>
            </form>
          </div>
        </Glass>
        <p className="mt-6 text-center text-[12.5px] text-fg-3">Just looking? <Link href="/demo" className="text-fg-2 underline underline-offset-4">Explore the live demo</Link>. No signup needed.</p>
      </div>
    </main>
  );
}
