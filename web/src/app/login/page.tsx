"use client";

import { ArrowLeft, Mail, Server } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { AnimatedMark } from "@/components/brand/logo";
import { Button, Glass } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/toast";
import { setSelfHostedToken, supabase } from "@/lib/auth";
import { API } from "@/lib/console";

export default function Login() {
  const router = useRouter();
  const toast = useToast();
  const [email, setEmail] = useState("");
  const [token, setToken] = useState("");
  const [sent, setSent] = useState(false);
  const [busy, setBusy] = useState(false);
  const sb = supabase();
  const next = typeof window !== "undefined" ? new URLSearchParams(window.location.search).get("next") ?? "/app" : "/app";
  const safeNext = next.startsWith("/app") ? next : "/app"; // never redirect off-site

  const magic = async () => {
    if (!sb) return;
    setBusy(true);
    const { error } = await sb.auth.signInWithOtp({ email, options: { emailRedirectTo: `${window.location.origin}${safeNext}` } });
    setBusy(false);
    if (error) toast({ title: "Could not send link", body: error.message, tone: "danger" });
    else setSent(true);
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
          {sb ? (
            sent ? (
              <p className="text-center text-[13px] text-fg-2">Check {email} for a sign-in link.</p>
            ) : (
              <form onSubmit={(e) => { e.preventDefault(); magic(); }} className="space-y-3">
                <label className="block text-[12px] text-fg-3" htmlFor="email">Work email</label>
                <input id="email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} className="h-10 w-full rounded-[10px] bg-transparent px-3 text-[13.5px] ring-1 ring-line-2 outline-none focus:ring-steel" />
                <Button type="submit" variant="primary" className="w-full" disabled={busy}><Mail className="size-3.5" /> Email me a link</Button>
              </form>
            )
          ) : (
            <p className="text-[12.5px] leading-relaxed text-fg-3">Hosted sign-in is not configured on this deployment (no Supabase URL). Use your self-hosted engine&apos;s admin token below.</p>
          )}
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
