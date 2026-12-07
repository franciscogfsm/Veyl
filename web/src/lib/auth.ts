"use client";

import { API, CACHE_KEY } from "@/lib/console";

const SESSION_KEY = "veyl-session";
const SELF_KEY = "veyl-self-token";

type Session = { token: string; expiresAt: string };

function readSession(): Session | null {
  try {
    const s = JSON.parse(localStorage.getItem(SESSION_KEY) ?? "null") as Session | null;
    if (s && new Date(s.expiresAt).getTime() > Date.now()) return s;
    localStorage.removeItem(SESSION_KEY);
  } catch {}
  return null;
}

/** Self-hosted engines can use a static admin token, kept in sessionStorage (cleared with the tab). */
export function setSelfHostedToken(t: string | null) {
  if (t) sessionStorage.setItem(SELF_KEY, t);
  else sessionStorage.removeItem(SELF_KEY);
}

export async function getToken(): Promise<string | null> {
  if (typeof window === "undefined") return null;
  return sessionStorage.getItem(SELF_KEY) ?? readSession()?.token ?? null;
}

export type EngineConfig = { signup: boolean; setup: boolean };

/** What this engine allows (setup: no account exists yet). null when the dashboard cannot reach it. */
export async function engineConfig(): Promise<EngineConfig | null> {
  try {
    const r = await fetch(`${API}/api/v1/auth/config`);
    if (!r.ok) return null;
    const b = await r.json();
    return { signup: b.signup === true, setup: b.setup === true };
  } catch {
    return null; // network error or CORS: wrong NEXT_PUBLIC_VEYL_API_URL, engine down, or this origin not in VEYL_APP_ORIGIN
  }
}

/** Email + password against the engine. The session token is opaque; the engine stores only its hash. */
export async function authenticate(kind: "login" | "signup", email: string, password: string): Promise<void> {
  const r = await fetch(`${API}/api/v1/auth/${kind}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password }) });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error ?? `Engine returned ${r.status}`);
  localStorage.removeItem(CACHE_KEY); // never show a previous account's cached console
  localStorage.setItem(SESSION_KEY, JSON.stringify({ token: body.token, expiresAt: body.expiresAt }));
}

export async function signOut() {
  const s = readSession();
  setSelfHostedToken(null);
  localStorage.removeItem(SESSION_KEY);
  localStorage.removeItem(CACHE_KEY);
  if (s) await fetch(`${API}/api/v1/auth/logout`, { method: "POST", headers: { Authorization: `Bearer ${s.token}` } }).catch(() => {});
}
