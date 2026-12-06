"use client";

import { API } from "@/lib/console";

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

/** Whether this engine accepts new accounts. */
export async function signupEnabled(): Promise<boolean> {
  try {
    const r = await fetch(`${API}/api/v1/auth/config`);
    return r.ok && (await r.json()).signup === true;
  } catch {
    return false;
  }
}

/** Email + password against the engine. The session token is opaque; the engine stores only its hash. */
export async function authenticate(kind: "login" | "signup", email: string, password: string): Promise<void> {
  const r = await fetch(`${API}/api/v1/auth/${kind}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password }) });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error ?? `Engine returned ${r.status}`);
  localStorage.setItem(SESSION_KEY, JSON.stringify({ token: body.token, expiresAt: body.expiresAt }));
}

export async function signOut() {
  const s = readSession();
  setSelfHostedToken(null);
  localStorage.removeItem(SESSION_KEY);
  if (s) await fetch(`${API}/api/v1/auth/logout`, { method: "POST", headers: { Authorization: `Bearer ${s.token}` } }).catch(() => {});
}
