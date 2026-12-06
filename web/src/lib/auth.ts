"use client";

import { createClient, type SupabaseClient } from "@supabase/supabase-js";

const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
const anon = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;

let client: SupabaseClient | null = null;

/** Supabase Auth client (public anon key only). Null when the deployment is self-hosted without Supabase. */
export function supabase(): SupabaseClient | null {
  if (!url || !anon) return null;
  client ??= createClient(url, anon, { auth: { persistSession: true, autoRefreshToken: true } });
  return client;
}

const SELF_KEY = "veyl-self-token";

/** Self-hosted engines use a static admin token, kept in sessionStorage (cleared with the tab). */
export function setSelfHostedToken(t: string | null) {
  if (t) sessionStorage.setItem(SELF_KEY, t);
  else sessionStorage.removeItem(SELF_KEY);
}

export async function getToken(): Promise<string | null> {
  if (typeof window === "undefined") return null;
  const self = sessionStorage.getItem(SELF_KEY);
  if (self) return self;
  const sb = supabase();
  if (!sb) return null;
  const { data } = await sb.auth.getSession();
  return data.session?.access_token ?? null;
}

export async function signOut() {
  setSelfHostedToken(null);
  await supabase()?.auth.signOut();
}
