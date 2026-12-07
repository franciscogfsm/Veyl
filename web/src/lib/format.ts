import type { Confidence, DeltaClass, Outcome, RuleKind } from "./types";

export const n = (v: number) => Math.round(v).toLocaleString("en-US");

// Times default to UTC (deterministic prerender, matches Vercel's logs); a viewer can switch to local in Settings.
let local: boolean | undefined;
export function localTimes() {
  if (local === undefined) {
    try { local = typeof window !== "undefined" && localStorage.getItem("veyl-tz") === "local"; } catch { local = false; }
  }
  return local;
}
export function setLocalTimes(on: boolean) {
  local = on;
  try { localStorage.setItem("veyl-tz", on ? "local" : "utc"); } catch {}
}
export const tzSuffix = () => (localTimes() ? "" : " UTC");

export function time(iso: string | Date, opts: Intl.DateTimeFormatOptions = { hour: "2-digit", minute: "2-digit" }) {
  return new Date(iso).toLocaleTimeString("en-GB", { ...opts, timeZone: localTimes() ? undefined : "UTC" });
}

export function dateTime(iso: string) {
  const d = new Date(iso);
  return `${d.toLocaleDateString("en-GB", { day: "2-digit", month: "short", timeZone: localTimes() ? undefined : "UTC" })} ${time(d, { hour: "2-digit", minute: "2-digit", second: "2-digit" })}${tzSuffix()}`;
}

export function ago(iso: string, now: Date) {
  if (!iso || iso.startsWith("0001")) return "not yet"; // Go's zero time: it never happened
  const raw = (now.getTime() - new Date(iso).getTime()) / 1000;
  if (raw < 0) return `${time(iso)}${tzSuffix()}`; // ahead of the (demo replay) clock: show the absolute time
  const s = raw;
  if (s < 60) return `${Math.round(s)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

export function dur(ns: number) {
  const s = ns / 1e9;
  if (s < 60) return `${Math.round(s)}s`;
  return `${Math.round(s / 60)}m`;
}

export const deltaLabel: Record<DeltaClass, string> = {
  additional: "Missed by firewall",
  partially_mitigated: "Partially mitigated",
  mitigated_by_provider: "Mitigated by Vercel",
  veyl_enforced: "Enforced by Veyl",
  unattributed: "Unattributed",
};

export const deltaTone: Record<DeltaClass, "veyl" | "vercel" | "muted" | "neutral"> = {
  additional: "veyl",
  partially_mitigated: "veyl",
  mitigated_by_provider: "vercel",
  veyl_enforced: "neutral",
  unattributed: "muted",
};

export const confTone: Record<Confidence, "high" | "veyl" | "neutral" | "muted"> = {
  high: "high",
  medium: "veyl",
  low: "neutral",
  none: "muted",
};

export const outcomeLabel: Record<Outcome, string> = {
  allowed: "allowed",
  denied: "denied",
  challenged: "challenged",
  logged: "allowed · logged",
  rate_limited: "rate limited",
  bypassed: "bypassed",
  unknown: "unknown",
};

export const kindLabel: Record<RuleKind, string> = {
  system: "Vercel system",
  customer: "Your rule",
  sensor: "Veyl sensor",
  veyl: "Veyl rule",
  unknown: "Unattributed",
};

export const familyShort: Record<string, string> = {
  not_found: "404 enumeration",
  auth_failure: "Auth failures",
  scanner_tooling: "Scanner UA",
  admin_probe: "Admin probing",
  source_disclosure: "Source disclosure",
  traversal_injection: "Traversal / injection",
  secrets: "Secrets",
  recon_artifacts: "API recon",
  exploit_payload: "Exploit payloads",
  framework_probe: "Framework / header attack",
  protocol_abuse: "Verb / cache trick",
  cve_exploit: "Known CVE exploit",
  webshell: "Web shell probe",
  oob_callback: "Callback payload",
  attack_marker: "Attack tool marker",
  misc: "Merged families",
  trap: "Robots.txt trap",
};

export const fam = (f?: string) => (f ? familyShort[f] ?? f : "");
