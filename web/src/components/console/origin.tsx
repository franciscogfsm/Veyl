"use client";

import { Badge, cx } from "@/components/ui/primitives";
import { n } from "@/lib/format";
import type { Incident, Origin, RequestSample } from "@/lib/types";

const regions = typeof Intl !== "undefined" && "DisplayNames" in Intl ? new Intl.DisplayNames(["en"], { type: "region" }) : null;
export function countryName(cc?: string) {
  if (!cc) return "";
  try { return regions?.of(cc.toUpperCase()) ?? cc; } catch { return cc; }
}

export const NETWORK: Record<string, { label: string; short: string; tone: "high" | "veyl" | "muted"; why: string }> = {
  datacenter: { label: "Cloud server / datacenter", short: "Datacenter", tone: "high", why: "People rarely browse from servers. Attack tools and AI agents almost always run here." },
  vpn: { label: "VPN or proxy", short: "VPN / proxy", tone: "high", why: "Hides where the visitor really is. Used by privacy-minded people and by attackers." },
  tor: { label: "Tor exit node", short: "Tor", tone: "high", why: "An anonymity network: nobody, including Veyl, can see who or where the visitor is." },
};
const ISP = { label: "Internet provider or business", short: "ISP", tone: "muted" as const, why: "Not a known datacenter, VPN or Tor network. Could be a home, office or phone connection." };
export const networkOf = (o?: Origin) => (o?.network ? NETWORK[o.network] ?? ISP : ISP);

/** Two-letter country chip. Flag emoji don't render on Windows, so this is text. */
export function CountryChip({ cc, className }: { cc?: string; className?: string }) {
  if (!cc) return null;
  return <span title={countryName(cc)} className={cx("inline-flex h-[18px] min-w-[26px] items-center justify-center rounded-[5px] bg-[var(--line)] px-1 font-mono text-[10.5px] font-semibold tracking-[0.04em] text-fg-2", className)}>{cc.toUpperCase()}</span>;
}

/** Compact origin for lists: country chip, network operator, kind. */
export function OriginInline({ origin, className }: { origin?: Origin; className?: string }) {
  if (!origin) return null;
  const net = origin.network ? NETWORK[origin.network] : undefined;
  return (
    <span className={cx("inline-flex min-w-0 items-center gap-1.5 font-sans text-[11.5px] text-fg-3", className)}>
      <CountryChip cc={origin.country} />
      {origin.org && <span className="truncate">{origin.org}</span>}
      {net && <span className="shrink-0 text-ember">· {net.short}</span>}
    </span>
  );
}

const OS: [RegExp, string][] = [
  [/iphone|ipad|ipod/i, "iOS"], [/android/i, "Android"], [/cros/i, "ChromeOS"], [/windows/i, "Windows"],
  [/mac os x|macintosh/i, "macOS"], [/linux|x11/i, "Linux"],
];
const CLIENT: [RegExp, string, boolean][] = [ // pattern, name, automation
  [/headlesschrome/i, "Headless Chrome", true], [/playwright/i, "Playwright", true], [/puppeteer/i, "Puppeteer", true],
  [/curl\//i, "curl", true], [/wget/i, "Wget", true], [/python-requests/i, "python-requests", true], [/httpx/i, "python-httpx", true],
  [/aiohttp/i, "aiohttp", true], [/python-urllib|python\//i, "Python", true], [/go-http-client/i, "Go HTTP client", true],
  [/node-fetch|undici|axios|node\.js/i, "Node.js", true], [/okhttp/i, "OkHttp", true], [/java\//i, "Java", true],
  [/edg\//i, "Edge", false], [/opr\/|opera/i, "Opera", false], [/firefox\//i, "Firefox", false], [/chrome\//i, "Chrome", false], [/safari\//i, "Safari", false],
];

export type Client = { name: string; os?: string; automation: boolean; ua?: string; tool?: string; agents: number };

/** What the source said it was, from its user agents. Spoofable: shown as a claim. */
export function clientOf(requests?: RequestSample[]): Client | null {
  if (!requests?.length) return null;
  const count = new Map<string, number>();
  let tool: string | undefined;
  for (const r of requests) {
    count.set(r.userAgent ?? "", (count.get(r.userAgent ?? "") ?? 0) + (r.count || 1));
    if (!tool && r.tool && r.tool !== "no_ua") tool = r.tool;
  }
  const [ua] = [...count.entries()].sort((a, b) => b[1] - a[1])[0];
  const agents = [...count.keys()].filter(Boolean).length;
  if (!ua) return { name: tool ?? "No user agent sent", automation: true, tool, agents };
  const os = OS.find(([re]) => re.test(ua))?.[1];
  const hit = CLIENT.find(([re]) => re.test(ua));
  return { name: tool ?? hit?.[1] ?? ua.split(/[\s/]/)[0].slice(0, 40), os, automation: !!tool || (hit?.[2] ?? true), ua, tool, agents };
}

function Fact({ label, children, className }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={cx("min-w-0", className)}>
      <dt className="text-[11px] tracking-[0.08em] text-fg-3 uppercase">{label}</dt>
      <dd className="mt-1">{children}</dd>
    </div>
  );
}

/** Where an incident's source comes from, and what it claims to be. */
export function OriginPanel({ inc }: { inc: Incident }) {
  const o = inc.origin;
  const client = clientOf(inc.requests);
  if (!o && !client) return null;
  const net = networkOf(o);
  return (
    <section aria-labelledby="incident-origin" className="mb-3 overflow-hidden rounded-[14px] ring-1 ring-line-2" style={{ background: o?.network ? "linear-gradient(120deg, color-mix(in oklab, var(--data-high) 9%, transparent), transparent 60%)" : undefined }}>
      <h2 id="incident-origin" className="sr-only">Where it came from</h2>
      <dl className="grid gap-x-6 gap-y-4 p-4 sm:grid-cols-2 xl:grid-cols-4">
        <Fact label="Country">
          {o?.country ? (
            <p className="flex items-center gap-2 text-[16px] font-semibold"><CountryChip cc={o.country} className="h-6 min-w-[34px] text-[12px]" />{countryName(o.country)}</p>
          ) : <p className="text-[14px] text-fg-3">Unknown</p>}
          <p className="mt-1 text-[12px] text-fg-3">Where the network is registered. City-level location isn&apos;t available.</p>
        </Fact>
        <Fact label="Network">
          <p className="truncate text-[15px] font-semibold" title={o?.org}>{o?.org ?? "Unknown"}</p>
          {o?.asn ? (
            <a href={`https://bgp.he.net/AS${o.asn}`} target="_blank" rel="noreferrer" className="mt-0.5 inline-block font-mono text-[12px] text-fg-3 hover:text-fg hover:underline">AS{o.asn}</a>
          ) : null}
        </Fact>
        <Fact label="Connection type">
          <p className="flex items-center gap-2 text-[15px] font-semibold">
            <span className={cx("size-2 rounded-full", net.tone === "high" ? "bg-ember" : "bg-[var(--fg-3)]")} aria-hidden="true" />
            {net.label}
          </p>
          <p className="mt-1 text-[12px] text-fg-2">{net.why}</p>
        </Fact>
        <Fact label="Client it claims">
          {client ? (
            <>
              <p className="flex flex-wrap items-center gap-2 text-[15px] font-semibold">
                {client.name}{client.os && <span className="text-[13px] font-normal text-fg-2">on {client.os}</span>}
                {client.automation && <Badge tone="high">automated</Badge>}
              </p>
              <p className="mt-1 text-[12px] text-fg-3">
                {client.agents > 1 ? `${n(client.agents)} different user agents. ` : ""}From the user agent, which anyone can fake.
              </p>
            </>
          ) : <p className="text-[13px] text-fg-3">Needs the Log Drain (request samples).</p>}
        </Fact>
      </dl>
    </section>
  );
}

/** Where a set of incidents come from: connection types and top countries and networks. */
export function OriginBreakdown({ incidents }: { incidents: Incident[] }) {
  const src = incidents.filter((i) => i.origin && !i.crawler);
  if (!src.length) return <p className="text-[13px] text-fg-3">Origins appear once the engine has loaded its IP table (a few seconds after start).</p>;
  const by = <K extends string>(key: (i: Incident) => K | undefined) => {
    const m = new Map<K, number>();
    for (const i of src) { const k = key(i); if (k) m.set(k, (m.get(k) ?? 0) + 1); }
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  };
  const kinds = by((i) => (i.origin?.network || "isp") as string);
  const countries = by((i) => i.origin?.country).slice(0, 5);
  const orgs = by((i) => i.origin?.org).slice(0, 5);
  const total = src.length;
  const hidden = src.filter((i) => i.origin?.network).length;
  const kindColor: Record<string, string> = { datacenter: "var(--data-high)", vpn: "color-mix(in oklab, var(--data-high) 60%, var(--data-veyl))", tor: "color-mix(in oklab, var(--data-high) 30%, var(--data-veyl))", isp: "var(--data-neutral)" };
  return (
    <div>
      <p className="text-[13px] text-fg-2"><b className="text-[20px] font-semibold tracking-[-0.02em] text-fg tabular-nums">{Math.round((hidden / total) * 100)}%</b> of attackers came from a datacenter, VPN or Tor, not a normal internet connection.</p>
      <div className="mt-3 flex h-2.5 overflow-hidden rounded-full bg-[var(--line)]" role="img" aria-label={kinds.map(([k, v]) => `${(NETWORK[k] ?? ISP).short} ${v}`).join(", ")}>
        {kinds.map(([k, v]) => <span key={k} style={{ width: `${(v / total) * 100}%`, background: kindColor[k] ?? kindColor.isp }} />)}
      </div>
      <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[12px] text-fg-2">
        {kinds.map(([k, v]) => <li key={k} className="flex items-center gap-1.5"><i className="size-2 rounded-full" style={{ background: kindColor[k] ?? kindColor.isp }} />{(NETWORK[k] ?? ISP).short} <span className="text-fg-3 tabular-nums">{n(v)}</span></li>)}
      </ul>
      <div className="mt-4 grid gap-x-6 gap-y-3 sm:grid-cols-2">
        {([["Top countries", countries, true], ["Top networks", orgs, false]] as const).map(([title, rows, isCountry]) => (
          <div key={title}>
            <p className="mb-1.5 text-[11px] tracking-[0.08em] text-fg-3 uppercase">{title}</p>
            <ul className="space-y-1.5">
              {rows.map(([k, v]) => (
                <li key={k} className="flex items-center gap-2 text-[13px]">
                  {isCountry && <CountryChip cc={k} />}
                  <span className="min-w-0 flex-1 truncate">{isCountry ? countryName(k) : k}</span>
                  <span className="h-1.5 w-16 overflow-hidden rounded-full bg-[var(--line)]"><span className="block h-full rounded-full bg-ember" style={{ width: `${(v / rows[0][1]) * 100}%` }} /></span>
                  <span className="w-6 text-right text-[12px] text-fg-3 tabular-nums">{n(v)}</span>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
    </div>
  );
}
