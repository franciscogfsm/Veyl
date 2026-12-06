// Shared, server-safe site facts. Constants exported from "use client" files can't be read on the server.

export const GITHUB = "https://github.com/franciscogfsm/Veyl";

// NEXT_PUBLIC_ is inlined at build time; other env reads count as runtime data and break prerendering.
export const SITE_URL = (process.env.NEXT_PUBLIC_SITE_URL ?? "http://localhost:3000").replace(/\/$/, "");

export const SITE_NAME = "Veyl";
export const TITLE = "Veyl — Open-source threat detection for the Vercel Firewall";
export const DESCRIPTION =
  "Veyl is an open-source (Apache-2.0) security layer that detects autonomous attackers and AI-driven reconnaissance from your Vercel Firewall telemetry, then answers with native, temporary firewall rules. No proxy, no DNS change, no SDK, no code.";

export const SHORT_DESCRIPTION = "Open source. Detect autonomous attackers from your Vercel Firewall telemetry and stop them with native rules. No proxy, no code.";

/** Root Open Graph defaults. Pages that set openGraph must spread this: Next replaces the object, it doesn't merge. */
export const OPEN_GRAPH = { type: "website", siteName: SITE_NAME, locale: "en_US", title: TITLE, description: SHORT_DESCRIPTION } as const;

export const KEYWORDS = [
  "Vercel Firewall",
  "Vercel WAF",
  "open source WAF",
  "open source security",
  "web application firewall",
  "bot detection",
  "AI agent detection",
  "autonomous attacker detection",
  "behavioural threat detection",
  "reconnaissance detection",
  "Next.js security",
  "Vercel security",
  "firewall rules automation",
  "self-hosted security",
];

export const FAQS: [string, string][] = [
  ["Does Veyl sit in front of my app?", "No. There is no proxy, middleware, DNS change or SDK. Veyl reads the Vercel Firewall API and, only if you authorize it, writes native firewall rules. Your traffic never reaches Veyl."],
  ["Will it block ChatGPT, Claude or Googlebot?", "Not for being AI. Veyl scores behaviour, not identity. In the benchmark, AI assistants, an AI training crawler and search crawlers never reached medium confidence."],
  ["What happens if Veyl goes down?", "Your app is unaffected. Guards (native persistent actions) keep working and expire on Vercel's side. IP-list mitigations stay until Veyl reconciles, which is why they are temporary, capped and visible in your Vercel dashboard."],
  ["Does it cost anything on my Vercel bill?", "Veyl uses free endpoints and free rule types: log and deny custom rules. It never enables rate limiting, managed rulesets or Observability Plus."],
  ["Which Vercel plans work?", "Any plan with firewall API access. Hobby allows 3 custom rules, so Veyl merges sensor families to fit. Persistent actions need Pro or Enterprise."],
  ["How is this different from a WAF?", "Vercel's WAF evaluates each request on its own. Veyl correlates outcomes across time, sources and sites (breadth, persistence, adaptation, coordination) and feeds the result back into that same WAF."],
  ["Is Veyl open source?", "Yes. The engine and the dashboard are open source under Apache-2.0. You can read the detection logic, run the benchmark yourself and self-host the whole stack."],
  ["Can I self-host?", "Yes. The engine is one Go binary with an embedded SQLite database, and it runs on a VM with 1 GB of RAM using Docker Compose. The dashboard deploys to Vercel."],
];

/** Serialises JSON-LD safely for a <script> tag. */
export const jsonLd = (data: unknown) => ({ __html: JSON.stringify(data).replace(/</g, "\\u003c") });
