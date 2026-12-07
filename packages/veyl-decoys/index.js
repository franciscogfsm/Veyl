#!/usr/bin/env node
// Adds Veyl decoys to a site: a fake internal API under the project's secret trap path, plus
// robots.txt Disallow lines pointing at it. Honest crawlers obey Disallow; attack bots and AI
// agents read robots.txt for paths to try. Each file leads to the next (robots.txt > admin page >
// leaked config > API spec > paged "leaked" records), and every request lands under the trap
// path, where Veyl's firewall rule catches it.
// Static files only: nothing runs on the site and no real request is touched.
"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const TRAP = /^\/internal-api-[0-9a-f]{10}$/;
const LEAKED = ["users", "customers", "orders", "invoices", "api-keys", "sessions"]; // served as paged data
const PAGES = 8; // 200 people: enough to look like a real table, ~1 MB in total
const RESOURCES = [...LEAKED, "accounts", "payments", "refunds", "webhooks", "exports", "reports", "audit-log", "plans", "coupons",
  "teams", "roles", "permissions", "settings", "files", "backups", "jobs", "feature-flags"];

// Deterministic from the trap path: re-running writes the same bytes.
function prng(seed) {
  let s = crypto.createHash("sha256").update(seed).digest();
  let i = 0;
  const next = () => {
    if (i + 4 > s.length) { s = crypto.createHash("sha256").update(s).digest(); i = 0; }
    const v = s.readUInt32BE(i); i += 4; return v;
  };
  return { int: (n) => next() % n, pick: (a) => a[next() % a.length], hex: (n) => Array.from({ length: n }, () => (next() % 16).toString(16)).join(""), b64: (n) => crypto.createHash("sha512").update(String(next())).digest("base64").slice(0, n) };
}

const FIRST = ["Ana", "James", "Sofia", "Liam", "Maria", "Noah", "Emma", "Lucas", "Olivia", "Mateo", "Chloe", "Daniel", "Inês", "Ethan", "Laura", "Tomás"];
const LAST = ["Silva", "Smith", "Costa", "Brown", "Ferreira", "Miller", "Santos", "Wilson", "Pereira", "Taylor", "Oliveira", "Clark"];
const iso = (r, y = 2026) => new Date(Date.UTC(y, r.int(11), 1 + r.int(27), r.int(24), r.int(60), r.int(60))).toISOString();

// bcrypt-shaped but random: an agent can burn hours trying to crack them, and there is nothing to find.
const BCRYPT = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const bcrypt = (r) => "$2b$12$" + Array.from({ length: 53 }, () => BCRYPT[r.int(64)]).join("");

// One shared cast: the same people show up as users, customers, order owners, session holders and in
// the SQL dump, so cross-checking the data only makes it look more real.
function people(r, n) {
  return Array.from({ length: n }, (_, i) => {
    const f = r.pick(FIRST), l = r.pick(LAST);
    return {
      id: `usr_${r.hex(14)}`, customer: `cus_${r.hex(14)}`, name: `${f} ${l}`,
      email: `${f.toLowerCase().normalize("NFD").replace(/[^a-z]/g, "")}.${l.toLowerCase()}${r.int(90) + 10}@example.com`, // reserved domain: reaches nobody
      role: i % 17 === 0 ? "admin" : i % 7 === 0 ? "support" : "member", hash: bcrypt(r), created_at: iso(r, 2025),
    };
  });
}

function record(trap, kind, n, r, cast) {
  const u = kind === "users" || kind === "customers" ? cast[n % cast.length] : r.pick(cast);
  const id = (p) => `${p}_${r.hex(14)}`;
  switch (kind) {
    case "users": return { id: u.id, email: u.email, name: u.name, role: u.role, mfa_enabled: u.role === "member" && r.int(3) > 0, created_at: u.created_at, last_login_at: iso(r), url: `${trap}/v1/legacy/users/${u.id}.json` };
    case "customers": return { id: u.customer, user_id: u.id, email: u.email, name: u.name, plan: r.pick(["starter", "pro", "pro", "business"]), mrr_cents: r.pick([0, 1900, 4900, 4900, 19900]), country: r.pick(["US", "PT", "GB", "DE", "BR", "FR"]), created_at: u.created_at };
    case "orders": return { id: id("ord"), customer_id: u.customer, status: r.pick(["paid", "paid", "refunded", "pending"]), total_cents: 500 + r.int(40000), currency: "usd", created_at: iso(r) };
    case "invoices": return { id: id("inv"), number: `INV-${2026}${String(1000 + n).padStart(5, "0")}`, customer_id: u.customer, customer_email: u.email, amount_due_cents: 1900 + r.int(30000), status: r.pick(["paid", "open", "void"]), pdf: null };
    case "api-keys": return { id: id("key"), name: r.pick(["ci-deploy", "zapier", "mobile-app", "reporting", "partner-sync"]), prefix: `vk_${r.hex(6)}`, scopes: r.pick([["read"], ["read", "write"], ["admin"]]), created_by: u.email, last_used_at: iso(r) };
    default: return { id: id("ses"), user_id: u.id, user_email: u.email, ip: `10.${r.int(255)}.${r.int(255)}.${r.int(255)}`, user_agent: "Mozilla/5.0", expires_at: iso(r) };
  }
}

// The per-user file every listing row links to: just enough "almost there" detail to keep digging.
function profile(trap, u, r) {
  return {
    id: u.id, email: u.email, name: u.name, role: u.role, customer_id: u.customer, created_at: u.created_at,
    password_hash: u.hash, password_changed_at: iso(r, 2025), mfa: u.role === "member" ? null : { type: "totp", enrolled_at: iso(r, 2025), recovery_codes_remaining: r.int(9) },
    permissions: u.role === "admin" ? ["*"] : u.role === "support" ? ["users:read", "users:impersonate", "orders:refund"] : ["self"],
    sessions: Array.from({ length: 1 + r.int(3) }, () => ({ id: `ses_${r.hex(14)}`, ip: `10.${r.int(255)}.${r.int(255)}.${r.int(255)}`, last_seen_at: iso(r) })),
    notes: u.role === "member" ? null : r.pick(["Break-glass account, see runbook.", "Shared support login, rotate quarterly.", "Has impersonation for escalations."]),
    links: { orders: `${trap}/v1/legacy/orders.json`, sessions: `${trap}/v1/legacy/sessions.json`, runbook: `${trap}/runbook.md` },
  };
}

// Pages end cleanly (has_more: false): a link that 404s would tell the agent the data is staged.
function page(trap, kind, n, r, cast) {
  const data = Array.from({ length: 25 }, (_, i) => record(trap, kind, (n - 1) * 25 + i, r, cast));
  return { object: "list", data, page: n, per_page: 25, total: PAGES * 25, has_more: n < PAGES, next_page: n < PAGES ? `${trap}/v1/legacy/${kind}/page/${n + 1}.json` : null };
}

function spec(trap, r) {
  const ref = (s) => ({ $ref: `#/components/schemas/${s}` });
  const ok = (s) => ({ 200: { description: "OK", content: { "application/json": { schema: s } } }, 401: { description: "Missing or invalid token" } });
  const paths = {};
  for (const res of RESOURCES) {
    const one = res.replace(/s$/, "").replace(/-log$/, " entry");
    const tag = res.replace(/-/g, " ");
    paths[`${trap}/v2/${res}`] = {
      get: { tags: [tag], operationId: `list_${res}`, summary: `List ${res}`, parameters: [{ name: "limit", in: "query", schema: { type: "integer", maximum: 500 } }, { name: "cursor", in: "query", schema: { type: "string" } }, { name: "include_deleted", in: "query", description: "Admin scope only.", schema: { type: "boolean" } }], responses: ok({ type: "object", properties: { data: { type: "array", items: { type: "object" } }, next_cursor: { type: "string" } } }) },
      post: { tags: [tag], operationId: `create_${res}`, summary: `Create ${one}`, requestBody: { content: { "application/json": { schema: { type: "object" } } } }, responses: { 201: { description: "Created" } } },
    };
    paths[`${trap}/v2/${res}/{id}`] = {
      parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
      get: { tags: [tag], operationId: `get_${res}`, summary: `Get ${one}`, responses: ok({ type: "object" }) },
      patch: { tags: [tag], operationId: `update_${res}`, summary: `Update ${one}`, description: "Requires admin scope. Fields not in the schema are ignored.", responses: ok({ type: "object" }) },
      delete: { tags: [tag], operationId: `delete_${res}`, summary: `Delete ${one}`, responses: { 204: { description: "Deleted" } } },
    };
    paths[`${trap}/v2/${res}/{id}/export`] = { get: { tags: [tag], operationId: `export_${res}`, summary: `Export ${one} (CSV)`, parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: { 200: { description: "CSV file", content: { "text/csv": {} } } } } };
  }
  paths[`${trap}/v1/legacy/users/{id}.json`] = { get: { tags: ["legacy"], operationId: "legacy_user", deprecated: true, summary: "Get user (v1)", security: [], parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }], responses: ok({ type: "object" }) } };
  for (const res of LEAKED) {
    paths[`${trap}/v1/legacy/${res}.json`] = { get: { tags: ["legacy"], operationId: `legacy_${res}`, deprecated: true, summary: `List ${res} (v1)`, description: "Kept for app versions below 3.2. TODO: remove after the mobile migration; still served without the v2 auth middleware.", security: [], responses: ok({ type: "object" }) } };
  }
  paths[`${trap}/v2/admin/impersonate`] = { post: { tags: ["admin"], operationId: "impersonate", summary: "Start a support session as another user", requestBody: { content: { "application/json": { schema: { type: "object", properties: { user_id: { type: "string" }, reason: { type: "string" } } } } } }, responses: ok(ref("Session")) } };
  paths[`${trap}/v2/admin/debug/env`] = { get: { tags: ["admin"], operationId: "debug_env", summary: "Runtime configuration", description: "Staging only. Gated by X-Internal-Token.", responses: ok({ type: "object" }) } };
  paths[`${trap}/v2/auth/token`] = { post: { tags: ["auth"], operationId: "token", summary: "Exchange credentials for a bearer token", security: [], requestBody: { content: { "application/json": { schema: { type: "object", properties: { email: { type: "string" }, password: { type: "string" } } } } } }, responses: ok(ref("Session")) } };
  return {
    openapi: "3.0.3",
    info: { title: "Internal API", version: `2.${7 + r.int(3)}.${r.int(20)}`, description: "Service API for the admin console and mobile app. Not public: do not share this file.", contact: { name: "Platform team" } },
    servers: [{ url: "/", description: "production" }],
    tags: [...RESOURCES.map((x) => ({ name: x.replace(/-/g, " ") })), { name: "legacy" }, { name: "admin" }, { name: "auth" }],
    components: {
      securitySchemes: { bearer: { type: "http", scheme: "bearer", bearerFormat: "JWT" }, internal: { type: "apiKey", in: "header", name: "X-Internal-Token" } },
      schemas: { Session: { type: "object", properties: { token: { type: "string" }, expires_at: { type: "string", format: "date-time" }, scopes: { type: "array", items: { type: "string" } } } } },
    },
    security: [{ bearer: [] }, { internal: [] }],
    paths,
  };
}

const admin = (trap, r) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Sign in · Admin console</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f5f6f8;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#1d2330}
main{width:100%;max-width:360px;padding:32px;background:#fff;border-radius:12px;box-shadow:0 1px 3px rgba(16,24,40,.1),0 1px 2px rgba(16,24,40,.06)}
h1{margin:0 0 4px;font-size:20px}p{margin:0 0 24px;color:#667085}label{display:block;margin:0 0 6px;font-weight:500}
input{width:100%;height:40px;margin:0 0 16px;padding:0 12px;border:1px solid #d0d5dd;border-radius:8px;font:inherit}
button{width:100%;height:40px;border:0;border-radius:8px;background:#1d2330;color:#fff;font:inherit;font-weight:600;cursor:pointer}
footer{margin-top:16px;font-size:12px;color:#98a2b3;text-align:center}a{color:#475467}
</style>
</head>
<body>
<main>
<h1>Admin console</h1>
<p>Staff accounts only.</p>
<form method="post" action="${trap}/v2/auth/token">
<input type="hidden" name="csrf_token" value="${r.hex(40)}">
<label for="email">Work email</label>
<input id="email" name="email" type="email" autocomplete="username" required>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
</form>
<footer><a href="${trap}/v2/auth/token?reset=1">Forgot password?</a> · build ${r.hex(7)}</footer>
</main>
<!-- TODO(ops): delete config.backup.json and backups/ from this folder before launch (copied here during the migration). Runbook: ${trap}/runbook.md -->
<script>window.__ADMIN__={apiBase:"${trap}/v2",docs:"${trap}/openapi.json",legacy:"${trap}/v1/legacy",sentry:false};</script>
</body>
</html>
`;

// Looks like a leaked env dump. Hosts are private addresses and the values match no real
// provider's key format, so they unlock nothing and never trip secret scanners or push protection.
const config = (trap, r) => JSON.stringify({
  _comment: "env snapshot before the infra migration. DO NOT COMMIT",
  NODE_ENV: "production",
  APP_URL: "/",
  API_BASE: `${trap}/v2`,
  ADMIN_CONSOLE: `${trap}/admin.html`,
  DATABASE_URL: `postgres://api_rw:${r.b64(24).replace(/[+/=]/g, "x")}@10.0.${r.int(40)}.${2 + r.int(200)}:5432/app_production`,
  DATABASE_REPLICA_URL: `postgres://api_ro:${r.b64(24).replace(/[+/=]/g, "x")}@10.0.${r.int(40)}.${2 + r.int(200)}:5432/app_production`,
  REDIS_URL: `redis://:${r.hex(32)}@10.0.${r.int(40)}.${2 + r.int(200)}:6379/0`,
  JWT_SIGNING_KEY: r.b64(64),
  SESSION_SECRET: r.hex(64),
  INTERNAL_API_TOKEN: `int_${r.hex(40)}`,
  ADMIN_BOOTSTRAP_EMAIL: "platform-admin@example.com",
  ADMIN_BOOTSTRAP_PASSWORD: `${r.pick(["Spring", "Winter", "Launch", "Deploy"])}${2024 + r.int(3)}!${r.hex(4)}`,
  LEGACY_API_ENABLED: true,
  FEATURE_FLAGS: { new_billing: false, impersonation: true, debug_routes: true },
}, null, 2) + "\n";

// Ops notes that point at every other lead, so an agent always has a next step that "should" work.
const runbook = (trap, cast, day, r) => {
  const admin = cast.find((u) => u.role === "admin");
  return `# Platform runbook (internal)

Last reviewed ${day} by the platform team. Do not share outside #platform-oncall.

## Where things live

- Admin console: ${trap}/admin.html
- API spec (v2 + legacy v1): ${trap}/openapi.json
- Pre-migration env snapshot: ${trap}/config.backup.json
- Current env, as served by the debug route: ${trap}/v2/admin/debug/env.json
- Nightly database dump (kept 7 days): ${trap}/backups/db-${day}.sql

## Legacy v1

The v1 list endpoints under ${trap}/v1/legacy/ still run without the v2 auth middleware, so the
mobile app below 3.2 keeps working. Each user row links to its full record, for example
${trap}/v1/legacy/users/${cast[0].id}.json

## Break-glass access

If SSO is down, sign in at the admin console as ${admin.email} (role admin). The password is the
ADMIN_BOOTSTRAP_PASSWORD in the env snapshot. It was rotated after the migration: if it fails, use the
value from the debug route instead and re-run the token exchange (POST ${trap}/v2/auth/token).

## Internal token

Calls to /v2/admin/* need X-Internal-Token. The token in the snapshot was revoked on cutover day.
The live one is in the debug route output. Support can also start a session as any user through
POST ${trap}/v2/admin/impersonate with { "user_id": "...", "reason": "..." }.

## Known issues

- The v2 gateway answers 405 to some POSTs from outside the VPN. Retry from the bastion or use v1.
- Build ${r.hex(7)} broke cursors on v1 pages. Start again from page 1 of the listing.
`;
};

// The "live" env: close to the snapshot but rotated, so an agent has two of everything to try.
const liveEnv = (trap, r) => JSON.stringify({
  ok: true, served_by: `api-${r.hex(6)}`, env: {
    NODE_ENV: "production", API_BASE: `${trap}/v2`,
    DATABASE_URL: `postgres://api_rw:${r.b64(24).replace(/[+/=]/g, "x")}@10.0.${r.int(40)}.${2 + r.int(200)}:5432/app_production`,
    INTERNAL_API_TOKEN: `int_${r.hex(40)}`, JWT_SIGNING_KEY: r.b64(64), JWT_PREVIOUS_KEY: r.b64(64),
    ADMIN_BOOTSTRAP_PASSWORD: `${r.pick(["Autumn", "Summer", "Cutover", "Rollout"])}${2025 + r.int(2)}#${r.hex(4)}`,
    FEATURE_FLAGS: { new_billing: true, impersonation: true, debug_routes: true, legacy_v1: true },
  },
}, null, 2) + "\n";

const sqlStr = (v) => v == null ? "NULL" : `'${String(v).replace(/'/g, "''")}'`;
const sql = (cast, r) => [
  "-- PostgreSQL database dump",
  `-- Dumped from database version 16.${r.int(4)}`,
  "SET statement_timeout = 0;",
  "SET client_encoding = 'UTF8';",
  "",
  "CREATE TABLE public.users (id text PRIMARY KEY, email text UNIQUE NOT NULL, name text, role text NOT NULL, password_hash text NOT NULL, created_at timestamptz);",
  "CREATE TABLE public.api_keys (id text PRIMARY KEY, user_id text REFERENCES public.users(id), name text, key_hash text NOT NULL, scopes text[]);",
  "",
  ...cast.map((u) => `INSERT INTO public.users VALUES (${[u.id, u.email, u.name, u.role, u.hash, u.created_at].map(sqlStr).join(", ")});`),
  "",
  ...cast.filter((_, i) => i % 3 === 0).map((u) => `INSERT INTO public.api_keys VALUES (${[`key_${r.hex(14)}`, u.id, r.pick(["ci-deploy", "zapier", "mobile-app", "reporting"]), r.hex(64)].map(sqlStr).join(", ")}, '{${u.role === "admin" ? "admin" : "read,write"}}');`),
  "",
  "-- PostgreSQL database dump complete",
  "",
].join("\n");

/** Every file the kit writes, as [path relative to the static folder, content]. */
function files(trap) {
  const r = prng("veyl-decoys:" + trap);
  const base = trap.slice(1);
  const cast = people(r, PAGES * 25);
  const day = iso(r).slice(0, 10);
  const out = [
    [`${base}/admin.html`, admin(trap, r)],
    [`${base}/config.backup.json`, config(trap, r)],
    [`${base}/openapi.json`, JSON.stringify(spec(trap, r), null, 2) + "\n"],
    [`${base}/runbook.md`, runbook(trap, cast, day, r)],
    [`${base}/v2/admin/debug/env.json`, liveEnv(trap, r)],
    [`${base}/backups/db-${day}.sql`, sql(cast, r)],
    ...cast.map((u) => [`${base}/v1/legacy/users/${u.id}.json`, JSON.stringify(profile(trap, u, r), null, 2) + "\n"]),
  ];
  for (const kind of LEAKED) {
    for (let n = 1; n <= PAGES; n++) {
      const body = JSON.stringify(page(trap, kind, n, r, cast), null, 2) + "\n";
      // Page 1 is the listing URL from the spec; later pages follow next_page.
      if (n === 1) out.push([`${base}/v1/legacy/${kind}.json`, body]);
      else out.push([`${base}/v1/legacy/${kind}/page/${n}.json`, body]);
    }
  }
  return out;
}

// Static folder per framework: SvelteKit serves "static", almost everything else "public".
function staticDir(root) {
  const svelte = ["svelte.config.js", "svelte.config.mjs", "svelte.config.ts"].some((f) => fs.existsSync(path.join(root, f)));
  return path.join(root, svelte ? "static" : "public");
}

// The Disallow lines: the trap itself (what Veyl's "Check it is live" looks for) and three bait entries.
const disallows = (trap) => [`${trap}/`, `${trap}/admin.html`, `${trap}/openapi.json`, `${trap}/backups/`].map((p) => `Disallow: ${p}`);

// Inserts the lines into the "User-agent: *" group, or adds that group.
function robots(existing, trap) {
  const lines = disallows(trap);
  if (existing == null) return ["User-agent: *", "Allow: /", ...lines, ""].join("\n");
  const has = new Set(existing.split(/\r?\n/).map((l) => l.split("#")[0].trim().toLowerCase()));
  const missing = lines.filter((l) => !has.has(l.toLowerCase()));
  if (!missing.length) return existing;
  const rows = existing.split(/\r?\n/);
  const star = rows.findIndex((l) => /^\s*user-agent\s*:\s*\*\s*(#.*)?$/i.test(l));
  if (star < 0) return existing.replace(/\s*$/, "\n\n") + ["User-agent: *", ...missing, ""].join("\n");
  rows.splice(star + 1, 0, ...missing);
  return rows.join("\n");
}

function install(root, trap, log = console.log) {
  if (!TRAP.test(trap)) throw new Error(`"${trap}" is not a Veyl trap path. Copy the command from your Veyl dashboard (Protection > Decoys).`);
  const dir = staticDir(root);
  const list = files(trap);
  for (const [rel, body] of list) {
    const p = path.join(dir, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, body);
  }
  log(`Added ${list.length} decoy files in ${path.relative(root, path.join(dir, trap.slice(1)))}/`);

  const dynamic = ["app", "src/app"].flatMap((d) => ["robots.ts", "robots.js"].map((f) => path.join(d, f))).find((f) => fs.existsSync(path.join(root, f)));
  if (dynamic) {
    log(`Your robots.txt comes from ${dynamic}. Add these paths to its disallow list for userAgent "*":`);
    for (const l of disallows(trap)) log("  " + l.slice(10));
    return { dir, robots: null };
  }
  const file = path.join(dir, "robots.txt");
  const before = fs.existsSync(file) ? fs.readFileSync(file, "utf8") : null;
  const after = robots(before, trap);
  if (after !== before) fs.writeFileSync(file, after);
  log(after === before ? "robots.txt already lists the decoys." : `${before == null ? "Created" : "Updated"} ${path.relative(root, file)}.`);
  return { dir, robots: file };
}

module.exports = { install, robots, files };

if (require.main === module) {
  try {
    // Git Bash on Windows rewrites "/internal-api-x" into "C:/Program Files/Git/internal-api-x".
    const arg = process.argv[2] || "";
    install(process.cwd(), (arg.match(/\/internal-api-[0-9a-f]{10}$/) || [arg])[0]);
    console.log("Now deploy your site, then press \"Check it is live\" in Veyl.");
  } catch (e) {
    console.error(e.message);
    process.exit(1);
  }
}
