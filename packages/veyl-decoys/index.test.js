"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { install, robots, files } = require("./index.js");

const trap = "/internal-api-0123456789";
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "veyl-decoys-"));
const quiet = () => {};

test("creates decoys and robots.txt, and re-running changes nothing", () => {
  const root = tmp();
  install(root, trap, quiet);
  const dir = path.join(root, "public", trap.slice(1));
  const spec = JSON.parse(fs.readFileSync(path.join(dir, "openapi.json"), "utf8"));
  assert.ok(Object.keys(spec.paths).length > 70);
  const r1 = fs.readFileSync(path.join(root, "public", "robots.txt"), "utf8");
  assert.match(r1, /^User-agent: \*\nAllow: \/\nDisallow: \/internal-api-0123456789\//);
  const snap = () => files(trap).map(([rel]) => fs.readFileSync(path.join(root, "public", rel), "utf8")).join();
  const first = snap();
  install(root, trap, quiet);
  assert.strictEqual(fs.readFileSync(path.join(root, "public", "robots.txt"), "utf8"), r1);
  assert.strictEqual(snap(), first);
});

test("every link in the bait trail stays under the trap path", () => {
  const all = files(trap);
  assert.ok(all.every(([rel]) => rel.startsWith(trap.slice(1) + "/")));
  const text = all.map(([, b]) => b).join("\n");
  const refs = text.match(/\/internal-api-[0-9a-z/._-]*/g) || [];
  assert.ok(refs.length > 50);
  assert.ok(refs.every((p) => p.startsWith(trap)), "no reference leaves the trap");
  const paged = JSON.parse(all.find(([rel]) => rel.endsWith("/v1/legacy/users.json"))[1]);
  assert.strictEqual(paged.data.length, 25);
  assert.ok(all.some(([rel]) => "/" + rel === paged.next_page), "page 1 links to a page that exists");
  assert.ok(paged.data.every((u) => u.email.endsWith("@example.com")));
  // Nothing shaped like a real provider key, so push protection and secret scanners stay quiet.
  assert.doesNotMatch(text, /AKIA[0-9A-Z]{16}|sk_live_|ghp_|xox[bp]-|AIza/);
});

test("merges into an existing robots.txt without touching other groups", () => {
  const before = "User-agent: Googlebot\nDisallow: /private\n\nUser-agent: *\nDisallow: /tmp\n\nSitemap: https://x.com/sitemap.xml\n";
  const after = robots(before, trap);
  assert.ok(after.startsWith("User-agent: Googlebot\nDisallow: /private\n\nUser-agent: *\nDisallow: /internal-api-0123456789/\n"));
  assert.ok(after.includes("Disallow: /tmp\n\nSitemap: https://x.com/sitemap.xml"));
  assert.strictEqual(robots(after, trap), after);
  assert.match(robots("Sitemap: /s.xml\n", trap), /Sitemap: \/s\.xml\n\nUser-agent: \*\nDisallow: \/internal-api-0123456789\/\n/);
});

test("leaves code-generated robots alone and rejects bad paths", () => {
  const root = tmp();
  fs.mkdirSync(path.join(root, "app"));
  fs.writeFileSync(path.join(root, "app", "robots.ts"), "export default () => ({})");
  const r = install(root, trap, quiet);
  assert.strictEqual(r.robots, null);
  assert.ok(!fs.existsSync(path.join(root, "public", "robots.txt")));
  assert.throws(() => install(root, "/../../etc", quiet));
  assert.throws(() => install(root, "", quiet));
});

test("SvelteKit uses static/", () => {
  const root = tmp();
  fs.writeFileSync(path.join(root, "svelte.config.js"), "");
  install(root, trap, quiet);
  assert.ok(fs.existsSync(path.join(root, "static", "robots.txt")));
});

test("no dead ends: every file the trail names exists, and the data agrees with itself", () => {
  const all = files(trap);
  const have = new Set(all.map(([rel]) => "/" + rel));
  const text = all.map(([, b]) => b).join("\n");
  const named = (text.match(/\/internal-api-[0-9a-z/._-]*\.(json|md|sql|html)/g) || []);
  assert.ok(named.length > 500);
  for (const p of named) assert.ok(have.has(p), `dead link ${p}`);
  const users = JSON.parse(all.find(([rel]) => rel.endsWith("/v1/legacy/users.json"))[1]).data;
  const dump = all.find(([rel]) => rel.endsWith(".sql"))[1];
  assert.ok(users.every((u) => dump.includes(`'${u.id}', '${u.email}'`)), "listing and SQL dump name the same people");
  const bytes = all.reduce((n, [, b]) => n + Buffer.byteLength(b), 0);
  assert.ok(bytes < 1.5e6, `kit stays small to serve: ${bytes} bytes`);
});
