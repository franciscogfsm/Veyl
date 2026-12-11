# Threat coverage

What Veyl can and cannot do about specific recent vulnerabilities, checked against the official advisories on 11 December 2026. The intel pack version this document matches is `2026.12.11`. The gap measurement below was run on the same day.

## Detection and prevention are different claims

- **Detects** means a test feeds a synthetic request to the detector and checks that the named rule fires, and that ordinary requests do not trigger it. Detection works on Log Drain data, so it happens after the request.
- **Prevents** means Veyl puts a native Vercel rule in the request path that denies the request. Veyl only says this where a test checks that the compiled rule contains the denying condition.
- **Cannot see** means the telemetry Veyl has does not contain the evidence.

## What Veyl's telemetry contains

| Source | Has | Does not have |
|---|---|---|
| Log Drain (`proxy`) | method, path with query, user agent, referer, status, client IP, JA3/JA4, `wafAction`, `wafRuleId` | request headers (other than user agent and referer), request bodies, HTTP version, the Range header |
| Vercel custom rules (sensors and guards) | headers, path, query, method, IP | request bodies |

Everything Veyl detects comes from those fields. A vulnerability that lives only in a request body, or in a header that no Veyl rule matches, is invisible to it.

## Coverage by vulnerability

| Vulnerability | Affects Vercel deployments? | Detects | Prevents | Test |
|---|---|---|---|---|
| **NemesIIS** CVE-2026-142748 (ASP.NET on .NET Framework, RCE, KEV) | No: Vercel does not run IIS | Yes. Scanner probes: an ASP.NET extension combined with an encoded line separator, a cookieless token or multi-dot traversal, on a path the site did not serve | Not needed on Vercel. The source is blocked as a scanner once the incident reaches high | `TestIntelPack` |
| **iis2bleed** CVE-2026-145705 (HTTP.sys memory disclosure) | No: Vercel does not run HTTP.sys | Partly. The `WEB~1.CON` short-name staging request and `*~1` tilde enumeration are detected. The memory read itself (a malformed Range header over HTTP/2 or HTTP/3) is not | Not needed on Vercel | `TestIntelPack` |
| **IIS path equivalence** CVE-2026-105519 (KEV) | No: Vercel does not run IIS | No. No request-level indicators have been published. Only generic behaviour detection applies | No | none |
| **React2Shell** CVE-2025-55182 (RSC deserialization RCE) | Yes, on unpatched Next.js 15.0 to 16.0.6 | No. The exploit is in the POST body, which neither drains nor custom rules expose. A legitimate Server Action sends the same `Next-Action` header, so matching on the header would block real users | No. Vercel's managed WAF rules cover known variants on every plan. Upgrading Next.js is the only complete fix | none |
| **Middleware bypass** CVE-2025-29927 | Vercel-hosted deployments are protected by Vercel (per the advisory) | Yes, through the `framework_probe` log rule (`x-middleware-subrequest` header) | Yes, when the `framework_probe` guard is promoted: a native rule denies the header in the request path | `TestMiddlewareSubrequestRule` |
| **Middleware bypass via segment-prefetch routes** CVE-2026-44575 | Not stated by the advisory. Affects Next.js 15.2.0 up to (not including) 15.5.16, and 16.0.0 up to (not including) 16.2.5 | No. Real browsers request the same `.rsc` and segment-prefetch variants, and the drain does not carry the RSC headers that would tell them apart | No. Upgrade, and enforce authorization in the route itself, not only in middleware | none |
| **Next.js image optimizer SVG RCE** CVE-2026-96889 (sharp) | Not stated by the advisory | Yes. An SVG the optimizer refused, or an inline `data:image/svg` URL sent to `/_next/image`. Sites with `dangerouslyAllowSVG` are not flagged for their own images | No. Upgrade to 15.5.28 or 16.4.1 (sharp ≥ 0.35.5) | `TestIntelPack` |
| **next/og ImageResponse RCE** CVE-2026-94545 | Not stated by the advisory. Node runtime only | No. The vulnerable route is whatever the app defines, and the advisory gives no payload shape. Matching SVG-looking text in OG query strings would flag blog titles | No. Upgrade to 16.3.6 | none |
| **Drupal exposed installer** CVE-2026-136716 (KEV) | Only if the site is Drupal | Yes. `/core/install.php` on a site that does not serve it | Not needed on non-Drupal sites | `TestIntelPack` |

Other recent KEV entries for TeamCity, FortiAnalyzer, PAN-OS and Exchange have no request indicators in the KEV catalog, so they get no specific rule. Veyl's generic signals still apply to anyone probing for them: admin probing, traversal, scanner tooling, pace and trap hits.

## Gap measurement against public rule sets

Veyl's signatures were checked against two public rule sets. One synthetic request was built from each rule's conditions and run through the real detector (`sigs.Match`) as an unserved (404) request. "Gap" means Veyl saw only a generic 404, or nothing.

| Rule set | Rules with a request shape | Gaps before | Gaps after |
|---|---|---|---|
| CrowdSec virtual patches (`crowdsecurity/hub` appsec-rules, 244 rules, 115 of them for 2025-26 CVEs) | 207 | 146 | 56 |
| Sigma `webserver` and `proxy` rules | 106 | 64 | 54 |

67 product-unique exploit endpoints were added to `cveProbes` by hand, and 60 more are generated from the virtual patches by `gen_vpatch.py` into `vpatch_gen.go`. The generator keeps only product-unique paths, skips generic routes, and has a reviewed deny list. Examples: Jenkins descriptorByName, MOVEit ISAPI, Ivanti EPMM `/mifs/`, FortiWeb cmdb, Cisco SD-WAN dataservice, MLflow, Flowise, Plex transcoder, CitrixBleed, OWASSRF. The `.env` suffix rule was also added (`prod.env`, `backend.env`). `TestEveryCVEProbe` runs every entry, hand-written and generated, served and unserved.

Re-measure at any time with `sh scripts/coverage.sh`, which clones the current CrowdSec rules and lists every gap.

### What remains uncovered, deliberately

- **Generic routes** such as `/run`, `/api/query`, `/login.php`, `/api/v1/refresh`, `/batch/v1` and `/api/mcp/connect`. A Vercel app can really have them, and a 404 on them from a stale link is normal. `TestCVEProbesQuietOnAppRoutes` keeps them generic.
- **Body-, header-, cookie- and upload-only conditions.** 123 of the 244 CrowdSec rules need at least one of these. Veyl still sees the endpoint being hit, but not the payload.
- **Outbound rules.** Most Sigma `proxy` rules describe malware C2 or phishing traffic leaving a network, not requests arriving at a website.

### Attack classes from OWASP, PortSwigger and MITRE ATT&CK (T1190, T1595)

| Class | Visible? | Status |
|---|---|---|
| Path traversal, `..;/` normalization, double and overlong encoding | Path and query | Covered (`traversal_injection`) |
| SQL, NoSQL, OS command, template, LDAP and XXE injection in the query | Query | Covered (precise and lookalike signatures) |
| SSRF, including cloud metadata, obfuscated loopback and `/_next/image` | Query | Covered |
| Prototype pollution, `alg:none` JWT, GraphQL introspection | Query | Covered |
| Web cache deception (static suffix on a dynamic path) | Path | Covered (`protocol_abuse`) |
| Out-of-band callback domains | Query, referer | Covered (`oob_callback`) |
| Scanner, AI-agent and attack-framework user agents and probe markers | User agent, path | Covered |
| Active scanning, enumeration and credential stuffing (T1595, T1110) | Rate, status, path breadth | Covered by behaviour signals |
| HTTP request smuggling and desync | Needs headers and framing | **Not visible** |
| Web cache poisoning through unkeyed headers | Needs headers | Only through log rules on `x-forwarded-host` and the Next.js internal headers |
| Host-header attacks | Drain has `host`, but Vercel routes by it | Not applicable |
| Anything in POST bodies (deserialization, React2Shell, mass assignment, uploads) | Needs the body | **Not visible** |

## Costs of this coverage

- **Latency:** none. Every new rule runs on Log Drain data after the response, never in the request path.
- **Vercel rule quota:** no new rules. The new signatures are drain-only. CVE-2025-29927 coverage reuses the existing `framework_probe` rule.
- **Paid features:** detection needs the Log Drain (Pro), like the rest of Veyl's drain detection.
- **CPU and memory:** the pack uses substring matches only, with no regular expressions. That is a few dozen `strings.Contains` calls per request, on data already in memory.

## The threat-intel pack

New CVE signatures go in [`engine/internal/sigs/intel.json`](../engine/internal/sigs/intel.json), not in engine code.

```json
{
  "id": "CVE-YYYY-NNNNN",
  "title": "What it is (product)",
  "family": "cve_exploit",
  "note": "Why this is safe to flag, and what it cannot see",
  "match": [["any", "of", "these"], ["and", "one", "of", "these"]],
  "served": false,
  "refs": ["https://official-advisory"],
  "hit":  [{"path": "/synthetic/probe", "status": 404}],
  "miss": [{"path": "/ordinary/request", "status": 200}]
}
```

### How a rule matches

- Every clause in `match` must match. A clause matches when any one of its terms appears in the lowercased request, either raw or URL-decoded.
- `served: false` (the default) counts a request only when the site did not serve the path, meaning a status of 400 or above, or a request the firewall answered. This keeps a site that really runs the product from being flagged for its own routes.
- Use `served: true` only when a successful exploit is answered with 200 and no ordinary visitor ever sends the request.

### What the loader rejects

The loader refuses a pack, and the build fails its tests, when:

- the schema is unknown or the version is missing;
- the family is unknown;
- a rule has no `refs`;
- a rule has no `hit` or no `miss` fixture;
- a clause is empty, or a term is uppercase or blank.

`TestIntelPack` then runs every fixture through the full detector.

### Versioning

- `schema` changes only when the format changes. The loader refuses schemas it does not know.
- `version` is the pack date. Bump it with every rule change. The engine logs it at startup as `threat intel loaded`.

### Adding a CVE

1. Read the official advisory.
2. Confirm the indicator appears in the drain fields listed above.
3. Write the rule with at least one synthetic hit and one ordinary miss.
4. Bump `version`.
5. Run `go test ./internal/sigs/`.

If the indicator lives in a body or in a header, it does not belong in the pack: record it in the coverage table as not visible.
