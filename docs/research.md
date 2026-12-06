# Provider research: what Vercel actually exposes

Researched 2026-12-06 against Vercel's public documentation and its published OpenAPI spec (`https://vercel.com/openapi.json`). Veyl uses only documented endpoints. It does not automate dashboard-private APIs.

## Telemetry

| Capability | Endpoint | Plan | Finding |
|---|---|---|---|
| Firewall actions | `GET /v1/security/firewall/events` | all plans | Policy-level aggregates. Each row: `action`, `action_type` (`system-action` / `customer-action`), `count`, `startTime`, `endTime`, `host`, `public_ip`, `ruleId`, `ruleName`, `isActive`. Cursor pagination, `limit` ≤ 5000. **No path, user agent, JA4 or per-request timestamps.** A policy with no matching requests yields no row. |
| Action summary | `GET /v1/security/firewall/events/summary` | all plans | Counts only (`byAction`, `blockingIps`, …). |
| Observability query | `POST /v2/observability/query` | **Observability Plus** | Richer metrics (e.g. `vercel.firewall_action.count` by WAF action or rule), but plan-gated; returns `402` on Hobby. **Not used**: violates the no-paid-add-on requirement. |
| Traffic drill-down (paths, JA4, ASN, UA) | dashboard only | — | The Firewall "Traffic" page has these dimensions, but no documented API exposes them per source. **Not used.** |
| Log Drains | `/v2/integrations/log-drains` | paid | Excluded by requirement. |

**Consequences for the design**

1. Allowed traffic is invisible unless some rule matched it. Veyl therefore offers *sensor rules*: custom rules with action `log`. They are free on every plan, and rule execution continues after a log rule ([custom rules docs](https://vercel.com/docs/vercel-firewall/vercel-waf/custom-rules)). Their matches appear per source in the events API.
2. "If no other rule matches and acts on the request, the Log rule that is last matched is reported." Sensors are therefore ordered generic → specific, and a request matching several families is attributed to the most specific one.
3. Request sequences cannot be reconstructed. Veyl reasons about windows, never individual requests.
4. Freshness: events appear after the provider's processing delay. The simulator models 60s. Live measurement against a real account was **not** performed (no production account was connected during development).

## Configuration and enforcement

- `GET /v1/security/firewall/config/active` returns `rules`, `ips`, `firewallEnabled`, `version`, `managedRules`, `botIdEnabled`.
- `PATCH /v1/security/firewall/config` with `rules.insert` (`id: null`), `rules.update`, `rules.remove`, `rules.priority`, and IP-blocking variants (`hostname`, `ip`, `action`, `notes`). **IP blocks have no expiry field.**
- Rule conditions (OpenAPI enum): `host, path, method, header, query, cookie, target_path, route, raw_path, ip_address, region, protocol, scheme, environment, domain_environment, user_agent, geo_*, ja4_digest, ja3_digest, rate_limit_api_id, server_action, bot_name, bot_category, bot_status, bot_protection, shared_condition, traffic_source, ruleset, response_code, response_header`. Ops: `re, eq, neq, ex, nex, inc, ninc, pre, suf, sub, gt, gte, lt, lte, list`. Values: string, number, or array ≤ 75. ≤ 25 condition groups (OR) of ≤ 65 conditions (AND).
- `mitigate.actionDuration` (string) is a **persistent action** (Pro and Enterprise). Vercel blocks the triggering IP for the duration, before firewall processing, and those requests do not count toward usage. The accepted duration strings are not enumerated in the OpenAPI spec. Veyl offers `5m, 15m, 1h, 6h, 1d`, mirroring the dashboard, and this is **unverified against the live API**.
- `bot_*` and `traffic_source` conditions require Priority projects ($200/project/month). Veyl does not use them.
- `/v1/security/firewall/bypass` is a *system bypass* (allowlist), not blocking.

## Limits and pricing

| | Hobby | Pro | Enterprise |
|---|---|---|---|
| Custom rules / project | 3 | 40 | 250 |
| IP blocks / project | 10 | 40 | 250 |

Source: [WAF usage & pricing](https://vercel.com/docs/vercel-firewall/vercel-waf/usage-and-pricing). Custom rules, IP blocking, DDoS mitigation and persistent actions are free. Rate limiting and managed rulesets are priced, so Veyl never enables them.

REST rate limits: responses carry `X-RateLimit-Limit/Remaining/Reset`, and `429` carries `Retry-After` ([limits](https://vercel.com/docs/limits)). No firewall-events-specific limit is published. Attack status is 20/min. Veyl reads the headers, backs off with jitter, and reschedules projects at the reset time.

## Authentication

[Sign in with Vercel](https://vercel.com/docs/sign-in-with-vercel/authorization-server-api): OAuth 2.0 + OIDC, PKCE `S256` mandatory, authorize at `https://vercel.com/oauth/authorize`, token at `https://api.vercel.com/login/oauth/token`, revoke at `…/token/revoke`. Access tokens last 1h, and refresh tokens last 30 days and rotate on use. Permissions are configured **per app**, including a project-level **Firewall: Read Only / Read and Write** ([scopes](https://vercel.com/docs/sign-in-with-vercel/scopes-and-permissions)). Veyl uses two apps so read and write can be authorized separately. Fallback: a team-scoped access token.

Marketplace (native integration) access tokens are now short-lived `client_credentials` tokens tied to an installation. A Marketplace listing is a possible future distribution path, but the firewall permission model there was not confirmed.

## Known gaps

- No live account validation of: event freshness, exact `startTime`/`endTime` formats (both RFC 3339 and epoch-ms strings are parsed), `actionDuration` strings, `response_code` and `raw_path` condition semantics in log rules. The affected families are flagged *experimental* in code and UI.
- No per-request data means JA4 and user-agent-based fingerprinting of allowed traffic is impossible without sensor rules for specific values.
