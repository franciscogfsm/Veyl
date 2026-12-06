# Security policy

Veyl is security software. If you find a vulnerability, please report it privately.

## Reporting

Use **GitHub private vulnerability reporting** on this repository (Security → Report a vulnerability). Please include affected version or commit, reproduction steps and impact. Do not open public issues for vulnerabilities.

We aim to acknowledge within 3 business days and to agree a disclosure date with you. Good-faith research is welcome. Do not access data that is not yours, degrade service for others, or test against Vercel accounts you do not own.

## Threat model (summary)

| Asset | Threat | Control |
|---|---|---|
| Customer Vercel credentials | Theft from DB, logs, browser | AES-256-GCM with a rotatable keyring outside the DB. Ciphertext bound to row ID (AAD). Never returned by the API or sent to the browser. Provider errors are sanitized. `connections` has no client RLS access. |
| Customer firewall | Malicious or accidental broad blocking | Shadow default. Write access authorized separately. Only `veyl:*` rules are touched. Single public IPs only. Allowlist excluded from guards. 20/hour circuit breaker. TTLs. One-call kill switch. Idempotent sync with drift checks. Tests cover each property. |
| Tenant data | Cross-tenant access | Server-side tenant scoping on every route (cross-tenant IDs return 404). Membership-based JWT tenant selection. Postgres RLS as defense in depth. Tested in `internal/api/api_test.go`. |
| Sessions | Token forgery | Supabase JWT verification (HS256 or ES256/RS256 via JWKS). `alg: none` rejected. Expiry and role checked. Constant-time admin token compare. |
| OAuth flow | CSRF, code interception | PKCE S256. Single-use state with a 10-minute expiry, bound to tenant and user. Access level taken from server state, never from the callback URL. |
| Audit trail | Tampering | SHA-256 hash chain. DB trigger forbids update and non-service delete. |
| End users' privacy | Over-collection | Only provider aggregates (IP, rule, host, counts, windows). No bodies, headers or cookies. 30-day incident retention. HMAC pseudonymization of IPs after 7 days. Tenant erasure endpoint. |
| Customer availability | Veyl outage | Veyl is never in the request path. Guards expire natively. IP-list entries persist until reconcile (documented and benchmarked). |

## Known limitations

- `VEYL_STORE=memory` is for evaluation. State is lost on restart.
- Rate limiting of the Veyl API itself is expected from the reverse proxy (Caddy) or platform. It is not yet built into the engine.
- The `/api/v1/live` SSE endpoint accepts the session token as a query parameter, because `EventSource` cannot set headers. Tokens are short-lived, and the engine does not log URLs.
