# Security policy

Veyl is security software. If you find a vulnerability, please report it privately.

## Reporting

Use **GitHub private vulnerability reporting** on this repository (Security → Report a vulnerability). Please include affected version or commit, reproduction steps and impact. Do not open public issues for vulnerabilities.

We aim to acknowledge within 3 business days and to agree a disclosure date with you. Good-faith research is welcome. Do not access data that is not yours, degrade service for others, or test against Vercel accounts you do not own.

## Threat model (summary)

| Asset | Threat | Control |
|---|---|---|
| Customer Vercel credentials | Theft from DB, logs, browser | AES-256-GCM with a rotatable keyring outside the DB. Ciphertext bound to row ID (AAD). Never returned by the API or sent to the browser. Provider errors are sanitized. The database is reachable only by the engine. Backups contain only ciphertext. |
| Customer firewall | Malicious or accidental broad blocking | Shadow default. Write access authorized separately. Only `veyl:*` rules, and on Hobby only IP blocks whose notes start with `veyl:enforce`, are touched. Single public IPs only. Allowlist excluded from guards. 20/hour circuit breaker. TTLs. One-call kill switch. Idempotent sync with drift checks. Tests cover each property. |
| Tenant data | Cross-tenant access | Server-side tenant scoping on every route (cross-tenant IDs return 404). Tenant selection from server-side memberships, never from the client. Every storage query filters by tenant. Tested in `internal/api/api_test.go` and `internal/store/sqlite_test.go`. |
| Accounts & sessions | Credential stuffing, brute force, token theft from DB | argon2id (19 MiB, t=2), with at most two concurrent hashes so a flood cannot exhaust memory. Unknown emails go through equal-time verification. Login is rate-limited per IP and per account. Sessions are 256-bit random tokens, and only their SHA-256 is stored. They expire after 7 days and are revoked on logout. Constant-time admin token compare. |
| OAuth flow | CSRF, code interception | PKCE S256. Single-use state with a 10-minute expiry, bound to tenant and user. Access level taken from server state, never from the callback URL. |
| Audit trail | Tampering | SHA-256 hash chain. SQLite trigger forbids updates. Deletion happens only on retention and tenant erasure. |
| End users' privacy | Over-collection | Only provider aggregates (IP, rule, host, counts, windows). No bodies, headers or cookies. 30-day incident retention. HMAC pseudonymization of IPs after 7 days. Tenant erasure endpoint. |
| Customer availability | Veyl outage | Veyl is never in the request path. Guards expire natively. IP-list entries persist until reconcile (documented and benchmarked). |

## Known limitations

- `VEYL_STORE=memory` (the simulator default) is for evaluation. State is lost on restart.
- Only login and sign-up are rate-limited inside the engine. General API rate limiting is left to the reverse proxy.
- There is no email verification or password reset yet, because the engine sends no email. With `VEYL_ALLOW_SIGNUP=first` (the default), only the first account can register; with `false`, none can.
- Incident and audit writes are batched, with up to 100 ms of buffering. A hard kill (SIGKILL or power loss) can lose that window. A normal stop drains it.
- Open incidents are kept in memory by the detection engine. After a restart, detection starts fresh, but persisted history and mitigations are kept.
- The `/api/v1/live` SSE endpoint accepts the session token as a query parameter, because `EventSource` cannot set headers. Neither the engine nor the default Caddy config logs URLs.
