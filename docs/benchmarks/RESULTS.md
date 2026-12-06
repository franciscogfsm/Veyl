# Veyl benchmark results

> **All results come from synthetic traffic against a simulated provider** (`engine/internal/sim`). They measure the detection and mitigation logic under a modeled firewall. They are not measurements of real Vercel traffic, and they make no claim about production precision or capacity.

Generated 2026-12-06T16:53:49Z · go1.27.4 · 20 CPUs · windows/amd64

Reproduce: `cd engine && go run ./cmd/veyl-bench`

## Vercel alone vs Vercel + Veyl

Positives are synthetic actors that should be mitigated (malicious and not customer-authorized). *Vercel alone* counts positives the modeled native firewall stopped completely. *+ Veyl* adds positives Veyl recommended for mitigation. Precision and recall score Veyl's recommendations against the actors Vercel did **not** fully stop.

| Scenario | Vercel alone | Vercel + Veyl | Precision | Recall | Agent time-to-detect (min, median) | Agent time-to-block (min) | Benign requests blocked | API calls / project-hour | Stale IP-minutes |
|---|---|---|---|---|---|---|---|---|---|
| shadow / read-only (no sensors) | 10/50 | 10/50 | 0.00 | 0.00 | n/a | n/a | 0 | 72 | 0 |
| shadow / sensors | 10/50 | 45/50 | 1.00 | 0.88 | 13.2 (min 13.0, max 13.3) | n/a | 0 | 72 | 0 |
| enforce / sensors + IP rule | 10/50 | 45/50 | 1.00 | 0.88 | 13.2 (min 13.0, max 13.3) | 13.9 (min 13.9, max 14.2) | 0 | 77 | 0 |
| guards (persistent actions) / sensors | 10/50 | 50/50 | 0.89 | 1.00 | n/a | 11.7 (min 11.7, max 11.9) | 1685 | 74 | 0 |
| telemetry delay 5 min / sensors | 10/50 | 45/50 | 1.00 | 0.88 | 17.2 (min 17.0, max 17.3) | n/a | 0 | 72 | 0 |
| provider 20% error rate / sensors | 10/50 | 45/50 | 1.00 | 0.88 | 13.4 (min 13.1, max 13.6) | n/a | 0 | 92 | 0 |
| enforce + 90 min Veyl outage | 10/50 | 45/50 | 1.00 | 0.88 | 13.2 (min 13.0, max 13.3) | 13.9 (min 13.9, max 14.2) | 0 | 47 | 2243 |
| guards + 90 min Veyl outage | 10/50 | 50/50 | 0.89 | 1.00 | n/a | 11.7 (min 11.7, max 11.9) | 1685 | 46 | 0 |

Missed actor kinds per scenario (false negatives):

- **shadow / read-only (no sensors)**: missed [autonomous_agent distributed_campaign low_and_slow], false positives []
- **shadow / sensors**: missed [low_and_slow], false positives []
- **enforce / sensors + IP rule**: missed [low_and_slow], false positives []
- **guards (persistent actions) / sensors**: missed [], false positives [authorized_pentest]
- **telemetry delay 5 min / sensors**: missed [low_and_slow], false positives []
- **provider 20% error rate / sensors**: missed [low_and_slow], false positives []
- **enforce + 90 min Veyl outage**: missed [low_and_slow], false positives []
- **guards + 90 min Veyl outage**: missed [], false positives [authorized_pentest]

Rule capacity with sensors: 9 of 40 custom rules (2 pre-existing customer rules + Veyl sensors).

### Reading the outage rows

*Stale IP-minutes* counts minutes in which an **expired** Veyl IP mitigation was still enforced because Veyl was offline and could not remove it. IP-list rules depend on Veyl for cleanup. Guards use native persistent actions, which the simulator models as expiring without Veyl, so they stay bounded during an outage. The simulator assumes Vercel expires persistent actions natively, as documented. This has not been measured against the live platform.

## Detection engine scale (simulated projects)

Measures `detect.Process` alone: normalized observations in, incidents out. Excludes provider API latency, JSON decoding and storage. In practice provider API quotas and telemetry freshness bound Veyl long before CPU does.

| Projects | Simulated minutes | Observations | Mean time per project-poll | Observations/s | Engine heap (MB) | Tracked sources | API calls / project-hour (schedule) |
|---|---|---|---|---|---|---|---|
| 100 | 30 | 12941 | 8.3 µs | 517439 | 3.3 | 1199 | 66 |
| 1000 | 30 | 129301 | 12.6 µs | 341631 | 33.3 | 12186 | 66 |
| 10000 | 30 | 1292405 | 14.7 µs | 293478 | 332.2 | 121550 | 66 |

Veyl's work scales with the number of **protected projects and firewall aggregate rows**, not with customer HTTP request volume. A project serving a million requests per second produces the same number of API calls per poll as an idle one. Only the number of matched (source, rule) rows differs.
