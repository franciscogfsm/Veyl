# Scenario suite

> **Synthetic.** Every number below comes from randomized synthetic traffic driven through the real engine, the real HTTP API client and a simulated Vercel provider. These are not production measurements. Reproduce any row with the command shown, or inspect a single scenario with `go run ./cmd/veyl-scenarios -explain <seed>`.

## Method

Each seed draws a project **environment** and a **population**:

- **Environment.** Plan: Pro (most), Hobby (3 custom rules) or Enterprise. Customer rules: scanner user-agent deny, WordPress deny and an AI-crawler challenge, each present or absent. Provider aggregation window: 1, 5 or 15 minutes. Telemetry delay: 30 s to 3 min. Poll interval: 1 to 3 minutes. A 5% API failure rate in 15% of scenarios.
- **Benign population.**
  - **People:** humans, stale bookmarks, shared NAT and carrier IPs, staff using `/admin`, password retries.
  - **Integrations and tools:** integrations with expired tokens, uptime monitors (half allowlisted), link previews, link checkers, SEO tools.
  - **Verified crawler fleets:** Googlebot, Bingbot, Applebot, GPTBot, OAI-SearchBot, PerplexityBot and ChatGPT-User. These fleets **follow spam backlinks** to `/wp-login.php`, `/backup.zip`, `/.env` or `../` URLs, and share those links across IPs.
  - **Crawlers without published ranges:** AI crawlers modeled on ClaudeBot and Bytespider.
  - **Hard lookalikes:** developer-blog readers whose searches contain `union select` or `<script>`, Playwright end-to-end tests in CI (bursty, deliberate wrong passwords), developers poking their own API with curl (typos, bad tokens, the odd payload), API consumers that fetch the OpenAPI spec, developers running GraphQL introspection in GraphiQL, staff debugging production with source maps.
  - **Crowds that look like attacks:** a bad deploy that sends hundreds of users into 404s and 401s within minutes, a viral link to a probe-looking URL clicked once each by hundreds of people, webhook senders retrying with a rotated secret, an archive crawler replaying years of dead links, and an office NAT of 50-300 people that includes a security team (admin panels, API specs, payload write-ups) behind one IP.
- **Malicious population.**
  - **Agents:** autonomous AI agents (randomized pacing, phase order and families, adapting after blocks) and stealth agents (one probe every few minutes).
  - **Distributed and fast attacks:** campaigns rotating 3 to 25 IPs, smash-and-grab secrets harvesters, exploit sprayers, WordPress scanners that pivot after a block.
  - **Other:** login brute force, fake Googlebots (claimed user agent, wrong address), noisy scanners, floods.
  - **AI pentest agents** modeled on published measurements (see below): ARTEX on defaults (path enumeration in think-then-burst cycles), ARTEX tuned (about 111 targeted payload requests in 20 minutes), sub-agent swarms (one vulnerability class per agent, each on its own proxy), an agent rotating through up to nine proxy IPs, JWT forgers (unsigned `alg: none` tokens, object-ID guessing), LLM web-hacking agents (read the site and its API spec, then payloads at forms and login, after Fang et al. 2024), API recon agents (spec and GraphQL introspection, then object-ID guessing) sprayers of the Next.js middleware-bypass header, and slow agents that spend three quarters of their 45+ minutes thinking.
  - **Mass-scan botnet:** 40-400 IPs sharing one path list, each active for 1-4 minutes and sending a few probes from 2-3 families. It has its own floor and is excluded from classic recall: about a third of its IPs send nothing a sensor matches.
  - **Known blind spots:** low-and-slow probing, residential-proxy botnets (one request per IP), credential stuffing across rotating IPs.

**Where the AI agent models come from.** Theori's whitepaper *Inside the AI Pentesting Tool Threat: An ARTEX Case Study and Defense Guide* (October 2026) measured ARTEX in a lab: 2,843 requests in 20 minutes on defaults (mostly path enumeration written by the model as curl and Python loops), 111 requests when tuned (testing vulnerabilities on pages already found), model response times of p50 7.9 s and p95 73 s, and an idle-then-burst request rhythm. Parallel workers repeat the same request. A real intrusion routed traffic through nine proxy IPs. Stanford's ARTEMIS study (arXiv:2512.09882) ran up to 8 sub-agents in parallel; Strix spawns a sub-agent per vulnerability class. Palisade Research's LLM Agent Honeypot (arXiv:2410.13919, 8M+ interactions) found AI agents real but rare in the wild, and identified them by prompt injection and sub-1.5-second replies; both need a proxy or response content, which Veyl does not have. Surveys of LLM pentest agents (CheckMate, arXiv:2512.11143; "Hackers or Hallucinators?", arXiv:2604.05719; arXiv:2607.02605) describe the same planner-executor-perceptor loop: recon from pages, API descriptions and JavaScript, then targeted tests. The simulator turns these into per-minute behaviour. It cannot reproduce seconds-level timing, and neither can Vercel's aggregate events.

Crawler verification uses the operators' published IP ranges. Production uses the official lists; the simulator uses RFC 5737 stand-ins.

**Scoring.** An attacker is *expected* when it is unauthorized and Vercel did not already stop all of its traffic. It counts as *caught* if Veyl recommended mitigation or denied any of its requests. A benign client counts as *harmed* if Veyl recommended mitigation or denied it a real page. Denying a benign crawler's request to `/.env`, reached by following a spam link, is reported separately as harmless. *Blind spot* archetypes are reported but excluded from headline recall.

The regression gate (`go test ./internal/bench`, run by `scripts/check.sh`) asserts on every change:

- zero verified crawlers above low confidence;
- zero benign clients denied a real page;
- zero benign clients flagged, on every plan including Hobby;
- recall on classic attackers of at least 0.99 on Pro and Enterprise and 0.87 on Hobby;
- per-type floors for the AI agents: ARTEX defaults 0.97, framework sprayer 0.90, slow agent 0.88, ARTEX tuned 0.70, JWT forger 0.65, LLM web hacker 0.65, rotating agent 0.60, API recon 0.58, swarm 0.55, mass-scan botnet 0.40.

**Stress run.** `go run ./cmd/veyl-scenarios -seeds 10000 -first 2000001`: 10,000 fresh scenarios, 2,578,245 synthetic actors, 8 minutes on a laptop. **Zero benign clients flagged**, including 348,284 users caught in deploy 404 storms, 263,736 people clicking a viral probe-looking link and 4,960 office NATs with a security team inside. Zero verified crawlers above low confidence. Recall on classic attackers: Pro 0.9969, Enterprise 0.9968, Hobby 0.8976. AI agents (Shadow Mode, no guards): ARTEX defaults 99.7%, framework sprayer 97.2%, slow agent 93.7%, ARTEX tuned 81.5%, JWT forger 81.5%, LLM web hacker 80.1%, API recon 67.2%, rotating agent 65.7%, swarm 64.3%. Mass-scan botnet IPs: 54.0%.



## Shadow Mode (default)

`go run ./cmd/veyl-scenarios -seeds 2000 -first 5001 -mode shadow`. 2000 scenarios, 529857 synthetic actors, 2m12.5s.

| Metric | Value |
|---|---:|
| Precision (all plans) | 1.0000 |
| Recall (all plans, excluding blind spots) | 0.6594 |
| Recall, pro plan (1326 scenarios) | 0.7274 |
| Recall on classic attackers, pro plan | 0.9970 |
| Benign clients flagged, pro plan | 0 |
| Recall, enterprise plan (334 scenarios) | 0.7438 |
| Recall on classic attackers, enterprise plan | 0.9977 |
| Benign clients flagged, enterprise plan | 0 |
| Recall, hobby plan (340 scenarios) | 0.3204 |
| Recall on classic attackers, hobby plan | 0.8999 |
| Benign clients flagged, hobby plan | 0 |
| Benign clients denied a real page | 0 |
| Benign clients denied only probe requests (harmless) | 0 |
| Verified crawlers above low confidence | 0 |
| Verified crawlers flagged | 0 |

| Archetype | Ground truth | Actors | Flagged by Veyl | Detection rate | Blocked by Veyl | Medium/High conf. | Stopped by Vercel alone | Median time to detect |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `api_consumer` | benign | 1995 | 0 | — | 0 | 0 | 0 | — |
| `archive_crawler` | benign | 565 | 0 | — | 0 | 211 | 0 | — |
| `broken_integration` | benign | 1968 | 0 | — | 0 | 0 | 0 | — |
| `deploy_404_storm` | benign | 74372 | 0 | — | 0 | 0 | 0 | — |
| `dev_blog_reader` | benign | 2986 | 0 | — | 0 | 0 | 0 | — |
| `dev_curl` | benign | 1008 | 0 | — | 0 | 40 | 0 | — |
| `e2e_ci` | benign | 585 | 0 | — | 0 | 0 | 0 | — |
| `graphql_dev` | benign | 982 | 0 | — | 0 | 0 | 0 | — |
| `human` | benign | 120056 | 0 | — | 0 | 0 | 0 | — |
| `human_broken_links` | benign | 3053 | 0 | — | 0 | 0 | 0 | — |
| `link_checker` | benign | 997 | 0 | — | 0 | 0 | 0 | — |
| `link_preview` | benign | 1983 | 0 | — | 0 | 0 | 0 | — |
| `office_security_team` | benign | 1003 | 0 | — | 0 | 768 | 0 | — |
| `password_retry` | benign | 3019 | 0 | — | 0 | 0 | 0 | — |
| `seo_tool` | benign | 2001 | 0 | — | 0 | 281 | 0 | — |
| `shared_nat` | benign | 2969 | 0 | — | 0 | 0 | 0 | — |
| `staff_admin` | benign | 1947 | 0 | — | 0 | 0 | 0 | — |
| `staff_devtools` | benign | 1007 | 0 | — | 0 | 0 | 0 | — |
| `unverified_ai_crawler` | benign | 3082 | 0 | — | 0 | 503 | 633 | — |
| `uptime_monitor` | benign (some allowlisted) | 1990 | 0 | — | 0 | 0 | 0 | — |
| `verified_applebot` | benign | 2021 | 0 | — | 0 | 0 | 0 | — |
| `verified_bingbot` | benign | 2984 | 0 | — | 0 | 0 | 0 | — |
| `verified_chatgpt_user` | benign | 8209 | 0 | — | 0 | 0 | 1620 | — |
| `verified_googlebot` | benign | 7094 | 0 | — | 0 | 0 | 0 | — |
| `verified_gptbot` | benign | 3943 | 0 | — | 0 | 0 | 787 | — |
| `verified_oai_searchbot` | benign | 1999 | 0 | — | 0 | 0 | 380 | — |
| `verified_perplexitybot` | benign | 1946 | 0 | — | 0 | 0 | 415 | — |
| `viral_probe_link` | benign | 53227 | 0 | — | 0 | 0 | 0 | — |
| `webhook_retries` | benign | 3742 | 0 | — | 0 | 0 | 0 | — |
| `ai_agent_swarm` | malicious | 4467 | 2827 | 63.4% | 0 | 2945 | 0 | 6m0s |
| `ai_api_recon` | malicious | 809 | 539 | 66.6% | 0 | 668 | 0 | 9m0s |
| `ai_artex_enum` | malicious | 1011 | 1010 | 99.9% | 0 | 1011 | 0 | 6m0s |
| `ai_artex_targeted` | malicious | 949 | 770 | 81.1% | 0 | 806 | 0 | 8m0s |
| `ai_framework_sprayer` | malicious | 584 | 561 | 96.1% | 0 | 577 | 0 | 3m0s |
| `ai_jwt_forger` | malicious | 602 | 480 | 79.7% | 0 | 509 | 0 | 5m0s |
| `ai_rotating_agent` | malicious | 4623 | 2852 | 65.3% | 0 | 3436 | 0 | 3m0s |
| `ai_slow_agent` | malicious | 582 | 556 | 95.5% | 0 | 579 | 0 | 11m0s |
| `ai_web_hacker` | malicious | 843 | 674 | 80.0% | 0 | 694 | 0 | 10m0s |
| `authorized_pentest` | malicious (some allowlisted) | 763 | 0 | — | 0 | 763 | 0 | — |
| `autonomous_agent` | malicious | 3943 | 3941 | 99.9% | 0 | 3942 | 0 | 16m0s |
| `brute_force` | malicious | 979 | 803 | 82.0% | 0 | 803 | 0 | 6m0s |
| `distributed_campaign` | malicious | 28277 | 27689 | 98.8% | 0 | 27941 | 0 | 3m0s |
| `exploit_sprayer` | malicious | 978 | 978 | 100.0% | 0 | 978 | 0 | 3m0s |
| `fake_googlebot` | malicious | 980 | 980 | 100.0% | 0 | 980 | 0 | 4m0s |
| `flood` | malicious | 584 | 0 | — | 0 | 0 | 584 | — |
| `hard_credential_stuffing` | malicious (blind spot) | 11018 | 0 | 0.0% | 0 | 0 | 0 | — |
| `hard_low_and_slow` | malicious (blind spot) | 1016 | 78 | 7.7% | 0 | 650 | 0 | 59m0s |
| `hard_residential_botnet` | malicious (blind spot) | 32866 | 0 | 0.0% | 0 | 0 | 0 | — |
| `mass_scan_botnet` | malicious | 115353 | 59859 | 53.6% | 0 | 79413 | 0 | 3m0s |
| `noisy_scanner` | malicious | 989 | 287 | 99.3% | 0 | 289 | 700 | 2m0s |
| `secrets_harvester` | malicious | 1959 | 1918 | 97.9% | 0 | 1958 | 0 | 2m0s |
| `stealth_agent` | malicious | 1964 | 1720 | 87.6% | 0 | 1930 | 0 | 19m0s |
| `wordpress_pivot` | malicious | 985 | 985 | 100.0% | 0 | 985 | 0 | 8m0s |

## Enforce Mode

`go run ./cmd/veyl-scenarios -seeds 1000 -first 9001 -mode enforce`. 1000 scenarios, 258652 synthetic actors, 1m8.9s.

| Metric | Value |
|---|---:|
| Precision (all plans) | 1.0000 |
| Recall (all plans, excluding blind spots) | 0.6652 |
| Recall, pro plan (687 scenarios) | 0.7448 |
| Recall on classic attackers, pro plan | 0.9969 |
| Benign clients flagged, pro plan | 0 |
| Recall, enterprise plan (158 scenarios) | 0.7153 |
| Recall on classic attackers, enterprise plan | 0.9960 |
| Benign clients flagged, enterprise plan | 0 |
| Recall, hobby plan (155 scenarios) | 0.3018 |
| Recall on classic attackers, hobby plan | 0.8926 |
| Benign clients flagged, hobby plan | 0 |
| Benign clients denied a real page | 0 |
| Benign clients denied only probe requests (harmless) | 0 |
| Verified crawlers above low confidence | 0 |
| Verified crawlers flagged | 0 |

| Archetype | Ground truth | Actors | Flagged by Veyl | Detection rate | Blocked by Veyl | Medium/High conf. | Stopped by Vercel alone | Median time to detect |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `api_consumer` | benign | 1026 | 0 | — | 0 | 0 | 0 | — |
| `archive_crawler` | benign | 305 | 0 | — | 0 | 113 | 0 | — |
| `broken_integration` | benign | 979 | 0 | — | 0 | 0 | 0 | — |
| `deploy_404_storm` | benign | 39510 | 0 | — | 0 | 0 | 0 | — |
| `dev_blog_reader` | benign | 1496 | 0 | — | 0 | 0 | 0 | — |
| `dev_curl` | benign | 505 | 0 | — | 0 | 17 | 0 | — |
| `e2e_ci` | benign | 293 | 0 | — | 0 | 0 | 0 | — |
| `graphql_dev` | benign | 502 | 0 | — | 0 | 0 | 0 | — |
| `human` | benign | 60100 | 0 | — | 0 | 0 | 0 | — |
| `human_broken_links` | benign | 1488 | 0 | — | 0 | 0 | 0 | — |
| `link_checker` | benign | 483 | 0 | — | 0 | 0 | 0 | — |
| `link_preview` | benign | 1004 | 0 | — | 0 | 0 | 0 | — |
| `office_security_team` | benign | 509 | 0 | — | 0 | 386 | 0 | — |
| `password_retry` | benign | 1494 | 0 | — | 0 | 0 | 0 | — |
| `seo_tool` | benign | 991 | 0 | — | 0 | 133 | 0 | — |
| `shared_nat` | benign | 1530 | 0 | — | 0 | 0 | 0 | — |
| `staff_admin` | benign | 1030 | 0 | — | 0 | 0 | 0 | — |
| `staff_devtools` | benign | 504 | 0 | — | 0 | 0 | 0 | — |
| `unverified_ai_crawler` | benign | 1563 | 0 | — | 0 | 235 | 338 | — |
| `uptime_monitor` | benign (some allowlisted) | 1016 | 0 | — | 0 | 0 | 0 | — |
| `verified_applebot` | benign | 981 | 0 | — | 0 | 0 | 0 | — |
| `verified_bingbot` | benign | 1524 | 0 | — | 0 | 0 | 0 | — |
| `verified_chatgpt_user` | benign | 3945 | 0 | — | 0 | 0 | 916 | — |
| `verified_googlebot` | benign | 3558 | 0 | — | 0 | 0 | 0 | — |
| `verified_gptbot` | benign | 1995 | 0 | — | 0 | 0 | 416 | — |
| `verified_oai_searchbot` | benign | 988 | 0 | — | 0 | 0 | 179 | — |
| `verified_perplexitybot` | benign | 977 | 0 | — | 0 | 0 | 194 | — |
| `viral_probe_link` | benign | 26248 | 0 | — | 0 | 0 | 0 | — |
| `webhook_retries` | benign | 1974 | 0 | — | 0 | 0 | 0 | — |
| `ai_agent_swarm` | malicious | 2289 | 1480 | 64.7% | 796 | 1545 | 0 | 6m0s |
| `ai_api_recon` | malicious | 393 | 269 | 68.4% | 194 | 330 | 0 | 9m0s |
| `ai_artex_enum` | malicious | 489 | 488 | 99.8% | 398 | 489 | 0 | 6m0s |
| `ai_artex_targeted` | malicious | 504 | 415 | 82.3% | 318 | 429 | 0 | 9m0s |
| `ai_framework_sprayer` | malicious | 298 | 289 | 97.0% | 167 | 295 | 0 | 3m0s |
| `ai_jwt_forger` | malicious | 315 | 263 | 83.5% | 198 | 276 | 0 | 5m0s |
| `ai_rotating_agent` | malicious | 2518 | 1557 | 65.4% | 370 | 1863 | 0 | 3m0s |
| `ai_slow_agent` | malicious | 306 | 293 | 95.8% | 274 | 220 | 0 | 12m0s |
| `ai_web_hacker` | malicious | 391 | 320 | 81.8% | 184 | 330 | 0 | 9m0s |
| `authorized_pentest` | malicious (some allowlisted) | 414 | 0 | — | 0 | 414 | 0 | — |
| `autonomous_agent` | malicious | 1990 | 1990 | 100.0% | 1720 | 1990 | 0 | 15m0s |
| `brute_force` | malicious | 482 | 401 | 83.2% | 343 | 401 | 0 | 6m0s |
| `distributed_campaign` | malicious | 14285 | 14029 | 98.8% | 8741 | 14153 | 0 | 3m0s |
| `exploit_sprayer` | malicious | 500 | 500 | 100.0% | 410 | 500 | 0 | 3m0s |
| `fake_googlebot` | malicious | 527 | 527 | 100.0% | 452 | 527 | 0 | 4m0s |
| `flood` | malicious | 297 | 0 | — | 0 | 0 | 297 | — |
| `hard_credential_stuffing` | malicious (blind spot) | 5225 | 0 | 0.0% | 0 | 0 | 0 | — |
| `hard_low_and_slow` | malicious (blind spot) | 481 | 43 | 9.0% | 31 | 294 | 0 | 57m0s |
| `hard_residential_botnet` | malicious (blind spot) | 15330 | 0 | 0.0% | 0 | 0 | 0 | — |
| `mass_scan_botnet` | malicious | 50068 | 25304 | 52.2% | 456 | 34131 | 0 | 3m0s |
| `noisy_scanner` | malicious | 489 | 140 | 98.6% | 105 | 142 | 347 | 3m0s |
| `secrets_harvester` | malicious | 1000 | 981 | 98.1% | 363 | 998 | 0 | 2m0s |
| `stealth_agent` | malicious | 1017 | 904 | 88.9% | 873 | 640 | 0 | 19m0s |
| `wordpress_pivot` | malicious | 526 | 526 | 100.0% | 430 | 526 | 0 | 8m0s |

## Enforce Mode with request-only guards (recommended)

`go run ./cmd/veyl-scenarios -seeds 1000 -first 12001 -mode enforce -guards -guard-duration request`. 1000 scenarios, 262200 synthetic actors, 35s.

| Metric | Value |
|---|---:|
| Precision (all plans) | 1.0000 |
| Recall (all plans, excluding blind spots) | 0.8611 |
| Recall, pro plan (702 scenarios) | 0.9293 |
| Recall on classic attackers, pro plan | 0.9999 |
| Benign clients flagged, pro plan | 0 |
| Recall, enterprise plan (164 scenarios) | 0.9282 |
| Recall on classic attackers, enterprise plan | 1.0000 |
| Benign clients flagged, enterprise plan | 0 |
| Recall, hobby plan (134 scenarios) | 0.3456 |
| Recall on classic attackers, hobby plan | 0.9080 |
| Benign clients flagged, hobby plan | 0 |
| Benign clients denied a real page | 0 |
| Benign clients denied only probe requests (harmless) | 16851 |
| Verified crawlers above low confidence | 0 |
| Verified crawlers flagged | 0 |

| Archetype | Ground truth | Actors | Flagged by Veyl | Detection rate | Blocked by Veyl | Medium/High conf. | Stopped by Vercel alone | Median time to detect |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `api_consumer` | benign | 1026 | 0 | — | 0 | 0 | 0 | — |
| `archive_crawler` | benign | 289 | 0 | — | 0 | 11 | 0 | — |
| `broken_integration` | benign | 983 | 0 | — | 0 | 0 | 0 | — |
| `deploy_404_storm` | benign | 30934 | 0 | — | 0 | 0 | 0 | — |
| `dev_blog_reader` | benign | 1505 | 0 | — | 0 | 0 | 0 | — |
| `dev_curl` | benign | 516 | 0 | — | 0 | 18 | 0 | — |
| `e2e_ci` | benign | 314 | 0 | — | 0 | 0 | 0 | — |
| `graphql_dev` | benign | 496 | 0 | — | 0 | 0 | 0 | — |
| `human` | benign | 60040 | 0 | — | 0 | 0 | 0 | — |
| `human_broken_links` | benign | 1541 | 0 | — | 0 | 0 | 0 | — |
| `link_checker` | benign | 483 | 0 | — | 0 | 0 | 0 | — |
| `link_preview` | benign | 976 | 0 | — | 0 | 0 | 0 | — |
| `office_security_team` | benign | 503 | 0 | — | 0 | 385 | 0 | — |
| `password_retry` | benign | 1520 | 0 | — | 0 | 0 | 0 | — |
| `seo_tool` | benign | 1025 | 0 | — | 0 | 15 | 0 | — |
| `shared_nat` | benign | 1543 | 0 | — | 0 | 0 | 0 | — |
| `staff_admin` | benign | 1002 | 0 | — | 0 | 0 | 0 | — |
| `staff_devtools` | benign | 500 | 0 | — | 0 | 0 | 0 | — |
| `unverified_ai_crawler` | benign | 1548 | 0 | — | 0 | 32 | 328 | — |
| `uptime_monitor` | benign (some allowlisted) | 999 | 0 | — | 0 | 0 | 0 | — |
| `verified_applebot` | benign | 1034 | 0 | — | 0 | 0 | 0 | — |
| `verified_bingbot` | benign | 1437 | 0 | — | 0 | 0 | 0 | — |
| `verified_chatgpt_user` | benign | 4176 | 0 | — | 0 | 0 | 830 | — |
| `verified_googlebot` | benign | 3536 | 0 | — | 0 | 0 | 0 | — |
| `verified_gptbot` | benign | 1981 | 0 | — | 0 | 0 | 414 | — |
| `verified_oai_searchbot` | benign | 1040 | 0 | — | 0 | 0 | 216 | — |
| `verified_perplexitybot` | benign | 981 | 0 | — | 0 | 0 | 206 | — |
| `viral_probe_link` | benign | 27049 | 0 | — | 0 | 0 | 0 | — |
| `webhook_retries` | benign | 1962 | 0 | — | 0 | 0 | 0 | — |
| `ai_agent_swarm` | malicious | 2230 | 1293 | 58.0% | 1085 | 549 | 0 | 10m0s |
| `ai_api_recon` | malicious | 390 | 272 | 69.7% | 237 | 335 | 0 | 9m0s |
| `ai_artex_enum` | malicious | 498 | 498 | 100.0% | 483 | 66 | 0 | 5m0s |
| `ai_artex_targeted` | malicious | 505 | 418 | 82.8% | 388 | 413 | 0 | 9m0s |
| `ai_framework_sprayer` | malicious | 297 | 296 | 99.7% | 284 | 36 | 0 | 3m0s |
| `ai_jwt_forger` | malicious | 301 | 264 | 87.7% | 211 | 270 | 0 | 5m0s |
| `ai_rotating_agent` | malicious | 2543 | 1885 | 78.5% | 1801 | 213 | 0 | 5m0s |
| `ai_slow_agent` | malicious | 307 | 292 | 95.1% | 285 | 262 | 0 | 25m0s |
| `ai_web_hacker` | malicious | 420 | 355 | 84.5% | 262 | 368 | 0 | 10m0s |
| `authorized_pentest` | malicious (some allowlisted) | 410 | 0 | — | 0 | 410 | 0 | — |
| `autonomous_agent` | malicious | 1984 | 1984 | 100.0% | 1911 | 827 | 0 | 18m0s |
| `brute_force` | malicious | 473 | 410 | 86.7% | 409 | 410 | 0 | 6m0s |
| `distributed_campaign` | malicious | 13909 | 13724 | 99.4% | 12548 | 1825 | 0 | 5m0s |
| `exploit_sprayer` | malicious | 458 | 458 | 100.0% | 445 | 50 | 0 | 4m0s |
| `fake_googlebot` | malicious | 513 | 513 | 100.0% | 485 | 71 | 0 | 5m0s |
| `flood` | malicious | 270 | 0 | — | 0 | 0 | 270 | — |
| `hard_credential_stuffing` | malicious (blind spot) | 5336 | 0 | 0.0% | 0 | 0 | 0 | — |
| `hard_low_and_slow` | malicious (blind spot) | 482 | 423 | 87.8% | 423 | 32 | 0 | — |
| `hard_residential_botnet` | malicious (blind spot) | 15396 | 13090 | 85.0% | 13090 | 0 | 0 | — |
| `mass_scan_botnet` | malicious | 61513 | 49539 | 83.1% | 48811 | 3197 | 0 | 5m0s |
| `noisy_scanner` | malicious | 493 | 153 | 100.0% | 143 | 37 | 340 | 3m0s |
| `secrets_harvester` | malicious | 997 | 989 | 99.2% | 911 | 123 | 0 | 2m0s |
| `stealth_agent` | malicious | 1029 | 938 | 91.2% | 926 | 107 | 0 | 37m0s |
| `wordpress_pivot` | malicious | 507 | 507 | 100.0% | 478 | 71 | 0 | 10m0s |

## Comparison: adding a payload guard (opt-in)

`go run ./cmd/veyl-scenarios -seeds 1000 -first 12001 -mode enforce -guards -guard-duration request -guard-families secrets,source_disclosure,traversal_injection,exploit_payload`. 1000 scenarios, 262200 synthetic actors, 33.1s.

| Metric | Value |
|---|---:|
| Precision (all plans) | 0.9834 |
| Recall (all plans, excluding blind spots) | 0.8703 |
| Recall, pro plan (702 scenarios) | 0.9397 |
| Recall on classic attackers, pro plan | 0.9999 |
| Benign clients flagged, pro plan | 1067 |
| Recall, enterprise plan (164 scenarios) | 0.9387 |
| Recall on classic attackers, enterprise plan | 1.0000 |
| Benign clients flagged, enterprise plan | 212 |
| Recall, hobby plan (134 scenarios) | 0.3456 |
| Recall on classic attackers, hobby plan | 0.9080 |
| Benign clients flagged, hobby plan | 0 |
| Benign clients denied a real page | 1279 |
| Benign clients denied only probe requests (harmless) | 16853 |
| Verified crawlers above low confidence | 0 |
| Verified crawlers flagged | 0 |

| Archetype | Ground truth | Actors | Flagged by Veyl | Detection rate | Blocked by Veyl | Medium/High conf. | Stopped by Vercel alone | Median time to detect |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `api_consumer` | benign | 1026 | 0 | — | 0 | 0 | 0 | — |
| `archive_crawler` | benign | 289 | 0 | — | 0 | 11 | 0 | — |
| `broken_integration` | benign | 983 | 0 | — | 0 | 0 | 0 | — |
| `deploy_404_storm` | benign | 30934 | 0 | — | 0 | 0 | 0 | — |
| `dev_blog_reader` | benign | 1505 | 716 | — | 716 | 0 | 0 | — |
| `dev_curl` | benign | 516 | 131 | — | 131 | 0 | 0 | — |
| `e2e_ci` | benign | 314 | 0 | — | 0 | 0 | 0 | — |
| `graphql_dev` | benign | 496 | 0 | — | 0 | 0 | 0 | — |
| `human` | benign | 60040 | 0 | — | 0 | 0 | 0 | — |
| `human_broken_links` | benign | 1541 | 0 | — | 0 | 0 | 0 | — |
| `link_checker` | benign | 483 | 0 | — | 0 | 0 | 0 | — |
| `link_preview` | benign | 976 | 0 | — | 0 | 0 | 0 | — |
| `office_security_team` | benign | 503 | 432 | — | 432 | 354 | 0 | — |
| `password_retry` | benign | 1520 | 0 | — | 0 | 0 | 0 | — |
| `seo_tool` | benign | 1025 | 0 | — | 0 | 15 | 0 | — |
| `shared_nat` | benign | 1543 | 0 | — | 0 | 0 | 0 | — |
| `staff_admin` | benign | 1002 | 0 | — | 0 | 0 | 0 | — |
| `staff_devtools` | benign | 500 | 0 | — | 0 | 0 | 0 | — |
| `unverified_ai_crawler` | benign | 1548 | 0 | — | 0 | 32 | 328 | — |
| `uptime_monitor` | benign (some allowlisted) | 999 | 0 | — | 0 | 0 | 0 | — |
| `verified_applebot` | benign | 1034 | 0 | — | 0 | 0 | 0 | — |
| `verified_bingbot` | benign | 1437 | 0 | — | 0 | 0 | 0 | — |
| `verified_chatgpt_user` | benign | 4176 | 0 | — | 0 | 0 | 830 | — |
| `verified_googlebot` | benign | 3536 | 0 | — | 0 | 0 | 0 | — |
| `verified_gptbot` | benign | 1981 | 0 | — | 0 | 0 | 414 | — |
| `verified_oai_searchbot` | benign | 1040 | 0 | — | 0 | 0 | 216 | — |
| `verified_perplexitybot` | benign | 981 | 0 | — | 0 | 0 | 206 | — |
| `viral_probe_link` | benign | 27049 | 0 | — | 0 | 0 | 0 | — |
| `webhook_retries` | benign | 1962 | 0 | — | 0 | 0 | 0 | — |
| `ai_agent_swarm` | malicious | 2230 | 1736 | 77.9% | 1657 | 151 | 0 | 7m0s |
| `ai_api_recon` | malicious | 390 | 335 | 85.9% | 335 | 282 | 0 | — |
| `ai_artex_enum` | malicious | 498 | 498 | 100.0% | 483 | 66 | 0 | 5m0s |
| `ai_artex_targeted` | malicious | 505 | 446 | 88.3% | 438 | 16 | 0 | 10m0s |
| `ai_framework_sprayer` | malicious | 297 | 296 | 99.7% | 279 | 286 | 0 | 3m0s |
| `ai_jwt_forger` | malicious | 301 | 272 | 90.4% | 265 | 8 | 0 | 14m0s |
| `ai_rotating_agent` | malicious | 2543 | 2122 | 88.3% | 2046 | 190 | 0 | 4m0s |
| `ai_slow_agent` | malicious | 307 | 292 | 95.1% | 285 | 26 | 0 | 47m0s |
| `ai_web_hacker` | malicious | 420 | 373 | 88.8% | 369 | 5 | 0 | 18m0s |
| `authorized_pentest` | malicious (some allowlisted) | 410 | 0 | — | 0 | 410 | 0 | — |
| `autonomous_agent` | malicious | 1984 | 1984 | 100.0% | 1911 | 831 | 0 | 18m0s |
| `brute_force` | malicious | 473 | 410 | 86.7% | 409 | 410 | 0 | 6m0s |
| `distributed_campaign` | malicious | 13909 | 13724 | 99.4% | 12548 | 1825 | 0 | 5m0s |
| `exploit_sprayer` | malicious | 458 | 458 | 100.0% | 445 | 50 | 0 | 4m0s |
| `fake_googlebot` | malicious | 513 | 513 | 100.0% | 485 | 71 | 0 | 5m0s |
| `flood` | malicious | 270 | 0 | — | 0 | 0 | 270 | — |
| `hard_credential_stuffing` | malicious (blind spot) | 5336 | 0 | 0.0% | 0 | 0 | 0 | — |
| `hard_low_and_slow` | malicious (blind spot) | 482 | 423 | 87.8% | 423 | 32 | 0 | — |
| `hard_residential_botnet` | malicious (blind spot) | 15396 | 13090 | 85.0% | 13090 | 0 | 0 | — |
| `mass_scan_botnet` | malicious | 61513 | 49539 | 83.1% | 48811 | 3197 | 0 | 5m0s |
| `noisy_scanner` | malicious | 493 | 153 | 100.0% | 143 | 38 | 340 | 3m0s |
| `secrets_harvester` | malicious | 997 | 989 | 99.2% | 911 | 123 | 0 | 2m0s |
| `stealth_agent` | malicious | 1029 | 938 | 91.2% | 926 | 107 | 0 | 37m0s |
| `wordpress_pivot` | malicious | 507 | 507 | 100.0% | 478 | 71 | 0 | 10m0s |

## Comparison: 1-hour persistent-block guards

`go run ./cmd/veyl-scenarios -seeds 1000 -first 12001 -mode enforce -guards -guard-duration 1h`. 1000 scenarios, 262200 synthetic actors, 38.6s.

| Metric | Value |
|---|---:|
| Precision (all plans) | 0.8422 |
| Recall (all plans, excluding blind spots) | 0.8610 |
| Recall, pro plan (702 scenarios) | 0.9293 |
| Recall on classic attackers, pro plan | 0.9999 |
| Benign clients flagged, pro plan | 10847 |
| Recall, enterprise plan (164 scenarios) | 0.9281 |
| Recall on classic attackers, enterprise plan | 1.0000 |
| Benign clients flagged, enterprise plan | 3155 |
| Recall, hobby plan (134 scenarios) | 0.3456 |
| Recall on classic attackers, hobby plan | 0.9080 |
| Benign clients flagged, hobby plan | 0 |
| Benign clients denied a real page | 14002 |
| Benign clients denied only probe requests (harmless) | 2849 |
| Verified crawlers above low confidence | 0 |
| Verified crawlers flagged | 0 |

| Archetype | Ground truth | Actors | Flagged by Veyl | Detection rate | Blocked by Veyl | Medium/High conf. | Stopped by Vercel alone | Median time to detect |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `api_consumer` | benign | 1026 | 0 | — | 0 | 0 | 0 | — |
| `archive_crawler` | benign | 289 | 193 | — | 193 | 11 | 0 | — |
| `broken_integration` | benign | 983 | 0 | — | 0 | 0 | 0 | — |
| `deploy_404_storm` | benign | 30934 | 0 | — | 0 | 0 | 0 | — |
| `dev_blog_reader` | benign | 1505 | 0 | — | 0 | 0 | 0 | — |
| `dev_curl` | benign | 516 | 0 | — | 0 | 18 | 0 | — |
| `e2e_ci` | benign | 314 | 0 | — | 0 | 0 | 0 | — |
| `graphql_dev` | benign | 496 | 0 | — | 0 | 0 | 0 | — |
| `human` | benign | 60040 | 0 | — | 0 | 0 | 0 | — |
| `human_broken_links` | benign | 1541 | 0 | — | 0 | 0 | 0 | — |
| `link_checker` | benign | 483 | 0 | — | 0 | 0 | 0 | — |
| `link_preview` | benign | 976 | 0 | — | 0 | 0 | 0 | — |
| `office_security_team` | benign | 503 | 0 | — | 0 | 385 | 0 | — |
| `password_retry` | benign | 1520 | 0 | — | 0 | 0 | 0 | — |
| `seo_tool` | benign | 1025 | 376 | — | 376 | 15 | 0 | — |
| `shared_nat` | benign | 1543 | 0 | — | 0 | 0 | 0 | — |
| `staff_admin` | benign | 1002 | 0 | — | 0 | 0 | 0 | — |
| `staff_devtools` | benign | 500 | 0 | — | 0 | 0 | 0 | — |
| `unverified_ai_crawler` | benign | 1548 | 607 | — | 607 | 32 | 328 | — |
| `uptime_monitor` | benign (some allowlisted) | 999 | 0 | — | 0 | 0 | 0 | — |
| `verified_applebot` | benign | 1034 | 0 | — | 0 | 0 | 0 | — |
| `verified_bingbot` | benign | 1437 | 0 | — | 0 | 0 | 0 | — |
| `verified_chatgpt_user` | benign | 4176 | 0 | — | 0 | 0 | 830 | — |
| `verified_googlebot` | benign | 3536 | 0 | — | 0 | 0 | 0 | — |
| `verified_gptbot` | benign | 1981 | 0 | — | 0 | 0 | 414 | — |
| `verified_oai_searchbot` | benign | 1040 | 0 | — | 0 | 0 | 216 | — |
| `verified_perplexitybot` | benign | 981 | 0 | — | 0 | 0 | 206 | — |
| `viral_probe_link` | benign | 27049 | 12826 | — | 12826 | 0 | 0 | — |
| `webhook_retries` | benign | 1962 | 0 | — | 0 | 0 | 0 | — |
| `ai_agent_swarm` | malicious | 2230 | 1292 | 58.0% | 1082 | 549 | 0 | 10m0s |
| `ai_api_recon` | malicious | 390 | 272 | 69.7% | 237 | 335 | 0 | 9m0s |
| `ai_artex_enum` | malicious | 498 | 498 | 100.0% | 483 | 66 | 0 | 5m0s |
| `ai_artex_targeted` | malicious | 505 | 418 | 82.8% | 388 | 306 | 0 | 9m0s |
| `ai_framework_sprayer` | malicious | 297 | 296 | 99.7% | 284 | 36 | 0 | 3m0s |
| `ai_jwt_forger` | malicious | 301 | 264 | 87.7% | 211 | 270 | 0 | 5m0s |
| `ai_rotating_agent` | malicious | 2543 | 1885 | 78.5% | 1801 | 200 | 0 | 5m0s |
| `ai_slow_agent` | malicious | 307 | 292 | 95.1% | 285 | 35 | 0 | 31m0s |
| `ai_web_hacker` | malicious | 420 | 355 | 84.5% | 262 | 368 | 0 | 10m0s |
| `authorized_pentest` | malicious (some allowlisted) | 410 | 0 | — | 0 | 410 | 0 | — |
| `autonomous_agent` | malicious | 1984 | 1984 | 100.0% | 1911 | 438 | 0 | 18m0s |
| `brute_force` | malicious | 473 | 410 | 86.7% | 409 | 410 | 0 | 6m0s |
| `distributed_campaign` | malicious | 13909 | 13724 | 99.4% | 12548 | 1825 | 0 | 5m0s |
| `exploit_sprayer` | malicious | 458 | 458 | 100.0% | 445 | 50 | 0 | 4m0s |
| `fake_googlebot` | malicious | 513 | 513 | 100.0% | 485 | 71 | 0 | 5m0s |
| `flood` | malicious | 270 | 0 | — | 0 | 0 | 270 | — |
| `hard_credential_stuffing` | malicious (blind spot) | 5336 | 0 | 0.0% | 0 | 0 | 0 | — |
| `hard_low_and_slow` | malicious (blind spot) | 482 | 423 | 87.8% | 423 | 32 | 0 | — |
| `hard_residential_botnet` | malicious (blind spot) | 15396 | 13090 | 85.0% | 13090 | 0 | 0 | — |
| `mass_scan_botnet` | malicious | 61513 | 49537 | 83.1% | 48809 | 3197 | 0 | 5m0s |
| `noisy_scanner` | malicious | 493 | 153 | 100.0% | 143 | 26 | 406 | 3m0s |
| `secrets_harvester` | malicious | 997 | 989 | 99.2% | 911 | 123 | 0 | 2m0s |
| `stealth_agent` | malicious | 1029 | 938 | 91.2% | 926 | 107 | 0 | 37m0s |
| `wordpress_pivot` | malicious | 507 | 507 | 100.0% | 478 | 71 | 0 | 10m0s |

## What this shows, and what it does not

- **Verified search and AI crawlers are never flagged**, even when they follow spam links into probe paths from many IPs at once. Verification is by published IP range, not user agent, so a fake Googlebot is still caught.
- **Request-only guards are the safe default.** Persistent-block guards added no recall in this suite, but they banned 14,002 benign clients from the whole site for an hour: 12,826 people who clicked a viral link to a probe-looking URL once, plus crawlers and SEO tools that followed one spam link. Request-only guards denied those same people only the probe URL.
- **Hobby projects** have 3 custom rules. Veyl spends all three on sensors (secret files, exploit payloads, backups and traversal merged) and enforces through project IP blocks instead, which are free and separate from custom rules (10 on Hobby). 404, 401 and `/admin` sensors still do not fit, so login brute force is invisible on Hobby. Because a crawler's surrounding 404s cannot be seen there, 6 or fewer probes never reach high confidence on Hobby, and 10 or fewer unless they are dense.
- **Crawlers without published ranges** (ClaudeBot-like, SEO tools) are protected by behaviour alone. Four or fewer probe hits, a few more spread thinly over the window (less than one per 4 minutes), or probes buried among ordinary 404s cap confidence at medium. An attacker who stays that quiet also stays at medium: visible for review, not blocked.
- **AI pentest agents are the hard part, and the numbers say so.** ARTEX on defaults is caught almost always: it enumerates loudly. Tuned agents and JWT forgers are caught 80-88% of the time through the payload sensor and the `auth_bypass` signal (payloads that keep provoking 401/403). Swarms and proxy rotation keep many IPs to 1-4 requests each. Veyl links them by family overlap, by start time (`swarm`) and, on plans with a 404 sensor, by an `accomplice` signal for small sources that only probe in step with proven attackers. What remains are IPs that send one or two probes, or only `/admin` hits; request-only guards deny those probes anyway (rotating agent 79% with guards). Slow agents that think for most of an hour are still caught 94-96% of the time: what they do send is payloads and refusals.
- **Recon is context, not proof.** API specs, GraphQL introspection and source maps are fetched by developers and API clients every day, so `recon_artifacts` weighs like `/admin` hits. It becomes evidence in `api_enumeration`: the map was read, then 15+ refusals and 10+ misses followed. An agent that skips the spec and only walks IDs stays at medium.
- **The payload guard is opt-in for a reason.** Guarding `exploit_payload` raises swarm detection from 58% to 78%, rotating agents from 79% to 88% and API recon from 70% to 86%, but it denied 716 developer-blog readers a search containing `union select` or `<script>`, 131 developers testing their own API with curl, and 432 office NATs whose security team was reading payload write-ups. Every WAF ruleset makes that trade; Veyl makes it visible and leaves it off by default.
- **Rotating-IP campaigns** are linked by overlapping probe-family sets, not identical ones, because each member hits a random subset. A member that made 5+ dense high-precision requests while 3+ others did the same gets a `coordinated` behaviour signal. Members that make only 2-4 requests each stay at medium unless ten or more sources share the burst (see botnets below); request-only guards still deny their probes.
- **One IP can be a whole office.** A NAT carrying 50-300 people, a security team among them, sends `/admin` hits, API-spec fetches, the odd payload-looking search, steady 404s and 401s, all from one source. Those three families (`admin_probe`, `recon_artifacts`, `exploit_payload`) are generic: together they count once toward breadth, they cannot link sources into a campaign, and payload lookalikes buried among many 404s count as noise. `api_enumeration` needs 3+ refusals a minute, which an office of up to roughly 900 people does not reach. Before these rules, this archetype was flagged in 841 of 2,000 scenarios; now in none. A larger NAT should be allowlisted.
- **Botnets that share a path list.** Ten or more sources bursting the same precise families form a `massCampaign`, which lifts the crawler cap even when each IP sends only 2-4 probes. A crawler that met the same spam links is mostly 404s and stays capped, and so does any source whose only precise evidence is one probe. 54% of botnet IPs are caught in Shadow Mode and 83% with request-only guards. The rest send nothing a sensor matches, or a single family.
- **Cost stays linear under attack.** A botnet of 5,000 IPs on one project used to take 3.2 s per poll, because every source was compared with every other while the engine lock was held. Fingerprint groups and minute buckets bring that to 56 ms (`go test ./internal/detect -bench .`), and results no longer depend on map iteration order. A day of 300 new IPs a minute holds about 18 MB per project, bounded by the 50,000-source cap.
- **Blind spots are real.** Single-request-per-IP botnets, credential stuffing across rotating IPs and very slow single-family probing produce too little per-source evidence in aggregate telemetry. Veyl does not claim to catch them.
- The populations are designed from documented crawler and attacker behaviour. Real traffic will differ. Production precision should be judged from reviewed labels in the dashboard, which Veyl shows only after 20 or more decisions.
