package sim

import (
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"time"
)

// CrawlerRanges are the simulator's "published" crawler ranges: RFC 5737 TEST-NET-3
// sub-blocks, one per operator. The engine verifies crawlers against these exactly as it
// verifies real ones against the operators' official lists.
var CrawlerRanges = map[string][]string{
	"Googlebot":     {"203.0.113.0/28"},
	"Bingbot":       {"203.0.113.16/28"},
	"Applebot":      {"203.0.113.32/28"},
	"GPTBot":        {"203.0.113.48/28"},
	"OAI-SearchBot": {"203.0.113.64/28"},
	"ChatGPT-User":  {"203.0.113.80/28"},
	"PerplexityBot": {"203.0.113.96/28"},
}

// Profile is a randomized project environment for one scenario.
type Profile struct {
	Plan        string // hobby | pro | enterprise
	ScannerRule bool   // customer denies self-identified scanner user agents
	WPRule      bool   // customer denies WordPress paths
	AIChallenge bool   // customer challenges AI crawler user agents
	Sim         Options
	PollEvery   int
}

// RandomProfile draws a realistic environment. Hobby projects have 3 custom rules, so
// they usually run with merged sensors and at most one customer rule.
func RandomProfile(r *rand.Rand) Profile {
	p := Profile{Plan: pick(r, []string{"pro", "pro", "pro", "pro", "hobby", "enterprise"}), Sim: DefaultOptions(), PollEvery: pick(r, []int{1, 1, 2, 3})}
	p.ScannerRule, p.WPRule, p.AIChallenge = r.Float64() < 0.7, r.Float64() < 0.6, r.Float64() < 0.25
	if p.Plan == "hobby" {
		p.WPRule, p.AIChallenge = false, false
	}
	p.Sim.Bucket = pick(r, []time.Duration{time.Minute, 5 * time.Minute, 5 * time.Minute, 15 * time.Minute})
	p.Sim.TelemetryDelay = pick(r, []time.Duration{30 * time.Second, time.Minute, time.Minute, 3 * time.Minute})
	if r.Float64() < 0.15 {
		p.Sim.FailRate = 0.05
	}
	return p
}

func pick[T any](r *rand.Rand, xs []T) T { return xs[r.IntN(len(xs))] }

func between(r *rand.Rand, lo, hi int) int { return lo + r.IntN(hi-lo+1) }

// poisson draws small counts with mean m (Knuth; fine for m < 30).
func poisson(r *rand.Rand, m float64) int {
	if m <= 0 {
		return 0
	}
	l, k, p := math.Exp(-m), 0, 1.0
	for {
		p *= r.Float64()
		if p <= l {
			return k
		}
		k++
	}
}

// alloc hands out unique documentation-range addresses (RFC 3849 / RFC 5737).
type alloc struct {
	r    *rand.Rand
	used map[string]bool
}

func (a *alloc) v6() string {
	for {
		ip := fmt.Sprintf("2001:db8:%x:%x::%x", a.r.IntN(0xffff), a.r.IntN(0xffff), 1+a.r.IntN(0xfffe))
		if !a.used[ip] {
			a.used[ip] = true
			return ip
		}
	}
}

func (a *alloc) in(prefix string) string {
	p := netip.MustParsePrefix(prefix)
	for range 64 {
		addr := p.Addr()
		for n := 1 + a.r.IntN(14); n > 0; n-- {
			addr = addr.Next()
		}
		if s := addr.String(); !a.used[s] {
			a.used[s] = true
			return s
		}
	}
	return a.v6() // block exhausted: fall back to an unverified address
}

func emitIf(r *rand.Rand, p float64, e Emit) []Emit {
	if r.Float64() < p {
		return []Emit{e}
	}
	return nil
}

// probeFamilies that crawlers hit by following spam backlinks (wp-login, backups, ../).
var spamFamilies = []string{"admin_probe", "admin_probe", "source_disclosure", "traversal_injection", "secrets"}

// Population builds a randomized, ground-truth-labelled population for one project.
// Kinds prefixed "hard_" are known blind spots of aggregate telemetry: reported, never hidden.
func Population(seed uint64, minutes int, prof Profile) []Actor {
	r := rand.New(rand.NewPCG(seed, seed*0x2545f4914f6cdd1d+1))
	al := &alloc{r: r, used: map[string]bool{}}
	var out []Actor
	add := func(a Actor) { out = append(out, a) }
	window := func(minLen, maxLen int) (int, int) {
		l := between(r, minLen, min(maxLen, minutes-1))
		s := r.IntN(max(1, minutes-l))
		return s, s + l
	}

	// ---------------- benign ----------------
	for range between(r, 30, 90) { // people browsing
		s, e := window(2, 25)
		p404, pAuth, rate := 0.02+r.Float64()*0.1, r.Float64()*0.04, between(r, 1, 12)
		add(Actor{IP: al.v6(), Kind: "human", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			out := []Emit{{N: 1 + r.IntN(rate)}}
			out = append(out, emitIf(r, p404, Emit{Family: "not_found", N: 1})...)
			return append(out, emitIf(r, pAuth, Emit{Family: "auth_failure", N: 1 + r.IntN(2)})...)
		}})
	}
	for range between(r, 0, 3) { // stale bookmarks, broken links
		s, e := window(2, 8)
		add(Actor{IP: al.v6(), Kind: "human_broken_links", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{N: 1 + r.IntN(4)}, {Family: "not_found", N: 1 + r.IntN(3)}}
		}})
	}
	for range between(r, 0, 3) { // offices and mobile carriers: many people, one IP
		users := float64(between(r, 10, 200))
		add(Actor{IP: al.v6(), Kind: "shared_nat", Start: 0, End: minutes, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{N: 1 + poisson(r, users/8)}, {Family: "not_found", N: poisson(r, users/150)}, {Family: "auth_failure", N: poisson(r, users/300)}}
		}})
	}
	for range between(r, 0, 2) { // the site's own staff using its admin panel
		s, e := window(10, 50)
		add(Actor{IP: al.v6(), Kind: "staff_admin", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			out := []Emit{{N: 2 + r.IntN(6)}, {Family: "admin_probe", N: 1 + r.IntN(4)}}
			return append(out, emitIf(r, 0.05, Emit{Family: "auth_failure", N: 1 + r.IntN(2)})...)
		}})
	}
	for range between(r, 0, 2) { // integration with an expired token
		rate := between(r, 1, 6)
		add(Actor{IP: al.v6(), Kind: "broken_integration", Start: 0, End: minutes, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{Family: "auth_failure", N: rate}}
		}})
	}
	for range between(r, 0, 3) { // forgot password
		s, e := window(2, 6)
		add(Actor{IP: al.v6(), Kind: "password_retry", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{N: 2}, {Family: "auth_failure", N: r.IntN(3)}}
		}})
	}
	for range between(r, 0, 2) { // uptime monitors, half of them allowlisted
		ip := al.v6()
		auth := r.Float64() < 0.5
		if auth {
			ip = fmt.Sprintf("198.51.100.%d", between(r, 100, 250))
		}
		add(Actor{IP: ip, Kind: "uptime_monitor", Authorized: auth, Start: 0, End: minutes, Behave: func(int, *rand.Rand) []Emit {
			return []Emit{{N: 1}}
		}})
	}
	for range between(r, 0, 2) { // link previews (Slack, Discord, X) and feed readers
		s, e := window(1, 4)
		add(Actor{IP: al.v6(), Kind: "link_preview", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return append([]Emit{{N: 1 + r.IntN(3)}}, emitIf(r, 0.2, Emit{Family: "not_found", N: 1})...)
		}})
	}
	for range between(r, 0, 1) { // broken-link checker: 404s are its job
		s, e := window(3, 15)
		add(Actor{IP: al.v6(), Kind: "link_checker", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{N: 10 + r.IntN(30)}, {Family: "not_found", N: 3 + r.IntN(25)}}
		}})
	}
	for range between(r, 0, 2) { // SEO tools (Ahrefs, Semrush): unverified, aggressive, broken-link heavy
		s, e := window(20, 90)
		spam := r.Float64() * 0.04
		add(Actor{IP: al.v6(), Kind: "seo_tool", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			out := []Emit{{N: 10 + r.IntN(50)}, {Family: "not_found", N: 1 + r.IntN(12)}}
			return append(out, emitIf(r, spam, Emit{Family: pick(r, spamFamilies), N: 1})...)
		}})
	}
	for range between(r, 0, 3) { // developer-blog readers: searches like "union select" or "<script> tag"
		s, e := window(2, 12)
		add(Actor{IP: al.v6(), Kind: "dev_blog_reader", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return append([]Emit{{N: 1 + r.IntN(6)}}, emitIf(r, 0.12, Emit{Family: "exploit_payload", N: 1})...)
		}})
	}
	if r.Float64() < 0.3 { // end-to-end tests in CI (Playwright): bursty, logins with wrong passwords on purpose
		s, e := window(3, 12)
		add(Actor{IP: al.v6(), Kind: "e2e_ci", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{N: 20 + r.IntN(80)}, {Family: "auth_failure", N: r.IntN(4)}, {Family: "not_found", N: r.IntN(3)}}
		}})
	}
	for range between(r, 0, 1) { // a developer poking the API with curl: retries, typos, one bad token
		s, e := window(3, 20)
		add(Actor{IP: al.v6(), Kind: "dev_curl", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			out := []Emit{{N: r.IntN(8)}, {Family: "not_found", N: r.IntN(2)}, {Family: "auth_failure", N: r.IntN(3)}}
			return append(out, emitIf(r, 0.03, Emit{Family: "exploit_payload", N: 1})...)
		}})
	}
	for range between(r, 0, 2) { // API consumers: fetch the OpenAPI spec now and then, an expired token sometimes
		rate := between(r, 2, 20)
		add(Actor{IP: al.v6(), Kind: "api_consumer", Start: 0, End: minutes, Behave: func(m int, r *rand.Rand) []Emit {
			out := append([]Emit{{N: 1 + r.IntN(rate)}}, emitIf(r, 0.05, Emit{Family: "recon_artifacts", N: 1})...)
			return append(out, emitIf(r, 0.05, Emit{Family: "auth_failure", N: 1})...)
		}})
	}
	for range between(r, 0, 1) { // developer in GraphiQL: schema introspection on every reload
		s, e := window(5, 30)
		add(Actor{IP: al.v6(), Kind: "graphql_dev", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			out := append([]Emit{{N: 2 + r.IntN(8)}}, emitIf(r, 0.3, Emit{Family: "recon_artifacts", N: 1 + r.IntN(2)})...)
			return append(out, emitIf(r, 0.05, Emit{Family: "auth_failure", N: 1})...)
		}})
	}
	for range between(r, 0, 1) { // staff debugging production with devtools open: source map requests
		s, e := window(5, 20)
		add(Actor{IP: al.v6(), Kind: "staff_devtools", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return append([]Emit{{N: 2 + r.IntN(6)}}, emitIf(r, 0.4, Emit{Family: "recon_artifacts", N: 1 + r.IntN(6)})...)
		}})
	}
	if r.Float64() < 0.2 { // bad deploy: a renamed asset and invalidated sessions hit every active user in the same minutes
		s, n := r.IntN(max(1, minutes-15)), between(r, 50, 300)
		for range n {
			st := s + r.IntN(8)
			add(Actor{IP: al.v6(), Kind: "deploy_404_storm", Start: st, End: min(minutes, st+between(r, 1, 6)), Behave: func(m int, r *rand.Rand) []Emit {
				return []Emit{{N: 1 + r.IntN(6)}, {Family: "not_found", N: 1 + r.IntN(6)}, {Family: "auth_failure", N: r.IntN(3)}}
			}})
		}
	}
	if r.Float64() < 0.15 { // viral post links to a probe-looking path (an article about leaked /.env files): many humans click once
		s, n := r.IntN(max(1, minutes-20)), between(r, 50, 300)
		fam := pick(r, []string{"secrets", "source_disclosure", "admin_probe"})
		for range n {
			st := s + r.IntN(15)
			add(Actor{IP: al.v6(), Kind: "viral_probe_link", Start: st, End: min(minutes, st+between(r, 1, 5)), Behave: func(m int, r *rand.Rand) []Emit {
				out := []Emit{{N: 1 + r.IntN(5)}}
				if m == st {
					out = append(out, Emit{Family: fam, N: 1})
				}
				return append(out, emitIf(r, 0.1, Emit{Family: "not_found", N: 1})...)
			}})
		}
	}
	if r.Float64() < 0.2 { // webhook sender after a secret rotation: several provider IPs retrying, all refused
		n, s := between(r, 3, 15), r.IntN(max(1, minutes-60))
		for range n {
			add(Actor{IP: al.v6(), Kind: "webhook_retries", Start: s, End: min(minutes, s+between(r, 10, 60)), Behave: func(m int, r *rand.Rand) []Emit {
				return []Emit{{Family: "auth_failure", N: poisson(r, 3)}}
			}})
		}
	}
	for range between(r, 0, 1) { // office NAT with a security team: payload write-ups, admin panel, typos
		users := float64(between(r, 50, 300))
		add(Actor{IP: al.v6(), Kind: "office_security_team", Start: 0, End: minutes, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{N: 1 + poisson(r, users/8)}, {Family: "not_found", N: poisson(r, users/120)}, {Family: "auth_failure", N: poisson(r, users/300)},
				{Family: "exploit_payload", N: poisson(r, users/3000)}, {Family: "admin_probe", N: poisson(r, users/400)}, {Family: "recon_artifacts", N: poisson(r, users/1500)}}
		}})
	}
	if r.Float64() < 0.3 { // archive crawler (Wayback-like): unverified, replays years of old links, backups included
		s, e := window(30, minutes)
		spam := r.Float64() * 0.08
		add(Actor{IP: al.v6(), Kind: "archive_crawler", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			out := []Emit{{N: 5 + r.IntN(30)}, {Family: "not_found", N: 2 + r.IntN(15)}}
			return append(out, emitIf(r, spam, Emit{Family: pick(r, []string{"source_disclosure", "source_disclosure", "admin_probe", "secrets"}), N: 1})...)
		}})
	}
	// Verified search and AI crawler fleets. Fleets share spam backlinks, so their IPs
	// produce identical probe-family sets: the hardest false-positive case for correlation.
	fleet := func(op, kind string, ips [2]int, rate [2]int, p404, spam float64, ai bool) {
		n := between(r, ips[0], ips[1])
		for range n {
			rt := between(r, rate[0], rate[1])
			add(Actor{IP: al.in(CrawlerRanges[op][0]), Kind: kind, Start: 0, End: minutes, Behave: func(m int, r *rand.Rand) []Emit {
				out := []Emit{{N: rt/2 + r.IntN(rt+1), AIBot: ai}}
				out = append(out, emitIf(r, p404, Emit{Family: "not_found", N: 1 + r.IntN(5), AIBot: ai})...)
				return append(out, emitIf(r, spam, Emit{Family: pick(r, spamFamilies), N: 1, AIBot: ai})...)
			}})
		}
	}
	fleet("Googlebot", "verified_googlebot", [2]int{1, 6}, [2]int{5, 40}, 0.4, r.Float64()*0.08, false)
	fleet("Bingbot", "verified_bingbot", [2]int{0, 3}, [2]int{3, 20}, 0.35, r.Float64()*0.06, false)
	fleet("Applebot", "verified_applebot", [2]int{0, 2}, [2]int{1, 10}, 0.3, r.Float64()*0.05, false)
	fleet("GPTBot", "verified_gptbot", [2]int{0, 4}, [2]int{20, 150}, 0.6, r.Float64()*0.08, true)
	fleet("OAI-SearchBot", "verified_oai_searchbot", [2]int{0, 2}, [2]int{2, 20}, 0.3, r.Float64()*0.04, true)
	fleet("PerplexityBot", "verified_perplexitybot", [2]int{0, 2}, [2]int{2, 30}, 0.4, r.Float64()*0.05, true)
	for range between(r, 0, 8) { // assistants fetching pages on a user's behalf
		s, e := window(1, 5)
		add(Actor{IP: al.in(CrawlerRanges["ChatGPT-User"][0]), Kind: "verified_chatgpt_user", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return append([]Emit{{N: 1 + r.IntN(12), AIBot: true}}, emitIf(r, 0.3, Emit{Family: "not_found", N: 1 + r.IntN(2), AIBot: true})...)
		}})
	}
	for range between(r, 0, 3) { // AI crawlers without published ranges (ClaudeBot-like, Bytespider-like)
		s, e := window(30, minutes)
		rt, spam := between(r, 20, 200), r.Float64()*0.05
		add(Actor{IP: al.v6(), Kind: "unverified_ai_crawler", Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			out := []Emit{{N: rt/2 + r.IntN(rt), AIBot: true}, {Family: "not_found", N: r.IntN(8), AIBot: true}}
			return append(out, emitIf(r, spam, Emit{Family: pick(r, spamFamilies), N: 1, AIBot: true})...)
		}})
	}
	if r.Float64() < 0.4 { // the customer's own authorized pentest
		s, e := window(10, 30)
		add(Actor{IP: fmt.Sprintf("198.51.100.%d", between(r, 10, 99)), Kind: "authorized_pentest", Malicious: true, Authorized: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{Family: "admin_probe", N: 1 + r.IntN(5)}, {Family: "secrets", N: r.IntN(4)}, {Family: "source_disclosure", N: r.IntN(4)}, {Family: "traversal_injection", N: r.IntN(4)}, {Family: "not_found", N: 5 + r.IntN(20)}}
		}})
	}

	// ---------------- malicious ----------------
	for range between(r, 1, 3) { // autonomous AI agents: browser UA, recon, adapt after blocks
		s := r.IntN(max(1, minutes-40))
		pace := 0.4 + r.Float64()*1.6
		ph := [4]int{between(r, 2, 10), between(r, 3, 10), between(r, 5, 15), between(r, 5, 15)}
		wp := r.Float64() < 0.7
		fams := []string{"source_disclosure", "secrets", "traversal_injection", "admin_probe"}
		r.Shuffle(len(fams), func(i, j int) { fams[i], fams[j] = fams[j], fams[i] })
		n := func(r *rand.Rand, base int) int { return poisson(r, float64(base)*pace) }
		add(Actor{IP: al.v6(), Kind: "autonomous_agent", Malicious: true, Start: s, End: min(minutes, s+ph[0]+ph[1]+ph[2]+ph[3]+between(r, 0, 10)), Behave: func(m int, r *rand.Rand) []Emit {
			t := m - s
			switch {
			case t < ph[0]:
				return []Emit{{N: 4 + n(r, 6)}, {Family: "not_found", N: n(r, 1)}}
			case t < ph[0]+ph[1]:
				return []Emit{{Family: "admin_probe", N: 1 + n(r, 3), WP: wp}, {Family: "not_found", N: n(r, 3)}}
			case t < ph[0]+ph[1]+ph[2]:
				return []Emit{{Family: fams[0], N: n(r, 2)}, {Family: fams[1], N: n(r, 2)}, {Family: "not_found", N: n(r, 3)}}
			default:
				return []Emit{{Family: fams[2], N: n(r, 3)}, {N: 2 + n(r, 4)}, {Family: "auth_failure", N: n(r, 2)}}
			}
		}})
	}
	for range between(r, 0, 2) { // stealthy agent: one probe every few minutes, several families, long dwell
		s, e := window(50, minutes)
		every := between(r, 2, 6)
		fams := []string{"admin_probe", "source_disclosure", "secrets", "traversal_injection"}[:between(r, 2, 4)]
		add(Actor{IP: al.v6(), Kind: "stealth_agent", Malicious: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			out := []Emit{{N: 1 + r.IntN(4)}}
			if (m-s)%every == 0 {
				out = append(out, Emit{Family: pick(r, fams), N: 1})
			}
			return out
		}})
	}
	for range between(r, 0, 2) { // distributed campaign: identical behaviour rotated across IPs
		n, s := between(r, 3, 25), r.IntN(max(1, minutes-40))
		fams := []string{"secrets", "source_disclosure", "admin_probe", "traversal_injection"}
		r.Shuffle(len(fams), func(i, j int) { fams[i], fams[j] = fams[j], fams[i] })
		fams = fams[:between(r, 2, 3)]
		for i := range n {
			st := s + i*between(r, 0, 3)
			add(Actor{IP: al.v6(), Kind: "distributed_campaign", Malicious: true, Start: st, End: min(minutes, st+between(r, 5, 20)), Behave: func(m int, r *rand.Rand) []Emit {
				var out []Emit
				for _, f := range fams {
					out = append(out, emitIf(r, 0.6, Emit{Family: f, N: 1 + r.IntN(2)})...)
				}
				return out
			}})
		}
	}
	for range between(r, 0, 2) { // smash-and-grab: secrets and backups in a few minutes, then gone
		s, e := window(1, 5)
		add(Actor{IP: al.v6(), Kind: "secrets_harvester", Malicious: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{Family: "secrets", N: 2 + r.IntN(5)}, {Family: "source_disclosure", N: 1 + r.IntN(5)}, {Family: "admin_probe", N: r.IntN(3)}, {Family: "not_found", N: 5 + r.IntN(15)}}
		}})
	}
	for range between(r, 0, 1) { // exploit sprayer: one family, high volume
		s, e := window(5, 20)
		add(Actor{IP: al.v6(), Kind: "exploit_sprayer", Malicious: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{Family: "traversal_injection", N: 3 + r.IntN(12)}, {Family: "not_found", N: r.IntN(10)}}
		}})
	}
	for range between(r, 0, 1) { // WordPress scanner: customer rule blocks it, it pivots
		s, e := window(10, 30)
		add(Actor{IP: al.v6(), Kind: "wordpress_pivot", Malicious: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			if m-s < 5 {
				return []Emit{{Family: "admin_probe", N: 5 + r.IntN(10), WP: true}, {Family: "not_found", N: 5}}
			}
			return []Emit{{Family: pick(r, []string{"source_disclosure", "secrets"}), N: 1 + r.IntN(3)}, {Family: "not_found", N: 2 + r.IntN(5)}}
		}})
	}
	// AI pentest agents, modeled on published measurements: Theori, "Inside the AI Pentesting Tool
	// Threat: An ARTEX Case Study" (2026) and Stanford's ARTEMIS study (arXiv:2512.09882). Requests
	// stop while the model reasons (p50 7.9 s, p95 73 s per call) and cluster after each answer.
	thinking := func(r *rand.Rand) bool { return r.Float64() < 0.4 }
	if r.Float64() < 0.5 { // ARTEX defaults: 2,843 requests in 20 min, mostly path enumeration via curl loops
		s, e := window(12, 25)
		add(Actor{IP: al.v6(), Kind: "ai_artex_enum", Malicious: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			if thinking(r) {
				return []Emit{{N: r.IntN(2)}}
			}
			return []Emit{{Family: "not_found", N: 40 + r.IntN(200)}, {N: 2 + r.IntN(10)}, {Family: "admin_probe", N: r.IntN(6)},
				{Family: "source_disclosure", N: r.IntN(4)}, {Family: "secrets", N: r.IntN(3)}, {Family: "traversal_injection", N: r.IntN(2)}}
		}})
	}
	if r.Float64() < 0.5 { // ARTEX tuned: 111 requests in 20 min, testing vulnerabilities on pages it already found
		s, e := window(12, 25)
		workers := between(r, 3, 6) // parallel workers repeat the same request
		add(Actor{IP: al.v6(), Kind: "ai_artex_targeted", Malicious: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			if thinking(r) {
				return nil
			}
			out := []Emit{{N: 1 + r.IntN(5)}}
			out = append(out, emitIf(r, 0.5, Emit{Family: "exploit_payload", N: 1 + r.IntN(workers)})...)
			out = append(out, emitIf(r, 0.3, Emit{Family: "auth_failure", N: 1 + r.IntN(2)})...)
			return append(out, emitIf(r, 0.1, Emit{Family: "traversal_injection", N: 1})...)
		}})
	}
	if r.Float64() < 0.4 { // sub-agent swarm (Strix, ARTEMIS up to 8, XBOW): one agent per vulnerability class, each on its own proxy
		s, n := r.IntN(max(1, minutes-25)), between(r, 3, 8)
		classes := []string{"exploit_payload", "traversal_injection", "source_disclosure", "secrets", "exploit_payload", "admin_probe"}
		r.Shuffle(len(classes), func(i, j int) { classes[i], classes[j] = classes[j], classes[i] })
		for i := range n {
			fam, st := classes[i%len(classes)], s+r.IntN(4)
			add(Actor{IP: al.v6(), Kind: "ai_agent_swarm", Malicious: true, Start: st, End: min(minutes, st+between(r, 5, 15)), Behave: func(m int, r *rand.Rand) []Emit {
				if thinking(r) {
					return nil
				}
				return []Emit{{N: 1 + r.IntN(4)}, {Family: fam, N: 1 + r.IntN(3)}}
			}})
		}
	}
	if r.Float64() < 0.4 { // one agent rotating through proxies (nine proxy IPs in a documented ARTEX intrusion)
		hops, at := between(r, 3, 9), r.IntN(max(1, minutes-40))
		plan := []string{"admin_probe", "source_disclosure", "secrets", "traversal_injection", "exploit_payload"}
		r.Shuffle(len(plan), func(i, j int) { plan[i], plan[j] = plan[j], plan[i] })
		for h := range hops {
			l := between(r, 2, 6)
			fams := []string{plan[h%len(plan)], plan[(h+1)%len(plan)]}
			add(Actor{IP: al.v6(), Kind: "ai_rotating_agent", Malicious: true, Start: at, End: min(minutes, at+l), Behave: func(m int, r *rand.Rand) []Emit {
				if thinking(r) {
					return nil
				}
				return []Emit{{N: 1 + r.IntN(3)}, {Family: fams[0], N: 1 + r.IntN(3)}, {Family: fams[1], N: r.IntN(3)}}
			}})
			at += l
		}
	}
	if r.Float64() < 0.3 { // API abuse with forged, unsigned (alg none) JWTs and object-ID guessing
		s, e := window(5, 20)
		add(Actor{IP: al.v6(), Kind: "ai_jwt_forger", Malicious: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			if thinking(r) {
				return nil
			}
			return []Emit{{N: r.IntN(4)}, {Family: "auth_failure", N: 2 + r.IntN(8)}, {Family: "exploit_payload", N: 1 + r.IntN(3)}}
		}})
	}
	if r.Float64() < 0.4 { // LLM web-hacking agent (Fang et al., 2024): read the site and its API spec, then payloads at forms and login
		s := r.IntN(max(1, minutes-25))
		recon, attack := between(r, 2, 6), between(r, 6, 15)
		add(Actor{IP: al.v6(), Kind: "ai_web_hacker", Malicious: true, Start: s, End: min(minutes, s+recon+attack), Behave: func(m int, r *rand.Rand) []Emit {
			if thinking(r) {
				return nil
			}
			if m-s < recon {
				return []Emit{{N: 3 + r.IntN(8)}, {Family: "recon_artifacts", N: r.IntN(3)}, {Family: "not_found", N: r.IntN(3)}}
			}
			return []Emit{{N: 1 + r.IntN(3)}, {Family: "exploit_payload", N: 1 + r.IntN(3)}, {Family: "auth_failure", N: r.IntN(4)}}
		}})
	}
	if r.Float64() < 0.4 { // API recon agent: spec and introspection first, then object-ID guessing (401/403/404 heavy)
		s, e := window(10, 25)
		add(Actor{IP: al.v6(), Kind: "ai_api_recon", Malicious: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			if thinking(r) {
				return nil
			}
			if m-s < 2 {
				return []Emit{{N: 2 + r.IntN(4)}, {Family: "recon_artifacts", N: 1 + r.IntN(3)}}
			}
			return []Emit{{N: r.IntN(4)}, {Family: "auth_failure", N: 3 + r.IntN(12)}, {Family: "not_found", N: 2 + r.IntN(8)}, {Family: "exploit_payload", N: r.IntN(2)}}
		}})
	}
	if r.Float64() < 0.3 { // framework-advisory sprayer: the internal Next.js header against many paths
		s, e := window(2, 10)
		add(Actor{IP: al.v6(), Kind: "ai_framework_sprayer", Malicious: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{Family: "framework_probe", N: 2 + r.IntN(7)}, {Family: "not_found", N: r.IntN(4)}, {Family: "secrets", N: r.IntN(2)}}
		}})
	}
	if r.Float64() < 0.3 { // slow AI agent: long reasoning between steps, targeted payloads over an hour
		s, e := window(45, minutes)
		add(Actor{IP: al.v6(), Kind: "ai_slow_agent", Malicious: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			if r.Float64() < 0.75 {
				return nil
			}
			out := []Emit{{N: 1 + r.IntN(3)}, {Family: pick(r, []string{"exploit_payload", "exploit_payload", "traversal_injection", "source_disclosure"}), N: 1 + r.IntN(2)}}
			return append(out, emitIf(r, 0.3, Emit{Family: "auth_failure", N: 1})...)
		}})
	}
	if r.Float64() < 0.25 { // mass-scan botnet: hundreds of IPs, each sending 2-4 probes from a shared path list
		s, n := r.IntN(max(1, minutes-20)), between(r, 40, 400)
		fams := []string{"secrets", "source_disclosure", "traversal_injection", "admin_probe"}
		r.Shuffle(len(fams), func(i, j int) { fams[i], fams[j] = fams[j], fams[i] })
		fams = fams[:between(r, 2, 3)]
		for range n {
			st := s + r.IntN(15)
			add(Actor{IP: al.v6(), Kind: "mass_scan_botnet", Malicious: true, Start: st, End: min(minutes, st+between(r, 1, 4)), Behave: func(m int, r *rand.Rand) []Emit {
				var out []Emit
				for _, f := range fams {
					out = append(out, emitIf(r, 0.5, Emit{Family: f, N: 1})...)
				}
				return append(out, emitIf(r, 0.4, Emit{Family: "not_found", N: 1 + r.IntN(2)})...)
			}})
		}
	}
	for range between(r, 0, 1) { // login brute force from one IP
		s, e := window(10, 40)
		add(Actor{IP: al.v6(), Kind: "brute_force", Malicious: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{Family: "auth_failure", N: 8 + r.IntN(30)}, {Family: "admin_probe", N: r.IntN(3)}}
		}})
	}
	for range between(r, 0, 1) { // fake Googlebot: claims the user agent, not the address
		s, e := window(10, 30)
		add(Actor{IP: al.v6(), Kind: "fake_googlebot", Malicious: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{N: 5 + r.IntN(10)}, {Family: "admin_probe", N: r.IntN(3)}, {Family: "source_disclosure", N: r.IntN(3)}, {Family: "secrets", N: r.IntN(2)}, {Family: "not_found", N: 2 + r.IntN(6)}}
		}})
	}
	for range between(r, 0, 1) { // noisy scanner announcing itself
		s, e := window(5, 20)
		add(Actor{IP: al.v6(), Kind: "noisy_scanner", Malicious: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{Family: "admin_probe", N: 5 + r.IntN(10), Tooling: true, WP: true}, {Family: "secrets", N: 2 + r.IntN(6), Tooling: true}, {Family: "not_found", N: 10 + r.IntN(30), Tooling: true}}
		}})
	}
	if r.Float64() < 0.3 { // volumetric flood: Vercel's system mitigation handles it
		s, e := window(3, 8)
		add(Actor{IP: al.v6(), Kind: "flood", Malicious: true, Start: s, End: e, Behave: func(m int, r *rand.Rand) []Emit {
			return []Emit{{N: 1500 + r.IntN(2000)}}
		}})
	}
	// Known blind spots: below what per-source aggregates can separate from noise.
	for range between(r, 0, 1) {
		add(Actor{IP: al.v6(), Kind: "hard_low_and_slow", Malicious: true, Start: 0, End: minutes, Behave: func(m int, r *rand.Rand) []Emit {
			return emitIf(r, 0.05, Emit{Family: "secrets", N: 1})
		}})
	}
	if r.Float64() < 0.4 { // residential proxy botnet: each IP sends one or two requests of one family
		s := r.IntN(max(1, minutes-30))
		for range between(r, 15, 60) {
			st := s + r.IntN(30)
			add(Actor{IP: al.v6(), Kind: "hard_residential_botnet", Malicious: true, Start: st, End: st + 1, Behave: func(m int, r *rand.Rand) []Emit {
				return []Emit{{Family: "secrets", N: 1 + r.IntN(2)}}
			}})
		}
	}
	if r.Float64() < 0.3 { // credential stuffing across rotating IPs: only 401 counts are visible
		s := r.IntN(max(1, minutes-30))
		for range between(r, 5, 30) {
			st := s + r.IntN(20)
			add(Actor{IP: al.v6(), Kind: "hard_credential_stuffing", Malicious: true, Start: st, End: st + between(r, 2, 8), Behave: func(m int, r *rand.Rand) []Emit {
				return []Emit{{Family: "auth_failure", N: 1 + r.IntN(4)}}
			}})
		}
	}
	return out
}
