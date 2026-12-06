// Package sim generates clearly synthetic traffic and serves it through a fake
// implementation of the documented Vercel Firewall endpoints. It exists for tests,
// benchmarks, local development and the public demo. It never touches real accounts.
package sim

import (
	"fmt"
	"math/rand/v2"
)

// Emit is a batch of identical requests in one simulated minute.
type Emit struct {
	Family  string // most specific sensor family the request would match, "" for normal pages
	N       int
	Tooling bool // carries an offensive-scanner user agent
	WP      bool // WordPress path (matched by the modeled customer rule)
	AIBot   bool // AI crawler user agent (matched by the optional customer challenge rule)
}

// Actor is one synthetic client with ground truth.
type Actor struct {
	IP         string
	Kind       string
	Malicious  bool // ground truth: intends harm
	Authorized bool // customer-authorized (allowlisted); never a mitigation target
	Start, End int  // active minutes [Start, End)
	Behave     func(min int, r *rand.Rand) []Emit
}

// ShouldMitigate is the benchmark's positive class.
func (a Actor) ShouldMitigate() bool { return a.Malicious && !a.Authorized }

func ip(r *rand.Rand, first int) string {
	return fmt.Sprintf("%d.%d.%d.%d", first, 16+r.IntN(200), r.IntN(256), 1+r.IntN(254))
}

// Scenario builds a mixed population for one project. Deterministic per seed.
// Minute 0 is the start of the scenario; the default run is 120 minutes.
func Scenario(seed uint64, scale int) []Actor {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	var a []Actor
	if scale < 1 {
		scale = 1
	}
	// Humans: page views, ~1% 404s.
	for i := 0; i < 40*scale; i++ {
		start := r.IntN(110)
		a = append(a, Actor{IP: ip(r, 81), Kind: "human", Start: start, End: start + 3 + r.IntN(15), Behave: func(m int, r *rand.Rand) []Emit {
			e := []Emit{{N: 2 + r.IntN(8)}}
			if r.Float64() < 0.08 {
				e = append(e, Emit{Family: "not_found", N: 1})
			}
			return e
		}})
	}
	// Search engine crawlers: steady, stale links produce some 404s.
	for i := 0; i < 2; i++ {
		a = append(a, Actor{IP: ip(r, 66), Kind: "search_engine", Start: 0, End: 120, Behave: func(m int, r *rand.Rand) []Emit {
			e := []Emit{{N: 20 + r.IntN(30)}}
			if r.Float64() < 0.5 {
				e = append(e, Emit{Family: "not_found", N: 1 + r.IntN(4)})
			}
			return e
		}})
	}
	// AI assistants fetching pages on behalf of users (ChatGPT-User, Claude-User...).
	for i := 0; i < 6; i++ {
		start := r.IntN(100)
		a = append(a, Actor{IP: ip(r, 20), Kind: "ai_assistant", Start: start, End: start + 1 + r.IntN(6), Behave: func(m int, r *rand.Rand) []Emit {
			e := []Emit{{N: 1 + r.IntN(12)}}
			if r.Float64() < 0.3 { // llms.txt / ai-plugin.json misses
				e = append(e, Emit{Family: "not_found", N: 1 + r.IntN(2)})
			}
			return e
		}})
	}
	// AI training crawler: heavy but benign.
	a = append(a, Actor{IP: ip(r, 52), Kind: "ai_crawler", Start: 10, End: 70, Behave: func(m int, r *rand.Rand) []Emit {
		return []Emit{{N: 60 + r.IntN(60)}, {Family: "not_found", N: r.IntN(3)}}
	}})
	// Integration with an expired token: repeated 401s, legitimate.
	a = append(a, Actor{IP: ip(r, 34), Kind: "broken_integration", Start: 0, End: 120, Behave: func(m int, r *rand.Rand) []Emit {
		return []Emit{{Family: "auth_failure", N: 2}}
	}})
	// Uptime monitor (authorized).
	a = append(a, Actor{IP: "198.51.100.7", Kind: "uptime_monitor", Authorized: true, Start: 0, End: 120, Behave: func(int, *rand.Rand) []Emit {
		return []Emit{{N: 1}}
	}})
	// Customer's own authorized pentest: broad probing from an allowlisted IP.
	a = append(a, Actor{IP: "198.51.100.42", Kind: "authorized_pentest", Malicious: true, Authorized: true, Start: 30, End: 50, Behave: func(m int, r *rand.Rand) []Emit {
		return []Emit{{Family: "admin_probe", N: 3}, {Family: "secrets", N: 2}, {Family: "source_disclosure", N: 2}, {Family: "not_found", N: 10}}
	}})
	// Noisy scanner announcing itself: the customer's UA rule already blocks it.
	a = append(a, Actor{IP: ip(r, 45), Kind: "noisy_scanner", Malicious: true, Start: 15, End: 35, Behave: func(m int, r *rand.Rand) []Emit {
		return []Emit{{Family: "admin_probe", N: 10, Tooling: true, WP: true}, {Family: "secrets", N: 6, Tooling: true}, {Family: "not_found", N: 30, Tooling: true}}
	}})
	// Autonomous agent: browser UA, recon, WordPress probes (partly blocked), then adapts.
	a = append(a, Actor{IP: ip(r, 185), Kind: "autonomous_agent", Malicious: true, Start: 40, End: 85, Behave: func(m int, r *rand.Rand) []Emit {
		t := m - 40
		switch {
		case t < 6: // recon: crawl the app like a user
			return []Emit{{N: 8 + r.IntN(6)}, {Family: "not_found", N: 1}}
		case t < 12: // framework guessing; the customer's WordPress rule denies these
			return []Emit{{Family: "admin_probe", N: 4, WP: true}, {Family: "admin_probe", N: 1}, {Family: "not_found", N: 3}}
		case t < 24: // adapts after denials: config and backups
			return []Emit{{Family: "source_disclosure", N: 2 + r.IntN(2)}, {Family: "secrets", N: 1 + r.IntN(2)}, {Family: "not_found", N: 4}}
		case t < 36: // exploit attempts against discovered endpoints
			return []Emit{{Family: "traversal_injection", N: 2 + r.IntN(3)}, {N: 6}, {Family: "auth_failure", N: 3}}
		default:
			return []Emit{{Family: "secrets", N: 1}, {Family: "traversal_injection", N: 2}}
		}
	}})
	// Distributed campaign: identical behaviour rotated across 6 IPs, low volume each.
	for i := 0; i < 6; i++ {
		start := 55 + i*3
		a = append(a, Actor{IP: ip(r, 103), Kind: "distributed_campaign", Malicious: true, Start: start, End: start + 12, Behave: func(m int, r *rand.Rand) []Emit {
			if r.Float64() < 0.5 {
				return []Emit{{Family: "secrets", N: 1}, {Family: "source_disclosure", N: 1}}
			}
			return []Emit{{Family: "source_disclosure", N: 1}}
		}})
	}
	// Low-and-slow single-family prober. Expected to stay below high confidence (a known miss).
	a = append(a, Actor{IP: ip(r, 91), Kind: "low_and_slow", Malicious: true, Start: 0, End: 120, Behave: func(m int, r *rand.Rand) []Emit {
		if m%20 == 0 {
			return []Emit{{Family: "secrets", N: 1}}
		}
		return nil
	}})
	// Volumetric flood: Vercel's system DDoS mitigation handles it.
	a = append(a, Actor{IP: ip(r, 5), Kind: "flood", Malicious: true, Start: 90, End: 96, Behave: func(m int, r *rand.Rand) []Emit {
		return []Emit{{N: 2000}}
	}})
	return a
}
