package bench

import (
	"context"
	"fmt"
	"math/rand/v2"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sim"
)

// SuiteConfig runs many randomized scenarios (sim.Population + sim.RandomProfile).
type SuiteConfig struct {
	FirstSeed     uint64
	Seeds         int
	Minutes       int
	Workers       int
	Mode          model.Mode
	Guards        bool     // promote every promotable family to a native guard (non-hobby plans)
	GuardDuration string   // "request" (default) or a persistent-action window
	GuardFamilies []string // default: secrets, source_disclosure, traversal_injection
}

// KindStats aggregates one archetype across every scenario.
type KindStats struct {
	Kind       string          `json:"kind"`
	Malicious  bool            `json:"malicious"`
	Hard       bool            `json:"hard"` // known blind spot of aggregate telemetry
	Actors     int             `json:"actors"`
	Expected   int             `json:"expected"` // malicious, unauthorized, not fully stopped by Vercel
	Flagged    int             `json:"flagged"`  // recommended for mitigation or denied by Veyl
	Caught     int             `json:"caught"`   // expected and flagged
	Blocked    int             `json:"blocked"`  // at least one request denied by Veyl
	VercelFull int             `json:"vercelFull"`
	High       int             `json:"high"`
	Medium     int             `json:"medium"`
	ttd        []time.Duration // time to detect, for caught actors
	MedianTTD  time.Duration   `json:"medianTtdNs"`
}

// classic: attackers from the original suite. AI agents and the mass-scan botnet (most of its
// IPs send one or two requests) are reported per kind with their own floors.
func classic(kind string) bool { return !strings.HasPrefix(kind, "ai_") && kind != "mass_scan_botnet" }

// PlanStats splits headline numbers by plan (Hobby has 3 rule slots, which limits sensors).
type PlanStats struct {
	Scenarios, TP, FP, FN int
	Recall                float64
	ClassicRecall         float64 // attackers from the original suite (see classic)
	ctp, cfn              int
}

// Failure pinpoints a scenario actor for reproduction (seed + IP).
type Failure struct {
	Seed       uint64 `json:"seed"`
	Kind       string `json:"kind"`
	IP         string `json:"ip"`
	Confidence string `json:"confidence"`
	What       string `json:"what"`
	Plan       string `json:"plan"`
}

type SuiteResult struct {
	Config    SuiteConfig  `json:"config"`
	Scenarios int          `json:"scenarios"`
	Actors    int          `json:"actors"`
	Kinds     []*KindStats `json:"kinds"`
	// Headline numbers over non-hard archetypes.
	TP, FP, FN, TN    int
	Precision, Recall float64
	HardRecall        float64
	BenignFlagged     int                   `json:"benignFlagged"`
	BenignBlocked     int                   `json:"benignBlocked"`     // benign actors denied a real page
	BenignProbeDenied int                   `json:"benignProbeDenied"` // benign actors denied only probe requests (harmless)
	VerifiedAboveLow  int                   `json:"verifiedAboveLow"`
	VerifiedFlagged   int                   `json:"verifiedFlagged"`
	ByPlan            map[string]*PlanStats `json:"byPlan"`
	Failures          []Failure             `json:"failures"` // false positives and benign blocks (all) + misses (first 50)
	Errors            []string              `json:"errors"`
	Elapsed           time.Duration
	byKind            map[string]*KindStats
	mu                sync.Mutex
	missesRecorded    int
	hardTP, hardTotal int
}

// ScenarioConfig is the bench configuration for one seed of the suite.
func ScenarioConfig(seed uint64, sc SuiteConfig) Config {
	r := rand.New(rand.NewPCG(seed, 0x5eed))
	prof := sim.RandomProfile(r)
	cfg := DefaultConfig()
	cfg.Seed, cfg.Minutes, cfg.Mode = seed, sc.Minutes, sc.Mode
	cfg.Profile, cfg.Sim, cfg.PollEvery = prof, prof.Sim, prof.PollEvery
	cfg.Actors = sim.Population(seed, sc.Minutes, prof)
	if sc.Guards && prof.Plan != "hobby" {
		cfg.Guards = sc.GuardFamilies
		if len(cfg.Guards) == 0 {
			cfg.Guards = []string{"secrets", "source_disclosure", "traversal_injection", "framework_probe"}
		}
		cfg.GuardDuration = sc.GuardDuration
		if cfg.GuardDuration == "" {
			cfg.GuardDuration = "request"
		}
	}
	return cfg
}

// Suite runs sc.Seeds scenarios in parallel and scores every actor against ground truth.
func Suite(ctx context.Context, sc SuiteConfig) *SuiteResult {
	if sc.Minutes == 0 {
		sc.Minutes = 130
	}
	if sc.Workers <= 0 {
		sc.Workers = runtime.NumCPU()
	}
	if sc.Mode == "" {
		sc.Mode = model.ModeShadow
	}
	start := time.Now()
	res := &SuiteResult{Config: sc, byKind: map[string]*KindStats{}, ByPlan: map[string]*PlanStats{}}
	seeds := make(chan uint64)
	var wg sync.WaitGroup
	for range sc.Workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for seed := range seeds {
				r, _, err := Run(ctx, ScenarioConfig(seed, sc))
				if err != nil {
					res.mu.Lock()
					res.Errors = append(res.Errors, fmt.Sprintf("seed %d: %v", seed, err))
					res.mu.Unlock()
					continue
				}
				res.add(seed, r)
				res.mu.Lock()
				ps := res.ByPlan[r.Config.Profile.Plan]
				if ps == nil {
					ps = &PlanStats{}
					res.ByPlan[r.Config.Profile.Plan] = ps
				}
				ps.Scenarios++
				for _, a := range r.Actors {
					if strings.HasPrefix(a.Kind, "hard_") {
						continue
					}
					flagged, want := Flagged(a), a.ShouldMitigate && !a.VercelFull
					switch {
					case want && flagged:
						ps.TP++
						if classic(a.Kind) {
							ps.ctp++
						}
					case want:
						ps.FN++
						if classic(a.Kind) {
							ps.cfn++
						}
					case flagged && !a.ShouldMitigate:
						ps.FP++
					}
				}
				res.mu.Unlock()
			}
		}()
	}
	for i := range sc.Seeds {
		seeds <- sc.FirstSeed + uint64(i)
	}
	close(seeds)
	wg.Wait()
	res.finish()
	res.Elapsed = time.Since(start)
	return res
}

func (s *SuiteResult) add(seed uint64, r *Result) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Scenarios++
	for _, a := range r.Actors {
		s.Actors++
		k := s.byKind[a.Kind]
		if k == nil {
			k = &KindStats{Kind: a.Kind, Hard: strings.HasPrefix(a.Kind, "hard_")}
			s.byKind[a.Kind] = k
		}
		malicious := a.ShouldMitigate || a.Authorized && strings.Contains(a.Kind, "pentest")
		k.Malicious = k.Malicious || malicious
		k.Actors++
		flagged := Flagged(a)
		want := a.ShouldMitigate && !a.VercelFull
		verified := strings.HasPrefix(a.Kind, "verified_")
		if a.VercelFull {
			k.VercelFull++
		}
		if flagged {
			k.Flagged++
		}
		if a.Collateral > 0 || a.ShouldMitigate && a.DeniedVeyl > 0 {
			k.Blocked++
		}
		switch a.Confidence {
		case string(model.ConfHigh):
			k.High++
		case string(model.ConfMedium):
			k.Medium++
		}
		if want {
			k.Expected++
		}
		if want && flagged {
			k.Caught++
			if a.TimeToDetect > 0 {
				k.ttd = append(k.ttd, a.TimeToDetect)
			}
		}
		if !a.ShouldMitigate && flagged {
			s.Failures = append(s.Failures, Failure{seed, a.Kind, a.IP, a.Confidence, "benign flagged", r.Config.Profile.Plan})
		}
		if !a.ShouldMitigate && a.Collateral > 0 {
			s.BenignBlocked++
		}
		if !a.ShouldMitigate && a.DeniedVeyl > 0 && a.Collateral == 0 {
			s.BenignProbeDenied++
		}
		if verified {
			if a.Confidence == string(model.ConfMedium) || a.Confidence == string(model.ConfHigh) {
				s.VerifiedAboveLow++
			}
			if flagged {
				s.VerifiedFlagged++
			}
		}
		if k.Hard {
			if want {
				s.hardTotal++
				if flagged {
					s.hardTP++
				}
			}
			continue
		}
		switch {
		case want && flagged:
			s.TP++
		case !want && flagged && !a.ShouldMitigate:
			s.FP++
			s.BenignFlagged++
		case want && !flagged:
			s.FN++
			if s.missesRecorded < 500 {
				s.missesRecorded++
				s.Failures = append(s.Failures, Failure{seed, a.Kind, a.IP, a.Confidence, "missed", r.Config.Profile.Plan})
			}
		case !flagged:
			s.TN++
		}
	}
}

func (s *SuiteResult) finish() {
	for _, k := range s.byKind {
		sort.Slice(k.ttd, func(i, j int) bool { return k.ttd[i] < k.ttd[j] })
		if len(k.ttd) > 0 {
			k.MedianTTD = k.ttd[len(k.ttd)/2]
		}
		s.Kinds = append(s.Kinds, k)
	}
	sort.Slice(s.Kinds, func(i, j int) bool {
		a, b := s.Kinds[i], s.Kinds[j]
		if a.Malicious != b.Malicious {
			return !a.Malicious
		}
		return a.Kind < b.Kind
	})
	if s.TP+s.FP > 0 {
		s.Precision = float64(s.TP) / float64(s.TP+s.FP)
	}
	if s.TP+s.FN > 0 {
		s.Recall = float64(s.TP) / float64(s.TP+s.FN)
	}
	for _, p := range s.ByPlan {
		if p.TP+p.FN > 0 {
			p.Recall = float64(p.TP) / float64(p.TP+p.FN)
		}
		if p.ctp+p.cfn > 0 {
			p.ClassicRecall = float64(p.ctp) / float64(p.ctp+p.cfn)
		}
	}
	if s.hardTotal > 0 {
		s.HardRecall = float64(s.hardTP) / float64(s.hardTotal)
	}
}

// Table renders the per-archetype results as Markdown.
func (s *SuiteResult) Table() string {
	var b strings.Builder
	b.WriteString("| Archetype | Ground truth | Actors | Flagged by Veyl | Detection rate | Blocked by Veyl | Medium/High conf. | Stopped by Vercel alone | Median time to detect |\n")
	b.WriteString("|---|---|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, k := range s.Kinds {
		truth, rate, ttd := "benign", "—", "—"
		if k.Malicious {
			truth = "malicious"
			if k.Hard {
				truth = "malicious (blind spot)"
			}
			if k.Expected > 0 {
				rate = fmt.Sprintf("%.1f%%", 100*float64(k.Caught)/float64(k.Expected))
			}
			if k.MedianTTD > 0 {
				ttd = k.MedianTTD.Round(time.Minute).String()
			}
		}
		if strings.Contains(k.Kind, "pentest") || k.Kind == "uptime_monitor" {
			truth += " (some allowlisted)"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %d | %d | %s | %d | %d | %d | %s |\n", k.Kind, truth, k.Actors, k.Flagged, rate, k.Blocked, k.Medium+k.High, k.VercelFull, ttd)
	}
	return b.String()
}
