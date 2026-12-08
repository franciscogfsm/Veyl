// Package bench runs the real engine against the simulated provider and scores it
// against ground truth. Every number it produces is from synthetic traffic.
package bench

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"sort"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/audit"
	"github.com/franciscogfsm/Veyl/engine/internal/crawlers"
	"github.com/franciscogfsm/Veyl/engine/internal/delta"
	"github.com/franciscogfsm/Veyl/engine/internal/engine"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sim"
	"github.com/franciscogfsm/Veyl/engine/internal/store"
	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

type Config struct {
	Setup         func(*engine.Engine) // optional: hooks installed before the run (tests)
	Seed          uint64
	Minutes       int
	Mode          model.Mode
	Sensors       bool
	PollEvery     int // minutes between polls
	Sim           sim.Options
	Allowlist     []string
	Guards        []string    // families promoted to native guard rules at start
	GuardDuration string      // "request" (deny only) or a persistent-action window; default 1h
	OutageAt      int         // minute Veyl stops polling/reconciling (0 = no outage)
	OutageFor     int         // outage length in minutes
	Actors        []sim.Actor // population; nil = the reference scenario (sim.Scenario)
	Profile       sim.Profile // plan and customer rules
}

func DefaultConfig() Config {
	return Config{Seed: 7, Minutes: 130, Mode: model.ModeShadow, Sensors: true, PollEvery: 1, Sim: sim.DefaultOptions(),
		Allowlist: []string{"198.51.100.0/24"}, Profile: sim.Profile{Plan: "pro", ScannerRule: true, WPRule: true}}
}

// ActorResult scores one synthetic actor.
type ActorResult struct {
	IP             string `json:"ip"`
	Kind           string `json:"kind"`
	ShouldMitigate bool   `json:"shouldMitigate"`
	Authorized     bool   `json:"authorized"`
	Total          int64  `json:"total"`
	Allowed        int64  `json:"allowed"`
	DeniedSystem   int64  `json:"deniedSystem"`
	DeniedCustomer int64  `json:"deniedCustomer"`
	DeniedVeyl     int64  `json:"deniedVeyl"`
	Collateral     int64  `json:"collateral"` // Veyl-denied requests that were not probes
	// Vercel alone: did the native firewall stop all malicious activity after its first block?
	VercelCaught   bool          `json:"vercelCaught"`
	VercelFull     bool          `json:"vercelFull"`
	Confidence     string        `json:"confidence"`
	Recommended    bool          `json:"recommended"`
	Delta          string        `json:"delta"`
	TimeToDetect   time.Duration `json:"timeToDetectNs"` // first contact -> recommendation
	TimeToMitigate time.Duration `json:"timeToMitigateNs"`
}

type Result struct {
	Config      Config             `json:"-"`
	Start       time.Time          `json:"start"`
	Actors      []ActorResult      `json:"actors"`
	Incidents   []model.Incident   `json:"incidents"`
	Delta       delta.Report       `json:"delta"`
	APICalls    map[string]int     `json:"apiCalls"`
	RulesUsed   int                `json:"rulesUsed"`
	RuleLimit   int                `json:"ruleLimit"`
	Health      engine.Health      `json:"health"`
	Mitigations []model.Mitigation `json:"mitigations"`
	Audit       int                `json:"auditEntries"`
	Snapshots   []Snapshot         `json:"snapshots"` // per-minute series for the demo
	// Outage behaviour: IP-minutes during which an expired Veyl mitigation was still
	// enforced at the provider because Veyl was not running to remove it.
	StaleIPMinutes int                 `json:"staleIpMinutes"`
	Feed           []model.Observation `json:"feed"` // normalized observations in arrival order
	AuditLog       []audit.Entry       `json:"audit"`
}

// Snapshot is a per-minute aggregate used by the demo's live view.
type Snapshot struct {
	Minute   int              `json:"minute"`
	At       time.Time        `json:"at"`
	Outcomes map[string]int64 `json:"outcomes"` // provider-visible outcomes this minute
	Open     int              `json:"openIncidents"`
	High     int              `json:"high"`
}

const ProjectID = "prj_demo"

// Run executes one scenario end to end. Returns the engine for further inspection.
func Run(ctx context.Context, cfg Config) (*Result, *engine.Engine, error) {
	start := time.Date(2026, 11, 18, 14, 0, 0, 0, time.UTC)
	srv := sim.NewServer(cfg.Sim, start, cfg.Seed)
	actors := cfg.Actors
	if actors == nil {
		actors = sim.Scenario(cfg.Seed, 1)
	}
	srv.AddProjectProfile(ProjectID, "acme-storefront.vercel.app", actors, cfg.Profile)
	plan := cfg.Profile.Plan
	if plan == "" {
		plan = "pro"
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	eng := engine.New(engine.DefaultOptions(), store.NewMemory(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	eng.Now = srv.Clock
	eng.Crawlers = crawlers.Static(sim.CrawlerRanges)
	tok := func(context.Context) (string, error) { return "synthetic-token", nil }
	read := vercel.New(ts.URL, ts.Client(), tok, "")
	write := vercel.New(ts.URL, ts.Client(), tok, "")
	read.MaxRetries, write.MaxRetries = 2, 2
	noWait := func(context.Context, time.Duration) error { return nil } // simulated time: retries don't sleep
	read.Wait, write.Wait = noWait, noWait
	rec := store.Project{ID: ProjectID, TenantID: "tnt_demo", ProviderProjectID: ProjectID, Name: "acme-storefront",
		Plan: plan, Mode: model.ModeShadow, Allowlist: cfg.Allowlist, CreatedAt: start}
	eng.AddProject(rec, read, write)
	if cfg.Setup != nil {
		cfg.Setup(eng)
	}
	if cfg.Sensors {
		var err error
		for range 5 { // the operator retries a setup step that hit a simulated outage
			if _, err = eng.Mit.InstallSensors(ctx, ProjectID, "bench", nil); err == nil {
				break
			}
		}
		if err != nil {
			return nil, nil, fmt.Errorf("install sensors: %w", err)
		}
	}
	for _, g := range cfg.Guards {
		d := cfg.GuardDuration
		if d == "" {
			d = "1h"
		}
		var err error
		for range 5 { // same operator retry as sensor installation
			if _, err = eng.Mit.PromoteGuard(ctx, ProjectID, g, d, "bench"); err == nil {
				break
			}
		}
		if err != nil {
			return nil, nil, fmt.Errorf("promote guard: %w", err)
		}
	}
	if cfg.Mode != model.ModeShadow {
		if err := eng.Mit.SetMode(ProjectID, cfg.Mode, "bench"); err != nil {
			return nil, nil, err
		}
	}
	feedCh, unsub := eng.Subscribe("tnt_demo")
	defer unsub()
	var feed []model.Observation
	minuteOutcomes := map[string]int64{}
	firstHigh := map[string]time.Time{}
	var snaps []Snapshot
	stale := 0
	for m := 0; m < cfg.Minutes; m++ {
		srv.Step(m)
		down := cfg.OutageFor > 0 && m >= cfg.OutageAt && m < cfg.OutageAt+cfg.OutageFor
		stale += staleIPs(srv, eng)
		if m%cfg.PollEvery == 0 && !down {
			_ = eng.PollOnce(ctx, ProjectID) // failures are part of what we measure
		drain:
			for {
				select {
				case ev := <-feedCh:
					if ev.Obs != nil {
						feed = append(feed, *ev.Obs)
						minuteOutcomes[string(ev.Obs.Kind)+":"+string(ev.Obs.Outcome)] += ev.Obs.Count
					}
				default:
					break drain
				}
			}
			if cfg.Mode == model.ModeApproval {
				for _, x := range eng.Mit.List("tnt_demo", ProjectID) {
					if x.Status == model.MitProposed {
						_ = eng.Mit.Approve(ctx, x.ID, "bench:reviewer")
					}
				}
			}
			eng.Mit.Reconcile(ctx)
		}
		snap := Snapshot{Minute: m, At: srv.Clock(), Outcomes: minuteOutcomes}
		minuteOutcomes = map[string]int64{}
		for _, inc := range eng.Detect.Incidents(ProjectID) {
			if inc.Recommend {
				if _, ok := firstHigh[inc.Source]; !ok {
					firstHigh[inc.Source] = srv.Clock()
				}
			}
			if inc.Status == "open" {
				snap.Open++
				if inc.Confidence == model.ConfHigh {
					snap.High++
				}
			}
		}
		snaps = append(snaps, snap)
	}
	incs := eng.Detect.Incidents(ProjectID)
	byIP := map[string]model.Incident{}
	for _, i := range incs {
		if prev, ok := byIP[i.Source]; !ok || i.Confidence.Rank() > prev.Confidence.Rank() {
			byIP[i.Source] = i
		}
	}
	res := &Result{Config: cfg, Start: start, Incidents: incs, Delta: delta.Compute(incs, eng.Detect.Stats(ProjectID)), APICalls: srv.Calls, Snapshots: snaps, StaleIPMinutes: stale, Feed: feed}
	p := srv.Projects[ProjectID]
	for _, a := range actors {
		t := p.Truth[a.IP]
		ar := ActorResult{IP: a.IP, Kind: a.Kind, ShouldMitigate: a.ShouldMitigate() && t.Total > 0, Authorized: a.Authorized, Total: t.Total, Allowed: t.Allowed,
			DeniedSystem: t.DeniedBy["system"], DeniedCustomer: t.DeniedBy["customer"], DeniedVeyl: t.DeniedBy["veyl"], Collateral: t.CollateralVeyl}
		ar.VercelCaught = t.DeniedBy["system"]+t.DeniedBy["customer"] > 0
		ar.VercelFull = ar.VercelCaught && t.Allowed == 0
		if inc, ok := byIP[model.SourceKey(a.IP)]; ok { // IPv6 actors are tracked by their /64
			ar.Confidence, ar.Recommended, ar.Delta = string(inc.Confidence), inc.Shadow != nil, string(inc.Delta)
		} else {
			ar.Confidence = "none"
		}
		if at, ok := firstHigh[model.SourceKey(a.IP)]; ok && !t.FirstMalicious.IsZero() {
			ar.TimeToDetect = at.Sub(t.FirstMalicious)
		}
		if !t.FirstVeylDeny.IsZero() && !t.FirstMalicious.IsZero() {
			ar.TimeToMitigate = t.FirstVeylDeny.Sub(t.FirstMalicious)
		}
		res.Actors = append(res.Actors, ar)
	}
	sort.Slice(res.Actors, func(i, j int) bool { return res.Actors[i].Kind < res.Actors[j].Kind })
	_, h, _ := eng.Project(ProjectID)
	res.Health, res.RulesUsed, res.RuleLimit = h, len(srv.Rules(ProjectID)), h.RuleLimit
	res.Mitigations = eng.Mit.List("tnt_demo", ProjectID)
	res.AuditLog = eng.Audit.Tail()
	res.Audit = len(res.AuditLog)
	return res, eng, nil
}

// Score computes precision/recall of mitigation recommendations against ground truth.
type Score struct {
	TP, FP, FN, TN     int
	Precision, Recall  float64
	VercelAloneFull    int // malicious actors fully stopped by the native firewall
	VercelPlusVeyl     int // fully stopped by Vercel OR flagged by Veyl
	Positives          int
	AdditionalByVeyl   int // positives Vercel did not fully stop but Veyl flagged
	FalsePositiveKinds []string
	MissedKinds        []string
}

func ScoreOf(r *Result) Score {
	var s Score
	for _, a := range r.Actors {
		flagged := Flagged(a)
		if a.ShouldMitigate {
			s.Positives++
			if a.VercelFull {
				s.VercelAloneFull++
			}
			if a.VercelFull || flagged {
				s.VercelPlusVeyl++
			}
			if flagged && !a.VercelFull {
				s.AdditionalByVeyl++
			}
		}
		// Recommendations are only expected where Vercel did not already mitigate everything.
		want := a.ShouldMitigate && !a.VercelFull
		switch {
		case flagged && want:
			s.TP++
		case flagged && !want:
			s.FP++
			s.FalsePositiveKinds = append(s.FalsePositiveKinds, a.Kind)
		case !flagged && want:
			s.FN++
			s.MissedKinds = append(s.MissedKinds, a.Kind)
		default:
			s.TN++
		}
	}
	if s.TP+s.FP > 0 {
		s.Precision = float64(s.TP) / float64(s.TP+s.FP)
	}
	if s.TP+s.FN > 0 {
		s.Recall = float64(s.TP) / float64(s.TP+s.FN)
	}
	return s
}

// Flagged: Veyl acted against the actor. For attackers any recommendation or denial
// counts. For benign actors only harm counts: a recommendation, or a real page denied.
// Denying a benign crawler's request to /.env (followed from a spam link) is not harm.
func Flagged(a ActorResult) bool {
	if a.ShouldMitigate {
		return a.Recommended || a.DeniedVeyl > 0
	}
	return a.Recommended || a.Collateral > 0
}

// staleIPs counts IPs still present in an active provider rule after their mitigation expired.
func staleIPs(srv *sim.Server, eng *engine.Engine) int {
	now := srv.Clock()
	expired := map[string]bool{}
	for _, x := range eng.Mit.List("tnt_demo", ProjectID) {
		if now.After(x.ExpiresAt) {
			expired[x.Source] = true
		}
	}
	n := 0
	for _, r := range srv.Rules(ProjectID) {
		if r.Name != "veyl:enforce" || !r.Active {
			continue
		}
		for _, g := range r.ConditionGroup {
			if ips, ok := g.Conditions[0].Value.([]any); ok { // JSON-decoded by the simulated provider
				for _, ip := range ips {
					if s, _ := ip.(string); expired[s] {
						n++
					}
				}
			}
		}
	}
	return n
}
