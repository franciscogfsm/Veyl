package bench

import (
	"fmt"
	"math/rand/v2"
	"runtime"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/detect"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sim"
)

// ScaleResult measures the detection engine alone (normalized observations in,
// incidents out) for many simulated projects. It excludes provider API latency,
// JSON decoding and storage, and is NOT a production capacity claim.
type ScaleResult struct {
	Projects       int           `json:"projects"`
	Minutes        int           `json:"minutes"`
	Observations   int64         `json:"observations"`
	ProcessTime    time.Duration `json:"processTimeNs"`
	PerProjectPoll time.Duration `json:"perProjectPollNs"` // mean Process() time per project per poll
	ObsPerSecond   float64       `json:"observationsPerSecond"`
	HeapMB         float64       `json:"heapMB"` // live heap after GC, engine state only
	TrackedSources int           `json:"trackedSources"`
	Incidents      int           `json:"incidents"`
	// Provider API calls Veyl would make: one events read per poll plus one config read
	// per 10 minutes, at the 60s base interval. Analytical, from the poll schedule.
	APICallsPerProjectHour float64 `json:"apiCallsPerProjectHour"`
}

// Scale feeds per-minute sensor/provider observations for n projects into one engine.
// Each project gets its own seeded population, so sources do not collide across projects
// except by chance (which exercises the cross-project signal).
func Scale(n, minutes int) ScaleResult {
	type proj struct {
		id     string
		actors []sim.Actor
		rng    *rand.Rand
	}
	ps := make([]proj, n)
	for i := range ps {
		ps[i] = proj{fmt.Sprintf("p%05d", i), sim.Scenario(uint64(i+1), 1), rand.New(rand.NewPCG(uint64(i), 3))}
	}
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	eng := detect.New(detect.DefaultConfig())
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	res := ScaleResult{Projects: n, Minutes: minutes}
	var spent time.Duration
	obs := make([]model.Observation, 0, 256)
	for m := 0; m < minutes; m++ {
		now := start.Add(time.Duration(m+1) * time.Minute)
		at := start.Add(time.Duration(m) * time.Minute)
		for _, p := range ps {
			obs = obs[:0]
			for _, a := range p.actors {
				if m < a.Start || m >= a.End {
					continue
				}
				for _, e := range a.Behave(m, p.rng) {
					if e.N <= 0 {
						continue
					}
					o := model.Observation{ProjectID: p.id, Source: a.IP, Count: int64(e.N), Start: at, End: at.Add(59 * time.Second)}
					switch {
					case e.Tooling || e.WP:
						o.Kind, o.Outcome, o.RuleName = model.KindCustomer, model.OutcomeDenied, "customer rule"
					case e.Family != "":
						o.Kind, o.Outcome, o.Family = model.KindSensor, model.OutcomeLogged, e.Family
					default:
						continue // allowed, unmatched: invisible to the provider events API
					}
					obs = append(obs, o)
				}
			}
			t0 := time.Now()
			eng.Process("t", p.id, obs, now)
			spent += time.Since(t0)
			res.Observations += int64(len(obs))
		}
	}
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(ps) // actors existed before the baseline; keep them out of the delta
	res.ProcessTime = spent
	res.PerProjectPoll = spent / time.Duration(n*minutes)
	res.ObsPerSecond = float64(res.Observations) / spent.Seconds()
	res.HeapMB = float64(int64(after.HeapAlloc)-int64(before.HeapAlloc)) / (1 << 20)
	res.TrackedSources = eng.Sources()
	for i := 0; i < n; i++ {
		res.Incidents += len(eng.Incidents(fmt.Sprintf("p%05d", i)))
	}
	res.APICallsPerProjectHour = 60 + 6
	return res
}
