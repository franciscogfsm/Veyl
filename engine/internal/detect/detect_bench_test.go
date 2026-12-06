package detect

import (
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func obs(src, fam string, n int64, at time.Time) model.Observation {
	return model.Observation{ProjectID: "p", Source: src, Kind: model.KindSensor, Outcome: model.OutcomeLogged, Family: fam, Count: n, Start: at, End: at.Add(59 * time.Second)}
}

// A botnet of ips sources, each probing secrets and source files every minute, on one project.
// This is the worst case for the per-source correlation scans.
func BenchmarkBotnetPoll(b *testing.B) {
	for _, ips := range []int{500, 5000} {
		b.Run(fmt.Sprint(ips), func(b *testing.B) {
			e := New(DefaultConfig())
			batch := func(m int) []model.Observation {
				at := t0.Add(time.Duration(m) * time.Minute)
				o := make([]model.Observation, 0, 2*ips)
				for i := 0; i < ips; i++ {
					src := fmt.Sprintf("10.%d.%d.1", i/250, i%250)
					o = append(o, obs(src, "secrets", 1, at), obs(src, "source_disclosure", 1, at))
				}
				return o
			}
			for m := 0; m < 10; m++ { // warm state
				e.Process("t", "p", batch(m), t0.Add(time.Duration(m+1)*time.Minute))
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				m := 10 + i%30
				e.Process("t", "p", batch(m), t0.Add(time.Duration(m+1)*time.Minute))
			}
		})
	}
}

// A day of churn: 300 new sources per minute with one 404 each (a busy site's normal traffic).
// Reports the live heap so unbounded growth shows up.
func BenchmarkDayOfChurn(b *testing.B) {
	for i := 0; i < b.N; i++ {
		e := New(DefaultConfig())
		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)
		for m := 0; m < 24*60; m++ {
			at := t0.Add(time.Duration(m) * time.Minute)
			o := make([]model.Observation, 0, 300)
			for j := 0; j < 300; j++ {
				o = append(o, obs(fmt.Sprintf("u%d-%d", m, j), "not_found", 1, at))
			}
			e.Process("t", "p", o, at.Add(time.Minute))
		}
		runtime.GC()
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/(1<<20), "heapMB")
		b.ReportMetric(float64(e.Sources()), "sources")
		runtime.KeepAlive(e)
	}
}
