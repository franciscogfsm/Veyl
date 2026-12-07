package detect

import (
	"testing"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
)

// A source that attacks, goes quiet past IncidentGap and attacks again gets two incidents.
func TestReturningSourceKeepsEarlierIncident(t *testing.T) {
	e := New(DefaultConfig())
	ip := "198.51.100.9"
	attack := func(at time.Time) {
		e.Process("t", "p", []model.Observation{obs(ip, sensor.TrapFamily, 1, at), obs(ip, "secrets", 1, at)}, at.Add(time.Minute))
	}
	attack(t0)
	e.Process("t", "p", nil, t0.Add(2*time.Hour)) // closes the first
	attack(t0.Add(3 * time.Hour))
	incs := e.Incidents("p")
	if len(incs) != 2 || incs[0].ID == incs[1].ID || incs[1].Status != "closed" || incs[0].Status != "open" {
		t.Fatalf("want an open and a closed incident for the same source, got %+v", incs)
	}
}
