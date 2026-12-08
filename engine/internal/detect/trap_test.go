package detect

import (
	"bytes"
	"strings"
	"time"

	"testing"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
)

func TestTrapHit(t *testing.T) {
	conf := func(o ...model.Observation) model.Confidence {
		e := New(DefaultConfig())
		for _, inc := range e.Process("t", "p", o, t0.Add(60e9)) {
			return inc.Confidence
		}
		return model.ConfNone
	}
	ip := "198.51.100.7"
	if c := conf(obs(ip, sensor.TrapFamily, 1, t0)); c != model.ConfMedium {
		t.Fatalf("one decoy hit alone = %s, want medium (a curious reader of robots.txt is possible)", c)
	}
	if c := conf(obs(ip, sensor.TrapFamily, 1, t0), obs(ip, "secrets", 1, t0)); c != model.ConfHigh {
		t.Fatalf("decoy hit plus a secret-file probe = %s, want high", c)
	}
	if c := conf(obs(ip, "secrets", 1, t0)); c == model.ConfHigh {
		t.Fatal("a lone secret-file probe without the decoy must stay below high")
	}
}

func TestTrapNeverOnVerifiedCrawler(t *testing.T) {
	e := New(DefaultConfig())
	e.SetCrawlers(func(string) (string, bool) { return "Googlebot", true })
	for _, inc := range e.Process("t", "p", []model.Observation{obs("66.249.66.1", sensor.TrapFamily, 1, t0), obs("66.249.66.1", "secrets", 1, t0)}, t0.Add(60e9)) {
		if inc.Recommend {
			t.Fatal("a verified crawler must never be recommended for blocking")
		}
	}
}

// A source that was high a few hours ago and comes back for the decoy is high again, and
// blocked even though Vercel stopped this visit: part of the last one got through.
func TestReturningAttacker(t *testing.T) {
	run := func(back time.Duration) model.Incident {
		e := New(DefaultConfig())
		ip := "198.51.100.9"
		e.Process("t", "p", []model.Observation{obs(ip, sensor.TrapFamily, 1, t0), obs(ip, "secrets", 3, t0)}, t0.Add(time.Minute))
		e.Process("t", "p", nil, t0.Add(2*time.Hour)) // first visit closes
		at := t0.Add(back)
		hit := obs(ip, sensor.TrapFamily, 8, at)
		hit.Outcome = model.OutcomeDenied
		for _, inc := range e.Process("t", "p", []model.Observation{hit}, at.Add(time.Minute)) {
			if inc.Status == "open" {
				return inc
			}
		}
		t.Fatal("no incident for the second visit")
		return model.Incident{}
	}
	if inc := run(6 * time.Hour); inc.Confidence != model.ConfHigh || !inc.Recommend {
		t.Fatalf("returning after 6h = %s recommend=%v (%s), want high and recommended", inc.Confidence, inc.Recommend, inc.RecommendWhy)
	}
	if inc := run(ReturnMemory + 2*time.Hour); inc.Confidence == model.ConfHigh {
		t.Fatal("a return after the memory window must be judged on its own")
	}
}

// A shared IP (office, mobile carrier) that was high earlier, now carrying a person who only
// mistypes pages and opens /admin, must not be lifted by the earlier attacker.
func TestReturningNotForSharedIPVisitor(t *testing.T) {
	e := New(DefaultConfig())
	ip := "198.51.100.10"
	e.Process("t", "p", []model.Observation{obs(ip, sensor.TrapFamily, 1, t0), obs(ip, "secrets", 3, t0)}, t0.Add(time.Minute))
	e.Process("t", "p", nil, t0.Add(2*time.Hour))
	at := t0.Add(3 * time.Hour)
	for _, inc := range e.Process("t", "p", []model.Observation{obs(ip, "not_found", 40, at), obs(ip, "admin_probe", 5, at), obs(ip, "auth_failure", 6, at)}, at.Add(time.Minute)) {
		if inc.Status != "open" {
			continue
		}
		for _, s := range inc.Signals {
			if s.ID == "returning" {
				t.Fatal("ordinary misses on a shared IP must not count as the attacker returning")
			}
		}
		if inc.Confidence == model.ConfHigh || inc.Recommend {
			t.Fatalf("shared-IP visitor reached %s recommend=%v", inc.Confidence, inc.Recommend)
		}
	}
}

// A restart must not forget: the returning memory, evidence still accumulating, and labels.
func TestSnapshotSurvivesRestart(t *testing.T) {
	restart := func(e *Engine, now time.Time) *Engine {
		var buf bytes.Buffer
		if err := e.Save(&buf, now); err != nil {
			t.Fatal(err)
		}
		n := New(DefaultConfig())
		if err := n.Load(&buf, now); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Returning: high, closed, engine restarts, the source comes back hours later.
	ip := "198.51.100.20"
	e := New(DefaultConfig())
	e.Process("t", "p", []model.Observation{obs(ip, sensor.TrapFamily, 1, t0), obs(ip, "secrets", 3, t0)}, t0.Add(time.Minute))
	e.Process("t", "p", nil, t0.Add(2*time.Hour))
	e = restart(e, t0.Add(3*time.Hour))
	at := t0.Add(6 * time.Hour)
	hit := obs(ip, sensor.TrapFamily, 8, at)
	got := false
	for _, inc := range e.Process("t", "p", []model.Observation{hit}, at.Add(time.Minute)) {
		got = got || (inc.Status == "open" && inc.Confidence == model.ConfHigh)
	}
	if !got {
		t.Fatal("returning memory lost across restart")
	}
	if n := len(e.Incidents("p")); n != 1 { // the restored high is not listed again (it is in the database)
		t.Fatalf("listed %d incidents, want only the new one", n)
	}
	// Evidence: half the payloads before the restart, half after, same result as without one.
	ip2 := "198.51.100.21"
	e = New(DefaultConfig())
	first := e.Process("t", "p", []model.Observation{obs(ip2, "traversal_injection", 30, t0)}, t0.Add(time.Minute))
	e = restart(e, t0.Add(2*time.Minute))
	var inc model.Incident
	for _, i := range e.Process("t", "p", []model.Observation{obs(ip2, "traversal_injection", 30, t0.Add(3*time.Minute))}, t0.Add(4*time.Minute)) {
		inc = i
	}
	if inc.Confidence != model.ConfHigh || len(first) == 0 || inc.ID != first[0].ID {
		t.Fatalf("evidence lost across restart: %s, same incident=%v", inc.Confidence, len(first) > 0 && inc.ID == first[0].ID)
	}
	// Labels: "legitimate" keeps suppressing.
	e.Label("p", ip2, model.LabelLegitimate, t0.Add(5*time.Minute))
	e = restart(e, t0.Add(6*time.Minute))
	for _, i := range e.Process("t", "p", []model.Observation{obs(ip2, "traversal_injection", 30, t0.Add(7*time.Minute))}, t0.Add(8*time.Minute)) {
		if i.Recommend {
			t.Fatal("legitimate label lost across restart")
		}
	}
}

// The outlook names the exact next request that would make a medium incident high, and
// computing it changes nothing in the real engine.
func TestOutlook(t *testing.T) {
	e := New(DefaultConfig())
	ip := "198.51.100.30"
	var inc model.Incident
	for _, i := range e.Process("t", "p", []model.Observation{obs(ip, "secrets", 2, t0), obs(ip, "admin_probe", 2, t0)}, t0.Add(time.Minute)) {
		inc = i
	}
	if inc.Confidence == model.ConfHigh || inc.ID == "" {
		t.Fatalf("setup should be below high, got %s", inc.Confidence)
	}
	before := e.Incidents("p")[0]
	o := e.Outlook("p", ip, inc.ID)
	if o == nil || len(o.Blockers) == 0 || len(o.Next) == 0 {
		t.Fatalf("expected blockers and a next step: %+v", o)
	}
	if after := e.Incidents("p")[0]; after.Score != before.Score || len(after.Timeline) != len(before.Timeline) || after.Confidence != before.Confidence {
		t.Fatal("computing the outlook changed the real incident")
	}
	// The step it names really works.
	got := model.ConfNone
	for _, i := range e.Process("t", "p", []model.Observation{obs(ip, "secrets", 1, t0.Add(2*time.Minute))}, t0.Add(3*time.Minute)) {
		got = i.Confidence
	}
	if strings.Contains(o.Next[0], "one more secret") && got != model.ConfHigh {
		t.Fatalf("outlook promised high after one more secret file, got %s", got)
	}
	if e.Outlook("p", "203.0.113.99", "nope") != nil {
		t.Fatal("unknown source must have no outlook")
	}
}

// A login spray at about one a second is blocked; a client retrying an old password every 30 s,
// and a person mistyping a few times, are not.
func TestPasswordSpray(t *testing.T) {
	run := func(n int, gap time.Duration) model.Incident {
		e := New(DefaultConfig())
		var o []model.Observation
		for i := range n {
			at := t0.Add(time.Duration(i) * gap)
			o = append(o, model.Observation{ProjectID: "p", Source: "198.51.100.40", Kind: model.KindSensor, Family: "auth_failure",
				Outcome: model.OutcomeAllowed, Count: 1, Start: at, End: at, Method: "POST", Path: "/api/auth/callback/credentials", Status: 401})
		}
		var inc model.Incident
		for _, i := range e.Process("t", "p", o, t0.Add(time.Duration(n)*gap+time.Second)) {
			inc = i
		}
		return inc
	}
	if inc := run(25, time.Second); inc.Confidence != model.ConfHigh || !inc.Recommend {
		t.Fatalf("spray at 1/s = %s recommend=%v", inc.Confidence, inc.Recommend)
	}
	if inc := run(19, time.Second); inc.Confidence == model.ConfHigh {
		t.Fatal("under 20 refusals must not block")
	}
	if inc := run(80, 30*time.Second); inc.Confidence == model.ConfHigh {
		t.Fatal("a client retrying every 30 s must not block")
	}
}
