package detect

import (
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
