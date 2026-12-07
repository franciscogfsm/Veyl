package detect

import (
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
