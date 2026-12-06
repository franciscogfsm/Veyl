package bench

import (
	"context"
	"testing"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

func TestShadowScenario(t *testing.T) {
	r, eng, err := Run(context.Background(), DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	s := ScoreOf(r)
	if s.FP != 0 {
		t.Fatalf("false positives on synthetic benign traffic: %v", s.FalsePositiveKinds)
	}
	if s.Recall < 0.75 {
		t.Fatalf("recall %.2f, missed %v", s.Recall, s.MissedKinds)
	}
	for _, a := range r.Actors {
		switch a.Kind {
		case "human", "ai_assistant", "ai_crawler", "search_engine", "uptime_monitor":
			if a.Confidence == "medium" || a.Confidence == "high" {
				t.Errorf("benign %s %s reached %s", a.Kind, a.IP, a.Confidence)
			}
		case "autonomous_agent":
			if !a.Recommended || a.Delta != string(model.DeltaPartial) {
				t.Errorf("agent: rec=%v delta=%s", a.Recommended, a.Delta)
			}
		case "authorized_pentest":
			if a.Recommended {
				t.Error("allowlisted pentest must not be recommended for mitigation")
			}
		}
		if a.DeniedVeyl != 0 {
			t.Fatal("shadow mode blocked traffic")
		}
	}
	if r.Delta.Firewall.CustomerMitigated == 0 || r.Delta.Firewall.SystemMitigated == 0 {
		t.Fatal("provider-mitigated activity missing from Protection Delta")
	}
	for _, rule := range eng.Mit.List("tnt_demo", ProjectID) {
		t.Fatalf("shadow mode created mitigation %+v", rule)
	}
}

func TestEnforceScenario(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Mode = model.ModeEnforce
	r, _, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range r.Actors {
		if a.Kind == "autonomous_agent" && (a.DeniedVeyl == 0 || a.TimeToMitigate == 0) {
			t.Fatalf("agent not mitigated: %+v", a)
		}
		if !a.ShouldMitigate && a.DeniedVeyl > 0 {
			t.Fatalf("benign %s blocked", a.Kind)
		}
	}
}

func TestProviderFailuresDegradeGracefully(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Sim.FailRate = 0.2
	r, _, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if ScoreOf(r).FP != 0 {
		t.Fatal("failures must not create false positives")
	}
}
