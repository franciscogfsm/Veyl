package internal_test

import (
	"strings"
	"testing"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/audit"
	"github.com/franciscogfsm/Veyl/engine/internal/crypto"
	"github.com/franciscogfsm/Veyl/engine/internal/detect"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
	"github.com/franciscogfsm/Veyl/engine/internal/telemetry"
	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

func TestSensorCompile(t *testing.T) {
	p := sensor.Compile(40, 2, true, nil)
	if len(p.Rules) != len(sensor.Families) || len(p.Merged) != 0 {
		t.Fatalf("pro plan should fit every family separately: %+v", p)
	}
	// Generic -> specific ordering: secrets must be last (last matched log rule is reported).
	if p.Rules[len(p.Rules)-1].Rule.Name != "veyl:sensor:secrets" {
		t.Fatal("secrets must be the last sensor")
	}
	hobby := sensor.Compile(3, 2, true, nil)
	if len(hobby.Rules) != 0 || len(hobby.Warnings) == 0 {
		t.Fatal("hobby with 2 customer rules has no room and must say so")
	}
	tight := sensor.Compile(4, 0, true, nil) // 3 slots
	if len(tight.Rules) != 3 || tight.Rules[0].Rule.Name != "veyl:sensor:misc" {
		t.Fatalf("tight plan must merge: %+v", tight.Separate)
	}
	for _, r := range tight.Rules {
		if len(r.Rule.ConditionGroup) > 25 || r.Rule.Action.Mitigate.Action != "log" {
			t.Fatal("invalid sensor rule")
		}
	}
}

func TestNormalizerDedup(t *testing.T) {
	n := telemetry.NewNormalizer(10)
	row := vercel.ActionRow{Action: "log", ActionType: "customer-action", Count: 5, PublicIP: "203.0.113.1",
		RuleID: "r1", RuleName: "veyl:sensor:secrets", StartTime: "2026-01-01T00:00:00Z", EndTime: "2026-01-01T00:01:00Z"}
	o := n.Normalize("p", []vercel.ActionRow{row}, nil)
	if len(o) != 1 || o[0].Count != 5 || o[0].Kind != model.KindSensor || o[0].Family != "secrets" {
		t.Fatalf("bad first normalize %+v", o)
	}
	row.Count = 8
	o = n.Normalize("p", []vercel.ActionRow{row, row}, nil)
	if len(o) != 1 || o[0].Count != 3 {
		t.Fatalf("expected one incremental +3, got %+v", o)
	}
	if o := n.Normalize("p", []vercel.ActionRow{{PublicIP: ""}}, nil); len(o) != 0 || n.Dropped != 1 {
		t.Fatal("malformed rows must be dropped")
	}
}

func TestSingleSignalNeverHigh(t *testing.T) {
	e := detect.New(detect.DefaultConfig())
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	// A lot of secrets hits, one family only: must not reach high confidence.
	obs := []model.Observation{{ProjectID: "p", Source: "203.0.113.9", Kind: model.KindSensor, Family: "secrets",
		Outcome: model.OutcomeLogged, Count: 500, Start: t0, End: t0.Add(time.Minute)}}
	incs := e.Process("t", "p", obs, t0.Add(2*time.Minute))
	if len(incs) != 1 || incs[0].Confidence == model.ConfHigh || incs[0].Recommend {
		t.Fatalf("single-class evidence reached high: %+v", incs)
	}
	for _, s := range incs[0].Signals {
		if s.Observed == "" || s.Why == "" || s.Uncertainty == "" {
			t.Fatal("every signal must be explained")
		}
	}
}

func TestProviderMitigatedNotRecommended(t *testing.T) {
	e := detect.New(detect.DefaultConfig())
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var obs []model.Observation
	for i, f := range []string{"admin_probe", "secrets", "source_disclosure", "traversal_injection"} {
		at := t0.Add(time.Duration(i) * time.Minute)
		obs = append(obs, model.Observation{Source: "203.0.113.4", Kind: model.KindSensor, Family: f, Outcome: model.OutcomeLogged, Count: 3, Start: at, End: at})
	}
	// Vercel then denies everything from this source; no allowed activity afterwards.
	late := t0.Add(10 * time.Minute)
	obs = append(obs, model.Observation{Source: "203.0.113.4", Kind: model.KindCustomer, RuleName: "Block", Outcome: model.OutcomeDenied, Count: 50, Start: t0, End: late})
	incs := e.Process("t", "p", obs, late)
	if len(incs) != 1 || incs[0].Delta != model.DeltaMitigatedByProvider {
		t.Fatalf("expected mitigated_by_provider, got %+v", incs[0].Delta)
	}
	if incs[0].Recommend {
		t.Fatal("must not recommend a redundant mitigation")
	}
}

func TestAuditChain(t *testing.T) {
	l := audit.New(100, nil)
	for i := 0; i < 5; i++ {
		_, _ = l.Append("t", "p", "alice", "mode.changed", map[string]string{"i": string(rune('0' + i))})
	}
	tail := l.Tail()
	if ok, _ := audit.Verify(tail); !ok {
		t.Fatal("valid chain failed verification")
	}
	tail[2].Actor = "mallory"
	if ok, at := audit.Verify(tail); ok || at != 3 {
		t.Fatalf("tampering not detected (at=%d)", at)
	}
}

func TestKeyring(t *testing.T) {
	k1, k2 := crypto.NewKey(), crypto.NewKey()
	old, _ := crypto.Parse("k1:" + k1)
	sealed, _ := old.Seal([]byte("vca_secret"), "conn_1")
	if strings.Contains(sealed, "vca_secret") {
		t.Fatal("plaintext leaked")
	}
	if _, err := old.Open(sealed, "conn_2"); err == nil {
		t.Fatal("ciphertext must be bound to its record")
	}
	ring, _ := crypto.Parse("k2:" + k2 + ",k1:" + k1)
	if !ring.NeedsRotation(sealed) {
		t.Fatal("expected rotation")
	}
	rot, err := ring.Rotate(sealed, "conn_1")
	if err != nil || !strings.HasPrefix(rot, "k2:") {
		t.Fatal("rotation failed")
	}
	pt, err := ring.Open(rot, "conn_1")
	if err != nil || string(pt) != "vca_secret" {
		t.Fatal("roundtrip failed")
	}
}
