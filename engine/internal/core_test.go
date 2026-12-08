package internal_test

import (
	"context"
	"fmt"
	"github.com/franciscogfsm/Veyl/engine/internal/crawlers"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/audit"
	"github.com/franciscogfsm/Veyl/engine/internal/bench"
	"github.com/franciscogfsm/Veyl/engine/internal/crypto"
	"github.com/franciscogfsm/Veyl/engine/internal/detect"
	"github.com/franciscogfsm/Veyl/engine/internal/engine"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
	"github.com/franciscogfsm/Veyl/engine/internal/telemetry"
	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

func TestSensorCompile(t *testing.T) {
	p := sensor.Compile(40, 2, true, nil)
	if len(p.Rules) != len(sensor.Families)-2 || len(p.Merged) != 0 || slices.Contains(p.Separate, "not_found") { // 404 and 401/403 are drain-only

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
	tight := sensor.Compile(4, 0, true, nil) // 3 slots: the 3 high-precision families, noise dropped
	if len(tight.Rules) != 3 || !slices.Contains(tight.Separate, "secrets") || len(tight.Warnings) == 0 {
		t.Fatalf("tight plan: %+v", tight)
	}
	two := sensor.Compile(3, 0, true, nil) // 2 slots: secrets separate, backups+traversal merged
	if len(two.Rules) != 2 || two.Rules[0].Rule.Name != "veyl:sensor:misc" || slices.Contains(two.Merged, "not_found") || slices.Contains(two.Merged, "admin_probe") {
		t.Fatalf("two-slot plan must merge only high-precision families: %+v", two)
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

// Low-precision families (404s, 401s, /admin, scanner user agents) never reach high on
// volume alone, and a high-precision family needs repetition (>= 10 hits, or >= 3 for secrets).
func TestSingleFamilyThresholds(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	run := func(family string, n int64) model.Incident {
		e := detect.New(detect.DefaultConfig())
		obs := []model.Observation{{ProjectID: "p", Source: "203.0.113.9", Kind: model.KindSensor, Family: family,
			Outcome: model.OutcomeLogged, Count: n, Start: t0, End: t0.Add(time.Minute)}}
		incs := e.Process("t", "p", obs, t0.Add(2*time.Minute))
		if len(incs) == 0 {
			return model.Incident{}
		}
		for _, s := range incs[0].Signals {
			if s.Observed == "" || s.Why == "" || s.Uncertainty == "" {
				t.Fatal("every signal must be explained")
			}
		}
		return incs[0]
	}
	for _, f := range []string{"not_found", "auth_failure", "admin_probe", "scanner_tooling"} {
		if inc := run(f, 5000); inc.Confidence == model.ConfHigh || inc.Recommend {
			t.Errorf("low-precision family %s reached high on volume alone", f)
		}
	}
	for f, n := range map[string]int64{"secrets": 2, "source_disclosure": 9, "traversal_injection": 9} {
		if inc := run(f, n); inc.Confidence == model.ConfHigh {
			t.Errorf("%s x%d reached high without repetition", f, n)
		}
	}
	if inc := run("traversal_injection", 60); inc.Confidence != model.ConfHigh || !inc.Recommend {
		t.Errorf("60 traversal payloads from one source must be high: %s", inc.Confidence)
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

func TestCalibrationAndPace(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	run := func(first string, gap time.Duration) map[string]bool {
		e := detect.New(detect.DefaultConfig())
		obs := []model.Observation{{ProjectID: "p", Source: "192.0.2.8", Kind: model.KindSensor, Family: "not_found", Outcome: model.OutcomeAllowed, Count: 1, Start: t0, End: t0, Method: "GET", Path: first, Status: 404}}
		for i := 1; i <= 24; i++ { // a list walked at an even pace, with a few secret-file probes
			at := t0.Add(time.Duration(i) * gap)
			f, p := "not_found", fmt.Sprintf("/dir%d", i)
			if i%6 == 0 {
				f, p = "secrets", fmt.Sprintf("/.env.%d", i)
			}
			obs = append(obs, model.Observation{ProjectID: "p", Source: "192.0.2.8", Kind: model.KindSensor, Family: f, Outcome: model.OutcomeAllowed, Count: 1, Start: at, End: at, Method: "GET", Path: p, Status: 404})
		}
		got := map[string]bool{}
		for _, inc := range e.Process("t", "p", obs, t0.Add(30*gap)) {
			for _, s := range inc.Signals {
				got[s.ID] = true
			}
		}
		return got
	}
	if g := run("/zzz-nonexistent-xyz123", 2*time.Second); !g["calibration"] || !g["machine_pace"] {
		t.Fatalf("calibration probe and steady pace must both be seen: %v", g)
	}
	if g := run("/pricng", 2*time.Second); g["calibration"] {
		t.Fatal("an ordinary typo is not calibration")
	}
}

func TestVerifiedCrawlerNeverRecommended(t *testing.T) {
	e := detect.New(detect.DefaultConfig())
	reg := crawlers.Static(map[string][]string{"Googlebot": {"203.0.113.0/28"}})
	e.SetCrawlers(reg.Match)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var obs []model.Observation
	for _, f := range []string{"secrets", "source_disclosure", "traversal_injection", "admin_probe"} {
		obs = append(obs, model.Observation{ProjectID: "p", Source: "203.0.113.5", Kind: model.KindSensor, Family: f,
			Outcome: model.OutcomeLogged, Count: 40, Start: t0, End: t0.Add(time.Minute)})
	}
	incs := e.Process("t", "p", obs, t0.Add(2*time.Minute))
	if len(incs) != 1 || incs[0].Crawler != "Googlebot" || incs[0].Recommend || incs[0].Confidence.Rank() > model.ConfLow.Rank() {
		t.Fatalf("verified crawler must be capped at low and never recommended: %+v", incs)
	}
	// The same evidence from an unverified address is an attack.
	for i := range obs {
		obs[i].Source = "192.0.2.77"
	}
	if incs := e.Process("t", "p", obs, t0.Add(3*time.Minute)); len(incs) == 0 || !incs[0].Recommend {
		t.Fatal("identical evidence from an unverified source must be recommended")
	}
}

func TestForgetIncident(t *testing.T) {
	e := detect.New(detect.DefaultConfig())
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	obs := []model.Observation{{ProjectID: "p", Source: "192.0.2.50", Kind: model.KindSensor, Family: "traversal_injection",
		Outcome: model.OutcomeLogged, Count: 60, Start: t0, End: t0.Add(time.Minute)}}
	incs := e.Process("t", "p", obs, t0.Add(2*time.Minute))
	if len(incs) != 1 {
		t.Fatal("expected an incident")
	}
	e.Forget("p", "192.0.2.50", incs[0].ID)
	if len(e.Incidents("p")) != 0 {
		t.Fatal("deleted incident still listed")
	}
	// The source starts from zero: one more payload is not enough for high again.
	one := []model.Observation{{ProjectID: "p", Source: "192.0.2.50", Kind: model.KindSensor, Family: "traversal_injection",
		Outcome: model.OutcomeLogged, Count: 1, Start: t0.Add(3 * time.Minute), End: t0.Add(3 * time.Minute)}}
	for _, i := range e.Process("t", "p", one, t0.Add(4*time.Minute)) {
		if i.Confidence == model.ConfHigh {
			t.Fatal("forgotten evidence came back")
		}
	}
}

// Alerts fire once per incident, when it first reaches high, and origins reach every incident.
func TestOnHighOnceAndOrigin(t *testing.T) {
	highs := map[string]int{}
	cfg := bench.DefaultConfig()
	cfg.Setup = func(e *engine.Engine) {
		e.OnHigh = func(i model.Incident) { highs[i.ID]++ }
		e.Detect.SetOrigin(func(ip string) *model.Origin {
			return &model.Origin{Org: "Test Net", Country: "PT", Network: "datacenter"}
		})
	}
	res, _, err := bench.Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := 0
	for _, i := range res.Incidents {
		if i.Origin == nil || i.Origin.Org != "Test Net" {
			t.Fatalf("incident %s has no origin", i.ID)
		}
		if i.Confidence == model.ConfHigh && i.Crawler == "" {
			want++
			if highs[i.ID] != 1 {
				t.Errorf("incident %s announced %d times", i.ID, highs[i.ID])
			}
		} else if highs[i.ID] != 0 && i.Confidence != model.ConfHigh {
			// fell back below high after being announced: allowed, still once
			if highs[i.ID] > 1 {
				t.Errorf("incident %s announced %d times", i.ID, highs[i.ID])
			}
		}
	}
	if want == 0 || len(highs) < want {
		t.Fatalf("high incidents %d, announced %d", want, len(highs))
	}
	t.Logf("%d high incidents, %d announcements", want, len(highs))
}
