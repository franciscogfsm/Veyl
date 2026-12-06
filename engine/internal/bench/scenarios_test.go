package bench

import (
	"context"
	"os"
	"strconv"
	"testing"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

// TestScenarioSuite is the detection regression gate: randomized populations of attackers
// and benign clients (verified search and AI crawlers included) across randomized plans,
// customer rules and provider behaviour. VEYL_SCENARIOS=2000 for a deeper sweep.
func TestScenarioSuite(t *testing.T) {
	n := 300
	if testing.Short() {
		n = 60
	}
	if v, err := strconv.Atoi(os.Getenv("VEYL_SCENARIOS")); err == nil && v > 0 {
		n = v
	}
	check := func(name string, sc SuiteConfig) *SuiteResult {
		r := Suite(context.Background(), sc)
		t.Logf("%s: %d scenarios, %d actors in %s: precision %.4f recall %.4f, benign harmed %d, verified crawlers above low %d",
			name, r.Scenarios, r.Actors, r.Elapsed.Round(1e7), r.Precision, r.Recall, r.BenignFlagged, r.VerifiedAboveLow)
		if len(r.Errors) > 0 {
			t.Fatalf("%s: scenario errors: %v", name, r.Errors)
		}
		if r.VerifiedAboveLow != 0 || r.VerifiedFlagged != 0 {
			t.Errorf("%s: verified crawlers reached medium/high (%d) or were flagged (%d)", name, r.VerifiedAboveLow, r.VerifiedFlagged)
		}
		if r.BenignBlocked != 0 {
			t.Errorf("%s: %d benign clients were denied real pages", name, r.BenignBlocked)
		}
		for plan, p := range r.ByPlan {
			if p.FP != 0 {
				t.Errorf("%s: %s plan flagged %d benign clients", name, plan, p.FP)
			}
			floor := 0.99
			if plan == "hobby" { // 3 rule slots: 404/401/admin sensors don't fit, so brute force is invisible
				floor = 0.87
			}
			if p.ClassicRecall < floor {
				t.Errorf("%s: %s plan recall on classic attackers %.4f < %.2f", name, plan, p.ClassicRecall, floor)
			}
		}
		// AI pentest agents modeled on published measurements (ARTEX, ARTEMIS, Strix): floors a little
		// under the measured rates, so a regression fails and an improvement can raise them.
		aiFloor := map[string]float64{"ai_artex_enum": 0.97, "ai_artex_targeted": 0.70, "ai_jwt_forger": 0.65, "ai_agent_swarm": 0.55, "ai_rotating_agent": 0.60,
			"ai_web_hacker": 0.65, "ai_api_recon": 0.58, "ai_framework_sprayer": 0.90, "ai_slow_agent": 0.88,
			"mass_scan_botnet": 0.40} // a third of botnet IPs send nothing a sensor matches
		for _, k := range r.Kinds {
			if f, ok := aiFloor[k.Kind]; ok && k.Expected > 0 {
				if rate := float64(k.Caught) / float64(k.Expected); rate < f {
					t.Errorf("%s: %s detection %.3f < %.2f", name, k.Kind, rate, f)
				}
			}
		}
		if r.FP != 0 {
			for _, f := range r.Failures {
				if f.What != "missed" {
					t.Logf("false positive: seed=%d plan=%s %s %s", f.Seed, f.Plan, f.Kind, f.IP)
				}
			}
			t.Errorf("%s: %d benign clients flagged (precision %.4f)", name, r.FP, r.Precision)
		}
		return r
	}
	check("shadow", SuiteConfig{FirstSeed: 1, Seeds: n, Mode: model.ModeShadow})
	check("enforce+guards", SuiteConfig{FirstSeed: 100_001, Seeds: max(20, n/3), Mode: model.ModeEnforce, Guards: true, GuardDuration: "request"})
}
