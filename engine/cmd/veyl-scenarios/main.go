// Command veyl-scenarios runs the randomized scenario suite and prints per-archetype results.
//
//	go run ./cmd/veyl-scenarios -seeds 1000 [-mode enforce] [-guards]
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/franciscogfsm/Veyl/engine/internal/bench"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

func main() {
	seeds := flag.Int("seeds", 200, "number of randomized scenarios")
	first := flag.Uint64("first", 1, "first seed")
	mode := flag.String("mode", "shadow", "shadow | approval | enforce")
	guards := flag.Bool("guards", false, "promote guards on non-hobby plans")
	guardDur := flag.String("guard-duration", "request", "guard action: request (deny only) or 5m, 15m, 1h, 6h, 1d (persistent IP block)")
	guardFams := flag.String("guard-families", "", "comma-separated families to guard (default secrets,source_disclosure,traversal_injection)")
	failures := flag.Int("failures", 20, "failures to print")
	explain := flag.Uint64("explain", 0, "run one seed and print evidence for every miss and false positive")
	md := flag.String("md", "", "print a Markdown report section with this title instead of text")
	flag.Parse()
	if *explain != 0 {
		explainSeed(*explain, bench.SuiteConfig{Minutes: 130, Mode: model.Mode(*mode), Guards: *guards, GuardDuration: *guardDur})
		return
	}
	var gf []string
	if *guardFams != "" {
		gf = strings.Split(*guardFams, ",")
	}
	r := bench.Suite(context.Background(), bench.SuiteConfig{FirstSeed: *first, Seeds: *seeds, Mode: model.Mode(*mode), Guards: *guards, GuardDuration: *guardDur, GuardFamilies: gf})
	if *md != "" {
		markdown(r, *md)
		return
	}
	fmt.Printf("scenarios=%d actors=%d elapsed=%s errors=%d\n", r.Scenarios, r.Actors, r.Elapsed.Round(1e7), len(r.Errors))
	fmt.Printf("precision=%.4f recall=%.4f (TP=%d FP=%d FN=%d TN=%d) hard-recall=%.3f\n", r.Precision, r.Recall, r.TP, r.FP, r.FN, r.TN, r.HardRecall)
	fmt.Printf("benign harmed=%d (denied a real page=%d) benign denied only probe requests=%d verified crawlers above low=%d verified flagged=%d\n\n",
		r.BenignFlagged, r.BenignBlocked, r.BenignProbeDenied, r.VerifiedAboveLow, r.VerifiedFlagged)
	for plan, p := range r.ByPlan {
		fmt.Printf("plan %-10s scenarios=%-4d recall=%.4f classic=%.4f FP=%d\n", plan, p.Scenarios, p.Recall, p.ClassicRecall, p.FP)
	}
	fmt.Print(r.Table())
	for i, f := range r.Failures {
		if i >= *failures {
			break
		}
		fmt.Printf("%-15s seed=%d plan=%s %s %s conf=%s\n", f.What, f.Seed, f.Plan, f.Kind, f.IP, f.Confidence)
	}
	for _, e := range r.Errors {
		fmt.Fprintln(os.Stderr, e)
	}
}

func markdown(r *bench.SuiteResult, title string) {
	c := r.Config
	fmt.Printf("## %s\n\n", title)
	fmt.Printf("`go run ./cmd/veyl-scenarios -seeds %d -first %d -mode %s", c.Seeds, c.FirstSeed, c.Mode)
	if c.Guards {
		fmt.Printf(" -guards -guard-duration %s", c.GuardDuration)
		if len(c.GuardFamilies) > 0 {
			fmt.Printf(" -guard-families %s", strings.Join(c.GuardFamilies, ","))
		}
	}
	fmt.Printf("`. %d scenarios, %d synthetic actors, %s.\n\n", r.Scenarios, r.Actors, r.Elapsed.Round(1e8))
	fmt.Println("| Metric | Value |\n|---|---:|")
	fmt.Printf("| Precision (all plans) | %.4f |\n| Recall (all plans, excluding blind spots) | %.4f |\n", r.Precision, r.Recall)
	for _, plan := range []string{"pro", "enterprise", "hobby"} {
		if p := r.ByPlan[plan]; p != nil {
			fmt.Printf("| Recall, %s plan (%d scenarios) | %.4f |\n| Recall on classic attackers, %s plan | %.4f |\n| Benign clients flagged, %s plan | %d |\n", plan, p.Scenarios, p.Recall, plan, p.ClassicRecall, plan, p.FP)
		}
	}
	fmt.Printf("| Benign clients denied a real page | %d |\n| Benign clients denied only probe requests (harmless) | %d |\n", r.BenignBlocked, r.BenignProbeDenied)
	fmt.Printf("| Verified crawlers above low confidence | %d |\n| Verified crawlers flagged | %d |\n\n", r.VerifiedAboveLow, r.VerifiedFlagged)
	fmt.Println(r.Table())
}

func explainSeed(seed uint64, sc bench.SuiteConfig) {
	cfg := bench.ScenarioConfig(seed, sc)
	fmt.Printf("profile: %+v\n", cfg.Profile)
	r, _, err := bench.Run(context.Background(), cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("rules used %d/%d, health %+v\n", r.RulesUsed, r.RuleLimit, r.Health)
	incs := map[string]model.Incident{}
	for _, i := range r.Incidents {
		if prev, ok := incs[i.Source]; !ok || i.Confidence.Rank() > prev.Confidence.Rank() {
			incs[i.Source] = i
		}
	}
	for _, a := range r.Actors {
		flagged := bench.Flagged(a)
		want := a.ShouldMitigate && !a.VercelFull
		if flagged == want {
			continue
		}
		i := incs[a.IP]
		fmt.Printf("\n%s %s want=%v flagged=%v conf=%s score=%.0f delta=%s total=%d allowed=%d families=%v outcomes=%v\n", a.Kind, a.IP, want, flagged, i.Confidence, i.Score, i.Delta, a.Total, a.Allowed, i.Families, i.Outcomes)
		for _, tl := range i.Timeline {
			if tl.Kind == model.TLScore || tl.Kind == model.TLShadow {
				fmt.Printf("   @%s %s\n", tl.At.Format("15:04"), tl.Note)
			}
		}
		for _, sg := range i.Signals {
			fmt.Printf("   %-16s %-12s %5.1f  %s\n", sg.ID, sg.Class, sg.Weight, sg.Observed)
		}
	}
}
