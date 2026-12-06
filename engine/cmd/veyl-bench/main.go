// Command veyl-bench runs the reproducible benchmark suite against synthetic traffic and
// writes results.json and RESULTS.md. Nothing here touches a real Vercel account.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/veyl-dev/veyl/engine/internal/bench"
	"github.com/veyl-dev/veyl/engine/internal/model"
	"github.com/veyl-dev/veyl/engine/internal/sim"
)

type scenarioRow struct {
	Name          string         `json:"name"`
	Seeds         int            `json:"seeds"`
	Positives     int            `json:"positives"`
	VercelAlone   int            `json:"vercelAloneFullyStopped"`
	VercelVeyl    int            `json:"vercelPlusVeyl"`
	Additional    int            `json:"additionalByVeyl"`
	TP, FP, FN    int            `json:"-"`
	Precision     float64        `json:"precision"`
	Recall        float64        `json:"recall"`
	FPKinds       []string       `json:"falsePositiveKinds"`
	Missed        []string       `json:"missedKinds"`
	AgentTTD      []float64      `json:"agentTimeToDetectMin"`
	AgentTTM      []float64      `json:"agentTimeToMitigateMin"`
	AgentAllowed  []int64        `json:"agentAllowedRequests"`
	APIPerHour    float64        `json:"apiCallsPerProjectHour"`
	RulesUsed     int            `json:"rulesUsed"`
	RuleLimit     int            `json:"ruleLimit"`
	StaleIPMin    int            `json:"staleIpMinutes"`
	BenignBlocked int64          `json:"benignRequestsBlockedByVeyl"`
}

func main() {
	out := flag.String("out", "../docs/benchmarks", "output directory")
	seeds := flag.Int("seeds", 5, "seeds per scenario")
	scales := flag.String("scale", "100,1000,10000", "project counts for the scale benchmark")
	flag.Parse()
	ctx := context.Background()

	type variant struct {
		name string
		mod  func(*bench.Config)
	}
	variants := []variant{
		{"shadow / read-only (no sensors)", func(c *bench.Config) { c.Sensors = false }},
		{"shadow / sensors", func(c *bench.Config) {}},
		{"enforce / sensors + IP rule", func(c *bench.Config) { c.Mode = model.ModeEnforce }},
		{"guards (persistent actions) / sensors", func(c *bench.Config) { c.Guards = []string{"secrets", "source_disclosure", "traversal_injection"} }},
		{"telemetry delay 5 min / sensors", func(c *bench.Config) { c.Sim.TelemetryDelay = 5 * time.Minute }},
		{"provider 20% error rate / sensors", func(c *bench.Config) { c.Sim.FailRate = 0.2 }},
		{"enforce + 90 min Veyl outage", func(c *bench.Config) {
			c.Mode, c.Minutes, c.OutageAt, c.OutageFor = model.ModeEnforce, 240, 100, 90
		}},
		{"guards + 90 min Veyl outage", func(c *bench.Config) {
			c.Guards, c.Minutes, c.OutageAt, c.OutageFor = []string{"secrets", "source_disclosure", "traversal_injection"}, 240, 100, 90
		}},
	}
	var rows []scenarioRow
	for _, v := range variants {
		row := scenarioRow{Name: v.name, Seeds: *seeds}
		var calls, hours float64
		for seed := 1; seed <= *seeds; seed++ {
			cfg := bench.DefaultConfig()
			cfg.Seed = uint64(seed)
			v.mod(&cfg)
			r, _, err := bench.Run(ctx, cfg)
			if err != nil {
				fmt.Fprintln(os.Stderr, v.name, err)
				os.Exit(1)
			}
			s := bench.ScoreOf(r)
			row.Positives += s.Positives
			row.VercelAlone += s.VercelAloneFull
			row.VercelVeyl += s.VercelPlusVeyl
			row.Additional += s.AdditionalByVeyl
			row.TP, row.FP, row.FN = row.TP+s.TP, row.FP+s.FP, row.FN+s.FN
			row.FPKinds = append(row.FPKinds, s.FalsePositiveKinds...)
			row.Missed = append(row.Missed, s.MissedKinds...)
			row.StaleIPMin += r.StaleIPMinutes
			row.RulesUsed, row.RuleLimit = r.RulesUsed, r.RuleLimit
			for _, a := range r.Actors {
				if a.Kind == "autonomous_agent" {
					if a.TimeToDetect > 0 {
						row.AgentTTD = append(row.AgentTTD, a.TimeToDetect.Minutes())
					}
					if a.TimeToMitigate > 0 {
						row.AgentTTM = append(row.AgentTTM, a.TimeToMitigate.Minutes())
					}
					row.AgentAllowed = append(row.AgentAllowed, a.Allowed)
				}
				if !a.ShouldMitigate {
					row.BenignBlocked += a.DeniedVeyl
				}
			}
			for ep, n := range r.APICalls {
				if strings.HasPrefix(ep, "GET") {
					calls += float64(n)
				}
			}
			hours += float64(cfg.Minutes) / 60
		}
		if row.TP+row.FP > 0 {
			row.Precision = float64(row.TP) / float64(row.TP+row.FP)
		}
		if row.TP+row.FN > 0 {
			row.Recall = float64(row.TP) / float64(row.TP+row.FN)
		}
		row.APIPerHour = calls / hours
		row.FPKinds, row.Missed = uniq(row.FPKinds), uniq(row.Missed)
		rows = append(rows, row)
		fmt.Printf("%-40s P=%.2f R=%.2f vercel=%d/%d +veyl=%d stale=%d api/h=%.0f\n", v.name, row.Precision, row.Recall, row.VercelAlone, row.Positives, row.VercelVeyl, row.StaleIPMin, row.APIPerHour)
	}

	var scale []bench.ScaleResult
	for _, s := range strings.Split(*scales, ",") {
		var n int
		fmt.Sscan(s, &n)
		if n <= 0 {
			continue
		}
		r := bench.Scale(n, 30)
		scale = append(scale, r)
		fmt.Printf("scale %6d projects: %.1f µs/project-poll, %.0f obs/s, heap %.1f MB, sources %d\n", n, float64(r.PerProjectPoll.Nanoseconds())/1000, r.ObsPerSecond, r.HeapMB, r.TrackedSources)
	}

	env := map[string]string{"go": runtime.Version(), "os": runtime.GOOS + "/" + runtime.GOARCH, "cpus": fmt.Sprint(runtime.NumCPU()),
		"date": time.Now().UTC().Format(time.RFC3339), "simulatedProviderDefaults": fmt.Sprintf("%+v", sim.DefaultOptions())}
	_ = os.MkdirAll(*out, 0o755)
	b, _ := json.MarshalIndent(map[string]any{"environment": env, "scenarios": rows, "scale": scale}, "", "  ")
	_ = os.WriteFile(filepath.Join(*out, "results.json"), b, 0o644)
	_ = os.WriteFile(filepath.Join(*out, "RESULTS.md"), []byte(markdown(env, rows, scale)), 0o644)
	fmt.Println("wrote", filepath.Join(*out, "RESULTS.md"))
}

func uniq(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}

func stat(xs []float64) string {
	if len(xs) == 0 {
		return "n/a"
	}
	s := slices.Clone(xs)
	slices.Sort(s)
	return fmt.Sprintf("%.1f (min %.1f, max %.1f)", s[len(s)/2], s[0], s[len(s)-1])
}

func markdown(env map[string]string, rows []scenarioRow, scale []bench.ScaleResult) string {
	var b strings.Builder
	b.WriteString("# Veyl benchmark results\n\n")
	b.WriteString("> **All results come from synthetic traffic against a simulated provider** (`engine/internal/sim`). They measure the detection and mitigation logic under a modeled firewall. They are not measurements of real Vercel traffic, and they make no claim about production precision or capacity.\n\n")
	fmt.Fprintf(&b, "Generated %s · %s · %s CPUs · %s\n\n", env["date"], env["go"], env["cpus"], env["os"])
	b.WriteString("Reproduce: `cd engine && go run ./cmd/veyl-bench`\n\n")
	b.WriteString("## Vercel alone vs Vercel + Veyl\n\n")
	b.WriteString("Positives are synthetic actors that should be mitigated (malicious and not customer-authorized). *Vercel alone* counts positives the modeled native firewall stopped completely. *+ Veyl* adds positives Veyl recommended for mitigation. Precision and recall score Veyl's recommendations against the actors Vercel did **not** fully stop.\n\n")
	b.WriteString("| Scenario | Vercel alone | Vercel + Veyl | Precision | Recall | Agent time-to-detect (min, median) | Agent time-to-block (min) | Benign requests blocked | API calls / project-hour | Stale IP-minutes |\n|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "| %s | %d/%d | %d/%d | %.2f | %.2f | %s | %s | %d | %.0f | %d |\n", r.Name, r.VercelAlone, r.Positives, r.VercelVeyl, r.Positives,
			r.Precision, r.Recall, stat(r.AgentTTD), stat(r.AgentTTM), r.BenignBlocked, r.APIPerHour, r.StaleIPMin)
	}
	b.WriteString("\nMissed actor kinds per scenario (false negatives):\n\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "- **%s**: missed %v, false positives %v\n", r.Name, r.Missed, r.FPKinds)
	}
	fmt.Fprintf(&b, "\nRule capacity with sensors: %d of %d custom rules (2 pre-existing customer rules + Veyl sensors).\n\n", rows[1].RulesUsed, rows[1].RuleLimit)
	b.WriteString("### Reading the outage rows\n\n")
	b.WriteString("*Stale IP-minutes* counts minutes in which an **expired** Veyl IP mitigation was still enforced because Veyl was offline and could not remove it. IP-list rules depend on Veyl for cleanup. Guards use native persistent actions, which the simulator models as expiring without Veyl, so they stay bounded during an outage. The simulator assumes Vercel expires persistent actions natively, as documented. This has not been measured against the live platform.\n\n")
	b.WriteString("## Detection engine scale (simulated projects)\n\n")
	b.WriteString("Measures `detect.Process` alone: normalized observations in, incidents out. Excludes provider API latency, JSON decoding and storage. In practice provider API quotas and telemetry freshness bound Veyl long before CPU does.\n\n")
	b.WriteString("| Projects | Simulated minutes | Observations | Mean time per project-poll | Observations/s | Engine heap (MB) | Tracked sources | API calls / project-hour (schedule) |\n|---|---|---|---|---|---|---|---|\n")
	for _, s := range scale {
		fmt.Fprintf(&b, "| %d | %d | %d | %.1f µs | %.0f | %.1f | %d | %.0f |\n", s.Projects, s.Minutes, s.Observations,
			float64(s.PerProjectPoll.Nanoseconds())/1000, s.ObsPerSecond, s.HeapMB, s.TrackedSources, s.APICallsPerProjectHour)
	}
	b.WriteString("\nVeyl's work scales with the number of **protected projects and firewall aggregate rows**, not with customer HTTP request volume. A project serving a million requests per second produces the same number of API calls per poll as an idle one. Only the number of matched (source, rule) rows differs.\n")
	return b.String()
}
