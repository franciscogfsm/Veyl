// Command veyl-demo runs the real engine over the synthetic scenario and exports the
// public demo dataset. Every IP is remapped into RFC 5737 documentation ranges so the
// demo can never point at a real host.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/bench"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
)

func main() {
	out := flag.String("out", "../web/public/demo/dataset.json", "output file")
	seed := flag.Uint64("seed", 7, "scenario seed")
	flag.Parse()
	ctx := context.Background()

	cfg := bench.DefaultConfig()
	cfg.Seed = *seed
	shadow, eng, err := bench.Run(ctx, cfg)
	must(err)
	ecfg := cfg
	ecfg.Mode = model.ModeEnforce
	enforce, _, err := bench.Run(ctx, ecfg)
	must(err)

	_, health, _ := eng.Project(bench.ProjectID)
	plan := sensor.Compile(40, 2, true, nil)
	type ruleView struct {
		Name       string   `json:"name"`
		Families   []string `json:"families"`
		Conditions int      `json:"conditionGroups"`
		Action     string   `json:"action"`
		Rule       any      `json:"rule"`
	}
	var rules []ruleView
	for _, r := range plan.Rules {
		rules = append(rules, ruleView{r.Rule.Name, r.Families, len(r.Rule.ConditionGroup), "log", r.Rule})
	}
	var fams []map[string]any
	for _, f := range sensor.Families {
		fams = append(fams, map[string]any{"id": f.ID, "title": f.Title, "description": f.Description, "weight": f.Weight,
			"experimental": f.Experimental, "promotable": f.Promotable})
	}
	type actor struct {
		IP             string `json:"ip"`
		Kind           string `json:"kind"`
		ShouldMitigate bool   `json:"shouldMitigate"`
		Authorized     bool   `json:"authorized"`
		VercelFull     bool   `json:"vercelFull"`
		Confidence     string `json:"confidence"`
		Delta          string `json:"delta"`
		Recommended    bool   `json:"recommended"`
	}
	var actors []actor
	for _, a := range shadow.Actors {
		actors = append(actors, actor{a.IP, a.Kind, a.ShouldMitigate, a.Authorized, a.VercelFull, a.Confidence, a.Delta, a.Recommended})
	}
	ds := map[string]any{
		"meta": map[string]any{
			"synthetic": true, "generatedAt": time.Now().UTC(), "seed": *seed, "minutes": cfg.Minutes, "start": shadow.Start,
			"notice":   "Synthetic telemetry produced by Veyl's simulator and processed by the real Veyl engine. No real traffic, customers or IP addresses. All IPs are RFC 5737 documentation addresses.",
			"provider": map[string]any{"telemetryDelaySec": cfg.Sim.TelemetryDelay.Seconds(), "bucketMin": cfg.Sim.Bucket.Minutes()},
		},
		"project":   map[string]any{"id": bench.ProjectID, "name": "acme-storefront", "host": "acme-storefront.vercel.app", "plan": "pro", "mode": "shadow"},
		"health":    health,
		"sensors":   map[string]any{"rules": rules, "families": fams, "plan": plan},
		"incidents": shadow.Incidents,
		"delta":     shadow.Delta,
		"snapshots": shadow.Snapshots,
		"feed":      shadow.Feed,
		"audit":     shadow.AuditLog,
		"actors":    actors,
		"enforce": map[string]any{"delta": enforce.Delta, "mitigations": enforce.Mitigations, "incidents": enforce.Incidents,
			"actors": enforce.Actors, "audit": enforce.AuditLog},
		"score": map[string]any{"shadow": bench.ScoreOf(shadow), "enforce": bench.ScoreOf(enforce)},
	}
	b, err := json.Marshal(ds)
	must(err)
	b = remap(b, shadow)
	must(os.MkdirAll(filepath.Dir(*out), 0o755))
	must(os.WriteFile(*out, b, 0o644))
	fmt.Printf("wrote %s (%d KB, %d incidents, %d feed rows)\n", *out, len(b)/1024, len(shadow.Incidents), len(shadow.Feed))
}

var ipRe = regexp.MustCompile(`"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"`)

// remap rewrites every quoted IPv4 to a documentation address: threats to 203.0.113.0/24,
// everything else to 192.0.2.0/24. 198.51.100.0/24 (already documentation space) is kept.
func remap(b []byte, r *bench.Result) []byte {
	bad := map[string]bool{}
	for _, a := range r.Actors {
		if a.ShouldMitigate {
			bad[a.IP] = true
		}
	}
	m := map[string]string{}
	nb, ng := 10, 10
	return ipRe.ReplaceAllFunc(b, func(q []byte) []byte {
		ip := string(q[1 : len(q)-1])
		if len(ip) > 11 && ip[:11] == "198.51.100." {
			return q
		}
		if v, ok := m[ip]; ok {
			return []byte(`"` + v + `"`)
		}
		var v string
		if bad[ip] {
			v = fmt.Sprintf("203.0.113.%d", nb)
			nb++
		} else {
			v = fmt.Sprintf("192.0.2.%d", ng)
			ng++
		}
		if nb > 254 || ng > 254 {
			panic("documentation range exhausted")
		}
		m[ip] = v
		return []byte(`"` + v + `"`)
	})
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
