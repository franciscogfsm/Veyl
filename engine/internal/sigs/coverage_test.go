package sigs

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
)

// TestCoverage runs synthetic requests from an external rule set (scripts/coverage.sh) and lists
// the ones Veyl sees only as a generic 404 or not at all. Skipped unless VEYL_COVERAGE is set.
func TestCoverage(t *testing.T) {
	file := os.Getenv("VEYL_COVERAGE")
	if file == "" {
		t.Skip("set VEYL_COVERAGE (see scripts/coverage.sh)")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var rs []struct{ ID, Label, Path string }
	if err := json.Unmarshal(b, &rs); err != nil {
		t.Fatal(err)
	}
	gaps := 0
	for _, r := range rs {
		h := Match(sensor.Request{RawPath: r.Path, UserAgent: chrome, Status: 404, Method: "GET"}, "")
		if Rank(h.Family) <= Rank("scanner_tooling") {
			gaps++
			fmt.Printf("GAP\t%s\t%s\t%s\n", r.ID, r.Path, r.Label)
		}
	}
	fmt.Printf("coverage: %d of %d request shapes detected beyond a generic 404 (%d gaps)\n", len(rs)-gaps, len(rs), gaps)
}
