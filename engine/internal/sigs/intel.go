package sigs

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
)

// The threat-intel pack: CVE rules as data, so a new advisory is one JSON entry with its own
// fixtures, not engine code. Rules are substring clauses only (no regex), so a bad entry cannot
// cost CPU or backtrack. TestIntelPack runs every rule's fixtures; a rule cannot ship untested.

//go:embed intel.json
var intelJSON []byte

type intelCase struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
	UA     string `json:"ua"`
}

type intelRule struct {
	ID     string      `json:"id"`
	Title  string      `json:"title"`
	Family string      `json:"family"`
	Note   string      `json:"note"`
	Match  [][]string  `json:"match"`  // every clause must match; a clause matches if any of its terms appears
	Served bool        `json:"served"` // also count when the app served the path (exploit success is answered 200)
	Refs   []string    `json:"refs"`
	Hit    []intelCase `json:"hit"`
	Miss   []intelCase `json:"miss"`
}

type intelPack struct {
	Schema  int         `json:"schema"`
	Version string      `json:"version"`
	Rules   []intelRule `json:"rules"`
}

// IntelVersion is the loaded pack's version, logged at startup.
var IntelVersion string

var intelRules []intelRule

func init() {
	p, err := parseIntel(intelJSON)
	if err != nil {
		panic("sigs: intel.json: " + err.Error()) // embedded: TestIntelPack catches this before a build ships
	}
	IntelVersion, intelRules = p.Version, p.Rules
}

func parseIntel(b []byte) (intelPack, error) {
	var p intelPack
	if err := json.Unmarshal(b, &p); err != nil {
		return p, err
	}
	if p.Schema != 1 {
		return p, fmt.Errorf("unsupported schema %d", p.Schema)
	}
	if p.Version == "" {
		return p, fmt.Errorf("missing version")
	}
	for i, r := range p.Rules {
		switch {
		case r.ID == "" || r.Title == "":
			return p, fmt.Errorf("rule %d: id and title are required", i)
		case rank[r.Family] == 0:
			return p, fmt.Errorf("%s: unknown family %q", r.ID, r.Family)
		case len(r.Refs) == 0:
			return p, fmt.Errorf("%s: cite at least one advisory in refs", r.ID)
		case len(r.Hit) == 0 || len(r.Miss) == 0:
			return p, fmt.Errorf("%s: needs at least one hit and one miss fixture", r.ID)
		case len(r.Match) == 0:
			return p, fmt.Errorf("%s: empty match", r.ID)
		}
		for _, c := range r.Match {
			if len(c) == 0 {
				return p, fmt.Errorf("%s: empty clause", r.ID)
			}
			for _, t := range c {
				if strings.Trim(t, " \t\r\n") == "" || t != strings.ToLower(t) { // a bare space would match half the web
					return p, fmt.Errorf("%s: term %q must be non-empty lowercase (requests are lowercased)", r.ID, t)
				}
			}
		}
	}
	return p, nil
}

// intelHit returns the first rule matching raw or decoded (both lowercased) for this serving state.
func intelHit(raw, full string, served bool) (Hit, bool) {
	for _, r := range intelRules {
		if served && !r.Served {
			continue
		}
		if clausesMatch(r.Match, raw, full) {
			return Hit{r.Family, r.ID + " " + r.Title}, true
		}
	}
	return Hit{}, false
}

func clausesMatch(cs [][]string, raw, full string) bool {
	for _, c := range cs {
		ok := false
		for _, t := range c {
			if strings.Contains(raw, t) || strings.Contains(full, t) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}
