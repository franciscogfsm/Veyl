package detect

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
)

// whatIfs are the hypothetical next requests tried, smallest first within each family.
var whatIfs = []struct {
	family string
	n      int64
	text   string
}{
	{sensor.TrapFamily, 1, "opens the decoy path listed in robots.txt once"},
	{"secrets", 1, "requests one more secret file (.env, keys, credentials)"},
	{"secrets", 3, "requests 3 more secret files (.env, keys, credentials)"},
	{"source_disclosure", 3, "requests 3 source or backup files (.git, .bak, .sql)"},
	{"traversal_injection", 3, "sends 3 path traversal or injection payloads"},
	{"source_disclosure", 10, "requests 10 source or backup files"},
	{"traversal_injection", 10, "sends 10 path traversal or injection payloads"},
}

// Outlook explains a below-high incident still held in memory. Nil when it is high, a verified
// crawler, allowlisted, labelled legitimate, or no longer in memory.
func (e *Engine) Outlook(projectID, src, id string) *model.Outlook {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.projects[projectID]
	if p == nil || p.sources[src] == nil {
		return nil
	}
	s := p.sources[src]
	inc := s.incident
	if inc == nil || inc.ID != id || inc.Confidence == model.ConfHigh || inc.Crawler != "" || inc.Label == model.LabelLegitimate {
		return nil
	}
	if _, sup := p.suppressed[src]; sup || p.allowlist != nil && p.allowlist(src) {
		return nil
	}
	o := &model.Outlook{Score: inc.Score, Needed: 60, Blockers: blockers(inc)}
	done := map[string]bool{}
	for _, w := range whatIfs {
		if done[w.family] || len(o.Next) == 2 {
			continue
		}
		if r := e.replay(projectID, p, src, s, w.family, w.n); r != nil && r.Confidence == model.ConfHigh && r.Recommend {
			o.Next = append(o.Next, w.text)
			done[w.family] = true
		}
	}
	return o
}

// replay runs evaluate on copies of the source and of the project maps evaluate writes,
// with one extra request, so nothing real changes.
func (e *Engine) replay(projectID string, p *projectState, src string, s *sourceState, family string, n int64) *model.Incident {
	pc := *p
	pc.surge, pc.surgeMin = maps.Clone(p.surge), maps.Clone(p.surgeMin)
	pc.fps = make(map[string]*fpGroup, len(p.fps))
	for k, g := range p.fps {
		pc.fps[k] = &fpGroup{fams: slices.Clone(g.fams), srcs: maps.Clone(g.srcs)}
	}
	sc := *s
	at := s.last.Add(time.Minute)
	sc.last = at
	sc.events = append(slices.Clone(s.events), evt{at.Add(-time.Minute), at, family, model.KindSensor, model.OutcomeAllowed, n, ""})
	sc.samples, sc.loginFails, sc.past = slices.Clone(s.samples), slices.Clone(s.loginFails), slices.Clone(s.past)
	c := clone(s.incident)
	sc.incident = &c
	return e.evaluate(projectID, &pc, src, &sc, at)
}

func blockers(inc *model.Incident) []string {
	var out []string
	classes := map[string]bool{}
	for _, s := range inc.Signals {
		if s.Weight > 0 {
			classes[s.Class] = true
		}
		if s.ID == "crawl_pattern" {
			out = append(out, "Capped at medium: "+strings.TrimSuffix(s.Observed, ".")+". That is how a crawler following stale or spam links looks.")
		}
	}
	if inc.Score < 60 {
		out = append(out, fmt.Sprintf("Score %.0f of the 60 needed.", inc.Score))
	} else if len(classes) < 3 {
		names := slices.Sorted(maps.Keys(classes))
		out = append(out, fmt.Sprintf("Only %d independent kinds of evidence (%s). High needs 3, or precise probing repeated.", len(classes), strings.Join(names, ", ")))
	}
	if !classes["content"] && !classes["behaviour"] {
		out = append(out, "No content or behaviour evidence: volume alone never blocks, because offices and mobile carriers share IPs.")
	}
	return out
}
