package detect

import (
	"encoding/json"
	"io"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

// The snapshot carries what lives only in memory across a restart: recent evidence per source,
// the live incident, the last high-confidence visit (for "returning") and "legitimate" labels.
// Closed incidents are not in it: they are in the database already.

type snapEvt struct {
	Start, End time.Time
	Family     string
	Kind       model.RuleKind
	Outcome    model.Outcome
	Count      int64
	Rule       string
}

type snapSource struct {
	First, Last time.Time
	Events      []snapEvt             `json:",omitempty"`
	Incident    *model.Incident       `json:",omitempty"`
	FP          string                `json:",omitempty"`
	Samples     []model.RequestSample `json:",omitempty"`
	LoginFails  []time.Time           `json:",omitempty"`
	High        *model.Incident       `json:",omitempty"` // LastSeen, Score and Delta only
}

type snapProject struct {
	Tenant     string
	Sources    map[string]snapSource
	Suppressed map[string]time.Time
}

type snapshot struct {
	At       time.Time
	Projects map[string]snapProject
}

// Save writes the snapshot. Sources quiet for longer than ReturnMemory are left out.
func (e *Engine) Save(w io.Writer, now time.Time) error {
	e.mu.Lock()
	snap := snapshot{At: now, Projects: map[string]snapProject{}}
	for id, p := range e.projects {
		sp := snapProject{Tenant: p.tenant, Sources: map[string]snapSource{}, Suppressed: map[string]time.Time{}}
		for src, until := range p.suppressed {
			if until.After(now) {
				sp.Suppressed[src] = until
			}
		}
		for src, s := range p.sources {
			ss := snapSource{First: s.first, Last: s.last}
			if h := lastHigh(s); h != nil && now.Sub(h.LastSeen) <= ReturnMemory {
				ss.High = &model.Incident{LastSeen: h.LastSeen, Score: h.Score, Delta: h.Delta, Confidence: h.Confidence}
			}
			if now.Sub(s.last) <= e.cfg.Window {
				for _, x := range s.events {
					ss.Events = append(ss.Events, snapEvt{x.start, x.end, x.family, x.kind, x.outcome, x.count, x.rule})
				}
				if s.incident != nil {
					inc := clone(s.incident)
					ss.Incident = &inc
				}
				ss.FP, ss.Samples, ss.LoginFails = s.fp, s.samples, s.loginFails
			} else if ss.High == nil {
				continue
			}
			sp.Sources[src] = ss
		}
		snap.Projects[id] = sp
	}
	e.mu.Unlock()
	return json.NewEncoder(w).Encode(snap)
}

// Load restores a snapshot written by Save. Call it before the first Process.
func (e *Engine) Load(r io.Reader, now time.Time) error {
	var snap snapshot
	if err := json.NewDecoder(r).Decode(&snap); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for id, sp := range snap.Projects {
		p := e.project(sp.Tenant, id)
		for src, until := range sp.Suppressed {
			if until.After(now) {
				p.suppressed[src] = until
			}
		}
		for src, ss := range sp.Sources {
			s := &sourceState{first: ss.First, last: ss.Last, fp: ss.FP, samples: ss.Samples, loginFails: ss.LoginFails, prevHigh: ss.High}
			for _, x := range ss.Events {
				s.events = append(s.events, evt{x.Start, x.End, x.Family, x.Kind, x.Outcome, x.Count, x.Rule})
			}
			if ss.Incident != nil {
				inc := *ss.Incident
				s.incident = &inc
			}
			p.sources[src] = s
		}
	}
	return nil
}
