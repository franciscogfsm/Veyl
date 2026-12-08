package api

import (
	"net/http"

	"github.com/franciscogfsm/Veyl/engine/internal/mitigate"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
)

// GuardEvidence is the Shadow Mode evidence for promoting a family to a native guard.
type GuardEvidence struct {
	Family       string `json:"family"`
	Title        string `json:"title"`
	Description  string `json:"description"`  // what the guard denies, shown before promoting
	Sources      int    `json:"sources"`      // sources that matched the log-only sensor
	Corroborated int    `json:"corroborated"` // of those, with medium+ confidence from other evidence too
	Legitimate   int    `json:"legitimate"`   // labelled legitimate by a reviewer
	Escaped      int    `json:"escaped"`      // high sources that sent their last request before Veyl decided: only this guard, inline, stops them
	Active       string `json:"active"`       // current guard duration, "" if none
	Recommend    bool   `json:"recommend"`
	Reason       string `json:"reason"`
}

func (s *Server) guards(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	active := map[string]string{}
	if c := s.Eng.ReadClient(rec.ID); c != nil {
		if cfg, err := c.GetConfig(r.Context(), rec.ProviderProjectID); err == nil {
			active = mitigate.Guards(cfg)
		}
	}
	incs := s.Eng.Detect.Incidents(rec.ID)
	var out []GuardEvidence
	for _, f := range sensor.Families {
		if !f.Promotable {
			continue
		}
		ev := GuardEvidence{Family: f.ID, Title: f.Title, Description: f.Description, Active: active[f.ID]}
		for _, i := range incs {
			if i.Families[f.ID] == 0 {
				continue
			}
			ev.Sources++
			if i.Confidence.Rank() >= model.ConfMedium.Rank() && len(i.Signals) > 1 {
				ev.Corroborated++
			}
			if i.Label == model.LabelLegitimate {
				ev.Legitimate++
			} else if i.Confidence == model.ConfHigh && i.Shadow != nil && i.Shadow.AllowedAfter == 0 {
				ev.Escaped++
			}
		}
		switch {
		case ev.Active != "":
			ev.Reason = "Guard active. Vercel enforces it natively; blocks expire without Veyl."
		case ev.Legitimate > 0:
			ev.Reason = "A reviewer labelled at least one matching source legitimate. Not recommended."
		case !f.Lookalike:
			// Browsers and real visitors never send these; the benchmark promotes them at start with 0 benign flagged.
			ev.Recommend = true
			ev.Reason = "Safe to enable now: no browser or real visitor ever sends these requests, so no evidence is needed. It denies the request only."
		case ev.Sources < 3:
			ev.Reason = "Not enough Shadow Mode evidence yet (fewer than 3 matching sources)."
		case float64(ev.Corroborated)/float64(ev.Sources) < 0.6:
			ev.Reason = "Fewer than 60% of matching sources had independent corroborating evidence."
		default:
			ev.Recommend = true
			ev.Reason = "Every matching source looked malicious on independent evidence, and none was labelled legitimate."
		}
		out = append(out, ev)
	}
	writeJSON(w, 200, map[string]any{"guards": out, "durations": sensor.GuardDurations,
		"note": "Guards are native deny rules. \"request\" (recommended) denies matching requests only, so a crawler following a spam link is never banned. A duration adds a persistent action: Vercel blocks the triggering source for that long and expires the block itself."})
}

func (s *Server) promoteGuard(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	var body struct {
		Family   string `json:"family"`
		Duration string `json:"duration"`
		Confirm  bool   `json:"confirm"`
	}
	if err := decode(r, &body); err != nil || !body.Confirm {
		writeErr(w, 400, "promoting a guard creates a blocking rule; send confirm: true")
		return
	}
	rule, err := s.Eng.Mit.PromoteGuard(r.Context(), rec.ID, body.Family, body.Duration, p.user)
	if err != nil {
		writeErr(w, statusFor(err), err.Error())
		return
	}
	writeJSON(w, 200, rule)
}

func (s *Server) demoteGuard(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	if err := s.Eng.Mit.DemoteGuard(r.Context(), rec.ID, r.PathValue("family"), p.user); err != nil {
		writeErr(w, statusFor(err), err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"demoted": r.PathValue("family")})
}
